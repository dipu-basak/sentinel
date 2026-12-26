"""Tests for the js_scan stage (recon.py).

Run: python3 tests/test_js_scan.py
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import recon


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

B64_AWS_SECRET = base64.b64encode(b"aws_access_key_id AKIAIOSFODNN7EXAMPLE aws_secret "
                                   b"secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY").decode()

FIXTURE_JS = (
    "const config = {"
    'apiKey: "AIzaSyB0mPubl1shKey00000000000000000000",\n'
    f'awsKey: "AKIAIOSFODNN7EXAMPLE",\n'
    f'customToken: "Q3VzdG9tS2V5VG9rZW5WYWx1ZUFJMDAxMjM0NTY3ODk",\n'
    f'encoded: "{B64_AWS_SECRET}",\n'
    "analytics: 'G-ANALYTICS1234567';\n"
)

FIXTURE_MAP = json.dumps({"version": 3, "sources": ["a.ts"], "names": []})


class MockJSHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith("404.js"):
            body, code, ctype = b"nope", 404, "text/plain"
        elif self.path.endswith(".map"):
            body, code, ctype = FIXTURE_MAP.encode(), 200, "application/json"
        elif self.path.endswith(".js"):
            body, code, ctype = FIXTURE_JS.encode(), 200, "application/javascript"
        else:
            body, code, ctype = b"", 200, "text/plain"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if code == 200:
            self.wfile.write(body)

    def log_message(self, *args):
        pass


def make_ctx(run_dir: Path, **profile_overrides):
    profile = dict(recon.PROFILES["fast"])
    profile.update(profile_overrides)
    profile["js_scan"] = 10
    run_dir.mkdir(parents=True, exist_ok=True)
    log = recon.Log(run_dir / "run.log", quiet=True, verbose=False,
                    color=recon.Colors(False))
    state = recon.State(run_dir / "state.json")
    opts = mock.Mock(js_urls="", keep_artifacts=True, rate_limit=10, timeout=5,
                     tools_dir=str(run_dir))
    ctx = recon.Ctx("example.com", run_dir, opts, recon.Toolchain(), log, state, profile)
    # deterministic: pretend no external secret-scanner tools are installed
    class _NoTools:
        def has(self, _name):
            return False
        def path(self, _name):
            return None
    ctx.tools = _NoTools()
    ctx.blocked = set()
    return ctx


# ---------------------------------------------------------------------------
# pure unit tests
# ---------------------------------------------------------------------------

class TestRedaction(unittest.TestCase):
    def test_long_secret_redacted(self):
        ev = recon.redact("AKIAIOSFODNN7EXAMPLESECRET", keep=4)
        self.assertNotIn("EXAMPLESECRET", ev)
        self.assertIn("AKIA...CRET", ev)

    def test_short_secret_fully_hidden(self):
        ev = recon.redact("abc123", keep=4)
        self.assertNotIn("abc123", ev)
        self.assertIn("redacted", ev)


class TestNormalizeUrls(unittest.TestCase):
    def test_dedupe_scheme_skip(self):
        raw = ["https://a.com/x.js?v=1", "https://a.com/x.js", "http://a.com/y.js",
               "ftp://a.com/z.js", "not a url", "# comment", ""]
        out = recon.normalize_js_urls(raw)
        self.assertEqual(out, ["https://a.com/x.js?v=1", "http://a.com/y.js"])


class TestAdapterParsers(unittest.TestCase):
    """Pure parsers for the external-tool output formats (real v3 shapes)."""

    def test_mantra_detailed_hit(self):
        text = "\x1b[32m[+]\x1b[37m https://x.com/a.js \x1b[32m[\x1b[37mAKIAIOSFODNN7EXAMPLE\x1b[32m]\x1b[37m \x1b[32m[\x1b[37mLine: 7\x1b[32m]\x1b[37m"
        found = recon.parse_mantra_text(recon.ANSI_RX.sub("", text))
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual(f["source_url"], "https://x.com/a.js")
        self.assertEqual(f["line"], 7)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", f["evidence"])  # redacted

    def test_mantra_no_hit_or_noise(self):
        self.assertEqual(recon.parse_mantra_text("[*] Processing URL: https://x.com"), [])
        self.assertEqual(recon.parse_mantra_text("banner line"), [])

    def test_trufflehog_jsonl_pascalcase(self):
        rec = {"DetectorName": "AWS", "Verified": True, "Raw": "AKIAEXAMPLE:SECRET",
               "Redacted": "AKIA...CRET",
               "SourceMetadata": {"Data": {"Filesystem": {"file": "abc.js", "line": 3}}}}
        found = recon.parse_trufflehog_records([rec])
        self.assertEqual(found[0]["rule"], "aws")
        self.assertEqual(found[0]["status"], "verified")
        self.assertEqual(found[0]["evidence"], "AKIA...CRET")
        self.assertEqual(found[0]["line"], 3)


class TestEntropy(unittest.TestCase):
    def test_high_entropy(self):
        self.assertGreater(recon.shannon_entropy("Q3VzdG9tS2V5VG9rZW5WYWx1ZUFJMDAxMjM0NTY3ODk"), 4.0)

    def test_low_entropy(self):
        self.assertLess(recon.shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaa"), 1.0)


class TestDetectionPass(unittest.TestCase):
    def test_true_positive_b64_and_regex(self):
        findings: list[dict] = []
        artifact = Path("fixture.js")
        recon.scan_text_secrets(None, "https://a.com/x.js", FIXTURE_JS, artifact, findings)
        rules = {f["rule"] for f in findings}
        self.assertIn("aws_access_key", rules)
        self.assertIn("b64:aws_access_key", rules)
        self.assertIn("high_entropy_assignment", rules)
        # public google API key (AIza...) is downgraded to info, not high
        pub = [f for f in findings if f["rule"] == "google_api_key"]
        self.assertTrue(pub and all(f["severity"] == "info" for f in pub))
        # redaction: raw b64 blob never leaks into findings
        self.assertNotIn(B64_AWS_SECRET, json.dumps(findings))

    def test_source_map_flagged(self):
        findings: list[dict] = []
        recon.scan_text_secrets(None, "https://a.com/x.js.map", FIXTURE_MAP,
                                Path("x.js.map"), findings)
        self.assertIn("source_map_exposed", {f["rule"] for f in findings})


# ---------------------------------------------------------------------------
# integration: mock HTTP server end-to-end
# ---------------------------------------------------------------------------

class TestJsScanIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), MockJSHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_fetch_and_map_queue(self):
        with mock.patch.object(sys, "argv", []), mock.patch.object(sys, "stdin", io.StringIO()):
            run = Path("/tmp/sentinel_js_scan_test")
            run.mkdir(parents=True, exist_ok=True)
            ctx = make_ctx(run)
            url = f"http://127.0.0.1:{self.port}/bundle.js"
            queue: list[str] = []
            seen: set[str] = set()
            out = ctx.p("js_scan", "artifacts")
            out.mkdir(parents=True, exist_ok=True)
            limiter = recon.HostLimiter(50)
            _, status = recon.fetch_js(ctx, url, limiter, ctx.blocked, out,
                                       4_000_000, True, queue, seen)
            self.assertEqual(status, "ok")
            self.assertEqual(queue, [url + ".map"])
            key = hashlib.sha256(url.encode()).hexdigest()
            self.assertTrue((out / f"{key}.js").exists())

    def test_full_stage_run(self):
        with mock.patch.object(sys, "argv", []), mock.patch.object(sys, "stdin", io.StringIO()):
            import tempfile
            with tempfile.TemporaryDirectory() as tmp:
                run = Path(tmp)
                url = f"http://127.0.0.1:{self.port}/bundle.js"
                bad = f"http://127.0.0.1:{self.port}/404.js"
                ctx = make_ctx(run)
                ctx.opts.js_urls = str(run / "js-urls.txt")
                recon.write_lines(run / "js-urls.txt", [url, bad, "ftp://x.com/a.js"])
                counts = recon.stage_js_scan(ctx)
                self.assertEqual(counts["js_files"], 2)
                self.assertGreaterEqual(counts["findings"], 1)
                self.assertEqual(counts["tool_status"]["trufflehog"], "not-installed")
                self.assertEqual(counts["tool_status"]["mantra"], "not-installed")
                # redaction: no raw b64 blob in any exported output
                exported = (ctx.p("js_scan", "findings.json")
                            .read_text() + ctx.p("js_scan", "findings.sarif.json").read_text())
                self.assertNotIn(B64_AWS_SECRET, exported)
                # 404 counted in errors
                self.assertEqual(counts["errors"], 1)


if __name__ == "__main__":
    unittest.main()
