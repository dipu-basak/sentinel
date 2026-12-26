#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
bbrecon - bug bounty recon pipeline.

Takes one domain, many domains, or wildcard scopes, then runs a staged recon
workflow and saves raw tool output plus a readable report.

Designed for GitHub Actions (ubuntu-latest) and local machines.
Install tools via scripts/install_tools.sh before running.

Stages: scope -> passive -> puredns -> brute -> resolve -> http -> screenshots
        -> ports -> urls -> uro -> analyze -> content -> waf -> nuclei
        -> jsanalysis -> js_scan -> secrethunt -> gitleaks -> infodisc -> asnmap
        -> lowhang -> report

Examples:
    python3 recon.py example.com
    python3 recon.py '*.example.com' other.io -d third.net
    python3 recon.py -l scopes.txt --profile deep
    python3 recon.py example.com --profile fast --skip waf,content
    python3 recon.py --resume recon_out/example.com_20261129_120000
    python3 recon.py --check
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import csv
import hashlib
import json
import math
import os
import random
import re
import shlex
import shutil
import signal
import socket
import ssl
import string
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import ipaddress

VERSION = "1.0.0"
DEFAULT_OUTPUT = "recon_out"
DEFAULT_TOOLS_DIR = Path.home() / "tools"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

STAGES = [
    "scope", "passive", "puredns", "brute", "resolve", "http", "screenshots", "ports",
    "urls", "uro", "analyze", "content", "waf", "xss", "nuclei",
    "jsanalysis", "js_scan", "secrethunt", "gitleaks", "infodisc", "asnmap", "lowhang",
    "report",
]

PROFILES = {
    "fast": {
        "amass": False,
        "brute": 0,
        "permutations": False,
        "screenshots": 0,
        "port_top": 0,
        "ports_max_ips": 0,
        "katana_limit": 40,
        "katana_depth": 2,
        "content": 0,
        "waf": 0,
        "subfinder_all": False,
        "subfinder_max_time": 2,
        "amass_timeout": 0,
        "gau": True,
        "wayback": True,
        "js_limit": 25,
        "js_scan": 25,
        "secret_urls": 150,
        "info_hosts": 25,
        "lowhang_live": 40,
        "probe_rate": 3,
        "puredns_brute": 0,
        "gitleaks": True,
        "uro": True,
        "asnmap": False,
        "xss_limit": 50,
    },
    "normal": {
        "amass": True,
        "brute": 5000,
        "permutations": False,
        "screenshots": 25,
        "port_top": 100,
        "ports_max_ips": 256,
        "katana_limit": 150,
        "katana_depth": 3,
        "content": 0,
        "waf": 20,
        "subfinder_all": True,
        "subfinder_max_time": 5,
        "amass_timeout": 300,
        "gau": True,
        "wayback": True,
        "js_limit": 100,
        "js_scan": 100,
        "secret_urls": 400,
        "info_hosts": 50,
        "lowhang_live": 100,
        "probe_rate": 3,
        "puredns_brute": 5000,
        "gitleaks": True,
        "uro": True,
        "asnmap": True,
        "xss_limit": 100,
    },
    "deep": {
        "amass": True,
        "brute": 20000,
        "permutations": True,
        "screenshots": 150,
        "port_top": 1000,
        "ports_max_ips": 512,
        "katana_limit": 600,
        "katana_depth": 4,
        "content": 15,
        "waf": 80,
        "subfinder_all": True,
        "subfinder_max_time": 10,
        "amass_timeout": 600,
        "gau": True,
        "wayback": True,
        "js_limit": 200,
        "js_scan": 200,
        "secret_urls": 600,
        "info_hosts": 100,
        "lowhang_live": 200,
        "probe_rate": 3,
        "puredns_brute": 20000,
        "gitleaks": True,
        "uro": True,
        "asnmap": True,
        "xss_limit": 150,
    },
}

# Tools the pipeline knows how to use (chromium is resolved through aliases).
TOOL_ROLES = {
    "subfinder": "passive subdomain enumeration",
    "amass": "passive OSINT enumeration",
    "httpx": "HTTP probing and fingerprinting",
    "katana": "web crawling",
    "gau": "archive URL harvesting",
    "waybackurls": "Wayback URL harvesting",
    "nmap": "port scanning (connect scan, no root needed)",
    "ffuf": "content discovery",
    "wafw00f": "WAF detection",
    "chromium": "headless screenshots",
    "nuclei": "template vuln scan (optional)",
    "puredns": "fast DNS resolution & wildcard filtering",
    "gitleaks": "secret detection (entropy + regex)",
    "uro": "URL deduplication & decluttering",
    "asnmap": "ASN-based network range mapping",
    "dalfox": "XSS scanning via parameter extraction",
    "trufflehog": "deep secret detection with verification (filesystem mode)",
    "mantra": "fast JS secret scanner (regex + entropy)",
}

BUILTIN_SUBDOMAINS = """
www mail ftp webmail smtp ns1 ns2 api dev test staging stage uat qa beta prod
app apps admin administrator portal vpn remote git gitlab github jenkins
grafana kibana prometheus monitor monitoring status stats docs wiki support
help helpdesk crm erp shop store pay payment secure sso auth login oauth
cdn static assets media img images files download upload db mysql postgres
redis mongo elastic search proxy gateway internal intranet extranet backup
old new demo sandbox lab cloud k8s docker registry nexus sonar jira
confluence analytics dashboard console manage my account accounts billing
invoice blog news forum community events training partner partners edge
""".split()

MUTATION_WORDS = """
dev test staging stage uat qa beta prod production admin internal old new
backup secure vpn api app portal web mail cdn static assets git jenkins
monitor status docs support shop store pay mysql db redis proxy gateway
demo sandbox lab cloud edge
""".split()

CATEGORIES = [
    ("auth", re.compile(r"(login|signin|sign-in|logout|auth|oauth|saml|sso|password|reset|signup|register|session|jwt)", re.I)),
    ("admin", re.compile(r"(admin|dashboard|manage|manager|console|panel|cpanel|wp-admin|phpmyadmin|controlpanel)", re.I)),
    ("api", re.compile(r"(/api/|/api$|/v[0-9]+/|graphql|swagger|openapi|/rest/|soap|wsdl|jsonrpc)", re.I)),
    ("redirect", re.compile(r"[?&](url|uri|redirect|redirect_uri|return|returnurl|return_url|next|dest|destination|continue|callback|cb|r|u|target|to)=", re.I)),
    ("file", re.compile(r"[?&](file|filename|filepath|path|folder|document|doc|download|dir|include|page|template|load|read|src|source)=", re.I)),
    ("idor", re.compile(r"[?&](id|uid|user|userid|user_id|account|account_id|invoice|order|order_id|profile|pid|num|no|customer|customer_id|tenant)=", re.I)),
    ("injection", re.compile(r"[?&](cmd|exec|command|shell|ping|query|q|search|keyword|name|input|data|payload|filter|sort)=", re.I)),
    ("upload", re.compile(r"(upload|attach|attachment|import|file_upload|uploadfile)", re.I)),
    ("debug", re.compile(r"(debug|phpinfo|actuator|server-status|server_info|trace|\.env|test\.php|info\.php|console)", re.I)),
    ("secrets", re.compile(r"(\.env|\.git/|\.svn/|\.hg/|\.ds_store|id_rsa|\.htpasswd|web\.config|\.aws|credentials|secret|token|apikey|api_key|\.pem|\.key|\.p12|\.pfx)", re.I)),
    ("backup", re.compile(r"(\.bak|\.backup|\.old|\.orig|\.save|\.swp|~$|\.zip|\.tar|\.tar\.gz|\.tgz|\.sql|\.dump|\.7z|\.rar|\.gz$)", re.I)),
    ("config", re.compile(r"(\.conf|config\.|configuration|\.ini|\.yml|\.yaml|\.xml|\.log|\.txt$|\.cfg|\.properties)", re.I)),
    ("docs", re.compile(r"(swagger|api-docs|redoc|/docs?/|/doc/|readme|changelog)", re.I)),
]

INTERESTING_EXTS = [
    "js", "json", "php", "asp", "aspx", "jsp", "jspx", "do", "action", "cgi",
    "pl", "py", "rb", "xml", "yml", "yaml", "conf", "config", "ini", "env",
    "bak", "old", "orig", "backup", "sql", "db", "sqlite", "log", "txt",
    "zip", "tar", "gz", "tgz", "7z", "rar", "pem", "key", "p12", "pfx",
    "pdf", "xls", "xlsx", "doc", "docx", "csv", "md", "git",
]

PRIORITY_HOST_RX = re.compile(
    r"(^|[.-])(admin|dev|develop|development|staging|stage|test|testing|uat|qa|"
    r"beta|demo|sandbox|internal|intranet|portal|vpn|remote|git|gitlab|jenkins|"
    r"grafana|kibana|jira|confluence|sso|auth|login|console|dashboard|manage|"
    r"phpmyadmin|old|backup|legacy|mail|webmail|api)([.-]|$)",
    re.I,
)

ANSI_RX = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
HOST_RX = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
IPV4_RX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


# ---------------------------------------------------------------------------
# console / logging
# ---------------------------------------------------------------------------

class Colors:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def cyan(self, t): return self._c("36", t)
    def green(self, t): return self._c("32", t)
    def yellow(self, t): return self._c("33", t)
    def red(self, t): return self._c("31", t)
    def gray(self, t): return self._c("90", t)
    def bold(self, t): return self._c("1", t)


class Log:
    def __init__(self, path: Path, quiet: bool = False, verbose: bool = False, color: Colors | None = None):
        self.path = path
        self.quiet = quiet
        self.verbose = verbose
        self.color = color or Colors(False)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _write(self, msg: str) -> None:
        with self._lock:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            try:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(f"{ts} {ANSI_RX.sub('', msg)}\n")
            except OSError:
                pass
            if not self.quiet:
                print(msg, flush=True)

    def banner(self, msg): self._write(self.color.bold(msg))
    def stage(self, msg): self._write(self.color.cyan(f"\n==> {msg}"))
    def info(self, msg): self._write(f"[*] {msg}")
    def ok(self, msg): self._write(self.color.green(f"[+] {msg}"))
    def warn(self, msg): self._write(self.color.yellow(f"[!] {msg}"))
    def err(self, msg): self._write(self.color.red(f"[-] {msg}"))
    def debug(self, msg):
        if self.verbose:
            self._write(self.color.gray(f"[.] {msg}"))


# ---------------------------------------------------------------------------
# infrastructure
# ---------------------------------------------------------------------------

class Toolchain:
    def __init__(self):
        self.paths: dict[str, str | None] = {}
        for name in TOOL_ROLES:
            self.paths[name] = shutil.which(name)
        if not self.paths.get("chromium"):
            for alias in ("chromium-browser", "google-chrome", "google-chrome-stable"):
                p = shutil.which(alias)
                if p:
                    self.paths["chromium"] = p
                    break

    def has(self, name: str) -> bool:
        return bool(self.paths.get(name))

    def path(self, name: str) -> str | None:
        return self.paths.get(name)


class State:
    def __init__(self, path: Path):
        self.path = path
        self.data = {"version": 1, "stages": {}}
        if path.exists():
            try:
                self.data = json.loads(path.read_text(encoding="utf-8"))
                self.data.setdefault("stages", {})
            except (OSError, ValueError):
                pass

    @staticmethod
    def _key(root: str, stage: str) -> str:
        return f"{root}|{stage}"

    def get(self, root: str, stage: str) -> dict | None:
        return self.data["stages"].get(self._key(root, stage))

    def mark(self, root: str, stage: str, status: str, elapsed: float = 0.0,
             counts: dict | None = None, error: str | None = None) -> None:
        rec = {
            "status": status,
            "elapsed": round(elapsed, 2),
            "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        if counts:
            rec["counts"] = counts
        if error:
            rec["error"] = error[:2000]
        self.data["stages"][self._key(root, stage)] = rec
        self.save()

    def save(self) -> None:
        tmp = self.path.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
            tmp.replace(self.path)
        except OSError:
            pass


class Ctx:
    def __init__(self, root: str, run: Path, opts, tools: Toolchain,
                 log: Log, state: State, profile: dict):
        self.root = root
        self.run = run
        self.opts = opts
        self.tools = tools
        self.log = log
        self.state = state
        self.profile = profile
        self.dir = run / "scopes" / safe_slug(root)
        self.logs = run / "logs"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.logs.mkdir(parents=True, exist_ok=True)

    def p(self, *parts) -> Path:
        return self.dir.joinpath(*parts)


def safe_slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._") or "scope"


def shasum(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8", "replace")).hexdigest()


def now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def human_time(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, sec = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m{sec:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"


def read_text(path: Path, limit: int | None = None) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit) if limit else fh.read()
    except OSError:
        return ""


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    out = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(line)
    except OSError:
        return []
    return out


def write_lines(path: Path, lines) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    seen = set()
    count = 0
    with open(path, "w", encoding="utf-8") as fh:
        for line in lines:
            line = str(line).strip()
            if not line or line in seen:
                continue
            seen.add(line)
            fh.write(line + "\n")
            count += 1
    return count


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def read_jsonl(path: Path) -> list[dict]:
    out = []
    if not path.exists():
        return out
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    out.append(obj)
    except OSError:
        return []
    return out


def count_lines(path: Path) -> int:
    if not path.exists():
        return 0
    try:
        with open(path, "rb") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def kill_tree(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


class RunResult:
    def __init__(self, rc: int, elapsed: float, out: Path | None, err: Path | None):
        self.rc = rc
        self.elapsed = elapsed
        self.out = out
        self.err = err


def run_cmd(ctx: Ctx, label: str, cmd: list, timeout: float,
            out_file: Path | None = None, err_file: Path | None = None,
            stdin_file: Path | None = None) -> RunResult:
    """Run a tool, writing stdout/stderr to files. Never raises on tool error."""
    cmd = [str(part) for part in cmd]
    ctx.log.debug("$ " + " ".join(shlex.quote(part) for part in cmd))

    if out_file:
        out_file.parent.mkdir(parents=True, exist_ok=True)
    err_file = err_file or (ctx.logs / f"{safe_slug(label)}.stderr.log")
    err_file.parent.mkdir(parents=True, exist_ok=True)

    t0 = time.time()
    proc = None
    rc = 1
    devnull_out = None
    try:
        err_handle = open(err_file, "a", encoding="utf-8", errors="replace")
        out_handle = (open(out_file, "w", encoding="utf-8", errors="replace")
                      if out_file else open(os.devnull, "w"))
        if out_file is None:
            devnull_out = out_handle
        in_handle = (open(stdin_file, "r", encoding="utf-8", errors="replace")
                     if stdin_file else open(os.devnull, "r"))
        try:
            proc = subprocess.Popen(
                cmd, stdin=in_handle, stdout=out_handle, stderr=err_handle,
                cwd=str(ctx.run), start_new_session=True,
            )
            try:
                rc = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                ctx.log.warn(f"{label}: timed out after {int(timeout)}s, killing")
                kill_tree(proc)
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
                rc = 124
        finally:
            for handle in (in_handle, out_handle, err_handle):
                try:
                    handle.close()
                except Exception:
                    pass
    except FileNotFoundError:
        ctx.log.err(f"{label}: executable not found")
        rc = 127
    except KeyboardInterrupt:
        if proc is not None:
            kill_tree(proc)
        raise
    except Exception as exc:  # noqa: BLE001 - tool failures must not end the run
        ctx.log.err(f"{label}: {exc}")
        rc = 1

    elapsed = time.time() - t0
    if out_file:
        ctx.log.debug(f"{label}: rc={rc} {human_time(elapsed)} lines={count_lines(out_file)}")
    return RunResult(rc, elapsed, out_file, err_file)


# ---------------------------------------------------------------------------
# scope / dns helpers
# ---------------------------------------------------------------------------

def normalize_targets(raw: list[str]) -> list[str]:
    out: list[str] = []
    seen = set()
    for item in raw:
        for token in re.split(r"[,\s]+", item or ""):
            token = token.strip().strip("'\"").lower()
            if not token or token.startswith("#"):
                continue
            if "://" in token:
                token = urllib.parse.urlsplit(token).hostname or ""
            token = token.split("/")[0].split(":")[0].strip(".")
            token = token.lstrip("*.")
            if not token:
                continue
            try:
                token = token.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                continue
            if not valid_domain(token):
                print(f"[!] ignoring invalid scope: {token}", file=sys.stderr)
                continue
            if token in seen:
                continue
            seen.add(token)
            out.append(token)
    return out


def valid_domain(domain: str) -> bool:
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    labels = domain.split(".")
    if any(not label for label in labels):
        return False
    return all(HOST_RX.match(label) for label in labels)


def in_scope(host: str, root: str) -> bool:
    host = (host or "").lower().strip(".")
    return host == root or host.endswith("." + root)


def clean_host(value: str) -> str:
    value = (value or "").strip().lower().strip(".")
    if value.startswith("*."):
        value = value[2:]
    return value


def resolve_host(host: str, timeout: float = 5.0) -> list[str]:
    """Resolve a hostname. No global socket mutation: getaddrinfo here does
    not accept a timeout argument, so we accept that slow lookups hang their
    thread; resolve_many bounds the whole batch with a real deadline."""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return sorted({info[4][0] for info in infos})
    except Exception:
        return []


def resolve_many(ctx: Ctx, hosts: list[str], workers: int = 100,
                 deadline: float = 900.0) -> dict[str, list[str]]:
    hosts = sorted({h for h in hosts if h})
    if not hosts:
        return {}
    results: dict[str, list[str]] = {}
    workers = max(10, min(workers, 250))
    ctx.log.debug(f"resolving {len(hosts)} names with {workers} workers")
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {pool.submit(resolve_host, host): host for host in hosts}
        try:
            for future in concurrent.futures.as_completed(futures, timeout=deadline):
                host = futures[future]
                try:
                    ips = future.result()
                except Exception:
                    ips = []
                if ips:
                    results[host] = ips
        except concurrent.futures.TimeoutError:
            ctx.log.warn(f"DNS resolution hit the {int(deadline)}s deadline; "
                         f"using partial results ({len(results)}/{len(hosts)})")
    finally:
        # cancel queued work and do NOT block on running lookups: leaving the
        # executor context manager would wait on every in-flight DNS query
        pool.shutdown(wait=False, cancel_futures=True)
    return results


def http_get(url: str, timeout: float = 25.0, max_bytes: int = 8_000_000) -> str:
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Accept": "application/json,text/html,*/*",
        "Accept-Language": "en-US,en;q=0.8",
    })
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
        return resp.read(max_bytes).decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# wordlists
# ---------------------------------------------------------------------------

def load_wordlist(path: Path, limit: int) -> list[str]:
    out: list[str] = []
    seen = set()
    if not path.exists():
        return out
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                value = line.strip().lower()
                if not value or value.startswith("#"):
                    continue
                value = value.lstrip("*.")
                if not value or len(value) > 63:
                    continue
                if any(ch in value for ch in "/ \t\\?&=#%@:;'\""):
                    continue
                if value in seen:
                    continue
                seen.add(value)
                out.append(value)
                if len(out) >= limit:
                    break
    except OSError:
        return []
    return out


def pick_subdomain_wordlist(limit: int, tools_dir: Path) -> Path | None:
    """Largest local list that fits under the limit, else the smallest truncated."""
    wordlists = Path.home() / "wordlists"
    candidates = [
        # canonical location populated by scripts/install_tools.sh
        wordlists / "dns" / "top20000.txt",
        wordlists / "dns" / "top5000.txt",
        wordlists / "seclists" / "Discovery" / "DNS" / "subdomains-top1million-20000.txt",
        wordlists / "seclists" / "Discovery" / "DNS" / "subdomains-top1million-5000.txt",
        tools_dir / "Sn1per" / "wordlists" / "domains-default.txt",
        tools_dir / "Sn1per" / "wordlists" / "domains-quick.txt",
        Path("/usr/share/amass/wordlists/subdomains-top1mil-5000.txt"),
        Path("/usr/share/amass/wordlists/subdomains-top1mil-20000.txt"),
        Path("/usr/share/amass/wordlists/subdomains-top1mil-110000.txt"),
        Path("/usr/share/amass/wordlists/subdomains.lst"),
        Path("/usr/share/wordlists/dnsmap.txt"),
    ]
    existing = [p for p in candidates if p.exists()]
    if not existing:
        return None
    fitting = [(count_lines(p), p) for p in existing if count_lines(p) <= limit]
    if fitting:
        return max(fitting, key=lambda item: item[0])[1]
    return min(((count_lines(p), p) for p in existing), key=lambda item: item[0])[1]


def load_web_wordlist(tools_dir: Path, limit: int = 12000) -> tuple[list[str], Path | None]:
    wordlists = Path.home() / "wordlists"
    candidates = [
        wordlists / "web" / "common.txt",
        wordlists / "web" / "raft-small.txt",
        wordlists / "seclists" / "Discovery" / "Web-Content" / "common.txt",
        wordlists / "seclists" / "Discovery" / "Web-Content" / "raft-small-words.txt",
        tools_dir / "Sn1per" / "wordlists" / "web-brute-common.txt",
        Path("/usr/share/wordlists/dirb/common.txt"),
        tools_dir / "Sn1per" / "wordlists" / "web-brute-stealth.txt",
    ]
    out: list[str] = []
    seen = set()
    source = None
    for path in candidates:
        if not path.exists():
            continue
        source = path
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    value = line.strip().lstrip("/")
                    if not value or value.startswith("#"):
                        continue
                    if len(value) > 100:
                        continue
                    if any(ch in value for ch in " \t*?$;@<>\"'\\"):
                        continue
                    if value.startswith(".") and value not in (".env", ".git/config", ".git/HEAD", ".htaccess"):
                        continue
                    if value in seen:
                        continue
                    seen.add(value)
                    out.append(value)
                    if len(out) >= limit:
                        break
        except OSError:
            continue
        if len(out) >= 200:
            break
    return out, source


# ---------------------------------------------------------------------------
# stage helpers
# ---------------------------------------------------------------------------

def fmt_counts(counts: dict | None) -> str:
    if not counts:
        return ""
    return ", ".join(f"{key}={value}" for key, value in counts.items())


def run_stage(ctx: Ctx, stage: str, func, enabled: bool = True,
              reason: str = "", prereq: bool = True) -> None:
    previous = ctx.state.get(ctx.root, stage)
    if previous and previous.get("status") == "done" and not ctx.opts.force:
        ctx.log.info(f"{stage}: already done (use --force to rerun)")
        return
    if not enabled or not prereq:
        ctx.state.mark(ctx.root, stage, "skipped", 0, {"reason": reason or "disabled"})
        ctx.log.info(f"{stage}: skipped ({reason or 'disabled'})")
        return

    ctx.log.stage(stage)
    t0 = time.time()
    try:
        counts = func() or {}
        elapsed = time.time() - t0
        ctx.state.mark(ctx.root, stage, "done", elapsed, counts)
        ctx.log.ok(f"{stage} done in {human_time(elapsed)}  {fmt_counts(counts)}")
    except KeyboardInterrupt:
        ctx.state.mark(ctx.root, stage, "interrupted", time.time() - t0)
        raise
    except Exception as exc:  # noqa: BLE001
        elapsed = time.time() - t0
        ctx.state.mark(ctx.root, stage, "error", elapsed, error=repr(exc))
        ctx.log.err(f"{stage} failed: {exc}")
        ctx.log.debug(traceback.format_exc())


def merge_subdomains(ctx: Ctx) -> list[str]:
    """Merge every subdomains/*.txt source, keep only in-scope names, add root."""
    names = {ctx.root}
    folder = ctx.p("subdomains")
    if folder.exists():
        for path in sorted(folder.glob("*.txt")):
            if path.name == "all.txt":
                continue
            for line in read_lines(path):
                host = clean_host(line)
                if host and in_scope(host, ctx.root) and valid_domain(host):
                    names.add(host)
    ordered = sorted(names)
    write_lines(folder / "all.txt", ordered)
    return ordered


def stage_scope(ctx: Ctx) -> dict:
    write_lines(ctx.p("scope.txt"), [ctx.root])
    return {"root": ctx.root}


# ---------------------------------------------------------------------------
# passive subdomain enumeration
# ---------------------------------------------------------------------------

def parse_crtsh(body: str, root: str) -> set[str]:
    names = set()
    try:
        data = json.loads(body)
    except ValueError:
        return names
    if not isinstance(data, list):
        return names
    for row in data:
        if not isinstance(row, dict):
            continue
        for name in str(row.get("name_value", "")).split("\n"):
            names.add(name.strip().lower())
        common = row.get("common_name")
        if common:
            names.add(str(common).strip().lower())
    return names


def parse_hackertarget(body: str, root: str) -> set[str]:
    names = set()
    for line in body.splitlines():
        line = line.strip()
        if not line or "error" in line.lower()[:20]:
            continue
        names.add(line.split(",")[0].strip().lower())
    return names


def parse_otx(body: str, root: str) -> set[str]:
    names = set()
    try:
        data = json.loads(body)
    except ValueError:
        return names
    for row in data.get("passive_dns", []) if isinstance(data, dict) else []:
        if isinstance(row, dict) and row.get("hostname"):
            names.add(str(row["hostname"]).strip().lower())
    return names


def parse_rapiddns(body: str, root: str) -> set[str]:
    pattern = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\." + re.escape(root), re.I)
    return {match.group(0).lower() for match in pattern.finditer(body)}


def parse_anubis(body: str, root: str) -> set[str]:
    try:
        data = json.loads(body)
    except ValueError:
        return set()
    if not isinstance(data, list):
        return set()
    return {str(item).strip().lower() for item in data}


HTTP_SOURCES = [
    ("crtsh", "https://crt.sh/?q={q}&output=json", parse_crtsh),
    ("hackertarget", "https://api.hackertarget.com/hostsearch/?q={q}", parse_hackertarget),
    ("otx", "https://otx.alienvault.com/api/v1/indicators/domain/{q}/passive_dns", parse_otx),
    ("rapiddns", "https://rapiddns.io/subdomain/{q}?full=1", parse_rapiddns),
    ("anubis", "https://jldc.me/anubis/subdomains/{q}", parse_anubis),
]


def stage_passive(ctx: Ctx) -> dict:
    ctx.p("subdomains").mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}

    if ctx.tools.has("subfinder"):
        out = ctx.p("subdomains", "subfinder.txt")
        cmd = [ctx.tools.path("subfinder"), "-d", ctx.root, "-silent",
               "-timeout", str(ctx.opts.timeout),
               "-max-time", str(ctx.profile.get("subfinder_max_time", 5)),
               "-o", str(out)]
        if ctx.profile.get("subfinder_all"):
            cmd.append("-all")
        result = run_cmd(ctx, f"subfinder_{ctx.root}", cmd,
                         timeout=max(90, ctx.profile.get("subfinder_max_time", 5) * 60 + 60))
        if result.rc == 124 and count_lines(out) == 0:
            ctx.log.warn("subfinder produced no output before timeout")
        counts["subfinder"] = count_lines(out)
    else:
        ctx.log.warn("subfinder not found; skipping source")

    if ctx.profile.get("amass") and ctx.tools.has("amass"):
        out = ctx.p("subdomains", "amass.txt")
        cmd = [ctx.tools.path("amass"), "enum", "-passive", "-d", ctx.root,
               "-silent", "-timeout", str(ctx.opts.timeout), "-o", str(out)]
        budget = ctx.profile.get("amass_timeout", 300)
        result = run_cmd(ctx, f"amass_{ctx.root}", cmd, timeout=budget)
        if result.rc == 124:
            ctx.log.warn(f"amass hit the {budget}s budget; keeping partial results")
        counts["amass"] = count_lines(out)
    elif ctx.profile.get("amass"):
        ctx.log.warn("amass not found; skipping source")

    def fetch(source):
        name, template, parser = source
        url = template.format(q=urllib.parse.quote(ctx.root, safe=""))
        try:
            body = http_get(url, timeout=25)
            found = parser(body, ctx.root)
        except Exception as exc:  # noqa: BLE001 - source failures are normal
            ctx.log.debug(f"{name}: {exc}")
            found = set()
        clean = {clean_host(n) for n in found}
        clean = {n for n in clean if n and in_scope(n, ctx.root) and valid_domain(n)}
        write_lines(ctx.p("subdomains", f"{name}.txt"), sorted(clean))
        ctx.log.debug(f"{name}: {len(clean)} names")
        return name, len(clean)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for name, found in pool.map(fetch, HTTP_SOURCES):
            counts[name] = found

    names = merge_subdomains(ctx)
    counts["total"] = len(names)
    return counts


# ---------------------------------------------------------------------------
# brute force / permutations
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# puredns - fast DNS resolution & wildcard filtering
# ---------------------------------------------------------------------------

def stage_puredns(ctx: Ctx) -> dict:
    """Run puredns for fast DNS resolution and wildcard filtering."""
    puredns_limit = int(ctx.profile.get("puredns_brute") or 0)
    if puredns_limit <= 0 or not ctx.tools.has("puredns"):
        return {"resolved": 0, "found": 0}

    ctx.log.info("running puredns for fast DNS resolution")

    # Collect all subdomains discovered so far
    passive_names = merge_subdomains(ctx)
    if not passive_names:
        return {"resolved": 0, "found": 0}

    # Use puredns to resolve and filter wildcards
    subdomains_file = ctx.p("subdomains", "passive_input.txt")
    write_lines(subdomains_file, sorted(passive_names))

    resolved_file = ctx.p("dns", "puredns_resolved.txt")
    wildcard_file = ctx.p("dns", "puredns_wildcard.txt")

    cmd = [
        ctx.tools.path("puredns"), "resolve", str(subdomains_file),
        "-r", "8.8.8.8,1.1.1.1",
        "-w", str(wildcard_file),
        "--write", str(resolved_file),
        "--rate-limit", str(ctx.opts.rate_limit * 1000),  # puredns uses ms
    ]
    result = run_cmd(ctx, "puredns_resolve", cmd, timeout=600)

    resolved = read_lines(resolved_file) if resolved_file.exists() else []
    write_lines(ctx.p("subdomains", "puredns.txt"), sorted(resolved))

    # Also run puredns bruteforce if wordlist available
    wordlist = pick_subdomain_wordlist(puredns_limit, Path(ctx.opts.tools_dir))
    if wordlist:
        brute_out = ctx.p("subdomains", "puredns_brute.txt")
        cmd_brute = [
            ctx.tools.path("puredns"), "bruteforce", wordlist, ctx.root,
            "-r", "8.8.8.8,1.1.1.1",
            "--write", str(brute_out),
            "--rate-limit", str(ctx.opts.rate_limit * 1000),
        ]
        run_cmd(ctx, "puredns_bruteforce", cmd_brute, timeout=600)
        brute_resolved = read_lines(brute_out) if brute_out.exists() else []
        write_lines(ctx.p("subdomains", "puredns_brute.txt"), sorted(brute_resolved))
        resolved.extend(brute_resolved)

    # Merge all resolved names
    all_resolved = sorted(set(resolved))
    write_lines(ctx.p("subdomains", "puredns_all.txt"), all_resolved)

    # Update the master list
    merge_subdomains(ctx)

    return {"resolved": len(all_resolved)}


def stage_brute(ctx: Ctx) -> dict:
    limit = int(ctx.profile.get("brute") or 0)
    if limit <= 0:
        return {"tried": 0, "found": 0}

    wordlist = pick_subdomain_wordlist(limit, Path(ctx.opts.tools_dir))
    labels = load_wordlist(wordlist, limit) if wordlist else []
    if not labels:
        labels = BUILTIN_SUBDOMAINS[:limit]
        wordlist = None
    ctx.log.info(f"brute wordlist: {wordlist or 'builtin'} ({len(labels)} labels)")

    candidates = {f"{label}.{ctx.root}" for label in labels}
    hits = resolve_many(ctx, list(candidates), workers=max(50, ctx.opts.threads * 4), deadline=900)
    write_lines(ctx.p("subdomains", "brute.txt"), sorted(hits))
    ctx.log.info(f"brute force: {len(hits)}/{len(candidates)} resolved")
    counts = {"tried": len(candidates), "found": len(hits)}

    if ctx.profile.get("permutations"):
        seeds = set()
        all_names = read_lines(ctx.p("subdomains", "all.txt"))
        for host in all_names:
            if host == ctx.root:
                continue
            prefix = host[: -(len(ctx.root) + 1)]
            if prefix:
                seeds.add(prefix)
        seeds = sorted(seeds)[:300]
        candidates = set()
        for seed in seeds:
            for word in MUTATION_WORDS:
                candidates.add(f"{seed}-{word}.{ctx.root}")
                candidates.add(f"{word}-{seed}.{ctx.root}")
            for word in MUTATION_WORDS[:12]:
                candidates.add(f"{seed}{word}.{ctx.root}")
        candidates = {c for c in candidates if len(c.split(".")[0]) <= 63}
        candidates = set(sorted(candidates)[:12000])
        ctx.log.info(f"permutation candidates: {len(candidates)}")
        perm_hits = resolve_many(ctx, list(candidates), workers=max(50, ctx.opts.threads * 4), deadline=900)
        write_lines(ctx.p("subdomains", "permutations.txt"), sorted(perm_hits))
        counts["permutations"] = len(perm_hits)
        merge_subdomains(ctx)

    return counts


# ---------------------------------------------------------------------------
# DNS resolution + wildcard handling
# ---------------------------------------------------------------------------

def stage_resolve(ctx: Ctx) -> dict:
    names = merge_subdomains(ctx)
    ctx.log.info(f"resolving {len(names)} candidate names")

    wildcard_ips: set[str] = set()
    wildcard_details = []
    alphabet = string.ascii_lowercase + string.digits
    for _ in range(3):
        probe = "wc-" + "".join(random.choice(alphabet) for _ in range(10)) + "." + ctx.root
        ips = resolve_host(probe, timeout=ctx.opts.timeout)
        if ips:
            wildcard_ips.update(ips)
            wildcard_details.append((probe, ips))
    if wildcard_ips:
        ctx.log.warn(f"wildcard DNS detected for {ctx.root}: {', '.join(sorted(wildcard_ips))}")
        write_lines(ctx.p("dns", "wildcard.txt"),
                    [f"{ctx.root}\t{','.join(sorted(wildcard_ips))}"])
    else:
        write_lines(ctx.p("dns", "wildcard.txt"), [])

    resolved_raw = resolve_many(ctx, names, workers=max(50, ctx.opts.threads * 3), deadline=900)

    brute_hosts = set(read_lines(ctx.p("subdomains", "brute.txt")))
    brute_hosts |= set(read_lines(ctx.p("subdomains", "permutations.txt")))

    resolved: dict[str, list[str]] = {}
    wildcard_excluded: list[str] = []
    wildcard_flagged: list[str] = []
    for host, ips in resolved_raw.items():
        only_wildcard = bool(wildcard_ips) and all(ip in wildcard_ips for ip in ips)
        if only_wildcard and host in brute_hosts and host != ctx.root:
            wildcard_excluded.append(host)
            continue
        resolved[host] = ips
        if only_wildcard:
            wildcard_flagged.append(host)

    write_json(ctx.p("dns", "resolved.json"), resolved)
    write_lines(ctx.p("dns", "resolved.txt"), sorted(resolved))
    write_lines(ctx.p("dns", "unresolved.txt"), sorted(set(names) - set(resolved_raw)))
    write_lines(ctx.p("dns", "wildcard_hosts.txt"), sorted(wildcard_flagged))
    write_lines(ctx.p("dns", "wildcard_excluded.txt"), sorted(wildcard_excluded))

    all_ips = sorted({ip for ips in resolved.values() for ip in ips})
    write_lines(ctx.p("dns", "ips.txt"), all_ips)

    return {
        "names": len(names),
        "resolved": len(resolved),
        "wildcard_ips": len(wildcard_ips),
        "wildcard_filtered": len(wildcard_excluded),
        "unique_ips": len(all_ips),
    }


# ---------------------------------------------------------------------------
# HTTP probing
# ---------------------------------------------------------------------------

def fallback_probe(host: str, timeout: float) -> dict | None:
    """Minimal urllib probe used when httpx is unavailable."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            try:
                resp = urllib.request.urlopen(req, timeout=timeout, context=context)
            except urllib.error.HTTPError as exc:
                resp = exc
            with resp:
                status = getattr(resp, "status", None) or resp.getcode()
                headers = resp.headers
                body = b""
                if status < 400:
                    try:
                        body = resp.read(200_000)
                    except Exception:
                        body = b""
                text = body.decode("utf-8", "replace")
                title = ""
                match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
                if match:
                    title = re.sub(r"\s+", " ", match.group(1)).strip()[:200]
                final = resp.geturl() if hasattr(resp, "geturl") else url
                return {
                    "url": final,
                    "input": host,
                    "host": host,
                    "scheme": scheme,
                    "status_code": status,
                    "title": title,
                    "tech": [],
                    "webserver": headers.get("Server", ""),
                    "content_length": headers.get("Content-Length", ""),
                    "cdn_name": "",
                    "cname": "",
                    "location": headers.get("Location", ""),
                    "host_ip": "",
                }
        except Exception:
            continue
    return None


def stage_http(ctx: Ctx) -> dict:
    resolved_file = ctx.p("dns", "resolved.txt")
    hosts = read_lines(resolved_file) if resolved_file.exists() else read_lines(ctx.p("subdomains", "all.txt"))
    if not hosts:
        return {"hosts": 0, "live": 0}

    input_file = ctx.p("http", "input.txt")
    write_lines(input_file, hosts)

    jsonl = ctx.p("http", "httpx.jsonl")
    records: list[dict] = []

    if ctx.tools.has("httpx"):
        cmd = [
            ctx.tools.path("httpx"), "-l", str(input_file), "-silent", "-json",
            "-o", str(jsonl), "-threads", str(ctx.opts.threads),
            "-rate-limit", str(ctx.opts.rate_limit), "-timeout", str(ctx.opts.timeout),
            "-retries", "1", "-title", "-status-code", "-content-length",
            "-tech-detect", "-web-server", "-cdn", "-cname", "-jarm",
            "-favicon", "-tls-grab", "-location", "-follow-redirects", "-no-color",
        ]
        result = run_cmd(ctx, f"httpx_{ctx.root}", cmd, timeout=1800)
        records = read_jsonl(jsonl)
        if result.rc not in (0, 124) or not records:
            ctx.log.debug(f"httpx rc={result.rc}, records={len(records)}")
    else:
        ctx.log.warn("httpx not found; using minimal urllib probe")

    if not records:
        ctx.log.info(f"fallback probing {min(len(hosts), 3000)} hosts")
        targets = hosts[:3000]
        fallback_file = ctx.p("http", "fallback.jsonl")
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(20, ctx.opts.threads)) as pool:
            futures = {pool.submit(fallback_probe, host, ctx.opts.timeout): host for host in targets}
            for future in concurrent.futures.as_completed(futures):
                try:
                    record = future.result()
                except Exception:
                    record = None
                if record:
                    records.append(record)
        with open(fallback_file, "w", encoding="utf-8") as fh:
            for record in records:
                fh.write(json.dumps(record) + "\n")

    urls = sorted({str(rec.get("url", "")).strip() for rec in records if rec.get("url")})
    write_lines(ctx.p("http", "live.txt"), urls)
    live_hosts = sorted({(urllib.parse.urlsplit(url).hostname or "") for url in urls} - {""})
    write_lines(ctx.p("http", "hosts.txt"), live_hosts)

    return {"hosts": len(hosts), "live": len(urls)}


# ---------------------------------------------------------------------------
# screenshots
# ---------------------------------------------------------------------------

def stage_screenshots(ctx: Ctx) -> dict:
    limit = int(ctx.profile.get("screenshots") or 0)
    if limit <= 0 or not ctx.tools.has("chromium"):
        return {"captured": 0}

    live = read_lines(ctx.p("http", "live.txt"))
    targets: dict[str, str] = {}
    for url in live:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if not host:
            continue
        if host not in targets or (url.startswith("https://") and not targets[host].startswith("https://")):
            targets[host] = url
    items = sorted(targets.items())[:limit]
    if not items:
        return {"captured": 0}

    shots = ctx.p("http", "screenshots")
    shots.mkdir(parents=True, exist_ok=True)
    chromium = ctx.tools.path("chromium")
    index = shots / "index.tsv"
    lock = threading.Lock()
    results: list[tuple[str, str, int]] = []

    def capture(item):
        host, url = item
        name = shasum(url)[:16] + ".png"
        path = shots / name
        if path.exists():
            path.unlink()
        cmd = [
            chromium, "--headless", "--no-sandbox", "--disable-gpu",
            "--hide-scrollbars", "--disable-dev-shm-usage", "--mute-audio",
            "--window-size=1440,900", "--virtual-time-budget=12000",
            f"--screenshot={path}", url,
        ]
        run_cmd(ctx, f"shot_{safe_slug(host)}", cmd, timeout=35,
                out_file=ctx.logs / f"shot_{safe_slug(host)}.log",
                err_file=ctx.logs / f"shot_{safe_slug(host)}.err.log")
        ok = path.exists() and path.stat().st_size > 0
        with lock:
            results.append((url, str(path), 1 if ok else 0))

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(capture, items))

    results.sort()
    with open(index, "w", encoding="utf-8") as fh:
        fh.write("url\tpath\tok\n")
        for url, path, ok in results:
            fh.write(f"{url}\t{path}\t{ok}\n")
    captured = sum(1 for _, _, ok in results if ok)
    return {"captured": captured, "attempted": len(results)}


# ---------------------------------------------------------------------------
# port scanning
# ---------------------------------------------------------------------------

def parse_gnmap(gnmap: Path) -> dict[str, list[dict]]:
    data: dict[str, list[dict]] = {}
    for line in read_lines(gnmap):
        if not line.startswith("Host:"):
            continue
        match = re.match(r"Host:\s+(\S+)\s+\(([^)]*)\)", line)
        if not match:
            continue
        ip = match.group(1)
        if "Ports: " not in line:
            continue
        ports_part = line.split("Ports: ", 1)[1].split("\t")[0]
        entries = []
        for chunk in ports_part.split(","):
            fields = chunk.strip().split("/")
            if len(fields) < 5:
                continue
            if fields[1] != "open":
                continue
            entries.append({
                "port": int(fields[0]) if fields[0].isdigit() else fields[0],
                "proto": fields[2],
                "service": fields[4] or "unknown",
            })
        if entries:
            data.setdefault(ip, []).extend(entries)
    return data


def stage_ports(ctx: Ctx) -> dict:
    top = int(ctx.profile.get("port_top") or 0)
    if top <= 0:
        return {"open": 0}

    ip_map = read_json(ctx.p("dns", "resolved.json"), {})
    ips: list[str] = sorted({ip for values in ip_map.values() for ip in values})
    use_hosts = False
    targets = ips
    if not targets:
        targets = read_lines(ctx.p("dns", "resolved.txt"))
        use_hosts = True
    if not targets:
        return {"open": 0}

    cap = int(ctx.profile.get("ports_max_ips") or 0) or len(targets)
    if len(targets) > cap:
        ctx.log.warn(f"port scan capped at {cap} targets (of {len(targets)})")
        targets = targets[:cap]

    target_file = ctx.p("ports", "targets.txt")
    write_lines(target_file, targets)
    gnmap = ctx.p("ports", "nmap.gnmap")

    scan_type = "-sS" if hasattr(os, "geteuid") and os.geteuid() == 0 else "-sT"
    cmd = [ctx.tools.path("nmap"), scan_type, "-Pn", "-T4", "--top-ports", str(top),
           "--open", "--max-retries", "1", "--host-timeout", "90s",
           "-oG", str(gnmap), "-iL", str(target_file)]
    if not use_hosts:
        cmd.insert(2, "-n")
    budget = min(2400, 240 + len(targets) * 6)
    ctx.log.info(f"nmap {scan_type} top {top} ports on {len(targets)} targets (budget {int(budget)}s)")
    run_cmd(ctx, f"nmap_{ctx.root}", cmd, timeout=budget)

    parsed = parse_gnmap(gnmap)
    reverse: dict[str, list[str]] = defaultdict(list)
    for host, values in ip_map.items():
        for ip in values:
            reverse[ip].append(host)

    findings = []
    for ip, entries in sorted(parsed.items()):
        findings.append({
            "ip": ip,
            "hosts": sorted(reverse.get(ip, [])),
            "ports": sorted(entries, key=lambda item: int(item["port"]) if str(item["port"]).isdigit() else 0),
        })
    write_json(ctx.p("ports", "open_ports.json"), findings)
    lines = []
    for item in findings:
        for entry in item["ports"]:
            hosts = ",".join(item["hosts"]) or "-"
            lines.append(f"{item['ip']}\t{entry['port']}/{entry['proto']}\t{entry['service']}\t{hosts}")
    write_lines(ctx.p("ports", "open_ports.txt"), lines)

    total = sum(len(item["ports"]) for item in findings)
    return {"targets": len(targets), "hosts_with_ports": len(findings), "open": total}


# ---------------------------------------------------------------------------
# URL collection
# ---------------------------------------------------------------------------

def filter_urls(urls, root: str) -> list[str]:
    out = set()
    for url in urls:
        url = url.strip()
        if not url.lower().startswith(("http://", "https://")):
            continue
        try:
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
        except ValueError:
            continue
        if host and in_scope(host, root):
            out.add(url)
    return sorted(out)


def stage_urls(ctx: Ctx) -> dict:
    counts: dict[str, int] = {}
    root = ctx.root
    urls_dir = ctx.p("urls")
    urls_dir.mkdir(parents=True, exist_ok=True)

    if ctx.profile.get("gau") and ctx.tools.has("gau"):
        out = urls_dir / "gau.txt"
        cmd = [ctx.tools.path("gau"), "--subs", "--threads", "5",
               "--timeout", str(max(20, ctx.opts.timeout * 2)), "--o", str(out), root]
        result = run_cmd(ctx, f"gau_{root}", cmd, timeout=300)
        counts["gau"] = count_lines(out)
        if result.rc == 124:
            ctx.log.warn("gau timed out; keeping partial output")
    elif ctx.profile.get("gau"):
        ctx.log.warn("gau not found; skipping")

    if ctx.profile.get("wayback") and ctx.tools.has("waybackurls"):
        out = urls_dir / "wayback.txt"
        stdin_file = urls_dir / "wayback.input.txt"
        write_lines(stdin_file, [root])
        result = run_cmd(ctx, f"wayback_{root}",
                         [ctx.tools.path("waybackurls")], timeout=300,
                         out_file=out, stdin_file=stdin_file)
        counts["wayback"] = count_lines(out)
        if result.rc == 124:
            ctx.log.warn("waybackurls timed out; keeping partial output")
    elif ctx.profile.get("wayback"):
        ctx.log.warn("waybackurls not found; skipping")

    live = read_lines(ctx.p("http", "live.txt"))
    if ctx.tools.has("katana") and live:
        limit = int(ctx.profile.get("katana_limit") or 0)
        targets = live[:limit] if limit > 0 else live
        input_file = urls_dir / "katana.input.txt"
        write_lines(input_file, targets)
        out = urls_dir / "katana.txt"
        # -fs expects a field scope (rdn|fqdn|dn), NOT a regex. Keep the crawl
        # scoped to the registered domain name (rdn) so it does not wander.
        cmd = [ctx.tools.path("katana"), "-list", str(input_file), "-silent",
               "-o", str(out), "-d", str(ctx.profile.get("katana_depth", 3)),
               "-jc", "-kf", "all", "-fs", "rdn",
               "-c", "15", "-p", "8", "-rl", str(ctx.opts.rate_limit),
               "-timeout", str(ctx.opts.timeout)]
        result = run_cmd(ctx, f"katana_{root}", cmd, timeout=1200)
        counts["katana"] = count_lines(out)
        if result.rc == 124:
            ctx.log.warn("katana timed out; keeping partial output")
    elif not ctx.tools.has("katana"):
        ctx.log.warn("katana not found; skipping crawl")

    candidates = []
    for name in ("gau.txt", "wayback.txt", "katana.txt"):
        candidates.extend(read_lines(urls_dir / name))
    candidates.extend(live)
    merged = filter_urls(candidates, root)
    counts["total"] = write_lines(urls_dir / "all.txt", merged)
    return counts


def stage_uro(ctx: Ctx) -> dict:
    """Deduplicate and declutter URL lists using uro."""
    if not ctx.profile.get("uro") or not ctx.tools.has("uro"):
        return {"deduplicated": 0}

    all_file = ctx.p("urls", "all.txt")
    urls = read_lines(all_file)
    if not urls:
        return {"deduplicated": 0}

    input_file = ctx.p("urls", "all_raw.txt")
    write_lines(input_file, urls)

    out_file = ctx.p("urls", "all.txt")
    cmd = [ctx.tools.path("uro"), str(input_file), "-o", str(out_file)]
    run_cmd(ctx, "uro_dedupe", cmd, timeout=300)

    deduped = read_lines(out_file)
    removed = len(urls) - len(deduped)
    ctx.log.info(f"uro: removed {removed} duplicate/cluttered URLs, {len(deduped)} remaining")

    return {"deduplicated": removed, "remaining": len(deduped)}


# ---------------------------------------------------------------------------
# URL analysis
# ---------------------------------------------------------------------------

def url_extension(url: str) -> str:
    try:
        path = urllib.parse.urlsplit(url).path.lower()
    except ValueError:
        return ""
    path = path.rstrip("/")
    if not path:
        return ""
    name = path.rsplit("/", 1)[-1]
    if name.startswith(".") and name.count(".") == 1:
        return name.lstrip(".")
    if "." not in name:
        return ""
    ext = name.rsplit(".", 1)[-1]
    return ext if 1 <= len(ext) <= 8 and ext.isalnum() else ""


def stage_analyze(ctx: Ctx) -> dict:
    urls = read_lines(ctx.p("urls", "all.txt"))
    urls_dir = ctx.p("urls")
    cat_dir = urls_dir / "categories"
    cat_dir.mkdir(parents=True, exist_ok=True)

    categorized: dict[str, set[str]] = defaultdict(set)
    extensions: dict[str, set[str]] = defaultdict(set)
    param_names: Counter = Counter()
    param_urls: set[str] = set()

    for url in urls:
        for name, pattern in CATEGORIES:
            if pattern.search(url):
                categorized[name].add(url)
        ext = url_extension(url)
        if ext:
            extensions[ext].add(url)
        try:
            query = urllib.parse.urlsplit(url).query
        except ValueError:
            query = ""
        if query:
            param_urls.add(url)
            for key in urllib.parse.parse_qs(query, keep_blank_values=True):
                if key:
                    param_names[key] += 1

    for name, bucket in categorized.items():
        write_lines(cat_dir / f"{name}.txt", sorted(bucket))
    for ext in INTERESTING_EXTS:
        if extensions.get(ext):
            write_lines(urls_dir / "by_ext" / f"{ext}.txt", sorted(extensions[ext]))

    write_lines(urls_dir / "params.txt", sorted(param_urls))
    write_lines(urls_dir / "param_names.txt",
                [f"{count}\t{name}" for name, count in param_names.most_common()])

    tagged = []
    for name, bucket in sorted(categorized.items()):
        for url in sorted(bucket):
            tagged.append(f"[{name}] {url}")
    write_lines(urls_dir / "interesting.txt", tagged)

    stats = {
        "total": len(urls),
        "with_params": len(param_urls),
        "categories": {name: len(bucket) for name, bucket in sorted(categorized.items())},
        "extensions": {ext: len(bucket) for ext, bucket in sorted(extensions.items())},
        "top_params": param_names.most_common(30),
    }
    write_json(urls_dir / "stats.json", stats)

    interesting = len({url for bucket in categorized.values() for url in bucket})
    return {"urls": len(urls), "interesting": interesting, "params": len(param_urls)}


# ---------------------------------------------------------------------------
# content discovery / waf / nuclei
# ---------------------------------------------------------------------------

def stage_content(ctx: Ctx) -> dict:
    limit = int(ctx.profile.get("content") or 0)
    if limit <= 0 or not ctx.tools.has("ffuf"):
        return {"hits": 0}

    live = read_lines(ctx.p("http", "live.txt"))
    targets: dict[str, str] = {}
    for url in live:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if not host:
            continue
        if host not in targets or (url.startswith("https://") and not targets[host].startswith("https://")):
            targets[host] = url
    selected = sorted(targets.values())[:limit]
    if not selected:
        return {"hits": 0}

    wordlist, source = load_web_wordlist(Path(ctx.opts.tools_dir))
    if not wordlist:
        ctx.log.warn("no local content wordlist found")
        return {"hits": 0}
    ctx.log.info(f"content wordlist: {source} ({len(wordlist)} entries) on {len(selected)} hosts")
    wl_file = ctx.p("content", "wordlist.txt")
    write_lines(wl_file, wordlist)

    out_dir = ctx.p("content")
    findings: list[tuple] = []
    lock = threading.Lock()

    def scan(base_url):
        base = base_url.rstrip("/")
        out = out_dir / (shasum(base)[:12] + ".json")
        cmd = [
            ctx.tools.path("ffuf"), "-u", base + "/FUZZ", "-w", str(wl_file),
            "-mc", "200,204,301,302,307,401,403,405,500", "-ac", "-t", "40",
            "-rate", str(ctx.opts.rate_limit), "-timeout", str(ctx.opts.timeout),
            "-s", "-of", "json", "-o", str(out),
        ]
        run_cmd(ctx, f"ffuf_{safe_slug(base)}", cmd, timeout=360,
                out_file=ctx.logs / f"ffuf_{safe_slug(base)}.out")
        data = read_json(out, {})
        local = []
        for row in data.get("results", []) if isinstance(data, dict) else []:
            if not isinstance(row, dict):
                continue
            local.append((row.get("status"), row.get("length"), row.get("url")))
        with lock:
            findings.extend(local)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(scan, selected))

    findings.sort(key=lambda item: (str(item[0]), str(item[2])))
    write_lines(ctx.p("content", "findings.txt"),
                [f"{status}\t{length}\t{url}" for status, length, url in findings])
    return {"hits": len(findings), "hosts": len(selected)}


def stage_waf(ctx: Ctx) -> dict:
    limit = int(ctx.profile.get("waf") or 0)
    if limit <= 0 or not ctx.tools.has("wafw00f"):
        return {"detected": 0}

    live = read_lines(ctx.p("http", "live.txt"))
    seen = {}
    for url in live:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if host and host not in seen:
            seen[host] = url
    targets = sorted(seen.items())[:limit]
    if not targets:
        return {"detected": 0}

    waf_dir = ctx.p("waf")
    raw_dir = waf_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    results: list[tuple[str, str]] = []
    lock = threading.Lock()

    def check(item):
        host, url = item
        raw = raw_dir / (safe_slug(host) + ".txt")
        run_cmd(ctx, f"wafw00f_{safe_slug(host)}",
                [ctx.tools.path("wafw00f"), "-a", url], timeout=60, out_file=raw)
        text = ANSI_RX.sub("", read_text(raw))
        found = []
        for line in text.splitlines():
            if "is behind" not in line.lower():
                continue
            match = re.search(r"is behind\s+(.+?)(?:\s+WAF)?\.?\s*$", line, re.I)
            if match:
                name = match.group(1).strip().strip("'\"")
                if name:
                    found.append(name)
        detected = "; ".join(sorted(set(found)))
        write_lines(waf_dir / "raw" / (safe_slug(host) + ".parsed.txt"), found)
        with lock:
            results.append((host, detected))

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(check, targets))

    results.sort()
    with open(waf_dir / "results.tsv", "w", encoding="utf-8") as fh:
        fh.write("host\twaf\n")
        for host, detected in results:
            fh.write(f"{host}\t{detected}\n")
    detected_count = sum(1 for _, detected in results if detected)
    return {"checked": len(results), "detected": detected_count}


def stage_nuclei(ctx: Ctx) -> dict:
    if not ctx.tools.has("nuclei"):
        return {"findings": 0}
    live = read_lines(ctx.p("http", "live.txt"))
    if not live:
        return {"findings": 0}
    live_file = ctx.p("nuclei", "input.txt")
    write_lines(live_file, live)
    out = ctx.p("nuclei", "findings.jsonl")
    cmd = [ctx.tools.path("nuclei"), "-l", str(live_file), "-silent", "-jsonl",
           "-o", str(out), "-severity", "low,medium,high,critical",
           "-c", "25", "-rl", str(ctx.opts.rate_limit), "-timeout", str(ctx.opts.timeout)]
    run_cmd(ctx, f"nuclei_{ctx.root}", cmd, timeout=2400)
    records = read_jsonl(out)
    severities = Counter(str(rec.get("info", {}).get("severity", "unknown")) for rec in records)
    write_json(ctx.p("nuclei", "severity_counts.json"), dict(severities))
    return {"findings": len(records)}


# ---------------------------------------------------------------------------
# polite probing helpers (per-host rate limiting + 429 backoff)
# ---------------------------------------------------------------------------

class HostLimiter:
    """Enforce a minimum interval between requests to the same host.

    Keeps the runner polite so targets (and their WAFs) do not block us.
    """

    def __init__(self, rate_per_host: float = 5.0):
        self.min_interval = 1.0 / max(1.0, rate_per_host)
        self._lock = threading.Lock()
        self._last: dict[str, float] = {}

    def wait(self, host: str) -> None:
        # Compute the wait time under the lock, then sleep OUTSIDE it so
        # threads targeting other hosts stay parallel.
        while True:
            with self._lock:
                gap = time.time() - self._last.get(host, 0.0)
                if gap >= self.min_interval:
                    self._last[host] = time.time()
                    return
                sleep_for = self.min_interval - gap
            time.sleep(sleep_for)


def polite_get(ctx: Ctx, url: str, host: str, limiter: HostLimiter,
               blocked: set[str], timeout: float = 20.0,
               max_bytes: int = 1_000_000, max_tries: int = 3) -> str | None:
    """GET with per-host pacing and exponential backoff on 429.

    A 403 marks the host as blocked for the rest of the stage to avoid
    escalation. Returns the response body, or None.
    """
    if host in blocked:
        return None
    limiter.wait(host)
    for attempt in range(max_tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA,
                                                       "Accept": "text/html,application/json,*/*"})
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
                return resp.read(max_bytes).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                delay = 5 * (2 ** attempt)
                ctx.log.debug(f"throttled (429) on {host}; backing off {delay}s")
                time.sleep(delay)
                limiter.wait(host)
                continue
            if exc.code in (401, 403):
                # hard block: stop hitting this host for the rest of the stage
                blocked.add(host)
                ctx.log.debug(f"{host} responded {exc.code}; blocking host for rest of stage")
                return None
            if exc.code == 404:
                return None
            time.sleep(2)
        except Exception:
            return None
    return None


SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_secret_key", re.compile(r"(?i)aws.{0,20}secret.{0,20}[=:]\"?([a-zA-Z0-9/+=]{40})")),
    ("private_key", re.compile(r"-----BEGIN (RSA|EC|DSA|OPENSSH|PGP)? ?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,255}\b|\b[oa]t_[A-Za-z0-9]{25,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_key", re.compile(r"\b(sk|pk|rk)_(test|live)_[0-9a-zA-Z]{20,55}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("jira_atlassian", re.compile(r"\bATAG[A-Za-z0-9]{24,}\b")),
    ("shopify_token", re.compile(r"\bshpat_[A-Za-z0-9]{32}\b|\bshpca_[A-Za-z0-9]{32}\b")),
    ("basic_auth", re.compile(r"(?i)authorization:\s*basic\s+([A-Za-z0-9+/=]{10,})")),
    ("url_password", re.compile(r"(?i)[?&](password|passwd|pwd|api_key|apikey|secret|token|access_token|auth)=([^&\s]+)")),
    ("connection_string", re.compile(r"(?i)(mongodb(\+srv)?|mysql|postgres(ql)?|amqp|redis)://[^/\s:]+:[^@\s]+@")),
]

INFO_ENDPOINTS = [
    "/.env", "/.env.example", "/.git/config", "/.git/HEAD", "/.svn/entries",
    "/.aws/credentials", "/web.config", "/crossdomain.xml", "/.htaccess", "/.htpasswd",
    "/server-status", "/server-info", "/actuator", "/actuator/env", "/actuator/health",
    "/swagger.json", "/swagger-ui.html", "/openapi.json", "/api-docs", "/graphql",
    "/robots.txt", "/sitemap.xml", "/phpinfo.php", "/info.php", "/test.php",
    "/.DS_Store", "/backup.zip", "/db.sqlite3", "/config.php.bak", "/wp-config.php.bak",
    "/database.yml", "/.npmrc", "/.dockerenv", "/metrics", "/trace", "/console", "/debug",
]

LOWHANG_HIGH_VALUE = ("auth", "admin", "secrets", "idor", "injection", "upload", "debug")


# ---------------------------------------------------------------------------
# javascript analysis
# ---------------------------------------------------------------------------

JS_HOST_RX = re.compile(r"""["'(]\b(?:[a-z0-9][a-z0-9-]*\.)*[a-z0-9][a-z0-9-]*\.[a-z]{2,}[/:"')]?""", re.I)
JS_ENDPOINT_RX = re.compile(r"""["'(](/[A-Za-z0-9_@:%.\-]{3,150}(?:\?[A-Za-z0-9_=&%-]+)?)["')\s]""")


def stage_jsanalysis(ctx: Ctx) -> dict:
    limit = int(ctx.profile.get("js_limit") or 0)
    if limit <= 0:
        return {"js_files": 0, "endpoints": 0, "hostnames": 0}

    js_urls = [u for u in read_lines(ctx.p("urls", "all.txt")) if ".js" in u.split("?")[0].lower()]
    if not js_urls:
        return {"js_files": 0, "endpoints": 0, "hostnames": 0}
    js_urls = js_urls[:limit]

    limiter = HostLimiter(ctx.profile.get("probe_rate", 5))
    blocked: set[str] = set()
    js_dir = ctx.p("js")
    js_dir.mkdir(parents=True, exist_ok=True)

    found_endpoints: set[str] = set()
    found_hosts: set[str] = set()
    index_rows: list[str] = []
    lock = threading.Lock()

    def process(item):
        url, host = item
        body = polite_get(ctx, url, host, limiter, blocked)
        if body is None:
            with lock:
                index_rows.append(f"{url}\tmissing")
            return
        local_ep: set[str] = set()
        local_hst: set[str] = set()
        for match in JS_ENDPOINT_RX.finditer(body):
            value = match.group(1)
            if value.lower().startswith(("/static/", "/assets/", "/img/", "/css/")):
                continue
            local_ep.add(value)
        for match in JS_HOST_RX.finditer(body):
            name = match.group(0).rstrip(',"')
            if name and not name.startswith(("//", "http")) and "." in name:
                local_hst.add(name.lower().rstrip("."))
        with lock:
            found_endpoints.update(local_ep)
            found_hosts.update(local_hst)
            index_rows.append(f"{url}\tok" if body else f"{url}\tempty")

    items = [(u, (urllib.parse.urlsplit(u).hostname or "unknown").lower()) for u in js_urls]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(process, items))

    write_lines(js_dir / "endpoints.txt", sorted(found_endpoints))
    write_lines(js_dir / "hostnames.txt", sorted(found_hosts))
    with open(js_dir / "index.tsv", "w", encoding="utf-8") as fh:
        fh.write("url\tstatus\n")
        fh.write("\n".join(sorted(index_rows)))
    return {"js_files": len(js_urls), "endpoints": len(found_endpoints),
            "hostnames": len(found_hosts)}


# ---------------------------------------------------------------------------
# JS secret scanning (js_scan)
# ---------------------------------------------------------------------------

# Public browser identifiers (analytics, publishable, google web/maps, firebase):
# these show up in shipped JS by design, so they are downgraded to informational
# notes instead of critical alerts (policy can still escalate them).
PUBLIC_ID_PATTERNS = [
    ("public_analytics", re.compile(r"\b(?:G|UA|AW|GTM)-[0-9A-Z]{6,}\b")),
    ("public_key", re.compile(
        r"\bpk_(?:test|live)_[0-9a-zA-Z]{10,}\b|\bAIza[0-9A-Za-z\-_]{35}\b|firebaseConfig\b")),
]

# High-entropy string assignments (SecretFinder-style fallback for custom keys)
ENTROPY_ASSIGN_RX = re.compile(
    r"""(?:["'])([A-Za-z0-9+/=_\-]{24,})(?:["'])""")


def redact(secret: str, keep: int = 4) -> str:
    """Evidence that is safe for logs/reports: prefix/suffix + length only."""
    if len(secret) <= keep * 2:
        return f"(redacted, {len(secret)} chars)"
    return f"{secret[:keep]}...{secret[-keep:]} (redacted, {len(secret)} chars)"


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def normalize_js_urls(raw: list[str]) -> list[str]:
    """Dedupe, keep http(s) only, strip query/fragment for the cache key."""
    out: list[str] = []
    seen: set[str] = set()
    for line in raw:
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            continue
        key = url.split("?", 1)[0].split("#", 1)[0].lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(url)
    return out


def fetch_js(ctx: Ctx, url: str, limiter: HostLimiter, blocked: set[str],
             artifacts: Path, cap_bytes: int, probe_maps: bool,
             queue: list[str], seen_keys: set[str],
             lock: threading.Lock | None = None) -> tuple[str, str]:
    """Fetch one JS URL (and optionally its .map), store under SHA-256.
    Returns (url, status): ok / missing / blocked / error."""
    host = (urllib.parse.urlsplit(url).hostname or "unknown").lower()

    def grab(target_url: str) -> str | None:
        body = polite_get(ctx, target_url, host, limiter, blocked,
                          max_bytes=cap_bytes, max_tries=2)
        if body is None:
            return None
        key = hashlib.sha256(target_url.encode()).hexdigest()
        ext = ".map" if target_url.endswith(".map") else ".js"
        (artifacts / f"{key}{ext}").write_text(body, encoding="utf-8")
        return body

    body = grab(url)
    if body is None:
        return url, ("blocked" if host in blocked else "missing")
    if probe_maps and not url.split("?", 1)[0].endswith(".map"):
        map_url = url + ".map"
        map_key = map_url.split("?", 1)[0].split("#", 1)[0].lower()
        guard = lock or threading.Lock()
        with guard:  # two workers may race on the same .map URL
            if map_key in seen_keys:
                return url, "ok"
            seen_keys.add(map_key)
            queue.append(map_url)
    return url, "ok"


def scan_text_secrets(ctx: Ctx, url: str, body: str, artifact: Path,
                      findings: list[dict]) -> None:
    """Regex + entropy pass over one artifact. Emits redacted findings."""
    base = {
        "source_url": url,
        "artifact_path": str(artifact),
    }
    seen: set[str] = set()

    def add(rule: str, value: str, line: int, severity: str, confidence: str,
            status: str = "heuristic") -> None:
        # dedupe identical matches across adapters / files
        key = (rule, redact(value), line)
        if key in seen:
            return
        seen.add(key)
        findings.append({
            **base, "rule": rule, "line": line, "severity": severity,
            "confidence": confidence, "status": status, "evidence": redact(value),
        })

    # 1. known patterns (house SECRET_PATTERNS + trufflehog-style base64 pass)
    for name, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(body):
            value = match.group(1) if match.re.groups else match.group(0)
            line = body.count("\n", 0, match.start()) + 1
            # public browser IDs (analytics, publishable, firebase config) stay informational;
            # full-secret rules like google_api_key are downgraded only when they match bare prefixes
            public = any(rx.search(match.group(0)) for _, rx in PUBLIC_ID_PATTERNS)
            add(name, value, line,
                "info" if public else "high",
                "low" if public else "medium")
    # 2. base64 blobs that decode to a known pattern (true-positive recovery)
    b64_blobs: set[str] = set()
    for match in re.finditer(r"\b([A-Za-z0-9+/]{32,}={0,2})\b", body):
        blob = match.group(1)
        b64_blobs.add(blob)
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8")
        except Exception:
            continue
        for name, pattern in SECRET_PATTERNS:
            m2 = pattern.search(decoded)
            if m2:
                add(f"b64:{name}", blob, body.count("\n", 0, match.start()) + 1,
                    "high", "medium", "unverified")
                break
    # 3. high-entropy string assignments (custom / internal keys)
    for match in ENTROPY_ASSIGN_RX.finditer(body):
        value = match.group(1)
        entropy = shannon_entropy(value)
        if entropy < 4.0 or len(value) < 24:
            continue
        if value in b64_blobs:
            continue  # already handled by the base64 pass above
        # skip values already covered by a known pattern above
        if any(rx.search(value) for _, rx in PUBLIC_ID_PATTERNS):
            continue
        add("high_entropy_assignment", value, body.count("\n", 0, match.start()) + 1,
            "medium", "low")
    # 4. source-map disclosure
    if artifact.suffix == ".map":
        add("source_map_exposed", artifact.name, 1, "medium", "high", "verified")


def parse_trufflehog_records(records: list[dict]) -> list[dict]:
    """trufflehog -j emits JSONL with PascalCase fields (v3.x, no -r flag)."""
    findings = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        fs = (rec.get("SourceMetadata") or {}).get("Data", {}).get("Filesystem", {})
        findings.append({
            "rule": str(rec.get("DetectorName", "trufflehog")).lower(),
            "source_url": str(fs.get("file", "")),
            "artifact_path": str(fs.get("file", "")),
            "line": fs.get("line"),
            "severity": "high",
            "confidence": "high",
            "status": "verified" if rec.get("Verified") else "unverified",
            # trufflehog pre-redacts secrets; fall back to our redactor
            "evidence": rec.get("Redacted") or redact(str(rec.get("Raw", ""))),
        })
    return findings


def run_trufflehog(ctx: Ctx, artifacts_dir: Path) -> list[dict]:
    """Deep pass: trufflehog filesystem against the artifact directory."""
    if not ctx.tools.has("trufflehog"):
        return []
    out = ctx.p("js_scan", "trufflehog.jsonl")
    # --results "verified" = verified-only; the full list adds unverified
    results = "verified" if ctx.profile.get("js_scan_verified_only", True) \
        else "verified,unknown,unverified,filtered_unverified"
    cmd = [ctx.tools.path("trufflehog"), "filesystem", str(artifacts_dir),
           "-j", "--results", results, "--no-update"]
    result = run_cmd(ctx, "trufflehog_js_scan", cmd, timeout=900, out_file=out)
    records = read_jsonl(out)
    findings = parse_trufflehog_records(records)
    ctx.log.debug(f"trufflehog rc={result.rc}, findings={len(findings)}")
    return findings


# mantra (brosck) has no JSON mode: it reads URLs from stdin and prints
# "[+] <url> [secret]" or, with -d, appends "[Line: N]"
MANTRA_HIT_RX = re.compile(r"\[\+\]\s+(\S+)\s+\[(?P<secret>[^\]]+)\](?:\s+\[Line:\s*(?P<line>\d+)\])?")


def parse_mantra_text(text: str) -> list[dict]:
    findings = []
    for line in text.splitlines():
        m = MANTRA_HIT_RX.search(line)
        if not m:
            continue
        line_no = int(m.group("line")) if m.group("line") else None
        findings.append({
            "rule": "mantra",
            "source_url": m.group(1),
            "artifact_path": "",
            "line": line_no,
            "severity": "high",
            "confidence": "medium",
            "status": "unverified",
            "evidence": redact(m.group("secret")),
        })
    return findings


def run_mantra(ctx: Ctx, js_urls: list[str]) -> list[dict]:
    """Fast CLI adapter: feed JS URLs to mantra via stdin, parse its text output."""
    if not ctx.tools.has("mantra"):
        return []
    stdin_file = ctx.p("js_scan", "urls.txt")
    write_lines(stdin_file, js_urls)
    out = ctx.p("js_scan", "mantra.txt")
    result = run_cmd(ctx, "mantra_js_scan",
                     [ctx.tools.path("mantra"), "-d", "-s"],
                     timeout=900, out_file=out, stdin_file=stdin_file)
    findings = parse_mantra_text(ANSI_RX.sub("", read_text(out)))
    ctx.log.debug(f"mantra rc={result.rc}, results={len(findings)}")
    return findings


def export_js_scan_outputs(ctx: Ctx, findings: list[dict]) -> None:
    js_dir = ctx.p("js_scan")
    write_json(js_dir / "findings.json", findings)
    # JSON + SARIF (optional) + markdown-friendly one-liners; raw secrets never leave `evidence`
    sarif = {
        "version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "sentinel-js-scan", "version": VERSION, "rules": []}},
            "results": [{
                "ruleId": f.get("rule", ""), "level": f.get("severity", "info"),
                "message": {"text": f"{f.get('rule')}: {f.get('evidence')} @ {f.get('source_url')}:{f.get('line')}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.get("artifact_path", f.get("source_url", ""))}}}],
            } for f in findings],
        }],
    }
    write_json(js_dir / "findings.sarif.json", sarif)
    write_lines(js_dir / "findings.txt", [
        f"{f.get('rule')}\t{f.get('status')}\t{f.get('severity')}\t"
        f"{f.get('source_url')}\t{f.get('line')}\t{f.get('evidence')}"
        for f in findings])


def stage_js_scan(ctx: Ctx) -> dict:
    """JS bundle secret scanning: concurrent fetch + tiered detection (mantra,
    trufflehog, builtin regex/entropy). Missing tools never fail the stage."""
    limit = int(ctx.profile.get("js_scan") or 0)
    if limit <= 0:
        return {"js_files": 0, "findings": 0, "tool_status": {}}

    # input: --js-urls file ('-' = stdin), else JS URLs from urls/all.txt
    if ctx.opts.js_urls:
        raw = [line.rstrip("\n") for line in sys.stdin] if ctx.opts.js_urls == "-" \
            else read_lines(Path(ctx.opts.js_urls).expanduser())
    else:
        raw = [u for u in read_lines(ctx.p("urls", "all.txt"))
               if ".js" in u.split("?")[0].lower()]
    urls = normalize_js_urls(raw)[:limit]
    if not urls:
        return {"js_files": 0, "findings": 0, "tool_status": {}}

    js_dir = ctx.p("js_scan")
    artifacts = js_dir / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)

    limiter = HostLimiter(ctx.profile.get("probe_rate", 5))
    blocked: set[str] = set()
    queue: list[str] = []
    seen_keys: set[str] = set()
    status_counts: Counter = Counter()
    lock = threading.Lock()

    # map files discovered by the queue are picked up after the main pass
    def process(url: str):
        _, status = fetch_js(ctx, url, limiter, blocked, artifacts,
                             cap_bytes=4_000_000,
                             probe_maps=bool(ctx.profile.get("js_scan_maps", True)),
                             queue=queue, seen_keys=seen_keys, lock=lock)
        with lock:
            status_counts[status] += 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=ctx.profile.get("js_scan_workers", 10)) as pool:
        futures = [pool.submit(process, u) for u in urls]
        for f in futures:
            f.result()
        # drain discovered .map files through the same pool
        for f in [pool.submit(process, u) for u in queue]:
            f.result()

    # builtin tier always runs (no external dependency)
    findings: list[dict] = []
    index_rows: list[str] = []
    for url in urls + queue:
        key = hashlib.sha256(url.encode()).hexdigest()
        artifact = next((artifacts / n for n in (f"{key}.js", f"{key}.map")), None)
        if not artifact or not artifact.exists():
            continue
        body = read_text(artifact)
        scan_text_secrets(ctx, url, body, artifact, findings)
        index_rows.append(f"{url}\t{artifact.name}\tscanned")
    with open(js_dir / "index.tsv", "w", encoding="utf-8") as fh:
        fh.write("url\tartifact\tstatus\n")
        fh.write("\n".join(index_rows))

    # fast CLI tier: mantra
    tool_status = {}
    if ctx.tools.has("mantra"):
        findings.extend(run_mantra(ctx, urls))
        tool_status["mantra"] = "ok"
    else:
        tool_status["mantra"] = "not-installed"
    # deep tier: trufflehog over the artifact dir
    if ctx.tools.has("trufflehog"):
        findings.extend(run_trufflehog(ctx, artifacts))
        tool_status["trufflehog"] = "ok"
    else:
        tool_status["trufflehog"] = "not-installed"
    # nuclei fast tier when present
    if ctx.tools.has("nuclei"):
        input_file = js_dir / "urls.txt"
        write_lines(input_file, urls)
        out = js_dir / "nuclei.jsonl"
        result = run_cmd(ctx, "nuclei_js_exposures",
                         [ctx.tools.path("nuclei"), "-l", str(input_file),
                          "-t", "http/exposures/", "-t", "http/token-spray/",
                          "-silent", "-jsonl", "-o", str(out),
                          "-c", "10", "-rl", str(ctx.opts.rate_limit)], timeout=900)
        if result.rc == 124:
            tool_status["nuclei"] = "timeout"
        else:
            tool_status["nuclei"] = "ok"
            for rec in read_jsonl(out):
                findings.append({
                    "rule": str(rec.get("info", {}).get("name", "nuclei")).lower(),
                    "source_url": str(rec.get("matched-at", "")),
                    "artifact_path": "", "line": None,
                    "severity": str(rec.get("info", {}).get("severity", "medium")),
                    "confidence": "medium", "status": "unverified",
                    "evidence": redact(str(rec.get("matched", ""))),
                })
    else:
        tool_status["nuclei"] = "not-installed"

    # dedupe across tiers by (rule, evidence, line)
    unique: set[tuple] = set()
    deduped: list[dict] = []
    for f in findings:
        key = (f.get("rule"), f.get("evidence"), f.get("line"))
        if key in unique:
            continue
        unique.add(key)
        deduped.append(f)

    export_js_scan_outputs(ctx, deduped)

    # clean up artifacts unless --keep-artifacts
    if not ctx.opts.keep_artifacts:
        shutil.rmtree(artifacts, ignore_errors=True)

    ctx.log.info(f"js_scan: {len(urls)} JS files, {len(deduped)} findings, "
                 f"{dict(status_counts)} {tool_status}")
    return {
        "js_files": len(urls),
        "findings": len(deduped),
        "errors": sum(v for k, v in status_counts.items() if k in ("missing", "blocked", "error")),
        "tool_status": tool_status,
    }


# ---------------------------------------------------------------------------
# secret hunting (network + static parsing)
# ---------------------------------------------------------------------------

def stage_secrethunt(ctx: Ctx) -> dict:
    limit = int(ctx.profile.get("secret_urls") or 0)
    if limit <= 0:
        return {"checked": 0, "hits": 0}

    urls = read_lines(ctx.p("urls", "all.txt"))
    if not urls:
        return {"checked": 0, "hits": 0}
    # Rank: parameterized URLs and URLs in high-value categories first
    # (secrets/debug/ids), then the rest. This makes the limit meaningful.
    interesting_urls = set(read_lines(ctx.p("urls", "interesting.txt")))
    param_urls = {u for u in urls if "?" in u}
    def rank(url: str) -> int:
        base = url.split("#", 1)[0]
        if base in interesting_urls:
            return 0
        if url in param_urls:
            return 1
        return 2
    selected = sorted(urls, key=rank)[:limit]

    limiter = HostLimiter(ctx.profile.get("probe_rate", 5))
    blocked: set[str] = set()
    sec_dir = ctx.p("secrets")
    sec_dir.mkdir(parents=True, exist_ok=True)
    findings: list[tuple[str, str, str]] = []
    lock = threading.Lock()

    def check(url: str):
        host = (urllib.parse.urlsplit(url).hostname or "unknown").lower()
        body = polite_get(ctx, url, host, limiter, blocked, max_bytes=800_000)
        if body is None:
            return
        local = []
        for name, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(body):
                snippet = match.group(0)
                if name == "url_password":
                    # redact the actual value
                    local.append((name, url, f"{snippet[:3]}... (redacted, {len(snippet)} chars)"))
                else:
                    local.append((name, url, snippet[:200]))
        with lock:
            findings.extend(local)

    checked = 0
    for url in selected:
        check(url)
        checked += 1
        if checked % 50 == 0:
            ctx.log.debug(f"secrethunt: {checked}/{len(selected)} checked")

    findings.sort(key=lambda item: (item[0], item[1]))
    write_lines(sec_dir / "findings.txt", [f"{name}\t{url}\t{snippet}" for name, url, snippet in findings])
    write_json(sec_dir / "findings.json",
               [{"type": n, "url": u, "snippet": s} for n, u, s in findings])
    return {"checked": checked, "hits": len(findings)}


# ---------------------------------------------------------------------------
# gitleaks - secret detection with entropy analysis
# ---------------------------------------------------------------------------

def stage_gitleaks(ctx: Ctx) -> dict:
    """Run gitleaks for high-confidence secret detection."""
    if not ctx.profile.get("gitleaks") or not ctx.tools.has("gitleaks"):
        return {"hits": 0}

    # Collect all URLs and fetch their content for gitleaks scanning
    urls = read_lines(ctx.p("urls", "all.txt"))
    if not urls:
        return {"hits": 0}

    limiter = HostLimiter(ctx.profile.get("probe_rate", 5))
    blocked: set[str] = set()
    leaks_dir = ctx.p("gitleaks")
    leaks_dir.mkdir(parents=True, exist_ok=True)

    # Fetch and save content for gitleaks to scan
    content_dir = leaks_dir / "content"
    content_dir.mkdir(parents=True, exist_ok=True)

    def fetch_and_save(url: str) -> str | None:
        host = (urllib.parse.urlsplit(url).hostname or "unknown").lower()
        body = polite_get(ctx, url, host, limiter, blocked, max_bytes=500_000)
        if body is None:
            return None
        # Save to file for gitleaks
        safe_name = hashlib.sha256(url.encode()).hexdigest()[:16]
        out_file = content_dir / f"{safe_name}.txt"
        with open(out_file, "w", encoding="utf-8", errors="ignore") as fh:
            fh.write(f"# URL: {url}\n\n{body}")
        return str(out_file)

    fetched = []
    for url in urls[:200]:  # Limit to avoid excessive fetches
        result = fetch_and_save(url)
        if result:
            fetched.append(result)

    if not fetched:
        return {"hits": 0}

    # Run gitleaks on the collected content
    report_file = leaks_dir / "report.json"
    cmd = [
        ctx.tools.path("gitleaks"), "detect",
        "--source", str(content_dir),
        "--report-format", "json",
        "--report-path", str(report_file),
        "--verbose",
    ]
    run_cmd(ctx, "gitleaks", cmd, timeout=300)

    findings = read_json(report_file, [])
    if not isinstance(findings, list):
        findings = []

    # Write human-readable findings
    write_lines(leaks_dir / "findings.txt",
                [f"{f.get('RuleID', 'unknown')}\t{f.get('File', '')}\t{f.get('Secret', '')[:100]}"
                 for f in findings])

    ctx.log.info(f"gitleaks: {len(findings)} potential secrets found")
    return {"hits": len(findings)}


# ---------------------------------------------------------------------------
# XSS hunting with dalfox
# ---------------------------------------------------------------------------

def stage_xss(ctx: Ctx) -> dict:
    """Run dalfox on curated parametric URLs; skip if tool missing."""
    limit = int(ctx.profile.get("xss_limit") or 0)
    if limit <= 0 or not ctx.tools.has("dalfox"):
        return {"checked": 0, "findings": 0}

    # Use only parameterized URLs from "interesting" set to stay within rate limits
    urls = read_lines(ctx.p("urls", "params.txt"))
    if not urls:
        return {"checked": 0, "findings": 0}
    candidates = sorted(urls)[:limit]

    xss_dir = ctx.p("xss")
    xss_dir.mkdir(parents=True, exist_ok=True)
    input_file = xss_dir / "targets.txt"
    write_lines(input_file, candidates)

    report_json = xss_dir / "findings.jsonl"
    cmd = [
        ctx.tools.path("dalfox"), "pipe",
        "--input", str(input_file),
        "--output-type", "json",
        "-o", str(report_json),
        "--min-time-to-idle", "2000",
        "--skip-params", "fb_dtsg,gql_id,qs",  # common noise reducers
    ]
    run_cmd(ctx, "dalfox", cmd, timeout=1800)

    results = read_jsonl(report_json)
    # Filter to confirmed XSS findings (severity = xss)
    xss_hits = [r for r in results if r.get("Type") == "xss"]
    write_lines(xss_dir / "confirmed.txt", [r.get("Output", "") for r in xss_hits])
    ctx.log.info(f"xss/dalfox: {len(xss_hits)} confirmed XSS findings out of {len(results)} total results")
    return {"checked": len(candidates), "findings": len(xss_hits)}


# ---------------------------------------------------------------------------
# information disclosure hunting
# ---------------------------------------------------------------------------

def stage_infodisc(ctx: Ctx) -> dict:
    limit = int(ctx.profile.get("info_hosts") or 0)
    if limit <= 0:
        return {"checked": 0, "hits": 0}

    live = read_lines(ctx.p("http", "live.txt"))
    seen: dict[str, str] = {}
    for url in live:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if host and host not in seen:
            seen[host] = url
    targets = sorted(seen.items())[:limit]
    if not targets:
        return {"checked": 0, "hits": 0}

    limiter = HostLimiter(ctx.profile.get("probe_rate", 5))
    blocked: set[str] = set()
    info_dir = ctx.p("info")
    info_dir.mkdir(parents=True, exist_ok=True)
    rows: list[tuple[str, str, int, str]] = []
    lock = threading.Lock()

    def marker_for(endpoint: str, body: str) -> str | None:
        # content markers that prove the resource is real, not a soft-404 SPA
        b = body[:8000]
        if endpoint in (".env", ".env.example") and re.search(r"(?m)^\s*[A-Z0-9_]+=.", b):
            return "env file"
        if endpoint == ".git/config" and "[core]" in b:
            return "git config"
        if endpoint == "crossdomain.xml" and "<cross-domain-policy>" in b:
            return "flash policy"
        if endpoint == "server-status" and "Apache" in b and ("Total Accesses" in b or "ServerUptime" in b):
            return "apache status"
        if endpoint in ("actuator", "actuator/env", "actuator/health") and ("{\"" in b or "\"status\"" in b):
            return "actuator"
        if endpoint in ("swagger.json", "openapi.json") and ("swagger" in b.lower() or "openapi" in b.lower()):
            return "api spec"
        if endpoint in ("swagger-ui.html", "api-docs", "redoc") and ("swagger" in b.lower() or "openapi" in b.lower()):
            return "api docs"
        if endpoint == "graphql" and ("query" in b.lower() and "mutation" in b.lower() or "\"__schema\"" in b):
            return "graphql"
        if endpoint in ("phpinfo.php", "info.php") and "phpinfo" in b.lower():
            return "phpinfo"
        if endpoint in ("backup.zip", "db.sqlite3", "database.yml") and len(b) > 256:
            return "suspicious data file"
        if endpoint == ".DS_Store" and len(b) > 8:
            return "ds_store"
        return None

    def probe(item):
        host, base_url = item
        base = base_url.rstrip("/")
        local = []
        for endpoint in INFO_ENDPOINTS:
            url = f"{base}{endpoint}"
            body = polite_get(ctx, url, host, limiter, blocked, max_bytes=200_000)
            if body is None:
                continue
            marker = marker_for(endpoint, body)
            # only record endpoints whose body matches an expected marker
            if marker:
                local.append((host, endpoint, 200, marker))
        with lock:
            rows.extend(local)

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(probe, targets))

    rows.sort(key=lambda item: (item[0], item[1]))
    with open(info_dir / "endpoints.tsv", "w", encoding="utf-8") as fh:
        fh.write("host\tendpoint\tstatus\tmarker\n")
        for host, endpoint, status, marker in rows:
            fh.write(f"{host}\t{endpoint}\t{status}\t{marker}\n")
    write_lines(info_dir / "interesting.txt",
                [f"{host}\t{endpoint}" for host, endpoint, _, _ in rows])
    return {"checked": len(targets), "hits": len(rows)}


# ---------------------------------------------------------------------------
# asnmap - ASN-based network range mapping
# ---------------------------------------------------------------------------

def stage_asnmap(ctx: Ctx) -> dict:
    """Map organization network ranges using ASN information."""
    if not ctx.profile.get("asnmap") or not ctx.tools.has("asnmap"):
        return {"ranges": 0}

    root = ctx.root
    asn_dir = ctx.p("asn")
    asn_dir.mkdir(parents=True, exist_ok=True)

    # First, try to find ASNs for the target domains
    # Use the live hosts we've discovered
    live = read_lines(ctx.p("http", "live.txt"))
    hosts = set()
    for url in live:
        try:
            host = urllib.parse.urlsplit(url).hostname or ""
            if host:
                hosts.add(host.lower())
        except ValueError:
            pass

    if not hosts:
        ctx.log.info("asnmap: no live hosts to analyze")
        return {"ranges": 0}

    # Run asnmap for each unique IP we can resolve
    all_ranges = set()
    checked = 0

    for host in list(hosts)[:50]:  # Limit to avoid excessive lookups
        ips = resolve_host(host, timeout=ctx.opts.timeout)
        for ip in ips:
            checked += 1
            out_file = asn_dir / f"asnmap_{ip}.txt"
            cmd = [ctx.tools.path("asnmap"), "-ip", ip, "-silent", "-o", str(out_file)]
            run_cmd(ctx, f"asnmap_{ip}", cmd, timeout=60)
            ranges = read_lines(out_file)
            all_ranges.update(ranges)

    # Also try to get ASN for the root domain
    root_ips = resolve_host(root, timeout=ctx.opts.timeout)
    for ip in root_ips:
        out_file = asn_dir / f"asnmap_{ip}.txt"
        cmd = [ctx.tools.path("asnmap"), "-ip", ip, "-silent", "-o", str(out_file)]
        run_cmd(ctx, f"asnmap_{ip}", cmd, timeout=60)
        ranges = read_lines(out_file)
        all_ranges.update(ranges)

    if all_ranges:
        write_lines(asn_dir / "network_ranges.txt", sorted(all_ranges))
        ctx.log.info(f"asnmap: found {len(all_ranges)} network ranges")

        # Expand CIDRs to IPs for further scanning if needed
        expanded = set()
        for cidr in all_ranges:
            try:
                network = ipaddress.ip_network(cidr, strict=False)
                if network.num_addresses <= 256:
                    for ip in network.hosts():
                        expanded.add(str(ip))
            except ValueError:
                pass
        if expanded:
            write_lines(asn_dir / "expanded_ips.txt", sorted(expanded))

    return {"ranges": len(all_ranges), "hosts_checked": checked}


# ---------------------------------------------------------------------------
# low hanging fruit (no network — ranks existing data)
# ---------------------------------------------------------------------------

def stage_lowhang(ctx: Ctx) -> dict:
    cap = int(ctx.profile.get("lowhang_live") or 0)
    low_dir = ctx.p("lowhang")
    low_dir.mkdir(parents=True, exist_ok=True)

    categories: dict[str, list[str]] = {}
    cat_dir = ctx.p("urls", "categories")
    if cat_dir.exists():
        for path in sorted(cat_dir.glob("*.txt")):
            categories[path.stem] = read_lines(path)

    scored: dict[str, int] = defaultdict(int)
    reasons: dict[str, set[str]] = defaultdict(set)

    for name in LOWHANG_HIGH_VALUE:
        for url in categories.get(name, []):
            scored[url] += 4
            reasons[url].add(f"category:{name}")

    for url in categories.get("api", []):
        scored[url] += 1
        reasons[url].add("api endpoint")

    for url in categories.get("redirect", []):
        scored[url] += 3
        reasons[url].add("open redirect candidate")

    for item in read_json(ctx.p("ports", "open_ports.json"), []):
        if not isinstance(item, dict):
            continue
        for entry in item.get("ports", []):
            port = str(entry.get("port", ""))
            if port in ("3306", "6379", "27017", "9200", "11211", "1433", "5984", "9201"):
                key = f"{item.get('ip', '')}:{port}"
                scored[key] += 5
                reasons[key].add(f"exposed sensitive service ({entry.get('service', port)})")

    live = read_jsonl(ctx.p("http", "httpx.jsonl")) or read_jsonl(ctx.p("http", "fallback.jsonl"))
    for rec in live[:cap * 3]:
        url = str(rec.get("url", ""))
        status = rec.get("status_code")
        tech = tech_string(rec).lower()
        if status in (401, 403):
            scored[url] += 2
            reasons[url].add(f"auth-gated (HTTP {status})")
        if any(tok in tech for tok in ("php ", "iis", "apache", "express", "django", "laravel")):
            reasons[url].add(f"tech: {tech[:40]}")
            scored[url] += 1

    results = sorted(scored.items(), key=lambda item: -item[1])[:cap]
    out_lines = []
    for url, score in results:
        out_lines.append(f"{score:03d}\t{url}\t{'; '.join(sorted(reasons[url])[:6])}")
    write_lines(low_dir / "prioritized.txt", out_lines)
    with open(low_dir / "summary.tsv", "w", encoding="utf-8") as fh:
        fh.write("score\ttarget\treasons\n")
        for line in out_lines:
            fh.write(line + "\n")
    return {"targets": len(scored), "listed": len(results)}


# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------

def md(value, width: int = 80) -> str:
    text = "" if value is None else str(value)
    text = re.sub(r"\s+", " ", text).replace("|", "\\|").strip()
    if len(text) > width:
        text = text[: width - 1] + "…"
    return text


def md_table(headers: list[str], rows: list[list], limit: int | None = None) -> list[str]:
    if limit:
        rows = rows[:limit]
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(md(cell) for cell in row) + " |")
    return out


def tech_string(record: dict) -> str:
    tech = record.get("tech")
    if isinstance(tech, list):
        return ", ".join(str(item) for item in tech[:6])
    return str(tech or "")


def record_ip(record: dict) -> str:
    if record.get("host_ip"):
        return str(record["host_ip"])
    a_records = record.get("a")
    if isinstance(a_records, list) and a_records:
        return str(a_records[0])
    return ""


def sort_live(records: list[dict]) -> list[dict]:
    def key(record):
        url = str(record.get("url", ""))
        host = (urllib.parse.urlsplit(url).hostname or "")
        priority = 0 if PRIORITY_HOST_RX.search(host) else 1
        status = record.get("status_code")
        good = 0 if status == 200 else 1
        return (priority, good, url)
    return sorted(records, key=key)


def build_scope_data(ctx: Ctx) -> dict:
    d = ctx.dir
    subdomains = read_lines(d / "subdomains" / "all.txt")
    resolved = read_lines(d / "dns" / "resolved.txt")
    ip_map = read_json(d / "dns" / "resolved.json", {})
    wildcard_hosts = read_lines(d / "dns" / "wildcard_hosts.txt")
    wildcard_excluded = read_lines(d / "dns" / "wildcard_excluded.txt")

    live = read_jsonl(d / "http" / "httpx.jsonl")
    if not live:
        live = read_jsonl(d / "http" / "fallback.jsonl")

    ports = read_json(d / "ports" / "open_ports.json", [])
    stats = read_json(d / "urls" / "stats.json", {})
    categories = {}
    cat_dir = d / "urls" / "categories"
    if cat_dir.exists():
        for path in sorted(cat_dir.glob("*.txt")):
            categories[path.stem] = read_lines(path)
    content = read_lines(d / "content" / "findings.txt")
    waf = [line for line in read_lines(d / "waf" / "results.tsv")
           if not line.startswith("host\t")]
    shots_index = d / "http" / "screenshots" / "index.tsv"
    shots = max(0, count_lines(shots_index) - 1) if shots_index.exists() else 0
    nuclei = read_jsonl(d / "nuclei" / "findings.jsonl")

    # new intel stages
    js_endpoints = read_lines(d / "js" / "endpoints.txt")
    js_hosts = read_lines(d / "js" / "hostnames.txt")
    js_scan = read_lines(d / "js_scan" / "findings.txt")
    secrets = read_lines(d / "secrets" / "findings.txt")
    infodisc = read_lines(d / "info" / "interesting.txt")
    lowhang = read_lines(d / "lowhang" / "prioritized.txt")

    source_counts = {}
    sub_dir = d / "subdomains"
    if sub_dir.exists():
        for path in sorted(sub_dir.glob("*.txt")):
            if path.stem != "all":
                source_counts[path.stem] = count_lines(path)

    open_ports = sum(len(item.get("ports", [])) for item in ports if isinstance(item, dict))
    return {
        "root": ctx.root,
        "dir": str(d),
        "subdomains": subdomains,
        "sub_sources": source_counts,
        "resolved": resolved,
        "ip_map": ip_map,
        "wildcard_hosts": wildcard_hosts,
        "wildcard_excluded": wildcard_excluded,
        "live": live,
        "ports": ports,
        "open_ports": open_ports,
        "stats": stats,
        "categories": categories,
        "content": content,
        "waf": waf,
        "shots": shots,
        "nuclei": nuclei,
        "js_endpoints": js_endpoints,
        "js_hosts": js_hosts,
        "js_scan": js_scan,
        "secrets": secrets,
        "infodisc": infodisc,
        "lowhang": lowhang,
        "urls_total": int(stats.get("total", 0)),
        "interesting": sum(len(v) for v in categories.values()),
    }


def scope_report_lines(ctx: Ctx, sd: dict, run: Path) -> list[str]:
    root = sd["root"]
    lines = [f"## Scope: `{root}`", ""]

    stage_rows = []
    for stage in STAGES:
        if stage == "report":
            continue
        rec = ctx.state.get(root, stage)
        if not rec:
            continue
        detail = rec.get("counts") if rec.get("counts") else {}
        detail_text = fmt_counts(detail) if isinstance(detail, dict) else ""
        if rec.get("error"):
            detail_text = rec["error"]
        stage_rows.append([stage, rec.get("status", ""),
                           human_time(float(rec.get("elapsed", 0))), detail_text])
    if stage_rows:
        lines.extend(md_table(["Stage", "Status", "Time", "Details"], stage_rows))
        lines.append("")

    # summary
    lines.append("### Asset summary")
    lines.append("")
    lines.extend(md_table(
        ["Metric", "Count"],
        [
            ["Subdomains (incl. root)", len(sd["subdomains"])],
            ["Resolved", len(sd["resolved"])],
            ["Live HTTP services", len(sd["live"])],
            ["Open ports", sd["open_ports"]],
            ["URLs collected", sd["urls_total"]],
            ["Interesting URLs", sd["interesting"]],
            ["Screenshots", sd["shots"]],
            ["Nuclei findings", len(sd["nuclei"])],
        ],
    ))
    lines.append("")

    if sd["sub_sources"]:
        lines.append("Subdomain sources: " + ", ".join(
            f"{name}={count}" for name, count in sorted(sd["sub_sources"].items())))
        lines.append("")

    if sd["wildcard_hosts"] or sd["wildcard_excluded"]:
        lines.append("### Wildcard DNS")
        lines.append("")
        if sd["wildcard_hosts"]:
            lines.append(f"- Kept but likely wildcard matches: {len(sd['wildcard_hosts'])} "
                         f"(e.g. {', '.join(sd['wildcard_hosts'][:5])})")
        if sd["wildcard_excluded"]:
            lines.append(f"- Filtered brute-force wildcard matches: {len(sd['wildcard_excluded'])}")
        lines.append("")

    # live hosts
    lines.append("### Live hosts")
    lines.append("")
    if sd["live"]:
        rows = []
        for record in sort_live(sd["live"]):
            rows.append([
                record.get("status_code", ""),
                record.get("url", ""),
                record.get("title", ""),
                record.get("webserver", ""),
                tech_string(record),
                record.get("cdn_name", ""),
                record_ip(record),
            ])
        lines.extend(md_table(["Status", "URL", "Title", "Server", "Tech", "CDN", "IP"], rows, 120))
        if len(rows) > 120:
            lines.append("")
            lines.append(f"_{len(rows) - 120} more hosts in `http/httpx.jsonl`._")
    else:
        lines.append("_No live HTTP hosts found._")
    lines.append("")

    priority = [rec for rec in sd["live"]
                if PRIORITY_HOST_RX.search(urllib.parse.urlsplit(str(rec.get("url", ""))).hostname or "")]
    if priority:
        lines.append("### Priority hosts")
        lines.append("")
        for record in sort_live(priority)[:30]:
            lines.append(f"- `{record.get('url', '')}` — {md(record.get('title', ''), 60)}")
        lines.append("")

    # ports
    lines.append("### Open ports")
    lines.append("")
    port_rows = []
    for item in sd["ports"]:
        if not isinstance(item, dict):
            continue
        hosts = ",".join(item.get("hosts", [])) or "-"
        for entry in item.get("ports", []):
            port_rows.append([item.get("ip", ""), hosts, entry.get("port", ""),
                              entry.get("proto", ""), entry.get("service", "")])
    if port_rows:
        lines.extend(md_table(["IP", "Host", "Port", "Proto", "Service"], port_rows, 150))
        if len(port_rows) > 150:
            lines.append("")
            lines.append(f"_{len(port_rows) - 150} more rows in `ports/open_ports.txt`._")
    else:
        lines.append("_No open ports recorded._")
    lines.append("")

    # interesting urls
    lines.append("### Interesting URLs")
    lines.append("")
    if sd["categories"]:
        for name in sorted(sd["categories"]):
            bucket = sd["categories"][name]
            if not bucket:
                continue
            lines.append(f"#### {name} ({len(bucket)})")
            lines.append("")
            for url in bucket[:20]:
                lines.append(f"- `{md(url, 150)}`")
            if len(bucket) > 20:
                lines.append(f"- _… {len(bucket) - 20} more in `urls/categories/{name}.txt`_")
            lines.append("")
    else:
        lines.append("_No interesting URL patterns matched._")
        lines.append("")

    # params
    top_params = sd["stats"].get("top_params") or []
    if top_params:
        lines.append("### Parameters")
        lines.append("")
        lines.extend(md_table(["Parameter", "URLs"], top_params[:20]))
        lines.append("")

    # content discovery
    if sd["content"]:
        lines.append("### Content discovery")
        lines.append("")
        for line in sd["content"][:60]:
            parts = line.split("\t")
            if len(parts) == 3:
                lines.append(f"- `{parts[0]}` ({parts[1]} bytes) `{md(parts[2], 140)}`")
            else:
                lines.append(f"- `{md(line, 150)}`")
        if len(sd["content"]) > 60:
            lines.append(f"- _… {len(sd['content']) - 60} more in `content/findings.txt`_")
        lines.append("")

    # waf
    if sd["waf"]:
        lines.append("### WAF")
        lines.append("")
        for line in sd["waf"]:
            parts = line.split("\t")
            if len(parts) >= 2:
                lines.append(f"- `{parts[0]}`: {parts[1] or 'not detected'}")
        lines.append("")

    # nuclei
    if sd["nuclei"]:
        lines.append("### Nuclei findings")
        lines.append("")
        for rec in sd["nuclei"][:40]:
            info = rec.get("info", {}) if isinstance(rec, dict) else {}
            lines.append(f"- [{md(info.get('severity', ''), 12)}] {md(info.get('name', ''), 70)} — "
                         f"`{md(rec.get('matched-at', rec.get('host', '')), 120)}`")
        lines.append("")

    # JavaScript analysis
    if sd["js_endpoints"] or sd["js_hosts"]:
        lines.append("### JavaScript Analysis")
        lines.append("")
        lines.append(f"- Endpoints found: {len(sd['js_endpoints'])}")
        lines.append(f"- Hostnames found: {len(sd['js_hosts'])}")
        lines.append("")

    # JS secret scanning
    if sd.get("js_scan"):
        lines.append("### JS Secret Scan")
        lines.append("")
        for line in sd["js_scan"][:20]:
            parts = line.split("\t")
            parts = parts + [""] * (6 - len(parts))
            lines.append(f"- [{parts[2]}] `{md(parts[0], 40)}` {md(parts[3], 100)} "
                         f"— {md(parts[5], 60)}")
        if len(sd["js_scan"]) > 20:
            lines.append(f"- _… {len(sd['js_scan']) - 20} more in `js_scan/findings.txt`_")
        lines.append("")

    # Secret Hunting
    if sd["secrets"]:
        lines.append("### Secrets Found")
        lines.append("")
        for line in sd["secrets"][:20]:
            lines.append(f"- `{md(line, 150)}`")
        lines.append("")

    # Info Disclosure
    if sd["infodisc"]:
        lines.append("### Information Disclosure")
        lines.append("")
        for line in sd["infodisc"][:20]:
            lines.append(f"- `{md(line, 150)}`")
        lines.append("")

    # Low Hanging Fruits
    if sd["lowhang"]:
        lines.append("### Prioritized Low-Hanging Fruits")
        lines.append("")
        for line in sd["lowhang"][:20]:
            lines.append(f"- `{md(line, 150)}`")
        lines.append("")

    # raw paths
    lines.append("### Raw output")
    lines.append("")
    for rel in ("subdomains/all.txt", "dns/resolved.txt", "http/httpx.jsonl",
                "http/live.txt", "ports/open_ports.txt", "urls/all.txt",
                "urls/interesting.txt", "urls/param_names.txt",
                "js/endpoints.txt", "js/hostnames.txt", "js_scan/findings.txt",
                "secrets/findings.txt",
                "info/interesting.txt", "lowhang/prioritized.txt"):
        path = ctx.dir / rel
        if path.exists():
            lines.append(f"- `{path.relative_to(run)}`")
    lines.append("")
    return lines


def write_report(run: Path, ctxs: list[Ctx], tools: Toolchain, args) -> list[dict]:
    datas = [build_scope_data(ctx) for ctx in ctxs]
    generated = now_iso()
    tool_rows = [[name, "available" if tools.has(name) else "missing",
                  tools.path(name) or "-", role] for name, role in TOOL_ROLES.items()]

    lines = [
        "# Bug Bounty Recon Report",
        "",
        f"- **Run:** `{run}`",
        f"- **Generated:** {generated}",
        f"- **Profile:** `{args.profile}`",
        f"- **Scopes:** {len(ctxs)}",
        "",
        "## Toolchain",
        "",
    ]
    lines.extend(md_table(["Tool", "Status", "Path", "Role"], tool_rows))
    lines.append("")

    summary_rows = []
    for sd in datas:
        summary_rows.append([
            sd["root"], len(sd["subdomains"]), len(sd["resolved"]), len(sd["live"]),
            sd["open_ports"], sd["urls_total"], sd["interesting"], sd["shots"],
        ])
    lines.append("## Summary")
    lines.append("")
    lines.extend(md_table(
        ["Scope", "Subdomains", "Resolved", "Live", "Open ports", "URLs", "Interesting", "Shots"],
        summary_rows,
    ))
    lines.append("")

    for ctx, sd in zip(ctxs, datas):
        lines.extend(scope_report_lines(ctx, sd, run))

    lines.extend([
        "## Suggested next steps",
        "",
        "- Manually review priority hosts and auth/admin endpoints surfaced above.",
        "- Run targeted vulnerability templates/checks against `http/live.txt` "
        "(nuclei was not available or not enabled in this run).",
        "- Increase depth for high-value scopes (`--profile deep`) and widen content discovery.",
        "- Validate every finding manually before reporting; this pipeline only maps the attack surface.",
        "",
        "## Notes",
        "",
        "- No tools were installed by this script; missing tools are reported above.",
        "- Port scanning uses a TCP connect scan unless the script is run as root.",
        "- Raw output is preserved next to this report for re-analysis.",
        "",
    ])

    report_path = run / "report.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")

    # machine readable summary
    summary = {
        "run": str(run),
        "generated": generated,
        "profile": args.profile,
        "tools": {name: {"available": tools.has(name), "path": tools.path(name), "role": role}
                  for name, role in TOOL_ROLES.items()},
        "scopes": [],
    }
    for sd in datas:
        summary["scopes"].append({
            "scope": sd["root"],
            "subdomains": sd["subdomains"],
            "subdomain_sources": sd["sub_sources"],
            "resolved": sd["resolved"],
            "wildcard_hosts": sd["wildcard_hosts"],
            "live": [
                {
                    "url": rec.get("url"),
                    "status": rec.get("status_code"),
                    "title": rec.get("title"),
                    "tech": tech_string(rec),
                    "server": rec.get("webserver"),
                    "cdn": rec.get("cdn_name"),
                    "ip": record_ip(rec),
                }
                for rec in sort_live(sd["live"])
            ],
            "open_ports": sd["ports"],
            "url_stats": sd["stats"],
            "content_findings": sd["content"],
            "waf": sd["waf"],
            "nuclei_findings": len(sd["nuclei"]),
            "screenshots": sd["shots"],
            "js_endpoints": sd["js_endpoints"],
            "js_hosts": sd["js_hosts"],
            "js_scan_findings": [line for line in sd.get("js_scan", [])],
            "secrets_found": [line for line in sd["secrets"]],
            "gitleaks_findings": [line for line in sd.get("gitleaks", [])],
            "info_disclosure": [line for line in sd["infodisc"]],
            "asn_ranges": sd.get("asnmap", {}).get("ranges", 0),
            "low_hanging_fruit": [line for line in sd["lowhang"]],
        })
    write_json(run / "summary.json", summary)

    # CSVs
    with open(run / "hosts.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["scope", "url", "status", "title", "tech", "server",
                         "cdn", "cname", "ip", "content_length", "location"])
        for sd in datas:
            for rec in sort_live(sd["live"]):
                writer.writerow([
                    sd["root"], rec.get("url", ""), rec.get("status_code", ""),
                    rec.get("title", ""), tech_string(rec), rec.get("webserver", ""),
                    rec.get("cdn_name", ""), rec.get("cname", ""), record_ip(rec),
                    rec.get("content_length", ""), rec.get("location", ""),
                ])

    with open(run / "subdomains.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["scope", "host", "ips", "live", "wildcard_flagged"])
        for sd in datas:
            live_hosts = {(urllib.parse.urlsplit(str(rec.get("url", ""))).hostname or "").lower()
                          for rec in sd["live"]}
            wildcard_set = set(sd["wildcard_hosts"])
            for host in sd["subdomains"]:
                writer.writerow([
                    sd["root"], host, ",".join(sd["ip_map"].get(host, [])),
                    "yes" if host in live_hosts else "no",
                    "yes" if host in wildcard_set else "no",
                ])

    with open(run / "ports.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["scope", "ip", "hosts", "port", "proto", "service"])
        for sd in datas:
            for item in sd["ports"]:
                if not isinstance(item, dict):
                    continue
                for entry in item.get("ports", []):
                    writer.writerow([sd["root"], item.get("ip", ""),
                                     ",".join(item.get("hosts", [])), entry.get("port", ""),
                                     entry.get("proto", ""), entry.get("service", "")])

    return datas


# ---------------------------------------------------------------------------
# CLI / orchestration
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="recon.py",
        description="Bug bounty recon pipeline: subdomains, DNS, HTTP, ports, URLs, content discovery and reporting.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  python3 recon.py example.com
  python3 recon.py '*.example.com' other.io -d third.net
  python3 recon.py -l scopes.txt --profile deep
  python3 recon.py example.com --profile fast --skip waf,content
  python3 recon.py --resume recon_out/example.com_20261129_120000
  python3 recon.py --check
""",
    )
    parser.add_argument("targets", nargs="*", help="domain(s) or wildcard scope(s), e.g. example.com '*.example.com'")
    parser.add_argument("-d", "--domain", action="append", default=[], help="additional domain (repeatable)")
    parser.add_argument("-l", "--list", dest="list_file", help="file with domains, one per line")
    parser.add_argument("-o", "--output", default=DEFAULT_OUTPUT, help=f"output base directory (default: {DEFAULT_OUTPUT})")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="normal", help="intensity profile (default: normal)")
    parser.add_argument("--tools-dir", default=str(DEFAULT_TOOLS_DIR), help="directory containing local tool repos/wordlists")
    parser.add_argument("--threads", type=int, default=50, help="concurrency for HTTP tools (default: 50)")
    parser.add_argument("--rate-limit", type=int, default=150, help="requests per second for HTTP tools (default: 150)")
    parser.add_argument("--timeout", type=int, default=10, help="per-request timeout in seconds (default: 10)")
    parser.add_argument("--brute-limit", type=int, default=None, help="override subdomain wordlist size (0 disables)")
    parser.add_argument("--top-ports", type=int, default=None, help="override nmap top-ports count (0 disables)")
    parser.add_argument("--screenshots", type=int, default=None, help="override screenshot limit (0 disables)")
    parser.add_argument("--content-limit", type=int, default=None, help="override content-discovery host limit (0 disables)")
    parser.add_argument("--js-limit", type=int, default=None, help="override JS analysis URL limit (0 disables)")
    parser.add_argument("--js-urls", default="", help="file (or '-' for stdin) with JS URLs for the js_scan stage")
    parser.add_argument("--keep-artifacts", action="store_true", help="keep js_scan artifact files after parsing")
    parser.add_argument("--secret-urls", type=int, default=None, help="override secret hunting URL limit (0 disables)")
    parser.add_argument("--info-hosts", type=int, default=None, help="override info disclosure host limit (0 disables)")
    parser.add_argument("--lowhang-live", type=int, default=None, help="override low-hanging fruit count (0 disables)")
    parser.add_argument("--probe-rate", type=int, default=None, help="requests per second per host for polite probing (default: 5)")
    parser.add_argument("--no-amass", action="store_true", help="skip amass even if the profile enables it")
    parser.add_argument("--no-puredns", action="store_true", help="skip puredns even if the profile enables it")
    parser.add_argument("--no-gitleaks", action="store_true", help="skip gitleaks even if the profile enables it")
    parser.add_argument("--no-uro", action="store_true", help="skip uro URL deduplication even if the profile enables it")
    parser.add_argument("--no-asnmap", action="store_true", help="skip asnmap network mapping even if the profile enables it")
    parser.add_argument("--skip", default="", help="comma-separated stages to skip")
    parser.add_argument("--only", default="", help="comma-separated stages to run (report always runs)")
    parser.add_argument("--force", action="store_true", help="rerun stages already marked done")
    parser.add_argument("--resume", metavar="RUN_DIR", help="resume an existing run directory")
    parser.add_argument("--check", action="store_true", help="show available tools and wordlists, then exit")
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    parser.add_argument("--quiet", action="store_true", help="only print warnings and errors")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    parser.add_argument("--version", action="version", version=f"bbrecon {VERSION}")
    return parser


def tool_table(tools: Toolchain, tools_dir: Path) -> list[str]:
    rows = ["tool         status    path", "-" * 78]
    for name in TOOL_ROLES:
        path = tools.path(name) or "-"
        rows.append(f"{name:<12} {'ok' if tools.has(name) else 'MISSING':<9} {path}")
    rows.append("")
    rows.append("local wordlists:")
    checks = [
        tools_dir / "Sn1per" / "wordlists" / "domains-default.txt",
        tools_dir / "Sn1per" / "wordlists" / "domains-quick.txt",
        tools_dir / "Sn1per" / "wordlists" / "web-brute-common.txt",
        Path("/usr/share/amass/wordlists/subdomains-top1mil-5000.txt"),
        Path("/usr/share/amass/wordlists/subdomains-top1mil-20000.txt"),
        Path("/usr/share/wordlists/dirb/common.txt"),
    ]
    for path in checks:
        status = f"{count_lines(path)} lines" if path.exists() else "MISSING"
        rows.append(f"{str(path):<72} {status}")
    return rows


def stage_plan(ctx: Ctx) -> dict[str, tuple[bool, str]]:
    p = ctx.profile
    t = ctx.tools
    return {
        "scope": (True, ""),
        "passive": (True, ""),
        "puredns": (int(p.get("puredns_brute") or 0) > 0 and t.has("puredns"),
                    "puredns disabled or missing"),
        "brute": (int(p.get("brute") or 0) > 0, "brute disabled"),
        "resolve": (True, ""),
        "http": (True, ""),
        "screenshots": (int(p.get("screenshots") or 0) > 0 and t.has("chromium"),
                        "screenshots disabled or chromium missing"),
        "ports": (int(p.get("port_top") or 0) > 0 and t.has("nmap"),
                  "port scan disabled or nmap missing"),
        "urls": (t.has("gau") or t.has("waybackurls") or t.has("katana"),
                 "no URL collection tool available"),
        "uro": (p.get("uro") and t.has("uro"), "uro disabled or missing"),
        "analyze": (True, ""),
        "content": (int(p.get("content") or 0) > 0 and t.has("ffuf"),
                    "content discovery disabled or ffuf missing"),
        "waf": (int(p.get("waf") or 0) > 0 and t.has("wafw00f"),
                "WAF detection disabled or wafw00f missing"),
        "nuclei": (t.has("nuclei"), "nuclei not installed"),
        "jsanalysis": (int(p.get("js_limit") or 0) > 0, "JS analysis disabled"),
        "js_scan": (int(p.get("js_scan") or 0) > 0, "JS secret scanning disabled"),
        "secrethunt": (int(p.get("secret_urls") or 0) > 0, "Secret hunting disabled"),
        "gitleaks": (p.get("gitleaks") and t.has("gitleaks"), "gitleaks disabled or missing"),
        "xss": (int(p.get("xss_limit") or 0) > 0 and t.has("dalfox"), "xss disabled or dalfox missing"),
        "infodisc": (int(p.get("info_hosts") or 0) > 0, "Info disclosure scanning disabled"),
        "asnmap": (p.get("asnmap") and t.has("asnmap"), "asnmap disabled or missing"),
        "lowhang": (True, ""),
        "report": (True, ""),
    }


STAGE_FUNCS = {
    "scope": stage_scope,
    "passive": stage_passive,
    "puredns": stage_puredns,
    "brute": stage_brute,
    "resolve": stage_resolve,
    "http": stage_http,
    "screenshots": stage_screenshots,
    "ports": stage_ports,
    "urls": stage_urls,
    "uro": stage_uro,
    "analyze": stage_analyze,
    "content": stage_content,
    "waf": stage_waf,
    "nuclei": stage_nuclei,
    "jsanalysis": stage_jsanalysis,
    "js_scan": stage_js_scan,
    "secrethunt": stage_secrethunt,
    "gitleaks": stage_gitleaks,
    "xss": stage_xss,
    "infodisc": stage_infodisc,
    "asnmap": stage_asnmap,
    "lowhang": stage_lowhang,
}


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    color = Colors(not args.no_color and sys.stdout.isatty())
    tools = Toolchain()
    tools_dir = Path(args.tools_dir).expanduser()

    if args.check:
        print("\n".join(tool_table(tools, tools_dir)))
        return 0

    skip = {item.strip() for item in args.skip.split(",") if item.strip()}
    only = {item.strip() for item in args.only.split(",") if item.strip()}
    unknown = (skip | only) - set(STAGES)
    if unknown:
        parser.error(f"unknown stage(s): {', '.join(sorted(unknown))}")

    if args.resume:
        run = Path(args.resume).expanduser().resolve()
        meta_path = run / "meta.json"
        if not meta_path.exists():
            parser.error(f"no meta.json found in {run}")
        meta = read_json(meta_path, {})
        scopes = meta.get("scopes") or []
        if not scopes:
            parser.error("resume directory has no scopes")
        profile_name = meta.get("profile", args.profile)
        profile = dict(meta.get("profile_cfg") or PROFILES.get(profile_name, PROFILES["normal"]))
    else:
        raw_targets = list(args.targets) + list(args.domain)
        if args.list_file:
            raw_targets.extend(read_lines(Path(args.list_file).expanduser()))
        scopes = normalize_targets(raw_targets)
        if not scopes:
            parser.error("no valid domains given (use positional args, -d, or -l)")
        profile_name = args.profile
        profile = dict(PROFILES[profile_name])
        base = Path(args.output).expanduser().resolve()
        slug = safe_slug(scopes[0]) + (f"_and{len(scopes) - 1}more" if len(scopes) > 1 else "")
        run = base / f"{slug}_{now_stamp()}"
        run.mkdir(parents=True, exist_ok=False)

    # CLI overrides
    if args.brute_limit is not None:
        profile["brute"] = args.brute_limit
    if args.top_ports is not None:
        profile["port_top"] = args.top_ports
    if args.screenshots is not None:
        profile["screenshots"] = args.screenshots
    if args.content_limit is not None:
        profile["content"] = args.content_limit
    if args.js_limit is not None:
        profile["js_limit"] = args.js_limit
    if args.secret_urls is not None:
        profile["secret_urls"] = args.secret_urls
    if args.info_hosts is not None:
        profile["info_hosts"] = args.info_hosts
    if args.lowhang_live is not None:
        profile["lowhang_live"] = args.lowhang_live
    if args.probe_rate is not None:
        profile["probe_rate"] = args.probe_rate
    if args.no_amass:
        profile["amass"] = False
    if args.no_puredns:
        profile["puredns_brute"] = 0
    if args.no_gitleaks:
        profile["gitleaks"] = False
    if args.no_uro:
        profile["uro"] = False
    if args.no_asnmap:
        profile["asnmap"] = False

    logs = run / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log = Log(run / "run.log", quiet=args.quiet, verbose=args.verbose, color=color)
    state = State(run / "state.json")

    if not args.resume:
        write_json(run / "meta.json", {
            "version": VERSION,
            "started": now_iso(),
            "profile": profile_name,
            "profile_cfg": profile,
            "scopes": scopes,
            "args": {
                "threads": args.threads,
                "rate_limit": args.rate_limit,
                "timeout": args.timeout,
                "tools_dir": str(tools_dir),
            },
        })
    write_lines(run / "scope.txt", scopes)

    available = sum(1 for name in TOOL_ROLES if tools.has(name))
    log.banner(f"bbrecon {VERSION}")
    log.info(f"profile: {profile_name}  |  scopes: {len(scopes)}  |  output: {run}")
    log.info(f"tools available: {available}/{len(TOOL_ROLES)}")
    missing = [name for name in TOOL_ROLES if not tools.has(name)]
    if missing:
        log.warn("missing tools (related stages will be skipped): " + ", ".join(missing))
    if not color.enabled:
        pass

    started = time.time()
    ctxs: list[Ctx] = []
    interrupted = False
    try:
        for index, root in enumerate(scopes, 1):
            ctx = Ctx(root, run, args, tools, log, state, profile)
            ctxs.append(ctx)
            log.stage(f"[{index}/{len(scopes)}] scope: {root}")
            plan = stage_plan(ctx)
            for stage in STAGES:
                if stage == "report":
                    continue
                enabled, reason = plan[stage]
                if stage in skip:
                    enabled, reason = False, "skipped by --skip"
                elif only and stage != "scope" and stage not in only:
                    enabled, reason = False, "not in --only"
                run_stage(ctx, stage, lambda s=stage, c=ctx: STAGE_FUNCS[s](c),
                          enabled=enabled, reason=reason)
    except KeyboardInterrupt:
        interrupted = True
        log.warn("interrupted by user; writing partial report")
    finally:
        report_enabled = "report" not in skip
        if report_enabled and ctxs:
            log.stage("report")
            try:
                datas = write_report(run, ctxs, tools, argparse.Namespace(profile=profile_name))
            except Exception as exc:  # noqa: BLE001
                log.err(f"report generation failed: {exc}")
                log.debug(traceback.format_exc())
                datas = []
            elapsed = time.time() - started
            log.ok(f"run finished in {human_time(elapsed)}")
            for sd in datas:
                log.info(
                    f"{sd['root']}: {len(sd['subdomains'])} subs | {len(sd['resolved'])} resolved | "
                    f"{len(sd['live'])} live | {sd['open_ports']} open ports | "
                    f"{sd['urls_total']} urls | {sd['interesting']} interesting"
                )
            log.ok(f"report: {run / 'report.md'}")
            log.info(f"raw output: {run}")
        else:
            log.info(f"raw output: {run}")
    return 130 if interrupted else 0


if __name__ == "__main__":
    sys.exit(main())
