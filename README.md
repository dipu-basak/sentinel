# sentinel-recon ⚔️🔍
### Advanced Bug Bounty Recon via GitHub Actions

<div align="center">

![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-2088FF?style=for-the-badge&logo=github-actions&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Security](https://img.shields.io/badge/Recon-Automation-red?style=for-the-badge&logo=codetriage&logoColor=white)

</div>

---

## 🎯 What is sentinel-recon?

**sentinel-recon** is a serverless bug bounty reconnaissance framework. It takes the comprehensive, multi-stage reconnaissance logic of `recon.py` and automates it using **GitHub Actions**.

### Why use sentinel-recon?
- **💻 Offload Heavy Scans:** Move subdomain enumeration, port scanning, and crawling from your machine to GitHub's infrastructure.
- **⚡ Save Resources:** Don't burn your CPU, RAM, or bandwidth on massive targets.
- **💰 Zero Cost:** Use the generous GitHub Actions free tier (up to 6 hours per workflow).
- **📱 Results to Telegram:** The full results zip (and a failure diagnostic) is sent to your Telegram when a run finishes. No live updates — one message at the end, or on failure.
- **🛡️ Polite Probing:** Per-host rate limiting, 429 backoff, and 401/403 host-blocking to avoid IP bans.
- **🕵️ Optional Stealth:** On public repos, target names stay out of the run log, results are not published as artifacts, and an optional base64 input mode hides them from the dispatch form.

---

## 🚀 Recon Pipeline Stages

```
scope → passive → puredns → brute → resolve → http → screenshots → ports
  → urls → uro → analyze → content → waf → xss → nuclei
  → jsanalysis → js_scan → secrethunt → gitleaks → infodisc → asnmap → lowhang → report
```

| Stage | Purpose | Tool(s) |
|-------|---------|---------|
| scope | Target validation & normalization | Python stdlib |
| passive | Subdomain enumeration | subfinder, amass, crt.sh, OTX, RAPIDDNS, Anubis |
| **puredns** | Fast DNS resolution & wildcard filtering | puredns |
| brute | Wordlist DNS brute-forcing | DNS resolution + wordlists |
| resolve | Live DNS resolution + wildcard filtering | Python socket |
| http | HTTP probing & fingerprinting | httpx / urllib fallback |
| screenshots | Headless browser capture | chromium |
| ports | Top-port TCP scan | nmap |
| urls | Archive URL harvesting | gau, waybackurls, katana |
| **uro** | URL deduplication & decluttering | uro |
| analyze | URL categorization & metadata | Python regex |
| content | Directory/file fuzzing | ffuf |
| waf | WAF detection | wafw00f |
| nuclei | Vulnerability scanning | nuclei |
| **jsanalysis** | JavaScript endpoint extraction | Python regex + polite HTTP |
| **js_scan** | JS bundle secret scanning (fetch + tiered detection, redacted findings) | built-in regex/entropy, mantra, trufflehog, nuclei exposures |
| **secrethunt** | Secret/credential hunting | Python regex (AWS, JWT, tokens, DB strings) |
| **gitleaks** | High-confidence secret detection (entropy + regex) | gitleaks |
| **xss** | XSS scanning via dalfox on parametric URLs | dalfox |
| **infodisc** | Information disclosure scanning | Polite HTTP (.env, .git/config, swagger, phpinfo, etc.) |
| **asnmap** | ASN-based network range mapping | asnmap |
| **lowhang** | Prioritized target ranking | Aggregates all prior stage data (zero requests) |

---

## 📦 Getting Started

### 1. Setup Your Repository
1. **Fork/Clone** this repository (give me a star ⭐ if you like the work).
2. In your repo's `Settings → Secrets → Actions`, add:
   - `TELEGRAM_API_KEY`: Your bot token from @BotFather.
   - `TELEGRAM_CHAT_ID`: Your chat ID from @userinfobot.
   - `GITHUB_TOKEN`: (automatically available in workflows)

### 2. Local CLI Setup
The `sentinel` CLI allows you to trigger and monitor workflows from your terminal.

```bash
# Set credentials
export GITHUB_TOKEN="your_personal_access_token"
export GITHUB_REPO="username/repo_name"

# Move sentinel to your PATH
chmod +x sentinel
sudo mv sentinel /usr/local/bin/sentinel
```

---

## 🎮 Usage

### Start a Scan
```bash
# Full coverage — deep profile, all stages enabled
sentinel run -l scopes.txt

# Fast pass — skip intensive stages
sentinel run -l wildcards.txt -i fast -x waf,content

# Polite mode — 3 req/s per host to avoid getting blocked
sentinel run -l programs.txt -r 3

# Run only specific stages
sentinel run -l targets.txt -o passive,resolve,http,nuclei

# Stealth on a public repo — hide target names from the public Actions UI
sentinel run -l scopes.txt -b
```

### Available Flags

| Flag | Description | Example |
|------|-------------|---------|
| `-l, --list` | Input file with domains | `sentinel run -l domains.txt` |
| `-i, --intensity` | Profile: `fast`, `normal`, or `deep` | `-i normal` |
| `-x, --skip` | Comma-separated stages to skip | `-x screenshots,waf,content` |
| `-o, --only` | Comma-separated stages to run | `-o passive,brute,resolve` |
| `-r, --rate-limit` | Max requests/sec per host (default: 5) | `-r 3` |
| `-m, --mode` | Notification mode: `telegram` or `none` | `-m none` |
| `-b, --base64` | Send targets base64-encoded (hides domain names from public run pages) | `sentinel run -l scopes.txt -b` |

### Monitor Workflows
```bash
# List active runs
sentinel status

# View a specific run
gh run view <run_id>
```

---

## 🛡️ Rate Limiting & Anti-Blocking

sentinel uses a **polite probing system** (`HostLimiter`) across all HTTP stages:

- **Default rate:** 5 requests/second per host (configurable with `-r`)
- **429 handling:** Exponential backoff (5s → 10s → 20s), then moves on
- **401/403 handling:** Host marked as blocked for the rest of the stage — prevents escalation
- **Per-profile tuning:** Each intensity profile has different caps for JS analysis, secret scanning, info disclosure, and low-hanging fruit

This ensures your scans won't get your target IPs banned by WAFs or strict firewalls.

---

## 🔒 Public vs Private Repository

| Behavior | Private repo | Public repo |
|----------|--------------|-------------|
| Action minutes | 2,000 free / month | Unlimited |
| Run log | Only you can see | Public |
| Target names in log | Visible | Hidden (auto `--quiet`) |
| Results artifact | Uploaded | Not uploaded (privacy) |
| Results delivery | Telegram zip | Telegram zip |
| Failure diagnostic | Telegram (last 30 log lines) | Telegram (last 30 log lines) |

On public repos you can additionally use `-b` (base64 input mode) so the target
list never appears in the public dispatch form either. If a run fails, the last
30 lines of the log are sent to your Telegram so you can diagnose without
opening the Actions UI.

> Note: GitHub's Acceptable Use Policy restricts using Actions for offensive
> security work against third parties. Only run this against targets you are
> authorized to test (e.g., bug bounty programs that allow it).

---

## 💡 Inspiration

This project is inspired by the excellent work of **[GOAT](https://github.com/the5orcerer/GOAT)** (GitHub Actions Orchestration Tool) by [@the5orcerer](https://github.com/the5orcerer) — the idea of offloading heavy recon scans to GitHub Actions runners to save local resources and electricity.

sentinel-recon extends that concept into a full **staged bug bounty reconnaissance pipeline** (subdomains → DNS → HTTP → URLs → vuln scanning → JS analysis → secrets → info disclosure → prioritized findings), adds multiple intensity profiles, built-in rate limiting, and delivers complete result archives straight to Telegram — no VPS required.

---

## 📄 License
MIT License.
