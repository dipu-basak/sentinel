#!/bin/bash
# Installs the recon toolchain used by recon.py.
# - Go tools -> ~/tools (cached by the workflow)
# - nmap     -> system (sudo apt)
# - wafw00f  -> ~/tools/wafw00f (pip, pinned into the tools dir so it is cached)
# - wordlists-> ~/wordlists (dns/, web/, seclists/)
#
# Designed for GitHub Actions ubuntu-latest (non-root user with passwordless
# sudo). Every step tolerates failure so one flaky download does not abort
# the whole run; missing tools simply get their stage skipped by recon.py.

set -uo pipefail

TOOLS_DIR="$HOME/tools"
WORDLISTS_DIR="$HOME/wordlists"
mkdir -p "$TOOLS_DIR" "$WORDLISTS_DIR/dns" "$WORDLISTS_DIR/web"
cd "$TOOLS_DIR"

# sudo only if we are not already root and sudo exists
SUDO=""
if [[ "$(id -u)" -ne 0 ]] && command -v sudo &>/dev/null; then
  SUDO="sudo"
fi

dl() { # name url [retry]
  local name="$1" url="$2" out="${3:-$1}"
  for i in 1 2 3; do
    if wget -q -O "$out" "$url"; then return 0; fi
    sleep 2
  done
  echo "[!] $name: download failed after retries"
  return 1
}

# --- ProjectDiscovery (zip releases) --------------------------------------
for pkg_info in \
  "subfinder:2.12.0" \
  "httpx:1.8.1" \
  "nuclei:3.7.0" \
  "katana:1.4.0" \
  "asnmap:1.0.6" \
  "dalfox:2.8.1" \
; do
  IFS=':' read -r name ver <<< "$pkg_info"
  echo "[+] $name v$ver"
  if [ "$name" = "dalfox" ]; then
    dl dalfox.tgz "https://github.com/hahwul/dalfox/releases/download/v${ver}/dalfox_${ver}_linux_amd64.tar.gz" dalfox.tgz \
      && tar -xzf dalfox.tgz && rm -f dalfox.tgz
  else
    dl "${name}_${ver}.zip" \
      "https://github.com/projectdiscovery/$name/releases/download/v${ver}/${name}_${ver}_linux_amd64.zip" \
      "${name}_${ver}.zip" \
      && unzip -oq "${name}_${ver}.zip" && rm -f "${name}_${ver}.zip"
  fi
done

# --- Additional high-impact tools -----------------------------------------
echo "[+] gitleaks v8.21.2"
dl gitleaks.tgz "https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz" gitleaks.tgz \
  && tar -xzf gitleaks.tgz gitleaks && rm -f gitleaks.tgz

echo "[+] trufflehog v3.101.0"
dl trufflehog.tgz "https://github.com/trufflesecurity/trufflehog/releases/download/v3.101.0/trufflehog_3.101.0_linux_amd64.tar.gz" trufflehog.tgz \
  && tar -xzf trufflehog.tgz trufflehog && chmod +x trufflehog && rm -f trufflehog.tgz \
  || echo "[!] trufflehog: download failed - js_scan deep tier will be skipped"

# brosck/mantra ships a bare binary (not a zip); it reads JS URLs from stdin
echo "[+] mantra v3.1 (brosck)"
dl mantra "https://github.com/brosck/mantra/releases/download/v3.1/mantra-amd64-linux" mantra \
  && chmod +x mantra \
  || echo "[!] mantra: download failed - js_scan fast tier will be skipped"

echo "[+] uro v0.5.0"
pip3 install --quiet --target "$TOOLS_DIR/_uro" uro 2>/dev/null || \
pip3 install --quiet --break-system-packages --target "$TOOLS_DIR/_uro" uro 2>/dev/null
if [[ -d "$TOOLS_DIR/_uro" ]]; then
  cat > "$TOOLS_DIR/uro" <<'LAUNCHER'
#!/bin/sh
DIR="$(dirname "$(readlink -f "$0")")/_uro"
exec python3 -c "import sys; sys.path.insert(0, '$DIR'); from uro.cli import main; main()" "$@"
LAUNCHER
  chmod +x "$TOOLS_DIR/uro"
fi

echo "[+] puredns v0.8.3"
dl puredns.tgz "https://github.com/d3mondev/puredns/releases/download/v0.8.3/puredns-linux-amd64.tar.gz" puredns.tgz \
  && tar -xzf puredns.tgz puredns && rm -f puredns.tgz

# --- tar.gz releases ------------------------------------------------------
echo "[+] gau v2.2.4"
dl gau.tgz "https://github.com/lc/gau/releases/download/v2.2.4/gau_2.2.4_linux_amd64.tar.gz" gau.tgz \
  && tar -xzf gau.tgz gau && rm -f gau.tgz

echo "[+] waybackurls v0.1.0"
dl wb.tgz "https://github.com/tomnomnom/waybackurls/releases/download/v0.1.0/waybackurls-linux-amd64-0.1.0.tgz" wb.tgz \
  && tar -xzf wb.tgz waybackurls && rm -f wb.tgz

echo "[+] ffuf v2.1.0"
dl ffuf.tgz "https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz" ffuf.tgz \
  && tar -xzf ffuf.tgz ffuf && rm -f ffuf.tgz

# --- wafw00f via pip into ~/tools (so the cache keeps it) ------------------
if command -v pip3 &>/dev/null; then
  echo "[+] wafw00f (pip -> $TOOLS_DIR)"
  # --target keeps it inside the cached tools dir; then make a launcher
  pip3 install --quiet --target "$TOOLS_DIR/_wafw00f" wafw00f 2>/dev/null || \
  pip3 install --quiet --break-system-packages --target "$TOOLS_DIR/_wafw00f" wafw00f 2>/dev/null
  if [[ -d "$TOOLS_DIR/_wafw00f" ]]; then
    cat > "$TOOLS_DIR/wafw00f" <<'LAUNCHER'
#!/bin/sh
DIR="$(dirname "$(readlink -f "$0")")/_wafw00f"
exec python3 -c "import sys; sys.path.insert(0, '$DIR'); from wafw00f.cli import main; main()" "$@"
LAUNCHER
    chmod +x "$TOOLS_DIR/wafw00f"
  else
    echo "[!] wafw00f: pip install failed - WAF stage will be skipped"
  fi
fi

# --- nmap via system apt (needs sudo) -------------------------------------
echo "[+] nmap (apt)"
$SUDO apt-get update -qq >/dev/null 2>&1 || true
$SUDO apt-get install -y -qq nmap >/dev/null 2>&1 \
  || echo "[!] nmap: install failed - ports stage will be skipped"

# --- screenshots: use headless chromium only if it installs cleanly --------
# ubuntu-latest ships a snap-based chromium that does not work in headless CI,
# so we prefer the deb package; if it is not available the screenshot stage
# is simply skipped (it is off by default anyway).
echo "[+] chromium (optional)"
$SUDO apt-get install -y -qq chromium >/dev/null 2>&1 \
  || $SUDO apt-get install -y -qq chromium-browser >/dev/null 2>&1 \
  || echo "[!] chromium: not available - screenshots stage will be skipped"

# --- amass (optional, large) ---------------------------------------------
echo "[+] amass v4.2.0 (optional)"
dl amass.zip "https://github.com/owasp-amass/amass/releases/download/v4.2.0/amass_linux_amd64.zip" amass.zip \
  && unzip -oq amass.zip && mv amass_linux_amd64/amass "$TOOLS_DIR/amass" \
  && rm -rf amass_linux_amd64 amass.zip \
  || echo "[!] amass: download failed - will be skipped"

# --- wordlists -------------------------------------------------------------
echo "[+] SecLists (shallow clone)"
if [[ ! -d "$WORDLISTS_DIR/seclists" ]]; then
  git clone --depth 1 "https://github.com/danielmiessler/SecLists.git" \
    "$WORDLISTS_DIR/seclists" >/dev/null 2>&1 || echo "[!] SecLists clone failed"
fi

# Stable paths recon.py reads from (all under seclists/ prefix - previously a bug)
if [[ -d "$WORDLISTS_DIR/seclists/Discovery" ]]; then
  cp -f "$WORDLISTS_DIR/seclists/Discovery/DNS/subdomains-top1million-5000.txt" \
        "$WORDLISTS_DIR/dns/top5000.txt" 2>/dev/null || true
  cp -f "$WORDLISTS_DIR/seclists/Discovery/DNS/subdomains-top1million-20000.txt" \
        "$WORDLISTS_DIR/dns/top20000.txt" 2>/dev/null || true
  cp -f "$WORDLISTS_DIR/seclists/Discovery/Web-Content/common.txt" \
        "$WORDLISTS_DIR/web/common.txt" 2>/dev/null || true
  cp -f "$WORDLISTS_DIR/seclists/Discovery/Web-Content/raft-small-words.txt" \
        "$WORDLISTS_DIR/web/raft-small.txt" 2>/dev/null || true
fi

echo ""
echo "=== Installed tools ==="
ls -lh "$TOOLS_DIR"
echo ""
echo "=== Wordlists ==="
ls -lh "$WORDLISTS_DIR/dns" "$WORDLISTS_DIR/web" 2>/dev/null || true
echo "[*] Done."
