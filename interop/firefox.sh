#!/usr/bin/env bash
# Reproduces "Firefox with and without ML-KEM": interop/firefox.sh
# Headless Firefox (Alpine package) against `pqfault serve --persona first-segment-only` on 127.0.0.1:4433, once with its defaults
# and once with `security.tls.enable_kyber=false`. Captures on loopback (needs tcpdump and permission to capture on the host; set
# KEEP_PCAPS=dir to keep the captures). Needs Docker and a pqfault binary (PQFAULT=path, else `pqfault` in PATH, else target/release/pqfault).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pqf=${PQFAULT:-$(command -v pqfault || echo "$here/../target/release/pqfault")}
[ -x "$pqf" ] || { echo "pqfault binary not found (set PQFAULT=)" >&2; exit 2; }
tmp=$(mktemp -d); chmod 755 "$tmp"
trap 'docker rm -f pqf-ix-ff >/dev/null 2>&1 || true; pkill -x pqfault 2>/dev/null || true; pkill -x tcpdump 2>/dev/null || true; rm -rf "$tmp"' EXIT
docker run -d --rm --name pqf-ix-ff --network host alpine:3.25.0 sh -c 'apk add -q firefox && sleep 900' >/dev/null
for _ in $(seq 300); do docker exec pqf-ix-ff which firefox >/dev/null 2>&1 && break; sleep 1; done
echo "firefox: $(docker exec pqf-ix-ff firefox --version 2>/dev/null | head -1)   pqfault: $("$pqf" --version)"
run() {  # run LABEL PREF-LINE
  label=$1; name=$2
  docker exec pqf-ix-ff sh -c "rm -rf /p && mkdir /p && cat > /p/user.js <<'PREFS'
user_pref(\"network.captive-portal-service.enabled\", false);
user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);
user_pref(\"app.update.enabled\", false);
user_pref(\"browser.shell.checkDefaultBrowser\", false);
$3
PREFS"
  "$pqf" serve --persona first-segment-only --listen 127.0.0.1:4433 > "$tmp/$name.srv" 2>&1 & pid=$!
  tcpdump -Z root -i lo -U -w "$tmp/$name.pcap" 'tcp port 4433' >/dev/null 2>&1 & td=$!
  sleep 1
  docker exec -e MOZ_HEADLESS=1 pqf-ix-ff sh -c "timeout 40 firefox --headless --no-remote --profile /p --screenshot /tmp/x.png https://127.0.0.1:4433/ >/dev/null 2>&1 || true"
  sleep 1; kill -INT $td 2>/dev/null; wait $td 2>/dev/null || true; kill $pid 2>/dev/null; wait $pid 2>/dev/null || true
  echo; echo "## $label"
  grep -E "ClientHello:|action:" "$tmp/$name.srv" | sed 's/^ */   server: /' | sort | uniq -c | sort -rn | head -6 | cut -c1-135
  "$pqf" analyze "$tmp/$name.pcap" 2>/dev/null | grep -E "verdict" | sort | uniq -c | sed 's/^ */   analyze: /'
  [ -z "${KEEP_PCAPS:-}" ] || cp "$tmp/$name.pcap" "$KEEP_PCAPS/firefox-$name.pcap"
}
run "Firefox defaults (ML-KEM on)" mlkem 'user_pref("security.tls.enable_kyber", true);'
run "Firefox with security.tls.enable_kyber=false" classical 'user_pref("security.tls.enable_kyber", false);'
