#!/usr/bin/env bash
# Reproduces "curl and OpenSSL against the personas": interop/personas.sh
# `pqfault serve` on 127.0.0.1:4433 with each persona; curl 8.23 and `openssl s_client` 3.5 (Alpine) with ML-KEM on, off and
# advertised-but-not-sent (the HelloRetryRequest case). Needs Docker and a pqfault binary (PQFAULT=path, else `pqfault`
# in PATH, else target/release/pqfault).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pqf=${PQFAULT:-$(command -v pqfault || echo "$here/../target/release/pqfault")}
[ -x "$pqf" ] || { echo "pqfault binary not found (set PQFAULT=)" >&2; exit 2; }
tmp=$(mktemp -d); trap 'docker rm -f pqf-ix-cli >/dev/null 2>&1 || true; pkill -x pqfault 2>/dev/null || true; rm -rf "$tmp"' EXIT
docker run -d --rm --name pqf-ix-cli --network host alpine:3.25.0 sh -c 'apk add -q curl openssl && sleep 600' >/dev/null
for _ in $(seq 100); do docker exec pqf-ix-cli which openssl curl >/dev/null 2>&1 && [ "$(docker exec pqf-ix-cli which curl)" ] && break; sleep 0.3; done
echo "curl: $(docker exec pqf-ix-cli curl --version | head -1 | cut -d' ' -f1-2,5-6)   openssl: $(docker exec pqf-ix-cli openssl version | cut -d' ' -f1-2)   pqfault: $("$pqf" --version)"
c() { docker exec pqf-ix-cli sh -c "curl -sSk -m 8 $1 https://127.0.0.1:4433/ 2>&1 | head -1 | cut -c1-80"; }
o() { docker exec pqf-ix-cli sh -c "echo | timeout 8 openssl s_client -connect 127.0.0.1:4433 -servername t.test $1 2>&1 | grep -E 'errno|alert|error:|Negotiated TLS1.3 group' | grep -v 'verify error' | head -1 | sed 's/^[0-9A-F]*:error:/error:/' | cut -c1-80"; }
for persona in sink reset-unknown-group first-segment-only hrr; do
  "$pqf" serve --persona $persona --listen 127.0.0.1:4433 > "$tmp/$persona.srv" 2>&1 & pid=$!
  for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/4433) 2>/dev/null && break; sleep 0.1; done
  echo; echo "## persona: $persona"
  printf '   %-44s %-12s %s\n' "client" "ML-KEM" "result"
  printf '   %-44s %-12s %s\n' "curl" "default" "$(c '')"
  printf '   %-44s %-12s %s\n' "curl --curves X25519" "off" "$(c '--curves X25519')"
  printf '   %-44s %-12s %s\n' "curl --curves X25519:X25519MLKEM768" "HRR case" "$(c '--curves X25519:X25519MLKEM768')"
  printf '   %-44s %-12s %s\n' "openssl s_client" "default" "$(o '')"
  printf '   %-44s %-12s %s\n' "openssl s_client -groups X25519" "off" "$(o '-groups X25519')"
  printf '   %-44s %-12s %s\n' "openssl s_client -groups X25519:X25519MLKEM768" "HRR case" "$(o '-groups X25519:X25519MLKEM768')"
  sleep 0.5; kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
  grep -E "ClientHello:|action:" "$tmp/$persona.srv" | sed 's/^ */   server: /' | sort | uniq -c | sort -rn | cut -c1-135
done
