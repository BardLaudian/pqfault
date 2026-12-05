#!/usr/bin/env bash
# Why Squid answers 503 in stare/bump: one stare run with --reset-unknown-group in front of the origin, printing the X-Squid-Error header, Squid access.log and cache.log. interop/squid-503.sh
# Needs Docker and a pqfault binary (PQFAULT=path, else `pqfault` in PATH, else target/release/pqfault).
# The faults hit Squid's leg to the origin. Squid is built from Alpine's package (see interop/squid/Dockerfile).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pqf=${PQFAULT:-$(command -v pqfault || echo "$here/../target/release/pqfault")}
[ -x "$pqf" ] || { echo "pqfault binary not found (set PQFAULT=)" >&2; exit 2; }
tmp=$(mktemp -d); names="pqf-ix-srv pqf-ix-sq pqf-ix-cli"
cleanup() { docker rm -f $names >/dev/null 2>&1 || true; pkill -x pqfault 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT
cleanup 2>/dev/null || true; mkdir -p "$tmp"; chmod 755 "$tmp"
wait_port() { for _ in $(seq 150); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened" >&2; return 1; }

docker run --rm -v "$tmp:/o" alpine:3.25.0 sh -c 'apk add -q openssl && openssl req -x509 -newkey rsa:2048 -nodes -keyout /o/k.pem \
  -out /o/c.pem -subj /CN=t.test -days 2 2>/dev/null && chmod 644 /o/*.pem'
docker build -q -t pqf-ix-squid "$here/squid" >/dev/null
docker run -d --rm --name pqf-ix-srv --network host -v "$here/caddy/Caddyfile:/Caddyfile:ro" -v "$tmp/c.pem:/c.pem:ro" -v "$tmp/k.pem:/k.pem:ro" \
  caddy:2.11.9 caddy run --config /Caddyfile --adapter caddyfile >/dev/null
docker run -d --rm --name pqf-ix-cli --network host alpine:3.25.0 sh -c 'apk add -q curl && sleep 900' >/dev/null
for _ in $(seq 100); do docker exec pqf-ix-cli which curl >/dev/null 2>&1 && break; sleep 0.3; done
echo "squid: $(docker run --rm pqf-ix-squid squid -v | head -1)   pqfault: $("$pqf" --version)"
for mode in peeksplice splice; do
  docker rm -f pqf-ix-sq >/dev/null 2>&1 || true
  docker run -d --rm --name pqf-ix-sq --network host pqf-ix-squid sh /start.sh "$mode" >/dev/null
  wait_port 3128
  "$pqf" proxy --listen 127.0.0.1:4433 --upstream 127.0.0.1:8449 --reset-unknown-group >/dev/null 2>&1 & pid=$!
  wait_port 4433
  echo; echo "== ssl_bump mode: $mode (peeksplice = peek+splice; splice = peek+stare+splice), --reset-unknown-group in front of the origin"
  for c in "" "--curves X25519"; do
    echo "-- curl ${c:-(ML-KEM default)} -k -sS -D- -o /dev/null -x http://127.0.0.1:3128 https://127.0.0.1:4433/"
    docker exec pqf-ix-cli sh -c "curl $c -k -sS -D- -o /dev/null -m 15 -x http://127.0.0.1:3128 https://127.0.0.1:4433/ 2>&1 | grep -iE 'HTTP/|x-squid-error|curl:'" || true
  done
  echo "-- squid access.log"; docker exec pqf-ix-sq tail -n 4 /tmp/access.log | cut -c1-200
  echo "-- squid cache.log (errors)"; docker exec pqf-ix-sq grep -iE "ERROR|handshake|SSL|TLS" /tmp/cache.log | tail -n 4 | cut -c1-220 || true
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
done
