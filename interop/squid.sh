#!/usr/bin/env bash
# Reproduces the Squid test: curl -> Squid (TLS inspection) -> `pqfault proxy` -> Caddy origin. interop/squid.sh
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

docker run --rm -v "$tmp:/o" alpine:latest sh -c 'apk add -q openssl && openssl req -x509 -newkey rsa:2048 -nodes -keyout /o/k.pem \
  -out /o/c.pem -subj /CN=t.test -days 2 2>/dev/null && chmod 644 /o/*.pem'
docker build -q -t pqf-ix-squid "$here/squid" >/dev/null
docker run -d --rm --name pqf-ix-srv --network host -v "$here/caddy/Caddyfile:/Caddyfile:ro" -v "$tmp/c.pem:/c.pem:ro" -v "$tmp/k.pem:/k.pem:ro" \
  caddy:latest caddy run --config /Caddyfile --adapter caddyfile >/dev/null
wait_port 8449
docker run -d --rm --name pqf-ix-cli --network host -v "$here/probe.sh:/probe.sh:ro" alpine:latest sh -c 'apk add -q curl && sleep 900' >/dev/null
for _ in $(seq 100); do docker exec pqf-ix-cli which curl >/dev/null 2>&1 && break; sleep 0.3; done
probe() { docker exec pqf-ix-cli sh /probe.sh "$@" -x http://127.0.0.1:3128; }

echo "origin: $(docker run --rm caddy:latest caddy version | cut -d' ' -f1)"
echo "squid: $(docker run --rm pqf-ix-squid squid -v | head -1)"
echo "client: $(docker exec pqf-ix-cli curl --version | head -1 | cut -d' ' -f1-2,5-6)"
echo "pqfault: $("$pqf" --version)"
for mode in peeksplice splice bump; do
  docker rm -f pqf-ix-sq >/dev/null 2>&1 || true
  docker run -d --rm --name pqf-ix-sq --network host pqf-ix-squid sh /start.sh "$mode" >/dev/null
  wait_port 3128
  case $mode in peeksplice) d="peek + splice" ;; splice) d="peek + stare + splice" ;; bump) d="peek + stare + bump" ;; esac
  printf '\n== ssl_bump: %s\n%-34s | %-22s | %s\n' "$d" "proxy fault" "ML-KEM (curl default)" "classical (--curves X25519)"
  printf '%-34s | %-22s | %s\n' "(direct, no pqfault)" "$(probe 8449)" "$(probe 8449 --curves X25519)"
  row() {
    label=$1; shift
    "$pqf" proxy --listen 127.0.0.1:4433 --upstream 127.0.0.1:8449 "$@" >/dev/null 2>&1 & pid=$!
    wait_port 4433
    printf '%-34s | %-22s | %s\n' "$label" "$(probe 4433)" "$(probe 4433 --curves X25519)"
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
  }
  row "none"
  row "--split 200 --delay-ms 20" --split 200 --delay-ms 20
  row "--reset-unknown-group" --reset-unknown-group
  row "--first-segment-bytes 1460" --first-segment-bytes 1460
  row "--strip-pq" --strip-pq
done
