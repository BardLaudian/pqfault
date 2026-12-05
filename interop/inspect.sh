#!/usr/bin/env bash
# Reproduces the "inspecting" HAProxy / nginx test: interop/inspect.sh haproxy|nginx
# Both run in TCP mode and read the ClientHello to route by SNI without terminating TLS (HAProxy: req.ssl_sni, nginx stream:
# ssl_preread); the origin is Caddy (TLS). curl -> `pqfault proxy` (faults) -> HAProxy|nginx -> Caddy. Needs Docker and a pqfault
# binary (PQFAULT=path, else `pqfault` in PATH, else target/release/pqfault). IMAGE=... pins another HAProxy/nginx version.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
case ${1:-} in
  haproxy) port=8451 img=${IMAGE:-haproxy:3.5.0} ;;
  nginx) port=8452 img=${IMAGE:-nginx:1.31.10} ;;
  *) echo "usage: $0 haproxy|nginx" >&2; exit 2 ;;
esac
pqf=${PQFAULT:-$(command -v pqfault || echo "$here/../target/release/pqfault")}
[ -x "$pqf" ] || { echo "pqfault binary not found (set PQFAULT=)" >&2; exit 2; }
tmp=$(mktemp -d); names="pqf-ix-srv pqf-ix-www pqf-ix-cli"
cleanup() { docker rm -f $names >/dev/null 2>&1 || true; pkill -x pqfault 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT
cleanup 2>/dev/null || true; mkdir -p "$tmp"; chmod 755 "$tmp"
wait_port() { for _ in $(seq 100); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened" >&2; return 1; }
docker run --rm -v "$tmp:/o" alpine:3.25.0 sh -c 'apk add -q openssl && openssl req -x509 -newkey rsa:2048 -nodes -keyout /o/k.pem \
  -out /o/c.pem -subj /CN=t.test -days 2 2>/dev/null && chmod 644 /o/*.pem'
docker run -d --rm --name pqf-ix-www --network host -v "$here/caddy/Caddyfile:/Caddyfile:ro" -v "$tmp/c.pem:/c.pem:ro" -v "$tmp/k.pem:/k.pem:ro" \
  caddy:2.11.9 caddy run --config /Caddyfile --adapter caddyfile >/dev/null
wait_port 8449
case $1 in
  haproxy) docker run -d --rm --name pqf-ix-srv --network host -v "$here/haproxy/inspect.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" "$img" >/dev/null
    version=$(docker run --rm "$img" haproxy -v | head -1) ;;
  nginx) docker run -d --rm --name pqf-ix-srv --network host -v "$here/nginx/inspect.conf:/etc/nginx/nginx.conf:ro" "$img" >/dev/null
    version=$(docker run --rm --entrypoint nginx "$img" -v 2>&1) ;;
esac
wait_port "$port"
docker run -d --rm --name pqf-ix-cli --network host -e SNI_HOST=t.test -v "$here/probe.sh:/probe.sh:ro" alpine:3.25.0 sh -c 'apk add -q curl && sleep 600' >/dev/null
for _ in $(seq 100); do docker exec pqf-ix-cli which curl >/dev/null 2>&1 && break; sleep 0.3; done
probe() { docker exec pqf-ix-cli sh /probe.sh "$@"; }
echo "server: $img ($version), TCP mode, routes on the SNI it reads from the ClientHello (3 s read limit)"
echo "origin: Caddy, SNI t.test   client: $(docker exec pqf-ix-cli curl --version | head -1 | cut -d' ' -f1-2,5-6)   pqfault: $("$pqf" --version)"
[ -n "${SWEEP:-}" ] || printf '\n%-34s | %-22s | %-24s | %s\n' "proxy fault" "ML-KEM (curl default)" "classical (--curves X25519)" "HRR (--curves X25519:X25519MLKEM768)"
row() {
  label=$1; shift
  if [ $# -gt 0 ]; then
    "$pqf" proxy --listen 127.0.0.1:4433 --upstream "127.0.0.1:$port" "$@" >/dev/null 2>&1 & pid=$!
    wait_port 4433; p=4433
  else p=$port; fi
  printf '%-34s | %-22s | %-24s | %s\n' "$label" "$(probe "$p")" "$(probe "$p" --curves X25519)" "$(probe "$p" --curves X25519:X25519MLKEM768)"
  if [ $# -gt 0 ]; then kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true; fi
}
if [ -n "${SWEEP:-}" ]; then  # SWEEP="100 250 500 1000" [SPLITS="100 200 400"] [REPS=3] [PCAP=file]: ok count per cell, instead of the table below
  reps=${REPS:-3}
  [ -z "${PCAP:-}" ] || { tcpdump -i lo -Z root -U -w "$PCAP" "tcp port $port" 2>/dev/null & tdp=$!; sleep 1; }  # PCAP=file: the fragmented leg
  printf '\nsweep: successes out of %s for ML-KEM / classical; cell = chunks x delay\n%-8s | %-10s | %-22s | %s\n' "$reps" split "delay ms" "ML-KEM (curl default)" "classical (--curves X25519)"
  for sp in ${SPLITS:-100 200 400}; do for d in $SWEEP; do
    "$pqf" proxy --listen 127.0.0.1:4433 --upstream "127.0.0.1:$port" --split "$sp" --delay-ms "$d" >/dev/null 2>&1 & pid=$!
    wait_port 4433; m=0; c=0
    for _ in $(seq "$reps"); do
      case $(probe 4433) in ok*) m=$((m+1)) ;; esac
      case $(probe 4433 --curves X25519) in ok*) c=$((c+1)) ;; esac
    done
    printf '%-8s | %-10s | %-22s | %s\n' "$sp" "$d" "$m/$reps" "$c/$reps"
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
  done; done
  [ -z "${tdp:-}" ] || { sleep 1; kill "$tdp"; wait "$tdp" 2>/dev/null || true; }
  exit 0
fi
row "(direct, no pqfault)"
row "none (through pqfault)" --split 100000
row "--split 100 --delay-ms 20" --split 100 --delay-ms 20
row "--split 1400 --delay-ms 100" --split 1400 --delay-ms 100
row "--split 200 --delay-ms 500 (slow)" --split 200 --delay-ms 500
# control: the SNI the inspector routes on is really read from the hello
printf '\ncontrol, direct, SNI other.test (must NOT route): %s\n' "$(docker exec -e SNI_HOST=other.test pqf-ix-cli sh /probe.sh "$port")"
