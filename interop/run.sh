#!/usr/bin/env bash
# Reproduces the "pqfault proxy in front of a real server" test: interop/run.sh traefik|haproxy|nginx|apache|caddy|envoy
# Needs Docker and a pqfault binary (PQFAULT=path, else `pqfault` in PATH, else target/release/pqfault).
# Images: IMAGE=... to pin another version (default: the :latest tag; envoy has none, so envoyproxy/envoy:v1.40.2).
# Everything uses the host network on 127.0.0.1: the server on its own port, pqfault proxy on :4433, curl in Alpine
# (OpenSSL 3.5, so it offers X25519MLKEM768 by default).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
case ${1:-} in
  traefik) port=8443 img=${IMAGE:-traefik:latest} ;;
  haproxy) port=8445 img=${IMAGE:-haproxy:latest} ;;
  nginx) port=8447 img=${IMAGE:-nginx:latest} ;;
  apache) port=8448 img=${IMAGE:-httpd:latest} ;;
  caddy) port=8449 img=${IMAGE:-caddy:latest} ;;
  envoy) port=8450 img=${IMAGE:-envoyproxy/envoy:v1.40.2} ;;
  *) echo "usage: $0 traefik|haproxy|nginx|apache|caddy|envoy" >&2; exit 2 ;;
esac
pqf=${PQFAULT:-$(command -v pqfault || echo "$here/../target/release/pqfault")}
[ -x "$pqf" ] || { echo "pqfault binary not found (set PQFAULT=)" >&2; exit 2; }
tmp=$(mktemp -d); chmod 755 "$tmp"; names="pqf-ix-srv pqf-ix-www pqf-ix-cli"
cleanup() { docker rm -f $names >/dev/null 2>&1 || true; pkill -x pqfault 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT
cleanup 2>/dev/null || true; mkdir -p "$tmp"; chmod 755 "$tmp"

# throwaway self-signed certificate
docker run --rm -v "$tmp:/o" alpine:latest sh -c 'apk add -q openssl && openssl req -x509 -newkey rsa:2048 -nodes -keyout /o/k.pem \
  -out /o/c.pem -subj /CN=t.test -days 2 2>/dev/null && cat /o/c.pem /o/k.pem > /o/cert.pem && chmod 644 /o/*.pem'
echo ok > "$tmp/index.html"

if [ "$1" != nginx ]; then  # Traefik and HAProxy proxy to a plain HTTP backend on :9000
  docker run -d --rm --name pqf-ix-www --network host -v "$tmp:/www:ro" python:3.12-slim python -m http.server 9000 --bind 127.0.0.1 -d /www >/dev/null
fi
case $1 in
  traefik) docker run -d --rm --name pqf-ix-srv --network host -v "$here/traefik/dyn.yml:/dyn.yml:ro" "$img" \
    --entrypoints.websecure.address=127.0.0.1:8443 --providers.file.filename=/dyn.yml --providers.file.watch=false --log.level=INFO >/dev/null
    version=$(docker run --rm "$img" version | sed -n 's/^Version: *//p') ;;
  haproxy) docker run -d --rm --name pqf-ix-srv --network host -v "$here/haproxy/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
    -v "$tmp/cert.pem:/cert.pem:ro" "$img" >/dev/null
    version=$(docker run --rm "$img" haproxy -v | head -1) ;;
  nginx) docker run -d --rm --name pqf-ix-srv --network host -v "$here/nginx/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "$tmp/c.pem:/c.pem:ro" -v "$tmp/k.pem:/k.pem:ro" "$img" >/dev/null
    version=$(docker run --rm --entrypoint nginx "$img" -v 2>&1) ;;
  apache) docker run -d --rm --name pqf-ix-srv --network host -v "$here/apache/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro" \
    -v "$tmp/c.pem:/c.pem:ro" -v "$tmp/k.pem:/k.pem:ro" "$img" >/dev/null
    version=$(docker run --rm "$img" httpd -v | head -1) ;;
  caddy) docker run -d --rm --name pqf-ix-srv --network host -v "$here/caddy/Caddyfile:/Caddyfile:ro" \
    -v "$tmp/c.pem:/c.pem:ro" -v "$tmp/k.pem:/k.pem:ro" "$img" caddy run --config /Caddyfile --adapter caddyfile >/dev/null
    version=$(docker run --rm "$img" caddy version) ;;
  envoy) docker run -d --rm --name pqf-ix-srv --network host -v "$here/envoy/envoy.yaml:/envoy.yaml:ro" \
    -v "$tmp/c.pem:/c.pem:ro" -v "$tmp/k.pem:/k.pem:ro" "$img" -c /envoy.yaml >/dev/null
    version=$(docker run --rm --entrypoint envoy "$img" --version | grep -m1 version | sed "s/^envoy *version: //") ;;
esac
wait_port() { for _ in $(seq 100); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened" >&2; docker logs pqf-ix-srv >&2; return 1; }
wait_port "$port"

docker run -d --rm --name pqf-ix-cli --network host -v "$here/probe.sh:/probe.sh:ro" alpine:latest sh -c 'apk add -q curl && sleep 600' >/dev/null
for _ in $(seq 100); do docker exec pqf-ix-cli which curl >/dev/null 2>&1 && break; sleep 0.3; done
probe() { docker exec pqf-ix-cli sh /probe.sh "$@"; }

echo "server: $img ($version)"
echo "client: $(docker exec pqf-ix-cli curl --version | head -1 | cut -d' ' -f1-2,5-6)"
echo "pqfault: $("$pqf" --version)"
printf '\n%-34s | %-22s | %-24s | %s\n' "proxy fault" "ML-KEM (curl default)" "classical (--curves X25519)" "HRR (--curves X25519:X25519MLKEM768)"
row() {  # row "label" fault-flags...
  label=$1; shift
  "$pqf" proxy --listen 127.0.0.1:4433 --upstream "127.0.0.1:$port" "$@" >/dev/null 2>&1 & pid=$!
  wait_port 4433
  printf '%-34s | %-22s | %-24s | %s\n' "$label" "$(probe 4433)" "$(probe 4433 --curves X25519)" "$(probe 4433 --curves X25519:X25519MLKEM768)"
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
}
printf '%-34s | %-22s | %-24s | %s\n' "(direct, no proxy)" "$(probe "$port")" "$(probe "$port" --curves X25519)" "$(probe "$port" --curves X25519:X25519MLKEM768)"
row "none"
row "--split 200 --delay-ms 50" --split 200 --delay-ms 50
row "--reset-unknown-group" --reset-unknown-group
row "--first-segment-bytes 1460" --first-segment-bytes 1460
row "--strip-pq" --strip-pq
