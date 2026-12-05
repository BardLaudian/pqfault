#!/usr/bin/env bash
# Reproduces the Tailscale test: interop/tailscale.sh
# Two real Tailscale nodes (kernel TUN mode) joined to a local Headscale (no Tailscale account) on an isolated Docker
# network (--internal). pqfault `serve` runs in node A's network namespace, curl (OpenSSL 3.5, ML-KEM by default) in node
# B's, over the tunnel. Needs Docker with /dev/net/tun and NET_ADMIN, and a Linux pqfault binary
# (PQFAULT=path, else `pqfault` in PATH, else target/release/pqfault). Images: pinned tags (headscale/headscale,
# tailscale/tailscale); TSVER / HSVER pin other tags.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pqf=${PQFAULT:-$(command -v pqfault || echo "$here/../target/release/pqfault")}
[ -x "$pqf" ] || { echo "pqfault binary not found (set PQFAULT=)" >&2; exit 2; }
net=pqf-ix-ts; names="pqf-ix-hs pqf-ix-tsa pqf-ix-tsb pqf-ix-tssrv pqf-ix-tscli"
tmp=$(mktemp -d); chmod 755 "$tmp"
cleanup() { docker rm -f $names >/dev/null 2>&1 || true; docker network rm $net >/dev/null 2>&1 || true; pkill -x tcpdump 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT
cleanup 2>/dev/null || true; mkdir -p "$tmp"; chmod 755 "$tmp"
docker network create --internal $net >/dev/null
docker build -q -t pqf-ix-tssrv -f "$here/tailscale/Dockerfile.server" "$here/tailscale" >/dev/null 2>&1
docker build -q -t pqf-ix-tscli -f "$here/tailscale/Dockerfile.client" "$here/tailscale" >/dev/null 2>&1

HS=headscale/headscale:${HSVER:-0.29.8}; TS=tailscale/tailscale:${TSVER:-v1.104.7}
docker run -d --name pqf-ix-hs --network $net --network-alias headscale -v "$here/tailscale/headscale.yaml:/etc/headscale/config.yaml:ro" "$HS" serve >/dev/null
for _ in $(seq 60); do docker exec pqf-ix-hs headscale users list >/dev/null 2>&1 && break; sleep 1; done
docker exec pqf-ix-hs headscale users create pqf >/dev/null
key=$(docker exec pqf-ix-hs headscale preauthkeys create --user 1 --reusable --expiration 1h | tail -1)

node() {  # node NAME
  docker run -d --name "pqf-ix-$1" --hostname "$1" --network $net --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun \
    -e TS_AUTHKEY="$key" -e TS_EXTRA_ARGS="--login-server=http://headscale:8080" -e TS_USERSPACE=false -e TS_STATE_DIR=/var/lib/tailscale "$TS" >/dev/null
}
node tsa; node tsb
ipof() { for _ in $(seq 60); do i=$(docker exec "pqf-ix-$1" tailscale ip -4 2>/dev/null | head -1); [ -n "$i" ] && { echo "$i"; return; }; sleep 1; done; echo "no tailscale ip for $1" >&2; return 1; }
A=$(ipof tsa); B=$(ipof tsb)
# wait until B can reach A through the tunnel
for _ in $(seq 30); do docker exec pqf-ix-tsb tailscale ping --c 1 --timeout 2s "$A" 2>&1 | grep -q pong && break; sleep 1; done

echo "tailscale: $(docker exec pqf-ix-tsa tailscale version | head -1)   headscale: $(docker exec pqf-ix-hs headscale version 2>&1 | head -1)"
echo "pqfault: $("$pqf" --version)   client: curl in Alpine (OpenSSL 3.5)"
echo "path: $(docker exec pqf-ix-tsb tailscale ping --c 3 "$A" 2>&1 | tail -1 | cut -c1-100)"
echo "tailscale0 MTU: $(docker exec pqf-ix-tsa cat /sys/class/net/tailscale0/mtu)"

run() {  # run PERSONA
  persona=$1; out=$tmp/$persona
  docker rm -f pqf-ix-tssrv >/dev/null 2>&1 || true
  docker run -d --name pqf-ix-tssrv --network container:pqf-ix-tsa --cap-add NET_ADMIN --cap-add NET_RAW -v "$pqf:/pqfault:ro" -v "$tmp:/out" pqf-ix-tssrv \
    sh -c "tcpdump -i tailscale0 -U -w /out/$persona.pcap 'tcp port 4433' >/dev/null 2>&1 & /pqfault serve --persona $persona --listen $A:4433 > /out/$persona.srv 2>&1" >/dev/null
  for _ in $(seq 50); do grep -q listening "$out.srv" 2>/dev/null && break; sleep 0.2; done; sleep 1
  echo; echo "## persona: $persona"
  for c in "" "--curves X25519"; do
    r=$(docker run --rm --network container:pqf-ix-tsb pqf-ix-tscli sh -c "curl -sSk -m 8 $c https://$A:4433/ 2>&1 | head -1" || true)
    printf '   curl %-16s -> %s\n' "${c:-(ML-KEM default)}" "${r:-<no output>}"
  done
  sleep 1; docker exec pqf-ix-tssrv pkill -INT tcpdump 2>/dev/null || true; sleep 1
  grep -E "^==|action:|ClientHello:" "$out.srv" | sed 's/^/   server: /'
  echo "   SYN options on tailscale0: $(tcpdump -nn -r "$out.pcap" 'tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn' 2>/dev/null | grep -o 'mss [0-9]*' | sort -u | tr '\n' ' ')"
  "$pqf" analyze "$out.pcap" 2>/dev/null | grep -E "ClientHello [0-9]+ B|verdict" | sed 's/^ */   analyze: /' | cut -c1-150
}
run sink
run first-segment-only
