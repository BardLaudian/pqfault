#!/usr/bin/env bash
# Reproduces the cloudflared test: interop/cloudflared.sh [seconds-per-case]
# cloudflared is a tunnel client; the tunnel itself is NOT tested. Its hidden `--edge host:port` flag points it at pqfault
# instead of Cloudflare's edge, with a made-up token, on a Docker network with no route out (--internal), so nothing
# reaches Cloudflare. Needs Docker and a pqfault binary (PQFAULT=path, else `pqfault` in PATH, else target/release/pqfault);
# the binary is mounted into an Ubuntu container, so it must be a Linux build. IMAGE=... pins another cloudflared.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
secs=${1:-12}
img=${IMAGE:-cloudflare/cloudflared:2026.12.0}
pqf=${PQFAULT:-$(command -v pqfault || echo "$here/../target/release/pqfault")}
[ -x "$pqf" ] || { echo "pqfault binary not found (set PQFAULT=)" >&2; exit 2; }
net=pqf-ix-cf; srv=pqf-ix-edge; cfd=pqf-ix-cfd
cleanup() { docker rm -f $srv $cfd >/dev/null 2>&1 || true; docker network rm $net >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup; docker network create --internal $net >/dev/null
# a made-up tunnel token: {"a": account, "t": tunnel id, "s": secret}
token=$(printf '{"a":"0123456789abcdef0123456789abcdef","t":"00000000-0000-0000-0000-000000000000","s":"%s"}' "$(printf 'pqfault-not-a-secret-0123456789' | base64)" | base64 -w0)

echo "cloudflared: $(docker run --rm "$img" --version)"
echo "pqfault: $("$pqf" --version)"
echo "each case runs ${secs}s; counts are what the pqfault 'edge' saw"

# case LABEL PROTOCOL SERVER-COMMAND...   (the server command runs inside the Ubuntu container)
case_() {
  label=$1; proto=$2; shift 2
  docker run -d --rm --name $srv --network $net -v "$pqf:/pqfault:ro" ubuntu:24.04 sh -c "$*" >/dev/null
  sleep 1
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $srv)
  docker run -d --rm --name $cfd --network $net "$img" tunnel --no-autoupdate --edge "$ip:4433" --protocol "$proto" \
    --edge-ip-version 4 run --token "$token" >/dev/null
  sleep "$secs"
  logs=$(docker logs $srv 2>&1)
  echo
  echo "## $label  (--protocol $proto)"
  echo "   connections seen by the edge: $(echo "$logs" | grep -c '"action"')"
  { echo "$logs" | grep -oE '"(wire_bytes|sni)":[^,]*|"action":"[^"]{0,60}' | sort | uniq -c | sort -rn | head -5 | sed 's/^/   /'; } || true
  # strip timestamps and the per-connection source port so identical errors group together
  { docker logs $cfd 2>&1 | grep -E " ERR " | sed -E 's/^[^ ]+ //; s/[0-9.]+:[0-9]+->/->/; s/ip=[0-9.]+//' | cut -c1-150 | sort | uniq -c | sort -rn | head -2 | sed 's/^/   cloudflared: /'; } || true
  docker rm -f $srv $cfd >/dev/null 2>&1
}
S='/pqfault serve --listen 0.0.0.0:4433 --json --persona'
case_ "TCP, sink" http2 "$S sink"
case_ "TCP, first-segment-only" http2 "$S first-segment-only"
case_ "TCP, reset-unknown-group" http2 "$S reset-unknown-group"
case_ "QUIC, sink" quic "/pqfault quic --listen 0.0.0.0:4433 --json --persona sink"
case_ "QUIC, first-datagram-only" quic "/pqfault quic --listen 0.0.0.0:4433 --json --persona first-datagram-only"
case_ "auto: QUIC dropped, TCP reset" auto "/pqfault quic --listen 0.0.0.0:4433 --json --persona first-datagram-only & $S reset-unknown-group"
