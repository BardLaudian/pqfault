#!/usr/bin/env bash
# Reproduces the OPNsense test: interop/opnsense.sh
# A real OPNsense 26.7 (FreeBSD 15.1, default pf firewall + NAT, nothing enabled) runs under QEMU in a privileged container.
#   curl client (Alpine, OpenSSL 3.5)  --LAN 192.168.1.0/24-->  OPNsense  --WAN NAT (QEMU user network)-->  pqfault serve
# The client sits on a tap device; the server listens on 127.0.0.1 and OPNsense reaches it as 10.0.2.2. Captures are taken
# on the client side (tap0). There is no KVM requirement but without it the VM is emulated: expect ~4 minutes to boot.
# Needs Docker (privileged, /dev/net/tun), ~3 GB of cache (OPNSENSE_CACHE, default ~/.cache/pqfault-opnsense) and
# a Linux pqfault binary (PQFAULT=path, else `pqfault` in PATH, else target/release/pqfault).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pqf=${PQFAULT:-$(command -v pqfault || echo "$here/../target/release/pqfault")}
[ -x "$pqf" ] || { echo "pqfault binary not found (set PQFAULT=)" >&2; exit 2; }
cache=${OPNSENSE_CACHE:-$HOME/.cache/pqfault-opnsense}; mkdir -p "$cache"
ver=26.7; name=OPNsense-$ver-serial-amd64.img
mirror=https://mirror.ams1.nl.leaseweb.net/opnsense/releases/mirror
sha=259b441646f1b0d77075a7281e368fe7f4c980360498ed6bc23740bd83c67e32   # of $name.bz2
if [ ! -f "$cache/$name" ]; then
  [ -f "$cache/$name.bz2" ] || curl -fL -o "$cache/$name.bz2" "$mirror/$name.bz2"
  echo "$sha  $cache/$name.bz2" | sha256sum -c - >&2
  bunzip2 -k "$cache/$name.bz2"
fi
tmp=$(mktemp -d); chmod 755 "$tmp"; names="pqf-ix-opn pqf-ix-opncli"
cleanup() { docker rm -f $names >/dev/null 2>&1 || true; rm -rf "$tmp"; }
trap cleanup EXIT
cleanup 2>/dev/null || true; mkdir -p "$tmp"; chmod 755 "$tmp"
docker build -q -t pqf-ix-qemu "$here/opnsense" >/dev/null 2>&1
docker run --rm -v "$cache:/c:ro" -v "$tmp:/o" pqf-ix-qemu qemu-img create -q -f qcow2 -b "/c/$name" -F raw /o/overlay.qcow2
docker run -d --name pqf-ix-opn --privileged --device /dev/net/tun -v "$cache:/c:ro" -v "$tmp:/o" -v "$pqf:/pqfault:ro" pqf-ix-qemu \
  qemu-system-x86_64 -machine q35,accel=tcg -cpu qemu64 -smp 4 -m 2048 -display none -monitor none -serial file:/o/console.log \
  -drive file=/o/overlay.qcow2,format=qcow2,if=virtio \
  -netdev tap,id=lan,ifname=tap0,script=no,downscript=no -device e1000,netdev=lan,mac=52:54:00:00:00:01 \
  -netdev user,id=wan -device e1000,netdev=wan,mac=52:54:00:00:00:02 >/dev/null
echo "booting OPNsense under QEMU (no KVM, ~4 min)..." >&2
for _ in $(seq 400); do grep -q 'login: ' "$tmp/console.log" 2>/dev/null && break; sleep 3; done
grep -q 'login: ' "$tmp/console.log" || { echo "OPNsense did not boot" >&2; tail -5 "$tmp/console.log" >&2; exit 1; }
grep -E "LAN \(em0\)|WAN \(em1\)" "$tmp/console.log" | tail -2 | sed 's/^ *//' | tr -d '\r' | sed 's/^/opnsense: /'
echo "opnsense: $(grep -m1 -oE 'OPNsense [0-9.]+ \(amd64\)' "$tmp/console.log")"
docker exec pqf-ix-opn sh -c 'ip addr add 192.168.1.10/24 dev tap0 && ip link set tap0 up && ip route add 10.0.2.2/32 via 192.168.1.1 dev tap0'
docker run -d --name pqf-ix-opncli --network container:pqf-ix-opn alpine:3.25.0 sh -c 'apk add -q curl && sleep 3000' >/dev/null
for _ in $(seq 60); do docker exec pqf-ix-opncli which curl >/dev/null 2>&1 && break; sleep 0.5; done
echo "client: $(docker exec pqf-ix-opncli curl --version | head -1 | cut -d' ' -f1-2,5-6)   pqfault: $("$pqf" --version)"
# the guest needs a moment after the login prompt before it forwards
for _ in $(seq 40); do docker exec pqf-ix-opncli sh -c 'curl -sk -m 3 --interface 192.168.1.10 https://192.168.1.1/ >/dev/null 2>&1' && break; sleep 2; done

for persona in sink hrr first-segment-only reset-unknown-group; do
  docker exec pqf-ix-opn sh -c "(tcpdump -Z root -i tap0 -U -w /o/$persona.pcap 'tcp port 4433' >/dev/null 2>&1 &)
    (nohup /pqfault serve --persona $persona --listen 127.0.0.1:4433 > /o/$persona.srv 2>&1 &); sleep 1.5"
  echo; echo "## persona: $persona"
  for c in "" "--curves X25519" "--curves X25519:X25519MLKEM768"; do
    r=$(docker exec pqf-ix-opncli curl -sSk -m 20 --interface 192.168.1.10 $c https://10.0.2.2:4433/ 2>&1 | head -1 | cut -c1-90 || true)
    printf '   curl %-32s -> %s\n' "${c:-(ML-KEM default)}" "${r:-<no output>}"
  done
  docker exec pqf-ix-opn sh -c 'sleep 1; pkill -INT tcpdump; sleep 1; pkill -x pqfault; true'
  grep -E "action:|ClientHello:" "$tmp/$persona.srv" | sed 's/^ */   server: /' | cut -c1-130
  "$pqf" analyze "$tmp/$persona.pcap" 2>/dev/null | grep -E "verdict|ClientHello [0-9]+ B" | sed 's/^ */   analyze: /' | cut -c1-120
  if [ -n "${KEEP_PCAPS:-}" ]; then cp "$tmp/$persona.pcap" "$KEEP_PCAPS/opnsense-$persona.pcap"; fi
done
