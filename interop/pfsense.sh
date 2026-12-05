#!/usr/bin/env bash
# Reproduces the pfSense test: interop/pfsense.sh
# A real pfSense CE 2.7.2 (the newest on Netgate's public mirror) installed to a virtual disk and run under QEMU in a privileged
# container, with its default configuration (pf firewall + NAT, no packages):
#   curl client (Alpine, OpenSSL 3.5)  --LAN 192.168.1.0/24-->  pfSense  --WAN NAT (QEMU user network)-->  pqfault serve
# Same topology as interop/opnsense.sh. The first run installs pfSense by driving its installer on the serial console
# (interop/pfsense/install.py, ~10 minutes, no KVM needed) and caches the installed disk; later runs reuse it.
# Needs Docker (privileged, /dev/net/tun), ~4 GB of cache (PFSENSE_CACHE, default ~/.cache/pqfault-pfsense) and a Linux
# pqfault binary (PQFAULT=path, else `pqfault` in PATH, else target/release/pqfault).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pqf=${PQFAULT:-$(command -v pqfault || echo "$here/../target/release/pqfault")}
[ -x "$pqf" ] || { echo "pqfault binary not found (set PQFAULT=)" >&2; exit 2; }
cache=${PFSENSE_CACHE:-$HOME/.cache/pqfault-pfsense}; mkdir -p "$cache"
f=pfSense-CE-memstick-serial-2.7.2-RELEASE-amd64.img
url=https://atxfiles.netgate.com/mirror/downloads/$f.gz
sha=bc3ee3d82b8195387114a64c3398505f238a6cb5393ae9b2d45d1bf9408ed192   # of $f.gz
docker build -q -t pqf-ix-qemu "$here/opnsense" >/dev/null 2>&1   # the same QEMU image as the OPNsense test

if [ ! -f "$cache/disk.qcow2" ]; then
  if [ ! -f "$cache/memstick.img" ]; then
    [ -f "$cache/$f.gz" ] || curl -fL -o "$cache/$f.gz" "$url"
    echo "$sha  $cache/$f.gz" | sha256sum -c - >&2
    gunzip -c "$cache/$f.gz" > "$cache/memstick.img"
  fi
  echo "installing pfSense under QEMU (no KVM, ~10 min)..." >&2
  rm -f "$cache/disk.partial"
  docker run --rm -v "$cache:/o" pqf-ix-qemu qemu-img create -q -f qcow2 /o/disk.qcow2 8G
  docker run --rm --privileged -v "$cache:/o" -v "$here/pfsense/install.py:/install.py:ro" pqf-ix-qemu python3 /install.py /o/memstick.img \
    || { rm -f "$cache/disk.qcow2"; echo "pfSense installation failed (see $cache/install.log)" >&2; exit 1; }
fi

tmp=$(mktemp -d); chmod 755 "$tmp"; names="pqf-ix-pfs pqf-ix-pfscli"
cleanup() { docker rm -f $names >/dev/null 2>&1 || true; rm -rf "$tmp"; }
trap cleanup EXIT
cleanup 2>/dev/null || true; mkdir -p "$tmp"; chmod 755 "$tmp"
docker run --rm -v "$cache:/c:ro" -v "$tmp:/o" pqf-ix-qemu qemu-img create -q -f qcow2 -b /c/disk.qcow2 -F qcow2 /o/overlay.qcow2
# NIC order matters: pfSense assigns em0 to WAN and em1 to LAN, so the QEMU user network goes first and the tap second.
docker run -d --name pqf-ix-pfs --privileged --device /dev/net/tun -v "$cache:/c:ro" -v "$tmp:/o" -v "$pqf:/pqfault:ro" pqf-ix-qemu \
  qemu-system-x86_64 -machine q35,accel=tcg -cpu qemu64 -smp 4 -m 2048 -display none -monitor none -serial file:/o/console.log \
  -drive file=/o/overlay.qcow2,format=qcow2,if=virtio \
  -netdev user,id=wan -device e1000,netdev=wan,mac=52:54:00:00:00:02 \
  -netdev tap,id=lan,ifname=tap0,script=no,downscript=no -device e1000,netdev=lan,mac=52:54:00:00:00:01 >/dev/null
echo "booting pfSense under QEMU (no KVM, ~3 min)..." >&2
for _ in $(seq 400); do grep -q 'Enter an option' "$tmp/console.log" 2>/dev/null && break; sleep 3; done
grep -q 'Enter an option' "$tmp/console.log" || { echo "pfSense did not boot" >&2; tail -5 "$tmp/console.log" >&2; exit 1; }
tr -d '\r' < "$tmp/console.log" | grep -E "WAN \(wan\)|LAN \(lan\)" | tail -2 | sed 's/^ *//; s/^/pfsense: /'
echo "pfsense: $(tr -d '\r' < "$tmp/console.log" | grep -m1 -oE 'pfSense [0-9.]+-RELEASE \(amd64\)|Welcome to pfSense [0-9.]+-RELEASE')"
docker exec pqf-ix-pfs sh -c 'ip addr add 192.168.1.10/24 dev tap0 && ip link set tap0 up && ip route add 10.0.2.2/32 via 192.168.1.1 dev tap0'
docker run -d --name pqf-ix-pfscli --network container:pqf-ix-pfs alpine:3.25.0 sh -c 'apk add -q curl && sleep 3000' >/dev/null
for _ in $(seq 60); do docker exec pqf-ix-pfscli which curl >/dev/null 2>&1 && break; sleep 0.5; done
echo "client: $(docker exec pqf-ix-pfscli curl --version | head -1 | cut -d' ' -f1-2,5-6)   pqfault: $("$pqf" --version)"
for _ in $(seq 40); do docker exec pqf-ix-pfscli sh -c 'curl -sk -m 3 --interface 192.168.1.10 https://192.168.1.1/ >/dev/null 2>&1' && break; sleep 2; done

for persona in sink hrr first-segment-only reset-unknown-group; do
  docker exec pqf-ix-pfs sh -c "(tcpdump -Z root -i tap0 -U -w /o/$persona.pcap 'tcp port 4433' >/dev/null 2>&1 &)
    (nohup /pqfault serve --persona $persona --listen 127.0.0.1:4433 > /o/$persona.srv 2>&1 &); sleep 1.5"
  echo; echo "## persona: $persona"
  for c in "" "--curves X25519" "--curves X25519:X25519MLKEM768"; do
    r=$(docker exec pqf-ix-pfscli curl -sSk -m 20 --interface 192.168.1.10 $c https://10.0.2.2:4433/ 2>&1 | head -1 | cut -c1-90 || true)
    printf '   curl %-32s -> %s\n' "${c:-(ML-KEM default)}" "${r:-<no output>}"
  done
  docker exec pqf-ix-pfs sh -c 'sleep 1; pkill -INT tcpdump; sleep 1; pkill -x pqfault; true'
  grep -E "action:|ClientHello:" "$tmp/$persona.srv" | sed 's/^ */   server: /' | cut -c1-130
  "$pqf" analyze "$tmp/$persona.pcap" 2>/dev/null | grep -E "verdict|ClientHello [0-9]+ B" | sed 's/^ */   analyze: /' | cut -c1-120
  if [ -n "${KEEP_PCAPS:-}" ]; then cp "$tmp/$persona.pcap" "$KEEP_PCAPS/pfsense-$persona.pcap"; fi
done
