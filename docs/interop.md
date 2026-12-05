# Interop results

What pqfault was run against, and what the repository can back up. **Date** is the commit that added the evidence.
Everything ran on one machine (Linux, Docker, loopback or network namespaces), not on a production network.

## Backed by evidence in the repository

| Client / server | Version | Result | Evidence | Date |
|---|---|---|---|---|
| Go `crypto/tls` client vs `first-segment-only` | Go 1.27 | ML-KEM hello (1510 B) is reset; with `GODEBUG=tlsmlkem=0` (288 B) it gets `handshake_failure` | `tests/fixtures/go-mlkem.bin`, `go-classical.bin`, `go-mlkem-reset.pcap`, `go-classical-alert.pcap`; the CI `interop` job reruns it on every push | 2026-12-04 |
| Go client vs `sink` and `hrr` | Go 1.27 | captured ClientHello and server reaction | `go-mlkem-sink.pcap`, `go-mlkem-hrr.pcap` | 2026-12-04 |
| OpenSSL 3.5 client vs `hrr` persona | OpenSSL 3.5.10 | valid HelloRetryRequest round trip (307 B first hello with only an x25519 share, then 1491 B with ML-KEM) | `openssl-hrr.pcap` | 2026-12-04 |
| Traefik, HelloRetryRequest | Traefik 3.8, clients OpenSSL 3.5 / curl 8.23 | answers with an HRR for X25519MLKEM768; both clients retry and finish with X25519MLKEM768 (`hrr-ok`) | `traefik-hrr.pcap` | 2026-12-04 |
| Chromium vs `reset-unknown-group` | Chromium 158 | sends ML-KEM by default (1899-1995 B), gets `ERR_CONNECTION_RESET` | `chromium-mlkem-reset.pcap` | 2026-12-04 |
| Firefox vs `reset-unknown-group` | Firefox 161 | sends ML-KEM by default (1858-1869 B), reset (seen on the server side; headless Firefox reports no error) | `firefox-mlkem-reset.pcap` | 2026-12-04 |
| Path MTU split through WireGuard | WireGuard, `wg0` MTU 1420 | the 1510 B hello travels as two segments [1368, 142]; `analyze` says `reset-split-hello` | `wireguard-mtu-split.pcap` | 2026-12-04 |
| `pqfault proxy` in front of Traefik 3.8.0, HAProxy 3.5.0, nginx 1.31.10, Apache 2.4.71, Caddy 2.11.9, Envoy 1.40.2 | curl 8.23 / OpenSSL 3.5.10 | no fault and `--split 200 --delay-ms 50`: X25519MLKEM768 negotiated; `--reset-unknown-group` and `--first-segment-bytes 1460`: ML-KEM client reset, classical ok; `--strip-pq`: `decryption failed or bad record mac`; HRR client survives everything except `--strip-pq` | `interop/run.sh <server>` (configs in `interop/`), output in `interop/results/<server>.txt` | 2026-12-04 |
| the same in front of older versions: Traefik 2.10.7, HAProxy 2.8.33, nginx 1.18.0, Apache 2.4.46, Caddy 2.6.4, Envoy 1.27.0 | curl 8.23 / OpenSSL 3.5.10 | same faults, same results, except that all but HAProxy 2.8 have no ML-KEM and negotiate **x25519** (HAProxy 2.8 links OpenSSL 3.5 and still negotiates X25519MLKEM768); nginx 1.18 answers `--strip-pq` with a TLS alert instead of `bad record mac` | `IMAGE=<old image> interop/run.sh <server>`, output in `interop/results/<server>-old.txt` | 2026-12-04 |
| Squid as a TLS-inspecting proxy in front of Caddy | Squid 7.8 (Alpine package), curl 8.23 / OpenSSL 3.5.10 | `peek + splice`: ML-KEM client fails under `--reset-unknown-group`, `--first-segment-bytes 1460` and `--strip-pq`, classical client ok; `peek + stare + splice` and `bump`: Squid re-originates the connection, so **both clients get a 503** under those same faults; no fault and `--split`: ok in all three | `interop/squid.sh` (Dockerfile and config in `interop/squid/`), output in `interop/results/squid.txt`, rerun with pqfault 1.0.8 (matrix identical); the 503 is Squid's own `ERR_SECURE_CONNECT_FAIL 104` (`interop/squid-503.sh`, `interop/results/squid-503.txt`) | 2026-12-05 |
| Tailscale tunnel (path MTU 1280) | Tailscale 1.104.7, Headscale 0.29.8, curl 8.23 / OpenSSL 3.5.10 | personas behave as on loopback through the tunnel: `first-segment-only` resets the ML-KEM client and sends `handshake_failure` to the classical one; `sink` closes both. MSS 1240 negotiated, but the capture shows the 1542 B hello as **one** segment (the TUN merges segments), so the split itself is not shown | `interop/tailscale.sh`, output in `interop/results/tailscale.txt` | 2026-12-04 |
| cloudflared as a TLS client (`--edge`, made-up token, no route out; the tunnel itself is **not** tested) | cloudflared 2026.12.0 | ClientHello 1467 B over TCP (1470 B probe) and 1506-1513 B over QUIC; fails with `TLS handshake with edge error: EOF` (`sink`) or `connection reset by peer` (the two reset personas); QUIC times out with `no recent network activity`; `auto` tries QUIC then TCP | `interop/cloudflared.sh`, output in `interop/results/cloudflared.txt` | 2026-12-04 |
| OPNsense 26.7 default firewall (pf + NAT, nothing else enabled), client on its LAN, `pqfault serve` behind its NAT | OPNsense 26.7 (FreeBSD 15.1) under QEMU without KVM, curl 8.23 / OpenSSL 3.5.10 | **does not interfere**: the 1542 B ML-KEM ClientHello reaches the server intact (split by the client as [1460, 82]) and gets exactly the reaction of the persona, same as the 517 B classical one and the 1494 B retry after an HRR; no reset or drop is added | `interop/opnsense.sh`, output in `interop/results/opnsense.txt`, capture `tests/fixtures/opnsense-lan-split.pcap` (test `real_opnsense_lan_split`) | 2026-12-05 |
| pfSense CE 2.7.2 default firewall (pf + NAT, no packages), client on its LAN, `pqfault serve` behind its NAT | pfSense CE 2.7.2 (FreeBSD 14.0-CURRENT) under QEMU without KVM, curl 8.23 / OpenSSL 3.5.10 | **does not interfere**, same as OPNsense: the 1542 B ML-KEM hello arrives intact (client split [1460, 82]), every persona reacts as on loopback, the 1494 B retry after an HRR passes; the matrix in `results/` is byte-identical to the OPNsense one | `interop/pfsense.sh` (installs pfSense by driving its installer, `interop/pfsense/install.py`), output in `interop/results/pfsense.txt` | 2026-12-05 |
| HAProxy and nginx **inspecting** the ClientHello (TCP mode, routing on the SNI they read, TLS not terminated), in front of Caddy | HAProxy 3.5.0 and 2.8.33 (`req.ssl_sni`), nginx 1.31.10 and 1.18.0 (`stream` + `ssl_preread`); curl 8.23 / OpenSSL 3.5.10 | all four parse the 1542 B ML-KEM hello and route it, also when `pqfault proxy` splits it (`--split 100 --delay-ms 20`, `--split 1400 --delay-ms 100`). They fail only on a **slow** split (`--split 200 --delay-ms 500`, 4 s) because it exceeds their 3 s read limit: the ML-KEM client fails, the classical one (3 chunks, 1 s) passes. A control with another SNI is not routed, so the inspection is real. Rerun with pqfault 1.0.8 (matrix identical). A sweep of 3 splits x 4 delays x 3 repetitions on HAProxy 3.5.0 and nginx 1.31.10 fits one rule: fail when chunks x delay >= 3000 ms (48 of 48 cells; see [the finding](findings/2026-12-05-sni-routing-read-limit.md)) | `interop/inspect.sh haproxy/nginx` (`SWEEP="100 250 500 1000"` for the sweep, `PCAP=` to capture) (configs `interop/{haproxy,nginx}/inspect.*`), output in `interop/results/{haproxy,nginx}-inspect.txt`, `*-inspect-old.txt`, `*-inspect-sweep.txt`, `haproxy-inspect-slow.pcap` (+ `-analyze.txt`) | 2026-12-05 |
| curl 8.23 and `openssl s_client` 3.5 against the four personas, ML-KEM on, off and advertised-but-not-sent | curl 8.23.0, OpenSSL 3.5.10 | ML-KEM clients are reset by `first-segment-only` and `reset-unknown-group` (openssl `errno=104`), classical clients get the alert or an EOF; `hrr` gives `bad key share` when the client already sent the ML-KEM share (protocol violation) and a valid retry (1491 B openssl, 1494 B curl) when it only advertised it. Hello sizes at the server: curl 1542 B, openssl 1539 B, classical 517 B | `interop/personas.sh`, output in `interop/results/personas.txt`; HRR capture `openssl-hrr.pcap` | 2026-12-05 |
| Firefox with and without ML-KEM against `first-segment-only` | Firefox 161.0.1 (Alpine), `security.tls.enable_kyber` true / false | default: 1858-1869 B hello, reset every time; with ML-KEM off: 647 B hello, passes the check and gets `handshake_failure` | `interop/firefox.sh`, output in `interop/results/firefox.txt`; capture `tests/fixtures/firefox-classical-alert.pcap` (test `real_firefox_without_mlkem_passes_the_check`) | 2026-12-05 |
| quic-go client, QUIC Initial | quic-go (Go 1.27) | **captured**, not tested against a firewall: 1519 B ClientHello over two 1280 B Initial datagrams | `quic-mlkem-1.bin`, `quic-mlkem-2.bin` (parsed in the tests) | 2026-12-04 |

## Not tested

Not tested at all: HAProxy or nginx inspecting anything beyond the SNI (ALPN or JA3 rules), Suricata enabled in OPNsense (I tried IPS mode with the ET Open rules in a 3 GB QEMU guest and the kernel killed `suricata` for lack of memory, even with two small rulesets, so there is no result; pfSense ships no IDS/proxy package by default and none was installed), a FortiGate or any other commercial middlebox, browsers over QUIC, QUIC v2, pcapng captures.

## Details

The notes below are the full write-ups of the rows above. Where a note mentions something beyond what the script or fixture covers, it says so.

### Backed by evidence

#### Go 1.27 (`crypto/tls`)

The Go ClientHello with X25519MLKEM768 is 1510 B (`tests/fixtures/go-mlkem.bin`); with
`GODEBUG=tlsmlkem=0` it is 288 B (`go-classical.bin`). Against `first-segment-only`:

- default Go: `connection reset by peer`
- `GODEBUG=tlsmlkem=0`: `remote error: tls: handshake failure` (it passed the check)

#### Chromium 158 and Firefox 161

Both send X25519MLKEM768 by default, in a ClientHello of 1.9 KB (Chromium 1899-1995 B, random padding and
GREASE; Firefox 1858-1869 B). Against `first-segment-only` and `reset-unknown-group` Chromium gets
`ERR_CONNECTION_RESET`. Firefox is reset too: I only saw that on the server side, because headless Firefox
does not report the error. With ML-KEM off in Firefox (`security.tls.enable_kyber=false`, `interop/firefox.sh`, capture `firefox-classical-alert.pcap`) the ClientHello is
647 B and it passes the `first-segment-only` check. Chromium 158 has no flag or policy left to turn ML-KEM off,
so there is no classical Chromium result. Captures: `tests/fixtures/{chromium,firefox}-mlkem-reset.pcap`
(loopback, so one segment each).

#### Through WireGuard (real segmentation from the path MTU)

WireGuard itself has no TLS handshake to inspect, so there is nothing for pqfault to break in it. It is useful for
something else: a path with a smaller MTU splits the ClientHello for real. Two network namespaces joined by a
WireGuard tunnel (`wg0` MTU 1420), `serve` on one side, the Go client on the other, capture on `wg0`:

- The 1510 B ML-KEM ClientHello travels in **two segments, [1368, 142]**; the 288 B classical one in one.
  `analyze` reads the capture (raw IP link type) and says `reset-split-hello` for `first-segment-only` and
  `server-alert` for the classical client, as on loopback. Capture: `tests/fixtures/wireguard-mtu-split.pcap`.
- The server's `reads` still showed `[1510]`: the kernel coalesced the two segments before `read()`, which is the
  limit already noted for `serve`. Use the capture, not `reads`, to see real segment boundaries.
- A tunnel MTU of 1420 leaves 1368 B in the first segment, under the 1460 B that `first-segment-only` assumes, so
  a middlebox that only reads the first segment could fail on a ClientHello between 1369 and 1460 B (inference, not tested).

#### Traefik and HelloRetryRequest

A client that advertises ML-KEM but only sends an x25519 key share (`openssl s_client -groups X25519:X25519MLKEM768`,
`curl --curves X25519:X25519MLKEM768`) makes Traefik 3.8 (Go 1.27) answer with a HelloRetryRequest for X25519MLKEM768.
Both clients retry and finish the handshake with **X25519MLKEM768**; `analyze` calls it `hrr-ok` and reads
`HelloRetryRequest > ServerHello > encrypted data`. This is the first complete HRR capture against a real server:
`tests/fixtures/traefik-hrr.pcap` (loopback; the third flow in it is the default ClientHello, with no HRR).

Through `pqfault proxy` in front of Traefik (reproducible with `interop/run.sh traefik`, last column of its output), the HRR handshake still completes with `--split 100 --delay-ms 20`,
`--reset-unknown-group` and `--first-segment-bytes 1460`: the first ClientHello (307 B, x25519 share only) is small
and has no unknown key share. `--strip-pq` removes ML-KEM from the first ClientHello, so openssl fails with
`bad record MAC`; curl fails the same way (`decryption failed or bad record mac`).

Limit: the proxy applies its faults to the first ClientHello of a connection only. The retry after the HRR (1.4 KB,
with the ML-KEM share) goes through untouched, so a device that resets the *second* ClientHello is not modelled.


#### HAProxy and nginx reading the ClientHello

The other HAProxy and nginx runs terminate TLS, so they only see the hello through their TLS library. These two are configured the way an SNI-routing
passthrough is: HAProxy in `mode tcp` with `tcp-request inspect-delay 3s` and `use_backend ... if { req.ssl_sni -i t.test }`, nginx with a `stream`
server using `ssl_preread on` and `preread_timeout 3s`. Both parse the ClientHello themselves and forward the untouched TCP stream to a Caddy origin.
Anything they cannot read within 3 s, or with another SNI, goes nowhere.

- A 1542 B ML-KEM hello is parsed and routed by all four versions, whole or split into 100 or 1400 B pieces. Size is not the problem; neither is the
  unknown group.
- The one thing that breaks is **time**: a slow split that takes 4 s to deliver the hello (8 chunks, 500 ms apart) is past the read limit, so the ML-KEM
  client is dropped while the classical one, 3 chunks in 1 s, passes. A device with a short inspect delay is therefore a real risk for the bigger hello
  when the path is slow or fragmented; the limits used here (3 s) are mine, not defaults (HAProxy has none by default, nginx's `preread_timeout` is 30 s).
- The time limit is a rule, not luck: `pqfault proxy` sleeps before every chunk (including the first), so the hello is complete after chunks x delay,
  and in the sweep a connection fails exactly when that reaches the 3 s limit (ML-KEM 1542 B = 16/8/4 chunks at `--split` 100/200/400, classical 517 B = 6/3/2).
  The limit is a setting I chose, the delay is artificial: this is not a bug in HAProxy or nginx. Details and caveats:
  [findings/2026-12-05-sni-routing-read-limit.md](findings/2026-12-05-sni-routing-read-limit.md).
- The HRR client works because only the first, 307 B, hello is faulted by the proxy and it is read in time.
- Not tested: other inspection rules (ALPN, JA3, group allow-lists), which HAProxy and nginx can express but the plain SNI routing here does not use.

#### OPNsense (a stock firewall)

OPNsense 26.7 (FreeBSD 15.1-RELEASE-p1) booted from the official `serial` image in live mode, under QEMU 8.2 **without KVM** (emulated, about
four minutes to boot). Two virtual NICs: LAN `em0` 192.168.1.1/24 on a tap device where the curl client lives, WAN `em1` on QEMU's user network, where
`pqfault serve` is reached as 10.0.2.2 (OPNsense NATs LAN to WAN). Nothing was changed from the image defaults: pf has `scrub in all fragment reassemble`
(it reassembles IP fragments, not TCP streams), the usual anti-spoof blocks, and LAN is allowed out.

- The ML-KEM ClientHello (1542 B) crosses it intact. The client's own TCP segmentation splits it as [1460, 82]; the server sees `reads: [1460, 82]`, so
  OPNsense neither coalesced nor dropped it. Every persona reacted exactly as it does on loopback (`sink` closes, `hrr` asks for a retry and gets a 1494 B
  second hello, `first-segment-only` and `reset-unknown-group` reset the ML-KEM client).
- What this says: a stateful packet filter that does not inspect TLS is not the problem. It says nothing about OPNsense with an inspecting feature turned on:
  Suricata (installed, IDS/IPS off by default), the Squid plugin or a commercial plugin. I did not enable or test any of those, and the default
  Suricata rule sets would still have to be downloaded and may well not block ML-KEM.
- The capture is on the client side of the firewall (`tap0`), so the split is the client's, not OPNsense's. `tests/fixtures/opnsense-lan-split.pcap` is a second
  real two-segment capture next to the WireGuard one.
- Caveats: emulated CPU (timing says nothing about real hardware), live mode rather than an installed system, one client (curl), one run per case.

#### pfSense (a second stock firewall)

pfSense CE 2.7.2 (the newest release on Netgate's public mirror; 2.8 is not downloadable without an account), installed with its serial memstick image onto
an 8 GB virtual disk under QEMU **without KVM**, same topology as the OPNsense run (curl on the LAN tap, `pqfault serve` behind the NAT) and default
settings, no packages. The installer is driven by `interop/pfsense/install.py` over the serial console (UFS, entire disk); the installed disk is cached and
reused. The first run takes about 10 minutes to install and 3 to boot.

- Result: the same as OPNsense, line for line. The ML-KEM ClientHello (1542 B, split [1460, 82] by the client) arrives intact, the personas react as on
  loopback, and the 1494 B second hello after an HRR passes. pfSense and OPNsense both run FreeBSD's `pf`, so this is one packet filter seen twice, not two
  independent implementations.
- Same caveats as OPNsense: emulated CPU, client-side capture, a single client, one run per case, and nothing that inspects TLS was enabled. I did not keep a
  pfSense pcap because it would add nothing over `opnsense-lan-split.pcap`.
- Gotcha for anyone reproducing this: killing QEMU right after the installer reboots corrupts the disk's boot (boot2 then reports `No /boot/kernel/kernel`);
  the installer script quits QEMU cleanly through its monitor.

### Other write-ups

#### OpenSSL 3.5.10 and curl 8.23 (Alpine)

Reproduced with `interop/personas.sh` (measured sizes there: curl 1542 B, openssl 1539 B, second hello 1491 B openssl / 1494 B curl).

Both send X25519MLKEM768 by default: a 1542 B ClientHello (curl, 517 B with `--curves X25519`; `openssl s_client`
1539 B). Against the personas:

| persona | default (ML-KEM) | classical (`-groups X25519` / `--curves X25519`) |
|---|---|---|
| `first-segment-only` | `connection reset by peer` (openssl `errno=104`) | `handshake failure` alert |
| `reset-unknown-group` | `connection reset by peer` | closed (EOF) |
| `hrr` | `bad key share`: both already sent the ML-KEM share, so the HRR is a protocol violation | same |
| `hrr`, with `-groups X25519:X25519MLKEM768` / `--curves X25519:X25519MLKEM768` | retries with a 1491 B (openssl) / 1494 B (curl) ClientHello carrying the ML-KEM share | |

The last row is a valid HelloRetryRequest round trip (first ClientHello 307 B with only an x25519 share);
`tests/fixtures/openssl-hrr.pcap` is the capture. The system OpenSSL 3.0 and curl 8.5 have no ML-KEM.

#### In front of a real Traefik, HAProxy, nginx, Apache, Caddy and Envoy

The core of this table is reproduced by `interop/run.sh`. The extras (`--split 1`, `--split 20 --delay-ms 2`, 1-byte writes from Go, the Go 1.21/1.20 clients) were run by hand and are not covered by it.

`pqfault proxy` between the clients and a real Traefik, HAProxy, nginx, Apache httpd, Caddy or Envoy (TLS termination),
Go and OpenSSL 3.5 / curl 8.23 clients with ML-KEM on and off.

| Traefik | Go in it | no fault, `--split 200 --delay-ms 50` | `--reset-unknown-group`, `--first-segment-bytes 1460` | `--strip-pq` |
|---|---|---|---|---|
| 3.8.0 | 1.27.4 | ok, **X25519MLKEM768** (also with 1-byte writes) | ML-KEM clients reset, classical clients ok | `bad record MAC` (ML-KEM clients) |
| 2.10.7 | 1.21.5 (no ML-KEM) | ok, falls back to **X25519** | ML-KEM clients reset | not run |
| HAProxy 3.5.0 | OpenSSL 3.5.9 | ok, **X25519MLKEM768** (also `--split 20 --delay-ms 2`) | ML-KEM clients reset, classical clients ok | `bad record MAC` (ML-KEM clients) |
| HAProxy 2.8.33 | OpenSSL 3.5.9 | ok, **X25519MLKEM768** | ML-KEM clients reset | not run |
| nginx 1.31.10 | OpenSSL 3.5.9 | ok, **X25519MLKEM768** (also `--split 20 --delay-ms 2`) | ML-KEM clients reset, classical clients ok | `bad record MAC` (ML-KEM clients) |
| nginx 1.18.0 | OpenSSL 1.1.1d (2019, no ML-KEM) | ok, falls back to **X25519** (also `--split 20 --delay-ms 2`) | not run | not run |
| Apache 2.4.71 | OpenSSL 3.5.9 | ok, **X25519MLKEM768** (also `--split 20 --delay-ms 2`) | ML-KEM clients reset, classical clients ok | `bad record MAC` (ML-KEM clients) |
| Apache 2.4.46 | OpenSSL 1.1.1d (no ML-KEM) | ok, falls back to **X25519** (also `--split 20 --delay-ms 2`) | not run | not run |
| Caddy 2.11.9 | Go 1.27 | ok, **X25519MLKEM768** (also `--split 1`) | ML-KEM clients reset, classical clients ok | `bad record MAC` (ML-KEM clients) |
| Caddy 2.6.4 | Go 1.20 (no ML-KEM) | ok, falls back to **X25519** (also `--split 20 --delay-ms 2`) | not run | not run |
| Envoy 1.40.2 | BoringSSL | ok, **X25519MLKEM768** (also `--split 1`) | ML-KEM clients reset, classical clients ok | `bad record MAC` (ML-KEM clients) |
| Envoy 1.27.0 | BoringSSL (2023, no ML-KEM) | ok, falls back to **X25519** (also `--split 20 --delay-ms 2`) | not run | not run |

So none of them is the problem: a ClientHello split across segments is reassembled fine, and an old
Traefik, nginx, Apache, Caddy or Envoy that does not know ML-KEM ignores the group and negotiates X25519. The failures need something in
front of it that inspects the ClientHello, which is what the faults model; this test does not show that such a
device exists on your path. (`--split 1 --delay-ms 5` made curl time out, only because 1510 writes take 7.5 s.)

#### Through Tailscale

Reproduced with `interop/tailscale.sh`, which uses curl (OpenSSL 3.5) as the client; the write-up below was first done with the Go client and gave the same behaviour. The script does not cover the capture caveats below beyond the MSS and the single merged segment.

Two real Tailscale 1.104.7 nodes (kernel TUN mode, `TS_USERSPACE=false`) joined to a local Headscale 0.29.8 control
server (no Tailscale account), `serve` on one node and the Go client on the other, over the direct path.
`tailscale0` has MTU 1280 and the TCP handshake negotiates **MSS 1240**, so any ClientHello over 1240 B (the
1510 B ML-KEM one) has to be split in two; that is 128 B less room than the WireGuard example above.

- The personas behave as on loopback through the tunnel: `first-segment-only` resets the ML-KEM client and sends
  `handshake_failure` to the classical one; `sink` gets EOF for both.
- **I could not capture the split.** On `tailscale0` the ClientHello shows up as one 1510 B segment (the TUN merges
  segments, the TSO/GSO caveat from `analyze`), and on `eth0` the UDP packets are offload super-packets (one is 1680 B,
  over the 1500 MTU), so their sizes say nothing either. The MSS is the only direct evidence. No fixture was added.
- Not tested: DERP relays, subnet routers, `tailscale serve` or Funnel, which need a real control plane and certificates.

#### cloudflared (as a TLS client only)

Reproduced with `interop/cloudflared.sh`. The rerun measured QUIC ClientHellos of 1506-1513 B (the 1502-1511 B below is the first run) and about 750-1000 connection attempts per second against `sink`, `first-segment-only` and `reset-unknown-group` over TCP; it only ran 12 s per case, so the 40 s `auto` count below is not repeated (3 + 3 in 12 s).

cloudflared 2026.12.0 (Go 1.27.4) is a tunnel client: its job is to dial Cloudflare's edge, which needs an account
or exposes a local service to the internet, so the tunnel itself was **not** tested. What I could observe is its TLS
client. cloudflared has a hidden `--edge host:port` flag (meant for Cloudflare's own testing); I pointed it at pqfault
with a made-up token, on a Docker network with no route out (`--internal`), so nothing reached Cloudflare.

What it sends (`sink`, `quic`): **only `X25519MLKEM768` and `secp256r1`** in supported_groups (no x25519) and a single key
share, the 1216 B ML-KEM one. Its own log lists a third curve ID (65074) that was not in the ClientHello.

| transport | ClientHello | persona | what cloudflared reports |
|---|---|---|---|
| TCP (`--protocol http2`), SNI `h2.cftunnel.com` | 1467 B (`probe.cftunnel.com`: 1470 B) | `sink` | `TLS handshake with edge error: EOF` |
| TCP | same | `first-segment-only`, `reset-unknown-group` | `TLS handshake with edge error: ... connection reset by peer` |
| QUIC (`--protocol quic`), SNI `quic.cftunnel.com` | 1511 B (probe: 1502 B) in two 1252 B Initial datagrams | `quic` `sink` | reads the ClientHello fine, never answered: `timeout: no recent network activity` |
| QUIC | same | `quic` `first-datagram-only` | same timeout, the flow is dropped |
| default `auto`, QUIC dropped and TCP reset | | both personas at once | tries QUIC, then TCP: the server saw 3 dropped QUIC flows and 3 reset TCP connections in 40 s |

The TCP ClientHello is only 7-10 B over the 1460 B that `first-segment-only` assumes, so a device that really keeps
only the first segment sits right at the edge for this client. It never sends an x25519 share, so a server or
middlebox without ML-KEM would have to answer a HelloRetryRequest for P-256 (inference, not tested).

cloudflared retried in a tight loop here, hundreds of attempts per second with no backoff I could see. `--edge` is a
test path, so do not read that as how it behaves against the real edge. Not tested: the real edge, the HTTP/2 or QUIC
data path, WARP, `cloudflared access`.

#### Squid (an inspecting proxy)

Squid 7.8 (OpenSSL 3.5, `http_port ... ssl-bump`) as a forward proxy, curl 8.23 through `CONNECT`, with
`pqfault proxy` between Squid and a Caddy origin so the faults hit Squid's leg to the origin.

| Squid `ssl_bump` | what Squid sends to the origin | no fault, `--split 200 --delay-ms 20` | `--reset-unknown-group`, `--first-segment-bytes 1460`, `--strip-pq` |
|---|---|---|---|
| `peek` + `splice` | the client's own bytes, untouched | ok: X25519MLKEM768 for ML-KEM curl, x25519 for `--curves X25519` | ML-KEM curl fails, classical curl ok |
| `peek` + `stare` + `splice`, or `bump` | **its own** ClientHello (OpenSSL default: 1552 B, ML-KEM offered) | ok, same curves | **503 from Squid for ML-KEM and classical clients alike** |

Two things worth knowing. Squid handles a 1.5 KB ML-KEM ClientHello when it peeks, splices or bumps it, with no
problems. But once Squid re-originates the connection it offers ML-KEM to the origin whatever the client
offered, so a path that breaks on ML-KEM breaks classical clients behind it too. I did not test limiting
Squid's outgoing groups (`tls_outgoing_options`). Squid also needed `sslproxy_cert_error allow all` for my
self-signed origin; without it every bumped request was a 503 and looked like an ML-KEM problem when it was not.

The 503 is Squid reporting its own failed connection to the origin: with `--reset-unknown-group` in front of the origin, `stare` mode answers both clients
`503` with `X-Squid-Error: ERR_SECURE_CONNECT_FAIL 104` (errno 104, connection reset), while `peek + splice` resets only the ML-KEM client
(`interop/squid-503.sh`, `interop/results/squid-503.txt`). Squid's documentation says it sends "an identical or similar" hello to the server when staring, but
neither page I read says what the client gets when that handshake fails, so I cannot call the 503 documented, only observed and consistent.

Reproduced with `interop/squid.sh`. Not covered by it, still untested: limiting Squid's outgoing groups with `tls_outgoing_options`.
