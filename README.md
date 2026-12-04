# pqfault

[![ci](https://github.com/BardLaudian/pqfault/actions/workflows/ci.yml/badge.svg)](https://github.com/BardLaudian/pqfault/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A hostile TLS server and middlebox you can run in CI, to find out what breaks when your clients start
sending post-quantum key exchange.**

The hybrid group X25519MLKEM768 (on by default in Chrome, Firefox, Go and OpenSSL 3.5) makes the TLS
ClientHello about 1500 bytes. It no longer fits in one TCP segment, and a QUIC client may need two Initial packets for it. Some
proxies, firewalls and servers reset the connection, drop it silently or mis-parse it. pqfault reproduces
those failures on demand, and diagnoses them from packet captures.

## Quick start

```sh
cargo install pqfault                                            # or grab a binary from the releases page
pqfault serve --persona first-segment-only                       # fake Traefik/FortiGate on 127.0.0.1:4433
```

Point a client with ML-KEM at it (curl built with OpenSSL 3.5+, Go 1.24+, Chrome and Firefox send it by default).
With ML-KEM the ClientHello is reset, with ML-KEM off it is not:

```
$ curl -k https://127.0.0.1:4433/
curl: (35) Recv failure: Connection reset by peer
$ curl -k --curves X25519 https://127.0.0.1:4433/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
```

From a clone of this repository, the same with a Go client (`GODEBUG=tlsmlkem=0` turns ML-KEM off):

```
$ go run ./tests/interop 127.0.0.1:4433
result: read tcp 127.0.0.1:44468->127.0.0.1:4433: read: connection reset by peer
$ GODEBUG=tlsmlkem=0 go run ./tests/interop 127.0.0.1:4433
result: remote error: tls: handshake failure
```

The server prints what it saw:

```
== 127.0.0.1:52484  persona: first-segment-only  reads: [1436, 74]
   action: RST: ClientHello not complete in the first 1460 B
   SNI: capture.test
   groups: X25519MLKEM768, x25519, secp256r1, secp384r1, secp521r1
   key_share: X25519MLKEM768 (1216 B)
```

Already have a capture of a failure? `pqfault analyze failure.pcap` says why the handshake died:

```
   server: RST
   verdict: reset-split-hello
   ClientHello 1510 B in 2 segment(s) [1436, 74], with a post-quantum key share. The peer reset the
   connection without replying. [...] Consistent with a server or middlebox that cannot handle a
   ClientHello split across segments; one capture cannot tell which of the two.
```

## What it does

| command | use it to |
|---|---|
| `serve` | pretend to be a broken server or middlebox (4 personas: `sink`, `hrr`, `reset-unknown-group`, `first-segment-only`) |
| `proxy` | sit in front of your real server and split, delay, strip or reset the ClientHello |
| `analyze <pcap>` | reassemble TCP flows from a capture and name the failure (13 verdicts) |
| `replay <pcap>` | resend a captured ClientHello, with its original segmentation, to a target |
| `quic` | the same as `serve` for QUIC: decrypts Initial packets and reports the ClientHello |
| `run <file.toml>` | run any of the above from a scenario file; [catalog](scenarios/README.md) |

Also shipped: a [Docker image](#docker) and a [GitHub Action](#github-action) for CI.

## Use in CI

```yaml
- uses: BardLaudian/pqfault@v1.0.5
  with:
    args: serve --persona first-segment-only
- run: ./my-client 127.0.0.1:4433                        # must fail the way you expect with ML-KEM
- run: GODEBUG=tlsmlkem=0 ./my-client 127.0.0.1:4433     # and recover without it
```

This repository's own `interop` job does exactly that, see [`ci.yml`](.github/workflows/ci.yml).

## Status

Tested against real clients: Go 1.27 `crypto/tls`, OpenSSL 3.5, curl 8.23, Chromium 158 and Firefox 161 (TCP). QUIC: Initial datagrams **captured** from a quic-go client (used as test fixtures) and a cloudflared client driven against `quic`. **Not yet tested** against a real
FortiGate, HAProxy or other middleboxes, nor browsers over QUIC. Traefik 3.8 / 2.10, HAProxy 3.5 / 2.8, nginx 1.31 / 1.18 and Apache 2.4.71 / 2.4.46 and Caddy 2.11 / 2.6 and Envoy 1.40 / 1.27 behave correctly (see below): the personas model the
reported behaviour, they are not captures of it. Reports and captures are welcome. Known limits are listed
per command below; the main ones are no packet reordering, QUIC v1 only, and classic pcap only (no pcapng).

From 1.0 the CLI flags, scenario keys and the `--json` field names do not change in a breaking way within 1.x.

## Reference

### `serve --persona <name>`

```
pqfault serve [--persona sink|hrr|reset-unknown-group|first-segment-only] [--listen 127.0.0.1:4433] [--first-segment-bytes 1460] [--json]
curl -k https://localhost:4433/
```

Reads each ClientHello and prints SNI, offered groups, key share sizes and the size of every
`read()`. No crypto: the server never completes a handshake.

| persona | behaviour |
|---|---|
| `sink` | report, close |
| `hrr` | answer with a HelloRetryRequest asking for X25519MLKEM768, then report the 2nd ClientHello |
| `reset-unknown-group` | RST if a key share has a group a legacy middlebox wouldn't know (ML-KEM) |
| `first-segment-only` | fake Traefik/FortiGate: RST if the ClientHello is not complete in the first `--first-segment-bytes`; otherwise a `handshake_failure` alert |

`first-segment-only` simulates the cut by size, because on loopback the kernel delivers the whole
ClientHello in one segment. A client with ML-KEM (ClientHello > 1460 B) gets a reset; `curl --curves X25519`
(517 B) gets the alert, so the two cases are told apart.

Limit: `reads` only approximates TCP segment boundaries (the kernel may coalesce them); use `tcpdump`
for exact boundaries.

### Verified with a real client (Go 1.27, `crypto/tls`)

The Go ClientHello with X25519MLKEM768 is 1510 B (`tests/fixtures/go-mlkem.bin`); with
`GODEBUG=tlsmlkem=0` it is 288 B (`go-classical.bin`). Against `first-segment-only`:

- default Go: `connection reset by peer`
- `GODEBUG=tlsmlkem=0`: `remote error: tls: handshake failure` (it passed the check)

### Verified with OpenSSL 3.5.10 and curl 8.23 (Alpine)

Both send X25519MLKEM768 by default: a 1542 B ClientHello (curl, 517 B with `--curves X25519`; `openssl s_client`
1546 B written). Against the personas:

| persona | default (ML-KEM) | classical (`-groups X25519` / `--curves X25519`) |
|---|---|---|
| `first-segment-only` | `connection reset by peer` (openssl `errno=104`) | `handshake failure` alert |
| `reset-unknown-group` | `connection reset by peer` | closed (EOF) |
| `hrr` | `bad key share`: both already sent the ML-KEM share, so the HRR is a protocol violation | same |
| `hrr`, with `-groups X25519:X25519MLKEM768` / `--curves X25519:X25519MLKEM768` | retries with a 1491 B ClientHello carrying the ML-KEM share | |

The last row is a valid HelloRetryRequest round trip (first ClientHello 307 B with only an x25519 share);
`tests/fixtures/openssl-hrr.pcap` is the capture. The system OpenSSL 3.0 and curl 8.5 have no ML-KEM.

### Verified with Chromium 158 and Firefox 161 (Alpine, headless)

Both send X25519MLKEM768 by default, in a ClientHello of 1.9 KB (Chromium 1899-1995 B, random padding and
GREASE; Firefox 1858-1869 B). Against `first-segment-only` and `reset-unknown-group` Chromium gets
`ERR_CONNECTION_RESET`. Firefox is reset too: I only saw that on the server side, because headless Firefox
does not report the error. With ML-KEM off in Firefox (`security.tls.enable_kyber=false`) the ClientHello is
647 B and it passes the `first-segment-only` check. Chromium 158 has no flag or policy left to turn ML-KEM off,
so there is no classical Chromium result. Captures: `tests/fixtures/{chromium,firefox}-mlkem-reset.pcap`
(loopback, so one segment each).

### Verified in front of a real Traefik, HAProxy, nginx, Apache, Caddy and Envoy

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

### Verified through WireGuard (real segmentation from the path MTU)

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

### Verified through Tailscale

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

### Verified with cloudflared (as a TLS client only)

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

### Verified: Traefik and HelloRetryRequest

A client that advertises ML-KEM but only sends an x25519 key share (`openssl s_client -groups X25519:X25519MLKEM768`,
`curl --curves X25519:X25519MLKEM768`) makes Traefik 3.8 (Go 1.27) answer with a HelloRetryRequest for X25519MLKEM768.
Both clients retry and finish the handshake with **X25519MLKEM768**; `analyze` calls it `hrr-ok` and reads
`HelloRetryRequest > ServerHello > encrypted data`. This is the first complete HRR capture against a real server:
`tests/fixtures/traefik-hrr.pcap` (loopback; the third flow in it is the default ClientHello, with no HRR).

Through `pqfault proxy` in front of Traefik, the HRR handshake still completes with `--split 100 --delay-ms 20`,
`--reset-unknown-group` and `--first-segment-bytes 1460`: the first ClientHello (307 B, x25519 share only) is small
and has no unknown key share. `--strip-pq` removes ML-KEM from the first ClientHello, so openssl fails with
`bad record MAC`; curl failed too, I did not record its error text.

Limit: the proxy applies its faults to the first ClientHello of a connection only. The retry after the HRR (1.4 KB,
with the ML-KEM share) goes through untouched, so a device that resets the *second* ClientHello is not modelled.

### Verified with Squid (the first real inspecting middlebox)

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

### `analyze <pcap> [--json]`

Reassembles each TCP flow of a capture, parses the ClientHello and says how the handshake went.
Verdicts: `ok`, `server-alert`, `reset-split-hello`, `reset-after-hello`, `closed-without-reply`,
`silent-drop`, `no-reply`, `hrr-ok`, `hrr-retry-rejected`, `hrr-retry-unanswered`,
`hrr-rejected-by-client`, `hrr-no-retry`, `no-clienthello`.

```
tcpdump -i eth0 -w x.pcap 'tcp port 443'
pqfault analyze x.pcap
```

Limits:
- Classic pcap only (no pcapng: `editcap -F pcap in.pcapng out.pcap`). Ethernet, Linux cooked, raw IP and
  loopback link types; IPv4 and IPv6 without extension headers; no IP fragments; no QUIC.
- Capturing on the sending host with TSO/GSO on shows merged super-segments (one 1510 B ClientHello instead of
  1436 + 74). Turn them off (`ethtool -K <if> tso off gso off`) or capture elsewhere.
- One capture cannot say whether a server or a middlebox caused a reset: the verdict says "consistent with".
- Fixtures `tests/fixtures/*.pcap` were captured with Go 1.27 against `serve` personas in a private network
  namespace with offloads off.

### `proxy --upstream host:port [faults]`

A TCP middlebox in front of a real server. It reads the client's ClientHello, applies the faults, then
forwards the connection untouched. Faults can be combined:

| flag | what it does | what the client sees |
|---|---|---|
| `--split N` | forward the ClientHello in writes of N bytes | works if the server handles a split ClientHello; point it at your Traefik/HAProxy to find out |
| `--delay-ms D` | wait D ms before each write upstream | same, with a slow second segment |
| `--reset-unknown-group` | RST if a key share is a hybrid/unknown group | `connection reset by peer` |
| `--first-segment-bytes N` | RST if the ClientHello is not complete in its first N bytes | `connection reset by peer` with ML-KEM (1510 B), works without |
| `--strip-pq` | remove hybrid groups from the ClientHello | `bad record MAC`: the transcript no longer matches |

Checked with a Go 1.27 client and a Go 1.27 TLS server (which does X25519MLKEM768) on loopback:
no fault, `--split 1200 --delay-ms 50` and `GODEBUG=tlsmlkem=0` with any fault all complete (curve
X25519MLKEM768 or X25519); the three RST/strip faults break the ML-KEM client.

Limits:
- No packet reordering: a userspace proxy is a TCP endpoint, so it cannot reorder segments. Needs raw packets.
- `--split` writes are separate `write()` calls with `TCP_NODELAY`, but the kernel may still coalesce them; check with `tcpdump`.
- `--first-segment-bytes` cuts by size, not by real segments.
- `--strip-pq` rewrites the ClientHello without terminating TLS, so it models a non-decrypting stripper. A
  decrypting proxy (Squid `bump` was checked) re-originates the handshake and does not fail this way. One record only (<= 16 KiB).

### `quic [--persona sink|first-datagram-only]`

UDP listener that decrypts QUIC v1 Initial packets (their keys derive from the destination connection id,
RFC 9001 5.2), reassembles the CRYPTO frames across datagrams and reports the ClientHello like `serve` does.
Initial datagrams captured from a quic-go client (Go 1.27) carry its X25519MLKEM768 ClientHello (1519 B) split over two
1280 B datagrams (a classical one fits in one); they are fixtures in the tests. The persona below is not tested against a real QUIC-aware firewall. `first-datagram-only` models a QUIC-aware firewall that inspects only the first
datagram: the ML-KEM client is dropped silently and times out, the classical one passes.
Limits: QUIC v1 only (not v2), no QUIC handshake (it never answers), no `analyze` support for UDP/QUIC pcaps.

### `run <scenario.toml>`

The same options as the flags, in a file you can commit. `mode` is `serve`, `proxy` or `quic`; unknown keys are errors.
The catalog is in [`scenarios/`](scenarios/README.md).

```toml
mode = "serve"
persona = "first-segment-only"
listen = "127.0.0.1:4433"
```

### `replay <pcap> --target host:port [--flow N]`

Resends the first ClientHello of a capture (flow N with a ClientHello) with the segmentation it had in the
capture, and prints how the target answers (`ServerHello`, `alert`, `RST`, `FIN`, timeout). It sends only the
first flight, so the handshake never completes; it is for reproducing what a middlebox does to that ClientHello.
The 20 ms pause between segments is a guess to keep the kernel from merging them; check with `tcpdump`.

### Docker

```sh
docker build -t pqfault .
docker run --rm --network host pqfault            # first-segment-only on :4433
docker run --rm --network host pqfault run /scenarios/legacy-firewall.toml
```

Use `--network host` (or another container on the same network) when you test resets: with `-p` the
docker proxy swallows the RST and the client sees an EOF.

### GitHub Action

See [Use in CI](#use-in-ci). It builds pqfault, starts it in the background and waits for the port (`wait-port`, default 4433).

## License

MIT, see [LICENSE](LICENSE).
