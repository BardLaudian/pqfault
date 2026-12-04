# pqfault

Hostile TLS server/middlebox fixture for the post-quantum transition. License: MIT.

X25519MLKEM768 makes the ClientHello exceed ~1500 B, so it is split across TCP segments, and some
middleboxes and servers break on that. pqfault lets you reproduce those failures.

## `serve --persona <name>`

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

## Verified with a real client (Go 1.27, `crypto/tls`)

The Go ClientHello with X25519MLKEM768 is 1510 B (`tests/fixtures/go-mlkem.bin`); with
`GODEBUG=tlsmlkem=0` it is 288 B (`go-classical.bin`). Against `first-segment-only`:

- default Go: `connection reset by peer`
- `GODEBUG=tlsmlkem=0`: `remote error: tls: handshake failure` (it passed the check)

Not yet verified with a real client: `hrr` followed by a valid second ClientHello (Go always sends the ML-KEM share when it advertises the group, so the HRR is invalid for it), and curl/OpenSSL/Chrome/Firefox with ML-KEM.

## `analyze <pcap> [--json]`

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

## `proxy --upstream host:port [faults]`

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
  decrypting firewall (PAN-OS) re-originates the handshake and would not fail this way. One record only (<= 16 KiB).

## `quic [--persona sink|first-datagram-only]`

UDP listener that decrypts QUIC v1 Initial packets (their keys derive from the destination connection id,
RFC 9001 5.2), reassembles the CRYPTO frames across datagrams and reports the ClientHello like `serve` does.
A real quic-go client (Go 1.27) sends its X25519MLKEM768 ClientHello (1519 B) in two 1280 B Initial datagrams,
a classical one in one. `first-datagram-only` models a QUIC-aware firewall that inspects only the first
datagram: the ML-KEM client is dropped silently and times out, the classical one passes.
Limits: QUIC v1 only (not v2), no QUIC handshake (it never answers), no `analyze` support for UDP/QUIC pcaps.

## `run <scenario.toml>`

The same options as the flags, in a file you can commit. `mode` is `serve`, `proxy` or `quic`; unknown keys are errors.
The catalog is in [`scenarios/`](scenarios/README.md).

```toml
mode = "serve"
persona = "first-segment-only"
listen = "127.0.0.1:4433"
```

## `replay <pcap> --target host:port [--flow N]`

Resends the first ClientHello of a capture (flow N with a ClientHello) with the segmentation it had in the
capture, and prints how the target answers (`ServerHello`, `alert`, `RST`, `FIN`, timeout). It sends only the
first flight, so the handshake never completes; it is for reproducing what a middlebox does to that ClientHello.
The 20 ms pause between segments is a guess to keep the kernel from merging them; check with `tcpdump`.

## Docker

```sh
docker build -t pqfault .
docker run --rm --network host pqfault            # first-segment-only on :4433
docker run --rm --network host pqfault run /scenarios/legacy-firewall.toml
```

Use `--network host` (or another container on the same network) when you test resets: with `-p` the
docker proxy swallows the RST and the client sees an EOF.

## GitHub Action

```yaml
- uses: BardLaudian/pqfault@v1.0.0
  with:
    args: serve --persona first-segment-only
- run: go run ./client 127.0.0.1:4433                       # expect: connection reset (ML-KEM)
- run: GODEBUG=tlsmlkem=0 go run ./client 127.0.0.1:4433    # expect: handshake failure (classical)
```

It builds pqfault, starts it in the background and waits for the port. This repo's own `interop` job does
exactly that with `tests/interop`.

## Install

Binaries for Linux, macOS and Windows are attached to each [release](https://github.com/BardLaudian/pqfault/releases),
or `cargo install --git https://github.com/BardLaudian/pqfault`.

## Stability

From 1.0 the CLI flags, scenario keys and the `--json` field names do not change in a breaking way within 1.x.
