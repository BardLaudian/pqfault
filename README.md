# pqfault

[![ci](https://github.com/BardLaudian/pqfault/actions/workflows/ci.yml/badge.svg)](https://github.com/BardLaudian/pqfault/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/pqfault.svg)](https://crates.io/crates/pqfault)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A hostile TLS server and middlebox you can run in CI, to find out what breaks when your clients start
sending post-quantum key exchange.**

The hybrid group X25519MLKEM768 (on by default in Chrome, Firefox, Go and OpenSSL 3.5) makes the TLS
ClientHello about 1500 bytes. It no longer fits in one TCP segment, and a QUIC client may need two Initial packets for it. Some
proxies, firewalls and servers reset the connection, drop it silently or mis-parse it. pqfault reproduces
those failures on demand, and diagnoses them from packet captures.

![pqfault quick start: a client with ML-KEM is reset, the same client with ML-KEM off is not](https://raw.githubusercontent.com/BardLaudian/pqfault/main/docs/demo/quickstart.gif)

<sub>A real session, not a mock-up: [asciinema recording](docs/demo/quickstart.cast), script in [`docs/demo/`](docs/demo/demo.sh).</sub>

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

The server prints what it saw:

```
== 127.0.0.1:52484  persona: first-segment-only  reads: [1436, 74]
   action: RST: ClientHello not complete in the first 1460 B
   SNI: capture.test
   groups: X25519MLKEM768, x25519, secp256r1, secp384r1, secp521r1
   key_share: X25519MLKEM768 (1216 B)
```

## Commands

| command | use it to |
|---|---|
| `serve` | pretend to be a broken server or middlebox (4 personas) |
| `proxy` | sit in front of your real server and split, delay, strip or reset the ClientHello |
| `analyze <pcap>` | reassemble TCP flows from a capture and name the failure (13 verdicts) |
| `replay <pcap>` | resend a captured ClientHello, with its original segmentation, to a target |
| `quic` | the same as `serve` for QUIC: decrypts Initial packets and reports the ClientHello |
| `run <file.toml>` | run any of the above from a scenario file; [catalog](scenarios/README.md) |

Options, personas, verdicts, Docker and the GitHub Action: [docs/reference.md](docs/reference.md).

## Use in CI

```yaml
- uses: BardLaudian/pqfault@v1.0.9
  with:
    args: serve --persona first-segment-only
- run: ./my-client 127.0.0.1:4433                        # must fail the way you expect with ML-KEM
- run: GODEBUG=tlsmlkem=0 ./my-client 127.0.0.1:4433     # and recover without it
```

This repository's own `interop` job does exactly that, see [`ci.yml`](.github/workflows/ci.yml).

## Interop

**Finding:** [a TCP-mode SNI router with a 3 s read limit drops the ML-KEM hello but not the classical one](docs/findings/2026-12-05-sni-routing-read-limit.md). It is a configured limit, not a bug, and the write-up shows where the threshold is.

What it was run against (Go, OpenSSL, curl, Chromium, Firefox, Traefik, HAProxy, nginx, Apache, Caddy, Envoy, Squid, OPNsense, pfSense, WireGuard, quic-go) and what the repository can back up:
[docs/interop.md](docs/interop.md). Traefik, HAProxy, nginx, Apache, Caddy and Envoy (current and older versions) behind `pqfault proxy` rerun with `interop/run.sh`, Squid with
`interop/squid.sh`, curl/OpenSSL against the personas with `interop/personas.sh`, Firefox with `interop/firefox.sh`, HAProxy/nginx reading the ClientHello with `interop/inspect.sh`, OPNsense and pfSense with `interop/opnsense.sh` and `interop/pfsense.sh`, Tailscale with `interop/tailscale.sh` and cloudflared (as a TLS client) with `interop/cloudflared.sh`. Every row of that page's table has a script
or a fixture in the repository; extras mentioned in its write-ups that no script covers are marked as run by hand. Not tested: a real FortiGate or
any commercial middlebox. Known limits: no packet reordering, QUIC v1 only, classic pcap only (no pcapng).

From 1.0 the CLI flags, scenario keys and the `--json` field names do not change in a breaking way within 1.x.

## License

MIT, see [LICENSE](LICENSE).
