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
