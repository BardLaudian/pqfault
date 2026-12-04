# Scenario catalog

Run any of these with `pqfault run scenarios/<file>.toml` (or `docker run ... run /scenarios/<file>.toml`).

| file | models | what a client with ML-KEM sees | classical client |
|---|---|---|---|
| `traefik-like.toml` | Traefik / FortiGate that needs the ClientHello in one segment | connection reset | handshake_failure alert |
| `legacy-firewall.toml` | firewall that resets on unknown key share groups | connection reset | handshake_failure alert |
| `hrr-retry.toml` | server that asks for X25519MLKEM768 with a HelloRetryRequest | retry reported (Go never needs it) | retry reported |
| `slow-split-proxy.toml` | middlebox that splits and delays the ClientHello (needs a real `upstream`) | OK if the server reassembles | OK |
| `quic-firewall.toml` | QUIC firewall that inspects only the first Initial datagram | silence, handshake timeout | OK (one datagram) |

"Classical client" = same client with ML-KEM off (`GODEBUG=tlsmlkem=0` in Go).
