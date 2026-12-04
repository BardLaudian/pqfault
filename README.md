# pqfault

Hostile TLS server/middlebox fixture for the post-quantum transition. License: MIT.

X25519MLKEM768 makes the ClientHello exceed ~1500 B, so it is split across TCP segments, and some
middleboxes and servers break on that. pqfault lets you reproduce those failures.

## 0.1: `serve --persona sink`

```
pqfault serve [--listen 127.0.0.1:4433] [--json]
curl -k https://localhost:4433/
```

Reads each ClientHello and prints SNI, offered groups, key share sizes and the size of every
`read()`. Never answers the handshake.

Limit: `reads` only approximates TCP segment boundaries (the kernel may coalesce them); use `tcpdump`
for exact boundaries.
