# Security policy

## Supported versions

Only the latest 1.x release gets fixes.

## Reporting a vulnerability

Use GitHub's private reporting: **Security > Report a vulnerability** on
[this repository](https://github.com/BardLaudian/pqfault/security/advisories/new). Please do not open a public issue for it.
I will acknowledge a report as soon as I can; this is a one-person project and I give no response-time guarantee.

## Scope

pqfault parses untrusted bytes: ClientHellos, pcap files and QUIC Initial packets (the parsers are fuzzed in CI, and a QUIC
panic found that way was fixed in 1.0.5). A crash, hang or memory problem triggered by crafted input in `serve`, `quic`,
`analyze` or `replay` is in scope.

Out of scope: `serve`, `quic` and `proxy` are test tools that deliberately misbehave. They listen on 127.0.0.1 by default;
exposing them to an untrusted network is your decision, and they are not hardened for it.
