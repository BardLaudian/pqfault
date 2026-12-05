# A TCP-mode SNI router with a 3 s read limit drops the ML-KEM hello but not the classical one: a configured limit, not a bug

Date: 2026-12-05. pqfault 1.0.8. Conclusion up front: **there is no software defect here.** A hello that takes longer
to arrive than the router's configured read limit is dropped, and the post-quantum hello needs more chunks than the
classical one, so it crosses the limit first. The delay that triggers it is artificial.

## Problem

HAProxy (`mode tcp`) and nginx (`stream` + `ssl_preread`) can route TLS without terminating it, by reading the SNI from
the ClientHello. They wait a bounded time for the hello. X25519MLKEM768 makes the hello about 1.5 KB instead of about
0.5 KB, so it takes more TCP segments. The question: when segments arrive slowly, does the bigger hello hit that wait
limit where the classical one does not, and where exactly is the threshold?

## Environment

- Host: Linux 6.8, Docker, everything on 127.0.0.1 with `--network host`.
- Servers (pinned, `interop/inspect.sh`): HAProxy 3.5.0 and nginx 1.31.10; origin Caddy 2.11.9 (SNI `t.test`).
- Router config, mine: HAProxy `tcp-request inspect-delay 3s`; nginx `preread_timeout 3s`
  (`interop/haproxy/inspect.cfg`, `interop/nginx/inspect.conf`).
- Client: curl 8.23.0 / OpenSSL 3.5.10 in Alpine 3.25.0. ML-KEM default sends a 1542 B hello; `--curves X25519` sends 517 B.
- Fault injector: `pqfault proxy --split N --delay-ms D` between curl and the router. In `src/proxy.rs` the proxy sleeps
  `D` ms **before each chunk, the first included**, so the hello is complete `ceil(size/N) x D` ms after the connection opens.

## Reproduce

```sh
cargo build --release
SWEEP="100 250 500 1000" ./interop/inspect.sh haproxy      # splits 100 200 400, 3 repetitions, 2 clients
SWEEP="100 250 500 1000" ./interop/inspect.sh nginx
PCAP=/tmp/slow.pcap SWEEP=500 SPLITS=200 REPS=1 ./interop/inspect.sh haproxy
target/release/pqfault analyze /tmp/slow.pcap
```

## Results (verbatim)

Successes out of 3 (ML-KEM / classical). HAProxy 3.5.0 and nginx 1.31.10 gave identical tables
(`interop/results/{haproxy,nginx}-inspect-sweep.txt`):

```
split    | delay ms   | ML-KEM (curl default)  | classical (--curves X25519)
100      | 100        | 3/3                    | 3/3
100      | 250        | 0/3                    | 3/3
100      | 500        | 0/3                    | 0/3
100      | 1000       | 0/3                    | 0/3
200      | 100        | 3/3                    | 3/3
200      | 250        | 3/3                    | 3/3
200      | 500        | 0/3                    | 3/3
200      | 1000       | 0/3                    | 0/3
400      | 100        | 3/3                    | 3/3
400      | 250        | 3/3                    | 3/3
400      | 500        | 3/3                    | 3/3
400      | 1000       | 0/3                    | 3/3
```

Every cell was 0/3 or 3/3. The rule that fits all 48 cells (24 per server) is: **fail when chunks x delay >= 3000 ms.**
Chunks are 16, 8, 4 for the ML-KEM hello and 6, 3, 2 for the classical one at splits 100, 200, 400. Two cells sit exactly
on the limit (classical 6 x 500 and 3 x 1000 ms) and both failed, so the boundary itself counts as a timeout.
The check against the saved files was a short script, not a fitted model: predictions were made from the formula, then compared.

Capture of the failing case (`--split 200 --delay-ms 500`, HAProxy leg, `interop/results/haproxy-inspect-slow.pcap`):

```
 0.501s from cli [P.], len=200
 1.002s from cli [P.], len=200
 1.503s from cli [P.], len=200
 2.004s from cli [P.], len=200
 2.506s from cli [P.], len=200
 3.001s from srv [F.], len=0
 3.008s from cli [P.], len=200
 3.008s from srv [R], len=0
```

HAProxy closes at 3.001 s with 1000 of 1542 B received; the sixth chunk arrives at 3.008 s and gets a RST.
`pqfault analyze` on the same file (abridged: some lines merged or dropped; full output in `interop/results/haproxy-inspect-slow-analyze.txt`):

```
== 127.0.0.1:45494 -> 127.0.0.1:8451
   server: FIN
   verdict: no-clienthello
== 127.0.0.1:45498 -> 127.0.0.1:8451
   SNI: t.test   groups: x25519   key_share: x25519 (32 B)
   server: ServerHello(x25519) > encrypted data > FIN
   verdict: ok
   ClientHello 517 B in 3 segment(s) [200, 200, 117]. Server answered with a ServerHello (x25519).
```

The ML-KEM flow is reported as `no-clienthello` ("no complete TLS ClientHello in this flow"). That is accurate, but the
verdict does not say "timed out"; the timing is only visible in the tcpdump timeline above.

## Why ML-KEM fails and the classical hello does not

The timer starts when the connection opens and nothing resets it as bytes arrive (the capture shows the FIN at 3.001 s
although data kept coming every 0.5 s). With a fixed per-chunk delay, time to complete the hello is proportional to the
chunk count, and the ML-KEM hello is about 3x larger: at `--split 200 --delay-ms 500` it needs 8 x 0.5 = 4.0 s against a
3.0 s limit, the classical one 3 x 0.5 = 1.5 s. Size matters only through that count.

## Is the delay realistic?

No, not as run. A 500 ms gap between 200 B pieces is something I imposed. With a 20 ms delay, the same hello split at 100 B
passes on all four servers (standard matrix row `--split 100 --delay-ms 20`). To
reach 3 s for 1.5 KB a path would need seconds of stall, for example a retransmission timeout after a lost segment; I did
not measure how often that happens and make no claim that it does. The limit is also mine: nginx documents a
`preread_timeout` default of 30 s, so at defaults the same arithmetic puts the threshold ten times higher (not run). I could not
read HAProxy's `inspect-delay` entry in its documentation in this session, so I do not state its default or exactly
what it measures; what I know about HAProxy is only what the capture shows.

## What this shows, and what it does not

Shows: a TCP-mode inspector reading the hello needs the whole hello inside its limit; because the ML-KEM hello spans
more segments, any per-segment slowness costs it proportionally more; and `pqfault proxy --split/--delay-ms` can find that
threshold for a given device.

Does not show: a bug in HAProxy or nginx (both did what their configuration says); that real networks hit this; anything
about ALPN or JA3 rules, which were not configured; anything about other versions (HAProxy 2.8.33 and nginx 1.18.0 were
rerun for the standard matrix, which is identical, but not swept); anything about commercial middleboxes.

## Second candidate: Squid 503 for both clients

In `peek + stare + splice` and `bump`, faults in front of the origin give a 503 to both clients. This is Squid reporting
its own failed connection, not a client-side effect. `interop/squid-503.sh` (`--reset-unknown-group` in front of the origin):

```
== ssl_bump mode: splice   (peek + stare + splice)
-- curl (ML-KEM default)   HTTP/1.1 503 Service Unavailable   X-Squid-Error: ERR_SECURE_CONNECT_FAIL 104
-- curl --curves X25519    HTTP/1.1 503 Service Unavailable   X-Squid-Error: ERR_SECURE_CONNECT_FAIL 104
== ssl_bump mode: peeksplice
-- curl (ML-KEM default)   curl: (35) ... unexpected eof while reading
-- curl --curves X25519    HTTP/2 200
```

errno 104 is a connection reset: Squid's own 1552 B ML-KEM hello is what the fault resets. The two Squid pages I read
say stare sends "an identical or similar (to the extent possible) Client Hello message to the server", and neither says
what the client receives when that handshake fails. So the 503 is consistent with the documented design, but not
documented behaviour; I cannot call it expected-per-docs. It is not a defect either. (An earlier attempt of mine showed
`ERR_DNS_FAIL` because my script used a hostname Squid could not resolve; that was my script, fixed.)

## Limitations

Loopback only; one client build; 3 repetitions per cell (all were unanimous); HAProxy and nginx current versions only
for the sweep; no issue drafts: nothing here looks like a defect in someone else's software, so I did
not search their trackers or write one.
