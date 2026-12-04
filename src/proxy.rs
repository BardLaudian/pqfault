//! `proxy`: a TCP middlebox in front of a real server that misbehaves on the ClientHello.
use crate::hello;
use serde::Serialize;
use std::time::Duration;
use tokio::{
    io::{AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    time::sleep,
};

#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Opts {
    pub listen: String,
    pub upstream: String,
    /// Forward the ClientHello in chunks of this many bytes.
    pub split: Option<usize>,
    /// Wait this long before every chunk sent upstream.
    pub delay_ms: u64,
    /// Drop hybrid/unknown groups (supported_groups and key_share) from the ClientHello.
    pub strip_pq: bool,
    /// RST the client if a key share group is unknown to a legacy middlebox.
    pub reset_unknown_group: bool,
    /// RST the client if the ClientHello is not complete in its first N bytes.
    pub first_segment_bytes: Option<usize>,
    pub json: bool,
}

#[derive(Serialize, Default)]
struct Report {
    peer: String,
    sni: Option<String>,
    client_hello_bytes: usize,
    /// Sizes of the writes that carried the ClientHello upstream.
    chunks: Vec<usize>,
    action: String,
    bytes_up: u64,
    bytes_down: u64,
    error: Option<String>,
}

async fn handle(mut c: TcpStream, peer: String, o: &Opts) -> Report {
    let mut r = Report {
        peer,
        action: "forwarded unchanged".into(),
        ..Default::default()
    };
    let (buf, h) = match crate::read_hello(&mut c, &mut vec![]).await {
        Ok(x) => x,
        Err(e) => {
            r.error = Some(e);
            r.action = "closed".into();
            return r;
        }
    };
    (r.sni, r.client_hello_bytes) = (h.sni.clone(), h.wire_bytes);
    if o.reset_unknown_group
        && let Some(k) = h.key_shares.iter().find(|k| !hello::legacy_known(k.id))
    {
        r.action = format!("RST: unknown key share group {}", k.group);
        crate::reset(c);
        return r;
    }
    if let Some(n) = o.first_segment_bytes
        && hello::parse(&buf[..buf.len().min(n)]) == Err(hello::Error::Incomplete)
    {
        r.action = format!("RST: ClientHello not complete in the first {n} B");
        crate::reset(c);
        return r;
    }
    let mut out = buf.clone();
    if o.strip_pq {
        match hello::strip_groups(&buf, |g| !hello::legacy_known(g)) {
            Ok(ch) => {
                out = [ch, buf[h.consumed..].to_vec()].concat();
                r.action = format!(
                    "stripped hybrid groups ({} B -> {} B)",
                    buf.len(),
                    out.len()
                );
            }
            Err(e) => r.error = Some(e.to_string()),
        }
    }
    let mut up = match TcpStream::connect(&o.upstream).await {
        Ok(u) => u,
        Err(e) => {
            r.error = Some(format!("upstream {}: {e}", o.upstream));
            r.action = "closed".into();
            return r;
        }
    };
    let _ = up.set_nodelay(true);
    for chunk in out.chunks(o.split.unwrap_or(out.len()).max(1)) {
        if o.delay_ms > 0 {
            sleep(Duration::from_millis(o.delay_ms)).await;
        }
        if let Err(e) = up.write_all(chunk).await.and(up.flush().await) {
            r.error = Some(e.to_string());
            return r;
        }
        r.chunks.push(chunk.len());
    }
    if r.chunks.len() > 1 || o.delay_ms > 0 {
        r.action = format!(
            "{}; split into {} write(s), {} ms delay",
            r.action,
            r.chunks.len(),
            o.delay_ms
        );
    }
    match copy_bidirectional(&mut c, &mut up).await {
        Ok((u, d)) => (r.bytes_up, r.bytes_down) = (u, d),
        Err(e) => r.error = Some(e.to_string()),
    }
    r
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            listen: "127.0.0.1:4433".into(),
            upstream: String::new(),
            split: None,
            delay_ms: 0,
            strip_pq: false,
            reset_unknown_group: false,
            first_segment_bytes: None,
            json: false,
        }
    }
}

pub async fn run(o: Opts) -> std::io::Result<()> {
    let o: &'static Opts = Box::leak(Box::new(o));
    let l = TcpListener::bind(&o.listen).await?;
    eprintln!("pqfault proxy {} -> {}", o.listen, o.upstream);
    loop {
        let (s, peer) = l.accept().await?;
        let _ = s.set_nodelay(true);
        tokio::spawn(async move {
            let r = handle(s, peer.to_string(), o).await;
            if o.json {
                println!("{}", serde_json::to_string(&r).unwrap());
            } else {
                println!(
                    "== {}  SNI: {}  ClientHello: {} B  chunks: {:?}",
                    r.peer,
                    r.sni.as_deref().unwrap_or("-"),
                    r.client_hello_bytes,
                    r.chunks
                );
                println!(
                    "   action: {}  up/down: {}/{} B",
                    r.action, r.bytes_up, r.bytes_down
                );
                if let Some(e) = &r.error {
                    println!("   error: {e}");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const GO_MLKEM: &[u8] = include_bytes!("../tests/fixtures/go-mlkem.bin");

    fn opts(upstream: String) -> Opts {
        Opts {
            listen: String::new(),
            upstream,
            split: None,
            delay_ms: 0,
            strip_pq: false,
            reset_unknown_group: false,
            first_segment_bytes: None,
            json: false,
        }
    }

    /// Upstream that records everything the proxy sends and answers "ok"; returns (what it got, report, client read).
    async fn run_once(o: Opts) -> (Vec<u8>, Report, std::io::Result<Vec<u8>>) {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let o = Opts {
            upstream: up.local_addr().unwrap().to_string(),
            ..o
        };
        let srv = tokio::spawn(async move {
            let Ok(Ok((mut s, _))) =
                tokio::time::timeout(Duration::from_secs(2), up.accept()).await
            else {
                return vec![];
            };
            let mut got = Vec::new();
            // read until the whole ClientHello parsed, then answer
            while hello::parse(&got) == Err(hello::Error::Incomplete) {
                let mut b = [0u8; 4096];
                match s.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&b[..n]),
                }
            }
            let _ = s.write_all(b"ok").await;
            got
        });
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        let px = tokio::spawn(async move {
            let (s, p) = front.accept().await.unwrap();
            handle(s, p.to_string(), &o).await
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(GO_MLKEM).await.unwrap();
        let mut ans = vec![0u8; 2];
        let res = c.read_exact(&mut ans).await.map(|_| ans);
        drop(c);
        let (got, rep) = (srv.await.unwrap(), px.await.unwrap());
        (got, rep, res)
    }

    #[tokio::test]
    async fn passes_the_hello_through_unchanged() {
        let (got, r, res) = run_once(opts(String::new())).await;
        assert_eq!(
            (got.as_slice(), res.unwrap().as_slice()),
            (GO_MLKEM, &b"ok"[..])
        );
        assert_eq!(r.chunks, [GO_MLKEM.len()]);
    }

    #[tokio::test]
    async fn splits_and_delays() {
        let o = Opts {
            split: Some(600),
            delay_ms: 20,
            ..opts(String::new())
        };
        let (got, r, res) = run_once(o).await;
        assert_eq!((got.as_slice(), res.is_ok()), (GO_MLKEM, true));
        assert_eq!(r.chunks, [600, 600, 310]);
    }

    #[tokio::test]
    async fn strips_the_hybrid_group() {
        let (got, r, _) = run_once(Opts {
            strip_pq: true,
            ..opts(String::new())
        })
        .await;
        let ch = hello::parse(&got).unwrap();
        assert_eq!(ch.sni.as_deref(), Some("capture.test"));
        assert!(
            !ch.groups.iter().any(|g| g.contains("MLKEM")) && ch.key_shares.len() == 1,
            "{:?}",
            ch.groups
        );
        assert_eq!(got.len(), GO_MLKEM.len() - 1216 - 4 - 2);
        assert!(r.action.starts_with("stripped"));
    }

    #[tokio::test]
    async fn resets_the_client() {
        for o in [
            Opts {
                reset_unknown_group: true,
                ..opts(String::new())
            },
            Opts {
                first_segment_bytes: Some(1460),
                ..opts(String::new())
            },
        ] {
            let out = exchange(&[GO_MLKEM], b"ok", o).await;
            assert!(
                out.report.action.starts_with("RST")
                    && out.client.is_err()
                    && out.upstream.is_none(),
                "{}",
                out.report.action
            );
        }
        // a hello that fits the first segment is not reset
        let out = exchange(
            &[GO_MLKEM],
            b"ok",
            Opts {
                first_segment_bytes: Some(2000),
                ..opts(String::new())
            },
        )
        .await;
        assert!(out.client.is_ok(), "{}", out.report.action);
    }

    const GO_CLASSIC: &[u8] = include_bytes!("../tests/fixtures/go-classical.bin");

    struct Out {
        /// Everything the fake upstream received; None if the proxy never connected to it.
        upstream: Option<Vec<u8>>,
        report: Report,
        /// What the client read: exactly `reply.len()` bytes, or everything up to EOF when `reply` is empty.
        client: std::io::Result<Vec<u8>>,
    }

    /// Client writes each of `send` in turn through a proxy running `o`, in front of a fake upstream that
    /// answers `reply` and records what it gets.
    async fn exchange(send: &[&[u8]], reply: &[u8], o: Opts) -> Out {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let o = Opts {
            upstream: up.local_addr().unwrap().to_string(),
            ..o
        };
        let (conn_tx, conn_rx) = tokio::sync::oneshot::channel();
        let reply_up = reply.to_vec();
        let srv = tokio::spawn(async move {
            let (mut s, _) = up.accept().await.unwrap();
            let _ = conn_tx.send(());
            let (mut r, mut w) = s.split();
            let write = async { w.write_all(&reply_up).await.unwrap() };
            let read = async {
                let mut got = Vec::new();
                let _ = r.read_to_end(&mut got).await;
                got
            };
            tokio::join!(write, read).1
        });
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        let px = tokio::spawn(async move {
            let (s, p) = front.accept().await.unwrap();
            handle(s, p.to_string(), &o).await
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        for w in send {
            c.write_all(w).await.unwrap();
        }
        c.shutdown().await.unwrap(); // half-close: a truncated hello must end in EOF, not in the proxy's 5 s read timeout
        let client = if reply.is_empty() {
            let mut v = Vec::new();
            c.read_to_end(&mut v).await.map(|_| v)
        } else {
            let mut v = vec![0; reply.len()];
            c.read_exact(&mut v).await.map(|_| v)
        };
        drop(c);
        let report = px.await.unwrap();
        // A connection the proxy made is already in the listener's backlog, so this is instant when it connected.
        let upstream = if tokio::time::timeout(Duration::from_millis(30), conn_rx)
            .await
            .is_ok()
        {
            Some(srv.await.unwrap())
        } else {
            srv.abort();
            None
        };
        Out {
            upstream,
            report,
            client,
        }
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 % 251) as u8).collect()
    }

    #[tokio::test]
    async fn without_faults_traffic_is_intact_in_both_directions() {
        let (up_data, reply) = (pattern(50_000), pattern(200_000));
        let o = exchange(&[GO_MLKEM, &up_data], &reply, opts(String::new())).await;
        assert_eq!(o.upstream.unwrap(), [GO_MLKEM, &up_data[..]].concat());
        assert_eq!(o.client.unwrap(), reply);
        assert_eq!(
            (
                o.report.action.as_str(),
                o.report.bytes_down,
                o.report.error
            ),
            ("forwarded unchanged", 200_000, None)
        );
        assert_eq!(
            (o.report.sni.as_deref(), o.report.client_hello_bytes),
            (Some("capture.test"), GO_MLKEM.len())
        );
    }

    #[tokio::test]
    async fn split_sizes_cover_the_whole_hello() {
        // (split, expected chunk sizes); 0 is clamped to 1
        let cases: Vec<(usize, Vec<usize>)> = vec![
            (1, vec![1; 1510]),
            (0, vec![1; 1510]),
            (7, [vec![7; 215], vec![5]].concat()),
            (755, vec![755, 755]),
            (1509, vec![1509, 1]),
            (1510, vec![1510]),
            (1511, vec![1510]),
            (usize::MAX, vec![1510]),
        ];
        for (split, chunks) in cases {
            let o = exchange(
                &[GO_MLKEM],
                b"ok",
                Opts {
                    split: Some(split),
                    ..opts(String::new())
                },
            )
            .await;
            assert_eq!(o.report.chunks, chunks, "split {split}");
            assert_eq!(o.upstream.unwrap(), GO_MLKEM, "split {split}");
            assert_eq!(o.client.unwrap(), b"ok");
        }
    }

    #[tokio::test]
    async fn delay_is_applied_before_every_chunk() {
        for (split, chunks, min_ms) in [(Some(700), 3, 90), (Some(400), 4, 120), (None, 1, 30)] {
            let t = std::time::Instant::now();
            let o = exchange(
                &[GO_MLKEM],
                b"ok",
                Opts {
                    split,
                    delay_ms: 30,
                    ..opts(String::new())
                },
            )
            .await;
            assert!(
                t.elapsed() >= Duration::from_millis(min_ms),
                "split {split:?}: {:?}",
                t.elapsed()
            );
            assert_eq!(
                (o.report.chunks.len(), o.upstream.unwrap()),
                (chunks, GO_MLKEM.to_vec())
            );
            assert!(
                o.report.action.contains("30 ms delay"),
                "{}",
                o.report.action
            );
        }
    }

    #[tokio::test]
    async fn strip_pq_keeps_what_follows_the_hello_and_leaves_classical_hellos_alone() {
        let o = exchange(
            &[GO_MLKEM, b"TAIL"],
            b"ok",
            Opts {
                strip_pq: true,
                ..opts(String::new())
            },
        )
        .await;
        let got = o.upstream.unwrap();
        let ch = hello::parse(&got).unwrap();
        assert_eq!(&got[ch.consumed..], b"TAIL");
        assert_eq!(
            (
                ch.groups.iter().any(|g| g.contains("MLKEM")),
                ch.key_shares.len()
            ),
            (false, 1)
        );
        assert_eq!(ch.sni.as_deref(), Some("capture.test"));

        let before = hello::parse(GO_CLASSIC).unwrap();
        let o = exchange(
            &[GO_CLASSIC, b"TAIL"],
            b"ok",
            Opts {
                strip_pq: true,
                ..opts(String::new())
            },
        )
        .await;
        let got = o.upstream.unwrap();
        let after = hello::parse(&got).unwrap();
        assert_eq!(
            (&after.groups, &after.key_shares, &got[after.consumed..]),
            (&before.groups, &before.key_shares, &b"TAIL"[..])
        );
    }

    #[tokio::test]
    async fn reset_unknown_group_depends_on_the_key_share_not_on_the_group_list() {
        use crate::hello::sample;
        // (key share group, should be reset)
        let cases = [
            (0x11EC, true),
            (0x11EB, true),
            (0x11ED, true),
            (0x6399, true),
            (0x1234, true), // hybrids and unknown
            (0x1D, false),
            (0x1E, false),
            (0x17, false),
            (0x100, false),
            (0x0A0A, false), // x25519, x448, P-256, ffdhe2048, GREASE
        ];
        for (g, reset) in cases {
            let hello = sample(
                "t.test",
                &[(g, if g == 0x1D { 32 } else { 100 }), (0x1D, 32)],
            );
            let o = exchange(
                &[&hello],
                b"ok",
                Opts {
                    reset_unknown_group: true,
                    ..opts(String::new())
                },
            )
            .await;
            if reset {
                assert!(
                    o.report.action.starts_with("RST: unknown key share group"),
                    "{g:#x}: {}",
                    o.report.action
                );
                assert!(o.client.is_err() && o.upstream.is_none(), "{g:#x}");
            } else {
                assert_eq!(
                    (o.client.unwrap(), o.upstream.unwrap()),
                    (b"ok".to_vec(), hello),
                    "{g:#x}"
                );
            }
        }
        // OpenSSL advertises ML-KEM in supported_groups but sends only an x25519 share: not reset
        let flows =
            crate::analyze::analyze(include_bytes!("../tests/fixtures/openssl-hrr.pcap")).unwrap();
        let hello = flows[0].raw_hello.clone();
        assert!(
            hello::parse(&hello)
                .unwrap()
                .groups
                .iter()
                .any(|g| g.contains("MLKEM"))
        );
        let o = exchange(
            &[&hello],
            b"ok",
            Opts {
                reset_unknown_group: true,
                ..opts(String::new())
            },
        )
        .await;
        assert_eq!(o.upstream.unwrap(), hello);
    }

    #[tokio::test]
    async fn first_segment_bytes_resets_unless_the_hello_fits() {
        for (hello, n, reset) in [
            (GO_MLKEM, 0, true),
            (GO_MLKEM, 1, true),
            (GO_MLKEM, 1460, true),
            (GO_MLKEM, 1509, true),
            (GO_MLKEM, 1510, false),
            (GO_MLKEM, 1511, false),
            (GO_CLASSIC, 287, true),
            (GO_CLASSIC, 288, false),
            (GO_CLASSIC, 1460, false),
        ] {
            let o = exchange(
                &[hello],
                b"ok",
                Opts {
                    first_segment_bytes: Some(n),
                    ..opts(String::new())
                },
            )
            .await;
            assert_eq!(
                o.client.is_err(),
                reset,
                "{} B hello, limit {n}",
                hello.len()
            );
            assert_eq!(
                o.upstream.is_none(),
                reset,
                "{} B hello, limit {n}",
                hello.len()
            );
            assert_eq!(
                o.report.action.starts_with("RST"),
                reset,
                "{}",
                o.report.action
            );
        }
    }

    #[tokio::test]
    async fn faults_combine() {
        // strip + split + delay: the upstream gets the stripped hello in small writes
        let o = exchange(
            &[GO_MLKEM],
            b"ok",
            Opts {
                strip_pq: true,
                split: Some(100),
                delay_ms: 5,
                ..opts(String::new())
            },
        )
        .await;
        let got = o.upstream.unwrap();
        assert!(
            !hello::parse(&got)
                .unwrap()
                .groups
                .iter()
                .any(|g| g.contains("MLKEM"))
        );
        assert_eq!(o.report.chunks.iter().sum::<usize>(), got.len());
        assert!(o.report.chunks.iter().all(|c| *c <= 100));
        // a reset fault wins over everything else: nothing is forwarded
        for o in [
            Opts {
                strip_pq: true,
                reset_unknown_group: true,
                ..opts(String::new())
            },
            Opts {
                split: Some(10),
                first_segment_bytes: Some(100),
                ..opts(String::new())
            },
        ] {
            let out = exchange(&[GO_MLKEM], b"ok", o).await;
            assert!(out.upstream.is_none() && out.client.is_err() && out.report.chunks.is_empty());
        }
    }

    #[tokio::test]
    async fn clients_that_do_not_speak_tls_are_closed_without_touching_the_upstream() {
        for send in [&b"GET / HTTP/1.1\r\n\r\n"[..], &GO_MLKEM[..700], &[][..]] {
            let o = exchange(&[send], b"", opts(String::new())).await;
            assert!(o.upstream.is_none(), "{} B", send.len());
            assert_eq!(
                (o.client.unwrap(), o.report.action.as_str()),
                (vec![], "closed")
            );
            assert!(o.report.error.is_some());
        }
    }

    #[tokio::test]
    async fn a_dead_upstream_closes_the_client_and_says_why() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = l.local_addr().unwrap().to_string();
        drop(l);
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        let o = Opts {
            upstream: dead.clone(),
            ..opts(String::new())
        };
        let px = tokio::spawn(async move {
            let (s, p) = front.accept().await.unwrap();
            handle(s, p.to_string(), &o).await
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(GO_MLKEM).await.unwrap();
        let mut v = Vec::new();
        assert_eq!(c.read_to_end(&mut v).await.unwrap(), 0);
        let r = px.await.unwrap();
        assert_eq!(r.action, "closed");
        assert!(r.error.unwrap().starts_with(&format!("upstream {dead}")));
    }
}
