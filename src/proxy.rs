//! `proxy`: a TCP middlebox in front of a real server that misbehaves on the ClientHello.
use crate::hello;
use serde::Serialize;
use std::time::Duration;
use tokio::{
    io::{copy_bidirectional, AsyncWriteExt},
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
    let mut r = Report { peer, action: "forwarded unchanged".into(), ..Default::default() };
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
                r.action = format!("stripped hybrid groups ({} B -> {} B)", buf.len(), out.len());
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
        r.action = format!("{}; split into {} write(s), {} ms delay", r.action, r.chunks.len(), o.delay_ms);
    }
    match copy_bidirectional(&mut c, &mut up).await {
        Ok((u, d)) => (r.bytes_up, r.bytes_down) = (u, d),
        Err(e) => r.error = Some(e.to_string()),
    }
    r
}

impl Default for Opts {
    fn default() -> Self {
        Opts { listen: "127.0.0.1:4433".into(), upstream: String::new(), split: None, delay_ms: 0, strip_pq: false, reset_unknown_group: false, first_segment_bytes: None, json: false }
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
                println!("== {}  SNI: {}  ClientHello: {} B  chunks: {:?}", r.peer, r.sni.as_deref().unwrap_or("-"), r.client_hello_bytes, r.chunks);
                println!("   action: {}  up/down: {}/{} B", r.action, r.bytes_up, r.bytes_down);
                if let Some(e) = &r.error { println!("   error: {e}"); }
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
        Opts { listen: String::new(), upstream, split: None, delay_ms: 0, strip_pq: false, reset_unknown_group: false, first_segment_bytes: None, json: false }
    }

    /// Upstream that records everything the proxy sends and answers "ok"; returns (what it got, report, client read).
    async fn run_once(o: Opts) -> (Vec<u8>, Report, std::io::Result<Vec<u8>>) {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let o = Opts { upstream: up.local_addr().unwrap().to_string(), ..o };
        let srv = tokio::spawn(async move {
            let Ok(Ok((mut s, _))) = tokio::time::timeout(Duration::from_secs(2), up.accept()).await else { return vec![] };
            let mut got = Vec::new();
            // read until the whole ClientHello parsed, then answer
            while hello::parse(&got) == Err(hello::Error::Incomplete) {
                let mut b = [0u8; 4096];
                match s.read(&mut b).await { Ok(0) | Err(_) => break, Ok(n) => got.extend_from_slice(&b[..n]) }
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
        assert_eq!((got.as_slice(), res.unwrap().as_slice()), (GO_MLKEM, &b"ok"[..]));
        assert_eq!(r.chunks, [GO_MLKEM.len()]);
    }

    #[tokio::test]
    async fn splits_and_delays() {
        let o = Opts { split: Some(600), delay_ms: 20, ..opts(String::new()) };
        let (got, r, res) = run_once(o).await;
        assert_eq!((got.as_slice(), res.is_ok()), (GO_MLKEM, true));
        assert_eq!(r.chunks, [600, 600, 310]);
    }

    #[tokio::test]
    async fn strips_the_hybrid_group() {
        let (got, r, _) = run_once(Opts { strip_pq: true, ..opts(String::new()) }).await;
        let ch = hello::parse(&got).unwrap();
        assert_eq!(ch.sni.as_deref(), Some("capture.test"));
        assert!(!ch.groups.iter().any(|g| g.contains("MLKEM")) && ch.key_shares.len() == 1, "{:?}", ch.groups);
        assert_eq!(got.len(), GO_MLKEM.len() - 1216 - 4 - 2);
        assert!(r.action.starts_with("stripped"));
    }

    #[tokio::test]
    async fn resets_the_client() {
        for o in [Opts { reset_unknown_group: true, ..opts(String::new()) }, Opts { first_segment_bytes: Some(1460), ..opts(String::new()) }] {
            let (got, r, res) = run_once(o).await;
            assert!(r.action.starts_with("RST") && res.is_err() && got.is_empty(), "{}", r.action);
        }
        // a hello that fits the first segment is not reset
        let (_, r, res) = run_once(Opts { first_segment_bytes: Some(2000), ..opts(String::new()) }).await;
        assert!(res.is_ok(), "{}", r.action);
    }
}
