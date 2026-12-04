//! `replay <pcap> --target host:port`: resend a captured ClientHello with its original segmentation.
use crate::analyze::{self, Ev};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};

pub async fn run(pcap: &std::path::Path, target: &str, flow: usize) -> Result<(), String> {
    let announce =
        |sent: usize, segments: &[usize]| println!("replayed {sent} B in {segments:?} -> {target}");
    let events = replay(pcap, target, flow, Duration::from_secs(3), announce).await?;
    println!(
        "target: {}",
        events.iter().map(Ev::text).collect::<Vec<_>>().join(" > ")
    );
    Ok(())
}

/// Send the ClientHello and collect the answer; `wait` is how long to listen for silence before giving up.
pub async fn replay(
    pcap: &std::path::Path,
    target: &str,
    flow: usize,
    wait: Duration,
    announce: impl FnOnce(usize, &[usize]),
) -> Result<Vec<Ev>, String> {
    let data = std::fs::read(pcap).map_err(|e| format!("{}: {e}", pcap.display()))?;
    let flows = analyze::analyze(&data)?;
    let f = flows
        .iter()
        .filter(|f| !f.raw_hello.is_empty())
        .nth(flow)
        .ok_or("no flow with a ClientHello at that index")?;
    let mut s = TcpStream::connect(target)
        .await
        .map_err(|e| format!("{target}: {e}"))?;
    s.set_nodelay(true).map_err(|e| e.to_string())?;
    // Cut where the capture cut; without segment info send it whole.
    let sizes = if f.hello_segments.is_empty() {
        vec![f.raw_hello.len()]
    } else {
        f.hello_segments.clone()
    };
    let mut rest = &f.raw_hello[..];
    for n in sizes {
        let (a, b) = rest.split_at(n.min(rest.len()));
        s.write_all(a).await.map_err(|e| e.to_string())?;
        rest = b;
        sleep(Duration::from_millis(20)).await; // shortcut: 20 ms is a guess to keep the kernel from coalescing, tune if tcpdump shows merged segments
    }
    if !rest.is_empty() {
        s.write_all(rest).await.map_err(|e| e.to_string())?;
    }
    announce(f.raw_hello.len(), &f.hello_segments);
    let mut buf = Vec::new();
    let end = loop {
        let mut chunk = [0u8; 4096];
        match timeout(wait, s.read(&mut chunk)).await {
            Err(_) => break Ev::Timeout,
            Ok(Ok(0)) => break Ev::Fin,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => break Ev::Rst,
        }
        if buf.len() > 64 * 1024 || !analyze::server_events(&buf).is_empty() && buf.len() > 4096 {
            break Ev::Data;
        }
    };
    let mut events = analyze::server_events(&buf);
    events.push(end);
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keeps_capture_segmentation_and_decodes_the_answer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let srv = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut reads = vec![];
            let mut total = 0;
            while total < 1510 {
                let mut b = [0u8; 4096];
                let n = s.read(&mut b).await.unwrap();
                reads.push(n);
                total += n;
            }
            s.write_all(&[0x15, 3, 3, 0, 2, 2, 40]).await.unwrap();
            reads
        });
        run(
            std::path::Path::new("tests/fixtures/go-mlkem-reset.pcap"),
            &addr,
            0,
        )
        .await
        .unwrap();
        assert_eq!(srv.await.unwrap(), vec![1436, 74]);
    }

    use crate::{Persona, serve_on};
    use std::{cell::RefCell, path::Path};
    use tokio::net::TcpListener;

    const MLKEM: &str = "tests/fixtures/go-mlkem-reset.pcap";
    const CLASSIC: &str = "tests/fixtures/go-classical-alert.pcap";
    const WAIT: Duration = Duration::from_millis(300);

    /// Run `persona` on 127.0.0.1:0, replay flow `flow` of `pcap` against it: (events, bytes sent, segments).
    async fn against(persona: Persona, pcap: &str, flow: usize) -> (Vec<Ev>, usize, Vec<usize>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let srv = tokio::spawn(serve_on(l, persona, 1460, true));
        let sent = RefCell::new((0, vec![]));
        let ev = replay(Path::new(pcap), &addr, flow, WAIT, |n, s| {
            *sent.borrow_mut() = (n, s.to_vec())
        })
        .await
        .unwrap();
        srv.abort();
        let (n, segs) = sent.into_inner();
        (ev, n, segs)
    }

    #[tokio::test]
    async fn sink_closes_after_reading_the_hello() {
        assert_eq!(
            against(Persona::Sink, MLKEM, 0).await,
            (vec![Ev::Fin], 1510, vec![1436, 74])
        );
        assert_eq!(
            against(Persona::Sink, CLASSIC, 0).await,
            (vec![Ev::Fin], 288, vec![288])
        );
    }

    #[tokio::test]
    async fn hrr_answers_with_a_retry_request_for_mlkem_then_waits() {
        // Go's hello already carries the ML-KEM share (a protocol violation the server only notes), OpenSSL's does not.
        for pcap in [MLKEM, "tests/fixtures/openssl-hrr.pcap"] {
            let (ev, _, _) = against(Persona::Hrr, pcap, 0).await;
            assert_eq!(ev, vec![Ev::Hrr(0x11EC), Ev::Timeout], "{pcap}");
        }
    }

    #[tokio::test]
    async fn reset_personas_reset_only_what_they_should() {
        assert_eq!(
            against(Persona::ResetUnknownGroup, MLKEM, 0).await.0,
            vec![Ev::Rst]
        );
        assert_eq!(
            against(Persona::ResetUnknownGroup, CLASSIC, 0).await.0,
            vec![Ev::Fin]
        );
        assert_eq!(
            against(Persona::FirstSegmentOnly, MLKEM, 0).await.0,
            vec![Ev::Rst]
        );
        assert_eq!(
            against(Persona::FirstSegmentOnly, CLASSIC, 0).await.0,
            vec![Ev::Alert(2, 40), Ev::Fin]
        );
    }

    #[tokio::test]
    async fn flow_selects_which_capture_flow_is_replayed() {
        let pcap = "tests/fixtures/chromium-mlkem-reset.pcap";
        let flows = analyze::analyze(&std::fs::read(pcap).unwrap()).unwrap();
        let hellos: Vec<_> = flows.iter().filter(|f| !f.raw_hello.is_empty()).collect();
        assert!(hellos.len() >= 2);
        for i in [0, 1, hellos.len() - 1] {
            let (_, n, segs) = against(Persona::Sink, pcap, i).await;
            assert_eq!(
                (n, segs.iter().sum::<usize>()),
                (hellos[i].raw_hello.len(), hellos[i].raw_hello.len()),
                "flow {i}"
            );
        }
    }

    #[tokio::test]
    async fn a_silent_target_is_reported_as_a_timeout() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let hold = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(s);
        });
        let ev = replay(
            Path::new(CLASSIC),
            &addr,
            0,
            Duration::from_millis(100),
            |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(ev, vec![Ev::Timeout]);
        hold.abort();
    }

    async fn go(pcap: &str, target: &str, flow: usize) -> Result<Vec<Ev>, String> {
        replay(Path::new(pcap), target, flow, WAIT, |_, _| {}).await
    }

    #[tokio::test]
    async fn errors_are_reported_not_panics() {
        let err = |r: Result<Vec<Ev>, String>| r.err().unwrap();
        // no such file
        assert!(err(go("tests/fixtures/nope.pcap", "127.0.0.1:1", 0).await).contains("nope.pcap"));
        // flow out of range (the capture has one ClientHello), then a capture with none
        assert_eq!(
            err(go(MLKEM, "127.0.0.1:1", 1).await),
            "no flow with a ClientHello at that index"
        );
        let dir = std::env::temp_dir();
        let empty = dir.join(format!("pqfault-replay-empty-{}.pcap", std::process::id()));
        let junk = dir.join(format!("pqfault-replay-junk-{}.pcap", std::process::id()));
        std::fs::write(
            &empty,
            [
                &0xa1b2c3d4u32.to_le_bytes()[..],
                &[0; 16],
                &1u32.to_le_bytes(),
            ]
            .concat(),
        )
        .unwrap();
        std::fs::write(&junk, b"definitely not a capture").unwrap();
        assert_eq!(
            err(go(empty.to_str().unwrap(), "127.0.0.1:1", 0).await),
            "no flow with a ClientHello at that index"
        );
        assert_eq!(
            err(go(junk.to_str().unwrap(), "127.0.0.1:1", 0).await),
            "not a pcap file"
        );
        let _ = (std::fs::remove_file(empty), std::fs::remove_file(junk));
        // nothing listening: bind a port, then free it
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = l.local_addr().unwrap().to_string();
        drop(l);
        assert!(err(go(MLKEM, &closed, 0).await).starts_with(&closed));
    }
}
