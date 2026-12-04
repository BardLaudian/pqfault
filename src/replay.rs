//! `replay <pcap> --target host:port`: resend a captured ClientHello with its original segmentation.
use crate::analyze::{self, Ev};
use std::time::Duration;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream, time::{sleep, timeout}};

pub async fn run(pcap: &std::path::Path, target: &str, flow: usize) -> Result<(), String> {
    let data = std::fs::read(pcap).map_err(|e| format!("{}: {e}", pcap.display()))?;
    let flows = analyze::analyze(&data)?;
    let f = flows.iter().filter(|f| !f.raw_hello.is_empty()).nth(flow).ok_or("no flow with a ClientHello at that index")?;
    let mut s = TcpStream::connect(target).await.map_err(|e| format!("{target}: {e}"))?;
    s.set_nodelay(true).map_err(|e| e.to_string())?;
    // Cut where the capture cut; without segment info send it whole.
    let sizes = if f.hello_segments.is_empty() { vec![f.raw_hello.len()] } else { f.hello_segments.clone() };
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
    println!("replayed {} B in {:?} -> {target}", f.raw_hello.len(), f.hello_segments);
    let mut buf = Vec::new();
    let end = loop {
        let mut chunk = [0u8; 4096];
        match timeout(Duration::from_secs(3), s.read(&mut chunk)).await {
            Err(_) => break Ev::Timeout,
            Ok(Ok(0)) => break Ev::Fin,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => break Ev::Rst,
        }
        if buf.len() > 64 * 1024 || !analyze::server_events(&buf).is_empty() && buf.len() > 4096 {
            break Ev::Data;
        }
    };
    let mut ev = analyze::server_events(&buf);
    ev.push(end);
    println!("target: {}", ev.iter().map(Ev::text).collect::<Vec<_>>().join(" > "));
    Ok(())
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
        run(std::path::Path::new("tests/fixtures/go-mlkem-reset.pcap"), &addr, 0).await.unwrap();
        assert_eq!(srv.await.unwrap(), vec![1436, 74]);
    }
}
