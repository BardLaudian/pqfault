mod analyze;
mod hello;
mod pcap;
mod proxy;
mod quic;
mod replay;
mod scenario;

use clap::{Parser, Subcommand, ValueEnum};
use hello::ClientHello;
use serde::Serialize;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[derive(Parser)]
#[command(
    version,
    about = "Hostile TLS server/middlebox fixture for the post-quantum transition"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Listen and report what each client sends in its ClientHello.
    Serve {
        #[arg(long, default_value = "127.0.0.1:4433")]
        listen: String,
        #[arg(long, value_enum, default_value = "sink")]
        persona: Persona,
        /// first-segment-only: how many bytes the fake middlebox sees (1460 = Ethernet MSS).
        #[arg(long, default_value_t = 1460)]
        first_segment_bytes: usize,
        /// One JSON object per connection instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Sit in front of a real server and misbehave on the ClientHello.
    Proxy {
        #[arg(long, default_value = "127.0.0.1:4433")]
        listen: String,
        /// Real server to forward to (host:port).
        #[arg(long)]
        upstream: String,
        /// Forward the ClientHello in writes of N bytes.
        #[arg(long)]
        split: Option<usize>,
        /// Wait this many ms before each write upstream.
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        /// Remove hybrid/unknown groups from the ClientHello. A real server's handshake then fails at Finished.
        #[arg(long)]
        strip_pq: bool,
        /// RST the client when a key share group is unknown to a legacy middlebox (ML-KEM).
        #[arg(long)]
        reset_unknown_group: bool,
        /// RST the client when the ClientHello is not complete in its first N bytes.
        #[arg(long)]
        first_segment_bytes: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// UDP listener that decrypts QUIC Initial packets and reports the ClientHello.
    Quic {
        #[arg(long, default_value = "127.0.0.1:4433")]
        listen: String,
        #[arg(long, value_enum, default_value = "sink")]
        persona: quic::QuicPersona,
        #[arg(long)]
        json: bool,
    },
    /// Run a scenario file (TOML): `mode = "serve"` or `mode = "proxy"` plus the same options as the flags.
    Run { file: std::path::PathBuf },
    /// Send the ClientHello captured in a pcap (same segmentation) to a target and show how it answers.
    Replay {
        pcap: std::path::PathBuf,
        #[arg(long)]
        target: String,
        /// Which flow of the capture (0 = first with a ClientHello).
        #[arg(long, default_value_t = 0)]
        flow: usize,
    },
    /// Reassemble the TCP flows of a classic pcap and diagnose why each TLS handshake failed.
    Analyze {
        pcap: std::path::PathBuf,
        /// One JSON object per flow instead of text.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, PartialEq, ValueEnum, Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Persona {
    /// Read the ClientHello, report, close. Never answers.
    Sink,
    /// Answer with a HelloRetryRequest asking for X25519MLKEM768, then report the 2nd ClientHello.
    Hrr,
    /// RST when a key share has a group a legacy middlebox does not know (e.g. ML-KEM).
    ResetUnknownGroup,
    /// Fake Traefik/FortiGate: RST if the ClientHello is not complete in the first segment.
    /// Otherwise reply with a handshake_failure alert (no crypto yet, so it cannot go on).
    FirstSegmentOnly,
}

#[derive(Serialize)]
struct Report {
    peer: String,
    persona: Persona,
    /// Size of each read(); approximate segment boundaries (the kernel may coalesce segments).
    reads: Vec<usize>,
    #[serde(flatten)]
    hello: Option<ClientHello>,
    /// hrr persona: the ClientHello sent after the HelloRetryRequest.
    hello2: Option<ClientHello>,
    reads2: Vec<usize>,
    /// What the server did to the connection.
    action: String,
    error: Option<String>,
}

const MLKEM: u16 = 0x11EC;
const ALERT_HANDSHAKE_FAILURE: [u8; 7] = [0x15, 3, 3, 0, 2, 2, 40];

/// Read until a full ClientHello parses.
async fn read_hello(
    s: &mut TcpStream,
    reads: &mut Vec<usize>,
) -> Result<(Vec<u8>, ClientHello), String> {
    let mut buf = Vec::new();
    loop {
        let mut chunk = [0u8; 4096];
        match timeout(Duration::from_secs(5), s.read(&mut chunk)).await {
            Err(_) => return Err("timeout waiting for a complete ClientHello".into()),
            Ok(Err(e)) => return Err(e.to_string()),
            Ok(Ok(0)) => return Err("connection closed before a complete ClientHello".into()),
            Ok(Ok(n)) => {
                reads.push(n);
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 64 * 1024 {
                    return Err("ClientHello larger than 64 KiB".into());
                }
                match hello::parse(&buf) {
                    Err(hello::Error::Incomplete) => continue,
                    r => return r.map(|h| (buf, h)).map_err(|e| e.to_string()),
                }
            }
        }
    }
}

/// HelloRetryRequest (RFC 8446 4.1.4) selecting `group`; needs no crypto.
fn hrr(ch: &ClientHello, group: u16) -> Vec<u8> {
    const RANDOM: [u8; 32] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8,
        0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8,
        0x33, 0x9C,
    ];
    let suite = [0x1301, 0x1302, 0x1303]
        .into_iter()
        .find(|s| ch.cipher_suites.contains(s));
    let suite = suite
        .or(ch.cipher_suites.first().copied())
        .unwrap_or(0x1301);
    let mut body = [
        &[3, 3][..],
        &RANDOM,
        &[ch.session_id.len() as u8],
        &ch.session_id,
    ]
    .concat();
    body.extend_from_slice(&suite.to_be_bytes());
    body.push(0); // compression
    let exts = [
        &[0, 43, 0, 2, 3, 4][..],
        &[0, 51, 0, 2],
        &group.to_be_bytes(),
    ]
    .concat(); // supported_versions=1.3, key_share
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let hs = [&[2, 0][..], &(body.len() as u16).to_be_bytes(), &body].concat();
    [&[0x16, 3, 3][..], &(hs.len() as u16).to_be_bytes(), &hs].concat()
}

/// Close with RST instead of FIN.
fn reset(s: TcpStream) {
    // The deprecation is about a non-zero linger blocking on drop; zero linger never blocks.
    #[allow(deprecated)]
    let _ = s.set_linger(Some(Duration::ZERO));
}

struct Cfg {
    persona: Persona,
    first_segment_bytes: usize,
}

async fn handle(mut s: TcpStream, peer: String, cfg: &Cfg) -> Report {
    let mut r = Report {
        peer,
        persona: cfg.persona,
        reads: vec![],
        hello: None,
        hello2: None,
        reads2: vec![],
        action: "closed".into(),
        error: None,
    };
    let (buf, h) = match read_hello(&mut s, &mut r.reads).await {
        Ok(x) => x,
        Err(e) => {
            r.error = Some(e);
            return r;
        }
    };
    match cfg.persona {
        Persona::Sink => {}
        Persona::Hrr => {
            let sent = s.write_all(&hrr(&h, MLKEM)).await;
            r.action = "sent HelloRetryRequest for X25519MLKEM768".into();
            if h.key_shares.iter().any(|k| k.id == MLKEM) {
                r.action += " (client already sent that key share: protocol violation)";
            }
            match sent {
                Ok(()) => match read_hello(&mut s, &mut r.reads2).await {
                    Ok((_, h2)) => r.hello2 = Some(h2),
                    Err(e) => r.error = Some(format!("after HRR: {e}")),
                },
                Err(e) => r.error = Some(e.to_string()),
            }
        }
        Persona::ResetUnknownGroup => {
            if let Some(k) = h.key_shares.iter().find(|k| !hello::legacy_known(k.id)) {
                r.action = format!("RST: unknown key share group {}", k.group);
                reset(s);
            }
        }
        Persona::FirstSegmentOnly => {
            let first = &buf[..buf.len().min(cfg.first_segment_bytes)];
            if hello::parse(first) == Err(hello::Error::Incomplete) {
                r.action = format!(
                    "RST: ClientHello not complete in the first {} B",
                    cfg.first_segment_bytes
                );
                reset(s);
            } else {
                r.action =
                    "ClientHello complete in the first segment: sent handshake_failure alert"
                        .into();
                let _ = s.write_all(&ALERT_HANDSHAKE_FAILURE).await;
            }
        }
    }
    r.hello = Some(h);
    r
}

fn name(p: Persona) -> String {
    p.to_possible_value().unwrap().get_name().to_string()
}

fn print_text(r: &Report) {
    println!(
        "== {}  persona: {}  reads: {:?}",
        r.peer,
        name(r.persona),
        r.reads
    );
    println!("   action: {}", r.action);
    if let Some(e) = &r.error {
        println!("   error: {e}");
    }
    for (n, h) in [("", &r.hello), ("2nd ", &r.hello2)] {
        let Some(h) = h else { continue };
        println!("   {n}SNI: {}", h.sni.as_deref().unwrap_or("-"));
        println!("   {n}ClientHello: {} B on the wire", h.wire_bytes);
        println!("   {n}groups: {}", h.groups.join(", "));
        for k in &h.key_shares {
            println!("   {n}key_share: {} ({} B)", k.group, k.bytes);
        }
    }
}

fn die(e: impl std::fmt::Display) -> ! {
    eprintln!("error: {e}");
    std::process::exit(1)
}

async fn serve(
    listen: String,
    persona: Persona,
    first_segment_bytes: usize,
    json: bool,
) -> std::io::Result<()> {
    let l = TcpListener::bind(&listen).await?;
    eprintln!("pqfault listening on {listen} (persona: {})", name(persona));
    serve_on(l, persona, first_segment_bytes, json).await
}

/// The accept loop, on a listener the caller already bound (tests bind port 0).
async fn serve_on(
    l: TcpListener,
    persona: Persona,
    first_segment_bytes: usize,
    json: bool,
) -> std::io::Result<()> {
    let cfg: &'static Cfg = Box::leak(Box::new(Cfg {
        persona,
        first_segment_bytes,
    }));
    loop {
        let (s, peer) = l.accept().await?;
        s.set_nodelay(true)?;
        tokio::spawn(async move {
            let r = handle(s, peer.to_string(), cfg).await;
            if json {
                println!("{}", serde_json::to_string(&r).unwrap())
            } else {
                print_text(&r)
            }
        });
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    match Cli::parse().cmd {
        Cmd::Serve {
            listen,
            persona,
            first_segment_bytes,
            json,
        } => serve(listen, persona, first_segment_bytes, json).await,
        Cmd::Proxy {
            listen,
            upstream,
            split,
            delay_ms,
            strip_pq,
            reset_unknown_group,
            first_segment_bytes,
            json,
        } => {
            proxy::run(proxy::Opts {
                listen,
                upstream,
                split,
                delay_ms,
                strip_pq,
                reset_unknown_group,
                first_segment_bytes,
                json,
            })
            .await
        }
        Cmd::Quic {
            listen,
            persona,
            json,
        } => quic::run(&listen, persona, json).await,
        Cmd::Run { file } => match scenario::load(&file).unwrap_or_else(|e| die(e)) {
            scenario::Scenario::Serve {
                listen,
                persona,
                first_segment_bytes,
                json,
            } => serve(listen, persona, first_segment_bytes, json).await,
            scenario::Scenario::Proxy(o) => proxy::run(o).await,
            scenario::Scenario::Quic {
                listen,
                persona,
                json,
            } => quic::run(&listen, persona, json).await,
        },
        Cmd::Replay { pcap, target, flow } => {
            replay::run(&pcap, &target, flow)
                .await
                .unwrap_or_else(|e| die(e));
            Ok(())
        }
        Cmd::Analyze { pcap, json } => {
            analyze::run(&pcap, json).unwrap_or_else(|e| die(e));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run one connection against `persona`; the client sends `hello` and returns what the server answers.
    async fn run(persona: Persona, seg: usize, hello: &[u8]) -> (Report, std::io::Result<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, p) = l.accept().await.unwrap();
            handle(
                s,
                p.to_string(),
                &Cfg {
                    persona,
                    first_segment_bytes: seg,
                },
            )
            .await
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(hello).await.unwrap();
        let mut got = Vec::new();
        let res = if persona == Persona::Hrr {
            let mut hdr = [0u8; 5];
            c.read_exact(&mut hdr).await.unwrap();
            got.resize(u16::from_be_bytes([hdr[3], hdr[4]]) as usize, 0);
            c.read_exact(&mut got).await.unwrap();
            // second ClientHello, as a real client sends it (CCS first)
            c.write_all(
                &[
                    vec![0x14, 3, 3, 0, 1, 1],
                    hello::sample("x.test", &[(MLKEM, 1216)]),
                ]
                .concat(),
            )
            .await
            .unwrap();
            Ok(got)
        } else {
            c.read_to_end(&mut got).await.map(|_| got)
        };
        (srv.await.unwrap(), res)
    }

    #[tokio::test]
    async fn hrr_asks_for_mlkem_and_reads_second_hello() {
        let (r, hrr) = run(Persona::Hrr, 1460, &hello::sample("x.test", &[(0x1D, 32)])).await;
        let hrr = hrr.unwrap();
        assert_eq!(&hrr[..6], &[2, 0, 0, hrr.len() as u8 - 4, 3, 3]);
        assert_eq!(&hrr[hrr.len() - 2..], &MLKEM.to_be_bytes()); // key_share ext data is last
        assert_eq!(&hrr[38..43], &[4, 9, 9, 9, 9]); // session id echoed
        assert_eq!(r.hello2.unwrap().key_shares[0].group, "X25519MLKEM768");
    }

    #[tokio::test]
    async fn reset_unknown_group_resets_only_on_mlkem() {
        let (r, res) = run(
            Persona::ResetUnknownGroup,
            1460,
            &hello::sample("x.test", &[(MLKEM, 1216)]),
        )
        .await;
        assert!(
            r.action.starts_with("RST") && res.is_err(),
            "{} {res:?}",
            r.action
        );
        let (r, res) = run(
            Persona::ResetUnknownGroup,
            1460,
            &hello::sample("x.test", &[(0x1D, 32)]),
        )
        .await;
        assert_eq!((r.action.as_str(), res.unwrap()), ("closed", vec![]));
    }

    #[tokio::test]
    async fn first_segment_only_fails_on_big_hello_not_on_small() {
        let (r, res) = run(
            Persona::FirstSegmentOnly,
            1000,
            &hello::sample("x.test", &[(MLKEM, 1216), (0x1D, 32)]),
        )
        .await;
        assert!(
            r.action.starts_with("RST") && res.is_err(),
            "{} {res:?}",
            r.action
        );
        let (r, res) = run(
            Persona::FirstSegmentOnly,
            1000,
            &hello::sample("x.test", &[(0x1D, 32)]),
        )
        .await;
        assert!(r.action.contains("handshake_failure") && res.unwrap() == ALERT_HANDSHAKE_FAILURE);
    }

    // Real captures from Go 1.27 (crypto/tls) over loopback; the second has GODEBUG=tlsmlkem=0.
    const GO_MLKEM: &[u8] = include_bytes!("../tests/fixtures/go-mlkem.bin");
    const GO_CLASSICAL: &[u8] = include_bytes!("../tests/fixtures/go-classical.bin");

    #[test]
    fn parses_real_go_captures() {
        let h = hello::parse(GO_MLKEM).unwrap();
        assert_eq!(
            (h.sni.as_deref(), h.wire_bytes),
            (Some("capture.test"), 1510)
        );
        assert_eq!(h.groups[0], "X25519MLKEM768");
        assert_eq!(
            h.key_shares.iter().map(|k| k.bytes).collect::<Vec<_>>(),
            [1216, 32]
        );
        let h = hello::parse(GO_CLASSICAL).unwrap();
        assert_eq!((h.groups.len(), h.wire_bytes), (4, 288));
    }

    /// The Traefik/FortiGate case: the real Go ClientHello (1510 B) does not fit one 1460 B segment.
    #[tokio::test]
    async fn real_go_hello_breaks_first_segment_only_unless_mlkem_disabled() {
        let (r, res) = run(Persona::FirstSegmentOnly, 1460, GO_MLKEM).await;
        assert!(
            r.action.starts_with("RST") && res.is_err(),
            "{} {res:?}",
            r.action
        );
        let (r, res) = run(Persona::FirstSegmentOnly, 1460, GO_CLASSICAL).await;
        assert!(r.action.contains("handshake_failure") && res.unwrap() == ALERT_HANDSHAKE_FAILURE);
        let (r, res) = run(Persona::ResetUnknownGroup, 1460, GO_MLKEM).await;
        assert!(r.action.starts_with("RST") && res.is_err());
    }
}
