mod hello;

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use std::time::Duration;
use tokio::{io::AsyncReadExt, net::{TcpListener, TcpStream}, time::timeout};

#[derive(Parser)]
#[command(version, about = "Hostile TLS server/middlebox fixture for the post-quantum transition")]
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
        /// One JSON object per connection instead of text.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, ValueEnum)]
enum Persona {
    /// Read the ClientHello, report, close. Never answers.
    Sink,
}

#[derive(Serialize)]
struct Report {
    peer: String,
    /// Size of each read(); approximate segment boundaries (the kernel may coalesce segments).
    reads: Vec<usize>,
    #[serde(flatten)]
    hello: Option<hello::ClientHello>,
    error: Option<String>,
}

async fn handle(mut s: TcpStream, peer: String) -> Report {
    let (mut buf, mut reads) = (Vec::new(), Vec::new());
    let result = loop {
        let mut chunk = [0u8; 4096];
        match timeout(Duration::from_secs(5), s.read(&mut chunk)).await {
            Err(_) => break Err("timeout waiting for a complete ClientHello".to_string()),
            Ok(Err(e)) => break Err(e.to_string()),
            Ok(Ok(0)) => break Err("connection closed before a complete ClientHello".to_string()),
            Ok(Ok(n)) => {
                reads.push(n);
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 64 * 1024 {
                    break Err("ClientHello larger than 64 KiB".to_string());
                }
                match hello::parse(&buf) {
                    Err(hello::Error::Incomplete) => continue,
                    r => break r.map_err(|e| e.to_string()),
                }
            }
        }
    };
    let (hello, error) = match result {
        Ok(h) => (Some(h), None),
        Err(e) => (None, Some(e)),
    };
    Report { peer, reads, hello, error }
}

fn print_text(r: &Report) {
    println!("== {}  reads: {:?}", r.peer, r.reads);
    if let Some(e) = &r.error { println!("   error: {e}"); }
    if let Some(h) = &r.hello {
        println!("   SNI: {}", h.sni.as_deref().unwrap_or("-"));
        println!("   ClientHello: {} B on the wire", h.wire_bytes);
        println!("   groups: {}", h.groups.join(", "));
        for k in &h.key_shares { println!("   key_share: {} ({} B)", k.group, k.bytes); }
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let Cmd::Serve { listen, persona: Persona::Sink, json } = Cli::parse().cmd;
    let l = TcpListener::bind(&listen).await?;
    eprintln!("pqfault listening on {listen} (persona: sink)");
    loop {
        let (s, peer) = l.accept().await?;
        s.set_nodelay(true)?;
        tokio::spawn(async move {
            let r = handle(s, peer.to_string()).await;
            if json { println!("{}", serde_json::to_string(&r).unwrap()) } else { print_text(&r) }
        });
    }
}
