//! `analyze <pcap>`: reassemble each TCP flow, parse the ClientHello and say how the handshake went.
use crate::hello::{self, ClientHello};
use crate::pcap::{self, ACK, FIN, Packet, RST, SYN};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::{fmt::Write, net::IpAddr};

type Ep = (IpAddr, u16);
const HRR_RANDOM: [u8; 4] = [0xCF, 0x21, 0xAD, 0x74];

#[derive(Default)]
struct Dir {
    base: Option<u32>,
    syn: bool,
    segs: Vec<(i64, Vec<u8>)>,
    seen: HashSet<(i64, usize)>,
    /// First transmissions (start, len) in capture order.
    first_tx: Vec<(i64, usize)>,
    retrans: usize,
}

impl Dir {
    fn add(&mut self, p: &Packet) {
        if p.flags & SYN != 0 && self.base.is_none() {
            (self.base, self.syn) = (Some(p.seq.wrapping_add(1)), true);
        }
        if p.payload.is_empty() {
            return;
        }
        let base = *self.base.get_or_insert(p.seq);
        let rel = p.seq.wrapping_sub(base) as i32 as i64;
        if self.seen.insert((rel, p.payload.len())) {
            self.first_tx.push((rel, p.payload.len()));
            self.segs.push((rel, p.payload.clone()));
        } else {
            self.retrans += 1;
        }
    }

    /// Contiguous bytes from the start of the stream; stops at the first gap.
    fn stream(&self) -> Vec<u8> {
        let mut segs: Vec<_> = self.segs.iter().collect();
        segs.sort_by_key(|s| s.0);
        let mut pos = if self.syn {
            0
        } else {
            segs.first().map_or(0, |s| s.0)
        };
        let mut out = Vec::new();
        for (rel, d) in segs {
            if *rel > pos {
                break;
            }
            let skip = (pos - rel) as usize;
            if skip < d.len() {
                out.extend_from_slice(&d[skip..]);
                pos = rel + d.len() as i64;
            }
        }
        out
    }
}

#[derive(Debug, PartialEq)]
pub enum Ev {
    Hrr(u16),
    Hello(u16),
    Alert(u8, u8),
    Data,
    Rst,
    Fin,
    Timeout,
}

fn alert_name(d: u8) -> String {
    match d {
        10 => "unexpected_message".into(),
        40 => "handshake_failure".into(),
        47 => "illegal_parameter".into(),
        50 => "decode_error".into(),
        70 => "protocol_version".into(),
        80 => "internal_error".into(),
        109 => "missing_extension".into(),
        110 => "unsupported_extension".into(),
        n => n.to_string(),
    }
}

impl Ev {
    pub fn text(&self) -> String {
        match self {
            Ev::Hrr(g) => format!("HelloRetryRequest({})", hello::group_name(*g)),
            Ev::Hello(g) => format!("ServerHello({})", hello::group_name(*g)),
            Ev::Alert(l, d) => format!(
                "alert({}, {})",
                if *l == 2 { "fatal" } else { "warning" },
                alert_name(*d)
            ),
            Ev::Data => "encrypted data".into(),
            Ev::Rst => "RST".into(),
            Ev::Fin => "FIN".into(),
            Ev::Timeout => "no answer (timeout)".into(),
        }
    }
}

/// ServerHello/HRR handshake message (starting at the type byte) -> (is_hrr, selected group).
fn server_hello(m: &[u8]) -> Option<(bool, u16)> {
    let b = m.get(4..)?;
    let hrr = b.get(2..6)? == HRR_RANDOM;
    let mut i = 2 + 32;
    i += 1 + *b.get(i)? as usize + 3;
    let n = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
    let mut e = b.get(i + 2..i + 2 + n)?;
    while e.len() >= 4 {
        let (ty, l) = (
            u16::from_be_bytes([e[0], e[1]]),
            u16::from_be_bytes([e[2], e[3]]) as usize,
        );
        let d = e.get(4..4 + l)?;
        if ty == 51 {
            return Some((hrr, u16::from_be_bytes([*d.first()?, *d.get(1)?])));
        }
        e = &e[4 + l..];
    }
    None
}

pub fn server_events(mut s: &[u8]) -> Vec<Ev> {
    let mut v = Vec::new();
    while s.len() >= 5 {
        let n = (u16::from_be_bytes([s[3], s[4]]) as usize).min(s.len() - 5);
        let rec = &s[5..5 + n];
        match (s[0], rec) {
            (0x16, [2, ..]) => {
                v.extend(server_hello(rec).map(|(h, g)| if h { Ev::Hrr(g) } else { Ev::Hello(g) }))
            }
            (0x15, [l, d, ..]) => v.push(Ev::Alert(*l, *d)),
            (0x17, _) if v.last() != Some(&Ev::Data) => v.push(Ev::Data),
            _ => {}
        }
        s = &s[5 + n..];
    }
    v
}

#[derive(Serialize)]
pub struct Flow {
    client: String,
    server: String,
    #[serde(flatten)]
    hello: Option<ClientHello>,
    /// TCP payload sizes that carried the first ClientHello (first transmissions only).
    pub hello_segments: Vec<usize>,
    /// Raw first ClientHello record(s), for `replay`.
    #[serde(skip)]
    pub raw_hello: Vec<u8>,
    retransmissions: usize,
    /// What the client did after the HelloRetryRequest, if any.
    hello2: Option<ClientHello>,
    server_events: Vec<String>,
    verdict: &'static str,
    explanation: String,
}

fn analyze_flow(client: Ep, server: Ep, pkts: &[&Packet]) -> Flow {
    let (mut c, mut s) = (Dir::default(), Dir::default());
    let (mut last_ack, mut closed): (Option<u32>, Option<(Ev, Option<i64>)>) = (None, None);
    for p in pkts {
        if p.src == client {
            c.add(p);
        } else {
            s.add(p);
            if p.flags & ACK != 0 {
                last_ack = Some(p.ack);
            }
            if closed.is_none() && p.flags & (RST | FIN) != 0 {
                let acked = last_ack
                    .zip(c.base)
                    .map(|(a, b)| a.wrapping_sub(b) as i32 as i64);
                closed = Some((if p.flags & RST != 0 { Ev::Rst } else { Ev::Fin }, acked));
            }
        }
    }
    let cs = c.stream();
    let hello = hello::parse(&cs).ok();
    let hello2 = hello
        .as_ref()
        .and_then(|h| hello::parse(&cs[h.consumed..]).ok());
    let used = hello.as_ref().map_or(0, |h| h.consumed) + hello2.as_ref().map_or(0, |h| h.consumed);
    // Clients send a middlebox-compat ChangeCipherSpec before the alert too.
    let rest = cs.get(used..).map(|r| {
        if r.first() == Some(&0x14) {
            r.get(6..).unwrap_or(&[])
        } else {
            r
        }
    });
    let client_alert = match rest {
        Some([0x15, _, _, _, _, _, d, ..]) => Some(*d),
        _ => None,
    };
    let hello_segments: Vec<usize> = hello.as_ref().map_or(vec![], |h| {
        c.first_tx
            .iter()
            .filter(|(r, _)| *r < h.wire_bytes as i64)
            .map(|x| x.1)
            .collect()
    });
    let mut ev = server_events(&s.stream());
    let acked = closed.as_ref().and_then(|c| c.1);
    ev.extend(closed.map(|c| c.0));
    let names: Vec<String> = ev.iter().map(Ev::text).collect();

    let (verdict, explanation) = diagnose(
        hello.as_ref(),
        hello2.is_some(),
        client_alert,
        &ev,
        &hello_segments,
        c.retrans,
        acked,
    );
    Flow {
        client: format!("{}:{}", client.0, client.1),
        server: format!("{}:{}", server.0, server.1),
        raw_hello: hello.as_ref().map_or(vec![], |h| cs[..h.consumed].to_vec()),
        hello,
        hello_segments,
        retransmissions: c.retrans,
        hello2,
        server_events: names,
        verdict,
        explanation,
    }
}

fn diagnose(
    h: Option<&ClientHello>,
    retried: bool,
    client_alert: Option<u8>,
    ev: &[Ev],
    segs: &[usize],
    retrans: usize,
    acked: Option<i64>,
) -> (&'static str, String) {
    let Some(h) = h else {
        return ("no-clienthello", "No complete TLS ClientHello in this flow (not TLS, capture started late, or segments missing).".into());
    };
    let pq = h.key_shares.iter().any(|k| !hello::legacy_known(k.id));
    let split = segs.len() > 1;
    let mut x = format!(
        "ClientHello {} B in {} segment(s) {:?}{}.",
        h.wire_bytes,
        segs.len(),
        segs,
        if pq {
            ", with a post-quantum key share"
        } else {
            ""
        }
    );
    let after = |i: usize| ev.get(i..).unwrap_or(&[]);
    match ev.first() {
        Some(Ev::Hrr(g)) => {
            let g = hello::group_name(*g);
            if retried {
                match after(1).first() {
                    Some(Ev::Hello(_)) => (
                        "hrr-ok",
                        format!(
                            "{x} Server asked for {g}; the client retried and the server answered."
                        ),
                    ),
                    Some(e @ (Ev::Alert(..) | Ev::Rst | Ev::Fin)) => (
                        "hrr-retry-rejected",
                        format!(
                            "{x} Server asked for {g}; the client retried but the server answered {}.",
                            e.text()
                        ),
                    ),
                    _ => (
                        "hrr-retry-unanswered",
                        format!("{x} Server asked for {g}; the client retried and got no answer."),
                    ),
                }
            } else if let Some(d) = client_alert {
                (
                    "hrr-rejected-by-client",
                    format!(
                        "{x} Server asked for {g}; the client aborted with alert {}. Check that the client offered {g} without sending its key share.",
                        alert_name(d)
                    ),
                )
            } else {
                (
                    "hrr-no-retry",
                    format!(
                        "{x} Server asked for {g}; the client never sent a second ClientHello."
                    ),
                )
            }
        }
        Some(Ev::Hello(g)) => {
            let note = if pq && !hello::group_name(*g).contains("MLKEM") {
                " The server did not pick a post-quantum group."
            } else {
                ""
            };
            (
                "ok",
                format!(
                    "{x} Server answered with a ServerHello ({}).{note}",
                    hello::group_name(*g)
                ),
            )
        }
        Some(Ev::Alert(_, d)) => (
            "server-alert",
            format!("{x} Server answered with alert {}.", alert_name(*d)),
        ),
        Some(Ev::Rst) => {
            let a = acked.map_or(String::new(), |a| {
                format!(
                    " At the reset the peer had acked {a} of {} ClientHello bytes.",
                    h.wire_bytes
                )
            });
            if split {
                (
                    "reset-split-hello",
                    format!(
                        "{x} The peer reset the connection without replying.{a} Consistent with a server or middlebox that cannot handle a ClientHello split across segments; one capture cannot tell which of the two."
                    ),
                )
            } else {
                (
                    "reset-after-hello",
                    format!("{x} The peer reset the connection without replying.{a}"),
                )
            }
        }
        Some(Ev::Fin) => (
            "closed-without-reply",
            format!("{x} The peer closed the connection without replying."),
        ),
        _ if retrans > 0 => {
            let _ = write!(x, " It was retransmitted {retrans} time(s) with no answer.");
            (
                "silent-drop",
                format!("{x} Consistent with a middlebox dropping the segments."),
            )
        }
        _ => ("no-reply", format!("{x} No server answer in the capture.")),
    }
}

pub fn analyze(data: &[u8]) -> Result<Vec<Flow>, String> {
    let pkts = pcap::read(data)?;
    let mut order = Vec::new();
    let mut flows: HashMap<(Ep, Ep), Vec<&Packet>> = HashMap::new();
    for p in &pkts {
        let key = if p.src <= p.dst {
            (p.src, p.dst)
        } else {
            (p.dst, p.src)
        };
        flows
            .entry(key)
            .or_insert_with(|| {
                order.push(key);
                vec![]
            })
            .push(p);
    }
    Ok(order
        .into_iter()
        .map(|k| {
            let v = &flows[&k];
            // Client = who sent the SYN, else who sent the first payload.
            let first = v
                .iter()
                .find(|p| p.flags & (SYN | ACK) == SYN)
                .or(v.iter().find(|p| !p.payload.is_empty()))
                .unwrap_or(&v[0]);
            let (c, s) = (first.src, first.dst);
            analyze_flow(c, s, v)
        })
        .filter(|f| f.hello.is_some() || !f.server_events.is_empty() || f.retransmissions > 0)
        .collect())
}

pub fn run(path: &std::path::Path, json: bool) -> Result<(), String> {
    let flows = analyze(&std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)?;
    for f in &flows {
        if json {
            println!("{}", serde_json::to_string(f).unwrap());
            continue;
        }
        println!("== {} -> {}", f.client, f.server);
        if let Some(h) = &f.hello {
            println!("   SNI: {}", h.sni.as_deref().unwrap_or("-"));
            println!("   groups: {}", h.groups.join(", "));
            for k in &h.key_shares {
                println!("   key_share: {} ({} B)", k.group, k.bytes);
            }
        }
        println!(
            "   server: {}",
            if f.server_events.is_empty() {
                "-".into()
            } else {
                f.server_events.join(" > ")
            }
        );
        println!("   verdict: {}\n   {}", f.verdict, f.explanation);
    }
    if flows.is_empty() {
        println!("no TLS flows found");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hello::sample;

    /// One Ethernet+IPv4+TCP frame inside a pcap record. Client 10.0.0.1:40000, server 10.0.0.2:443.
    fn frame(client: bool, flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        let (s, d, sp, dp) = if client {
            ([10, 0, 0, 1], [10, 0, 0, 2], 40000u16, 443u16)
        } else {
            ([10, 0, 0, 2], [10, 0, 0, 1], 443, 40000)
        };
        let tcp = [
            &sp.to_be_bytes()[..],
            &dp.to_be_bytes(),
            &seq.to_be_bytes(),
            &ack.to_be_bytes(),
            &[0x50, flags, 0xff, 0xff, 0, 0, 0, 0],
            payload,
        ]
        .concat();
        let ip = [
            &[0x45, 0][..],
            &((20 + tcp.len()) as u16).to_be_bytes(),
            &[0, 0, 0, 0, 64, 6, 0, 0],
            &s,
            &d,
            &tcp,
        ]
        .concat();
        let eth = [&[0u8; 12][..], &[8, 0], &ip].concat();
        [
            &(eth.len() as u32).to_le_bytes()[..],
            &(eth.len() as u32).to_le_bytes(),
            &eth,
        ]
        .concat()
    }

    fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
        let hdr = [
            &0xa1b2c3d4u32.to_le_bytes()[..],
            &[2, 0, 4, 0],
            &[0; 8],
            &65535u32.to_le_bytes(),
            &1u32.to_le_bytes(),
        ]
        .concat();
        frames.iter().fold(hdr, |mut a, f| {
            a.extend_from_slice(&[0; 8]);
            a.extend_from_slice(f);
            a
        })
    }

    const C: bool = true;
    const S: bool = false;

    fn one(frames: &[Vec<u8>]) -> Flow {
        let mut f = analyze(&pcap(frames)).unwrap();
        assert_eq!(f.len(), 1);
        f.remove(0)
    }

    fn hybrid() -> Vec<u8> {
        sample("x.test", &[(0x11EC, 1216), (0x1D, 32)])
    }

    #[test]
    fn reset_after_split_hello() {
        let h = hybrid();
        let f = one(&[
            frame(C, SYN, 99, 0, &[]),
            frame(S, SYN | ACK, 500, 100, &[]),
            frame(C, ACK, 100, 501, &h[..1000]),
            frame(S, RST | ACK, 501, 1100, &[]),
            frame(C, ACK, 1100, 501, &h[1000..]),
        ]);
        assert_eq!(f.verdict, "reset-split-hello");
        assert_eq!(f.hello_segments, [1000, h.len() - 1000]);
        assert!(f.explanation.contains("acked 1000 of"), "{}", f.explanation);
    }

    #[test]
    fn silent_drop_counts_retransmissions() {
        let h = hybrid();
        let f = one(&[
            frame(C, SYN, 99, 0, &[]),
            frame(C, ACK, 100, 1, &h),
            frame(C, ACK, 100, 1, &h),
            frame(C, ACK, 100, 1, &h),
        ]);
        assert_eq!((f.verdict, f.retransmissions), ("silent-drop", 2));
    }

    #[test]
    fn out_of_order_segments_reassemble() {
        let h = hybrid();
        let f = one(&[
            frame(C, ACK, 1100, 1, &h[1000..]),
            frame(C, ACK, 100, 1, &h[..1000]),
        ]);
        assert_eq!(f.hello.unwrap().sni.as_deref(), Some("x.test"));
        assert_eq!(f.verdict, "no-reply");
    }

    #[test]
    fn hrr_then_retry_then_server_hello() {
        let ch1 = sample("x.test", &[(0x1D, 32)]);
        let hrr = crate::hrr(&hello::parse(&ch1).unwrap(), 0x11EC);
        let mut sh = hrr.clone();
        sh[11] = 0; // random no longer the HRR magic
        let ch2 = [
            vec![0x14, 3, 3, 0, 1, 1],
            sample("x.test", &[(0x11EC, 1216)]),
        ]
        .concat();
        let f = one(&[
            frame(C, ACK, 100, 1, &ch1),
            frame(S, ACK, 1, 100 + ch1.len() as u32, &hrr),
            frame(C, ACK, 100 + ch1.len() as u32, 1 + hrr.len() as u32, &ch2),
            frame(S, ACK, 1 + hrr.len() as u32, 0, &sh),
        ]);
        assert_eq!(f.verdict, "hrr-ok", "{}", f.explanation);
        assert_eq!(f.hello2.unwrap().key_shares[0].bytes, 1216);
    }

    #[test]
    fn rejects_pcapng_and_ignores_non_tls() {
        assert!(
            analyze(&[0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0])
                .err()
                .unwrap()
                .contains("pcapng")
        );
        assert!(
            analyze(&pcap(&[frame(C, ACK, 1, 1, b"GET / HTTP/1.1\r\n")]))
                .unwrap()
                .is_empty()
        );
    }

    // Real captures: Go 1.27 against pqfault personas, in a private netns with TSO/GSO off.
    fn real(name: &str) -> Flow {
        let mut f =
            analyze(&std::fs::read(format!("tests/fixtures/{name}.pcap")).unwrap()).unwrap();
        assert_eq!(f.len(), 1);
        f.remove(0)
    }

    #[test]
    fn real_captures() {
        let f = real("go-mlkem-reset");
        assert_eq!(
            (
                f.verdict,
                f.hello_segments.len(),
                f.hello_segments.iter().sum::<usize>()
            ),
            ("reset-split-hello", 2, 1510)
        );
        assert_eq!(real("go-classical-alert").verdict, "server-alert");
        assert_eq!(real("go-mlkem-sink").verdict, "closed-without-reply");
        assert_eq!(real("go-mlkem-hrr").verdict, "hrr-rejected-by-client");
    }

    /// OpenSSL 3.5 `-groups X25519:X25519MLKEM768`: x25519 share only, so the HRR for ML-KEM is valid and the client retries.
    #[test]
    fn real_openssl_hrr_retry() {
        let f = &analyze(include_bytes!("../tests/fixtures/openssl-hrr.pcap")).unwrap()[0];
        assert_eq!(f.verdict, "hrr-retry-rejected");
        assert_eq!(f.hello.as_ref().unwrap().key_shares.len(), 1);
        assert!(
            f.hello2
                .as_ref()
                .unwrap()
                .key_shares
                .iter()
                .any(|k| k.id == 0x11EC)
        );
    }

    /// Chromium 158 and Firefox 161 (ML-KEM on by default) against first-segment-only, on loopback (one segment).
    #[test]
    fn real_browsers_are_parsed_and_reset() {
        for (data, grease) in [
            (
                &include_bytes!("../tests/fixtures/chromium-mlkem-reset.pcap")[..],
                true,
            ),
            (
                &include_bytes!("../tests/fixtures/firefox-mlkem-reset.pcap")[..],
                false,
            ),
        ] {
            let flows = analyze(data).unwrap();
            assert!(!flows.is_empty());
            for f in flows {
                let h = f.hello.as_ref().unwrap();
                assert!(h.key_shares.iter().any(|k| k.id == 0x11EC));
                assert!(h.wire_bytes > 1800);
                assert_eq!(h.groups.iter().any(|g| g == "GREASE"), grease);
                assert_eq!(f.verdict, "reset-after-hello");
            }
        }
    }

    /// Real segmentation from the path MTU: two netns joined by WireGuard (wg0 MTU 1420), captured on wg0 (raw IP link type).
    #[test]
    fn real_wireguard_mtu_split() {
        let flows = analyze(include_bytes!("../tests/fixtures/wireguard-mtu-split.pcap")).unwrap();
        assert_eq!(flows.len(), 2);
        assert_eq!(
            (flows[0].hello_segments.as_slice(), flows[0].verdict),
            (&[1368, 142][..], "reset-split-hello")
        );
        assert_eq!(
            (flows[1].hello_segments.as_slice(), flows[1].verdict),
            (&[288][..], "server-alert")
        );
    }

    /// Firefox 161 with `security.tls.enable_kyber=false` against `first-segment-only`: no ML-KEM, a 647 B hello that fits the first
    /// segment, so it gets the handshake_failure alert instead of a reset (the default Firefox is in firefox-mlkem-reset.pcap).
    #[test]
    fn real_firefox_without_mlkem_passes_the_check() {
        let flows = analyze(include_bytes!(
            "../tests/fixtures/firefox-classical-alert.pcap"
        ))
        .unwrap();
        assert!(!flows.is_empty());
        for f in &flows {
            assert_eq!(
                (f.hello_segments.as_slice(), f.verdict),
                (&[647][..], "server-alert")
            );
        }
    }

    /// OPNsense 26.7 (default pf firewall) between a curl 8.23 client on its LAN and a `first-segment-only` server behind its
    /// NAT, captured on the LAN side: the client's own TCP segmentation (MSS 1460) splits the 1542 B hello as [1460, 82].
    #[test]
    fn real_opnsense_lan_split() {
        let flows = analyze(include_bytes!("../tests/fixtures/opnsense-lan-split.pcap")).unwrap();
        let v: Vec<_> = flows
            .iter()
            .map(|f| (f.hello_segments.clone(), f.verdict))
            .collect();
        assert_eq!(
            v,
            [
                (vec![1460, 82], "reset-split-hello"),
                (vec![517], "server-alert"),
                (vec![517], "server-alert")
            ]
        );
    }

    /// Traefik 3.8 (Go 1.27) against OpenSSL 3.5 and curl 8.23 on loopback: x25519-only share + ML-KEM advertised makes
    /// Traefik send a HelloRetryRequest and finish the handshake; the third flow is the default hello (no HRR).
    #[test]
    fn real_traefik_hrr_round_trip() {
        let flows = analyze(include_bytes!("../tests/fixtures/traefik-hrr.pcap")).unwrap();
        let v: Vec<_> = flows.iter().map(|f| f.verdict).collect();
        assert_eq!(v, ["hrr-ok", "hrr-ok", "ok"]);
        assert_eq!(
            flows[0].server_events,
            [
                "HelloRetryRequest(X25519MLKEM768)",
                "ServerHello(X25519MLKEM768)",
                "encrypted data",
                "RST"
            ]
        );
        assert!(
            flows[0]
                .hello2
                .as_ref()
                .unwrap()
                .key_shares
                .iter()
                .any(|k| k.id == 0x11EC)
        );
    }
}
