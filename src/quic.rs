//! `quic`: UDP listener that decrypts QUIC v1 Initial packets (RFC 9001 5.2, keys derive from the
//! destination connection id) and reports the ClientHello inside their CRYPTO frames.
use crate::hello::{self, ClientHello};
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::{Aes128Gcm, aead::Aead};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum QuicPersona {
    /// Report the ClientHello once all its Initial packets arrived. Never answers.
    Sink,
    /// Fake QUIC-aware firewall that inspects only the first Initial datagram: drops the flow
    /// silently if the ClientHello is not complete in it (an ML-KEM ClientHello usually is not).
    FirstDatagramOnly,
}

fn label(secret: &[u8], l: &str, len: u16) -> Result<Vec<u8>, String> {
    let info = [
        &len.to_be_bytes()[..],
        &[(6 + l.len()) as u8],
        b"tls13 ",
        l.as_bytes(),
        &[0],
    ]
    .concat();
    let mut out = vec![0; len as usize];
    let kdf = |_| "HKDF failed".to_string();
    Hkdf::<Sha256>::from_prk(secret)
        .map_err(|e| kdf(e.to_string()))?
        .expand(&info, &mut out)
        .map_err(|e| kdf(e.to_string()))?;
    Ok(out)
}

/// (key, iv, hp) of the client's Initial packets.
type Keys = (Vec<u8>, Vec<u8>, Vec<u8>);

fn client_keys(dcid: &[u8]) -> Result<Keys, String> {
    let (initial, _) = Hkdf::<Sha256>::extract(Some(&SALT_V1), dcid);
    let cs = label(&initial, "client in", 32)?;
    Ok((
        label(&cs, "quic key", 16)?,
        label(&cs, "quic iv", 12)?,
        label(&cs, "quic hp", 16)?,
    ))
}

fn varint(b: &[u8], i: &mut usize) -> Option<usize> {
    let first = *b.get(*i)?;
    let n = 1usize << (first >> 6);
    let mut v = (first & 0x3f) as usize;
    for k in 1..n {
        v = v << 8 | *b.get(*i + k)? as usize;
    }
    *i += n;
    Some(v)
}

/// CRYPTO frames (offset, data) of one client Initial datagram.
pub fn crypto_frames(d: &[u8]) -> Result<Vec<(usize, Vec<u8>)>, String> {
    let bad = || "not a QUIC v1 Initial packet".to_string();
    if d.len() < 7 || d[0] & 0xf0 != 0xc0 || d[1..5] != [0, 0, 0, 1] {
        return Err(bad());
    }
    let mut i = 5;
    let n = d[i] as usize;
    let dcid = d.get(i + 1..i + 1 + n).ok_or_else(bad)?;
    i += 1 + n;
    i += 1 + *d.get(i).ok_or_else(bad)? as usize; // scid
    let t = varint(d, &mut i).ok_or_else(bad)?;
    i += t; // token
    let len = varint(d, &mut i).ok_or_else(bad)?;
    let pn_off = i;
    let end = pn_off
        .checked_add(len)
        .filter(|e| *e <= d.len())
        .ok_or_else(bad)?;
    let (key, iv, hp) = client_keys(dcid)?;
    let sample = d.get(pn_off + 4..pn_off + 20).ok_or_else(bad)?;
    let mut mask = aes::Block::try_from(sample).map_err(|_| bad())?; // 16 bytes by the get() above, kept fallible
    aes::Aes128::new_from_slice(&hp)
        .map_err(|_| "bad header protection key")?
        .encrypt_block(&mut mask);
    let first = d[0] ^ (mask[0] & 0x0f);
    let pn_len = (first & 3) as usize + 1;
    let mut header = d[..pn_off + pn_len].to_vec();
    header[0] = first;
    let mut nonce = iv.clone();
    for k in 0..pn_len {
        header[pn_off + k] ^= mask[1 + k];
        nonce[12 - pn_len + k] ^= header[pn_off + k];
    }
    let plain = Aes128Gcm::new_from_slice(&key)
        .map_err(|_| "bad AEAD key")?
        .decrypt(
            &<[u8; 12]>::try_from(&nonce[..])
                .map_err(|_| "bad AEAD nonce")?
                .into(),
            aes_gcm::aead::Payload {
                msg: d.get(pn_off + pn_len..end).ok_or_else(bad)?,
                aad: &header,
            },
        )
        .map_err(|_| "Initial packet failed to decrypt".to_string())?;
    let (mut p, mut out) = (0, vec![]);
    while p < plain.len() {
        match plain[p] {
            0 | 1 => p += 1, // PADDING, PING
            6 => {
                p += 1;
                let off = varint(&plain, &mut p).ok_or_else(bad)?;
                let l = varint(&plain, &mut p).ok_or_else(bad)?;
                out.push((off, plain.get(p..p + l).ok_or_else(bad)?.to_vec()));
                p += l;
            }
            _ => break, // shortcut: ACK and other frames end the scan, a client's first flight has none
        }
    }
    Ok(out)
}

/// Contiguous CRYPTO bytes from offset 0, wrapped as a TLS record so `hello::parse` takes it.
fn client_hello(crypto: &BTreeMap<usize, Vec<u8>>) -> Result<ClientHello, hello::Error> {
    let mut s = Vec::new();
    for (off, d) in crypto {
        if *off > s.len() {
            break;
        }
        s.extend_from_slice(d.get(s.len() - off..).unwrap_or(&[]));
    }
    hello::parse(&[&[0x16, 3, 1][..], &(s.len() as u16).to_be_bytes(), &s].concat())
}

#[derive(Serialize)]
struct Report {
    peer: String,
    persona: QuicPersona,
    datagrams: Vec<usize>,
    #[serde(flatten)]
    hello: Option<ClientHello>,
    action: String,
}

fn print(r: &Report, json: bool) {
    if json {
        return println!(
            "{}",
            serde_json::to_string(r)
                .expect("Report holds only strings and numbers, which always serialize")
        );
    }
    println!(
        "== {}  quic  datagrams: {:?}\n   action: {}",
        r.peer, r.datagrams, r.action
    );
    if let Some(h) = &r.hello {
        println!(
            "   SNI: {}\n   ClientHello: {} B\n   groups: {}",
            h.sni.as_deref().unwrap_or("-"),
            h.wire_bytes,
            h.groups.join(", ")
        );
        for k in &h.key_shares {
            println!("   key_share: {} ({} B)", k.group, k.bytes);
        }
    }
}

#[derive(Default)]
struct Peer {
    sizes: Vec<usize>,
    crypto: BTreeMap<usize, Vec<u8>>,
    done: bool,
}

pub async fn run(listen: &str, persona: QuicPersona, json: bool) -> std::io::Result<()> {
    let sock = tokio::net::UdpSocket::bind(listen).await?;
    eprintln!(
        "pqfault listening on udp {listen} (quic persona: {})",
        if persona == QuicPersona::Sink {
            "sink"
        } else {
            "first-datagram-only"
        }
    );
    let mut peers: HashMap<SocketAddr, Peer> = HashMap::new();
    let mut buf = [0u8; 65536];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        let p = peers.entry(from).or_default();
        if p.done {
            continue;
        }
        p.sizes.push(n);
        match crypto_frames(&buf[..n]) {
            Err(e) => {
                p.done = true;
                print(
                    &Report {
                        peer: from.to_string(),
                        persona,
                        datagrams: p.sizes.clone(),
                        hello: None,
                        action: e,
                    },
                    json,
                );
            }
            Ok(frames) => {
                p.crypto.extend(frames);
                let h = client_hello(&p.crypto);
                let first = p.sizes.len() == 1;
                let action = match (&h, persona) {
                    (Err(_), QuicPersona::FirstDatagramOnly) if first => {
                        Some("dropped: ClientHello not complete in the first Initial datagram")
                    }
                    (Ok(_), QuicPersona::FirstDatagramOnly) if first => Some(
                        "ClientHello complete in the first datagram: ignored (no QUIC handshake implemented)",
                    ),
                    (Ok(_), QuicPersona::FirstDatagramOnly) => Some("dropped"),
                    (Ok(_), QuicPersona::Sink) => {
                        Some("ClientHello complete: ignored (no QUIC handshake implemented)")
                    }
                    _ => None,
                };
                if let Some(a) = action {
                    p.done = true;
                    print(
                        &Report {
                            peer: from.to_string(),
                            persona,
                            datagrams: p.sizes.clone(),
                            hello: h.ok(),
                            action: a.into(),
                        },
                        json,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9001_a1_keys() {
        let (key, iv, hp) = client_keys(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]).unwrap();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&hp), "9f50449e04a0e810283a1e9933adedd2");
    }

    #[test]
    fn varint_lengths() {
        let mut i = 0;
        assert_eq!(varint(&[0x44, 0xd0], &mut i), Some(0x4d0));
        assert_eq!(i, 2);
    }

    /// Two real quic-go (Go 1.27) Initial datagrams carrying one X25519MLKEM768 ClientHello.
    #[test]
    fn reassembles_a_real_split_clienthello() {
        let mut crypto = BTreeMap::new();
        for (i, d) in [
            &include_bytes!("../tests/fixtures/quic-mlkem-1.bin")[..],
            &include_bytes!("../tests/fixtures/quic-mlkem-2.bin")[..],
        ]
        .iter()
        .enumerate()
        {
            crypto.extend(crypto_frames(d).unwrap());
            // One datagram alone is not enough: that is what first-datagram-only relies on.
            assert_eq!(client_hello(&crypto).is_ok(), i == 1);
        }
        let h = client_hello(&crypto).unwrap();
        assert_eq!(h.sni.as_deref(), Some("quic.test"));
        assert!(h.key_shares.iter().any(|k| k.id == 0x11EC));
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        assert!(crypto_frames(&[0xc0; 40]).is_err());
        assert!(crypto_frames(&[]).is_err());
    }

    /// Found by fuzzing: a length field smaller than the packet number made `d[start..end]` panic.
    #[test]
    fn length_field_shorter_than_the_packet_number_is_an_error() {
        let mut d = include_bytes!("../tests/fixtures/quic-mlkem-1.bin").to_vec();
        let mut i = 5;
        i += 1 + d[i] as usize; // dcid
        i += 1 + d[i] as usize; // scid
        let t = varint(&d, &mut i).unwrap();
        i += t; // token
        let at = i;
        let len = varint(&d, &mut i).unwrap();
        assert!(len > 3, "fixture layout changed");
        for l in 0..4u8 {
            d[at..i].fill(0);
            d[i - 1] = l; // 1- or 2-byte varint holding l
            assert!(crypto_frames(&d).is_err(), "len {l}");
        }
    }

    /// Truncated and corrupted real datagrams must come back as Ok or Err, never panic.
    #[test]
    fn truncated_and_corrupted_datagrams_do_not_panic() {
        let d = include_bytes!("../tests/fixtures/quic-mlkem-1.bin");
        for n in 0..d.len() {
            let _ = crypto_frames(&d[..n]);
        }
        for i in 0..64 {
            for x in [0x00, 0xff, 0x80, 0x01] {
                let mut m = d.to_vec();
                m[i] ^= x;
                let _ = crypto_frames(&m);
            }
        }
    }
}
