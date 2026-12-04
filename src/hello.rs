//! Hand-written TLS ClientHello parser. Input may be partial: `Incomplete` means "read more".
use serde::Serialize;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum Error {
    #[error("incomplete ClientHello")]
    Incomplete,
    #[error("not a TLS handshake: {0}")]
    Invalid(&'static str),
}

#[derive(Debug, Serialize, PartialEq)]
pub struct KeyShare {
    #[serde(skip)]
    pub id: u16,
    pub group: String,
    pub bytes: usize,
}

#[derive(Debug, Serialize, PartialEq, Default)]
pub struct ClientHello {
    pub sni: Option<String>,
    pub groups: Vec<String>,
    pub key_shares: Vec<KeyShare>,
    /// Total ClientHello size on the wire (all TLS records, headers included).
    pub wire_bytes: usize,
    #[serde(skip)]
    pub session_id: Vec<u8>,
    #[serde(skip)]
    pub cipher_suites: Vec<u16>,
    /// Bytes of the input this hello used (leading ChangeCipherSpec records included).
    #[serde(skip)]
    pub consumed: usize,
}

/// Groups a legacy middlebox knows: classical ones and GREASE. Hybrid PQ groups are not here.
pub fn legacy_known(id: u16) -> bool {
    matches!(id, 0x17..=0x19 | 0x1d | 0x1e | 0x100..=0x104) || group_name(id) == "GREASE"
}

pub fn group_name(id: u16) -> String {
    match id {
        0x11EC => "X25519MLKEM768".into(),
        0x11EB => "SecP256r1MLKEM768".into(),
        0x11ED => "SecP384r1MLKEM1024".into(),
        0x6399 => "X25519Kyber768Draft00".into(),
        0x001D => "x25519".into(),
        0x001E => "x448".into(),
        0x0017 => "secp256r1".into(),
        0x0018 => "secp384r1".into(),
        0x0019 => "secp521r1".into(),
        0x0100..=0x0104 => format!("ffdhe{:#06x}", id),
        _ if id & 0x0f0f == 0x0a0a && id >> 8 == id & 0xff => "GREASE".into(),
        _ => format!("unknown({id:#06x})"),
    }
}

struct Cur<'a>(&'a [u8]);
impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Invalid("truncated field"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<usize, Error> {
        Ok(self.take(1)?[0] as usize)
    }
    fn u16(&mut self) -> Result<usize, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]) as usize)
    }
    fn u24(&mut self) -> Result<usize, Error> {
        let b = self.take(3)?;
        Ok((b[0] as usize) << 16 | (b[1] as usize) << 8 | b[2] as usize)
    }
}

/// Join the handshake payloads of consecutive records: (ClientHello message, bytes used, CCS bytes skipped).
fn handshake(buf: &[u8]) -> Result<(Vec<u8>, usize, usize), Error> {
    // Join handshake payloads of consecutive records.
    let (mut hs, mut pos, mut ccs) = (Vec::new(), 0, 0);
    loop {
        if buf.len() < pos + 5 {
            return Err(Error::Incomplete);
        }
        // Middlebox-compat ChangeCipherSpec a client sends before its second ClientHello after an HRR.
        if hs.is_empty() && buf[pos] == 0x14 {
            if buf.len() < pos + 6 {
                return Err(Error::Incomplete);
            }
            pos += 6;
            ccs += 6;
            continue;
        }
        if buf[pos] != 0x16 || buf[pos + 1] != 3 {
            return Err(Error::Invalid("not a TLS handshake record"));
        }
        let len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if buf.len() < pos + 5 + len {
            return Err(Error::Incomplete);
        }
        hs.extend_from_slice(&buf[pos + 5..pos + 5 + len]);
        pos += 5 + len;
        if hs.len() >= 4 {
            if hs[0] != 1 {
                return Err(Error::Invalid("not a ClientHello"));
            }
            let len = Cur(&hs[1..4]).u24()?;
            if hs.len() >= 4 + len {
                hs.truncate(4 + len);
                return Ok((hs, pos, ccs));
            }
        }
    }
}

/// Parse a ClientHello from the bytes received so far (TLS records, possibly several).
pub fn parse(buf: &[u8]) -> Result<ClientHello, Error> {
    let (hs, pos, ccs) = handshake(buf)?;
    let mut c = Cur(&hs[4..]);
    c.take(2 + 32)?; // version + random
    let n = c.u8()?;
    let session_id = c.take(n)?.to_vec();
    let n = c.u16()?;
    let mut cs = Cur(c.take(n)?);
    let mut cipher_suites = Vec::new();
    while !cs.0.is_empty() {
        cipher_suites.push(cs.u16()? as u16);
    }
    let n = c.u8()?;
    c.take(n)?; // compression
    let n = c.u16()?;
    let mut ext = Cur(c.take(n)?);
    let mut ch = ClientHello {
        wire_bytes: pos - ccs,
        session_id,
        cipher_suites,
        consumed: pos,
        ..Default::default()
    };
    while !ext.0.is_empty() {
        let (ty, n) = (ext.u16()?, ext.u16()?);
        let mut d = Cur(ext.take(n)?);
        match ty {
            0 => {
                d.u16()?;
                if d.u8()? == 0 {
                    let n = d.u16()?;
                    ch.sni = Some(String::from_utf8_lossy(d.take(n)?).into_owned());
                }
            }
            10 => {
                let n = d.u16()?;
                let mut g = Cur(d.take(n)?);
                while !g.0.is_empty() {
                    ch.groups.push(group_name(g.u16()? as u16));
                }
            }
            51 => {
                let n = d.u16()?;
                let mut k = Cur(d.take(n)?);
                while !k.0.is_empty() {
                    let (g, n) = (k.u16()? as u16, k.u16()?);
                    k.take(n)?;
                    ch.key_shares.push(KeyShare {
                        id: g,
                        group: group_name(g),
                        bytes: n,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(ch)
}

const TOO_BIG: Error = Error::Invalid("ClientHello too large to rebuild as one record");

fn be16(n: usize) -> Result<[u8; 2], Error> {
    u16::try_from(n).map(u16::to_be_bytes).map_err(|_| TOO_BIG)
}

/// Rebuild the ClientHello without the groups `drop` selects, in supported_groups and in key_share.
/// The result is one TLS record. Whoever forwards it is changing the handshake transcript: a real
/// server's Finished will not match what the client computed. shortcut: one record only (<= 16 KiB).
pub fn strip_groups(buf: &[u8], drop: impl Fn(u16) -> bool) -> Result<Vec<u8>, Error> {
    let (hs, _, _) = handshake(buf)?;
    let mut c = Cur(&hs[4..]);
    c.take(2 + 32)?;
    let n = c.u8()?;
    c.take(n)?;
    let n = c.u16()?;
    c.take(n)?;
    let n = c.u8()?;
    c.take(n)?;
    let prefix = hs.len() - c.0.len();
    let n = c.u16()?;
    let mut ext = Cur(c.take(n)?);
    let mut out = Vec::new();
    while !ext.0.is_empty() {
        let (ty, n) = (ext.u16()?, ext.u16()?);
        let mut d = Cur(ext.take(n)?);
        let body = match ty {
            10 | 51 => {
                let n = d.u16()?;
                let mut l = Cur(d.take(n)?);
                let mut kept = Vec::new();
                while !l.0.is_empty() {
                    let before = l.0;
                    let g = u16::try_from(l.u16()?).map_err(|_| TOO_BIG)?;
                    if ty == 51 {
                        let n = l.u16()?;
                        l.take(n)?;
                    }
                    if !drop(g) {
                        kept.extend_from_slice(&before[..before.len() - l.0.len()]);
                    }
                }
                [&be16(kept.len())?[..], &kept].concat()
            }
            _ => d.0.to_vec(),
        };
        out.extend_from_slice(&[&be16(ty)?[..], &be16(body.len())?, &body].concat());
    }
    let mut msg = [&hs[..prefix], &be16(out.len())?, &out].concat();
    let len = u32::try_from(msg.len() - 4)
        .ok()
        .filter(|l| *l <= 0xFF_FFFF)
        .ok_or(TOO_BIG)?;
    msg[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    Ok([&[0x16, 3, 1][..], &be16(msg.len())?, &msg].concat())
}

#[cfg(test)]
pub(crate) fn sample(sni: &str, ks: &[(u16, usize)]) -> Vec<u8> {
    let ext = |ty: u16, d: Vec<u8>| {
        [
            ty.to_be_bytes().to_vec(),
            (d.len() as u16).to_be_bytes().to_vec(),
            d,
        ]
        .concat()
    };
    let l16 = |d: Vec<u8>| [(d.len() as u16).to_be_bytes().to_vec(), d].concat();
    let mut exts = ext(0, l16([vec![0], l16(sni.as_bytes().to_vec())].concat()));
    exts.extend(ext(
        10,
        l16(ks.iter().flat_map(|k| k.0.to_be_bytes()).collect()),
    ));
    exts.extend(ext(
        51,
        l16(ks
            .iter()
            .flat_map(|&(g, n)| [g.to_be_bytes().to_vec(), l16(vec![7; n])].concat())
            .collect()),
    ));
    let body = [
        vec![3, 3],
        vec![0; 32],
        vec![4, 9, 9, 9, 9],
        l16(vec![0x13, 1]),
        vec![1, 0],
        l16(exts),
    ]
    .concat();
    let hs = [vec![1, 0, (body.len() >> 8) as u8, body.len() as u8], body].concat();
    [vec![0x16, 3, 1], l16(hs)].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hybrid_hello() {
        let ch = parse(&sample("example.com", &[(0x11EC, 1216), (0x1D, 32)])).unwrap();
        assert_eq!(ch.sni.as_deref(), Some("example.com"));
        assert_eq!(ch.groups, ["X25519MLKEM768", "x25519"]);
        assert_eq!(
            ch.key_shares[0],
            KeyShare {
                id: 0x11EC,
                group: "X25519MLKEM768".into(),
                bytes: 1216
            }
        );
        assert!(ch.wire_bytes > 1216);
    }

    #[test]
    fn every_prefix_is_incomplete() {
        let b = sample("a.b", &[(0x11EC, 1216)]);
        for i in 0..b.len() {
            assert_eq!(parse(&b[..i]), Err(Error::Incomplete), "prefix {i}");
        }
    }

    #[test]
    fn exposes_session_id_and_suites_and_skips_ccs() {
        let b = [vec![0x14, 3, 3, 0, 1, 1], sample("a.b", &[(0x1D, 32)])].concat();
        let ch = parse(&b).unwrap();
        assert_eq!(
            (ch.session_id, ch.cipher_suites),
            (vec![9; 4], vec![0x1301])
        );
        assert!(!legacy_known(0x11EC) && legacy_known(0x1D) && legacy_known(0x1a1a));
    }

    #[test]
    fn strip_groups_removes_only_the_selected_groups() {
        let b = sample("a.b", &[(0x11EC, 1216), (0x1D, 32)]);
        let out = strip_groups(&b, |g| !legacy_known(g)).unwrap();
        let ch = parse(&out).unwrap();
        assert_eq!(ch.sni.as_deref(), Some("a.b"));
        assert_eq!(ch.groups, ["x25519"]);
        assert_eq!(ch.key_shares.len(), 1);
        assert_eq!(out.len(), b.len() - 1216 - 4 - 2);
        // nothing to drop: byte-identical
        assert_eq!(strip_groups(&b, |_| false).unwrap(), b);
    }

    #[test]
    fn rejects_non_tls() {
        assert!(matches!(
            parse(b"GET / HTTP/1.1\r\n"),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn joins_handshake_split_across_records() {
        let b = sample("split.test", &[(0x11EC, 1216)]);
        let (hs, mid) = (&b[5..], 600);
        let rec = |p: &[u8]| {
            [
                vec![0x16, 3, 1],
                (p.len() as u16).to_be_bytes().to_vec(),
                p.to_vec(),
            ]
            .concat()
        };
        let two = [rec(&hs[..mid]), rec(&hs[mid..])].concat();
        assert_eq!(parse(&two).unwrap().sni.as_deref(), Some("split.test"));
    }

    /// ClientHello with an extensions block of exactly `ext_len` bytes (supported_groups, key_share, padding),
    /// sent as several records of at most 16 KiB. Handshake message length = 47 + ext_len.
    fn hello_with_exts(ext_len: usize) -> Vec<u8> {
        let ext = |ty: u16, d: Vec<u8>| {
            [
                ty.to_be_bytes().to_vec(),
                u16::try_from(d.len()).unwrap().to_be_bytes().to_vec(),
                d,
            ]
            .concat()
        };
        let l16 = |d: Vec<u8>| [u16::try_from(d.len()).unwrap().to_be_bytes().to_vec(), d].concat();
        let mut exts = ext(10, l16([0x11u8, 0xEC, 0, 0x1D].to_vec()));
        exts.extend(ext(51, l16([vec![0, 0x1D], l16(vec![7; 32])].concat())));
        exts.extend(ext(21, vec![0; ext_len - exts.len() - 4]));
        assert_eq!(exts.len(), ext_len);
        let body = [
            vec![3, 3],
            vec![0; 32],
            vec![0],
            l16(vec![0x13, 1]),
            vec![1, 0],
            l16(exts),
        ]
        .concat();
        let hs = [
            vec![
                1,
                (body.len() >> 16) as u8,
                (body.len() >> 8) as u8,
                body.len() as u8,
            ],
            body,
        ]
        .concat();
        hs.chunks(16384)
            .flat_map(|c| {
                [
                    vec![0x16, 3, 1],
                    (c.len() as u16).to_be_bytes().to_vec(),
                    c.to_vec(),
                ]
                .concat()
            })
            .collect()
    }

    #[test]
    fn strip_groups_rebuilds_the_biggest_single_record() {
        let ch = hello_with_exts(65488); // handshake message of 65535 B: the largest a record can carry
        let out = strip_groups(&ch, |_| false).unwrap();
        assert_eq!(&out[3..5], &[0xff, 0xff]);
        assert_eq!(parse(&out).unwrap().groups, ["X25519MLKEM768", "x25519"]);
        assert_eq!(out.len(), 5 + 65535);
    }

    #[test]
    fn strip_groups_refuses_what_does_not_fit_one_record() {
        // 65536 and 65582 B (the most an extensions block can make) used to be cut to 16 bits.
        for ext_len in [65489, 65535] {
            assert_eq!(
                strip_groups(&hello_with_exts(ext_len), |_| false),
                Err(TOO_BIG),
                "ext_len {ext_len}"
            );
        }
        // The limit is on the rebuilt message: dropping a group (2 B) makes the same input fit.
        let out = strip_groups(&hello_with_exts(65489), |g| g == 0x11EC).unwrap();
        assert_eq!(parse(&out).unwrap().groups, ["x25519"]);
        assert_eq!(out.len(), 5 + 65534);
    }

    #[test]
    fn strip_groups_survives_a_huge_junk_buffer() {
        // 1 MiB of records whose bodies are not a ClientHello, then one that claims 16 MiB.
        let junk = [vec![0x16, 3, 1, 0xff, 0xff, 2], vec![0; 1 << 20]].concat();
        assert!(matches!(
            strip_groups(&junk, |_| true),
            Err(Error::Invalid(_))
        ));
        let mut claims = vec![0x16, 3, 1, 0x40, 0, 1, 0xff, 0xff, 0xff];
        claims.resize(5 + 16384, 0);
        assert_eq!(strip_groups(&claims, |_| true), Err(Error::Incomplete));
    }
}
