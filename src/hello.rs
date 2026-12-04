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
    fn u8(&mut self) -> Result<usize, Error> { Ok(self.take(1)?[0] as usize) }
    fn u16(&mut self) -> Result<usize, Error> { let b = self.take(2)?; Ok(u16::from_be_bytes([b[0], b[1]]) as usize) }
    fn u24(&mut self) -> Result<usize, Error> { let b = self.take(3)?; Ok((b[0] as usize) << 16 | (b[1] as usize) << 8 | b[2] as usize) }
}

/// Parse a ClientHello from the bytes received so far (TLS records, possibly several).
pub fn parse(buf: &[u8]) -> Result<ClientHello, Error> {
    // Join handshake payloads of consecutive records.
    let (mut hs, mut pos) = (Vec::new(), 0);
    loop {
        if buf.len() < pos + 5 {
            return Err(Error::Incomplete);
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
            if hs.len() >= 4 + Cur(&hs[1..4]).u24()? {
                break;
            }
        }
    }
    let mut c = Cur(&hs[4..]);
    c.take(2 + 32)?; // version + random
    let n = c.u8()?; c.take(n)?; // session id
    let n = c.u16()?; c.take(n)?; // cipher suites
    let n = c.u8()?; c.take(n)?; // compression
    let n = c.u16()?;
    let mut ext = Cur(c.take(n)?);
    let mut ch = ClientHello { wire_bytes: pos, ..Default::default() };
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
                    ch.key_shares.push(KeyShare { group: group_name(g), bytes: n });
                }
            }
            _ => {}
        }
    }
    Ok(ch)
}

#[cfg(test)]
pub(crate) fn sample(sni: &str, ks: &[(u16, usize)]) -> Vec<u8> {
    let ext = |ty: u16, d: Vec<u8>| [ty.to_be_bytes().to_vec(), (d.len() as u16).to_be_bytes().to_vec(), d].concat();
    let l16 = |d: Vec<u8>| [(d.len() as u16).to_be_bytes().to_vec(), d].concat();
    let mut exts = ext(0, l16([vec![0], l16(sni.as_bytes().to_vec())].concat()));
    exts.extend(ext(10, l16(ks.iter().flat_map(|k| k.0.to_be_bytes()).collect())));
    exts.extend(ext(51, l16(ks.iter().flat_map(|&(g, n)| [g.to_be_bytes().to_vec(), l16(vec![7; n])].concat()).collect())));
    let body = [vec![3, 3], vec![0; 32], vec![0], l16(vec![0x13, 1]), vec![1, 0], l16(exts)].concat();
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
        assert_eq!(ch.key_shares[0], KeyShare { group: "X25519MLKEM768".into(), bytes: 1216 });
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
    fn rejects_non_tls() {
        assert!(matches!(parse(b"GET / HTTP/1.1\r\n"), Err(Error::Invalid(_))));
    }

    #[test]
    fn joins_handshake_split_across_records() {
        let b = sample("split.test", &[(0x11EC, 1216)]);
        let (hs, mid) = (&b[5..], 600);
        let rec = |p: &[u8]| [vec![0x16, 3, 1], (p.len() as u16).to_be_bytes().to_vec(), p.to_vec()].concat();
        let two = [rec(&hs[..mid]), rec(&hs[mid..])].concat();
        assert_eq!(parse(&two).unwrap().sni.as_deref(), Some("split.test"));
    }
}
