//! Minimal classic-pcap reader: Ethernet / Linux cooked / raw IP / loopback, IPv4 and IPv6, TCP only.
use std::net::IpAddr;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

pub struct Packet {
    pub src: (IpAddr, u16),
    pub dst: (IpAddr, u16),
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub payload: Vec<u8>,
}

fn ip(b: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(b)
        .map(IpAddr::from)
        .or_else(|_| <[u8; 16]>::try_from(b).map(IpAddr::from))
        .ok()
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Parse one IP packet; None when it is not TCP, is an IP fragment or is truncated.
fn tcp(ip_pkt: &[u8]) -> Option<Packet> {
    let (src, dst, l4) = match ip_pkt.first()? >> 4 {
        4 if ip_pkt.len() >= 20 => {
            let ihl = (ip_pkt[0] & 15) as usize * 4;
            let total = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
            let frag = u16::from_be_bytes([ip_pkt[6], ip_pkt[7]]);
            if ip_pkt[9] != 6 || frag & 0x3fff != 0 {
                return None;
            }
            (
                ip(&ip_pkt[12..16])?,
                ip(&ip_pkt[16..20])?,
                ip_pkt.get(ihl..total.min(ip_pkt.len()))?,
            )
        }
        6 if ip_pkt.len() >= 40 => {
            let plen = u16::from_be_bytes([ip_pkt[4], ip_pkt[5]]) as usize;
            // shortcut: IPv6 extension headers are not followed, only a direct TCP next header.
            if ip_pkt[6] != 6 {
                return None;
            }
            (
                ip(&ip_pkt[8..24])?,
                ip(&ip_pkt[24..40])?,
                ip_pkt.get(40..(40 + plen).min(ip_pkt.len()))?,
            )
        }
        _ => return None,
    };
    let off = (*l4.get(12)? >> 4) as usize * 4;
    let flags = *l4.get(13)?; // a 13-byte segment has the data offset but not the flags
    Some(Packet {
        src: (src, u16::from_be_bytes([l4[0], l4[1]])),
        dst: (dst, u16::from_be_bytes([l4[2], l4[3]])),
        flags,
        seq: be32(l4, 4)?,
        ack: be32(l4, 8)?,
        payload: l4.get(off..)?.to_vec(),
    })
}

pub fn read(d: &[u8]) -> Result<Vec<Packet>, String> {
    let magic = d.get(..4).ok_or("not a pcap file")?;
    let le = match u32::from_le_bytes(magic.try_into().map_err(|_| "not a pcap file")?) {
        0xa1b2c3d4 | 0xa1b23c4d => true,
        0xd4c3b2a1 | 0x4d3cb2a1 => false,
        0x0a0d0d0a => return Err(
            "pcapng is not supported; capture with `tcpdump -w` or convert with `editcap -F pcap`"
                .into(),
        ),
        _ => return Err("not a pcap file".into()),
    };
    let u32at = |i: usize| -> Option<u32> {
        let b: [u8; 4] = d.get(i..i + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let link = u32at(20).ok_or("truncated pcap header")?;
    let mut out = Vec::new();
    let mut pos = 24;
    while let Some(incl) = u32at(pos + 8) {
        let frame = d
            .get(pos + 16..pos + 16 + incl as usize)
            .ok_or("truncated pcap record")?;
        pos += 16 + incl as usize;
        let off = match link {
            1 => {
                let mut off = 14;
                while matches!(
                    frame.get(off - 2..off),
                    Some([0x81, 0]) | Some([0x88, 0xa8])
                ) {
                    off += 4;
                }
                off
            }
            113 => 16,
            101 => 0,
            0 | 108 => 4,
            n => return Err(format!("unsupported link type {n}")),
        };
        if let Some(p) = frame.get(off..).and_then(tcp) {
            out.push(p);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYN_ONLY: u8 = SYN;

    fn header(magic: u32, link: u32, le: bool) -> Vec<u8> {
        let w = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        [&w(magic)[..], &[0; 4], &[0; 8], &w(65535), &w(link)].concat()
    }

    fn record(frame: &[u8], le: bool) -> Vec<u8> {
        let n = if le {
            (frame.len() as u32).to_le_bytes()
        } else {
            (frame.len() as u32).to_be_bytes()
        };
        [&[0u8; 8][..], &n, &n, frame].concat()
    }

    fn tcp_seg(flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        [
            &40000u16.to_be_bytes()[..],
            &443u16.to_be_bytes(),
            &seq.to_be_bytes(),
            &ack.to_be_bytes(),
            &[0x50, flags, 0xff, 0xff, 0, 0, 0, 0],
            payload,
        ]
        .concat()
    }

    fn ipv4(proto: u8, frag: u16, l4: &[u8]) -> Vec<u8> {
        [
            &[0x45, 0][..],
            &((20 + l4.len()) as u16).to_be_bytes(),
            &[0, 0],
            &frag.to_be_bytes(),
            &[64, proto, 0, 0],
            &[10, 0, 0, 1],
            &[10, 0, 0, 2],
            l4,
        ]
        .concat()
    }

    fn ipv6(next: u8, l4: &[u8]) -> Vec<u8> {
        [
            &[0x60, 0, 0, 0][..],
            &(l4.len() as u16).to_be_bytes(),
            &[next, 64],
            &[1; 16],
            &[2; 16],
            l4,
        ]
        .concat()
    }

    fn eth(ip: &[u8]) -> Vec<u8> {
        [&[0u8; 12][..], &[8, 0], ip].concat()
    }

    fn one(link: u32, frame: &[u8]) -> Vec<u8> {
        [header(0xa1b2c3d4, link, true), record(frame, true)].concat()
    }

    #[test]
    fn rejects_files_that_are_not_pcap() {
        assert_eq!(read(&[]).err().unwrap(), "not a pcap file");
        assert_eq!(read(&[0xd4, 0xc3, 0xb2]).err().unwrap(), "not a pcap file");
        assert_eq!(
            read(b"GET / HTTP/1.1\r\n\r\n").err().unwrap(),
            "not a pcap file"
        );
        assert!(
            read(&[0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0])
                .err()
                .unwrap()
                .contains("pcapng")
        );
    }

    #[test]
    fn rejects_truncated_files() {
        assert_eq!(
            read(&[0xd4, 0xc3, 0xb2, 0xa1]).err().unwrap(),
            "truncated pcap header"
        ); // magic only
        assert_eq!(
            read(&header(0xa1b2c3d4, 1, true)[..23]).err().unwrap(),
            "truncated pcap header"
        );
        // a record header that promises 100 bytes and carries 10
        let mut d = header(0xa1b2c3d4, 1, true);
        d.extend_from_slice(&[0u8; 8]);
        d.extend_from_slice(&100u32.to_le_bytes());
        d.extend_from_slice(&100u32.to_le_bytes());
        d.extend_from_slice(&[0; 10]);
        assert_eq!(read(&d).err().unwrap(), "truncated pcap record");
    }

    #[test]
    fn header_alone_is_empty_and_cut_record_headers_are_handled() {
        assert!(read(&header(0xa1b2c3d4, 1, true)).unwrap().is_empty());
        // under 12 bytes after the file header the length field is not there: nothing starts, nothing is read
        assert!(
            read(&[header(0xa1b2c3d4, 1, true), vec![0; 11]].concat())
                .unwrap()
                .is_empty()
        );
        // with the length field present but the record header cut (tcpdump killed mid-write) it is an error
        assert_eq!(
            read(&[header(0xa1b2c3d4, 1, true), vec![0; 15]].concat())
                .err()
                .unwrap(),
            "truncated pcap record"
        );
    }

    #[test]
    fn unsupported_link_type_is_an_error_only_when_there_is_a_record() {
        assert!(read(&header(0xa1b2c3d4, 147, true)).unwrap().is_empty());
        assert_eq!(
            read(&one(147, &[0; 20])).err().unwrap(),
            "unsupported link type 147"
        );
    }

    #[test]
    fn every_link_type_and_byte_order_yields_the_same_packet() {
        let seg = tcp_seg(SYN_ONLY, 1000, 0, b"hi");
        let ip4 = ipv4(6, 0, &seg);
        let vlan = [&[0u8; 12][..], &[0x81, 0, 0, 5], &[8, 0], &ip4].concat();
        let qinq = [
            &[0u8; 12][..],
            &[0x88, 0xa8, 0, 5],
            &[0x81, 0, 0, 6],
            &[8, 0],
            &ip4,
        ]
        .concat();
        let cases: Vec<(u32, Vec<u8>)> = vec![
            (1, eth(&ip4)),
            (1, vlan),
            (1, qinq),
            (113, [&[0u8; 14][..], &[8, 0], &ip4].concat()),
            (101, ip4.clone()),
            (0, [&[2, 0, 0, 0][..], &ip4].concat()),
            (108, [&[2, 0, 0, 0][..], &ip4].concat()),
        ];
        for (link, frame) in cases {
            for (magic, le) in [(0xa1b2c3d4, true), (0xa1b23c4d, true), (0xa1b2c3d4, false)] {
                let d = [header(magic, link, le), record(&frame, le)].concat();
                let p = read(&d).unwrap_or_else(|e| panic!("link {link}: {e}"));
                assert_eq!(p.len(), 1, "link {link}");
                assert_eq!(
                    (
                        p[0].src.1,
                        p[0].dst.1,
                        p[0].flags,
                        p[0].seq,
                        p[0].payload.as_slice()
                    ),
                    (40000, 443, SYN, 1000, &b"hi"[..]),
                    "link {link}"
                );
                assert_eq!(p[0].src.0.to_string(), "10.0.0.1");
            }
        }
    }

    #[test]
    fn reads_ipv6_tcp() {
        let d = one(
            1,
            &[
                &[0u8; 12][..],
                &[0x86, 0xdd],
                &ipv6(6, &tcp_seg(ACK, 5, 9, b"x")),
            ]
            .concat(),
        );
        let p = read(&d).unwrap();
        assert_eq!(
            (
                p[0].src.0.to_string().as_str(),
                p[0].seq,
                p[0].ack,
                p[0].payload.as_slice()
            ),
            ("101:101:101:101:101:101:101:101", 5, 9, &b"x"[..])
        );
    }

    #[test]
    fn skips_what_is_not_a_plain_tcp_segment() {
        let seg = tcp_seg(ACK, 1, 1, b"data");
        let frames = [
            eth(&ipv4(17, 0, &seg)),     // UDP
            eth(&ipv4(6, 0x2000, &seg)), // first fragment (more fragments)
            eth(&ipv4(6, 0x0005, &seg)), // later fragment
            eth(&ipv6(0, &seg)),         // IPv6 hop-by-hop extension header
            eth(&[0x45, 0, 0, 20]),      // IPv4 header only
            eth(&[0x45]),                // one byte
            eth(&[0x60; 10]),            // short IPv6
            eth(&[0x10, 0, 0, 0]),       // neither IPv4 nor IPv6
            eth(&[]),                    // empty L3
            vec![1, 2, 3],               // shorter than an Ethernet header
            vec![],                      // empty frame
        ];
        for f in frames {
            assert!(read(&one(1, &f)).unwrap().is_empty(), "{f:02x?}");
        }
    }

    #[test]
    fn malformed_headers_are_skipped_not_panics() {
        // IHL says 60 bytes of header in a 20 B packet; TCP data offset points past the segment;
        // TCP segment shorter than its fixed header (incl. exactly 13 B, one short of the flags byte)
        let mut seg = tcp_seg(ACK, 1, 1, b"");
        seg[12] = 0xf0;
        let mut bad_ihl = ipv4(6, 0, &tcp_seg(ACK, 1, 1, b""));
        bad_ihl[0] = 0x4f;
        let mut frames = vec![eth(&bad_ihl), eth(&ipv4(6, 0, &seg))];
        for n in 0..20 {
            frames.push(eth(&ipv4(6, 0, &tcp_seg(ACK, 1, 1, b"")[..n])));
        }
        for f in frames {
            let _ = read(&one(1, &f)).unwrap();
        }
        assert!(
            read(&one(1, &eth(&ipv4(6, 0, &tcp_seg(ACK, 1, 1, b"")[..13]))))
                .unwrap()
                .is_empty()
        );
        // total length field larger than the bytes captured: clipped, not an error
        let mut ip = ipv4(6, 0, &tcp_seg(ACK, 1, 1, b"abc"));
        ip[2..4].copy_from_slice(&1000u16.to_be_bytes());
        assert_eq!(read(&one(1, &eth(&ip))).unwrap()[0].payload, b"abc");
    }

    #[test]
    fn keeps_good_packets_around_bad_ones() {
        let good = eth(&ipv4(6, 0, &tcp_seg(SYN, 1, 0, b"")));
        let udp = eth(&ipv4(17, 0, &[0; 8]));
        let d = [
            header(0xa1b2c3d4, 1, true),
            record(&good, true),
            record(&udp, true),
            record(&good, true),
        ]
        .concat();
        assert_eq!(read(&d).unwrap().len(), 2);
    }

    #[test]
    fn no_prefix_of_a_real_capture_panics() {
        let d = include_bytes!("../tests/fixtures/go-classical-alert.pcap");
        for n in 0..=d.len() {
            let _ = read(&d[..n]);
        }
    }

    #[test]
    fn every_fixture_pcap_parses() {
        let mut n = 0;
        for f in std::fs::read_dir("tests/fixtures").unwrap() {
            let path = f.unwrap().path();
            if path.extension().is_none_or(|e| e != "pcap") {
                continue;
            }
            let p = read(&std::fs::read(&path).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            assert!(
                p.iter().any(|x| x.flags & (SYN | ACK) == SYN),
                "{}: no SYN",
                path.display()
            );
            let first = p
                .iter()
                .find(|x| !x.payload.is_empty())
                .unwrap_or_else(|| panic!("{}: no payload", path.display()));
            assert_eq!(
                &first.payload[..2],
                &[0x16, 3],
                "{}: first data is not a TLS handshake record",
                path.display()
            );
            n += 1;
        }
        assert!(n >= 7, "only {n} fixtures");
    }
}
