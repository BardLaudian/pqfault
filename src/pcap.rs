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

fn ip(b: &[u8]) -> IpAddr {
    match <[u8; 4]>::try_from(b) {
        Ok(a) => IpAddr::from(a),
        Err(_) => IpAddr::from(<[u8; 16]>::try_from(b).unwrap()),
    }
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
            (ip(&ip_pkt[12..16]), ip(&ip_pkt[16..20]), ip_pkt.get(ihl..total.min(ip_pkt.len()))?)
        }
        6 if ip_pkt.len() >= 40 => {
            let plen = u16::from_be_bytes([ip_pkt[4], ip_pkt[5]]) as usize;
            // shortcut: IPv6 extension headers are not followed, only a direct TCP next header.
            if ip_pkt[6] != 6 {
                return None;
            }
            (ip(&ip_pkt[8..24]), ip(&ip_pkt[24..40]), ip_pkt.get(40..(40 + plen).min(ip_pkt.len()))?)
        }
        _ => return None,
    };
    let off = (*l4.get(12)? >> 4) as usize * 4;
    Some(Packet {
        src: (src, u16::from_be_bytes([l4[0], l4[1]])),
        dst: (dst, u16::from_be_bytes([l4[2], l4[3]])),
        flags: l4[13],
        seq: u32::from_be_bytes(l4[4..8].try_into().unwrap()),
        ack: u32::from_be_bytes(l4[8..12].try_into().unwrap()),
        payload: l4.get(off..)?.to_vec(),
    })
}

pub fn read(d: &[u8]) -> Result<Vec<Packet>, String> {
    let magic = d.get(..4).ok_or("not a pcap file")?;
    let le = match u32::from_le_bytes(magic.try_into().unwrap()) {
        0xa1b2c3d4 | 0xa1b23c4d => true,
        0xd4c3b2a1 | 0x4d3cb2a1 => false,
        0x0a0d0d0a => return Err("pcapng is not supported; capture with `tcpdump -w` or convert with `editcap -F pcap`".into()),
        _ => return Err("not a pcap file".into()),
    };
    let u32at = |i: usize| -> Option<u32> {
        let b: [u8; 4] = d.get(i..i + 4)?.try_into().unwrap();
        Some(if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
    };
    let link = u32at(20).ok_or("truncated pcap header")?;
    let mut out = Vec::new();
    let mut pos = 24;
    while let Some(incl) = u32at(pos + 8) {
        let frame = d.get(pos + 16..pos + 16 + incl as usize).ok_or("truncated pcap record")?;
        pos += 16 + incl as usize;
        let off = match link {
            1 => {
                let mut off = 14;
                while matches!(frame.get(off - 2..off), Some([0x81, 0]) | Some([0x88, 0xa8])) {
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
