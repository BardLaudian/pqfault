#![no_main]
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::{Aes128Gcm, aead::{Aead, Payload}};
use hkdf::Hkdf;
use libfuzzer_sys::fuzz_target;
use pqfault_fuzz::quic;
use sha2::Sha256;

fn label(secret: &[u8], l: &str, len: u16) -> Vec<u8> {
    let info = [&len.to_be_bytes()[..], &[(6 + l.len()) as u8], b"tls13 ", l.as_bytes(), &[0]].concat();
    let mut out = vec![0; len as usize];
    Hkdf::<Sha256>::from_prk(secret).unwrap().expand(&info, &mut out).unwrap();
    out
}

fn varint(v: usize) -> Vec<u8> {
    match v {
        0..=63 => vec![v as u8],
        64..=16383 => ((v as u16) | 0x4000).to_be_bytes().to_vec(),
        _ => ((v as u32) | 0x8000_0000).to_be_bytes().to_vec(),
    }
}

/// A valid, correctly encrypted client Initial around `plain` (RFC 9001 5.2, independent of the code under test),
/// so the fuzzer gets past the AEAD and reaches the frame parser. Random bytes never would.
fn seal(dcid: &[u8], scid: &[u8], token: &[u8], pn_len: usize, plain: &[u8]) -> Vec<u8> {
    const SALT: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
    let (initial, _) = Hkdf::<Sha256>::extract(Some(&SALT), dcid);
    let cs = label(&initial, "client in", 32);
    let (key, iv, hp) = (label(&cs, "quic key", 16), label(&cs, "quic iv", 12), label(&cs, "quic hp", 16));
    let pn = [0u8, 0, 0, 2][4 - pn_len..].to_vec();
    let mut body = plain.to_vec();
    while body.len() + pn_len < 4 + 16 {
        body.push(0); // header protection samples 16 bytes starting 4 after the packet number start
    }
    let first = 0xc0 | (pn_len as u8 - 1);
    let len_field = varint(pn_len + body.len() + 16);
    let mut header = [vec![first, 0, 0, 0, 1, dcid.len() as u8], dcid.to_vec(), vec![scid.len() as u8], scid.to_vec(), varint(token.len()), token.to_vec(), len_field, pn.clone()].concat();
    let mut nonce = iv.clone();
    for (i, b) in pn.iter().enumerate() {
        nonce[12 - pn_len + i] ^= b;
    }
    let ct = Aes128Gcm::new_from_slice(&key).unwrap().encrypt(<&[u8; 12]>::try_from(&nonce[..]).unwrap().into(), Payload { msg: &body, aad: &header }).unwrap();
    let pn_off = header.len() - pn_len;
    let mut sample = aes::Block::try_from(&ct[4 - pn_len..4 - pn_len + 16]).unwrap();
    aes::Aes128::new_from_slice(&hp).unwrap().encrypt_block(&mut sample);
    header[0] ^= sample[0] & 0x0f;
    for i in 0..pn_len {
        header[pn_off + i] ^= sample[1 + i];
    }
    [header, ct].concat()
}

fuzz_target!(|data: &[u8]| {
    // Raw bytes: the header parser and everything before decryption.
    let _ = quic::crypto_frames(data);
    // Valid packet, hostile plaintext: the frame parser. First bytes choose the shape.
    if let [a, b, c, d, rest @ ..] = data {
        let (dcid_len, scid_len, token_len, pn_len) = ((*a % 21) as usize, (*b % 21) as usize, (*c % 9) as usize, (*d % 4) as usize + 1);
        let need = dcid_len + scid_len + token_len;
        if rest.len() >= need && rest.len() <= 4096 {
            let (ids, plain) = rest.split_at(need);
            let pkt = seal(&ids[..dcid_len], &ids[dcid_len..dcid_len + scid_len], &ids[dcid_len + scid_len..], pn_len, plain);
            let _ = quic::crypto_frames(&pkt);
        }
    }
});
