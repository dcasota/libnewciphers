//! ChaCha20, Poly1305 and AEAD_CHACHA20_POLY1305, RFC 8439.

use nc_common::ct::{ct_eq, memzero, value_barrier_u32, wipe};
use nc_common::NcError;

/// Key length of ChaCha20-Poly1305.
pub const CHACHA20_POLY1305_KEYBYTES: usize = 32;
/// Nonce length of ChaCha20-Poly1305.
pub const CHACHA20_POLY1305_NONCEBYTES: usize = 12;
/// Tag length of ChaCha20-Poly1305 (never truncated).
pub const CHACHA20_POLY1305_TAGBYTES: usize = 16;
/// Longest plaintext: (2^32 - 1) * 64 bytes (32-bit block counter starting at 1).
pub const CHACHA20_POLY1305_MAX_PT_BYTES: u64 = 0x3F_FFFF_FFC0;

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline(always)]
fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

fn chacha20_init(key: &[u8], nonce: &[u8], counter: u32) -> [u32; 16] {
    let mut st = [0u32; 16];
    st[0] = 0x6170_7865;
    st[1] = 0x3320_646e;
    st[2] = 0x7962_2d32;
    st[3] = 0x6b20_6574;
    for i in 0..8 {
        st[4 + i] = le32(&key[4 * i..]);
    }
    st[12] = counter;
    for i in 0..3 {
        st[13 + i] = le32(&nonce[4 * i..]);
    }
    st
}

fn chacha20_block(st: &[u32; 16], out: &mut [u8; 64]) {
    let mut x = *st;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&x[i].wrapping_add(st[i]).to_le_bytes());
    }
    wipe(&mut x);
}

/// `true` if `len` bytes can be processed from block `counter` on without wrapping the 32-bit
/// block counter (public values only).
fn chacha20_len_ok(counter: u32, len: u64) -> bool {
    len.div_ceil(64) <= 0x1_0000_0000 - counter as u64
}

/// The caller has checked `chacha20_len_ok`.
fn chacha20_stream(key: &[u8], nonce: &[u8], counter: u32, data: &mut [u8]) {
    let mut st = chacha20_init(key, nonce, counter);
    let mut ks = [0u8; 64];
    for chunk in data.chunks_mut(64) {
        chacha20_block(&st, &mut ks);
        st[12] = st[12].wrapping_add(1);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= *k;
        }
    }
    wipe(&mut st);
    memzero(&mut ks);
}

/// `nc_aead_chacha20_xor`: raw ChaCha20 (RFC 8439 section 2.4), in place: `data` is XORed with
/// the keystream blocks `counter`, `counter + 1`, ... Fails if the 32-bit block counter would
/// have to wrap.
///
/// **Misuse risks:** this is encryption WITHOUT authentication (an attacker can flip any
/// plaintext bit); a (key, nonce, counter) triple used twice reveals the XOR of the two
/// plaintexts. Use [`aead_chacha20_poly1305_encrypt`] unless a protocol requires the bare stream.
pub fn aead_chacha20_xor(
    key: &[u8],
    nonce: &[u8],
    counter: u32,
    data: &mut [u8],
) -> Result<(), NcError> {
    if key.len() != 32 || nonce.len() != 12 || !chacha20_len_ok(counter, data.len() as u64) {
        return Err(NcError::InvalidLength);
    }
    chacha20_stream(key, nonce, counter, data);
    Ok(())
}

/// Poly1305 state: h and r in five 26-bit limbs, products 32x32->64.
struct Poly1305 {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u32; 4],
}

const M26: u32 = 0x3ff_ffff;

impl Poly1305 {
    fn new(key: &[u8]) -> Poly1305 {
        // r &= 0x0ffffffc0ffffffc0ffffffc0fffffff, split into 26-bit limbs
        Poly1305 {
            r: [
                le32(key) & 0x3ff_ffff,
                (le32(&key[3..]) >> 2) & 0x3ff_ff03,
                (le32(&key[6..]) >> 4) & 0x3ff_c0ff,
                (le32(&key[9..]) >> 6) & 0x3f0_3fff,
                (le32(&key[12..]) >> 8) & 0x00f_ffff,
            ],
            h: [0; 5],
            pad: [
                le32(&key[16..]),
                le32(&key[20..]),
                le32(&key[24..]),
                le32(&key[28..]),
            ],
        }
    }

    /// h <- (h + block) * r mod 2^130 - 5; `hibit` = 2^24 adds the 2^128 bit of a full block.
    fn block(&mut self, m: &[u8], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r.map(u64::from);
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
        let h0 = (self.h[0] + (le32(m) & M26)) as u64;
        let h1 = (self.h[1] + ((le32(&m[3..]) >> 2) & M26)) as u64;
        let h2 = (self.h[2] + ((le32(&m[6..]) >> 4) & M26)) as u64;
        let h3 = (self.h[3] + ((le32(&m[9..]) >> 6) & M26)) as u64;
        let h4 = (self.h[4] + ((le32(&m[12..]) >> 8) | hibit)) as u64;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        let mut n0 = (d0 as u32) & M26;
        d1 += c;
        c = d1 >> 26;
        let mut n1 = (d1 as u32) & M26;
        d2 += c;
        c = d2 >> 26;
        let n2 = (d2 as u32) & M26;
        d3 += c;
        c = d3 >> 26;
        let n3 = (d3 as u32) & M26;
        d4 += c;
        c = d4 >> 26;
        let n4 = (d4 as u32) & M26;
        n0 += (c as u32) * 5;
        n1 += n0 >> 26;
        n0 &= M26;
        self.h = [n0, n1, n2, n3, n4];
    }

    fn blocks(&mut self, d: &[u8]) {
        for c in d.chunks_exact(16) {
            self.block(c, 1 << 24);
        }
    }

    /// `d` as whole blocks, the last one zero-padded and treated as a full block (pad16).
    fn padded(&mut self, d: &[u8]) {
        self.blocks(d);
        let rem = &d[d.len() - d.len() % 16..];
        if !rem.is_empty() {
            let mut blk = [0u8; 16];
            blk[..rem.len()].copy_from_slice(rem);
            self.block(&blk, 1 << 24);
            memzero(&mut blk);
        }
    }

    /// tag = (h mod 2^130 - 5) + s mod 2^128
    fn finish(mut self) -> [u8; 16] {
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= M26;
        h2 += c;
        c = h2 >> 26;
        h2 &= M26;
        h3 += c;
        c = h3 >> 26;
        h3 &= M26;
        h4 += c;
        c = h4 >> 26;
        h4 &= M26;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= M26;
        h1 += c;

        // g = h + 5 - 2^130 = h - p; if that is not negative, h >= p and the result is g
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= M26;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= M26;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= M26;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= M26;
        let g4 = (h4 + c).wrapping_sub(1 << 26);

        // all ones if h >= p, else 0; no branch
        let mask = value_barrier_u32((g4 >> 31).wrapping_sub(1));
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let mut w = [
            h0 | (h1 << 26),
            (h1 >> 6) | (h2 << 20),
            (h2 >> 12) | (h3 << 14),
            (h3 >> 18) | (h4 << 8),
        ];
        let mut tag = [0u8; 16];
        let mut f = 0u64;
        for i in 0..4 {
            f += w[i] as u64 + self.pad[i] as u64;
            tag[4 * i..4 * i + 4].copy_from_slice(&(f as u32).to_le_bytes());
            f >>= 32;
        }
        wipe(&mut w);
        wipe(&mut self.r);
        wipe(&mut self.h);
        wipe(&mut self.pad);
        tag
    }
}

/// `nc_aead_poly1305`: the Poly1305 one-time MAC (RFC 8439 section 2.5) of `msg` under the
/// 32-byte key `r || s`.
///
/// **Misuse risks:** the key is ONE-TIME: authenticating two different messages with the same
/// key reveals `r` and allows forgeries; the key must be secret and unpredictable; compare tags
/// only in constant time. This is not a general-purpose MAC.
pub fn aead_poly1305(key: &[u8], msg: &[u8]) -> Result<[u8; 16], NcError> {
    if key.len() != 32 {
        return Err(NcError::InvalidLength);
    }
    let mut p = Poly1305::new(key);
    p.blocks(msg);
    let rem = &msg[msg.len() - msg.len() % 16..];
    if !rem.is_empty() {
        let mut blk = [0u8; 16];
        blk[..rem.len()].copy_from_slice(rem);
        blk[rem.len()] = 1; // the 2^(8 rem) bit of a short final block
        p.block(&blk, 0);
        memzero(&mut blk);
    }
    Ok(p.finish())
}

/// Tag over `aad || pad16 || ct || pad16 || le64(aad.len()) || le64(ct.len())` under the
/// one-time key = first 32 bytes of ChaCha20 block 0.
fn chapoly_tag(key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut st = chacha20_init(key, nonce, 0);
    let mut blk = [0u8; 64];
    chacha20_block(&st, &mut blk);
    let mut p = Poly1305::new(&blk[..32]);
    p.padded(aad);
    p.padded(ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    p.block(&lens, 1 << 24);
    wipe(&mut st);
    memzero(&mut blk);
    p.finish()
}

fn chapoly_args_ok(key: &[u8], nonce: &[u8], len: usize, taglen: usize) -> bool {
    key.len() == CHACHA20_POLY1305_KEYBYTES
        && nonce.len() == CHACHA20_POLY1305_NONCEBYTES
        && taglen == CHACHA20_POLY1305_TAGBYTES
        && chacha20_len_ok(1, len as u64)
}

/// `nc_aead_chacha20_poly1305_encrypt`, in place. `key` 32 bytes, `nonce` 12 bytes, `tag`
/// 16 bytes. The nonce MUST be unique per key.
pub fn aead_chacha20_poly1305_encrypt_in_place(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &mut [u8],
) -> Result<(), NcError> {
    if !chapoly_args_ok(key, nonce, data.len(), tag.len()) {
        return Err(NcError::InvalidLength);
    }
    chacha20_stream(key, nonce, 1, data);
    tag.copy_from_slice(&chapoly_tag(key, nonce, aad, data));
    Ok(())
}

/// `nc_aead_chacha20_poly1305_decrypt`, in place: verifies the tag in constant time, then
/// decrypts. On any failure `data` is zeroed.
pub fn aead_chacha20_poly1305_decrypt_in_place(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), NcError> {
    if !chapoly_args_ok(key, nonce, data.len(), tag.len()) {
        memzero(data);
        return Err(NcError::InvalidLength);
    }
    let mut full = chapoly_tag(key, nonce, aad, data);
    // public: accept/reject is the result of the function; the comparison is constant-time
    let ok = ct_eq(&full, tag);
    memzero(&mut full);
    if !ok {
        memzero(data);
        return Err(NcError::VerificationFailed);
    }
    chacha20_stream(key, nonce, 1, data);
    Ok(())
}

/// `nc_aead_chacha20_poly1305_encrypt`: `pt` -> `ct` (same length) and a 16-byte tag.
pub fn aead_chacha20_poly1305_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
    ct: &mut [u8],
    tag: &mut [u8],
) -> Result<(), NcError> {
    if ct.len() != pt.len() || !chapoly_args_ok(key, nonce, pt.len(), tag.len()) {
        return Err(NcError::InvalidLength);
    }
    ct.copy_from_slice(pt);
    aead_chacha20_poly1305_encrypt_in_place(key, nonce, aad, ct, tag)
}

/// `nc_aead_chacha20_poly1305_decrypt`: `ct` -> `pt` (same length); `pt` is zeroed on failure.
pub fn aead_chacha20_poly1305_decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
    pt: &mut [u8],
    tag: &[u8],
) -> Result<(), NcError> {
    if pt.len() != ct.len() {
        memzero(pt);
        return Err(NcError::InvalidLength);
    }
    pt.copy_from_slice(ct);
    aead_chacha20_poly1305_decrypt_in_place(key, nonce, aad, pt, tag)
}

/// `nc_aead_chacha20_poly1305_seal`: returns `ciphertext || tag`.
pub fn aead_chacha20_poly1305_seal(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, NcError> {
    if !chapoly_args_ok(key, nonce, pt.len(), CHACHA20_POLY1305_TAGBYTES) {
        return Err(NcError::InvalidLength);
    }
    let mut out = vec![0u8; pt.len() + CHACHA20_POLY1305_TAGBYTES];
    let (ct, tag) = out.split_at_mut(pt.len());
    ct.copy_from_slice(pt);
    aead_chacha20_poly1305_encrypt_in_place(key, nonce, aad, ct, tag)?;
    Ok(out)
}

/// `nc_aead_chacha20_poly1305_open`: verifies and decrypts `ciphertext || tag`; no plaintext is
/// returned on failure.
pub fn aead_chacha20_poly1305_open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: &[u8],
) -> Result<Vec<u8>, NcError> {
    if input.len() < CHACHA20_POLY1305_TAGBYTES {
        return Err(NcError::InvalidLength);
    }
    let (ct, tag) = input.split_at(input.len() - CHACHA20_POLY1305_TAGBYTES);
    let mut pt = ct.to_vec();
    aead_chacha20_poly1305_decrypt_in_place(key, nonce, aad, &mut pt, tag)?;
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_limits() {
        assert!(chacha20_len_ok(1, CHACHA20_POLY1305_MAX_PT_BYTES));
        assert!(!chacha20_len_ok(1, CHACHA20_POLY1305_MAX_PT_BYTES + 1));
        assert!(chacha20_len_ok(0, 64 << 32));
        assert!(!chacha20_len_ok(0, (64 << 32) + 1));
        assert!(chacha20_len_ok(u32::MAX, 64));
        assert!(!chacha20_len_ok(u32::MAX, 65));
        assert_eq!(CHACHA20_POLY1305_MAX_PT_BYTES, ((1u64 << 32) - 1) * 64);
    }
}
