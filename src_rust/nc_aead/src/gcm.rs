//! AES-GCM, NIST SP 800-38D.

use nc_common::aes::Aes;
use nc_common::ct::{ct_eq, memzero, value_barrier_u64, wipe};
use nc_common::NcError;

/// AES-128 key length.
pub const AES128_KEYBYTES: usize = 16;
/// AES-192 key length.
pub const AES192_KEYBYTES: usize = 24;
/// AES-256 key length.
pub const AES256_KEYBYTES: usize = 32;
/// The default AES-GCM key length: AES-256-GCM.
pub const AES_GCM_KEYBYTES: usize = 32;
/// 96-bit nonce (IV).
pub const AES_GCM_NONCEBYTES: usize = 12;
/// Default tag length.
pub const AES_GCM_TAGBYTES: usize = 16;
/// Shortest tag offered (allowed: 12, 13, 14, 15, 16 bytes).
pub const AES_GCM_MINTAGBYTES: usize = 12;
/// Longest plaintext: 2^36 - 32 bytes (2^39 - 256 bits).
pub const AES_GCM_MAX_PT_BYTES: u64 = 0xF_FFFF_FFE0;
/// Longest AAD: 2^61 - 1 bytes (2^64 - 1 bits).
pub const AES_GCM_MAX_AAD_BYTES: u64 = 0x1FFF_FFFF_FFFF_FFFF;
/// Longest IV: 2^61 - 1 bytes (2^64 - 1 bits).
pub const AES_GCM_MAX_IV_BYTES: u64 = 0x1FFF_FFFF_FFFF_FFFF;

/// AES key schedule, hash subkey and GHASH accumulator. Everything GCM needs from AES and
/// GF(2^128) goes through the methods of this type (the place for a later accelerated backend).
struct Gcm {
    aes: Aes,
    /// H = E_K(0^128); `h[0]` = bytes 0..7 big-endian
    h: [u64; 2],
    y: [u64; 2],
}

impl Gcm {
    fn new(key: &[u8]) -> Result<Gcm, NcError> {
        let aes = Aes::new(key)?;
        let mut hb = [0u8; 16];
        aes.encrypt_block(&mut hb);
        let h = [be64(&hb[..8]), be64(&hb[8..])];
        memzero(&mut hb);
        Ok(Gcm { aes, h, y: [0; 2] })
    }

    /// Y <- (Y ^ X) * H.
    fn ghash_block(&mut self, blk: &[u8]) {
        let x = [self.y[0] ^ be64(&blk[..8]), self.y[1] ^ be64(&blk[8..16])];
        self.y = if cfg!(feature = "ghash-bitwise") {
            gf_mul_bitwise(&x, &self.h)
        } else {
            gf_mul_ctmul(&x, &self.h)
        };
    }

    /// GHASH over `d`, the last block zero-padded.
    fn ghash_data(&mut self, d: &[u8]) {
        let mut chunks = d.chunks_exact(16);
        for c in &mut chunks {
            self.ghash_block(c);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut blk = [0u8; 16];
            blk[..rem.len()].copy_from_slice(rem);
            self.ghash_block(&blk);
            memzero(&mut blk);
        }
    }

    fn ghash_lengths(&mut self, abytes: u64, cbytes: u64) {
        let mut blk = [0u8; 16];
        blk[..8].copy_from_slice(&(abytes << 3).to_be_bytes());
        blk[8..].copy_from_slice(&(cbytes << 3).to_be_bytes());
        self.ghash_block(&blk);
    }

    fn take_y(&mut self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.y[0].to_be_bytes());
        out[8..].copy_from_slice(&self.y[1].to_be_bytes());
        self.y = [0; 2];
        out
    }

    /// GCTR starting at inc32(J0): the last four bytes are a 32-bit big-endian counter that
    /// wraps, the first twelve stay fixed.
    fn ctr32(&self, j0: &[u8; 16], data: &mut [u8]) {
        let mut ctr = *j0;
        let c = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]).wrapping_add(1);
        ctr[12..].copy_from_slice(&c.to_be_bytes());
        let mut ks = [0u8; 128];
        for chunk in data.chunks_mut(128) {
            let n = chunk.len().div_ceil(16) * 16;
            self.aes.ctr_keystream_be32(&mut ctr, &mut ks[..n]);
            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= *k;
            }
        }
        memzero(&mut ks);
        memzero(&mut ctr);
    }
}

impl Drop for Gcm {
    fn drop(&mut self) {
        wipe(&mut self.h);
        wipe(&mut self.y);
    }
}

/// X * H in GF(2^128), bit by bit: SP 800-38D algorithm 1 with V starting as H: bit i of X (bit
/// 0 = most significant bit of byte 0) selects V = H * x^i; R = 11100001 || 0^120. 128
/// iterations, masks only, each mask passed through an optimization barrier. No multiplication
/// instruction; used with the cargo feature `ghash-bitwise` and as the reference in the tests.
#[cfg_attr(not(any(test, feature = "ghash-bitwise")), allow(dead_code))]
fn gf_mul_bitwise(x: &[u64; 2], h: &[u64; 2]) -> [u64; 2] {
    let (mut x0, mut x1) = (x[0], x[1]);
    let (mut v0, mut v1) = (h[0], h[1]);
    let (mut z0, mut z1) = (0u64, 0u64);
    for _ in 0..128 {
        let m = value_barrier_u64(0u64.wrapping_sub(x0 >> 63));
        let lsb = value_barrier_u64(0u64.wrapping_sub(v1 & 1));
        z0 ^= m & v0;
        z1 ^= m & v1;
        v1 = (v1 >> 1) | (v0 << 63);
        v0 = (v0 >> 1) ^ (lsb & 0xE100_0000_0000_0000);
        x0 = (x0 << 1) | (x1 >> 63);
        x1 <<= 1;
    }
    [z0, z1]
}

/// Low 64 bits of the carry-less product: integer multiplications "with holes" (the technique
/// of BearSSL's ghash_ctmul64). Each operand is split into four words that keep every fourth
/// bit; at most 16 terms meet in one bit position of a product, and 16 (a carry out of the
/// 4-bit slot) only at bit 60 or above, where the carry leaves the word.
///
/// ASSUMPTION: the CPU's 64 x 64 -> 64 multiplication takes time independent of its operands
/// (true for x86-64 and ARMv8-A; not for some microcontrollers: use `ghash-bitwise` there).
#[inline]
fn bmul64(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111_1111_1111_1111;
    const M1: u64 = 0x2222_2222_2222_2222;
    const M2: u64 = 0x4444_4444_4444_4444;
    const M3: u64 = 0x8888_8888_8888_8888;
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let m = |a: u64, b: u64| a.wrapping_mul(b);
    let z0 = m(x0, y0) ^ m(x1, y3) ^ m(x2, y2) ^ m(x3, y1);
    let z1 = m(x0, y1) ^ m(x1, y0) ^ m(x2, y3) ^ m(x3, y2);
    let z2 = m(x0, y2) ^ m(x1, y1) ^ m(x2, y0) ^ m(x3, y3);
    let z3 = m(x0, y3) ^ m(x1, y2) ^ m(x2, y1) ^ m(x3, y0);
    (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3)
}

/// X * H in GF(2^128) with [`bmul64`]: Karatsuba over the two words (the high half of a 64 x 64
/// product is the low half of the product of the bit-reversed operands, reversed and shifted
/// right by one), then the reduction. The words hold the bit-reversed polynomial, so after a
/// shift left by one bit the two high words are the result part and the two low words hold
/// x^128 .. x^255, folded with x^128 = x^7 + x^2 + x + 1 (see `src/aead/aead_ghash.h`).
fn gf_mul_ctmul(x: &[u64; 2], h: &[u64; 2]) -> [u64; 2] {
    let (a1, a0, b1, b0) = (x[0], x[1], h[0], h[1]);
    let (a1r, a0r, b1r, b0r) = (
        a1.reverse_bits(),
        a0.reverse_bits(),
        b1.reverse_bits(),
        b0.reverse_bits(),
    );
    let l0 = bmul64(a0, b0);
    let l1 = bmul64(a0r, b0r).reverse_bits() >> 1;
    let h0 = bmul64(a1, b1);
    let h1 = bmul64(a1r, b1r).reverse_bits() >> 1;
    let m0 = bmul64(a0 ^ a1, b0 ^ b1) ^ l0 ^ h0;
    let m1 = (bmul64(a0r ^ a1r, b0r ^ b1r).reverse_bits() >> 1) ^ l1 ^ h1;
    let (z0, z1, z2, z3) = (l0, l1 ^ m0, h0 ^ m1, h1);
    let mut v3 = (z3 << 1) | (z2 >> 63);
    let mut v2 = (z2 << 1) | (z1 >> 63);
    let mut v1 = (z1 << 1) | (z0 >> 63);
    let v0 = z0 << 1;
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
    [v3, v2]
}

fn be64(b: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[..8]);
    u64::from_be_bytes(w)
}

/// The length rules of SP 800-38D for one message (public values only).
fn lengths_ok(ivlen: u64, aadlen: u64, len: u64) -> bool {
    (1..=AES_GCM_MAX_IV_BYTES).contains(&ivlen)
        && aadlen <= AES_GCM_MAX_AAD_BYTES
        && len <= AES_GCM_MAX_PT_BYTES
}

fn taglen_ok(t: usize) -> bool {
    (AES_GCM_MINTAGBYTES..=AES_GCM_TAGBYTES).contains(&t)
}

/// Common core, in place. `expect = None`: encrypt `data` and return the full 16-byte tag.
/// `expect = Some(tag)`: `data` is ciphertext; the tag is verified BEFORE any keystream is
/// applied, and on a mismatch `data` is left untouched and `VerificationFailed` is returned.
fn core(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &mut [u8],
    expect: Option<&[u8]>,
) -> Result<[u8; 16], NcError> {
    if !lengths_ok(iv.len() as u64, aad.len() as u64, data.len() as u64) {
        return Err(NcError::InvalidLength);
    }
    let mut g = Gcm::new(key)?;
    let mut j0 = [0u8; 16];
    if iv.len() == 12 {
        // J0 = IV || 0^31 || 1
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
    } else {
        // J0 = GHASH_H(IV || 0^(s+64) || [len(IV)]_64)
        g.ghash_data(iv);
        g.ghash_lengths(0, iv.len() as u64);
        j0 = g.take_y();
    }
    g.ghash_data(aad);
    if expect.is_none() {
        g.ctr32(&j0, data);
    }
    g.ghash_data(data);
    g.ghash_lengths(aad.len() as u64, data.len() as u64);
    let mut s = g.take_y();
    let mut full = j0;
    g.aes.encrypt_block(&mut full);
    for (f, x) in full.iter_mut().zip(s.iter()) {
        *f ^= *x;
    }
    memzero(&mut s);
    let mut result = Ok(full);
    if let Some(tag) = expect {
        // public: accept/reject is the result of the function; the comparison is constant-time
        if ct_eq(&full[..tag.len()], tag) {
            g.ctr32(&j0, data);
        } else {
            result = Err(NcError::VerificationFailed);
        }
    }
    memzero(&mut j0);
    memzero(&mut full);
    result
}

/// `nc_aead_aes_gcm_encrypt_iv`, in place: encrypts `data` under an IV of any length from
/// 1 byte and writes `tag.len()` (12..=16) tag bytes. For `iv.len() != 12` the pre-counter block
/// is derived with GHASH (SP 800-38D section 7.1); use that only for interoperability.
pub fn aead_aes_gcm_encrypt_iv_in_place(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &mut [u8],
) -> Result<(), NcError> {
    if !taglen_ok(tag.len()) {
        return Err(NcError::InvalidLength);
    }
    let mut full = core(key, iv, aad, data, None)?;
    tag.copy_from_slice(&full[..tag.len()]);
    memzero(&mut full);
    Ok(())
}

/// `nc_aead_aes_gcm_decrypt_iv`, in place: verifies `tag` (12..=16 bytes), then decrypts `data`.
/// On any failure `data` is zeroed.
pub fn aead_aes_gcm_decrypt_iv_in_place(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), NcError> {
    let r = if taglen_ok(tag.len()) {
        core(key, iv, aad, data, Some(tag)).map(|_| ())
    } else {
        Err(NcError::InvalidLength)
    };
    if r.is_err() {
        memzero(data);
    }
    r
}

/// `nc_aead_aes_gcm_encrypt_iv`: `pt` -> `ct` (same length) with an IV of any length.
pub fn aead_aes_gcm_encrypt_iv(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    pt: &[u8],
    ct: &mut [u8],
    tag: &mut [u8],
) -> Result<(), NcError> {
    if ct.len() != pt.len() {
        return Err(NcError::InvalidLength);
    }
    ct.copy_from_slice(pt);
    let r = aead_aes_gcm_encrypt_iv_in_place(key, iv, aad, ct, tag);
    if r.is_err() {
        memzero(ct); // no plaintext copy stays behind
    }
    r
}

/// `nc_aead_aes_gcm_decrypt_iv`: `ct` -> `pt` (same length); `pt` is zeroed on failure.
pub fn aead_aes_gcm_decrypt_iv(
    key: &[u8],
    iv: &[u8],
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
    aead_aes_gcm_decrypt_iv_in_place(key, iv, aad, pt, tag)
}

fn nonce_ok(nonce: &[u8]) -> Result<(), NcError> {
    if nonce.len() == AES_GCM_NONCEBYTES {
        Ok(())
    } else {
        Err(NcError::InvalidLength)
    }
}

/// `nc_aead_aes_gcm_encrypt`: AES-GCM with a 96-bit nonce. `key.len()` = 16, 24 or 32 selects
/// AES-128/192/256 (32 is the default); `tag.len()` = 12..=16. The nonce MUST be unique per key.
pub fn aead_aes_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
    ct: &mut [u8],
    tag: &mut [u8],
) -> Result<(), NcError> {
    nonce_ok(nonce)?;
    aead_aes_gcm_encrypt_iv(key, nonce, aad, pt, ct, tag)
}

/// `nc_aead_aes_gcm_decrypt`: verifies the tag, then decrypts; `pt` is zeroed on failure.
pub fn aead_aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
    pt: &mut [u8],
    tag: &[u8],
) -> Result<(), NcError> {
    if let Err(e) = nonce_ok(nonce) {
        memzero(pt);
        return Err(e);
    }
    aead_aes_gcm_decrypt_iv(key, nonce, aad, ct, pt, tag)
}

/// [`aead_aes_gcm_encrypt`] in place.
pub fn aead_aes_gcm_encrypt_in_place(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &mut [u8],
) -> Result<(), NcError> {
    nonce_ok(nonce)?;
    aead_aes_gcm_encrypt_iv_in_place(key, nonce, aad, data, tag)
}

/// [`aead_aes_gcm_decrypt`] in place; `data` is zeroed on failure.
pub fn aead_aes_gcm_decrypt_in_place(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), NcError> {
    if let Err(e) = nonce_ok(nonce) {
        memzero(data);
        return Err(e);
    }
    aead_aes_gcm_decrypt_iv_in_place(key, nonce, aad, data, tag)
}

/// `nc_aead_aes_gcm_seal`: returns `ciphertext || tag` (16-byte tag, 96-bit nonce).
pub fn aead_aes_gcm_seal(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, NcError> {
    nonce_ok(nonce)?;
    let mut out = vec![0u8; pt.len() + AES_GCM_TAGBYTES];
    let (ct, tag) = out.split_at_mut(pt.len());
    ct.copy_from_slice(pt);
    if let Err(e) = aead_aes_gcm_encrypt_iv_in_place(key, nonce, aad, ct, tag) {
        memzero(&mut out);
        return Err(e);
    }
    Ok(out)
}

/// `nc_aead_aes_gcm_open`: verifies and decrypts `ciphertext || tag`; no plaintext is returned
/// on failure.
pub fn aead_aes_gcm_open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: &[u8],
) -> Result<Vec<u8>, NcError> {
    nonce_ok(nonce)?;
    if input.len() < AES_GCM_TAGBYTES {
        return Err(NcError::InvalidLength);
    }
    let (ct, tag) = input.split_at(input.len() - AES_GCM_TAGBYTES);
    let mut pt = ct.to_vec();
    aead_aes_gcm_decrypt_iv_in_place(key, nonce, aad, &mut pt, tag)?;
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_limits() {
        // SP 800-38D: plaintext <= 2^39 - 256 bits, AAD and IV <= 2^64 - 1 bits, IV >= 1 bit
        assert!(lengths_ok(12, 0, 0));
        assert!(lengths_ok(1, AES_GCM_MAX_AAD_BYTES, AES_GCM_MAX_PT_BYTES));
        assert!(lengths_ok(AES_GCM_MAX_IV_BYTES, 0, 0));
        assert!(!lengths_ok(0, 0, 0));
        assert!(!lengths_ok(12, 0, AES_GCM_MAX_PT_BYTES + 1));
        assert!(!lengths_ok(12, AES_GCM_MAX_AAD_BYTES + 1, 0));
        assert!(!lengths_ok(AES_GCM_MAX_IV_BYTES + 1, 0, 0));
        assert_eq!(AES_GCM_MAX_PT_BYTES, (1u64 << 36) - 32);
        assert_eq!(AES_GCM_MAX_AAD_BYTES, (1u64 << 61) - 1);
    }

    #[test]
    fn ghash_multiplications_agree() {
        // the integer-multiplication GHASH against the bit-by-bit one: random and special inputs
        let mut s = 0x243F_6A88_85A3_08D3u64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let special = [
            0u64,
            u64::MAX,
            1,
            1 << 63,
            0x8000_0000_0000_0001,
            0x5555_5555_5555_5555,
        ];
        for i in 0..20000usize {
            let mut x = [next(), next()];
            let mut h = [next(), next()];
            if i < 1296 {
                x = [special[i % 6], special[(i / 6) % 6]];
                h = [special[(i / 36) % 6], special[(i / 216) % 6]];
            }
            assert_eq!(
                gf_mul_ctmul(&x, &h),
                gf_mul_bitwise(&x, &h),
                "x = {x:x?}, h = {h:x?}"
            );
        }
        // H = 1 (the block 80 00 .. 00) is the identity
        let x = [next(), next()];
        assert_eq!(gf_mul_ctmul(&x, &[1 << 63, 0]), x);
    }
}
