//! AES Key Wrap: KW (SP 800-38F, RFC 3394) and KWP (RFC 5649).

use nc_common::aes::Aes;
use nc_common::ct::{ct_eq_bit, memzero, value_barrier_u64};
use nc_common::NcError;

/// A KW ciphertext is 8 bytes longer than the plaintext.
pub const AES_KW_OVERHEAD: usize = 8;
/// KW plaintext: a multiple of 8 bytes, at least 16.
pub const AES_KW_MIN_PT_BYTES: usize = 16;
/// KW plaintext: at most 2^54 - 1 semiblocks (SP 800-38F).
pub const AES_KW_MAX_PT_BYTES: u64 = 0x1F_FFFF_FFFF_FFF8;
/// KWP plaintext: 1 to 2^32 - 1 bytes.
pub const AES_KWP_MAX_PT_BYTES: u64 = 0xFFFF_FFFF;

const ICV1: [u8; 8] = [0xA6; 8];
const ICV2: [u8; 4] = [0xA6, 0x59, 0x59, 0xA6];

/// Length of the KWP ciphertext of an `n`-byte plaintext.
pub const fn aes_kwp_ctbytes(n: usize) -> usize {
    n.div_ceil(8) * 8 + 8
}

fn be64(b: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[..8]);
    u64::from_be_bytes(w)
}

/// W (SP 800-38F algorithm 1): `buf` = A || R_1 .. R_n, n >= 2, in place.
fn w(aes: &Aes, buf: &mut [u8]) {
    let n = buf.len() / 8 - 1;
    let mut b = [0u8; 16];
    let mut t = 0u64;
    for _ in 0..6 {
        for i in 1..=n {
            b[..8].copy_from_slice(&buf[..8]);
            b[8..].copy_from_slice(&buf[8 * i..8 * i + 8]);
            aes.encrypt_block(&mut b);
            t += 1;
            buf[..8].copy_from_slice(&(be64(&b) ^ t).to_be_bytes());
            buf[8 * i..8 * i + 8].copy_from_slice(&b[8..]);
        }
    }
    memzero(&mut b);
}

/// W^-1 (SP 800-38F algorithm 2), in place.
fn w_inv(aes: &Aes, buf: &mut [u8]) {
    let n = buf.len() / 8 - 1;
    let mut b = [0u8; 16];
    let mut t = 6 * n as u64;
    for _ in 0..6 {
        for i in (1..=n).rev() {
            b[..8].copy_from_slice(&(be64(buf) ^ t).to_be_bytes());
            t -= 1;
            b[8..].copy_from_slice(&buf[8 * i..8 * i + 8]);
            aes.decrypt_block(&mut b);
            buf[..8].copy_from_slice(&b[..8]);
            buf[8 * i..8 * i + 8].copy_from_slice(&b[8..]);
        }
    }
    memzero(&mut b);
}

/// `nc_aead_aes_kw_wrap`: KW (RFC 3394) under a 16-, 24- or 32-byte key-encryption key.
/// `pt.len()` must be a multiple of 8 and at least 16; the result is 8 bytes longer.
pub fn aead_aes_kw_wrap(kek: &[u8], pt: &[u8]) -> Result<Vec<u8>, NcError> {
    if pt.len() < AES_KW_MIN_PT_BYTES || pt.len() % 8 != 0 || pt.len() as u64 > AES_KW_MAX_PT_BYTES
    {
        return Err(NcError::InvalidLength);
    }
    let aes = Aes::new(kek)?;
    let mut out = Vec::with_capacity(pt.len() + 8);
    out.extend_from_slice(&ICV1);
    out.extend_from_slice(pt);
    w(&aes, &mut out);
    Ok(out)
}

/// `nc_aead_aes_kw_unwrap`: `ct.len()` must be a multiple of 8 and at least 24. The integrity
/// check is made in constant time; on failure the decrypted data is wiped and
/// [`NcError::VerificationFailed`] is returned.
pub fn aead_aes_kw_unwrap(kek: &[u8], ct: &[u8]) -> Result<Vec<u8>, NcError> {
    if ct.len() < AES_KW_MIN_PT_BYTES + 8
        || ct.len() % 8 != 0
        || (ct.len() - 8) as u64 > AES_KW_MAX_PT_BYTES
    {
        return Err(NcError::InvalidLength);
    }
    let aes = Aes::new(kek)?;
    let mut buf = ct.to_vec();
    w_inv(&aes, &mut buf);
    // public: accept/reject is the result of the function; the comparison is constant-time
    if ct_eq_bit(&buf[..8], &ICV1) != 1 {
        memzero(&mut buf);
        return Err(NcError::VerificationFailed);
    }
    let out = buf[8..].to_vec();
    memzero(&mut buf);
    Ok(out)
}

/// `nc_aead_aes_kwp_wrap`: KWP (RFC 5649) for 1 to 2^32 - 1 bytes; the result has
/// [`aes_kwp_ctbytes`]`(pt.len())` bytes.
pub fn aead_aes_kwp_wrap(kek: &[u8], pt: &[u8]) -> Result<Vec<u8>, NcError> {
    if pt.is_empty() || pt.len() as u64 > AES_KWP_MAX_PT_BYTES {
        return Err(NcError::InvalidLength);
    }
    let aes = Aes::new(kek)?;
    let total = aes_kwp_ctbytes(pt.len());
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&ICV2);
    out.extend_from_slice(&(pt.len() as u32).to_be_bytes());
    out.extend_from_slice(pt);
    out.resize(total, 0);
    if total == 16 {
        // one block: C = E_K(AIV || P)
        let mut b = [0u8; 16];
        b.copy_from_slice(&out);
        aes.encrypt_block(&mut b);
        out.copy_from_slice(&b);
        memzero(&mut b);
    } else {
        w(&aes, &mut out);
    }
    Ok(out)
}

/// `nc_aead_aes_kwp_unwrap`: `ct.len()` must be a multiple of 8 and at least 16. Initial value,
/// length field and padding are checked together in constant time; on failure the decrypted
/// data is wiped and [`NcError::VerificationFailed`] is returned.
pub fn aead_aes_kwp_unwrap(kek: &[u8], ct: &[u8]) -> Result<Vec<u8>, NcError> {
    if ct.len() < 16 || ct.len() % 8 != 0 || (ct.len() - 8) as u64 > AES_KWP_MAX_PT_BYTES + 1 {
        return Err(NcError::InvalidLength);
    }
    let aes = Aes::new(kek)?;
    let mut buf = ct.to_vec();
    if buf.len() == 16 {
        let mut b = [0u8; 16];
        b.copy_from_slice(&buf);
        aes.decrypt_block(&mut b);
        buf.copy_from_slice(&b);
        memzero(&mut b);
    } else {
        w_inv(&aes, &mut buf);
    }
    // RFC 5649 section 4.2: (1) MSB32(A) = A65959A6; (2) padded - 8 < MLI <= padded; (3) the
    // bytes after MLI are zero. MLI is secret until the verdict is known, so the padding test
    // runs over the last 8 bytes with a mask "index >= MLI".
    let padded = (buf.len() - 8) as u64;
    let mli = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as u64;
    let lo = padded - 8;
    let gt = (lo.wrapping_sub(mli) >> 63) as u8; // 1 if MLI > padded - 8
    let le = 1 ^ (padded.wrapping_sub(mli) >> 63) as u8; // 1 if MLI <= padded
    let mut bad = 0u8;
    for i in 0..8u64 {
        let idx = lo + i;
        let inpad =
            value_barrier_u64(0u64.wrapping_sub(mli.wrapping_sub(idx).wrapping_sub(1) >> 63));
        bad |= buf[8 + idx as usize] & inpad as u8;
    }
    let pad_ok = ((bad as u32).wrapping_sub(1) >> 8) as u8 & 1;
    let ok = ct_eq_bit(&buf[..4], &ICV2) & gt & le & pad_ok;
    // public: accept/reject is the result of the function
    if ok != 1 {
        memzero(&mut buf);
        return Err(NcError::VerificationFailed);
    }
    // accepted: the plaintext length is an output and now public
    let out = buf[8..8 + mli as usize].to_vec();
    memzero(&mut buf);
    Ok(out)
}
