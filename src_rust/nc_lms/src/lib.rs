//! LMS and HSS signature **verification** (RFC 8554, NIST SP 800-208).
//!
//! Native Rust port of `../../src/lms` (C API: `include/nc_lms.h`), the same algorithms and
//! the same rules, line for line where the languages allow.
//!
//! # Verification only
//!
//! There is no key generation, no signing and no private-key type, on purpose. LMS is a
//! *stateful* scheme: every signature consumes a one-time key (the leaf index `q`), and two
//! signatures with the same one-time key let an attacker forge signatures. A signer must
//! guarantee that no index is ever used twice, also after a crash, a restore from a backup or
//! a copied virtual machine; SP 800-208 Section 8.1 requires the incremented index in
//! non-volatile storage before a signature is released and approves signing only in hardware
//! cryptographic modules. A software library cannot give that guarantee, so it does not sign.
//!
//! # Parameter sets
//!
//! All 20 LMS and 16 LM-OTS parameter sets of RFC 8554 and SP 800-208: the hash functions
//! SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192, LMS heights 5 to 25, Winternitz
//! widths 1, 2, 4 and 8 (typecodes in [`LMS_TYPES`] and [`LMOTS_TYPES`]).
//!
//! # Strict parsing
//!
//! [`verify`] and [`hss_verify`] return `false` for an unknown typecode, a public key or
//! signature that is too short or has bytes after its end, LMS or LM-OTS types of a signature
//! that differ from those of the public key, `q >= 2^h`, an LM-OTS type of another hash
//! function than its LMS type, an HSS level with another hash function than the top level
//! (SP 800-208 Section 4), and HSS levels outside 1..8 or not matching Nspk. Every input is
//! public, so the code is not constant-time; it never indexes outside its slices (and the
//! crate has `#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use nc_common::keccak::Shake256;
use nc_common::sha2::Sha256;

/// Largest LMS signature: `4 + (4 + 32 * (265 + 1)) + 4 + 25 * 32` bytes.
pub const BYTES: usize = 9324;
/// Largest LMS public key: `4 + 4 + 16 + 32` bytes.
pub const PUBKEY_MAXBYTES: usize = 56;
/// Most levels of an HSS key (RFC 8554 Section 6.1).
pub const HSS_MAX_LEVELS: u32 = 8;
/// Largest HSS signature: `4 + 7 * (9324 + 56) + 9324` bytes.
pub const HSS_BYTES: usize = 74988;
/// Largest HSS public key: `4 + 56` bytes.
pub const HSS_PUBKEY_MAXBYTES: usize = 60;

/// Hash function families of SP 800-208 Section 2.3.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    /// SHA-256, n = 32
    Sha256,
    /// SHA-256/192 (SHA-256 truncated to 24 bytes)
    Sha256_192,
    /// SHAKE256 with 32 bytes of output
    Shake256_256,
    /// SHAKE256 with 24 bytes of output
    Shake256_192,
}

/// An LM-OTS parameter set: `(typecode, family, n, w, p, ls)`.
pub type OtsParam = (u32, Family, usize, u32, usize, u32);
/// An LMS parameter set: `(typecode, family, m, h)`.
pub type LmsParam = (u32, Family, usize, u32);

use Family::{Sha256 as F0, Sha256_192 as F1, Shake256_192 as F3, Shake256_256 as F2};

/// LM-OTS typecodes 1..16: RFC 8554 Table 1, SP 800-208 Sections 4.2 to 4.4.
pub const LMOTS_TYPES: [OtsParam; 16] = [
    (1, F0, 32, 1, 265, 7),
    (2, F0, 32, 2, 133, 6),
    (3, F0, 32, 4, 67, 4),
    (4, F0, 32, 8, 34, 0),
    (5, F1, 24, 1, 200, 8),
    (6, F1, 24, 2, 101, 6),
    (7, F1, 24, 4, 51, 4),
    (8, F1, 24, 8, 26, 0),
    (9, F2, 32, 1, 265, 7),
    (10, F2, 32, 2, 133, 6),
    (11, F2, 32, 4, 67, 4),
    (12, F2, 32, 8, 34, 0),
    (13, F3, 24, 1, 200, 8),
    (14, F3, 24, 2, 101, 6),
    (15, F3, 24, 4, 51, 4),
    (16, F3, 24, 8, 26, 0),
];

/// LMS typecodes 5..24: RFC 8554 Table 2, SP 800-208 Sections 4.2 to 4.4.
pub const LMS_TYPES: [LmsParam; 20] = [
    (5, F0, 32, 5),
    (6, F0, 32, 10),
    (7, F0, 32, 15),
    (8, F0, 32, 20),
    (9, F0, 32, 25),
    (10, F1, 24, 5),
    (11, F1, 24, 10),
    (12, F1, 24, 15),
    (13, F1, 24, 20),
    (14, F1, 24, 25),
    (15, F2, 32, 5),
    (16, F2, 32, 10),
    (17, F2, 32, 15),
    (18, F2, 32, 20),
    (19, F2, 32, 25),
    (20, F3, 24, 5),
    (21, F3, 24, 10),
    (22, F3, 24, 15),
    (23, F3, 24, 20),
    (24, F3, 24, 25),
];

const ID_LEN: usize = 16;

/// One level of an HSS signature: the byte range of its LMS signature and, except for the
/// last level, of the signed public key that follows it.
type Level = ((usize, usize), Option<(usize, usize)>);
const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];

fn ots_get(t: u32) -> Option<OtsParam> {
    if (1..=16).contains(&t) {
        Some(LMOTS_TYPES[(t - 1) as usize])
    } else {
        None
    }
}

fn lms_get(t: u32) -> Option<LmsParam> {
    if (5..=24).contains(&t) {
        Some(LMS_TYPES[(t - 5) as usize])
    } else {
        None
    }
}

/// Big-endian u32 at `b[off..off + 4]`; the caller has checked the length.
fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// The hash function H of a family (SP 800-208 Section 2.3), incremental.
enum H {
    Sha(Sha256),
    Shake(Shake256),
}

impl H {
    fn new(f: Family) -> H {
        match f {
            Family::Sha256 | Family::Sha256_192 => H::Sha(Sha256::new()),
            Family::Shake256_256 | Family::Shake256_192 => H::Shake(Shake256::new()),
        }
    }

    fn update(&mut self, d: &[u8]) {
        match self {
            H::Sha(h) => h.update(d),
            H::Shake(h) => h.absorb(d),
        }
    }

    /// Writes `out.len()` (24 or 32) bytes.
    fn finish(self, out: &mut [u8]) {
        match self {
            H::Sha(h) => {
                let d = h.finalize();
                out.copy_from_slice(&d[..out.len()]);
            }
            H::Shake(mut h) => h.squeeze(out),
        }
    }
}

/// coef(S, i, w) of RFC 8554 Section 3.1.3.
fn coef(s: &[u8], i: usize, w: u32) -> u32 {
    let w = w as usize;
    (((1usize << w) - 1) & ((s[(i * w) / 8] as usize) >> (8 - (w * (i % (8 / w)) + w)))) as u32
}

/// Length of the LMS public key at the start of `p`, or 0 if it cannot be one: known LMS and
/// LM-OTS typecodes of the same hash function, `24 + m` bytes present.
fn lms_pub_len(p: &[u8]) -> usize {
    if p.len() < 8 {
        return 0;
    }
    let (lp, op) = match (lms_get(u32_at(p, 0)), ots_get(u32_at(p, 4))) {
        (Some(l), Some(o)) => (l, o),
        _ => return 0,
    };
    if lp.1 != op.1 || p.len() - 8 < ID_LEN + lp.2 {
        return 0;
    }
    8 + ID_LEN + lp.2
}

/// Length of the LMS signature at the start of `p`, or 0 if it cannot be one (known typecodes,
/// all bytes present). Whether the types match a public key is checked by [`verify_one`].
fn lms_sig_len(p: &[u8]) -> usize {
    if p.len() < 8 {
        return 0;
    }
    let op = match ots_get(u32_at(p, 4)) {
        Some(o) => o,
        None => return 0,
    };
    let ots = op.2 * (op.4 + 1);
    if p.len() - 8 < ots + 4 {
        return 0;
    }
    let lp = match lms_get(u32_at(p, 8 + ots)) {
        Some(l) => l,
        None => return 0,
    };
    let path = lp.3 as usize * lp.2;
    if p.len() - 8 - ots - 4 < path {
        return 0;
    }
    8 + ots + 4 + path
}

/// Algorithm 4b: the candidate LM-OTS public key from the LM-OTS signature `ots`
/// (u32 type || C || y[p], length checked), the identifier and q; written to `kc[..n]`.
fn ots_candidate(kc: &mut [u8], op: OtsParam, ots: &[u8], ident: &[u8], q: u32, msg: &[u8]) {
    let (_, fam, n, w, p, ls) = op;
    let top = (1u32 << w) - 1;
    let mut pre = [0u8; ID_LEN + 4];
    pre[..ID_LEN].copy_from_slice(ident);
    pre[ID_LEN..].copy_from_slice(&q.to_be_bytes());
    // Q = H(I || u32str(q) || u16str(D_MESG) || C || message), then Q || Cksm(Q)
    let mut qc = [0u8; 34];
    let mut h = H::new(fam);
    h.update(&pre);
    h.update(&D_MESG);
    h.update(&ots[4..4 + n]);
    h.update(msg);
    h.finish(&mut qc[..n]);
    let mut sum: u32 = 0;
    for i in 0..(n * 8 / w as usize) {
        sum += top - coef(&qc, i, w);
    }
    sum <<= ls;
    qc[n] = (sum >> 8) as u8;
    qc[n + 1] = sum as u8;
    // Kc = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1])
    let mut k = H::new(fam);
    k.update(&pre);
    k.update(&D_PBLC);
    let mut tmp = [0u8; 32];
    for i in 0..p {
        let a = coef(&qc, i, w);
        tmp[..n].copy_from_slice(&ots[4 + n * (i + 1)..4 + n * (i + 2)]);
        let mut ij = [(i >> 8) as u8, i as u8, 0];
        for j in a..top {
            // tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)
            ij[2] = j as u8;
            let mut c = H::new(fam);
            c.update(&pre);
            c.update(&ij);
            c.update(&tmp[..n]);
            c.finish(&mut tmp[..n]);
        }
        k.update(&tmp[..n]);
    }
    k.finish(&mut kc[..n]);
}

/// Algorithms 6 and 6a: `sig` is exactly one LMS signature (as told by `lms_sig_len`), `pk`
/// exactly one LMS public key (`lms_pub_len`).
fn verify_one(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    let (pubtype, otstype) = (u32_at(pk, 0), u32_at(pk, 4));
    let (lp, op) = match (lms_get(pubtype), ots_get(otstype)) {
        (Some(l), Some(o)) => (l, o),
        _ => return false,
    };
    let (_, fam, m, h) = lp;
    if u32_at(sig, 4) != otstype {
        return false;
    }
    let ots = op.2 * (op.4 + 1);
    if u32_at(sig, 8 + ots) != pubtype || sig.len() != 8 + ots + 4 + h as usize * m {
        return false;
    }
    let q = u32_at(sig, 0);
    if q >= (1u32 << h) {
        return false;
    }
    let ident = &pk[8..8 + ID_LEN];
    let mut kc = [0u8; 32];
    ots_candidate(&mut kc, op, &sig[4..8 + ots], ident, q, msg);
    let mut num = (1u32 << h) + q;
    let mut node = [0u8; ID_LEN + 4];
    node[..ID_LEN].copy_from_slice(ident);
    node[ID_LEN..].copy_from_slice(&num.to_be_bytes());
    let mut tmp = [0u8; 32];
    let mut c = H::new(fam);
    c.update(&node);
    c.update(&D_LEAF);
    c.update(&kc[..m]);
    c.finish(&mut tmp[..m]);
    let path = &sig[8 + ots + 4..];
    for i in 0..h as usize {
        let sib = &path[i * m..(i + 1) * m];
        node[ID_LEN..].copy_from_slice(&(num >> 1).to_be_bytes());
        let mut c = H::new(fam);
        c.update(&node);
        c.update(&D_INTR);
        if num & 1 == 1 {
            c.update(sib);
            c.update(&tmp[..m]);
        } else {
            c.update(&tmp[..m]);
            c.update(sib);
        }
        c.finish(&mut tmp[..m]);
        num >>= 1;
    }
    tmp[..m] == pk[8 + ID_LEN..8 + ID_LEN + m]
}

/// Verifies one LMS signature (RFC 8554 Section 5.4.2) of `msg` under the LMS public key `pk`
/// (u32 LMS type || u32 LM-OTS type || I || T[1]). `true` if it is valid.
/// The C function: `nc_lms_verify`.
pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    let n = lms_pub_len(pk);
    if n == 0 || n != pk.len() {
        return false;
    }
    let n = lms_sig_len(sig);
    if n == 0 || n != sig.len() {
        return false;
    }
    verify_one(sig, msg, pk)
}

/// Verifies an HSS signature (RFC 8554 Section 6.3) of `msg` under the HSS public key `pk`
/// (u32 L || LMS public key). `true` if it is valid. The whole signature is parsed before the
/// first hash is computed, as in the C code. The C function: `nc_lms_hss_verify`.
pub fn hss_verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if pk.len() < 4 {
        return false;
    }
    let levels = u32_at(pk, 0);
    if !(1..=HSS_MAX_LEVELS).contains(&levels) {
        return false;
    }
    let n = lms_pub_len(&pk[4..]);
    if n == 0 || n != pk.len() - 4 {
        return false;
    }
    let fam = match lms_get(u32_at(pk, 4)) {
        Some(l) => l.1,
        None => return false,
    };
    if sig.len() < 4 || u32_at(sig, 0) != levels - 1 {
        return false;
    }
    // (signature range, signed public key range) of each level
    let mut parts: Vec<Level> = Vec::with_capacity(levels as usize);
    let mut off = 4;
    for level in 0..levels {
        let s = lms_sig_len(&sig[off..]);
        if s == 0 {
            return false;
        }
        let srange = (off, off + s);
        off += s;
        if level + 1 == levels {
            parts.push((srange, None));
            break;
        }
        let p = lms_pub_len(&sig[off..]);
        if p == 0 {
            return false;
        }
        match lms_get(u32_at(sig, off)) {
            Some(l) if l.1 == fam => {}
            _ => return false,
        }
        parts.push((srange, Some((off, off + p))));
        off += p;
    }
    if off != sig.len() {
        return false;
    }
    let mut key = &pk[4..];
    for ((s0, s1), pub_range) in &parts {
        match pub_range {
            Some((p0, p1)) => {
                let lpub = &sig[*p0..*p1];
                if !verify_one(&sig[*s0..*s1], lpub, key) {
                    return false;
                }
                key = lpub;
            }
            None => return verify_one(&sig[*s0..*s1], msg, key),
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_follow_the_formulas() {
        // p and ls from n and w by RFC 8554 Appendix B
        for (t, fam, n, w, p, ls) in LMOTS_TYPES {
            let u = (8 * n).div_ceil(w as usize);
            let x = ((1usize << w) - 1) * u;
            let bits = usize::BITS - x.leading_zeros();
            let v = (bits as usize).div_ceil(w as usize);
            assert_eq!((p, ls), (u + v, 16 - (v as u32) * w), "type {t}");
            assert_eq!(fam, LMS_TYPES[((t - 1) / 4 * 5) as usize].1, "type {t}");
        }
        assert_eq!(BYTES, 4 + 4 + 32 * 266 + 4 + 25 * 32);
        assert_eq!(HSS_BYTES, 4 + 7 * (BYTES + PUBKEY_MAXBYTES) + BYTES);
        assert_eq!(HSS_PUBKEY_MAXBYTES, 4 + PUBKEY_MAXBYTES);
    }

    #[test]
    fn garbage_is_rejected() {
        for n in [0usize, 3, 4, 8, 56, 60, 100] {
            assert!(!verify(&vec![0; n], b"", &vec![0; n]));
            assert!(!hss_verify(&vec![0xff; n], b"m", &vec![0xff; n]));
        }
    }
}
