//! FrodoKEM key generation, encapsulation and decapsulation (`upstream/FrodoKEM/src/kem.c`),
//! the matrix arithmetic of the portable FAST_GENERIC build (`frodo_macrify.c` without AVX2),
//! the error sampler (`noise.c`) and packing / constant-time helpers (`util.c`).

use crate::params::{Gen, Params, NBAR, SEED_A_BYTES};
use nc_common::aes::Aes;
use nc_common::ct::{ct_cmov, ct_is_zero_u64, memzero, value_barrier_u64, wipe};
use nc_common::keccak::{Shake128, Shake256};
use nc_common::{randombytes, NcError};

/// Domain separator of the seed for S and E in key generation.
const DS_KEYGEN: u8 = 0x5F;
/// Domain separator of the seed for S', E', E'' in encapsulation and decapsulation.
const DS_ENCAPS: u8 = 0x96;

/// The hash / seed function of the set ("shake" in kem.c): SHAKE128 for 640, SHAKE256 otherwise.
fn xof(p: &Params, parts: &[&[u8]], out: &mut [u8]) {
    if p.shake256 {
        let mut x = Shake256::new();
        for part in parts {
            x.absorb(part);
        }
        x.squeeze(out);
    } else {
        let mut x = Shake128::new();
        for part in parts {
            x.absorb(part);
        }
        x.squeeze(out);
    }
}

/// Little-endian 16-bit words of `bytes` (LE_TO_UINT16).
fn load_u16(bytes: &[u8], out: &mut [u16]) {
    for (w, b) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        *w = u16::from_le_bytes([b[0], b[1]]);
    }
}

/// Little-endian bytes of `words` (UINT16_TO_LE).
fn store_u16(words: &[u16], out: &mut [u8]) {
    for (b, w) in out.chunks_exact_mut(2).zip(words.iter()) {
        b.copy_from_slice(&w.to_le_bytes());
    }
}

// ------------------------------------------------------------------ generation of A

/// Row-by-row generator of the public matrix A (from the public seed_A).
enum RowGen {
    /// AES-128 with key seed_A. The key and all inputs are public; the AES of nc_common is
    /// the bitsliced constant-time one in any case.
    Aes(Box<Aes>),
    /// SHAKE128(row index || seed_A).
    Shake([u8; SEED_A_BYTES]),
}

impl RowGen {
    fn new(p: &Params, seed_a: &[u8]) -> RowGen {
        match p.gen {
            Gen::Aes => RowGen::Aes(Box::new(Aes::new(seed_a).expect("seed_A has 16 bytes"))),
            Gen::Shake => {
                let mut s = [0u8; SEED_A_BYTES];
                s.copy_from_slice(seed_a);
                RowGen::Shake(s)
            }
        }
    }

    /// Writes row `i` of A into `row` (n entries); `buf` is scratch space of 2n bytes.
    fn row(&self, i: usize, row: &mut [u16], buf: &mut [u8]) {
        let n = row.len();
        match self {
            RowGen::Aes(aes) => {
                // block (i, j, 0, 0, 0, 0, 0, 0) of 16-bit little-endian words for j = 0, 8, ...
                buf.fill(0);
                for j in (0..n).step_by(8) {
                    buf[2 * j..2 * j + 2].copy_from_slice(&(i as u16).to_le_bytes());
                    buf[2 * j + 2..2 * j + 4].copy_from_slice(&(j as u16).to_le_bytes());
                }
                aes.encrypt_blocks(buf);
            }
            RowGen::Shake(seed) => {
                let mut x = Shake128::new();
                x.absorb(&(i as u16).to_le_bytes());
                x.absorb(seed);
                x.squeeze(buf);
            }
        }
        load_u16(buf, row);
    }
}

// ------------------------------------------------------------------ matrix arithmetic
// All arithmetic is modulo 2^16 (wrapping); the reduction modulo q is applied where the C
// code applies it (packing keeps the low logq bits).

/// out = A*S + E (n x NBAR); `s` is S transposed (NBAR rows of n entries), `e` is n x NBAR.
fn mul_add_as_plus_e(p: &Params, gen: &RowGen, s: &[u16], e: &[u16]) -> Vec<u16> {
    let n = p.n;
    let mut out = e.to_vec();
    let mut row = vec![0u16; n];
    let mut buf = vec![0u8; 2 * n];
    for i in 0..n {
        gen.row(i, &mut row, &mut buf);
        for k in 0..NBAR {
            let sk = &s[k * n..(k + 1) * n];
            let mut sum = 0u16;
            for (a, b) in row.iter().zip(sk.iter()) {
                sum = sum.wrapping_add(a.wrapping_mul(*b));
            }
            out[i * NBAR + k] = out[i * NBAR + k].wrapping_add(sum);
        }
    }
    out
}

/// out = S'*A + E' (NBAR x n); `s` and `e` are NBAR x n.
fn mul_add_sa_plus_e(p: &Params, gen: &RowGen, s: &[u16], e: &[u16]) -> Vec<u16> {
    let n = p.n;
    let mut out = e.to_vec();
    let mut row = vec![0u16; n];
    let mut buf = vec![0u8; 2 * n];
    for i in 0..n {
        gen.row(i, &mut row, &mut buf);
        for k in 0..NBAR {
            let sp = s[k * n + i];
            let ok = &mut out[k * n..(k + 1) * n];
            for (o, a) in ok.iter_mut().zip(row.iter()) {
                *o = o.wrapping_add(sp.wrapping_mul(*a));
            }
        }
    }
    out
}

/// out = S'*B + E'' mod q (NBAR x NBAR); `b` is n x NBAR, `s` is NBAR x n.
fn mul_add_sb_plus_e(p: &Params, b: &[u16], s: &[u16], e: &[u16]) -> [u16; NBAR * NBAR] {
    let n = p.n;
    let qmask = qmask(p);
    let mut out = [0u16; NBAR * NBAR];
    for k in 0..NBAR {
        for i in 0..NBAR {
            let mut sum = e[k * NBAR + i];
            for j in 0..n {
                sum = sum.wrapping_add(s[k * n + j].wrapping_mul(b[j * NBAR + i]));
            }
            out[k * NBAR + i] = sum & qmask;
        }
    }
    out
}

/// out = B'*S mod q (NBAR x NBAR); `b` is NBAR x n, `s` is S transposed (NBAR x n).
fn mul_bs(p: &Params, b: &[u16], s: &[u16]) -> [u16; NBAR * NBAR] {
    let n = p.n;
    let qmask = qmask(p);
    let mut out = [0u16; NBAR * NBAR];
    for i in 0..NBAR {
        for j in 0..NBAR {
            let mut sum = 0u16;
            for k in 0..n {
                sum = sum.wrapping_add(b[i * n + k].wrapping_mul(s[j * n + k]));
            }
            out[i * NBAR + j] = sum & qmask;
        }
    }
    out
}

fn qmask(p: &Params) -> u16 {
    ((1u32 << p.logq) - 1) as u16
}

/// Encodes the message `mu` (extracted_bits per entry, little-endian bit order) into NBAR x NBAR.
fn key_encode(p: &Params, mu: &[u8]) -> [u16; NBAR * NBAR] {
    let eb = p.extracted_bits as usize;
    let mask = (1u64 << eb) - 1;
    let mut out = [0u16; NBAR * NBAR];
    for i in 0..NBAR * NBAR / 8 {
        let mut temp = 0u64;
        for j in 0..eb {
            temp |= (mu[i * eb + j] as u64) << (8 * j);
        }
        for j in 0..8 {
            out[i * 8 + j] = ((temp & mask) << (p.logq as usize - eb)) as u16;
            temp >>= eb;
        }
    }
    out
}

/// Decodes NBAR x NBAR into the message (rounding to the nearest multiple of q / 2^eb).
fn key_decode(p: &Params, input: &[u16; NBAR * NBAR], mu: &mut [u8]) {
    let eb = p.extracted_bits as usize;
    let logq = p.logq as usize;
    let maskex = (1u16 << eb) - 1;
    let maskq = qmask(p);
    for i in 0..NBAR * NBAR / 8 {
        let mut templong = 0u64;
        for j in 0..8 {
            let v = (input[i * 8 + j] & maskq) as u32;
            let temp = ((v + (1u32 << (logq - eb - 1))) >> (logq - eb)) as u16;
            templong |= ((temp & maskex) as u64) << (eb * j);
        }
        for j in 0..eb {
            mu[i * eb + j] = (templong >> (8 * j)) as u8;
        }
    }
}

/// Replaces each 16-bit pseudorandom value by a sample of the error distribution: the CDF
/// comparison is an arithmetic shift of a difference (no branch, no table index).
fn sample_n(p: &Params, s: &mut [u16]) {
    let last = p.cdf.len() - 1;
    for x in s.iter_mut() {
        let prnd = *x >> 1;
        let sign = *x & 1;
        let mut sample = 0u16;
        for &c in &p.cdf[..last] {
            sample = sample.wrapping_add(c.wrapping_sub(prnd) >> 15);
        }
        *x = (sign.wrapping_neg() ^ sample).wrapping_add(sign);
    }
}

/// Packs the low `lsb` bits of every entry, most significant bit first.
fn pack(out: &mut [u8], input: &[u16], lsb: u32) {
    let mask = (1u32 << lsb) - 1;
    let mut acc = 0u32;
    let mut nbits = 0u32;
    let mut pos = 0;
    for &v in input {
        acc = (acc << lsb) | (v as u32 & mask);
        nbits += lsb;
        while nbits >= 8 {
            nbits -= 8;
            out[pos] = (acc >> nbits) as u8;
            pos += 1;
        }
        acc &= (1u32 << nbits) - 1;
    }
    debug_assert_eq!(pos, out.len());
}

/// Inverse of [`pack`].
fn unpack(out: &mut [u16], input: &[u8], lsb: u32) {
    let mask = (1u32 << lsb) - 1;
    let mut acc = 0u32;
    let mut nbits = 0u32;
    let mut pos = 0;
    for &b in input {
        acc = (acc << 8) | b as u32;
        nbits += 8;
        while nbits >= lsb {
            nbits -= lsb;
            out[pos] = ((acc >> nbits) & mask) as u16;
            pos += 1;
        }
        acc &= (1u32 << nbits) - 1;
    }
    debug_assert_eq!(pos, out.len());
}

/// OR of the differences of two equally long vectors, folded to one word (0 iff equal).
fn diff(a: &[u16], b: &[u16]) -> u64 {
    let mut r = 0u16;
    for (x, y) in a.iter().zip(b.iter()) {
        r |= x ^ y;
    }
    r as u64
}

// ------------------------------------------------------------------ the KEM

/// Samples S', E' (NBAR x n) and E'' (NBAR x NBAR) from seed_SE.
fn sample_sp(p: &Params, seed_se: &[u8]) -> Vec<u16> {
    let len = (2 * p.n + NBAR) * NBAR;
    let mut bytes = vec![0u8; 2 * len];
    xof(p, &[&[DS_ENCAPS], seed_se], &mut bytes);
    let mut sp = vec![0u16; len];
    load_u16(&bytes, &mut sp);
    memzero(&mut bytes);
    sample_n(p, &mut sp);
    sp
}

pub(crate) fn keypair(p: &Params) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let n = p.n;
    let ss = p.ss;
    let pklen = p.public_key_bytes();
    // s || seed_SE || z, one request as in C
    let mut randomness = vec![0u8; ss + p.seed_se_bytes() + SEED_A_BYTES];
    if let Err(e) = randombytes(&mut randomness) {
        memzero(&mut randomness);
        return Err(e);
    }
    let (rs, rest) = randomness.split_at(ss);
    let (seed_se, z) = rest.split_at(p.seed_se_bytes());

    let mut pk = vec![0u8; pklen];
    xof(p, &[z], &mut pk[..SEED_A_BYTES]);

    // S and E from SHAKE(0x5F || seed_SE)
    let mut bytes = vec![0u8; 4 * n * NBAR];
    xof(p, &[&[DS_KEYGEN], seed_se], &mut bytes);
    let mut se = vec![0u16; 2 * n * NBAR];
    load_u16(&bytes, &mut se);
    memzero(&mut bytes);
    sample_n(p, &mut se);
    let (s_mat, e_mat) = se.split_at(n * NBAR);

    let gen = RowGen::new(p, &pk[..SEED_A_BYTES]);
    let mut b = mul_add_as_plus_e(p, &gen, s_mat, e_mat);
    pack(&mut pk[SEED_A_BYTES..], &b, p.logq);
    wipe(&mut b);

    // sk = s || pk || S || H(pk)
    let mut sk = vec![0u8; p.secret_key_bytes()];
    sk[..ss].copy_from_slice(rs);
    sk[ss..ss + pklen].copy_from_slice(&pk);
    store_u16(s_mat, &mut sk[ss + pklen..ss + pklen + 2 * n * NBAR]);
    let off = ss + pklen + 2 * n * NBAR;
    xof(p, &[&pk], &mut sk[off..off + ss]);

    wipe(&mut se);
    memzero(&mut randomness);
    Ok((pk, sk))
}

pub(crate) fn encaps(p: &Params, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    if pk.len() != p.public_key_bytes() {
        // public: lengths are not secret
        return Err(NcError::InvalidLength);
    }
    let n = p.n;
    let ss = p.ss;
    let (seed_a, pk_b) = pk.split_at(SEED_A_BYTES);

    let mut pkh = vec![0u8; ss];
    xof(p, &[pk], &mut pkh);
    // mu || salt, one request as in C
    let mut mu_salt = vec![0u8; p.mu_bytes() + p.salt_bytes()];
    if let Err(e) = randombytes(&mut mu_salt) {
        memzero(&mut mu_salt);
        return Err(e);
    }
    let (mu, salt) = mu_salt.split_at(p.mu_bytes());
    // seed_SE || k = G2(pkh || mu || salt)
    let mut g2 = vec![0u8; p.seed_se_bytes() + ss];
    xof(p, &[&pkh, mu, salt], &mut g2);
    let (seed_se, k) = g2.split_at(p.seed_se_bytes());

    let mut sp = sample_sp(p, seed_se);
    let (s_p, rest) = sp.split_at(n * NBAR);
    let (e_p, e_pp) = rest.split_at(n * NBAR);

    let gen = RowGen::new(p, seed_a);
    let bp = mul_add_sa_plus_e(p, &gen, s_p, e_p);
    let mut ct = vec![0u8; p.ciphertext_bytes()];
    pack(&mut ct[..p.c1_bytes()], &bp, p.logq);

    let mut b = vec![0u16; n * NBAR];
    unpack(&mut b, pk_b, p.logq);
    let mut v = mul_add_sb_plus_e(p, &b, s_p, e_pp);
    let mut c = key_encode(p, mu);
    let qm = qmask(p);
    for (ci, vi) in c.iter_mut().zip(v.iter()) {
        *ci = ci.wrapping_add(*vi) & qm;
    }
    let c1 = p.c1_bytes();
    pack(&mut ct[c1..c1 + p.c2_bytes()], &c, p.logq);
    let ctlen = ct.len();
    ct[ctlen - p.salt_bytes()..].copy_from_slice(salt);

    // ss = F(ct || k)
    let mut key = vec![0u8; ss];
    xof(p, &[&ct, k], &mut key);

    wipe(&mut sp);
    wipe(&mut v);
    wipe(&mut c);
    memzero(&mut mu_salt);
    memzero(&mut g2);
    Ok((ct, key))
}

pub(crate) fn decaps(p: &Params, ct: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    if ct.len() != p.ciphertext_bytes() || sk.len() != p.secret_key_bytes() {
        // public: lengths are not secret
        return Err(NcError::InvalidLength);
    }
    let n = p.n;
    let ss = p.ss;
    let pklen = p.public_key_bytes();
    let c1len = p.c1_bytes();
    let c2len = p.c2_bytes();
    let sk_s = &sk[..ss];
    let sk_pk = &sk[ss..ss + pklen];
    let sk_smat = &sk[ss + pklen..ss + pklen + 2 * n * NBAR];
    let sk_pkh = &sk[ss + pklen + 2 * n * NBAR..];
    let (seed_a, pk_b) = sk_pk.split_at(SEED_A_BYTES);
    let salt = &ct[ct.len() - p.salt_bytes()..];

    let mut s_mat = vec![0u16; n * NBAR];
    load_u16(sk_smat, &mut s_mat);

    // W = C - B'S, mu' = decode(W)
    let mut bp = vec![0u16; n * NBAR];
    unpack(&mut bp, &ct[..c1len], p.logq);
    let mut c = [0u16; NBAR * NBAR];
    unpack(&mut c, &ct[c1len..c1len + c2len], p.logq);
    let mut w = mul_bs(p, &bp, &s_mat);
    let qm = qmask(p);
    for (wi, ci) in w.iter_mut().zip(c.iter()) {
        *wi = ci.wrapping_sub(*wi) & qm;
    }
    let mut mu = vec![0u8; p.mu_bytes()];
    key_decode(p, &w, &mut mu);

    // seed_SE' || k' = G2(pkh || mu' || salt)
    let mut g2 = vec![0u8; p.seed_se_bytes() + ss];
    xof(p, &[sk_pkh, &mu, salt], &mut g2);
    let (seed_se, kprime) = g2.split_at(p.seed_se_bytes());

    let mut sp = sample_sp(p, seed_se);
    let (s_p, rest) = sp.split_at(n * NBAR);
    let (e_p, e_pp) = rest.split_at(n * NBAR);
    let gen = RowGen::new(p, seed_a);
    let mut bbp = mul_add_sa_plus_e(p, &gen, s_p, e_p);
    for x in bbp.iter_mut() {
        *x &= qm;
    }
    let mut b = vec![0u16; n * NBAR];
    unpack(&mut b, pk_b, p.logq);
    let mut w2 = mul_add_sb_plus_e(p, &b, s_p, e_pp);
    let mut cc = key_encode(p, &mu);
    for (ci, wi) in cc.iter_mut().zip(w2.iter()) {
        *ci = ci.wrapping_add(*wi) & qm;
    }

    // ss = F(ct || k') if B' == B'' and C == C', else F(ct || s); no branch on the result
    let equal = ct_is_zero_u64(value_barrier_u64(diff(&bp, &bbp) | diff(&c, &cc)));
    let mut fin_k = sk_s.to_vec();
    ct_cmov(&mut fin_k, kprime, equal);
    let mut key = vec![0u8; ss];
    xof(p, &[ct, &fin_k], &mut key);

    wipe(&mut s_mat);
    wipe(&mut w);
    wipe(&mut w2);
    wipe(&mut cc);
    wipe(&mut sp);
    wipe(&mut bbp);
    memzero(&mut mu);
    memzero(&mut g2);
    memzero(&mut fin_k);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_unpack_roundtrip() {
        for lsb in [15u32, 16] {
            let v: Vec<u16> = (0..64u32)
                .map(|i| ((i * 2654435761u32) >> 7) as u16 & ((1u32 << lsb) - 1) as u16)
                .collect();
            let mut bytes = vec![0u8; v.len() * lsb as usize / 8];
            pack(&mut bytes, &v, lsb);
            let mut back = vec![0u16; v.len()];
            unpack(&mut back, &bytes, lsb);
            assert_eq!(v, back);
        }
    }
}
