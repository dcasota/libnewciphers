//! Polynomial arithmetic in `Z_q[X]/(X^256 + 1)`, `q = 3329`: Montgomery / Barrett reduction,
//! NTT, base multiplication, (de)serialization, compression and sampling.
//!
//! Everything that touches secret coefficients is branch-free and division-free; compression
//! uses the multiply-and-shift constants of mlkem-native (`compress.h`).

use nc_common::ct::{ct_mask_u32, wipe};
use nc_common::keccak::{Shake128, Shake256};

pub(crate) const N: usize = 256;
pub(crate) const Q: i16 = 3329;
pub(crate) const SYMBYTES: usize = 32;
pub(crate) const POLYBYTES: usize = 384;
/// Largest module rank (ML-KEM-1024).
pub(crate) const KMAX: usize = 4;

pub(crate) type Poly = [i16; N];
/// A vector of up to `KMAX` polynomials; only the first `k` entries are used.
pub(crate) type PolyVec = [Poly; KMAX];

pub(crate) const ZERO_VEC: PolyVec = [[0i16; N]; KMAX];

/// `q^-1 mod 2^16`, as a signed 16-bit value.
const QINV: i16 = -3327;

/// `zetas[i] = 2^16 * 17^bitrev7(i) mod q`, centered: the same table as `zetas.inc`, computed
/// at compile time.
const ZETAS: [i16; 128] = {
    let mut z = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        // bit-reverse the 7-bit index
        let mut br = 0usize;
        let mut b = 0;
        while b < 7 {
            br |= ((i >> b) & 1) << (6 - b);
            b += 1;
        }
        let mut v: u32 = 2285; // 2^16 mod q
        let mut e = 0;
        while e < br {
            v = (v * 17) % 3329;
            e += 1;
        }
        z[i] = if v > 1664 { v as i32 - 3329 } else { v as i32 } as i16;
        i += 1;
    }
    z
};

/// Montgomery reduction: returns `a * 2^-16 mod q` in `(-q, q)` for `|a| < 2^15 * q`.
#[inline(always)]
fn montgomery_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV);
    ((a - (t as i32) * (Q as i32)) >> 16) as i16
}

#[inline(always)]
fn fqmul(a: i16, b: i16) -> i16 {
    montgomery_reduce((a as i32) * (b as i32))
}

/// Barrett reduction: centered representative in `[-(q-1)/2, (q-1)/2]`.
#[inline(always)]
fn barrett_reduce(a: i16) -> i16 {
    const V: i32 = 20159; // round(2^26 / q)
    let t = ((V * (a as i32) + (1 << 25)) >> 26) as i16;
    (a as i32 - (t as i32) * (Q as i32)) as i16
}

/// Maps a centered representative in `(-q, q)` to the canonical one in `[0, q)` (branch-free).
#[inline(always)]
fn to_unsigned(a: i16) -> u16 {
    (a + ((a >> 15) & Q)) as u16
}

pub(crate) fn poly_reduce(r: &mut Poly) {
    for c in r.iter_mut() {
        *c = barrett_reduce(*c);
    }
}

/// Forward NTT (input in normal order, output in bit-reversed order), followed by a reduction.
pub(crate) fn poly_ntt(r: &mut Poly) {
    let mut k = 1;
    let mut len = 128;
    while len >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[k];
            k += 1;
            for j in start..start + len {
                let t = fqmul(zeta, r[j + len]);
                r[j + len] = r[j] - t;
                r[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    poly_reduce(r);
}

/// Inverse NTT; the result carries a Montgomery factor `2^16`.
pub(crate) fn poly_invntt_tomont(r: &mut Poly) {
    const F: i16 = 1441; // mont^2 / 128
    let mut k = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[k];
            k = k.wrapping_sub(1);
            for j in start..start + len {
                let t = r[j];
                r[j] = barrett_reduce(t + r[j + len]);
                r[j + len] -= t;
                r[j + len] = fqmul(zeta, r[j + len]);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in r.iter_mut() {
        *c = fqmul(*c, F);
    }
}

/// Multiplies by the Montgomery factor `2^16` (via `2^32 mod q`).
pub(crate) fn poly_tomont(r: &mut Poly) {
    const F: i16 = 1353;
    for c in r.iter_mut() {
        *c = fqmul(*c, F);
    }
}

pub(crate) fn poly_add(r: &mut Poly, b: &Poly) {
    for (x, y) in r.iter_mut().zip(b.iter()) {
        *x += *y;
    }
}

/// `r = a - r`.
pub(crate) fn poly_rsub(r: &mut Poly, a: &Poly) {
    for (x, y) in r.iter_mut().zip(a.iter()) {
        *x = *y - *x;
    }
}

/// Inner product of two vectors in the NTT domain (result has a factor `2^-16`), reduced.
pub(crate) fn polyvec_basemul_acc(r: &mut Poly, a: &PolyVec, b: &PolyVec, k: usize) {
    let mut acc = [0i32; N];
    for i in 0..k {
        let (a, b) = (&a[i], &b[i]);
        for j in 0..N / 4 {
            let zeta = ZETAS[64 + j] as i32;
            for (o, z) in [(4 * j, zeta), (4 * j + 2, -zeta)] {
                let (a0, a1, b0, b1) = (a[o], a[o + 1], b[o], b[o + 1]);
                let t = fqmul(a1, b1) as i32 * z;
                acc[o] += montgomery_reduce(t) as i32 + fqmul(a0, b0) as i32;
                acc[o + 1] += fqmul(a0, b1) as i32 + fqmul(a1, b0) as i32;
            }
        }
    }
    for (x, y) in r.iter_mut().zip(acc.iter()) {
        // |acc| < 4 * 2 * q, fits in i16
        *x = barrett_reduce(*y as i16);
    }
    wipe(&mut acc);
}

/// ByteEncode_12 (coefficients are brought to `[0, q)` first).
pub(crate) fn poly_tobytes(r: &mut [u8], a: &Poly) {
    for i in 0..N / 2 {
        let t0 = to_unsigned(a[2 * i]);
        let t1 = to_unsigned(a[2 * i + 1]);
        r[3 * i] = t0 as u8;
        r[3 * i + 1] = ((t0 >> 8) | (t1 << 4)) as u8;
        r[3 * i + 2] = (t1 >> 4) as u8;
    }
}

/// ByteDecode_12 without reduction: coefficients in `[0, 4096)`.
pub(crate) fn poly_frombytes(r: &mut Poly, a: &[u8]) {
    for i in 0..N / 2 {
        let (b0, b1, b2) = (a[3 * i] as u16, a[3 * i + 1] as u16, a[3 * i + 2] as u16);
        r[2 * i] = (b0 | ((b1 & 0x0F) << 8)) as i16;
        r[2 * i + 1] = ((b1 >> 4) | (b2 << 4)) as i16;
    }
}

/// Division-free `Compress_d` of a canonical coefficient (constants from mlkem-native).
#[inline(always)]
fn scalar_compress(u: u16, d: usize) -> u16 {
    let u = u as u32;
    match d {
        1 => (u.wrapping_mul(1290168).wrapping_add(1 << 30) >> 31) as u16,
        4 => (u.wrapping_mul(1290160).wrapping_add(1 << 27) >> 28) as u16,
        5 => (u.wrapping_mul(1290176).wrapping_add(1 << 26) >> 27) as u16,
        10 => ((((u as u64) * 2642263040 + (1u64 << 32)) >> 33) & 0x3FF) as u16,
        11 => ((((u as u64) * 5284526080 + (1u64 << 32)) >> 33) & 0x7FF) as u16,
        // public: d is a parameter of the scheme, never a secret
        _ => unreachable!(),
    }
}

/// `Compress_d` followed by `ByteEncode_d`. `d` is public; the bit positions are fixed.
pub(crate) fn poly_compress(r: &mut [u8], a: &Poly, d: usize) {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut pos = 0;
    for &c in a.iter() {
        acc |= (scalar_compress(to_unsigned(c), d) as u32 & ((1 << d) - 1)) << bits;
        bits += d;
        while bits >= 8 {
            r[pos] = acc as u8;
            pos += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
}

/// `ByteDecode_d` followed by `Decompress_d`.
pub(crate) fn poly_decompress(r: &mut Poly, a: &[u8], d: usize) {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut pos = 0;
    for c in r.iter_mut() {
        while bits < d {
            acc |= (a[pos] as u32) << bits;
            pos += 1;
            bits += 8;
        }
        let u = acc & ((1 << d) - 1);
        acc >>= d;
        bits -= d;
        *c = ((u * (Q as u32) + (1 << (d - 1))) >> d) as i16;
    }
}

/// Decodes a 32-byte message into a polynomial (bit 1 -> `(q+1)/2`), with masks.
pub(crate) fn poly_frommsg(r: &mut Poly, msg: &[u8]) {
    for i in 0..N / 8 {
        for j in 0..8 {
            let mask = ct_mask_u32((msg[i] >> j) & 1) as u16;
            r[8 * i + j] = (mask & (Q as u16).div_ceil(2)) as i16;
        }
    }
}

/// Encodes a polynomial into a 32-byte message (`Compress_1`), division-free.
pub(crate) fn poly_tomsg(msg: &mut [u8], a: &Poly) {
    for i in 0..N / 8 {
        let mut b = 0u8;
        for j in 0..8 {
            b |= (scalar_compress(to_unsigned(a[8 * i + j]), 1) as u8 & 1) << j;
        }
        msg[i] = b;
    }
}

/// SampleNTT: rejection sampling of a uniform polynomial from `XOF(rho || x || y)`.
/// The seed is public (part of the encapsulation key), so the branches are public.
pub(crate) fn poly_rej_uniform(r: &mut Poly, rho: &[u8], x: u8, y: u8) {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[x, y]);
    xof.finalize();
    let mut buf = [0u8; 168];
    let mut ctr = 0;
    while ctr < N {
        xof.squeeze(&mut buf);
        for ch in buf.chunks_exact(3) {
            let d1 = (ch[0] as u16) | ((ch[1] as u16 & 0x0F) << 8);
            let d2 = (ch[1] as u16 >> 4) | ((ch[2] as u16) << 4);
            // public: rejection sampling of the public matrix A
            if d1 < Q as u16 && ctr < N {
                r[ctr] = d1 as i16;
                ctr += 1;
            }
            if d2 < Q as u16 && ctr < N {
                r[ctr] = d2 as i16;
                ctr += 1;
            }
        }
    }
}

/// SamplePolyCBD_eta applied to `PRF_eta(seed, nonce) = SHAKE256(seed || nonce)`.
pub(crate) fn poly_getnoise(r: &mut Poly, seed: &[u8], nonce: u8, eta: usize) {
    let mut buf = [0u8; 3 * N / 4];
    let buf = &mut buf[..eta * N / 4];
    let mut prf = Shake256::new();
    prf.absorb(seed);
    prf.absorb(&[nonce]);
    prf.finalize();
    prf.squeeze(buf);
    // public: eta is a parameter of the scheme
    if eta == 2 {
        for i in 0..N / 8 {
            let t =
                u32::from_le_bytes([buf[4 * i], buf[4 * i + 1], buf[4 * i + 2], buf[4 * i + 3]]);
            let d = (t & 0x5555_5555) + ((t >> 1) & 0x5555_5555);
            for j in 0..8 {
                let a = ((d >> (4 * j)) & 3) as i16;
                let b = ((d >> (4 * j + 2)) & 3) as i16;
                r[8 * i + j] = a - b;
            }
        }
    } else {
        for i in 0..N / 4 {
            let t = (buf[3 * i] as u32)
                | ((buf[3 * i + 1] as u32) << 8)
                | ((buf[3 * i + 2] as u32) << 16);
            let d = (t & 0x0024_9249) + ((t >> 1) & 0x0024_9249) + ((t >> 2) & 0x0024_9249);
            for j in 0..4 {
                let a = ((d >> (6 * j)) & 7) as i16;
                let b = ((d >> (6 * j + 3)) & 7) as i16;
                r[4 * i + j] = a - b;
            }
        }
    }
    nc_common::ct::memzero(buf);
}
