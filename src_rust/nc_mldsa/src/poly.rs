//! Polynomial arithmetic in `Z_q[X]/(X^256 + 1)`, `q = 8380417`: reduction, NTT, rounding,
//! norm checks, bit packing and sampling.
//!
//! Functions that see secret coefficients are branch-free and division-free. The exceptions
//! are the samplers whose rejection pattern is public by design (see the comments there).

use nc_common::ct::wipe;
use nc_common::keccak::{Shake128, Shake256};

pub(crate) const N: usize = 256;
pub(crate) const Q: i32 = 8380417;
pub(crate) const D: u32 = 13;
const QINV: i32 = 58728449; // q^-1 mod 2^32

pub(crate) type Poly = [i32; N];
pub(crate) const ZERO: Poly = [0i32; N];

/// `zetas[i] = 2^32 * 1753^bitrev8(i) mod q`, centered (the table of `zetas.inc`), computed at
/// compile time. Entry 0 is unused.
const ZETAS: [i32; N] = {
    // pw[e] = 2^32 * 1753^e mod q
    let mut pw = [0i64; N];
    pw[0] = 4193792; // 2^32 mod q
    let mut e = 1;
    while e < N {
        pw[e] = (pw[e - 1] * 1753) % (Q as i64);
        e += 1;
    }
    let mut z = [0i32; N];
    let mut i = 1;
    while i < N {
        let br = (i as u8).reverse_bits() as usize;
        let v = pw[br];
        z[i] = if v > (Q as i64 - 1) / 2 {
            v - Q as i64
        } else {
            v
        } as i32;
        i += 1;
    }
    z
};

/// Montgomery reduction: `a * 2^-32 mod q` in `(-q, q)` for `|a| <= 2^31 * q`.
#[inline(always)]
pub(crate) fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - (t as i64) * (Q as i64)) >> 32) as i32
}

/// Reduces to a representative in about `[-6283009, 6283008]`.
#[inline(always)]
fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

pub(crate) fn poly_reduce(a: &mut Poly) {
    for c in a.iter_mut() {
        *c = reduce32(*c);
    }
}

/// Adds `q` to negative coefficients (branch-free).
pub(crate) fn poly_caddq(a: &mut Poly) {
    for c in a.iter_mut() {
        *c += (*c >> 31) & Q;
    }
}

pub(crate) fn poly_add(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b.iter()) {
        *x += *y;
    }
}

pub(crate) fn poly_sub(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b.iter()) {
        *x -= *y;
    }
}

pub(crate) fn poly_shiftl(a: &mut Poly) {
    for c in a.iter_mut() {
        *c <<= D;
    }
}

/// Forward NTT, in place; no reduction afterwards (as in the reference code).
pub(crate) fn poly_ntt(a: &mut Poly) {
    let mut k = 0;
    let mut len = 128;
    while len > 0 {
        let mut start = 0;
        while start < N {
            k += 1;
            let zeta = ZETAS[k] as i64;
            for j in start..start + len {
                let t = montgomery_reduce(zeta * a[j + len] as i64);
                a[j + len] = a[j] - t;
                a[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse NTT with a Montgomery factor `2^32`; inputs and outputs below `q` in absolute value.
pub(crate) fn poly_invntt_tomont(a: &mut Poly) {
    const F: i64 = 41978; // mont^2 / 256
    let mut k = N;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            k -= 1;
            let zeta = -(ZETAS[k] as i64);
            for j in start..start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = t - a[j + len];
                a[j + len] = montgomery_reduce(zeta * a[j + len] as i64);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in a.iter_mut() {
        *c = montgomery_reduce(F * *c as i64);
    }
}

/// `c = a * b * 2^-32` coefficient-wise (NTT domain).
pub(crate) fn poly_pointwise(c: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..N {
        c[i] = montgomery_reduce(a[i] as i64 * b[i] as i64);
    }
}

/// `w = sum_j row[j] * v[j] * 2^-32` (NTT domain), not reduced.
pub(crate) fn pointwise_acc(w: &mut Poly, row: &[Poly], v: &[Poly]) {
    *w = ZERO;
    for (a, b) in row.iter().zip(v.iter()) {
        for i in 0..N {
            w[i] += montgomery_reduce(a[i] as i64 * b[i] as i64);
        }
    }
}

/// Power2Round on a coefficient in `[0, q)`: `a = a1 * 2^D + a0`, `-2^(D-1) < a0 <= 2^(D-1)`.
pub(crate) fn poly_power2round(a1: &mut Poly, a0: &mut Poly, a: &Poly) {
    for i in 0..N {
        a1[i] = (a[i] + (1 << (D - 1)) - 1) >> D;
        a0[i] = a[i] - (a1[i] << D);
    }
}

/// Decompose (FIPS 204 Algorithm 36) of a coefficient in `[0, q)`, division-free.
/// `gamma2` is a public parameter. Returns `(a1, a0)`.
#[inline(always)]
pub(crate) fn decompose(a: i32, gamma2: i32) -> (i32, i32) {
    let mut a1 = (a + 127) >> 7;
    // public: gamma2 is a parameter of the scheme
    if gamma2 == (Q - 1) / 32 {
        a1 = (a1 * 1025 + (1 << 21)) >> 22;
        a1 &= 15;
    } else {
        a1 = (a1 * 11275 + (1 << 23)) >> 24;
        a1 ^= ((43 - a1) >> 31) & a1;
    }
    let mut a0 = a - a1 * 2 * gamma2;
    a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
    (a1, a0)
}

/// UseHint (Algorithm 40). Only used in verification, on public data.
pub(crate) fn use_hint(a: i32, hint: i32, gamma2: i32) -> i32 {
    let (a1, a0) = decompose(a, gamma2);
    if hint == 0 {
        return a1;
    }
    if gamma2 == (Q - 1) / 32 {
        if a0 > 0 {
            (a1 + 1) & 15
        } else {
            (a1 - 1) & 15
        }
    } else if a0 > 0 {
        if a1 == 43 {
            0
        } else {
            a1 + 1
        }
    } else if a1 == 0 {
        43
    } else {
        a1 - 1
    }
}

/// Returns 1 if some coefficient has absolute value `>= bound`, else 0. The whole polynomial is
/// scanned without an early exit; only the returned bit is meant to be declassified.
pub(crate) fn poly_chknorm(a: &Poly, bound: i32) -> u32 {
    let mut acc = 0i32;
    for &c in a.iter() {
        // absolute value without branching (c is a centered representative)
        let t = c >> 31;
        let t = c - (t & (2 * c));
        acc |= (bound - 1 - t) >> 31;
    }
    (acc as u32) & 1
}

/// Packs `N` values of `bits` bits each (little-endian bit order).
pub(crate) fn pack_bits(out: &mut [u8], a: &Poly, bits: u32, map: impl Fn(i32) -> u32) {
    let mut acc: u64 = 0;
    let mut have = 0;
    let mut pos = 0;
    for &c in a.iter() {
        acc |= ((map(c) as u64) & ((1u64 << bits) - 1)) << have;
        have += bits;
        while have >= 8 {
            out[pos] = acc as u8;
            pos += 1;
            acc >>= 8;
            have -= 8;
        }
    }
    debug_assert_eq!(pos, out.len());
}

/// Inverse of [`pack_bits`].
pub(crate) fn unpack_bits(a: &mut Poly, inp: &[u8], bits: u32, map: impl Fn(u32) -> i32) {
    let mut acc: u64 = 0;
    let mut have = 0;
    let mut pos = 0;
    for c in a.iter_mut() {
        while have < bits {
            acc |= (inp[pos] as u64) << have;
            pos += 1;
            have += 8;
        }
        *c = map((acc & ((1u64 << bits) - 1)) as u32);
        acc >>= bits;
        have -= bits;
    }
}

/// RejNTTPoly (Algorithm 30): uniform polynomial from `SHAKE128(rho || nonce)`. `rho` is public.
pub(crate) fn poly_uniform(a: &mut Poly, rho: &[u8], nonce: u16) {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&nonce.to_le_bytes());
    xof.finalize();
    let mut buf = [0u8; 168];
    let mut ctr = 0;
    while ctr < N {
        xof.squeeze(&mut buf);
        for ch in buf.chunks_exact(3) {
            let t = (ch[0] as i32) | ((ch[1] as i32) << 8) | (((ch[2] & 0x7F) as i32) << 16);
            // public: rejection sampling of the public matrix A
            if t < Q && ctr < N {
                a[ctr] = t;
                ctr += 1;
            }
        }
    }
}

/// RejBoundedPoly (Algorithm 31): coefficients in `[-eta, eta]` from `SHAKE256(seed || nonce)`.
pub(crate) fn poly_uniform_eta(a: &mut Poly, seed: &[u8], nonce: u16, eta: u32) {
    let mut xof = Shake256::new();
    xof.absorb(seed);
    xof.absorb(&nonce.to_le_bytes());
    xof.finalize();
    let mut buf = [0u8; 136];
    let mut ctr = 0;
    while ctr < N {
        xof.squeeze(&mut buf);
        for &b in buf.iter() {
            for t in [(b & 15) as i32, (b >> 4) as i32] {
                // public: which nibbles of the stream are rejected (not the accepted values);
                // this is the `t_valid` declassification of the C code
                let valid = if eta == 2 { t < 15 } else { t < 9 };
                if valid && ctr < N {
                    a[ctr] = if eta == 2 {
                        let t = t - ((205 * t) >> 10) * 5; // t mod 5 without division
                        2 - t
                    } else {
                        4 - t
                    };
                    ctr += 1;
                }
            }
        }
    }
    nc_common::ct::memzero(&mut buf);
}

/// One polynomial of ExpandMask (Algorithm 34): coefficients in `(-gamma1, gamma1]`.
pub(crate) fn poly_uniform_gamma1(a: &mut Poly, seed: &[u8], nonce: u16, gamma1_bits: u32) {
    let mut buf = [0u8; 640];
    let buf = &mut buf[..(N * (gamma1_bits as usize + 1)) / 8];
    let mut xof = Shake256::new();
    xof.absorb(seed);
    xof.absorb(&nonce.to_le_bytes());
    xof.finalize();
    xof.squeeze(buf);
    let gamma1 = 1i32 << gamma1_bits;
    unpack_bits(a, buf, gamma1_bits + 1, |v| gamma1 - v as i32);
    nc_common::ct::memzero(buf);
}

/// SampleInBall (Algorithm 29): `tau` coefficients +-1 from the public challenge hash.
pub(crate) fn poly_challenge(c: &mut Poly, seed: &[u8], tau: usize) {
    let mut xof = Shake256::new();
    xof.absorb(seed);
    xof.finalize();
    let mut buf = [0u8; 136];
    xof.squeeze(&mut buf);
    let mut signs = u64::from_le_bytes(buf[..8].try_into().unwrap());
    let mut pos = 8;
    *c = ZERO;
    for i in N - tau..N {
        let b = loop {
            if pos >= buf.len() {
                xof.squeeze(&mut buf);
                pos = 0;
            }
            let b = buf[pos] as usize;
            pos += 1;
            // public: the challenge is derived from the public c~
            if b <= i {
                break b;
            }
        };
        c[i] = c[b];
        c[b] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
}

/// Wipes a vector of polynomials.
pub(crate) fn wipe_vec(v: &mut [Poly]) {
    for p in v.iter_mut() {
        wipe(p);
    }
}
