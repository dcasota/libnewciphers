//! Multiplication in GF(2)[X] / (X^n - 1) (`upstream/ref/gf2x.c`): Karatsuba down to a masked
//! schoolbook multiplication, then reduction modulo X^n - 1.
//!
//! Constant time: the schoolbook loop adds a shifted copy of `b` for every bit of `a` under a
//! mask (no branch on the bit); the recursion depends only on the public length.

use crate::params::Params;
use nc_common::ct::{value_barrier_u64, wipe};

const KARATSUBA_THRESHOLD: usize = 16;

/// `r[..2n] = a[..n] * b[..n]` (carry-less), one masked pass per bit of `a`.
fn schoolbook_mul(r: &mut [u64], a: &[u64], b: &[u64], n: usize) {
    r[..2 * n].fill(0);
    for i in 0..n {
        let ai = a[i];
        for bit in 0..64u32 {
            // all-ones if the bit is set; hidden from the optimizer so that it cannot turn the
            // masked additions into a branch on a secret bit
            let mask = value_barrier_u64(0u64.wrapping_sub((ai >> bit) & 1));
            // public: `bit` is a loop counter
            if bit == 0 {
                for j in 0..n {
                    r[i + j] ^= b[j] & mask;
                }
            } else {
                let inv = 64 - bit;
                for j in 0..n {
                    r[i + j] ^= (b[j] << bit) & mask;
                    r[i + j + 1] ^= (b[j] >> inv) & mask;
                }
            }
        }
    }
}

/// `r[..2n] = a[..n] * b[..n]`; `tmp` needs at least `16 n` words.
fn karatsuba_mul(r: &mut [u64], a: &[u64], b: &[u64], n: usize, tmp: &mut [u64]) {
    // public: n is a length
    if n <= KARATSUBA_THRESHOLD {
        schoolbook_mul(r, a, b, n);
        return;
    }
    let m = n >> 1;
    let n0 = m;
    let n1 = n - m;

    // successive chunks of tmp: z0, z2, zmid (2n words each), ta, tb (n words each);
    // the rest is the buffer of the child recursions
    let (cur, child) = tmp.split_at_mut(8 * n);
    let (z0, rest) = cur.split_at_mut(2 * n);
    let (z2, rest) = rest.split_at_mut(2 * n);
    let (zmid, rest) = rest.split_at_mut(2 * n);
    let (ta, tb) = rest.split_at_mut(n);

    // 1) low * low, 2) high * high
    karatsuba_mul(z0, &a[..n0], &b[..n0], n0, child);
    karatsuba_mul(z2, &a[m..], &b[m..], n1, child);

    // 3) (a0 + a1) * (b0 + b1)
    for i in 0..n1 {
        let loa = if i < n0 { a[i] } else { 0 };
        let lob = if i < n0 { b[i] } else { 0 };
        ta[i] = loa ^ a[m + i];
        tb[i] = lob ^ b[m + i];
    }
    karatsuba_mul(zmid, ta, tb, n1, child);

    // 4) assemble into r
    r[..2 * n].fill(0);
    for i in 0..2 * n0 {
        r[i] ^= z0[i];
    }
    for i in 0..2 * n1 {
        r[2 * m + i] ^= z2[i];
    }
    for i in 0..2 * n1 {
        let z0i = if i < 2 * n0 { z0[i] } else { 0 };
        let mid = zmid[i] ^ z0i ^ z2[i];
        r[m + i] ^= mid;
    }
}

/// Reduces a product of 2 * VEC_N_SIZE_64 words modulo X^n - 1.
fn reduce(p: &Params, o: &mut [u64], a: &[u64]) {
    let n64 = p.vec_n_64();
    let sh = (p.n & 0x3f) as u32;
    for i in 0..n64 {
        let r = a[i + n64 - 1] >> sh;
        let carry = a[i + n64] << (64 - sh);
        o[i] = a[i] ^ r ^ carry;
    }
    o[n64 - 1] &= p.last_word_mask();
}

/// `o = a1 * a2 mod (X^n - 1)`; all three are vectors of VEC_N_SIZE_64 words. The masks of the
/// schoolbook multiplication are driven by the bits of `a1`.
pub(crate) fn vect_mul(p: &Params, o: &mut [u64], a1: &[u64], a2: &[u64]) {
    let n64 = p.vec_n_64();
    let mut unreduced = vec![0u64; 2 * n64];
    let mut tmp = vec![0u64; 16 * n64];
    karatsuba_mul(&mut unreduced, &a1[..n64], &a2[..n64], n64, &mut tmp);
    reduce(p, o, &unreduced);
    wipe(&mut unreduced);
    wipe(&mut tmp);
}
