//! GF(16) and GF(256) arithmetic on packed vectors (`gf16.h`, `blas_u32.h`, `blas_comm.h` of
//! the C library). Everything is branch-free and table-free: multipliers are turned into bit
//! masks, never into indices.
//!
//! * GF(16) = GF(2)\[x\]/(x^4 + x + 1), two elements per byte (element `i` in the low nibble of
//!   byte `i/2` when `i` is even, in the high nibble otherwise).
//! * GF(256) = GF(2)\[x\]/(x^8 + x^4 + x^3 + x + 1), one element per byte.

use std::hint::black_box;

/// All ones if bit `i` of `b` is set, zero otherwise (through a value barrier).
#[inline(always)]
fn bit_mask(b: u8, i: u32) -> u64 {
    black_box(((b >> i) & 1) as u64).wrapping_neg()
}

/// A finite field together with its packed-vector layout.
pub trait Field: 'static {
    /// `true` for GF(16).
    const GF16: bool;
    /// Field size as printed in the algorithm name.
    const SIZE: usize;
    /// Number of multiplier bits.
    const BITS: u32;

    /// Bytes of a packed vector of `n` elements.
    fn vec_bytes(n: usize) -> usize;
    /// Element `i` of a packed vector.
    fn get(v: &[u8], i: usize) -> u8;
    /// Sets element `i` of a packed vector.
    fn set(v: &mut [u8], i: usize, x: u8);
    /// Multiplies every element of the word `a` by the multiplier described by `masks`.
    fn mul_word(a: u64, masks: &[u64; 8]) -> u64;
    /// Field multiplication of two elements.
    fn mul(a: u8, b: u8) -> u8;
    /// Field inverse (0 maps to 0).
    fn inv(a: u8) -> u8;

    /// `1` if `a != 0`, else `0`, without branching.
    #[inline]
    fn is_nonzero(a: u8) -> u8 {
        (((0u32).wrapping_sub(a as u32)) >> 31) as u8
    }

    /// Bit masks of the multiplier `b`.
    #[inline(always)]
    fn masks(b: u8) -> [u64; 8] {
        let mut m = [0u64; 8];
        for i in 0..Self::BITS {
            m[i as usize] = bit_mask(b, i);
        }
        m
    }

    /// `acc += a * b` on packed vectors (`b` may be secret). Lengths must agree.
    #[inline]
    fn madd(acc: &mut [u8], a: &[u8], b: u8) {
        debug_assert_eq!(acc.len(), a.len());
        let masks = Self::masks(b);
        let mut ci = acc.chunks_exact_mut(8);
        let mut ai = a.chunks_exact(8);
        for (c, x) in ci.by_ref().zip(ai.by_ref()) {
            let w = u64::from_le_bytes(x.try_into().unwrap());
            let r = u64::from_le_bytes((&*c).try_into().unwrap()) ^ Self::mul_word(w, &masks);
            c.copy_from_slice(&r.to_le_bytes());
        }
        let cr = ci.into_remainder();
        let ar = ai.remainder();
        if !cr.is_empty() {
            let mut buf = [0u8; 8];
            buf[..ar.len()].copy_from_slice(ar);
            let r = Self::mul_word(u64::from_le_bytes(buf), &masks).to_le_bytes();
            for (c, x) in cr.iter_mut().zip(r.iter()) {
                *c ^= *x;
            }
        }
    }

    /// `v *= b` on a packed vector.
    #[inline]
    fn mul_scalar(v: &mut [u8], b: u8) {
        let masks = Self::masks(b);
        for c in v.chunks_mut(8) {
            let mut buf = [0u8; 8];
            buf[..c.len()].copy_from_slice(c);
            let r = Self::mul_word(u64::from_le_bytes(buf), &masks).to_le_bytes();
            c.copy_from_slice(&r[..c.len()]);
        }
    }
}

/// `acc ^= a`.
#[inline]
pub fn vec_add(acc: &mut [u8], a: &[u8]) {
    for (c, x) in acc.iter_mut().zip(a.iter()) {
        *c ^= *x;
    }
}

/// `acc ^= a` if `cond == 1` (constant time; `cond` must be 0 or 1).
#[inline]
pub fn vec_conditional_add(acc: &mut [u8], cond: u8, a: &[u8]) {
    let mask = black_box(cond & 1).wrapping_neg();
    for (c, x) in acc.iter_mut().zip(a.iter()) {
        *c ^= *x & mask;
    }
}

/// GF(16).
pub struct Gf16;

impl Field for Gf16 {
    const GF16: bool = true;
    const SIZE: usize = 16;
    const BITS: u32 = 4;

    #[inline]
    fn vec_bytes(n: usize) -> usize {
        n.div_ceil(2)
    }
    #[inline]
    fn get(v: &[u8], i: usize) -> u8 {
        (v[i >> 1] >> ((i & 1) * 4)) & 0xf
    }
    #[inline]
    fn set(v: &mut [u8], i: usize, x: u8) {
        let sh = (i & 1) * 4;
        v[i >> 1] = (v[i >> 1] & !(0xf << sh)) | ((x & 0xf) << sh);
    }
    #[inline(always)]
    fn mul_word(a: u64, bm: &[u64; 8]) -> u64 {
        const MSB: u64 = 0x8888_8888_8888_8888;
        let mut a = a;
        let mut r = a & bm[0];
        for m in &bm[1..4] {
            let a_msb = a & MSB;
            a ^= a_msb;
            a = (a << 1) ^ ((a_msb >> 3).wrapping_mul(3));
            r ^= a & m;
        }
        r
    }
    #[inline]
    fn mul(a: u8, b: u8) -> u8 {
        (Self::mul_word((a & 0xf) as u64, &Self::masks(b)) & 0xf) as u8
    }
    #[inline]
    fn inv(a: u8) -> u8 {
        // a^14
        let a2 = Self::mul(a, a);
        let a4 = Self::mul(a2, a2);
        let a8 = Self::mul(a4, a4);
        let a6 = Self::mul(a4, a2);
        Self::mul(a8, a6)
    }
}

/// GF(256) with the AES polynomial.
pub struct Gf256;

impl Field for Gf256 {
    const GF16: bool = false;
    const SIZE: usize = 256;
    const BITS: u32 = 8;

    #[inline]
    fn vec_bytes(n: usize) -> usize {
        n
    }
    #[inline]
    fn get(v: &[u8], i: usize) -> u8 {
        v[i]
    }
    #[inline]
    fn set(v: &mut [u8], i: usize, x: u8) {
        v[i] = x;
    }
    #[inline(always)]
    fn mul_word(a: u64, bm: &[u64; 8]) -> u64 {
        const MSB: u64 = 0x8080_8080_8080_8080;
        let mut a = a;
        let mut r = a & bm[0];
        for m in &bm[1..8] {
            let a_msb = a & MSB;
            a ^= a_msb;
            a = (a << 1) ^ ((a_msb >> 7).wrapping_mul(0x1b));
            r ^= a & m;
        }
        r
    }
    #[inline]
    fn mul(a: u8, b: u8) -> u8 {
        (Self::mul_word(a as u64, &Self::masks(b)) & 0xff) as u8
    }
    #[inline]
    fn inv(a: u8) -> u8 {
        // a^254 by an addition chain (constant time, no table)
        let a2 = Self::mul(a, a);
        let a4 = Self::mul(a2, a2);
        let a8 = Self::mul(a4, a4);
        let a4_2 = Self::mul(a4, a2);
        let a8_4_2 = Self::mul(a4_2, a8);
        let mut a64 = Self::mul(a8_4_2, a8_4_2);
        a64 = Self::mul(a64, a64);
        a64 = Self::mul(a64, a64);
        let a64_2 = Self::mul(a64, a8_4_2);
        let a128 = Self::mul(a64_2, a64_2);
        Self::mul(a2, a128)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow_mul(mut a: u16, mut b: u16, poly: u16, bits: u32) -> u8 {
        let mut r = 0u16;
        while b != 0 {
            if b & 1 == 1 {
                r ^= a;
            }
            a <<= 1;
            if a >> bits != 0 {
                a ^= poly;
            }
            b >>= 1;
        }
        r as u8
    }

    #[test]
    fn gf16_field() {
        for a in 0..16u8 {
            for b in 0..16u8 {
                assert_eq!(Gf16::mul(a, b), slow_mul(a as u16, b as u16, 0x13, 4));
            }
            if a != 0 {
                assert_eq!(Gf16::mul(a, Gf16::inv(a)), 1);
            }
        }
        assert_eq!(Gf16::inv(0), 0);
    }

    #[test]
    fn gf256_field() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(Gf256::mul(a, b), slow_mul(a as u16, b as u16, 0x11b, 8));
            }
            if a != 0 {
                assert_eq!(Gf256::mul(a, Gf256::inv(a)), 1);
            }
        }
        assert_eq!(Gf256::inv(0), 0);
    }

    #[test]
    fn madd_matches_scalar() {
        let a: Vec<u8> = (0..45u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        for b in [0u8, 1, 2, 0x53, 0xff] {
            let mut acc = vec![0u8; 45];
            Gf256::madd(&mut acc, &a, b);
            for i in 0..45 {
                assert_eq!(acc[i], Gf256::mul(a[i], b));
            }
            let mut acc = vec![0u8; 45];
            Gf16::madd(&mut acc, &a, b & 0xf);
            for i in 0..90 {
                assert_eq!(Gf16::get(&acc, i), Gf16::mul(Gf16::get(&a, i), b & 0xf));
            }
        }
    }
}
