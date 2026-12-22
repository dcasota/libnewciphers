//! GF(16) = GF(2)\[x\]/(x^4 + x + 1) arithmetic and small dense matrices over it.
//!
//! One field element per byte. Everything is branch-free and table-free: a multiplier is turned
//! into bit masks, never into an index, so both operands of every product may be secret.

use nc_common::ct::memzero;
use std::hint::black_box;

/// All ones if bit `i` of `b` is set (through a value barrier).
#[inline(always)]
fn bit_mask(b: u8, i: u32) -> u64 {
    black_box(((b >> i) & 1) as u64).wrapping_neg()
}

/// Multiplies the eight field elements held in the bytes of `a` by `x`.
#[inline(always)]
fn mul_x(a: u64) -> u64 {
    const MSB: u64 = 0x0808_0808_0808_0808;
    let hi = a & MSB;
    ((a ^ hi) << 1) ^ ((hi >> 3).wrapping_mul(3))
}

/// Multiplies the eight field elements held in the bytes of `a` by the scalar whose bit masks
/// are `m`.
#[inline(always)]
fn mul_word(a: u64, m: &[u64; 4]) -> u64 {
    let a1 = mul_x(a);
    let a2 = mul_x(a1);
    let a3 = mul_x(a2);
    (a & m[0]) ^ (a1 & m[1]) ^ (a2 & m[2]) ^ (a3 & m[3])
}

#[inline(always)]
fn masks(b: u8) -> [u64; 4] {
    [
        bit_mask(b, 0),
        bit_mask(b, 1),
        bit_mask(b, 2),
        bit_mask(b, 3),
    ]
}

/// Product of two field elements, constant time in both.
#[inline]
pub(crate) fn mul(a: u8, b: u8) -> u8 {
    (mul_word((a & 0xf) as u64, &masks(b)) & 0xf) as u8
}

/// Inverse as `a^14` (0 maps to 0), constant time.
#[inline]
pub(crate) fn inv(a: u8) -> u8 {
    let a2 = mul(a, a);
    let a4 = mul(a2, a2);
    let a8 = mul(a4, a4);
    mul(mul(a2, a4), a8)
}

/// All ones (`0xFF`) if the element is zero, `0` otherwise, without branching.
#[inline]
pub(crate) fn zero_mask(a: u8) -> u8 {
    let nz = (a | (a >> 1) | (a >> 2) | (a >> 3)) & 1;
    black_box(nz).wrapping_sub(1)
}

/// `acc += s * src` on vectors of field elements.
#[inline]
pub(crate) fn row_madd(acc: &mut [u8], src: &[u8], s: u8) {
    debug_assert_eq!(acc.len(), src.len());
    let m = masks(s);
    let mut ci = acc.chunks_exact_mut(8);
    let mut si = src.chunks_exact(8);
    for (c, x) in ci.by_ref().zip(si.by_ref()) {
        let w = mul_word(u64::from_le_bytes(x.try_into().unwrap()), &m);
        let r = u64::from_le_bytes((&*c).try_into().unwrap()) ^ w;
        c.copy_from_slice(&r.to_le_bytes());
    }
    let cr = ci.into_remainder();
    let sr = si.remainder();
    if !cr.is_empty() {
        let mut buf = [0u8; 8];
        buf[..sr.len()].copy_from_slice(sr);
        let w = mul_word(u64::from_le_bytes(buf), &m).to_le_bytes();
        for (c, x) in cr.iter_mut().zip(w.iter()) {
            *c ^= *x;
        }
    }
}

/// `v *= s`.
#[inline]
pub(crate) fn row_scale(v: &mut [u8], s: u8) {
    let m = masks(s);
    for c in v.chunks_mut(8) {
        let mut buf = [0u8; 8];
        buf[..c.len()].copy_from_slice(c);
        let w = mul_word(u64::from_le_bytes(buf), &m).to_le_bytes();
        c.copy_from_slice(&w[..c.len()]);
    }
}

/// A dense matrix over GF(16), row-major, one element per byte. Wiped on drop.
pub(crate) struct Mat {
    pub rows: usize,
    pub cols: usize,
    pub d: Vec<u8>,
}

impl Drop for Mat {
    fn drop(&mut self) {
        memzero(&mut self.d);
    }
}

impl Mat {
    pub fn zero(rows: usize, cols: usize) -> Mat {
        Mat {
            rows,
            cols,
            d: vec![0u8; rows * cols],
        }
    }

    #[inline(always)]
    pub fn row(&self, i: usize) -> &[u8] {
        &self.d[i * self.cols..(i + 1) * self.cols]
    }

    #[inline(always)]
    pub fn row_mut(&mut self, i: usize) -> &mut [u8] {
        &mut self.d[i * self.cols..(i + 1) * self.cols]
    }

    #[inline(always)]
    pub fn get(&self, i: usize, j: usize) -> u8 {
        self.d[i * self.cols + j]
    }

    /// `self * b`.
    pub fn mul(&self, b: &Mat) -> Mat {
        assert_eq!(self.cols, b.rows);
        let mut out = Mat::zero(self.rows, b.cols);
        for i in 0..self.rows {
            let a_row = &self.d[i * self.cols..(i + 1) * self.cols];
            let o_row = &mut out.d[i * b.cols..(i + 1) * b.cols];
            for (x, &s) in a_row.iter().enumerate() {
                row_madd(o_row, b.row(x), s);
            }
        }
        out
    }

    /// `self^t * b`.
    pub fn tr_mul(&self, b: &Mat) -> Mat {
        assert_eq!(self.rows, b.rows);
        let mut out = Mat::zero(self.cols, b.cols);
        for x in 0..self.rows {
            let b_row = b.row(x);
            for s in 0..self.cols {
                row_madd(
                    &mut out.d[s * b.cols..(s + 1) * b.cols],
                    b_row,
                    self.d[x * self.cols + s],
                );
            }
        }
        out
    }

    pub fn transpose(&self) -> Mat {
        let mut out = Mat::zero(self.cols, self.rows);
        for i in 0..self.rows {
            for j in 0..self.cols {
                out.d[j * self.rows + i] = self.d[i * self.cols + j];
            }
        }
        out
    }

    pub fn add_assign(&mut self, b: &Mat) {
        assert_eq!((self.rows, self.cols), (b.rows, b.cols));
        for (x, y) in self.d.iter_mut().zip(b.d.iter()) {
            *x ^= *y;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow_mul(a: u8, b: u8) -> u8 {
        let mut r = 0u16;
        for i in 0..4 {
            if (b >> i) & 1 == 1 {
                r ^= (a as u16) << i;
            }
        }
        for i in (4..=6).rev() {
            if (r >> i) & 1 == 1 {
                r ^= 0x13 << (i - 4);
            }
        }
        r as u8
    }

    #[test]
    fn field() {
        for a in 0..16u8 {
            for b in 0..16u8 {
                assert_eq!(mul(a, b), slow_mul(a, b));
            }
            assert_eq!(zero_mask(a), if a == 0 { 0xff } else { 0 });
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1);
            }
        }
        assert_eq!(inv(0), 0);
        let src: Vec<u8> = (0..13u8).map(|i| (i * 7 + 3) & 0xf).collect();
        for s in 0..16u8 {
            let mut acc = vec![0u8; 13];
            row_madd(&mut acc, &src, s);
            let mut sc = src.clone();
            row_scale(&mut sc, s);
            for i in 0..13 {
                assert_eq!(acc[i], slow_mul(src[i], s));
                assert_eq!(sc[i], acc[i]);
            }
        }
    }
}
