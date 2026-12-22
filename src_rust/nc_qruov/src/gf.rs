//! Arithmetic in `F_q` and in the quotient ring `F_q[x]/(x^L - fc*x^fe - fc0)`, plus the
//! constant-time mask helpers (`gf.h`, `fql.h`, `ref/fastop.h` of the C library).

use crate::params::Params;
use std::hint::black_box;

/// Constant-time reduction mod `q` (Barrett with one masked correction; no division).
#[inline(always)]
pub(crate) fn reduce32<P: Params>(x: u32) -> u32 {
    let barrett_m: u64 = (1u64 << 32) / P::Q as u64;
    let t = ((x as u64 * barrett_m) >> 32) as u32;
    let mut r = x.wrapping_sub(t.wrapping_mul(P::Q)); // in [0, 2q)
    r = r.wrapping_sub(P::Q);
    r = r.wrapping_add(P::Q & 0u32.wrapping_sub(r >> 31)); // add q back if negative
    r
}

#[inline(always)]
pub(crate) fn reduce<P: Params>(x: u32) -> u8 {
    reduce32::<P>(x) as u8
}

#[inline(always)]
pub(crate) fn add<P: Params>(a: u8, b: u8) -> u8 {
    reduce::<P>(a as u32 + b as u32)
}

#[inline(always)]
pub(crate) fn sub<P: Params>(a: u8, b: u8) -> u8 {
    reduce::<P>(a as u32 + P::Q - b as u32)
}

#[inline(always)]
pub(crate) fn mul<P: Params>(a: u8, b: u8) -> u8 {
    reduce::<P>(a as u32 * b as u32)
}

/// Constant-time inversion `a^(q-2)` (0 maps to 0); fixed chain over the public exponent.
#[inline]
pub(crate) fn inv<P: Params>(a: u8) -> u8 {
    let mut r = 1u32;
    let mut b = a as u32;
    let mut e = P::Q - 2;
    while e != 0 {
        // public exponent
        let rb = reduce32::<P>(r * b);
        let m = 0u32.wrapping_sub(e & 1);
        r = (rb & m) | (r & !m);
        b = reduce32::<P>(b * b);
        e >>= 1;
    }
    r as u8
}

/// Hides from the optimizer that a mask is 0 or all ones (best effort).
#[inline(always)]
pub(crate) fn ct_barrier(x: u32) -> u32 {
    black_box(x)
}

/// `x != 0 ? !0 : 0`.
#[inline(always)]
pub(crate) fn ct_nonzero_mask(x: u32) -> u32 {
    ct_barrier(0u32.wrapping_sub((x | 0u32.wrapping_sub(x)) >> 31))
}

/// `a == b ? !0 : 0` for `a, b < 2^31`.
#[inline(always)]
pub(crate) fn ct_eq_mask(a: u32, b: u32) -> u32 {
    !ct_nonzero_mask(a ^ b)
}

/// `a < b ? !0 : 0` for `a, b < 2^31`.
#[inline(always)]
pub(crate) fn ct_lt_mask(a: u32, b: u32) -> u32 {
    ct_barrier(0u32.wrapping_sub(a.wrapping_sub(b) >> 31))
}

/// `mask ? a : b`.
#[inline(always)]
pub(crate) fn ct_sel8(mask: u32, a: u32, b: u32) -> u8 {
    ((a & mask) | (b & !mask)) as u8
}

/// Dot product of two `F_q` vectors.
#[inline]
pub(crate) fn dotprod<P: Params>(a: &[u8], b: &[u8]) -> u8 {
    let mut sum = 0u32;
    for (x, y) in a.iter().zip(b.iter()) {
        sum = sum.wrapping_add(*x as u32 * *y as u32);
    }
    reduce::<P>(sum)
}

// ---- ring elements: L coefficients, one per byte ------------------------------------------

#[inline]
pub(crate) fn fql_add<P: Params>(z: &mut [u8], x: &[u8], y: &[u8]) {
    for i in 0..P::L {
        z[i] = add::<P>(x[i], y[i]);
    }
}

#[inline]
pub(crate) fn fql_sub<P: Params>(z: &mut [u8], x: &[u8], y: &[u8]) {
    for i in 0..P::L {
        z[i] = sub::<P>(x[i], y[i]);
    }
}

/// `z = sum_i a_i * b_i` over the ring, for `len` ring elements.
#[inline]
pub(crate) fn fql_dot<P: Params>(z: &mut [u8], a: &[u8], b: &[u8], len: usize) {
    let l = P::L;
    let mut acc = [0u32; 20];
    let a = &a[..len * l];
    let b = &b[..len * l];
    for (ai, bi) in a.chunks_exact(l).zip(b.chunks_exact(l)) {
        for j in 0..l {
            let aij = ai[j] as u32;
            for k in 0..l {
                acc[j + k] = acc[j + k].wrapping_add(aij * bi[k] as u32);
            }
        }
    }
    let mut t = 2 * l - 2;
    while t >= l {
        let at = acc[t];
        acc[t - l] = acc[t - l].wrapping_add(P::FC0.wrapping_mul(at));
        acc[t - l + P::FE] = acc[t - l + P::FE].wrapping_add(P::FC.wrapping_mul(at));
        t -= 1;
    }
    for i in 0..l {
        z[i] = reduce::<P>(acc[i]);
    }
}

/// `dst = A * x` for a `rows x cols` ring matrix and a vector of `cols` ring elements.
#[inline]
pub(crate) fn fql_mat_vec<P: Params>(dst: &mut [u8], a: &[u8], x: &[u8], rows: usize, cols: usize) {
    let l = P::L;
    for i in 0..rows {
        fql_dot::<P>(
            &mut dst[i * l..(i + 1) * l],
            &a[i * cols * l..(i + 1) * cols * l],
            x,
            cols,
        );
    }
}
