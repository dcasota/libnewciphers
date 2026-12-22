//! Finite fields GF(p) and GF(p^2) = GF(p)[i]/(i^2 + 1) (C: `src/gf/ref`: `fp.h`, `fp2.h`, `lvlx/fp.c`,
//! `lvlx/fp2.c` and the modarith-generated `fp_<variant>_64.inc`).
//!
//! The internal representation is the one of the C code: Montgomery form, `FP_NLIMBS` unsaturated limbs
//! of `FP_RADIX` bits, values kept below 2p. The precomputed tables of `params` can therefore be loaded
//! verbatim (`Fp::from_words`, `Fp2::from_words`). The modarith routines are written once, generically
//! over the limb count; only the constants and the addition chain for x^((p-3)/4) are level-specific
//! (`fp_level`, generated from the `.inc` files).
//!
//! Constant-time structure as in C: no secret-dependent branches or indices. `fp2_pow_vartime` is
//! variable-time in the (public) exponent, like the C function.

use super::super::fp_level;
use super::params::*;

const N: usize = FP_NLIMBS;
const _: () = assert!(NWORDS_FIELD == FP_NLIMBS && FP_NBYTES == FP_ENCODED_BYTES);

/// The modarith-generated core (C: static functions of `fp_<variant>_64.inc`).
pub(crate) mod modarith {
    use super::super::super::fp_level::{NRES_C, P_TOP};
    use super::super::params::{FP_NLIMBS, FP_RADIX};

    const N: usize = FP_NLIMBS;
    const RADIX: u32 = FP_RADIX as u32;
    const MASK: u64 = (1u64 << RADIX) - 1;
    pub(crate) type L = [u64; N];

    // propagate carries
    #[inline(always)]
    pub(crate) fn prop(n: &mut L) -> u64 {
        let mut carry = n[0] as i64;
        carry >>= RADIX;
        n[0] &= MASK;
        for limb in n.iter_mut().take(N - 1).skip(1) {
            carry = carry.wrapping_add(*limb as i64);
            *limb = (carry as u64) & MASK;
            carry >>= RADIX;
        }
        n[N - 1] = n[N - 1].wrapping_add(carry as u64);
        0u64.wrapping_sub((n[N - 1] >> 1) >> 62)
    }

    // propagate carries and add p if negative, propagate carries again
    #[inline(always)]
    pub(crate) fn flatten(n: &mut L) -> i32 {
        let carry = prop(n);
        n[0] = n[0].wrapping_sub(1 & carry);
        n[N - 1] = n[N - 1].wrapping_add(P_TOP & carry);
        prop(n);
        (carry & 1) as i32
    }

    // Montgomery final subtract
    #[inline(always)]
    pub(crate) fn modfsb(n: &mut L) -> i32 {
        n[0] = n[0].wrapping_add(1);
        n[N - 1] = n[N - 1].wrapping_sub(P_TOP);
        flatten(n)
    }

    // Modular addition - reduce less than 2p
    #[inline(always)]
    pub(crate) fn modadd(a: &L, b: &L) -> L {
        let mut n = [0u64; N];
        for i in 0..N {
            n[i] = a[i].wrapping_add(b[i]);
        }
        n[0] = n[0].wrapping_add(2);
        n[N - 1] = n[N - 1].wrapping_sub(2 * P_TOP);
        let carry = prop(&mut n);
        n[0] = n[0].wrapping_sub(2 & carry);
        n[N - 1] = n[N - 1].wrapping_add((2 * P_TOP) & carry);
        prop(&mut n);
        n
    }

    // Modular subtraction - reduce less than 2p
    #[inline(always)]
    pub(crate) fn modsub(a: &L, b: &L) -> L {
        let mut n = [0u64; N];
        for i in 0..N {
            n[i] = a[i].wrapping_sub(b[i]);
        }
        let carry = prop(&mut n);
        n[0] = n[0].wrapping_sub(2 & carry);
        n[N - 1] = n[N - 1].wrapping_add((2 * P_TOP) & carry);
        prop(&mut n);
        n
    }

    // Modular negation
    #[inline(always)]
    pub(crate) fn modneg(b: &L) -> L {
        let mut n = [0u64; N];
        for i in 0..N {
            n[i] = 0u64.wrapping_sub(b[i]);
        }
        let carry = prop(&mut n);
        n[0] = n[0].wrapping_sub(2 & carry);
        n[N - 1] = n[N - 1].wrapping_add((2 * P_TOP) & carry);
        prop(&mut n);
        n
    }

    // Modular multiplication, c=a*b mod 2p
    #[inline]
    pub(crate) fn modmul(a: &L, b: &L) -> L {
        let mut t: u128 = 0;
        let mut v = [0u64; N];
        let mut c = [0u64; N];
        for i in 0..N {
            for j in 0..=i {
                t = t.wrapping_add((a[j] as u128).wrapping_mul(b[i - j] as u128));
            }
            if i == N - 1 {
                t = t.wrapping_add((v[0] as u128).wrapping_mul(P_TOP as u128));
            }
            v[i] = (t as u64) & MASK;
            t >>= RADIX;
        }
        for i in N..(2 * N - 1) {
            for j in (i - N + 1)..N {
                t = t.wrapping_add((a[j] as u128).wrapping_mul(b[i - j] as u128));
            }
            t = t.wrapping_add((v[i - N + 1] as u128).wrapping_mul(P_TOP as u128));
            c[i - N] = (t as u64) & MASK;
            t >>= RADIX;
        }
        c[N - 1] = t as u64;
        c
    }

    // Modular squaring, c=a*a mod 2p
    #[inline]
    pub(crate) fn modsqr(a: &L) -> L {
        let mut t: u128 = 0;
        let mut v = [0u64; N];
        let mut c = [0u64; N];
        for i in 0..(2 * N - 1) {
            let lo = if i >= N { i - N + 1 } else { 0 };
            // pairs (j, i-j) with j < i-j, doubled; plus the middle square for even i
            let mut tot: u128 = 0;
            let mut j = lo;
            while 2 * j < i {
                tot = tot.wrapping_add((a[j] as u128).wrapping_mul(a[i - j] as u128));
                j += 1;
            }
            tot = tot.wrapping_mul(2);
            if i % 2 == 0 {
                tot = tot.wrapping_add((a[i / 2] as u128).wrapping_mul(a[i / 2] as u128));
            }
            t = t.wrapping_add(tot);
            if i >= N - 1 {
                t = t.wrapping_add((v[i - (N - 1)] as u128).wrapping_mul(P_TOP as u128));
            }
            if i < N {
                v[i] = (t as u64) & MASK;
            } else {
                c[i - N] = (t as u64) & MASK;
            }
            t >>= RADIX;
        }
        c[N - 1] = t as u64;
        c
    }

    // square n times
    pub(crate) fn modnsqr(a: &mut L, n: i32) {
        for _ in 0..n {
            *a = modsqr(a);
        }
    }

    // Convert m to n-residue form, n=nres(m)
    pub(crate) fn nres(m: &L) -> L {
        modmul(m, &NRES_C)
    }

    // Convert n back to normal form, m=redc(n)
    pub(crate) fn redc(n: &L) -> L {
        let mut c = [0u64; N];
        c[0] = 1;
        let mut m = modmul(n, &c);
        modfsb(&mut m);
        m
    }

    // is unity?
    pub(crate) fn modis1(a: &L) -> u64 {
        let c = redc(a);
        let mut d = 0u64;
        for &limb in c.iter().skip(1) {
            d |= limb;
        }
        let c0 = c[0];
        1 & (d.wrapping_sub(1) >> RADIX) & ((c0 ^ 1).wrapping_sub(1) >> RADIX)
    }

    // is zero?
    pub(crate) fn modis0(a: &L) -> u64 {
        let c = redc(a);
        let mut d = 0u64;
        for &limb in c.iter() {
            d |= limb;
        }
        1 & (d.wrapping_sub(1) >> RADIX)
    }

    // set to integer
    pub(crate) fn modint(x: i32) -> L {
        let mut a = [0u64; N];
        a[0] = x as i64 as u64;
        nres(&a)
    }

    // shift left by less than a word
    pub(crate) fn modshl(n: u32, a: &mut L) {
        a[N - 1] = (a[N - 1] << n) | (a[N - 2] >> (RADIX - n));
        for i in (1..(N - 1)).rev() {
            a[i] = ((a[i] << n) & MASK) | (a[i - 1] >> (RADIX - n));
        }
        a[0] = (a[0] << n) & MASK;
    }

    // shift right by less than a word. Return shifted out part
    pub(crate) fn modshr(n: u32, a: &mut L) -> u64 {
        let r = a[0] & ((1u64 << n) - 1);
        for i in 0..(N - 1) {
            a[i] = (a[i] >> n) | ((a[i + 1] << (RADIX - n)) & MASK);
        }
        a[N - 1] >>= n;
        r
    }

    // return true if equal
    pub(crate) fn modcmp(a: &L, b: &L) -> u64 {
        let c = redc(a);
        let d = redc(b);
        let mut eq = 1u64;
        for i in 0..N {
            eq &= ((c[i] ^ d[i]).wrapping_sub(1) >> RADIX) & 1;
        }
        eq
    }
}

use modarith::*;

/// Element of GF(p) (C: `fp_t`), Montgomery form, radix 2^FP_RADIX.
#[derive(Clone, Copy, Debug)]
pub struct Fp {
    pub fp: [u64; NWORDS_FIELD],
}

impl Default for Fp {
    fn default() -> Self {
        Fp {
            fp: [0; NWORDS_FIELD],
        }
    }
}

impl Fp {
    /// Rebuilds an element from `NWORDS_FIELD` words of a generated table (internal representation of C).
    pub fn from_words(w: &[u64]) -> Fp {
        let mut r = Fp::default();
        r.fp.copy_from_slice(&w[..NWORDS_FIELD]);
        r
    }
}

/// C: `ONE`.
pub const ONE: Fp = Fp { fp: fp_level::ONE };
/// C: `ZERO`.
pub const ZERO: Fp = Fp {
    fp: [0; NWORDS_FIELD],
};
const TWO_INV: Fp = Fp {
    fp: fp_level::TWO_INV,
};
const THREE_INV: Fp = Fp {
    fp: fp_level::THREE_INV,
};

pub fn fp_set_small(x: &mut Fp, val: u64) {
    x.fp = modint(val as i32);
}

pub fn fp_mul_small(x: &mut Fp, a: &Fp, val: u32) {
    let t = modint(val as i32);
    x.fp = modmul(&a.fp, &t);
}

pub fn fp_set_zero(x: &mut Fp) {
    x.fp = [0; N];
}

pub fn fp_set_one(x: &mut Fp) {
    // C: modone() = nres(1)
    let mut a = [0u64; N];
    a[0] = 1;
    x.fp = nres(&a);
}

/// Returns 0xFFFFFFFF if a == b, 0 otherwise.
pub fn fp_is_equal(a: &Fp, b: &Fp) -> u32 {
    0u32.wrapping_sub(modcmp(&a.fp, &b.fp) as u32)
}

/// Returns 0xFFFFFFFF if a == 0, 0 otherwise.
pub fn fp_is_zero(a: &Fp) -> u32 {
    0u32.wrapping_sub(modis0(&a.fp) as u32)
}

pub fn fp_copy(out: &mut Fp, a: &Fp) {
    *out = *a;
}

/// If ctl == 0, d = a0; if ctl == 0xFFFFFFFF, d = a1.
pub fn fp_select(d: &mut Fp, a0: &Fp, a1: &Fp, ctl: u32) {
    let cw = ctl as i32 as i64 as u64;
    for i in 0..NWORDS_FIELD {
        d.fp[i] = a0.fp[i] ^ (cw & (a0.fp[i] ^ a1.fp[i]));
    }
}

/// Swaps a and b if the lowest bit of ctl is set (C: `modcsw((int)(ctl & 1), ..)`).
/// Deviation: plain mask swap, without the random-looking blinding multiplier of the generated C code
/// (same result).
pub fn fp_cswap(a: &mut Fp, b: &mut Fp, ctl: u32) {
    let m = 0u64.wrapping_sub((ctl & 1) as u64);
    for i in 0..NWORDS_FIELD {
        let t = m & (a.fp[i] ^ b.fp[i]);
        a.fp[i] ^= t;
        b.fp[i] ^= t;
    }
}

pub fn fp_add(out: &mut Fp, a: &Fp, b: &Fp) {
    out.fp = modadd(&a.fp, &b.fp);
}

pub fn fp_sub(out: &mut Fp, a: &Fp, b: &Fp) {
    out.fp = modsub(&a.fp, &b.fp);
}

pub fn fp_neg(out: &mut Fp, a: &Fp) {
    out.fp = modneg(&a.fp);
}

pub fn fp_sqr(out: &mut Fp, a: &Fp) {
    out.fp = modsqr(&a.fp);
}

pub fn fp_mul(out: &mut Fp, a: &Fp, b: &Fp) {
    out.fp = modmul(&a.fp, &b.fp);
}

/// In-place inversion (0 -> 0).
pub fn fp_inv(x: &mut Fp) {
    // C: modinv(x, NULL, x)
    let mut t = [0u64; N];
    fp_level::modpro(&x.fp, &mut t);
    let s = x.fp;
    modnsqr(&mut t, 2);
    x.fp = modmul(&s, &t);
}

/// Returns 0xFFFFFFFF if a is a square (including 0), 0 otherwise.
pub fn fp_is_square(a: &Fp) -> u32 {
    // C: modqr(NULL, a)
    let mut r = [0u64; N];
    fp_level::modpro(&a.fp, &mut r);
    r = modsqr(&r);
    r = modmul(&r, &a.fp);
    0u32.wrapping_sub((modis1(&r) | modis0(&a.fp)) as u32)
}

/// In-place square root candidate a^((p+1)/4).
pub fn fp_sqrt(a: &mut Fp) {
    // C: modsqrt(a, NULL, a)
    let mut y = [0u64; N];
    fp_level::modpro(&a.fp, &mut y);
    a.fp = modmul(&y, &a.fp);
}

pub fn fp_half(out: &mut Fp, a: &Fp) {
    out.fp = modmul(&TWO_INV.fp, &a.fp);
}

/// out = a^((p-3)/4).
pub fn fp_exp3div4(out: &mut Fp, a: &Fp) {
    fp_level::modpro(&a.fp, &mut out.fp);
}

pub fn fp_div3(out: &mut Fp, a: &Fp) {
    out.fp = modmul(&THREE_INV.fp, &a.fp);
}

/// Little-endian canonical encoding into `dst[..FP_ENCODED_BYTES]`.
pub fn fp_encode(dst: &mut [u8], a: &Fp) {
    let mut c = redc(&a.fp);
    for byte in dst.iter_mut().take(FP_NBYTES) {
        *byte = (c[0] & 0xff) as u8;
        modshr(8, &mut c);
    }
}

/// Inverse of `fp_encode` on `src[..FP_ENCODED_BYTES]`; returns 0xFFFFFFFF iff the input was canonical
/// (otherwise d is set to zero and 0 is returned).
pub fn fp_decode(d: &mut Fp, src: &[u8]) -> u32 {
    d.fp = [0; N];
    for i in (0..FP_NBYTES).rev() {
        modshl(8, &mut d.fp);
        d.fp[0] = d.fp[0].wrapping_add(src[i] as u64);
    }
    let res = (modfsb(&mut d.fp).wrapping_neg()) as i64 as u64;
    d.fp = nres(&d.fp);
    for limb in d.fp.iter_mut() {
        *limb &= res;
    }
    res as u32
}

/// Reduces a little-endian byte string of arbitrary length modulo p.
pub fn fp_decode_reduce(d: &mut Fp, src: &[u8]) {
    fp_set_zero(d);
    for i in (0..src.len()).rev() {
        for _ in 0..8 {
            let t = *d;
            fp_add(d, &t, &t);
        }
        let mut t = Fp::default();
        fp_set_small(&mut t, src[i] as u64);
        let dd = *d;
        fp_add(d, &dd, &t);
    }
}

/* ------------------------------------------------------------------------------------------- */
/* GF(p^2): arithmetic modulo X^2 + 1                                                          */
/* ------------------------------------------------------------------------------------------- */

/// Element of GF(p^2) (C: `fp2_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Fp2 {
    pub re: Fp,
    pub im: Fp,
}

impl Fp2 {
    /// Rebuilds an element from `2 * NWORDS_FIELD` words of a generated table (re, then im).
    pub fn from_words(w: &[u64]) -> Fp2 {
        Fp2 {
            re: Fp::from_words(&w[..NWORDS_FIELD]),
            im: Fp::from_words(&w[NWORDS_FIELD..2 * NWORDS_FIELD]),
        }
    }
}

pub fn fp2_set_small(x: &mut Fp2, val: u64) {
    fp_set_small(&mut x.re, val);
    fp_set_zero(&mut x.im);
}

pub fn fp2_mul_small(x: &mut Fp2, y: &Fp2, n: u32) {
    fp_mul_small(&mut x.re, &y.re, n);
    fp_mul_small(&mut x.im, &y.im, n);
}

pub fn fp2_set_one(x: &mut Fp2) {
    fp_set_one(&mut x.re);
    fp_set_zero(&mut x.im);
}

pub fn fp2_set_zero(x: &mut Fp2) {
    fp_set_zero(&mut x.re);
    fp_set_zero(&mut x.im);
}

/// Returns 0xFFFFFFFF if a == 0, 0 otherwise.
pub fn fp2_is_zero(a: &Fp2) -> u32 {
    fp_is_zero(&a.re) & fp_is_zero(&a.im)
}

/// Returns 0xFFFFFFFF if a == b, 0 otherwise.
pub fn fp2_is_equal(a: &Fp2, b: &Fp2) -> u32 {
    fp_is_equal(&a.re, &b.re) & fp_is_equal(&a.im, &b.im)
}

/// Returns 0xFFFFFFFF if a == 1, 0 otherwise.
pub fn fp2_is_one(a: &Fp2) -> u32 {
    fp_is_equal(&a.re, &ONE) & fp_is_zero(&a.im)
}

pub fn fp2_copy(x: &mut Fp2, y: &Fp2) {
    *x = *y;
}

pub fn fp2_add(x: &mut Fp2, y: &Fp2, z: &Fp2) {
    fp_add(&mut x.re, &y.re, &z.re);
    fp_add(&mut x.im, &y.im, &z.im);
}

pub fn fp2_add_one(x: &mut Fp2, y: &Fp2) {
    fp_add(&mut x.re, &y.re, &ONE);
    fp_copy(&mut x.im, &y.im);
}

pub fn fp2_sub(x: &mut Fp2, y: &Fp2, z: &Fp2) {
    fp_sub(&mut x.re, &y.re, &z.re);
    fp_sub(&mut x.im, &y.im, &z.im);
}

pub fn fp2_neg(x: &mut Fp2, y: &Fp2) {
    fp_neg(&mut x.re, &y.re);
    fp_neg(&mut x.im, &y.im);
}

pub fn fp2_mul(x: &mut Fp2, y: &Fp2, z: &Fp2) {
    let t0 = modadd(&y.re.fp, &y.im.fp);
    let t1 = modadd(&z.re.fp, &z.im.fp);
    let t0 = modmul(&t0, &t1);
    let t1 = modmul(&y.im.fp, &z.im.fp);
    let re = modmul(&y.re.fp, &z.re.fp);
    let im = modsub(&t0, &t1);
    x.im.fp = modsub(&im, &re);
    x.re.fp = modsub(&re, &t1);
}

pub fn fp2_sqr(x: &mut Fp2, y: &Fp2) {
    let sum = modadd(&y.re.fp, &y.im.fp);
    let diff = modsub(&y.re.fp, &y.im.fp);
    let im = modmul(&y.re.fp, &y.im.fp);
    x.im.fp = modadd(&im, &im);
    x.re.fp = modmul(&sum, &diff);
}

/// x = y * i if ctl == 1, x = y / i = -y * i if ctl == 0 (C semantics: ctl is 0 or 1).
pub fn fp2_mul_by_i(x: &mut Fp2, y: &Fp2, ctl: u32) {
    let mut t0 = Fp::default();
    let mut t1 = Fp::default();
    fp_neg(&mut t0, &y.re);
    fp_neg(&mut t1, &y.im);
    let m = ctl.wrapping_neg();
    let (yre, yim) = (y.re, y.im);
    fp_select(&mut x.re, &yim, &t1, m);
    fp_select(&mut x.im, &t0, &yre, m);
}

pub fn fp2_frob(out: &mut Fp2, a: &Fp2) {
    fp_copy(&mut out.re, &a.re);
    fp_neg(&mut out.im, &a.im);
}

/// In-place inversion (0 -> 0).
pub fn fp2_inv(x: &mut Fp2) {
    let mut t0 = Fp {
        fp: modadd(&modsqr(&x.re.fp), &modsqr(&x.im.fp)),
    };
    fp_inv(&mut t0);
    x.re.fp = modmul(&x.re.fp, &t0.fp);
    x.im.fp = modmul(&x.im.fp, &t0.fp);
    x.im.fp = modneg(&x.im.fp);
}

/// Returns 0xFFFFFFFF if x is a square in GF(p^2), 0 otherwise.
pub fn fp2_is_square(x: &Fp2) -> u32 {
    let t0 = Fp {
        fp: modadd(&modsqr(&x.re.fp), &modsqr(&x.im.fp)),
    };
    fp_is_square(&t0)
}

/// In-place square root (the specific root the C code computes; garbage if a is not a square).
pub fn fp2_sqrt(a: &mut Fp2) {
    let (mut x0, mut x1, mut t0, mut t1) =
        (Fp::default(), Fp::default(), Fp::default(), Fp::default());

    /* From "Optimized One-Dimensional SQIsign Verification on Intel and Cortex-M4" by Aardal et al:
     * https://eprint.iacr.org/2024/1563 */

    // x0 = \delta = sqrt(a0^2 + a1^2).
    fp_sqr(&mut x0, &a.re);
    fp_sqr(&mut x1, &a.im);
    x0.fp = modadd(&x0.fp, &x1.fp);
    fp_sqrt(&mut x0);
    // If a1 = 0, there is a risk of \delta = -a0, which makes x0 = 0 below.
    // In that case, we restore the value \delta = a0.
    let c = x0;
    fp_select(&mut x0, &c, &a.re, fp_is_zero(&a.im));
    // x0 = \delta + a0, t0 = 2 * x0.
    x0.fp = modadd(&x0.fp, &a.re.fp);
    fp_add(&mut t0, &x0, &x0);

    // x1 = t0^(p-3)/4
    fp_exp3div4(&mut x1, &t0);

    // x0 = x0 * x1, x1 = x1 * a1, t1 = (2x0)^2.
    x0.fp = modmul(&x0.fp, &x1.fp);
    x1.fp = modmul(&x1.fp, &a.im.fp);
    fp_add(&mut t1, &x0, &x0);
    t1.fp = modsqr(&t1.fp);
    // If t1 = t0, return x0 + x1*i, otherwise x1 - x0*i.
    t0.fp = modsub(&t0.fp, &t1.fp);
    let f = fp_is_zero(&t0);
    fp_neg(&mut t1, &x0);
    fp_copy(&mut t0, &x1);
    fp_select(&mut a.re, &t0, &x0, f);
    fp_select(&mut a.im, &t1, &x1, f);
}

/// In-place square root; returns 0xFFFFFFFF if the result squares to the input, 0 otherwise.
pub fn fp2_sqrt_verify(a: &mut Fp2) -> u32 {
    let t0 = *a;
    let mut t1 = Fp2::default();
    fp2_sqrt(a);
    fp2_sqr(&mut t1, a);
    fp2_is_equal(&t0, &t1)
}

pub fn fp2_half(x: &mut Fp2, y: &Fp2) {
    fp_half(&mut x.re, &y.re);
    fp_half(&mut x.im, &y.im);
}

/// Inverts `x[0..len]` with a single inversion (if any element is 0, all results are 0).
pub fn fp2_batched_inv(x: &mut [Fp2], len: i32) {
    let len = len as usize;
    let mut t1 = vec![Fp2::default(); len];
    let mut t2 = vec![Fp2::default(); len];

    // x = x0,...,xn
    // t1 = x0, x0*x1, ... ,x0 * x1 * ... * xn
    t1[0] = x[0];
    for i in 1..len {
        let p = t1[i - 1];
        fp2_mul(&mut t1[i], &p, &x[i]);
    }

    // inverse = 1/ (x0 * x1 * ... * xn)
    let mut inverse = t1[len - 1];
    fp2_inv(&mut inverse);

    t2[0] = inverse;
    // t2 = 1/ (x0 * x1 * ... * xn), 1/ (x0 * x1 * ... * x(n-1)) , ... , 1/xO
    for i in 1..len {
        let p = t2[i - 1];
        fp2_mul(&mut t2[i], &p, &x[len - i]);
    }

    x[0] = t2[len - 1];

    for i in 1..len {
        fp2_mul(&mut x[i], &t1[i - 1], &t2[len - i - 1]);
    }
}

/// Exponentiation using square and multiply over `exp[0..size]` (64-bit words, little endian).
/// Warning: not constant time in the exponent (public exponents only), as in C.
pub fn fp2_pow_vartime(out: &mut Fp2, x: &Fp2, exp: &[u64], size: i32) {
    let mut acc = *x;
    fp2_set_one(out);

    // Iterate over each word of exp
    for &word in exp.iter().take(size as usize) {
        // Iterate over each bit of the word
        for i in 0..64 {
            let bit = (word >> i) & 1;
            // public: the exponent is a public constant
            if bit == 1 {
                let o = *out;
                fp2_mul(out, &o, &acc);
            }
            let a = acc;
            fp2_sqr(&mut acc, &a);
        }
    }
}

/// Encodes into `dst[..FP2_ENCODED_BYTES]` (re, then im).
pub fn fp2_encode(dst: &mut [u8], a: &Fp2) {
    fp_encode(&mut dst[..FP_ENCODED_BYTES], &a.re);
    fp_encode(&mut dst[FP_ENCODED_BYTES..2 * FP_ENCODED_BYTES], &a.im);
}

/// Decodes `src[..FP2_ENCODED_BYTES]`; returns 0xFFFFFFFF iff both components were canonical.
pub fn fp2_decode(d: &mut Fp2, src: &[u8]) -> u32 {
    let re = fp_decode(&mut d.re, &src[..FP_ENCODED_BYTES]);
    let im = fp_decode(&mut d.im, &src[FP_ENCODED_BYTES..2 * FP_ENCODED_BYTES]);
    re & im
}

pub fn fp2_select(d: &mut Fp2, a0: &Fp2, a1: &Fp2, ctl: u32) {
    fp_select(&mut d.re, &a0.re, &a1.re, ctl);
    fp_select(&mut d.im, &a0.im, &a1.im, ctl);
}

pub fn fp2_cswap(a: &mut Fp2, b: &mut Fp2, ctl: u32) {
    fp_cswap(&mut a.re, &mut b.re, ctl);
    fp_cswap(&mut a.im, &mut b.im, ctl);
}

// Returns UINT32_MAX if a < b, 0 otherwise
#[inline]
fn ct_lt_u8(a: u8, b: u8) -> u32 {
    let borrow_bit = ((a as u32).wrapping_sub(b as u32) >> 8) & 1;
    borrow_bit.wrapping_neg()
}

// Returns UINT32_MAX if a == b, 0 otherwise
#[inline]
fn ct_eq_u8(a: u8, b: u8) -> u32 {
    let x = (a ^ b) as u32;
    let nonzero = (x | x.wrapping_neg()) >> 31;
    !(nonzero.wrapping_neg())
}

/// Returns UINT32_MAX if x1 < x2, 0 otherwise, where the elements are compared as the little-endian
/// integers encode(x.re) || encode(x.im) (i.e. imaginary part first, then real part).
pub fn fp2_less_than(x1: &Fp2, x2: &Fp2) -> u32 {
    let mut buf1 = [0u8; FP2_ENCODED_BYTES];
    let mut buf2 = [0u8; FP2_ENCODED_BYTES];

    fp2_encode(&mut buf1, x1);
    fp2_encode(&mut buf2, x2);

    let mut result = 0u32;
    let mut all_equal_so_far = u32::MAX;

    for idx in (0..FP2_ENCODED_BYTES).rev() {
        let less = ct_lt_u8(buf1[idx], buf2[idx]);
        let equal = ct_eq_u8(buf1[idx], buf2[idx]);
        result |= all_equal_so_far & less;
        all_equal_so_far &= equal;
    }

    result
}
