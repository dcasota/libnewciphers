//! Constant-time Lagrange-Gauss reduction of rank-2 lattices over Z[i] and the reduction of
//! O0-ideals built on it (C: `lll/gaussian_xgcd.c`).

use super::lll_config::*;
use super::*;

/// Complex bigint.
#[derive(Clone, Copy)]
struct CtComplex {
    re: Ibz,
    im: Ibz,
}

/// C `ct_complex_t x = { 0 };`
const CT_COMPLEX_ZEROED: CtComplex = CtComplex {
    re: QB_IBZ_ZEROED,
    im: QB_IBZ_ZEROED,
};

/// Complex 32-bit integer.
#[derive(Clone, Copy)]
struct I32Complex {
    re: i32,
    im: i32,
}

/// Complex 64-bit integer.
#[derive(Clone, Copy)]
struct I64Complex {
    re: i64,
    im: i64,
}

/// C `ct_complex_mul_si` (alias-safe in C; callers that alias `res` and `a` copy `a` first).
#[inline]
fn ct_complex_mul_si(res: &mut CtComplex, a: &CtComplex, scalar: I32Complex, wbits: i32) {
    let mut t1 = QB_IBZ_ZEROED;
    let mut t2 = QB_IBZ_ZEROED;
    let mut res_re = QB_IBZ_ZEROED;
    ibz_mul_by_int_and_set_bound(&mut t1, &a.re, scalar.re, wbits);
    ibz_mul_by_int_and_set_bound(&mut t2, &a.im, scalar.im.wrapping_neg(), wbits);
    ibz_add_and_set_bound(&mut res_re, &t1, &t2, wbits);
    ibz_mul_by_int_and_set_bound(&mut t1, &a.re, scalar.im, wbits);
    ibz_mul_by_int_and_set_bound(&mut t2, &a.im, scalar.re, wbits);
    ibz_add_and_set_bound(&mut res.im, &t1, &t2, wbits);
    res.re = res_re;
}

/// `ct_complex_mul_si(a, a, scalar, wbits)`.
#[inline]
fn ct_complex_mul_si_inplace(a: &mut CtComplex, scalar: I32Complex, wbits: i32) {
    let t = *a;
    ct_complex_mul_si(a, &t, scalar, wbits);
}

#[inline]
fn ct_complex_shift_left(
    res: &mut CtComplex,
    a: &CtComplex,
    extra_shift: i32,
    max_shift: i32,
    wbits: i32,
) {
    ibz_ct_shl(&mut res.re, &a.re, extra_shift, max_shift, wbits);
    ibz_ct_shl(&mut res.im, &a.im, extra_shift, max_shift, wbits);
}

/// `ct_complex_add(a, a, b, vbits)`.
#[inline]
fn ct_complex_add_to(a: &mut CtComplex, b: &CtComplex, vbits: i32) {
    qb_add_bound_to(&mut a.re, &b.re, vbits);
    qb_add_bound_to(&mut a.im, &b.im, vbits);
}

#[inline]
fn ct_complex_sizeinbase_2(a: &CtComplex) -> u32 {
    let bits_re = ibz_bitsize_ct(&a.re) as u32;
    let bits_im = ibz_bitsize_ct(&a.im) as u32;
    ct_max_u32(bits_re, bits_im)
}

#[inline]
fn ct_complex_cond_swap(mask: u64, a: &mut CtComplex, b: &mut CtComplex) {
    ibz_cswap(&mut a.re, &mut b.re, mask);
    ibz_cswap(&mut a.im, &mut b.im, mask);
}

/// Return Norm(a) // 2^64
#[inline]
fn ct_norm64_approx(a: I64Complex) -> u64 {
    ct_sqr_high(a.re).wrapping_add(ct_sqr_high(a.im))
}

#[inline]
fn ct_swap_i32_complex(mask: u32, a: &mut I32Complex, b: &mut I32Complex) {
    ct_swap_i32(mask, &mut a.re, &mut b.re);
    ct_swap_i32(mask, &mut a.im, &mut b.im);
}

#[inline]
fn ct_swap_i64_complex(mask: u64, a: &mut I64Complex, b: &mut I64Complex) {
    ct_swap_i64(mask, &mut a.re, &mut b.re);
    ct_swap_i64(mask, &mut a.im, &mut b.im);
}

#[inline]
fn ct_mul_i32_complex(a: I32Complex, b: I32Complex) -> I32Complex {
    I32Complex {
        re: a
            .re
            .wrapping_mul(b.re)
            .wrapping_sub(a.im.wrapping_mul(b.im)),
        im: a
            .re
            .wrapping_mul(b.im)
            .wrapping_add(a.im.wrapping_mul(b.re)),
    }
}

// Shifts by data-dependent counts use the x86-64 semantics of the C build (count taken modulo the
// operand width); out-of-range counts only occur on steps that are masked out.
#[inline]
fn ct_shift_i64_complex(a: I64Complex, k: i32) -> I64Complex {
    I64Complex {
        re: (a.re as u64).wrapping_shl(k as u32) as i64,
        im: (a.im as u64).wrapping_shl(k as u32) as i64,
    }
}

#[inline]
fn ct_shift_i32_complex(a: I32Complex, k: i32) -> I32Complex {
    I32Complex {
        re: (a.re as u32).wrapping_shl(k as u32) as i32,
        im: (a.im as u32).wrapping_shl(k as u32) as i32,
    }
}

fn ct_apply_matrix_gaussian(
    a: &mut CtComplex,
    b: &mut CtComplex,
    m: &[[I32Complex; 2]; 2],
    extra_shift: i32,
    t1: &mut CtComplex,
    t2: &mut CtComplex,
    in_bits: i32,
) {
    let wbits = DIM2_WORK_BITS(in_bits);
    let vbits = DIM2_VAL_BITS(in_bits);

    ct_complex_mul_si(t1, a, m[1][0], wbits);
    ct_complex_shift_left(t2, b, extra_shift, DIM2I_SHIFT_MAX(in_bits), wbits);
    ct_complex_mul_si_inplace(t2, m[0][1], wbits);
    ct_complex_mul_si_inplace(a, m[0][0], wbits);
    ct_complex_add_to(a, t2, vbits);
    ct_complex_mul_si_inplace(b, m[1][1], wbits);
    ct_complex_add_to(b, t1, vbits);
}

/// Returns ceil(log2(a) - log2(b)).
/// Intended for a > 0, b > 0; a zero argument is treated as 1.
fn ceil_log2_diff_u64(a: u64, b: u64) -> i32 {
    let clz_a = (a | 1).leading_zeros() as i32;
    let clz_b = (b | 1).leading_zeros() as i32;
    let d = clz_b - clz_a;
    let sign_bit: u32 = (d as u32) >> 31;
    let mask_neg: u32 = ct_barrier_u32(0u32.wrapping_sub(sign_bit));
    let shift_b: u32 = (d as u32) & !mask_neg;
    let shift_a: u32 = (d.wrapping_neg() as u32) & mask_neg;
    let shifted_b = b.wrapping_shl(shift_b);
    let shifted_a = a.wrapping_shl(shift_a);
    let cond = (shifted_b.wrapping_sub(shifted_a) >> 63) as i32;
    d + cond
}

/// Computes round(A / B) in constant time.
/// Requires: A/B in [-2, 2], B > 0, and both |A| and B < 2^62.
fn round_ratio_62bit_ct(a: i64, b: u64) -> i32 {
    let max_abs = ct_abs64(a);

    // Thresholds for rounding to nearest integer
    let t1 = b >> 1; // 0.5 B
    let t2 = b.wrapping_add(t1); // 1.5 B
    let is_1 = (max_abs > t1) as u32;
    let is_2 = (max_abs > t2) as u32;
    let res_abs = is_1 + is_2;
    let sign_mask = (a >> 63) as u32;
    let res = (res_abs ^ sign_mask).wrapping_sub(sign_mask);
    res as i32
}

#[allow(clippy::too_many_arguments)]
fn LG_gaussian_inner(
    mut a: I64Complex,
    mut b: I64Complex,
    mut c: I64Complex,
    mut d: I64Complex,
    matrix: &mut [[I32Complex; 2]; 2],
    swap: u64,
    mut bits_from_v1: i32,
    mut bits_from_v2: i32,
) -> i32 {
    let mut u00 = I32Complex { re: 1, im: 0 };
    let mut u01 = I32Complex { re: 0, im: 0 };
    let mut u10 = I32Complex { re: 0, im: 0 };
    let mut u11 = I32Complex { re: 1, im: 0 };

    let mut valid_mask: u64 = 0xFFFF_FFFF_FFFF_FFFF;
    let mut valid_steps: i32 = 0;

    let global_swap_mask = ct_mask(swap);
    for _ in 0..DIM2I_INNER_ITS {
        // 1. Local stopping condition
        let clz_a: u32 = (ct_abs64(a.re) | ct_abs64(a.im) | 1).leading_zeros();
        let clz_b: u32 = (ct_abs64(b.re) | ct_abs64(b.im) | 1).leading_zeros();
        let clz_c: u32 = (ct_abs64(c.re) | ct_abs64(c.im) | 1).leading_zeros();
        let clz_d: u32 = (ct_abs64(d.re) | ct_abs64(d.im) | 1).leading_zeros();
        let mut base_shift_v1: i32 = ct_max0(ct_min_u32(clz_a, clz_c) as i32 - DIM2I_UP_SHIFT);
        let mut base_shift_v2: i32 = ct_max0(ct_min_u32(clz_b, clz_d) as i32 - DIM2I_UP_SHIFT);
        let lim: i32 = DIM2I_THRESHOLD + (64 - DIM2I_UP_SHIFT - DIM2I_W);
        let stop_v1 = ct_mask((base_shift_v1 > lim) as u64) & ct_mask((bits_from_v1 > 0) as u64);
        let stop_v2 = ct_mask((base_shift_v2 > lim) as u64) & ct_mask((bits_from_v2 > 0) as u64);
        valid_mask = ct_barrier_u64(valid_mask & !(stop_v1 | stop_v2));

        // 2. Base shift calculation to get most accuracy for the computations
        let mut a_base = ct_shift_i64_complex(a, base_shift_v1);
        let mut b_base = ct_shift_i64_complex(b, base_shift_v2);
        let mut c_base = ct_shift_i64_complex(c, base_shift_v1);
        let mut d_base = ct_shift_i64_complex(d, base_shift_v2);
        let mut na: u64 = ct_norm64_approx(a_base).wrapping_add(ct_norm64_approx(c_base)); // n(v1)
        let mut nb: u64 = ct_norm64_approx(b_base).wrapping_add(ct_norm64_approx(d_base)); // n(v2)

        // 3. Conditional swap based on norms
        let mut base_shift_rel: i32 = base_shift_v2 - base_shift_v1;
        let v1_right: u32 = ct_select32((base_shift_rel < 0) as i32, -2 * base_shift_rel, 0) as u32;
        let v2_right: u32 = ct_select32((base_shift_rel > 0) as i32, 2 * base_shift_rel, 0) as u32;
        // na < nb
        let lt_mask: u64 = (ct_shr_sat64(na, v1_right).wrapping_sub(ct_shr_sat64(nb, v2_right))
            >> 63)
            .wrapping_neg();
        let swap_mask = ct_barrier_u64(lt_mask & valid_mask);
        valid_mask = ct_barrier_u64(valid_mask & (!swap_mask | global_swap_mask));
        let actual_swap = ct_barrier_u64(swap_mask & global_swap_mask);
        ct_swap_u64(actual_swap, &mut na, &mut nb);
        ct_swap_i64_complex(actual_swap, &mut a, &mut b);
        ct_swap_i64_complex(actual_swap, &mut c, &mut d);
        ct_swap_i32_complex(actual_swap as u32, &mut u00, &mut u10);
        ct_swap_i32_complex(actual_swap as u32, &mut u01, &mut u11);
        ct_swap_i64_complex(actual_swap, &mut a_base, &mut b_base);
        ct_swap_i64_complex(actual_swap, &mut c_base, &mut d_base);
        ct_swap_i32(actual_swap as u32, &mut base_shift_v1, &mut base_shift_v2);
        ct_swap_i32(actual_swap as u32, &mut bits_from_v1, &mut bits_from_v2);
        let _ = na;

        // 4. Compute X+i*Y = <v_1, v_2> (up to scaling)
        base_shift_rel = base_shift_v2 - base_shift_v1;
        let x: i64 = ct_mul_high(a_base.re, b_base.re)
            .wrapping_add(ct_mul_high(a_base.im, b_base.im))
            .wrapping_add(ct_mul_high(c_base.re, d_base.re))
            .wrapping_add(ct_mul_high(c_base.im, d_base.im));
        let y: i64 = ct_mul_high(a_base.im, b_base.re)
            .wrapping_sub(ct_mul_high(a_base.re, b_base.im))
            .wrapping_add(ct_mul_high(c_base.im, d_base.re))
            .wrapping_sub(ct_mul_high(c_base.re, d_base.im));
        let x_abs = ct_abs64(x);
        let y_abs = ct_abs64(y);

        // 5. Normalize such that (X+Y*i)/norm(v2_shifted) in [-2,2]x[-2,2]*i
        let s: i32 = ceil_log2_diff_u64(ct_max_u64(x_abs, y_abs), nb) - 1;
        let k: u32 = ct_select_u32(
            (base_shift_rel + s < 0) as u32,
            0,
            (base_shift_rel + s) as u32,
        );
        let b_shifted = ct_shift_i64_complex(b, k as i32);
        let d_shifted = ct_shift_i64_complex(d, k as i32);
        let shift_diff: i32 = base_shift_rel - (k as i32);
        let shift_left_x: u32 = (shift_diff & !(shift_diff >> 31)) as u32;
        let shift_left_nb: u32 = ((-shift_diff) & !((-shift_diff) >> 31)) as u32;
        let x_adj: i64 = (x as u64).wrapping_shl(shift_left_x) as i64;
        let y_adj: i64 = (y as u64).wrapping_shl(shift_left_x) as i64;
        let nb_adj: u64 = nb.wrapping_shl(shift_left_nb);

        // 6. Compute rounding
        let xround: i32 = round_ratio_62bit_ct(x_adj, nb_adj); // -2 to 2
        let yround: i32 = round_ratio_62bit_ct(y_adj, nb_adj); // -2 to 2

        // 7. Global stopping condition (q=0)
        let zero_reduction = ct_mask((xround == 0) as u64) & ct_mask((yround == 0) as u64);
        valid_mask = ct_barrier_u64(valid_mask & !zero_reduction);

        // 8. Update remainder and matrix
        let xr = xround as i64;
        let yr = yround as i64;
        let b_final = I64Complex {
            re: xr
                .wrapping_mul(b_shifted.re)
                .wrapping_sub(yr.wrapping_mul(b_shifted.im)),
            im: xr
                .wrapping_mul(b_shifted.im)
                .wrapping_add(yr.wrapping_mul(b_shifted.re)),
        };
        let d_final = I64Complex {
            re: xr
                .wrapping_mul(d_shifted.re)
                .wrapping_sub(yr.wrapping_mul(d_shifted.im)),
            im: xr
                .wrapping_mul(d_shifted.im)
                .wrapping_add(yr.wrapping_mul(d_shifted.re)),
        };
        a.re = (a.re as u64).wrapping_sub((b_final.re as u64) & valid_mask) as i64;
        a.im = (a.im as u64).wrapping_sub((b_final.im as u64) & valid_mask) as i64;
        c.re = (c.re as u64).wrapping_sub((d_final.re as u64) & valid_mask) as i64;
        c.im = (c.im as u64).wrapping_sub((d_final.im as u64) & valid_mask) as i64;
        let mut u10_shift = ct_shift_i32_complex(u10, k as i32);
        let mut u11_shift = ct_shift_i32_complex(u11, k as i32);
        u10_shift = ct_mul_i32_complex(
            I32Complex {
                re: xround,
                im: yround,
            },
            u10_shift,
        );
        u11_shift = ct_mul_i32_complex(
            I32Complex {
                re: xround,
                im: yround,
            },
            u11_shift,
        );
        let vm32 = valid_mask as u32;
        u00.re = (u00.re as u32).wrapping_sub((u10_shift.re as u32) & vm32) as i32;
        u00.im = (u00.im as u32).wrapping_sub((u10_shift.im as u32) & vm32) as i32;
        u01.re = (u01.re as u32).wrapping_sub((u11_shift.re as u32) & vm32) as i32;
        u01.im = (u01.im as u32).wrapping_sub((u11_shift.im as u32) & vm32) as i32;

        // Statistics
        valid_steps += (valid_mask & 1) as i32;
    }

    matrix[0][0] = u00;
    matrix[0][1] = u01;
    matrix[1][0] = u10;
    matrix[1][1] = u11;
    valid_steps
}

/// First half of C `orient_canonical` for one target: swap re/im and negate re under `swap_mask`.
#[inline]
fn orient_step1(t: &mut CtComplex, swap_mask: u64) {
    ibz_cswap(&mut t.re, &mut t.im, swap_mask);
    qb_cneg_inplace(&mut t.re, swap_mask);
}

/// Second half of C `orient_canonical` for one target: negate both parts under `neg_mask`.
#[inline]
fn orient_step2(t: &mut CtComplex, neg_mask: u64) {
    qb_cneg_inplace(&mut t.re, neg_mask);
    qb_cneg_inplace(&mut t.im, neg_mask);
}

/// C `orient_canonical`: multiply (key, X, Y, Z) by the Z[i] unit (one of 1, -1, i, -i) that
/// makes Re(key), Im(key) >= 0. The other coordinates are optional (C: `NULL`).
fn orient_canonical(key: &mut CtComplex, others: &mut [Option<&mut CtComplex>; 3]) {
    let neg_re = qb_neg_mask(&key.re);
    let neg_im = qb_neg_mask(&key.im);
    let swap_mask = neg_re ^ neg_im;

    orient_step1(key, swap_mask);
    for t in others.iter_mut().flatten() {
        orient_step1(t, swap_mask);
    }

    let neg_mask = qb_neg_mask(&key.re) | qb_neg_mask(&key.im);
    orient_step2(key, neg_mask);
    for t in others.iter_mut().flatten() {
        orient_step2(t, neg_mask);
    }
}

/// C `lehmer_gaussian`: Lagrange-Gauss reduce the basis ((AA,CC),(BB,DD)) over Z[i], in place.
/// (EE, FF) is an extra coordinate pair carried along (always present at the only call site).
///
/// Out: LG-reduced basis ((AA,CC),(BB,DD)), AA.re, AA.im, BB.re, BB.im >= 0 and ordered by norm
/// ||(AA,CC)|| <= ||(BB,DD)||.
#[allow(clippy::too_many_arguments)]
fn lehmer_gaussian(
    aa: &mut CtComplex,
    bb: &mut CtComplex,
    cc: &mut CtComplex,
    dd: &mut CtComplex,
    ee: &mut CtComplex,
    ff: &mut CtComplex,
    outer_iters: i32,
    in_bits: i32,
) {
    let zero32 = I32Complex { re: 0, im: 0 };
    let mut m = [[zero32; 2]; 2];
    let mut tt1 = CT_COMPLEX_ZEROED;
    let mut tt2 = CT_COMPLEX_ZEROED;

    for _ in 0..outer_iters {
        // 1. Rough swap based on bitsize
        let bits_a = ct_complex_sizeinbase_2(aa) as i32;
        let bits_b = ct_complex_sizeinbase_2(bb) as i32;
        let bits_c = ct_complex_sizeinbase_2(cc) as i32;
        let bits_d = ct_complex_sizeinbase_2(dd) as i32;
        let mut bits_v1 = ct_max(bits_a, bits_c);
        let mut bits_v2 = ct_max(bits_b, bits_d);
        let swap_mask = ct_mask((bits_v1 < bits_v2) as u64);
        ct_complex_cond_swap(swap_mask, aa, bb);
        ct_complex_cond_swap(swap_mask, cc, dd);
        ct_complex_cond_swap(swap_mask, ee, ff);
        ct_swap_i32(swap_mask as u32, &mut bits_v1, &mut bits_v2);

        // 2. Extract MSB window
        let rho = bits_v1 - bits_v2 + 1; // size difference
        let bits_from_v1 = ct_select32((bits_v1 >= DIM2I_W) as i32, bits_v1 - DIM2I_W, 0);
        let large_diff = (rho >= DIM2I_THRESHOLD) as i32;
        let mut bfv2_ideal = bits_v2 - (DIM2I_W - DIM2I_THRESHOLD + 1);
        bfv2_ideal = ct_max0(bfv2_ideal);
        let bits_from_v2 = ct_select32(large_diff, bfv2_ideal, bits_from_v1);
        let extra_shift = ct_select32(large_diff, rho - DIM2I_THRESHOLD, 0);

        let pa = I64Complex {
            re: ibz_extract_i64(&aa.re, bits_from_v1),
            im: ibz_extract_i64(&aa.im, bits_from_v1),
        };
        let pb = I64Complex {
            re: ibz_extract_i64(&bb.re, bits_from_v2),
            im: ibz_extract_i64(&bb.im, bits_from_v2),
        };
        let pc = I64Complex {
            re: ibz_extract_i64(&cc.re, bits_from_v1),
            im: ibz_extract_i64(&cc.im, bits_from_v1),
        };
        let pd = I64Complex {
            re: ibz_extract_i64(&dd.re, bits_from_v2),
            im: ibz_extract_i64(&dd.im, bits_from_v2),
        };

        // 3. Run inner LG reduction.
        let _ = LG_gaussian_inner(
            pa,
            pb,
            pc,
            pd,
            &mut m,
            (large_diff == 0) as u64,
            bits_from_v1,
            bits_from_v2,
        );

        ct_apply_matrix_gaussian(aa, bb, &m, extra_shift, &mut tt1, &mut tt2, in_bits);
        ct_apply_matrix_gaussian(cc, dd, &m, extra_shift, &mut tt1, &mut tt2, in_bits);
        ct_apply_matrix_gaussian(ee, ff, &m, extra_shift, &mut tt1, &mut tt2, in_bits);
    }

    // Unconditional, not a norm comparison: the kernel's last effective act leaves the LARGER
    // vector in v1, so the pre-swap order is known rather than measured.
    ct_complex_cond_swap(!0u64, aa, bb);
    ct_complex_cond_swap(!0u64, cc, dd);
    ct_complex_cond_swap(!0u64, ee, ff);

    // Make signs canonical
    orient_canonical(aa, &mut [Some(cc), Some(ee), None]);
    orient_canonical(bb, &mut [Some(dd), Some(ff), None]);
}

/// Exact Z[i]-Hermitian inner product H(v, w) = conj(v1)*w1 + p*conj(v2)*w2.
fn ct_zi_hermitian(
    h: &mut CtComplex,
    v1: &CtComplex,
    v2: &CtComplex,
    w1: &CtComplex,
    w2: &CtComplex,
    p: &Ibz,
    hbits: i32,
) {
    let mut t1 = QB_IBZ_ZEROED;
    let mut t2 = QB_IBZ_ZEROED;
    let mut t3 = QB_IBZ_ZEROED;
    let mut acc = QB_IBZ_ZEROED;

    // Re: (v1.re*w1.re + v1.im*w1.im) + p*(v2.re*w2.re + v2.im*w2.im)
    ibz_mul(&mut t1, &v2.re, &w2.re);
    ibz_set_bound_ct(&mut t1, hbits);
    ibz_mul(&mut t2, &v2.im, &w2.im);
    ibz_set_bound_ct(&mut t2, hbits);
    ibz_add_and_set_bound(&mut t3, &t1, &t2, hbits);
    ibz_mul(&mut acc, &t3, p);
    ibz_set_bound_ct(&mut acc, hbits);
    ibz_mul(&mut t1, &v1.re, &w1.re);
    ibz_set_bound_ct(&mut t1, hbits);
    ibz_mul(&mut t2, &v1.im, &w1.im);
    ibz_set_bound_ct(&mut t2, hbits);
    ibz_add_and_set_bound(&mut t3, &t1, &t2, hbits);
    ibz_add_and_set_bound(&mut h.re, &t3, &acc, hbits);

    // Im: (v1.re*w1.im - v1.im*w1.re) + p*(v2.re*w2.im - v2.im*w2.re)
    ibz_mul(&mut t1, &v2.re, &w2.im);
    ibz_set_bound_ct(&mut t1, hbits);
    ibz_mul(&mut t2, &v2.im, &w2.re);
    ibz_set_bound_ct(&mut t2, hbits);
    ibz_sub(&mut t3, &t1, &t2);
    ibz_set_bound_ct(&mut t3, hbits);
    ibz_mul(&mut acc, &t3, p);
    ibz_set_bound_ct(&mut acc, hbits);
    ibz_mul(&mut t1, &v1.re, &w1.im);
    ibz_set_bound_ct(&mut t1, hbits);
    ibz_mul(&mut t2, &v1.im, &w1.re);
    ibz_set_bound_ct(&mut t2, hbits);
    ibz_sub(&mut t3, &t1, &t2);
    ibz_set_bound_ct(&mut t3, hbits);
    ibz_add_and_set_bound(&mut h.im, &t3, &acc, hbits);
}

// ==== The public ideal-level entry point

fn ct_complex_from_rows(out: &mut CtComplex, re: &Ibz, im: &Ibz, wbits: i32) {
    ibz_copy(&mut out.re, re);
    ibz_set_bound_ct(&mut out.re, wbits);
    ibz_copy(&mut out.im, im);
    ibz_set_bound_ct(&mut out.im, wbits);
}

fn ct_complex_set_bound(a: &mut CtComplex, wbits: i32) {
    ibz_set_bound_ct(&mut a.re, wbits);
    ibz_set_bound_ct(&mut a.im, wbits);
}

/// Write the Z[i] vector (z1, z2) into column c, and i*(z1, z2) into column c+1.
fn quat_write_zi_column_pair(
    basis: &mut IbzMat4x4,
    c: usize,
    z1: &CtComplex,
    z2: &CtComplex,
    wbits: i32,
) {
    ibz_copy(&mut basis.m[0][c], &z1.re);
    ibz_copy(&mut basis.m[1][c], &z1.im);
    ibz_copy(&mut basis.m[2][c], &z2.re);
    ibz_copy(&mut basis.m[3][c], &z2.im);

    ibz_neg(&mut basis.m[0][c + 1], &z1.im);
    ibz_copy(&mut basis.m[1][c + 1], &z1.re);
    ibz_neg(&mut basis.m[2][c + 1], &z2.im);
    ibz_copy(&mut basis.m[3][c + 1], &z2.re);

    for r in 0..4 {
        ibz_set_bound_ct(&mut basis.m[r][c], wbits);
        ibz_set_bound_ct(&mut basis.m[r][c + 1], wbits);
    }
}

/// C `quat_lll_reduce_O0_ideal`: compute a reduced basis of an O0-ideal given in inert HNF form
/// (denominator 2). `bound` is a public bound in bits on the input coefficients.
///
/// The quaternion norm on the Z[i]-coordinates (z1, z2) is |z1|^2 + p*|z2|^2, so the second
/// coordinate is scaled by isqrt(p) for the reduction while the unscaled one rides along.
/// The output is normalized such that, as a rank-2 Z[i] lattice v1, v2, Re and Im are >= 0 for
/// v1[0] and for the Hermitian inner product <v1, v2>.
pub fn quat_lll_reduce_O0_ideal(
    reduced: &mut QuatLattice,
    hnf: &QuatLattice,
    alg: &QuatAlg,
    bound: i32,
) {
    // 1. the sqrt(p) weight
    let mut s = QB_IBZ_ZEROED;
    ibz_set_from_str(&mut s, QUAT_SQRT_P_HEX, 16);
    ibz_set_bound_ct(&mut s, QUAT_SQRT_P_BITS + 1);
    #[cfg(debug_assertions)]
    {
        // s^2 <= p < (s+1)^2.
        let mut sq = QB_IBZ_ZEROED;
        let mut s1 = QB_IBZ_ZEROED;
        let mut sq1 = QB_IBZ_ZEROED;
        ibz_mul(&mut sq, &s, &s);
        ibz_add_int_and_set_bound(&mut s1, &s, 1, QUAT_SQRT_P_BITS + 2);
        ibz_mul(&mut sq1, &s1, &s1);
        debug_assert!(ibz_cmp(&sq, &alg.p) <= 0);
        debug_assert!(ibz_cmp(&alg.p, &sq1) < 0);
    }

    // 2. widths and trip counts, all PUBLIC
    let in_bits = MAXB(bound, QUAT_SQRT_P_BITS + 1);
    let wbits = DIM2_VAL_BITS(in_bits);
    let hbits = DIM2I_HERM_BITS(in_bits);
    debug_assert!(DIM2_WORK_BITS(in_bits) + 1 <= IBZ_MAX_BITS);
    debug_assert!(hbits <= IBZ_MAX_BITS);

    // 3. the rank-2 Z[i] basis. Columns 1 and 3 of the inert HNF are i times columns 0 and 2
    // modulo the Z[i]-span of column 0, so read 0 and 2 generically as the generating pair.
    let mut aa = CT_COMPLEX_ZEROED;
    let mut bb = CT_COMPLEX_ZEROED;
    let mut cc = CT_COMPLEX_ZEROED;
    let mut dd = CT_COMPLEX_ZEROED;
    let mut ee = CT_COMPLEX_ZEROED;
    let mut ff = CT_COMPLEX_ZEROED;
    ct_complex_from_rows(&mut aa, &hnf.basis.m[0][0], &hnf.basis.m[1][0], wbits);
    ct_complex_from_rows(&mut ee, &hnf.basis.m[2][0], &hnf.basis.m[3][0], wbits);
    ct_complex_from_rows(&mut bb, &hnf.basis.m[0][2], &hnf.basis.m[1][2], wbits);
    ct_complex_from_rows(&mut ff, &hnf.basis.m[2][2], &hnf.basis.m[3][2], wbits);

    // (CC, DD): the SCALED second coordinate, so |z1|^2 + s^2*|z2|^2 stands in for the norm.
    ibz_mul(&mut cc.re, &ee.re, &s);
    ibz_set_bound_ct(&mut cc.re, wbits);
    ibz_mul(&mut cc.im, &ee.im, &s);
    ibz_set_bound_ct(&mut cc.im, wbits);
    ibz_mul(&mut dd.re, &ff.re, &s);
    ibz_set_bound_ct(&mut dd.re, wbits);
    ibz_mul(&mut dd.im, &ff.im, &s);
    ibz_set_bound_ct(&mut dd.im, wbits);

    // 4. reduce
    lehmer_gaussian(
        &mut aa,
        &mut bb,
        &mut cc,
        &mut dd,
        &mut ee,
        &mut ff,
        DIM2I_OUTER_ITS(in_bits),
        in_bits,
    );

    // 4b. Canonize v2 based on the Hermitian inner product.
    let mut h = CT_COMPLEX_ZEROED;
    ct_zi_hermitian(&mut h, &aa, &ee, &bb, &ff, &alg.p, hbits);
    orient_canonical(&mut h, &mut [Some(&mut bb), Some(&mut dd), Some(&mut ff)]);

    #[cfg(debug_assertions)]
    {
        // Recomputed from the final vectors, so this checks H(v1, mu*v2) = mu*H(v1, v2).
        let mut chk = CT_COMPLEX_ZEROED;
        ct_zi_hermitian(&mut chk, &aa, &ee, &bb, &ff, &alg.p, hbits);
        debug_assert!(ibz_is_positive(&chk.re) != 0 && ibz_is_positive(&chk.im) != 0);
        debug_assert!(ibz_bitsize_ct(&aa.re) <= wbits && ibz_bitsize_ct(&aa.im) <= wbits);
        debug_assert!(ibz_bitsize_ct(&bb.re) <= wbits && ibz_bitsize_ct(&bb.im) <= wbits);
        debug_assert!(ibz_bitsize_ct(&ee.re) <= wbits && ibz_bitsize_ct(&ee.im) <= wbits);
        debug_assert!(ibz_bitsize_ct(&ff.re) <= wbits && ibz_bitsize_ct(&ff.im) <= wbits);
    }

    // Set output bounds. Could heuristically be much lower.
    ct_complex_set_bound(&mut aa, wbits);
    ct_complex_set_bound(&mut bb, wbits);
    ct_complex_set_bound(&mut cc, wbits);
    ct_complex_set_bound(&mut dd, wbits);
    ct_complex_set_bound(&mut ee, wbits);
    ct_complex_set_bound(&mut ff, wbits);

    // 5. write the four columns v1, i*v1, v2, i*v2
    quat_write_zi_column_pair(&mut reduced.basis, 0, &aa, &ee, wbits);
    quat_write_zi_column_pair(&mut reduced.basis, 2, &bb, &ff, wbits);
    ibz_copy(&mut reduced.denom, &hnf.denom);
}
