//! The Lehmer Lagrange-Gauss kernel on a 2x2 Gram matrix, and the LDL block it consumes
//! (C: `lll/lll_lg2.c`, `lll/lll_lg2.h`).

use super::lll_config::*;
use super::*;

/// C `quat_lll_gram2_t`: positive-definite binary form [[a,b],[b,c]], scaled by 2^-e.
#[derive(Clone, Copy, Debug)]
pub struct QuatLllGram2 {
    pub a: Ibz,
    pub b: Ibz,
    pub c: Ibz,
    pub e: i32,
}

impl Default for QuatLllGram2 {
    /// C `quat_lll_gram2_t g = { 0 };`
    fn default() -> Self {
        QuatLllGram2 {
            a: QB_IBZ_ZEROED,
            b: QB_IBZ_ZEROED,
            c: QB_IBZ_ZEROED,
            e: 0,
        }
    }
}

// ==== Part 1: materialise the block Gram from the LDL state

const LG_LDL_WBITS: i32 = FP_E_BITS + 16;

/// C `quat_lll_materialise_block`: (a, b, c) = (D_k, mu*D_k, D_{k+1} + mu^2*D_k), truncated to a
/// common scale 2^-e (returned in `out.e`).
pub fn quat_lll_materialise_block(out: &mut QuatLllGram2, dk: &Ibz, dkp1: &Ibz, mu: &Ibz, p: i32) {
    // b_full = mu * D_k
    let mut b_full = QB_IBZ_ZEROED;
    ibz_ct_highmul_p(&mut b_full, mu, dk, p, LG_LDL_WBITS);

    // c_full = D_{k+1} + mu^2 * D_k = D_{k+1} + mu * b_full
    let mut mu_bfull = QB_IBZ_ZEROED;
    let mut c_full = QB_IBZ_ZEROED;
    ibz_ct_highmul_p(&mut mu_bfull, mu, &b_full, p, LG_LDL_WBITS);
    ibz_add_and_set_bound(&mut c_full, dkp1, &mu_bfull, LG_LDL_WBITS);

    let mut sum_ac = QB_IBZ_ZEROED;
    ibz_add_and_set_bound(&mut sum_ac, dk, &c_full, LG_LDL_WBITS + 1);
    let bs = ibz_bitsize_ct(&sum_ac);
    let e = ct_max0(bs - (GRAM_TOT_BITS - 1));

    let max_e: i32 = LG_LDL_WBITS + 1; // public upper bound on e: e <= sum_ac's bound

    ibz_ct_shift(&mut out.a, dk, -e, max_e, GRAM_TOT_BITS);
    ibz_ct_shift(&mut out.b, &b_full, -e, max_e, GRAM_TOT_BITS);
    ibz_ct_shift(&mut out.c, &c_full, -e, max_e, GRAM_TOT_BITS);
    out.e = e;

    debug_assert!(ibz_is_positive(&out.a) != 0 && ibz_is_zero(&out.a) == 0);
    debug_assert!(ibz_is_positive(&out.c) != 0 && ibz_is_zero(&out.c) == 0);
}

// ==== Part 2: Lehmer LG Gram Kernel

/// Bitsize threshold between Euclid or division step.
const THRESHOLD_PARAM: i32 = 29;
/// Bitsize of extraction window.
const EXTRACT_W_PARAM: i32 = 2 * THRESHOLD_PARAM + 3;

/// Proven bound on extra_shift.
const LG_EXTRA_SHIFT_MAX: i32 = (GRAM_TOT_BITS - THRESHOLD_PARAM + 2) / 2;
const _: () = assert!(
    LG_EXTRA_SHIFT_MAX > 0,
    "LG_EXTRA_SHIFT_MAX must be positive"
);

fn fast_log2_ratio(a: u64, b: u64, clz_b: i32) -> i32 {
    let clz_a = (a | 1).leading_zeros() as i32;
    let norm_a = a.wrapping_shl(clz_a as u32) >> 2;
    let norm_b = b.wrapping_shl(clz_b as u32) >> 2;
    let three_b = 3u64.wrapping_mul(norm_b);
    let inc = ((norm_a << 1) >= three_b) as i32; // True if a/b >= 1.5 * 2^k_base
    let dec = ((norm_a << 2) < three_b) as i32; // True if a/b < 0.75 * 2^k_base
    (clz_b - clz_a) + inc - dec
}

/// C `partial_gram_msb`: constant-time MSB-based reduction on the Gram matrix [[a,b],[b,c]].
/// When swap=0 no swaps are performed and it acts purely as a size-reduction.
/// Out: `matrix`, column-based unimodular transform.
///
/// Shifts by data-dependent counts use the x86-64 semantics of the C build (count taken modulo
/// the operand width), which only matters on steps that are masked out.
fn partial_gram_msb(
    mut a: u64,
    mut b: i64,
    mut c: u64,
    matrix: &mut [[i32; 2]; 2],
    swap: u64,
) -> i32 {
    let mut u00: i32 = 1;
    let mut u01: i32 = 0;
    let mut u10: i32 = 0;
    let mut u11: i32 = 1;
    let mut valid_mask: u64 = 0xFFFF_FFFF_FFFF_FFFF;
    let mut valid_steps: i32 = 0;

    let global_swap_mask = ct_mask(swap);
    for _ in 0..(THRESHOLD_PARAM / 2 + 2) {
        // 1. Either is zero
        valid_mask &= !ct_mask(((a == 0) as u64) | ((c == 0) as u64));

        // 2. Conditional negation of b
        // after: b >= 0
        let negate_mask = ct_mask((b < 0) as u64) & valid_mask;
        let b_abs = ct_abs64(b);
        b = b_abs as i64;
        ct_negate_mask_i32_inplace(negate_mask as u32, &mut u00);
        ct_negate_mask_i32_inplace(negate_mask as u32, &mut u10);

        // 2. Conditional swap on length
        // after: a <= c
        let swap_mask = ct_mask((c < a) as u64) & valid_mask;
        valid_mask &= !swap_mask | global_swap_mask;
        let actual_swap = swap_mask & global_swap_mask;
        ct_swap_u64(actual_swap, &mut a, &mut c);
        ct_swap_i32(actual_swap as u32, &mut u00, &mut u01);
        ct_swap_i32(actual_swap as u32, &mut u10, &mut u11);

        // 3. Global stopping condition
        // could be wrong when large_diff as a,b are shifted by 2^2k, 2^k resp.
        valid_mask &= !ct_mask((b_abs.wrapping_mul(2) <= a) as u64);

        // 4. Local stopping condition
        let clz_a = (a | 1).leading_zeros();
        let clz_c = (c | 1).leading_zeros();
        let lim = (64 - EXTRACT_W_PARAM + THRESHOLD_PARAM) as u32;
        valid_mask &= !ct_mask(((clz_a >= lim) as u64) | ((clz_c >= lim) as u64));

        // 5. Shift calculation
        // k such that |b/a - 2^k| is minimal.
        // prevent k < 0 in swap=0 edge case (for defined b << k).
        let mut k = fast_log2_ratio(b_abs, a, clz_a as i32);
        k = ct_max(0, k);

        // 6. Update remainder and matrix
        let t = (b_abs.wrapping_shl((k + 1) as u32) as i64)
            .wrapping_sub(a.wrapping_shl((2 * k) as u32) as i64);
        c = c.wrapping_sub((t as u64) & valid_mask);
        b = (b as u64).wrapping_sub(a.wrapping_shl(k as u32) & valid_mask) as i64;
        u01 = u01.wrapping_sub(((u00 as u32).wrapping_shl(k as u32) & (valid_mask as u32)) as i32);
        u11 = u11.wrapping_sub(((u10 as u32).wrapping_shl(k as u32) & (valid_mask as u32)) as i32);

        // Statistics
        valid_steps += (valid_mask & 1) as i32;
    }

    matrix[0][0] = u00;
    matrix[0][1] = u01;
    matrix[1][0] = u10;
    matrix[1][1] = u11;
    valid_steps
}

fn apply_matrix_2x2_shift(
    a: &mut Ibz,
    b: &mut Ibz,
    c: &mut Ibz,
    m: &[[i32; 2]; 2],
    extra_shift: i32,
    wbits: i32,
) {
    let (m00, m01, m10, m11) = (m[0][0], m[0][1], m[1][0], m[1][1]);

    let c_a0 = m00.wrapping_mul(m00);
    let c_a1 = 2i32.wrapping_mul(m00).wrapping_mul(m10);
    let c_a2 = m10.wrapping_mul(m10);

    let c_b0 = m00.wrapping_mul(m01);
    let c_b1 = m00.wrapping_mul(m11).wrapping_add(m01.wrapping_mul(m10));
    let c_b2 = m10.wrapping_mul(m11);

    let c_c0 = m01.wrapping_mul(m01);
    let c_c1 = 2i32.wrapping_mul(m01).wrapping_mul(m11);
    let c_c2 = m11.wrapping_mul(m11);

    let mut na = QB_IBZ_ZEROED;
    let mut nb = QB_IBZ_ZEROED;
    let mut nc = QB_IBZ_ZEROED;
    let mut t = QB_IBZ_ZEROED;
    ibz_mul_by_int_and_set_bound(&mut na, a, c_a0, wbits);
    ibz_mul_by_int_and_set_bound(&mut t, b, c_a1, wbits);
    qb_add_bound_to(&mut na, &t, wbits);
    ibz_mul_by_int_and_set_bound(&mut t, c, c_a2, wbits);
    qb_add_bound_to(&mut na, &t, wbits);

    let mut a_shifted = QB_IBZ_ZEROED;
    ibz_ct_shl(&mut a_shifted, a, extra_shift, LG_EXTRA_SHIFT_MAX, wbits);
    let mut b_shifted = QB_IBZ_ZEROED;
    ibz_ct_shl(&mut b_shifted, b, extra_shift, LG_EXTRA_SHIFT_MAX, wbits);

    ibz_mul_by_int_and_set_bound(&mut nb, &a_shifted, c_b0, wbits);
    ibz_mul_by_int_and_set_bound(&mut t, b, c_b1, wbits);
    qb_add_bound_to(&mut nb, &t, wbits);
    ibz_mul_by_int_and_set_bound(&mut t, c, c_b2, wbits);
    qb_add_bound_to(&mut nb, &t, wbits);

    ibz_ct_shl(
        &mut a_shifted,
        a,
        2 * extra_shift,
        2 * LG_EXTRA_SHIFT_MAX,
        wbits,
    );
    ibz_mul_by_int_and_set_bound(&mut nc, &a_shifted, c_c0, wbits);
    ibz_mul_by_int_and_set_bound(&mut t, &b_shifted, c_c1, wbits);
    qb_add_bound_to(&mut nc, &t, wbits);
    ibz_mul_by_int_and_set_bound(&mut t, c, c_c2, wbits);
    qb_add_bound_to(&mut nc, &t, wbits);

    ibz_copy(a, &na);
    ibz_copy(b, &nb);
    ibz_copy(c, &nc);
}

fn apply_matrix_to_U_shift(u: &mut [[Ibz; 2]; 2], m: &[[i32; 2]; 2], extra_shift: i32) {
    let mut nu00 = QB_IBZ_ZEROED;
    let mut nu10 = QB_IBZ_ZEROED;
    let mut nu01 = QB_IBZ_ZEROED;
    let mut nu11 = QB_IBZ_ZEROED;
    let mut t = QB_IBZ_ZEROED;
    ibz_mul_by_int_and_set_bound(&mut nu00, &u[0][0], m[0][0], FP_U_BITS);
    ibz_mul_by_int_and_set_bound(&mut t, &u[0][1], m[1][0], FP_U_BITS);
    qb_add_bound_to(&mut nu00, &t, FP_U_BITS);

    ibz_mul_by_int_and_set_bound(&mut nu10, &u[1][0], m[0][0], FP_U_BITS);
    ibz_mul_by_int_and_set_bound(&mut t, &u[1][1], m[1][0], FP_U_BITS);
    qb_add_bound_to(&mut nu10, &t, FP_U_BITS);

    let mut u_shifted = QB_IBZ_ZEROED;
    ibz_ct_shl(
        &mut u_shifted,
        &u[0][0],
        extra_shift,
        LG_EXTRA_SHIFT_MAX,
        FP_U_BITS,
    );
    ibz_mul_by_int_and_set_bound(&mut nu01, &u_shifted, m[0][1], FP_U_BITS);
    ibz_mul_by_int_and_set_bound(&mut t, &u[0][1], m[1][1], FP_U_BITS);
    qb_add_bound_to(&mut nu01, &t, FP_U_BITS);

    ibz_ct_shl(
        &mut u_shifted,
        &u[1][0],
        extra_shift,
        LG_EXTRA_SHIFT_MAX,
        FP_U_BITS,
    );
    ibz_mul_by_int_and_set_bound(&mut nu11, &u_shifted, m[0][1], FP_U_BITS);
    ibz_mul_by_int_and_set_bound(&mut t, &u[1][1], m[1][1], FP_U_BITS);
    qb_add_bound_to(&mut nu11, &t, FP_U_BITS);

    ibz_copy(&mut u[0][0], &nu00);
    ibz_copy(&mut u[1][0], &nu10);
    ibz_copy(&mut u[0][1], &nu01);
    ibz_copy(&mut u[1][1], &nu11);
}

/// C `quat_lll_gram_lehmer`: Lagrange-Gauss reduce a positive-definite binary form in place,
/// returning the unimodular transform `u` (column convention, bound `FP_U_BITS`).
/// `outer_iters` is a public trip count.
pub fn quat_lll_gram_lehmer(g: &mut QuatLllGram2, u: &mut [[Ibz; 2]; 2], outer_iters: i32) {
    let mut m = [[0i32; 2]; 2];

    ibz_set(&mut u[0][0], 1, 2);
    ibz_set(&mut u[0][1], 0, 2);
    ibz_set(&mut u[1][0], 0, 2);
    ibz_set(&mut u[1][1], 1, 2);
    ibz_set_bound_ct(&mut u[0][0], FP_U_BITS);
    ibz_set_bound_ct(&mut u[0][1], FP_U_BITS);
    ibz_set_bound_ct(&mut u[1][0], FP_U_BITS);
    ibz_set_bound_ct(&mut u[1][1], FP_U_BITS);

    ibz_set_bound_ct(&mut g.a, GRAM_WORK_BITS);
    ibz_set_bound_ct(&mut g.b, GRAM_WORK_BITS);
    ibz_set_bound_ct(&mut g.c, GRAM_WORK_BITS);

    // Gram Matrix [[A,B],[B,C]]
    for _ in 0..outer_iters {
        // 1. Swap if C < A
        let mut diff = QB_IBZ_ZEROED;
        ibz_sub(&mut diff, &g.c, &g.a);
        let borrow: u64 = qb_neg_mask(&diff);
        ibz_cswap(&mut g.a, &mut g.c, borrow);
        qb_cswap_pair(&mut u[0], borrow);
        qb_cswap_pair(&mut u[1], borrow);

        // 2. Determine shift/MSB extraction
        let bits_a = ibz_bitsize_ct(&g.a);
        let bits_c = ibz_bitsize_ct(&g.c);
        let rho = bits_c - bits_a; // size difference
        let large_diff = (rho >= THRESHOLD_PARAM) as i32;
        let bits_from_c = ct_max(bits_c - EXTRACT_W_PARAM, 0);
        let extra_shift = ct_select32(large_diff, (rho - THRESHOLD_PARAM + 2) / 2, 0);
        let bits_from_a = ct_select32(large_diff, bits_from_c - 2 * extra_shift, bits_from_c);
        let bits_from_b = ct_select32(large_diff, bits_from_c - extra_shift, bits_from_c);

        // 3. Extract MSB
        let pa = ibz_extract_u64(&g.a, bits_from_a);
        let pb = ibz_extract_i64(&g.b, bits_from_b);
        let pc = ibz_extract_u64(&g.c, bits_from_c);

        // 5. Partial xgcd on MSB's.
        partial_gram_msb(pa, pb, pc, &mut m, (large_diff == 0) as u64);

        // 6. Apply transform globally
        apply_matrix_2x2_shift(
            &mut g.a,
            &mut g.b,
            &mut g.c,
            &m,
            extra_shift,
            GRAM_WORK_BITS,
        );
        apply_matrix_to_U_shift(u, &m, extra_shift);
    }

    ibz_set_bound_ct(&mut u[0][0], FP_U_BITS);
    ibz_set_bound_ct(&mut u[0][1], FP_U_BITS);
    ibz_set_bound_ct(&mut u[1][0], FP_U_BITS);
    ibz_set_bound_ct(&mut u[1][1], FP_U_BITS);
}

/// `ibz_cswap(&row[0], &row[1], mask)` on a row of a 2x2 array.
#[inline]
fn qb_cswap_pair(row: &mut [Ibz; 2], mask: u64) {
    let (x, y) = row.split_at_mut(1);
    ibz_cswap(&mut x[0], &mut y[0], mask);
}
