//! Constant-time Lagrange-Gauss reduction of rank-2 lattices over Z (C: `lll/lehmer_xgcd.c`).

use super::lll_config::*;
use super::*;

/// C `partial_xgcd_msb`: constant-time MSB-based reduction.
fn partial_xgcd_msb(
    mut a: u64,
    mut b: u64,
    sqrta: u64,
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
    for _ in 0..(DIM2_THRESHOLD + 1) {
        // 1. Either is zero
        valid_mask &= !ct_mask(((a == 0) as u64) | ((b == 0) as u64));

        // 2. Conditional swap
        let swap_mask = ct_mask((a < b) as u64) & valid_mask;
        valid_mask &= !swap_mask | global_swap_mask;
        let actual_swap = swap_mask & global_swap_mask;
        ct_swap_u64(actual_swap, &mut a, &mut b);
        ct_swap_i32(actual_swap as u32, &mut u00, &mut u10);
        ct_swap_i32(actual_swap as u32, &mut u01, &mut u11);

        // 3. Global stopping condition
        valid_mask &= !ct_mask((b < sqrta) as u64);

        // 4. Local stopping condition
        let lza: u32 = (a | 1).leading_zeros();
        let lzb: u32 = (b | 1).leading_zeros();
        valid_mask &= !ct_mask(
            ((lza > DIM2_THRESHOLD as u32) as u64) | ((lzb > DIM2_THRESHOLD as u32) as u64),
        );

        // 5. Shift calculation
        // k = floor(log_2(lza) - log_2(lzb)).
        // prevent k < 0 in swap=0 edge case (for defined b << k).
        let mut k: u32 = lzb.wrapping_sub(lza) & (valid_mask as u32);
        let b_shifted = b.wrapping_shl(k);
        k = k.wrapping_sub((1 & ct_mask((b_shifted > a) as u64)) as u32);
        k &= valid_mask as u32;

        // 6. Update remainder and matrix
        a = a.wrapping_sub(b.wrapping_shl(k) & valid_mask);
        u00 = u00.wrapping_sub(((u10 as u32).wrapping_shl(k) & (valid_mask as u32)) as i32);
        u01 = u01.wrapping_sub(((u11 as u32).wrapping_shl(k) & (valid_mask as u32)) as i32);

        // Statistics
        valid_steps += (valid_mask & 1) as i32;
    }

    matrix[0][0] = u00;
    matrix[0][1] = u01;
    matrix[1][0] = u10;
    matrix[1][1] = u11;
    valid_steps
}

/// window(x, off) == x / 2^off, for off of either sign: extract at max(off, 0),
/// then shift up by max(-off, 0).
fn lg_window_u64(x: &Ibz, off: i32) -> u64 {
    ibz_extract_u64(x, ct_max0(off)).wrapping_shl(ct_max0(off.wrapping_neg()) as u32)
}

fn lg_window_i64(x: &Ibz, off: i32) -> i64 {
    (ibz_extract_i64(x, ct_max0(off)) as u64).wrapping_shl(ct_max0(off.wrapping_neg()) as u32)
        as i64
}

/// Apply the int32 transform M to the pair (A, B), with an extra left shift of `extra_shift` on
/// the off-diagonal term. `t1`, `t2` are caller-provided scratch.
fn ct_apply_matrix(
    a: &mut Ibz,
    b: &mut Ibz,
    m: &[[i32; 2]; 2],
    extra_shift: i32,
    t1: &mut Ibz,
    t2: &mut Ibz,
    det_bits: i32,
) {
    let wbits = DIM2_WORK_BITS(det_bits);
    let vbits = DIM2_VAL_BITS(det_bits);

    ibz_mul_by_int_and_set_bound(t1, a, m[1][0], wbits);
    ibz_ct_shl(t2, b, extra_shift, DIM2_SHIFT_MAX(det_bits), wbits);
    qb_mul_int_bound_by(t2, m[0][1], wbits);
    qb_mul_int_bound_by(a, m[0][0], wbits);
    qb_add_bound_to(a, t2, vbits);
    qb_mul_int_bound_by(b, m[1][1], wbits);
    qb_add_bound_to(b, t1, vbits);
}

/// A += mu * (B << extra_shift)
fn ct_size_reduce(a: &mut Ibz, b: &Ibz, mu: i32, extra_shift: i32, t1: &mut Ibz, det_bits: i32) {
    ibz_ct_shl(
        t1,
        b,
        extra_shift,
        DIM2_SHIFT_MAX(det_bits),
        DIM2_WORK_BITS(det_bits),
    );
    qb_mul_int_bound_by(t1, mu, DIM2_WORK_BITS(det_bits));
    qb_add_bound_to(a, t1, DIM2_VAL_BITS(det_bits));
}

/// C `partial_xgcd_lehmer`. Expects HNF form, A >= 0, B >= 0, CC = 0, DD > 0, and
/// det = AA*DD <= 2^det_bits.
fn partial_xgcd_lehmer(
    aa: &mut Ibz,
    bb: &mut Ibz,
    cc: &mut Ibz,
    dd: &mut Ibz,
    outer_iters: i32,
    det_bits: i32,
) {
    let mut m = [[0i32; 2]; 2];
    let mut tt1 = QB_IBZ_ZEROED;
    let mut tt2 = QB_IBZ_ZEROED;

    let mut det = QB_IBZ_ZEROED;
    ibz_mul(&mut det, aa, dd);
    debug_assert!(ibz_bitsize_ct(&det) <= det_bits);
    ibz_set_bound_ct(&mut det, DIM2_VAL_BITS(det_bits));
    let ba = ibz_bitsize_ct(&det);
    let shift_2k: i32 = (ba - DIM2_THRESHOLD) & !1i32; // round DOWN to even; may be < 0
    let shift_k: i32 = shift_2k / 2; // exact: shift_2k is even
    let a_trunc = lg_window_u64(&det, shift_2k) as u32;
    let sqrta_trunc: u64 = ct_isqrt_32(a_trunc);

    for _ in 0..outer_iters {
        // 1. Swap if A < B
        let mut diff = QB_IBZ_ZEROED;
        ibz_sub(&mut diff, aa, bb);
        let borrow = qb_neg_mask(&diff);
        ibz_cswap(aa, bb, borrow);
        ibz_cswap(cc, dd, borrow);

        // 2. Determine shift/MSB extraction
        let bits_a = ibz_bitsize_ct(aa);
        let bits_b = ibz_bitsize_ct(bb);
        let rho = bits_a - bits_b + 1; // size difference
        let bits_from_a = bits_a - DIM2_W;
        let large_diff = (rho >= DIM2_THRESHOLD) as i32;
        let bits_from_b = ct_select32(
            large_diff,
            bits_b - (DIM2_W - DIM2_THRESHOLD + 1),
            bits_from_a,
        );
        let extra_shift = ct_select32(large_diff, rho - DIM2_THRESHOLD, 0);

        // 3. Extract MSB
        let pa = lg_window_u64(aa, bits_from_a);
        let pb = lg_window_u64(bb, bits_from_b);

        // 4. Compute approximation of sqrt(a) >> bits_from_b.
        let diff_sh = bits_from_b - shift_k;
        let shift_right = ct_min(16, ct_max0(diff_sh));
        let mut psqrta: i64 = (sqrta_trunc >> shift_right) as i64;
        let shift_left = ct_select32((diff_sh <= -48) as i32, 0, ct_max0(-diff_sh));
        psqrta = (psqrta as u64).wrapping_shl(shift_left as u32) as i64;
        psqrta = ((psqrta as u64) | ct_mask((diff_sh <= -48) as u64)) as i64;

        // 5. Partial xgcd on MSB's.
        let _ = partial_xgcd_msb(pa, pb, psqrta as u64, &mut m, (large_diff == 0) as u64);

        // 6. Apply transform globally
        ct_apply_matrix(aa, bb, &m, extra_shift, &mut tt1, &mut tt2, det_bits);
        ct_apply_matrix(cc, dd, &m, extra_shift, &mut tt1, &mut tt2, det_bits);

        // 7. Bring back to normal form A >= 0, B >= 0.
        {
            let neg_a_mask = qb_neg_mask(aa);
            qb_cneg_inplace(aa, neg_a_mask);
            qb_cneg_inplace(cc, neg_a_mask);
        }
        {
            let neg_b_mask = qb_neg_mask(bb);
            qb_cneg_inplace(bb, neg_b_mask);
            qb_cneg_inplace(dd, neg_b_mask);
        }

        debug_assert!(ibz_bitsize_ct(aa) < DIM2_VAL_BITS(det_bits));
        debug_assert!(ibz_bitsize_ct(bb) < DIM2_VAL_BITS(det_bits));
        debug_assert!(ibz_bitsize_ct(cc) < DIM2_VAL_BITS(det_bits));
        debug_assert!(ibz_bitsize_ct(dd) < DIM2_VAL_BITS(det_bits));
    }
}

/// C `sizered_msb`: size reduce v_2 = (a,c) by v_1 = (b,d).
/// Returns k such that v_2' = v_2 - k * v_1 is size-reduced.
fn sizered_msb(a: u64, b: u64, c: i64, d: i64) -> i32 {
    // __builtin_clrsbll(x): number of leading redundant sign bits.
    let dd = d | 1;
    let clrsb = ((dd ^ (dd >> 63)) as u64).leading_zeros() as i32 - 1;
    let v1_shift = ct_min((b | 1).leading_zeros() as i32 - 1, clrsb);
    let b_shifted: i64 = b.wrapping_shl(v1_shift as u32) as i64;
    let d_shifted: i64 = (d as u64).wrapping_shl(v1_shift as u32) as i64;
    let num: i64 =
        (ct_mul_high(a as i64, b_shifted) >> 1).wrapping_add(ct_mul_high(c, d_shifted) >> 1);
    let denom: i64 =
        (ct_mul_high(b as i64, b_shifted) >> 1).wrapping_add(ct_mul_high(d, d_shifted) >> 1);

    let mut num_abs: u64 = 0;
    let mut num_sign: u64 = 0;
    ct_abs_sign_i64(num, &mut num_abs, &mut num_sign);
    let k_abs = ct_div_unsigned_nonzero(
        num_abs.wrapping_mul(2).wrapping_add(denom as u64),
        (denom as u64).wrapping_mul(2),
    );
    let mask: u64 = (num_sign & 1).wrapping_neg();
    let signed_u: u64 = (k_abs ^ mask).wrapping_add(num_sign);
    let k: i64 = signed_u as i64;
    (k as i32).wrapping_neg()
}

/// C `sizered_lehmer`: postprocessing after `partial_xgcd_lehmer`.
fn sizered_lehmer(
    aa: &mut Ibz,
    bb: &mut Ibz,
    cc: &mut Ibz,
    dd: &mut Ibz,
    outer_iters: i32,
    det_bits: i32,
) {
    let mut tt1 = QB_IBZ_ZEROED;

    for _ in 0..outer_iters {
        // 1. Select correct shifts
        let bits_a = ibz_bitsize_ct(aa);
        let bits_b = ibz_bitsize_ct(bb);
        let bits_c = ibz_bitsize_ct(cc);
        let bits_d = ibz_bitsize_ct(dd);

        let bits_v1 = ct_max(bits_b, bits_d);
        let bits_v2 = ct_max(bits_a, bits_c);
        let bits_max = ct_max(bits_v1, bits_v2);
        let rho = bits_max - bits_v1 + 1; // size difference

        let bits_from_v2 = bits_max - DIM2_W;
        let large_diff = (rho >= DIM2_THRESHOLD) as i32;
        let bits_from_v1 = ct_select32(
            large_diff,
            bits_v1 - (DIM2_W - DIM2_THRESHOLD + 1),
            bits_from_v2,
        );
        let extra_shift = ct_select32(large_diff, rho - DIM2_THRESHOLD, 0);

        // 2. Extract MSB's
        let pa = lg_window_u64(aa, bits_from_v2);
        let pb = lg_window_u64(bb, bits_from_v1);
        let pc = lg_window_i64(cc, bits_from_v2);
        let pd = lg_window_i64(dd, bits_from_v1);

        // 3. Partial size-reduction on MSB's
        let mu = sizered_msb(pa, pb, pc, pd);

        // 4. Apply to global values
        ct_size_reduce(aa, bb, mu, extra_shift, &mut tt1, det_bits);
        ct_size_reduce(cc, dd, mu, extra_shift, &mut tt1, det_bits);

        // 5. Normalize such that A >= 0 and B >= 0.
        {
            let neg_a_mask = qb_neg_mask(aa);
            qb_cneg_inplace(aa, neg_a_mask);
            qb_cneg_inplace(cc, neg_a_mask);
        }
        {
            let neg_b_mask = qb_neg_mask(bb);
            qb_cneg_inplace(bb, neg_b_mask);
            qb_cneg_inplace(dd, neg_b_mask);
        }

        debug_assert!(ibz_bitsize_ct(aa) < DIM2_VAL_BITS(det_bits));
        debug_assert!(ibz_bitsize_ct(bb) < DIM2_VAL_BITS(det_bits));
        debug_assert!(ibz_bitsize_ct(cc) < DIM2_VAL_BITS(det_bits));
        debug_assert!(ibz_bitsize_ct(dd) < DIM2_VAL_BITS(det_bits));
    }
}

/// C `quat_lll_dim2_short_basis`: constant-time Lagrange-Gauss reduction of a rank-2 lattice
/// over Z given by a 2x2 basis in HNF form [[A/g, 0], [B, g]], det = A <= 2^det_bits
/// (`det_bits` is a public bound).
pub fn quat_lll_dim2_short_basis(reduced: &mut IbzMat2x2, basis: &IbzMat2x2, det_bits: i32) {
    debug_assert!(DIM2_WORK_BITS(det_bits) + 1 <= IBZ_MAX_BITS);

    // Number of outer iterations, currently set heuristically.
    let outer_iters = DIM2_OUTER_ITS(det_bits);

    // 1. Copy matrix to be reduced in-place
    for i in 0..2 {
        for j in 0..2 {
            ibz_copy(&mut reduced.m[i][j], &basis.m[i][j]);
            ibz_set_bound_ct(&mut reduced.m[i][j], DIM2_VAL_BITS(det_bits));
        }
    }

    // 2. Partial xgcd-based reduction
    // Two extra size-reductions are required to make the partial_xgcd approach fully size-reduced.
    {
        let [[m00, m01], [m10, m11]] = &mut reduced.m;
        partial_xgcd_lehmer(m00, m01, m10, m11, outer_iters, det_bits);
        sizered_lehmer(m00, m01, m10, m11, outer_iters, det_bits);
        sizered_lehmer(m01, m00, m11, m10, 1, det_bits);
    }

    // 3. Swap based on norm
    let bits_a = ibz_bitsize_ct(&reduced.m[0][0]);
    let bits_b = ibz_bitsize_ct(&reduced.m[0][1]);
    let bits_c = ibz_bitsize_ct(&reduced.m[1][0]);
    let bits_d = ibz_bitsize_ct(&reduced.m[1][1]);
    let bits_v1 = ct_max(bits_b, bits_d);
    let bits_v2 = ct_max(bits_a, bits_c);
    let bits_max = ct_max(bits_v1, bits_v2);
    let bits_from_vecs = ct_select32((bits_max >= DIM2_W) as i32, bits_max - DIM2_W, 0);
    let mut pa = ibz_extract_i64(&reduced.m[0][0], bits_from_vecs);
    let mut pb = ibz_extract_i64(&reduced.m[0][1], bits_from_vecs);
    let mut pc = ibz_extract_i64(&reduced.m[1][0], bits_from_vecs);
    let mut pd = ibz_extract_i64(&reduced.m[1][1], bits_from_vecs);
    // Shift to prevent highmul issues with very small entries.
    let up = ct_max0(DIM2_W - 1 - bits_max) as u32;
    pa = (pa as u64).wrapping_shl(up) as i64;
    pb = (pb as u64).wrapping_shl(up) as i64;
    pc = (pc as u64).wrapping_shl(up) as i64;
    pd = (pd as u64).wrapping_shl(up) as i64;
    let norm_v1: u64 = ct_sqr_high(pa).wrapping_add(ct_sqr_high(pc));
    let norm_v2: u64 = ct_sqr_high(pb).wrapping_add(ct_sqr_high(pd));
    let swap_mask = ct_mask((norm_v1 > norm_v2) as u64);
    {
        let [[m00, m01], [m10, m11]] = &mut reduced.m;
        ibz_cswap(m00, m01, swap_mask);
        ibz_cswap(m10, m11, swap_mask);
    }
}

/// C `quat_lll_dim2_sumofsquares`: given a prime p and 0 < r < p with r^2 == -1 mod p, output
/// 0 <= x, y < p with x^2 + y^2 == p.
pub fn quat_lll_dim2_sumofsquares(x: &mut Ibz, y: &mut Ibz, p: &Ibz, r: &Ibz) {
    // The shape here is [[p, 0], [r, 1]], so det == p
    let det_bits = MAXB(ibz_get_bound(p), ibz_get_bound(r));

    debug_assert!(DIM2_WORK_BITS(det_bits) + 1 <= IBZ_MAX_BITS);
    // Heuristic, see quat_lll_dim2_short_basis
    let outer_iters = DIM2_OUTER_ITS(det_bits);

    // 1. Setup matrix to be reduced
    let mut basis = IbzMat2x2 {
        m: [[QB_IBZ_ZEROED; 2]; 2],
    };
    ibz_copy(&mut basis.m[0][0], p);
    ibz_copy(&mut basis.m[0][1], r);
    ibz_set_bound_ct(&mut basis.m[0][0], DIM2_VAL_BITS(det_bits));
    ibz_set_bound_ct(&mut basis.m[0][1], DIM2_VAL_BITS(det_bits));
    ibz_set(&mut basis.m[1][0], 0, 2);
    ibz_set(&mut basis.m[1][1], 1, 2);
    ibz_set_bound_ct(&mut basis.m[1][0], DIM2_VAL_BITS(det_bits));
    ibz_set_bound_ct(&mut basis.m[1][1], DIM2_VAL_BITS(det_bits));

    // 2. Partial xgcd-based reduction
    {
        let [[m00, m01], [m10, m11]] = &mut basis.m;
        partial_xgcd_lehmer(m00, m01, m10, m11, outer_iters, det_bits);
    }

    ibz_abs(x, &basis.m[0][1]);
    ibz_abs(y, &basis.m[1][1]);
}
