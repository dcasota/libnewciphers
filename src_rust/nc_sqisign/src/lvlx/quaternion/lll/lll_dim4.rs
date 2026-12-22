//! Dimension-4 constant-time LLL + Minkowski reduction on the dual LDL state of an ideal
//! (C: `lll/lll_dim4.c`).

use super::lll_config::*;
use super::lll_lg2::*;
use super::*;

/// C `fp_ldl_t`.
struct FpLdl {
    /// raw, bound FP_E_BITS
    D: [Ibz; 4],
    /// scale 2^P, bound FP_L_BITS, L[j][j] = 1<<P
    L: [[Ibz; 4]; 4],
    /// exact, bound FP_U_BITS -- the accumulated inverse transform
    Ainv: [[Ibz; 4]; 4],
}

/// C `ct_mk_result_t`.
struct CtMkResult {
    /// selected candidates' t-coefficients (row i = candidate i)
    T: [[i8; 4]; 4],
    /// = Ainv * T^-1, bound QUAT_AINV_BITS (= FP_U_BITS + 32)
    Ainv_total: [[Ibz; 4]; 4],
    G: [[Ibz; 4]; 4],
}

// ==== Part 1: LDL state -- dual init, block update, size reduction

/// L[i][j] := -X/(2N) at scale 2^P, via the shared reciprocal R.
fn set_neg_ratio(out: &mut Ibz, x: &Ibz, r: &Ibz, s2n: i32, max_shift: i32) {
    let mut ratio = QB_IBZ_ZEROED;
    let mut neg = QB_IBZ_ZEROED;
    ibz_ct_highmul_s(&mut ratio, x, r, -s2n, max_shift, FP_E_BITS);
    ibz_neg(&mut neg, &ratio);
    ibz_set_bound_ct(&mut neg, FP_E_BITS);
    ibz_copy(out, &neg);
}

/// C `fp_ldl_init_dual`: closed-form dual LDL from the HNF (2N, B, C, Dq, E, p):
/// D = ((2N)^2, (2N)^2, p, p), and the dual L has only
///   L[2][0] = -E/(2N), L[2][1] = -Dq/(2N), L[3][0] = -C/(2N), L[3][1] = -B/(2N).
/// Ainv is initialised to the identity.
#[allow(clippy::too_many_arguments)]
fn fp_ldl_init_dual(
    st: &mut FpLdl,
    two_n: &Ibz,
    b: &Ibz,
    c: &Ibz,
    dq: &Ibz,
    e: &Ibz,
    p: &Ibz,
    pp: i32,
) {
    for row in st.L.iter_mut() {
        for x in row.iter_mut() {
            ibz_set(x, 0, 2);
            ibz_set_bound_ct(x, FP_L_BITS);
        }
    }
    for (i, row) in st.L.iter_mut().enumerate() {
        let lii = &mut row[i];
        ibz_set(lii, 1, 2);
        let t = *lii;
        ibz_mul_2exp(lii, &t, pp as u32);
        ibz_set_bound_ct(lii, FP_L_BITS);
    }

    // FP_D_SHIFT: floor-right-shift D entries by the same public amount.
    let mut two_n_sq = QB_IBZ_ZEROED;
    ibz_mul(&mut two_n_sq, two_n, two_n);
    let t = two_n_sq;
    ibz_ct_shift(&mut two_n_sq, &t, -FP_D_SHIFT, FP_D_SHIFT, FP_E_BITS);
    ibz_copy(&mut st.D[0], &two_n_sq);
    ibz_copy(&mut st.D[1], &two_n_sq);
    let mut p_local = QB_IBZ_ZEROED;
    ibz_copy(&mut p_local, p);
    let t = p_local;
    ibz_ct_shift(&mut p_local, &t, -FP_D_SHIFT, FP_D_SHIFT, FP_E_BITS);
    ibz_copy(&mut st.D[2], &p_local);
    ibz_copy(&mut st.D[3], &p_local);

    // Compute fixed-point representation of 1/2N once.
    let mut r = QB_IBZ_ZEROED;
    let mut s2n: i32 = 0;
    ibz_ct_fp_recip(&mut r, &mut s2n, two_n, pp, FP_NR_ROUNDS);
    let max_shift = ibz_get_bound(two_n);
    set_neg_ratio(&mut st.L[2][0], e, &r, s2n, max_shift);
    set_neg_ratio(&mut st.L[2][1], dq, &r, s2n, max_shift);
    set_neg_ratio(&mut st.L[3][0], c, &r, s2n, max_shift);
    set_neg_ratio(&mut st.L[3][1], b, &r, s2n, max_shift);

    // initialize Ainv (inverse unimodular transform)
    for (i, row) in st.Ainv.iter_mut().enumerate() {
        for (j, x) in row.iter_mut().enumerate() {
            ibz_set(x, if i == j { 1 } else { 0 }, 2);
            ibz_set_bound_ct(x, FP_U_BITS);
        }
    }

    // The HNF off-diagonals are not required to be reduced mod 2N, so L may come out
    // of the closed form not size-reduced. Establish |L[r][j]| <= 2^(P-1) before the tours.
    fp_size_reduce_from(st, 0, pp);
}

/// `out = a * b` followed by `ibz_set_bound_ct(out, bound)`.
#[inline]
fn mul_sb(out: &mut Ibz, a: &Ibz, b: &Ibz, bound: i32) {
    ibz_mul(out, a, b);
    ibz_set_bound_ct(out, bound);
}

/// C `fp_update_block`: apply the 2x2 unimodular transform U (column convention) to block
/// (k, k+1) of the LDL state, updating D, L and Ainv.
fn fp_update_block(st: &mut FpLdl, k: usize, u: &[[Ibz; 2]; 2], pp: i32) {
    let kp1 = k + 1;

    // Capture old values before it is overwritten below.
    let mut mu_old = QB_IBZ_ZEROED;
    ibz_copy(&mut mu_old, &st.L[kp1][k]);
    ibz_set_bound_ct(&mut mu_old, FP_L_BITS);

    // Set bounds
    let mut u00 = QB_IBZ_ZEROED;
    let mut u01 = QB_IBZ_ZEROED;
    let mut u10 = QB_IBZ_ZEROED;
    let mut u11 = QB_IBZ_ZEROED;
    ibz_copy(&mut u00, &u[0][0]);
    ibz_set_bound_ct(&mut u00, BLOCK_U_BITS);
    ibz_copy(&mut u01, &u[0][1]);
    ibz_set_bound_ct(&mut u01, BLOCK_U_BITS);
    ibz_copy(&mut u10, &u[1][0]);
    ibz_set_bound_ct(&mut u10, BLOCK_U_BITS);
    ibz_copy(&mut u11, &u[1][1]);
    ibz_set_bound_ct(&mut u11, BLOCK_U_BITS);

    let mut t1 = QB_IBZ_ZEROED;
    let mut t2 = QB_IBZ_ZEROED;
    let mut det = QB_IBZ_ZEROED;
    mul_sb(&mut t1, &u00, &u11, 2 * BLOCK_U_BITS);
    mul_sb(&mut t2, &u01, &u10, 2 * BLOCK_U_BITS);
    ibz_sub(&mut det, &t1, &t2);
    ibz_set_bound_ct(&mut det, 32);
    debug_assert!(ibz_cmp_int32(&det, 1) == 0 || ibz_cmp_int32(&det, -1) == 0);
    let negate_det: u64 = ibz_ct_lt_mask(&det, &IBZ_CONST_ZERO); // det == -1

    // STEP 1: local 2x2 Gram in orthogonalised space.
    // eta0 = u00 * 2^P + u10 * mu_old
    let mut s0 = QB_IBZ_ZEROED;
    let mut m0 = QB_IBZ_ZEROED;
    let mut eta0 = QB_IBZ_ZEROED;
    ibz_mul_2exp(&mut s0, &u00, pp as u32);
    ibz_mul(&mut m0, &mu_old, &u10);
    ibz_add(&mut eta0, &s0, &m0);
    debug_assert!(ibz_bitsize_ct(&eta0) <= pp + 1);
    ibz_set_bound_ct(&mut eta0, pp + 2);

    // eta1 = u01 * 2^P + u11 * mu_old
    let mut s1 = QB_IBZ_ZEROED;
    let mut m1 = QB_IBZ_ZEROED;
    let mut eta1 = QB_IBZ_ZEROED;
    ibz_mul_2exp(&mut s1, &u01, pp as u32);
    ibz_set_bound_ct(&mut s1, FP_L_BITS);
    ibz_mul(&mut m1, &mu_old, &u11);
    ibz_add(&mut eta1, &s1, &m1);
    ibz_set_bound_ct(&mut m1, FP_L_BITS);
    ibz_set_bound_ct(&mut eta1, FP_L_BITS);
    debug_assert!(ibz_bitsize_ct(&eta1) <= pp + 1);

    // eta0_sq = eta0^2 / 2^P
    let mut eta0_sq = QB_IBZ_ZEROED;
    ibz_ct_highmul_p(&mut eta0_sq, &eta0, &eta0, pp, pp + 2);
    debug_assert!(ibz_bitsize_ct(&eta0_sq) <= pp + 1);

    // g00 = eta0^2 * D[k] + u10^2 * D[k+1]
    let mut g00 = QB_IBZ_ZEROED;
    let mut g01 = QB_IBZ_ZEROED;
    {
        let mut term1 = QB_IBZ_ZEROED;
        let mut term2 = QB_IBZ_ZEROED;
        ibz_ct_highmul_p(&mut term1, &eta0_sq, &st.D[k], pp, FP_E_BITS);
        mul_sb(&mut term2, &st.D[kp1], &u10, FP_E_BITS);
        let t = term2;
        mul_sb(&mut term2, &t, &u10, FP_E_BITS);
        ibz_add(&mut g00, &term1, &term2);
        ibz_set_bound_ct(&mut g00, FP_E_BITS);
    }
    // g01 = eta0 * eta1 * D[k] + u10 * u11 * D[k+1]
    {
        let mut eta0_eta1 = QB_IBZ_ZEROED;
        let mut term1 = QB_IBZ_ZEROED;
        let mut term2 = QB_IBZ_ZEROED;
        ibz_ct_highmul_p(&mut eta0_eta1, &eta0, &eta1, pp, FP_E_BITS);
        ibz_ct_highmul_p(&mut term1, &eta0_eta1, &st.D[k], pp, FP_E_BITS);
        mul_sb(&mut term2, &st.D[kp1], &u10, FP_E_BITS);
        let t = term2;
        mul_sb(&mut term2, &t, &u11, FP_E_BITS);
        ibz_add(&mut g01, &term1, &term2);
        ibz_set_bound_ct(&mut g01, FP_E_BITS);
    }

    // STEP 2: update diagonal norms and the block coefficient.
    let mut inv_g00 = QB_IBZ_ZEROED;
    let mut s_g00: i32 = 0;
    ibz_ct_fp_recip(&mut inv_g00, &mut s_g00, &g00, pp, FP_NR_ROUNDS);

    // L[k][k+1] = g01*2^P/g00
    let mut new_mu = QB_IBZ_ZEROED;
    ibz_ct_highmul_s(&mut new_mu, &g01, &inv_g00, -s_g00, FP_L_BITS, FP_L_BITS);

    // D[k+1] = (old_Dk * old_Dkp1) / g00
    let mut temp_inv = QB_IBZ_ZEROED;
    ibz_ct_highmul_s(
        &mut temp_inv,
        &st.D[k + 1],
        &inv_g00,
        -s_g00,
        FP_E_BITS,
        FP_E_BITS,
    );
    let dk = st.D[k];
    ibz_ct_highmul_p(&mut st.D[kp1], &temp_inv, &dk, pp, FP_E_BITS);

    ibz_copy(&mut st.D[k], &g00);
    ibz_set_bound_ct(&mut st.D[k], FP_E_BITS);
    debug_assert!(ibz_is_positive(&st.D[k]) != 0 && ibz_is_zero(&st.D[k]) == 0);
    debug_assert!(ibz_is_positive(&st.D[kp1]) != 0 && ibz_is_zero(&st.D[kp1]) == 0);
    ibz_copy(&mut st.L[kp1][k], &new_mu);
    ibz_set_bound_ct(&mut st.L[kp1][k], FP_L_BITS);

    // STEP 3: left-tail projections (j < k).
    for j in 0..k {
        // L[k][j]
        let mut a1 = QB_IBZ_ZEROED;
        let mut a2 = QB_IBZ_ZEROED;
        let mut new_lk = QB_IBZ_ZEROED;
        mul_sb(&mut a1, &st.L[k][j], &u00, FP_L_BITS);
        mul_sb(&mut a2, &st.L[kp1][j], &u10, FP_L_BITS);
        ibz_add(&mut new_lk, &a1, &a2);
        ibz_set_bound_ct(&mut new_lk, FP_L_BITS);

        // L[k+1][j]
        let mut b1 = QB_IBZ_ZEROED;
        let mut b2 = QB_IBZ_ZEROED;
        let mut new_lkp1 = QB_IBZ_ZEROED;
        mul_sb(&mut b1, &st.L[k][j], &u01, FP_L_BITS);
        mul_sb(&mut b2, &st.L[kp1][j], &u11, FP_L_BITS);
        ibz_add(&mut new_lkp1, &b1, &b2);
        ibz_set_bound_ct(&mut new_lkp1, FP_L_BITS);

        ibz_copy(&mut st.L[k][j], &new_lk);
        ibz_set_bound_ct(&mut st.L[k][j], FP_L_BITS);
        ibz_copy(&mut st.L[kp1][j], &new_lkp1);
        ibz_set_bound_ct(&mut st.L[kp1][j], FP_L_BITS);
    }

    // STEP 4: right-tail projections (i > k+1), using the old mu captured above.
    for row in st.L[(kp1 + 1)..].iter_mut() {
        let mut old_lik = QB_IBZ_ZEROED;
        let mut old_likp1 = QB_IBZ_ZEROED;
        ibz_copy(&mut old_lik, &row[k]);
        ibz_copy(&mut old_likp1, &row[kp1]);

        let mut m_ikp1 = QB_IBZ_ZEROED;
        ibz_ct_highmul_p(&mut m_ikp1, &mu_old, &old_likp1, pp, FP_L_BITS);

        let mut e0a = QB_IBZ_ZEROED;
        let mut e0b = QB_IBZ_ZEROED;
        let mut eta0_l = QB_IBZ_ZEROED;
        mul_sb(&mut e0a, &old_likp1, &u00, FP_L_BITS);
        ibz_mul(&mut e0b, &m_ikp1, &u10);
        debug_assert!(ibz_bitsize_ct(&e0b) < FP_L_BITS);
        ibz_set_bound_ct(&mut e0b, FP_L_BITS);
        ibz_add(&mut eta0_l, &e0a, &e0b);
        ibz_set_bound_ct(&mut eta0_l, FP_L_BITS);

        let mut e1a = QB_IBZ_ZEROED;
        let mut e1b = QB_IBZ_ZEROED;
        let mut eta1_l = QB_IBZ_ZEROED;
        mul_sb(&mut e1a, &old_likp1, &u01, FP_L_BITS);
        mul_sb(&mut e1b, &m_ikp1, &u11, FP_L_BITS);
        ibz_add(&mut eta1_l, &e1a, &e1b);
        ibz_set_bound_ct(&mut eta1_l, FP_L_BITS);

        let mut u10_lik = QB_IBZ_ZEROED;
        let mut term_kp1 = QB_IBZ_ZEROED;
        mul_sb(&mut u10_lik, &old_lik, &u10, FP_L_BITS);
        ibz_sub(&mut term_kp1, &eta0_l, &u10_lik);
        ibz_set_bound_ct(&mut term_kp1, FP_L_BITS);

        let mut new_likp1 = QB_IBZ_ZEROED;
        ibz_cneg(&mut new_likp1, &term_kp1, negate_det);

        let mut u11_lik = QB_IBZ_ZEROED;
        let mut term_k = QB_IBZ_ZEROED;
        mul_sb(&mut u11_lik, &old_lik, &u11, FP_L_BITS);
        ibz_sub(&mut term_k, &u11_lik, &eta1_l);
        ibz_set_bound_ct(&mut term_k, FP_L_BITS);

        let mut t_0 = QB_IBZ_ZEROED;
        ibz_cneg(&mut t_0, &term_k, negate_det);

        let mut hm = QB_IBZ_ZEROED;
        let mut new_lik = QB_IBZ_ZEROED;
        ibz_ct_highmul_p(&mut hm, &new_mu, &new_likp1, pp, FP_L_BITS);
        ibz_add(&mut new_lik, &t_0, &hm);
        ibz_set_bound_ct(&mut new_lik, FP_L_BITS);

        ibz_copy(&mut row[k], &new_lik);
        ibz_set_bound_ct(&mut row[k], FP_L_BITS);
        ibz_copy(&mut row[kp1], &new_likp1);
        ibz_set_bound_ct(&mut row[kp1], FP_L_BITS);
    }

    // Ainv column update. d = det_U (+-1); for every row r:
    //   Ainv[r][k]   = d*( u11*x - u01*y )
    //   Ainv[r][k+1] = d*(-u10*x + u00*y )
    // where x = Ainv[r][k], y = Ainv[r][k+1] (the OLD values).
    for row in st.Ainv.iter_mut() {
        let mut x = QB_IBZ_ZEROED;
        let mut y = QB_IBZ_ZEROED;
        ibz_copy(&mut x, &row[k]);
        ibz_copy(&mut y, &row[kp1]);

        let mut p1 = QB_IBZ_ZEROED;
        let mut p2 = QB_IBZ_ZEROED;
        let mut newk = QB_IBZ_ZEROED;
        mul_sb(&mut p1, &u11, &x, FP_U_BITS + BLOCK_U_BITS);
        ibz_mul(&mut p2, &u01, &y);
        ibz_sub(&mut newk, &p1, &p2);
        ibz_set_bound_ct(&mut newk, FP_U_BITS);
        qb_cneg_inplace(&mut newk, negate_det);

        let mut p3 = QB_IBZ_ZEROED;
        let mut p4 = QB_IBZ_ZEROED;
        let mut newkp1 = QB_IBZ_ZEROED;
        ibz_mul(&mut p3, &u10, &x);
        ibz_mul(&mut p4, &u00, &y);
        ibz_sub(&mut newkp1, &p4, &p3); // -u10*x + u00*y
        ibz_set_bound_ct(&mut newkp1, FP_U_BITS);
        qb_cneg_inplace(&mut newkp1, negate_det);

        ibz_copy(&mut row[k], &newk);
        ibz_set_bound_ct(&mut row[k], FP_U_BITS);
        ibz_copy(&mut row[kp1], &newkp1);
        ibz_set_bound_ct(&mut row[kp1], FP_U_BITS);
    }
}

/// C `fp_size_reduce_from`: restore |L[r][j]| <= 2^(P-1) for rows r = k..3, columns j < r
/// (ascending rows, descending columns). Every size-reduction step L[r] -= q*L[j] is mirrored
/// on Ainv as column j += q*column r.
fn fp_size_reduce_from(st: &mut FpLdl, k: usize, pp: i32) {
    for r in k..4 {
        for j in (0..r).rev() {
            let mut q = QB_IBZ_ZEROED;
            ibz_ct_round_shift_limb(&mut q, &st.L[r][j], pp, FP_HEAD);

            for m in 0..j {
                debug_assert!(ibz_bitsize_ct(&st.L[j][m]) <= pp);
                let mut prod = QB_IBZ_ZEROED;
                let mut newv = QB_IBZ_ZEROED;
                ibz_set_bound_ct(&mut st.L[j][m], FP_P_BITS); // |L[j][m]| <= 2^(P-1)
                mul_sb(&mut prod, &st.L[j][m], &q, FP_L_BITS);
                ibz_sub(&mut newv, &st.L[r][m], &prod);
                ibz_set_bound_ct(&mut newv, FP_L_BITS);
                ibz_copy(&mut st.L[r][m], &newv);
            }
            {
                // treat m=j separately
                let mut prod = QB_IBZ_ZEROED;
                let mut newv = QB_IBZ_ZEROED;
                ibz_mul_2exp(&mut prod, &q, pp as u32); // L[j][j]=2^P
                ibz_set_bound_ct(&mut prod, FP_L_BITS);
                ibz_sub(&mut newv, &st.L[r][j], &prod);
                ibz_set_bound_ct(&mut newv, FP_L_BITS);
                ibz_copy(&mut st.L[r][j], &newv);
            }

            // Mirror on Ainv: column j += q * column r.
            for row in st.Ainv.iter_mut() {
                let mut prod = QB_IBZ_ZEROED;
                let mut newv = QB_IBZ_ZEROED;
                mul_sb(&mut prod, &row[r], &q, FP_U_BITS + FP_HEAD);
                ibz_add(&mut newv, &row[j], &prod);
                ibz_set_bound_ct(&mut newv, FP_U_BITS);
                ibz_copy(&mut row[j], &newv);
            }
        }
    }
}

// ==== Part 2: the LLL drivers

/// C `ct_reduce_block`: one fixed-cost pass over block (k, k+1): materialise block Gram ->
/// Lagrange-Gauss -> apply U -> size-reduce from k.
fn ct_reduce_block(st: &mut FpLdl, k: usize, pp: i32, round: i32) {
    let kp1 = k + 1;
    let mut g = QuatLllGram2::default();
    quat_lll_materialise_block(&mut g, &st.D[k], &st.D[kp1], &st.L[kp1][k], pp);

    let mut u = [[QB_IBZ_ZEROED; 2]; 2];
    quat_lll_gram_lehmer(&mut g, &mut u, lg_outer_its_for_round(round));

    fp_update_block(st, k, &u, pp);
    fp_size_reduce_from(st, k, pp);
}

/// C `ct_lll_tour4`: CT_LLL_TOURS tours, each visiting block positions in the fixed order 1, 0, 2.
fn ct_lll_tour4(st: &mut FpLdl, pp: i32) {
    for t in 0..CT_LLL_TOURS {
        ct_reduce_block(st, 1, pp, 3 * t);
        ct_reduce_block(st, 0, pp, 3 * t + 1);
        ct_reduce_block(st, 2, pp, 3 * t + 2);
    }
}

// ==== Part 3: constant-time Minkowski reduction

const MK_WORK: i32 = FP_L_BITS; // lambda_j / shift intermediates
const MK_NORM_BITS: i32 = QUAT_GRAM_BITS; // (FP_E_BITS + 40): Sum_j D_j*lambda_j^2
const MK_KEY_BITS: i32 = MK_NORM_BITS;
const MK_T0_BITS: i32 = FP_L_BITS - FP_P_BITS + 16;
const MK_ATOTAL_BITS: i32 = QUAT_AINV_BITS; // (FP_U_BITS + 32)

const MK_N_REAL: usize = 27;
const MK_N_TOTAL: usize = 32;

fn ct_sel8(cond: i32, a: i8, b: i8) -> i8 {
    let mask = ct_barrier_i32(-((cond != 0) as i32)) as i8;
    (a & mask) | (b & !mask)
}

fn ct_swap_i8(mask: u64, a: &mut i8, b: &mut i8) {
    let m = ct_barrier_digit(mask) as i8;
    let t = (*a ^ *b) & m;
    *a ^= t;
    *b ^= t;
}

/// mask ? -v : v, branch-free.
fn ct_cneg_i8(mask: u64, v: i8) -> i8 {
    let m = ct_barrier_digit(mask) as i8;
    (v.wrapping_neg() & m) | (v & !m)
}

/// C `ct_mk_build_gram`: G[i][j] = Sum_{k=0}^{min(i,j)} D_k * L[i][k] * L[j][k].
/// Only the lower-triangular part is constructed.
#[allow(clippy::needless_range_loop)] // the index form is the formula above, as in the C code
fn ct_mk_build_gram(g: &mut [[Ibz; 4]; 4], st: &FpLdl, pp: i32) {
    let mut dl = [[QB_IBZ_ZEROED; 4]; 4];
    for i in 0..4 {
        for k in 0..i {
            ibz_ct_highmul_p(&mut dl[k][i], &st.D[k], &st.L[i][k], pp, MK_NORM_BITS);
        }
        ibz_copy(&mut dl[i][i], &st.D[i]); // L[i][i] = 2^P
        ibz_set_bound_ct(&mut dl[i][i], MK_NORM_BITS);
    }

    for i in 0..4 {
        for j in 0..=i {
            let mut acc = QB_IBZ_ZEROED;
            ibz_copy(&mut acc, &dl[j][i]); // the k == j term, exact
            ibz_set_bound_ct(&mut acc, MK_NORM_BITS);
            for k in 0..j {
                let mut p = QB_IBZ_ZEROED;
                ibz_ct_highmul_p(&mut p, &dl[k][i], &st.L[j][k], pp, MK_NORM_BITS);
                qb_add_to(&mut acc, &p);
                ibz_set_bound_ct(&mut acc, MK_NORM_BITS);
            }
            ibz_copy(&mut g[i][j], &acc);
        }
    }
}

/// C `ct_mk_eval_norm`: norm(t) = t^T G t.
fn ct_mk_eval_norm(norm: &mut Ibz, g: &[[Ibz; 4]; 4], t: &[i8; 4]) {
    let mut total = QB_IBZ_ZEROED;
    ibz_set(&mut total, 0, 2);
    ibz_set_bound_ct(&mut total, MK_NORM_BITS);

    for i in 0..4 {
        for j in 0..=i {
            let mut term = QB_IBZ_ZEROED;
            let coeff: i32 = (t[i] as i32) * (t[j] as i32) * (if i == j { 1 } else { 2 });
            ibz_mul_by_int_and_set_bound(&mut term, &g[i][j], coeff, MK_NORM_BITS);
            qb_add_to(&mut total, &term);
            ibz_set_bound_ct(&mut total, MK_NORM_BITS);
        }
    }

    ibz_copy(norm, &total);
}

/// C `ct_mk_eval_inner`: <t, u>_G (G lower-triangular only).
fn ct_mk_eval_inner(ip: &mut Ibz, g: &[[Ibz; 4]; 4], t: &[i8; 4], u: &[i8; 4]) {
    let mut total = QB_IBZ_ZEROED;
    ibz_set(&mut total, 0, 2);
    ibz_set_bound_ct(&mut total, MK_NORM_BITS);

    for i in 0..4 {
        for j in 0..=i {
            let mut term = QB_IBZ_ZEROED;
            let coeff: i32 = if i == j {
                (t[i] as i32) * (u[i] as i32)
            } else {
                (t[i] as i32) * (u[j] as i32) + (t[j] as i32) * (u[i] as i32)
            };
            ibz_mul_by_int_and_set_bound(&mut term, &g[i][j], coeff, MK_NORM_BITS);
            qb_add_to(&mut total, &term);
            ibz_set_bound_ct(&mut total, MK_NORM_BITS);
        }
    }

    ibz_copy(ip, &total);
}

/// C `ct_mk_t0_floor`: floor(-(t1*L[1][0] + t2*L[2][0] + t3*L[3][0]) / 2^P).
fn ct_mk_t0_floor(st: &FpLdl, t123: &[i8; 3], pp: i32) -> i32 {
    let mut shift = QB_IBZ_ZEROED;
    ibz_set(&mut shift, 0, 2);
    ibz_set_bound_ct(&mut shift, MK_WORK);
    for j in 1..=3 {
        let mut term = QB_IBZ_ZEROED;
        ibz_mul_by_int_and_set_bound(&mut term, &st.L[j][0], t123[j - 1] as i32, MK_WORK);
        qb_add_to(&mut shift, &term);
        ibz_set_bound_ct(&mut shift, MK_WORK);
    }
    let mut neg_shift = QB_IBZ_ZEROED;
    let mut t0f = QB_IBZ_ZEROED;
    ibz_neg(&mut neg_shift, &shift);
    ibz_set_bound_ct(&mut neg_shift, MK_WORK);
    ibz_ct_shift(&mut t0f, &neg_shift, -pp, MK_WORK, MK_T0_BITS);

    let t0 = ibz_get(&t0f);
    debug_assert!(t0 >= i8::MIN as i32 && t0 < i8::MAX as i32);
    t0
}

// ---- 27-candidate generation

/// The 13 unique (t1,t2,t3) triples: one representative per +-pair of the 26 nonzero points of
/// {-1,0,1}^3.
const MK_T_SUB: [[i8; 3]; 13] = [
    [0, 0, 1],
    [0, 1, -1],
    [0, 1, 0],
    [0, 1, 1],
    [1, -1, -1],
    [1, -1, 0],
    [1, -1, 1],
    [1, 0, -1],
    [1, 0, 0],
    [1, 0, 1],
    [1, 1, -1],
    [1, 1, 0],
    [1, 1, 1],
];

fn gen_candidates(
    key: &mut [Ibz; MK_N_TOTAL],
    tv: &mut [[i8; 4]; MK_N_TOTAL],
    g: &mut [[Ibz; 4]; 4],
    st: &FpLdl,
    pp: i32,
) {
    let mut idx = 0usize;

    ct_mk_build_gram(g, st, pp);

    // candidate 0: pure b_1 = (1,0,0,0)
    {
        let t: [i8; 4] = [1, 0, 0, 0];
        ct_mk_eval_norm(&mut key[idx], g, &t);
        tv[idx] = t;
        idx += 1;
    }

    // remaining candidates: (t2,t3,t4) in {-1,0,1}^3, nonzero, up to sign
    // recover t1 by floor + ceil size-reduction (provably covers all relevant cases)
    for t123 in MK_T_SUB.iter() {
        let t0 = ct_mk_t0_floor(st, t123, pp);

        for which in 0..2i32 {
            // floor, then ceil
            let t: [i8; 4] = [(t0.wrapping_add(which)) as i8, t123[0], t123[1], t123[2]];
            ct_mk_eval_norm(&mut key[idx], g, &t);
            tv[idx] = t;
            idx += 1;
        }
    }
    debug_assert!(idx == MK_N_REAL); // 1 + 13*2
    let mut sentinel = QB_IBZ_ZEROED;
    ibz_set(&mut sentinel, 1, 2);
    ibz_set_bound_ct(&mut sentinel, MK_KEY_BITS);
    let t = sentinel;
    ibz_mul_2exp(&mut sentinel, &t, (MK_KEY_BITS - 4) as u32);
    ibz_set_bound_ct(&mut sentinel, MK_KEY_BITS);
    #[cfg(debug_assertions)]
    for k in key.iter().take(idx) {
        debug_assert!(ibz_bitsize_ct(k) < MK_KEY_BITS - 4);
    }

    while idx < MK_N_TOTAL {
        tv[idx] = [0; 4];
        ibz_copy(&mut key[idx], &sentinel);
        idx += 1;
    }
}

/// Compare-exchange of the bitonic sort (`i < l`).
fn cex(
    key: &mut [Ibz; MK_N_TOTAL],
    tv: &mut [[i8; 4]; MK_N_TOTAL],
    i: usize,
    l: usize,
    ascending: bool,
) {
    let lt: u64 = ibz_ct_lt_mask(&key[l], &key[i]); // key[l] < key[i]
    let swap_mask = if ascending { lt } else { !lt };
    debug_assert!(ibz_get_bound(&key[i]) == ibz_get_bound(&key[l]));
    {
        let (lo, hi) = key.split_at_mut(l);
        ibz_cswap(&mut lo[i], &mut hi[0], swap_mask);
    }
    let (lo, hi) = tv.split_at_mut(l);
    for c in 0..4 {
        ct_swap_i8(swap_mask, &mut lo[i][c], &mut hi[0][c]);
    }
}

/// Bitonic sort (32 elements, ascending by key, carrying the t[4] payload).
fn bitonic_sort32(key: &mut [Ibz; MK_N_TOTAL], tv: &mut [[i8; 4]; MK_N_TOTAL]) {
    for k in key.iter_mut() {
        ibz_set_bound_ct(k, MK_KEY_BITS);
    }

    let mut k = 2usize;
    while k <= MK_N_TOTAL {
        let mut j = k >> 1;
        while j > 0 {
            for i in 0..MK_N_TOTAL {
                let l = i ^ j;
                if l > i {
                    let ascending = (i & k) == 0;
                    cex(key, tv, i, l, ascending);
                }
            }
            j >>= 1;
        }
        k <<= 1;
    }
}

/// C `select_basis`: independence selection, small t-coordinates only.
fn select_basis(tout: &mut [[i8; 4]; 4], sorted_t: &[[i8; 4]; MK_N_TOTAL]) {
    for row in tout.iter_mut() {
        *row = [0; 4];
    }

    let mut slot_count: i32 = 0;
    for cand in &sorted_t[..MK_N_TOTAL] {
        let v0 = cand[0] as i32;
        let v1 = cand[1] as i32;
        let v2 = cand[2] as i32;
        let v3 = cand[3] as i32;

        // 2x2 minors candidate + row 0
        let (m1_0, m1_1, m1_2, m1_3) = (
            tout[0][0] as i32,
            tout[0][1] as i32,
            tout[0][2] as i32,
            tout[0][3] as i32,
        );
        let t01 = m1_0 * v1 - m1_1 * v0;
        let t02 = m1_0 * v2 - m1_2 * v0;
        let t03 = m1_0 * v3 - m1_3 * v0;
        let t12 = m1_1 * v2 - m1_2 * v1;
        let t13 = m1_1 * v3 - m1_3 * v1;
        let t23 = m1_2 * v3 - m1_3 * v2;
        let test1 = ((t01 | t02 | t03 | t12 | t13 | t23) != 0) as i32;

        // 3x3 minors candidate + rows 0-1
        let (m2_0, m2_1, m2_2, m2_3) = (
            tout[1][0] as i32,
            tout[1][1] as i32,
            tout[1][2] as i32,
            tout[1][3] as i32,
        );
        let m01 = m1_0 * m2_1 - m1_1 * m2_0;
        let m02 = m1_0 * m2_2 - m1_2 * m2_0;
        let m03 = m1_0 * m2_3 - m1_3 * m2_0;
        let m12 = m1_1 * m2_2 - m1_2 * m2_1;
        let m13 = m1_1 * m2_3 - m1_3 * m2_1;
        let m23 = m1_2 * m2_3 - m1_3 * m2_2;
        let s012 = v0 * m12 - v1 * m02 + v2 * m01;
        let s013 = v0 * m13 - v1 * m03 + v3 * m01;
        let s023 = v0 * m23 - v2 * m03 + v3 * m02;
        let s123 = v1 * m23 - v2 * m13 + v3 * m12;
        let test2 = ((s012 | s013 | s023 | s123) != 0) as i32;

        // 4x4 minor = det candidate + rows 0-2
        let (m3_0, m3_1, m3_2, m3_3) = (
            tout[2][0] as i32,
            tout[2][1] as i32,
            tout[2][2] as i32,
            tout[2][3] as i32,
        );
        let c012 = m3_0 * m12 - m3_1 * m02 + m3_2 * m01;
        let c013 = m3_0 * m13 - m3_1 * m03 + m3_3 * m01;
        let c023 = m3_0 * m23 - m3_2 * m03 + m3_3 * m02;
        let c123 = m3_1 * m23 - m3_2 * m13 + m3_3 * m12;
        let det4 = v3 * c012 - v2 * c013 + v1 * c023 - v0 * c123;
        let test3 = (det4 != 0) as i32;

        let c_eq0 = ct_barrier_i32((slot_count == 0) as i32);
        let c_eq1 = ct_barrier_i32((slot_count == 1) as i32);
        let c_eq2 = ct_barrier_i32((slot_count == 2) as i32);
        let c_eq3 = ct_barrier_i32((slot_count == 3) as i32);
        let cur_test = ct_select32(
            c_eq0,
            1,
            ct_select32(
                c_eq1,
                test1,
                ct_select32(c_eq2, test2, ct_select32(c_eq3, test3, 0)),
            ),
        );
        let room = ct_barrier_i32((slot_count < 4) as i32);
        let accept = room & cur_test;

        for (dest, out_row) in tout.iter_mut().enumerate() {
            let mask = ct_barrier_i32(accept & ct_barrier_i32((slot_count == dest as i32) as i32));
            for (o, &c) in out_row.iter_mut().zip(cand) {
                *o = ct_sel8(mask, c, *o);
            }
        }
        slot_count += accept;
    }
}

/// C `ct_mk_invert_transpose_int`: V := (T^-1)^T = (T^T)^-1.
/// Only applied to |T|_inf <= 2, so no overflow.
fn ct_mk_invert_transpose_int(v: &mut [[i64; 4]; 4], t: &[[i8; 4]; 4]) {
    let mut u = [[0i64; 4]; 4];
    for i in 0..4 {
        for j in 0..4 {
            u[i][j] = t[i][j] as i64;
        }
    }

    let m01 = u[0][0] * u[1][1] - u[0][1] * u[1][0];
    let m02 = u[0][0] * u[1][2] - u[0][2] * u[1][0];
    let m03 = u[0][0] * u[1][3] - u[0][3] * u[1][0];
    let m12 = u[0][1] * u[1][2] - u[0][2] * u[1][1];
    let m13 = u[0][1] * u[1][3] - u[0][3] * u[1][1];
    let m23 = u[0][2] * u[1][3] - u[0][3] * u[1][2];

    let n01 = u[2][0] * u[3][1] - u[2][1] * u[3][0];
    let n02 = u[2][0] * u[3][2] - u[2][2] * u[3][0];
    let n03 = u[2][0] * u[3][3] - u[2][3] * u[3][0];
    let n12 = u[2][1] * u[3][2] - u[2][2] * u[3][1];
    let n13 = u[2][1] * u[3][3] - u[2][3] * u[3][1];
    let n23 = u[2][2] * u[3][3] - u[2][3] * u[3][2];

    let mut c = [[0i64; 4]; 4];
    c[0][0] = u[1][1] * n23 - u[1][2] * n13 + u[1][3] * n12;
    c[0][1] = -(u[1][0] * n23 - u[1][2] * n03 + u[1][3] * n02);
    c[0][2] = u[1][0] * n13 - u[1][1] * n03 + u[1][3] * n01;
    c[0][3] = -(u[1][0] * n12 - u[1][1] * n02 + u[1][2] * n01);

    c[1][0] = -(u[0][1] * n23 - u[0][2] * n13 + u[0][3] * n12);
    c[1][1] = u[0][0] * n23 - u[0][2] * n03 + u[0][3] * n02;
    c[1][2] = -(u[0][0] * n13 - u[0][1] * n03 + u[0][3] * n01);
    c[1][3] = u[0][0] * n12 - u[0][1] * n02 + u[0][2] * n01;

    c[2][0] = u[3][1] * m23 - u[3][2] * m13 + u[3][3] * m12;
    c[2][1] = -(u[3][0] * m23 - u[3][2] * m03 + u[3][3] * m02);
    c[2][2] = u[3][0] * m13 - u[3][1] * m03 + u[3][3] * m01;
    c[2][3] = -(u[3][0] * m12 - u[3][1] * m02 + u[3][2] * m01);

    c[3][0] = -(u[2][1] * m23 - u[2][2] * m13 + u[2][3] * m12);
    c[3][1] = u[2][0] * m23 - u[2][2] * m03 + u[2][3] * m02;
    c[3][2] = -(u[2][0] * m13 - u[2][1] * m03 + u[2][3] * m01);
    c[3][3] = u[2][0] * m12 - u[2][1] * m02 + u[2][2] * m01;

    let mut det_u: i64 = 0;
    for j in 0..4 {
        det_u += u[0][j] * c[0][j];
    }

    debug_assert!(det_u == 1 || det_u == -1);

    for i in 0..4 {
        for j in 0..4 {
            v[i][j] = c[i][j].wrapping_mul(det_u);
        }
    }
}

/// C `ct_mk_canonicalize_T`: sign canonicalisation such that <T[0], T[i]> > 0 for i = 1,2,3.
fn ct_mk_canonicalize_T(t: &mut [[i8; 4]; 4], g: &[[Ibz; 4]; 4]) {
    for i in 1..4 {
        let mut ip = QB_IBZ_ZEROED;
        ct_mk_eval_inner(&mut ip, g, &t[0], &t[i]);
        let neg: u64 = qb_neg_mask(&ip); // all-ones iff < 0
        for x in t[i].iter_mut() {
            *x = ct_cneg_i8(neg, *x);
        }
    }
}

/// C `ct_minkowski_reduce`: Minkowski-reduce an LLL-reduced state: generate the 27 candidates,
/// sort by norm (bitonic network), select 4 independent ones, then compose
/// out.Ainv_total = Ainv * T^-1.
#[allow(clippy::needless_range_loop)] // matrix product indexed as in the C code
fn ct_minkowski_reduce(out: &mut CtMkResult, st: &FpLdl, pp: i32) {
    let mut key = [QB_IBZ_ZEROED; MK_N_TOTAL];
    let mut tv = [[0i8; 4]; MK_N_TOTAL];

    gen_candidates(&mut key, &mut tv, &mut out.G, st, pp);
    bitonic_sort32(&mut key, &mut tv);
    select_basis(&mut out.T, &tv);
    ct_mk_canonicalize_T(&mut out.T, &out.G);

    let mut v = [[0i64; 4]; 4];
    ct_mk_invert_transpose_int(&mut v, &out.T);
    // T^-1 = V^T, i.e. T^-1[c][j] = V[j][c].

    for i in 0..4 {
        for j in 0..4 {
            let mut acc = QB_IBZ_ZEROED;
            ibz_set(&mut acc, 0, 2);
            ibz_set_bound_ct(&mut acc, MK_ATOTAL_BITS);
            for c in 0..4 {
                let mut term = QB_IBZ_ZEROED;
                debug_assert!(v[j][c] >= i32::MIN as i64 && v[j][c] <= i32::MAX as i64);
                ibz_mul_by_int_and_set_bound(
                    &mut term,
                    &st.Ainv[i][c],
                    v[j][c] as i32,
                    MK_ATOTAL_BITS,
                );
                qb_add_to(&mut acc, &term);
                ibz_set_bound_ct(&mut acc, MK_ATOTAL_BITS);
            }
            ibz_copy(&mut out.Ainv_total[i][j], &acc);
        }
    }
}

// ==== Part 4: the one-call entry point

/// C `lll_dim4_qlapoty_reduce`: qlapoty HNF quadruple -> Minkowski-reduced result; `st` receives
/// the post-LLL state.
#[allow(clippy::too_many_arguments)]
fn lll_dim4_qlapoty_reduce(
    out: &mut CtMkResult,
    st: &mut FpLdl,
    two_n: &Ibz,
    b: &Ibz,
    c: &Ibz,
    dq: &Ibz,
    e: &Ibz,
    p: &Ibz,
    pp: i32,
) {
    fp_ldl_init_dual(st, two_n, b, c, dq, e, p, pp);
    ct_lll_tour4(st, pp);
    ct_minkowski_reduce(out, st, pp);
}

// ==== Part 5: the public ideal-level entry point

/// C `quat_lll_dual_reduce_ideal`: compute a dual-Minkowski-reduced basis of a general ideal
/// given in inert HNF shape.
///
/// * `reduced`: basis such that the corresponding reverse dual basis is Minkowski-reduced.
/// * `gram_diag`: approximate DUAL Gram diagonal of that basis, in the same reversed order,
///   scaled by twoN^2 * p with twoN = hnf.basis[0][0].
/// * `ainv`: exact integer transform with reduced.basis == hnf.basis * ainv, det = +-1.
/// * `hnf`: ideal lattice in the inert triangular shape (not to be used on O0-ideals).
/// * `alg`: the quaternion algebra (supplies p).
pub fn quat_lll_dual_reduce_ideal(
    reduced: &mut QuatLattice,
    gram_diag: &mut [Ibz; 4],
    ainv: &mut IbzMat4x4,
    hnf: &QuatLattice,
    alg: &QuatAlg,
) {
    let pp: i32 = FP_P_BITS;

    // 1. the qlapoty quadruple
    let mut two_n = QB_IBZ_ZEROED;
    let mut b = QB_IBZ_ZEROED;
    let mut c = QB_IBZ_ZEROED;
    let mut dq = QB_IBZ_ZEROED;
    let mut e = QB_IBZ_ZEROED;
    let mut p = QB_IBZ_ZEROED;
    ibz_copy(&mut two_n, &hnf.basis.m[0][0]);
    ibz_set_bound_ct(&mut two_n, QUAT_HNF_BITS);
    ibz_copy(&mut p, &alg.p);
    ibz_set_bound_ct(&mut p, QUAT_HNF_BITS);
    debug_assert!(ibz_is_positive(&two_n) != 0 && ibz_is_zero(&two_n) == 0);
    debug_assert!(ibz_cmp(&hnf.basis.m[1][1], &two_n) == 0);
    debug_assert!(ibz_bitsize(&hnf.basis.m[0][0]) < QUAT_HNF_BITS); // twoN
    debug_assert!(ibz_bitsize(&hnf.basis.m[0][2]) < QUAT_HNF_BITS); // E
    debug_assert!(ibz_bitsize(&hnf.basis.m[0][3]) < QUAT_HNF_BITS); // Dq
    debug_assert!(ibz_bitsize(&hnf.basis.m[1][2]) < QUAT_HNF_BITS); // C
    debug_assert!(ibz_bitsize(&hnf.basis.m[1][3]) < QUAT_HNF_BITS); // B

    // The transform that will be returned: P * Ainv_total, with the column order reversed.
    let mut aout = [[QB_IBZ_ZEROED; 4]; 4];

    let mut st = FpLdl {
        D: [QB_IBZ_ZEROED; 4],
        L: [[QB_IBZ_ZEROED; 4]; 4],
        Ainv: [[QB_IBZ_ZEROED; 4]; 4],
    };
    let mut res = CtMkResult {
        T: [[0i8; 4]; 4],
        Ainv_total: [[QB_IBZ_ZEROED; 4]; 4],
        G: [[QB_IBZ_ZEROED; 4]; 4],
    };

    {
        ibz_copy(&mut e, &hnf.basis.m[0][2]);
        ibz_set_bound_ct(&mut e, QUAT_HNF_BITS);
        ibz_copy(&mut dq, &hnf.basis.m[0][3]);
        ibz_set_bound_ct(&mut dq, QUAT_HNF_BITS);
        ibz_copy(&mut c, &hnf.basis.m[1][2]);
        ibz_set_bound_ct(&mut c, QUAT_HNF_BITS);
        ibz_copy(&mut b, &hnf.basis.m[1][3]);
        ibz_set_bound_ct(&mut b, QUAT_HNF_BITS);
    }

    // 2. reduce
    lll_dim4_qlapoty_reduce(&mut res, &mut st, &two_n, &b, &c, &dq, &e, &p, pp);

    // 3. Aout = P * Ainv_total with the column order reversed; P is the pair-swap (2,3,0,1)
    const QUAT_SIGMA: [usize; 4] = [2, 3, 0, 1];
    for i in 0..4 {
        for c in 0..4 {
            ibz_copy(&mut aout[i][3 - c], &res.Ainv_total[QUAT_SIGMA[i]][c]);
            ibz_set_bound_ct(&mut aout[i][3 - c], QUAT_AINVOUT_BITS);
        }
    }

    // 4. materialise the primal basis: reduced.basis = hnf.basis * Aout
    let mut bout = [[QB_IBZ_ZEROED; 4]; 4];
    #[allow(clippy::needless_range_loop)] // matrix product indexed as in the C code
    for r in 0..4 {
        for c in 0..4 {
            let mut acc = QB_IBZ_ZEROED;
            ibz_set(&mut acc, 0, 2);
            ibz_set_bound_ct(&mut acc, QUAT_BASIS_BITS);
            for m in 0..4 {
                let mut hm = QB_IBZ_ZEROED;
                let mut term = QB_IBZ_ZEROED;
                ibz_copy(&mut hm, &hnf.basis.m[r][m]);
                ibz_set_bound_ct(&mut hm, QUAT_HNF_BITS);
                ibz_mul(&mut term, &hm, &aout[m][c]);
                qb_add_to(&mut acc, &term);
                ibz_set_bound_ct(&mut acc, QUAT_BASIS_BITS);
            }
            ibz_copy(&mut bout[r][c], &acc);
        }
    }

    // 5. Gram diagonals of the Minkowski-reduced DUAL, in the same (reversed) order
    for i in 0..4 {
        let mut nrm = QB_IBZ_ZEROED;
        ct_mk_eval_norm(&mut nrm, &res.G, &res.T[i]);
        ibz_set_bound_ct(&mut nrm, QUAT_GRAM_BITS);
        let t = nrm;
        ibz_mul_2exp(&mut nrm, &t, QUAT_GRAM_SHIFT as u32);
        ibz_copy(&mut gram_diag[3 - i], &nrm);
    }

    // 6. write the outputs
    ibz_copy(&mut reduced.denom, &hnf.denom);
    for r in 0..4 {
        for c in 0..4 {
            ibz_copy(&mut reduced.basis.m[r][c], &bout[r][c]);
            ibz_copy(&mut ainv.m[r][c], &aout[r][c]);
        }
    }
}
