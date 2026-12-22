//! Ideal-to-isogeny translation (C: `src/id2iso/ref/lvlx/{id2iso.c,dim2id2iso.c}`).
//!
//! Not constant-time (neither is the C code): works on big integers and quaternions.
#![allow(non_snake_case)]

use super::ec::*;
use super::hd::*;
use super::mp::*;
use super::params::*;
use super::quaternion::*;

/// The precomputed action matrices of `CURVE_WITH_ENDOMORPHISMS` (C: `endomorphism_action.c`).
///
/// Layout of the flat table: curve (A, C, A24.x, A24.z, flag), basis_even (P, Q, PmQ), then
/// action_i, action_j, action_k, action_gen2, action_gen3, action_gen4 (each m[0][0], m[0][1],
/// m[1][0], m[1][1]).
fn action_matrix(index: usize) -> IbzMat2x2 {
    let ibz_words = 1 + IBZ_NLIMBS;
    let base = 20 * NWORDS_FIELD + 1 + index * 4 * ibz_words;
    let w = &CURVE_WITH_ENDOMORPHISMS[..];
    debug_assert_eq!(w.len(), 20 * NWORDS_FIELD + 1 + 24 * ibz_words);
    let mut mat = IbzMat2x2::default();
    for (i, row) in mat.m.iter_mut().enumerate() {
        for (j, x) in row.iter_mut().enumerate() {
            let off = base + (2 * i + j) * ibz_words;
            *x = Ibz::from_words(&w[off..off + ibz_words]);
        }
    }
    mat
}

/// C: `ACTION_I`
pub fn action_i() -> IbzMat2x2 {
    action_matrix(0)
}
/// C: `ACTION_J`
pub fn action_j() -> IbzMat2x2 {
    action_matrix(1)
}
/// C: `ACTION_K`
pub fn action_k() -> IbzMat2x2 {
    action_matrix(2)
}
/// C: `ACTION_GEN2`
pub fn action_gen2() -> IbzMat2x2 {
    action_matrix(3)
}
/// C: `ACTION_GEN3`
pub fn action_gen3() -> IbzMat2x2 {
    action_matrix(4)
}
/// C: `ACTION_GEN4`
pub fn action_gen4() -> IbzMat2x2 {
    action_matrix(5)
}

fn mod_in_place(a: &mut Ibz, m: &Ibz) {
    let t = *a;
    ibz_mod(a, &t, m);
}

/// C: `id2iso_matrix_application_even_basis`. Applies a matrix to a basis of E[2^f], in place.
pub fn id2iso_matrix_application_even_basis(
    bas: &mut EcBasis,
    E: &EcCurve,
    mat: &mut IbzMat2x2,
    f: i32,
    last_point: bool,
) -> i32 {
    let mut scalars = [[0u64; NWORDS_ORDER]; 2];
    let mut tmp = Ibz::default();
    let mut pow_two = Ibz::default();
    ibz_mul_2exp(&mut pow_two, &ibz_const_one(), f as u32);

    let tmp_bas = *bas;

    // reduction mod 2f
    mod_in_place(&mut mat.m[0][0], &pow_two);
    mod_in_place(&mut mat.m[0][1], &pow_two);
    mod_in_place(&mut mat.m[1][0], &pow_two);
    mod_in_place(&mut mat.m[1][1], &pow_two);

    // first basis element R = [a]P + [b]Q
    ibz_to_digits_n(&mut scalars[0], NWORDS_ORDER as i32, &mat.m[0][0]);
    ibz_to_digits_n(&mut scalars[1], NWORDS_ORDER as i32, &mat.m[1][0]);
    ec_biscalar_mul(&mut bas.P, &scalars[0], &scalars[1], f, &tmp_bas, E);

    // second basis element S = [c]P + [d]Q
    ibz_to_digits_n(&mut scalars[0], NWORDS_ORDER as i32, &mat.m[0][1]);
    ibz_to_digits_n(&mut scalars[1], NWORDS_ORDER as i32, &mat.m[1][1]);
    ec_biscalar_mul(&mut bas.Q, &scalars[0], &scalars[1], f, &tmp_bas, E);

    if last_point {
        // Their difference R - S = [a - c]P + [b - d]Q
        ibz_sub(&mut tmp, &mat.m[0][0], &mat.m[0][1]);
        mod_in_place(&mut tmp, &pow_two);
        ibz_to_digits_n(&mut scalars[0], NWORDS_ORDER as i32, &tmp);
        ibz_sub(&mut tmp, &mat.m[1][0], &mat.m[1][1]);
        mod_in_place(&mut tmp, &pow_two);
        ibz_to_digits_n(&mut scalars[1], NWORDS_ORDER as i32, &tmp);
        ec_biscalar_mul(&mut bas.PmQ, &scalars[0], &scalars[1], f, &tmp_bas, E);
    }
    1
}

/// C: `id2iso_endomorphism_application_even_basis`. Applies an endomorphism of E0 to the
/// precomputed basis of E[2^f], in place.
pub fn id2iso_endomorphism_application_even_basis(
    bas: &mut EcBasis,
    E: &EcCurve,
    theta: &QuatAlgElem,
    f: i32,
    last_point: bool,
) {
    let mut tmp = Ibz::default();
    let mut two_e = Ibz::default();
    let mut coeffs = IbzVec4::default();
    let mut mat = IbzMat2x2::default();
    let mut content = Ibz::default();

    // decomposing theta on the basis
    ibz_mul_2exp(&mut two_e, &ibz_const_one(), f as u32);
    quat_alg_make_primitive(&mut coeffs, &mut content, theta, &maxord_o0());
    for x in coeffs.v.iter_mut() {
        mod_in_place(x, &two_e);
    }
    mod_in_place(&mut content, &two_e);

    ibz_set(&mut mat.m[0][0], 0, 0);
    ibz_set(&mut mat.m[0][1], 0, 0);
    ibz_set(&mut mat.m[1][0], 0, 0);
    ibz_set(&mut mat.m[1][1], 0, 0);

    let gen2 = action_gen2();
    let gen3 = action_gen3();
    let gen4 = action_gen4();

    // computing the matrix
    for i in 0..2 {
        let t = mat.m[i][i];
        ibz_add(&mut mat.m[i][i], &t, &coeffs.v[0]);
        for j in 0..2 {
            ibz_mul(&mut tmp, &gen2.m[i][j], &coeffs.v[1]);
            let t = mat.m[i][j];
            ibz_add(&mut mat.m[i][j], &t, &tmp);
            mod_in_place(&mut mat.m[i][j], &two_e);
            ibz_mul(&mut tmp, &gen3.m[i][j], &coeffs.v[2]);
            let t = mat.m[i][j];
            ibz_add(&mut mat.m[i][j], &t, &tmp);
            mod_in_place(&mut mat.m[i][j], &two_e);
            ibz_mul(&mut tmp, &gen4.m[i][j], &coeffs.v[3]);
            let t = mat.m[i][j];
            ibz_add(&mut mat.m[i][j], &t, &tmp);
            mod_in_place(&mut mat.m[i][j], &two_e);
            let t = mat.m[i][j];
            ibz_mul(&mut mat.m[i][j], &t, &content);
            mod_in_place(&mut mat.m[i][j], &two_e);
        }
    }

    // and now we apply it
    id2iso_matrix_application_even_basis(bas, E, &mut mat, f, last_point);
}

/// C: `id2iso_kernel_dlogs_to_ideal_even`. Computes the ideal whose kernel is generated by
/// vec2[0]*B0[0] + vec2[1]*B0[1] where B0 is the canonical basis of E0.
pub fn id2iso_kernel_dlogs_to_ideal_even(
    ideal: &mut QuatIdeal,
    split: &mut QuatAlgElem,
    vec2: &IbzVec2,
    f: i32,
) {
    let mut two_pow = Ibz::default();
    let mut vec = IbzVec2::default();

    if f as usize == CHALLENGE_POWER {
        ibz_copy(&mut two_pow, &two_to_challenge_bits());
    } else {
        ibz_mul_2exp(&mut two_pow, &ibz_const_one(), f as u32);
    }

    {
        let mut mat = IbzMat2x2::default();
        ibz_copy(&mut mat.m[0][0], &vec2.v[0]);
        ibz_copy(&mut mat.m[1][0], &vec2.v[1]);

        ibz_mat_2x2_eval(&mut vec, &action_j(), vec2);
        ibz_copy(&mut mat.m[0][1], &vec.v[0]);
        ibz_copy(&mut mat.m[1][1], &vec.v[1]);

        ibz_mat_2x2_eval(&mut vec, &action_gen4(), vec2);
        let t = mat.m[0][1];
        ibz_add(&mut mat.m[0][1], &t, &vec.v[0]);
        let t = mat.m[1][1];
        ibz_add(&mut mat.m[1][1], &t, &vec.v[1]);

        mod_in_place(&mut mat.m[0][1], &two_pow);
        mod_in_place(&mut mat.m[1][1], &two_pow);

        let mut inv = IbzMat2x2::default();
        let _inv_ok = ibz_mat_2x2_inv_mod(&mut inv, &mat, &two_pow);
        debug_assert!(_inv_ok != 0);
        ibz_mat_2x2_eval(&mut vec, &action_i(), vec2);
        let t = vec;
        ibz_mat_2x2_eval(&mut vec, &inv, &t);

        // reducing mod two_pow to avoid blowing-up the size for nothing
        mod_in_place(&mut vec.v[0], &two_pow);
        mod_in_place(&mut vec.v[1], &two_pow);
    }

    // final result: a - i + b*(j+(1+k)/2)
    let mut n = Ibz::default();
    let mut content = IbzVec4::default();
    let mut gen = QuatAlgElem::default();
    let mut split_test = QuatAlgElem::default();

    ibz_set(&mut gen.denom, 2, 3);
    ibz_add(&mut gen.coord.v[0], &vec.v[0], &vec.v[0]);
    ibz_set(&mut gen.coord.v[1], -2, 3);
    ibz_add(&mut gen.coord.v[2], &vec.v[1], &vec.v[1]);
    ibz_copy(&mut gen.coord.v[3], &vec.v[1]);
    let t = gen.coord.v[0];
    ibz_add(&mut gen.coord.v[0], &t, &vec.v[1]);

    // adjusting the bound on the coefficient of gen
    ibz_set_bound(&mut gen.coord.v[0], f + 10);
    ibz_set_bound(&mut gen.coord.v[1], f + 10);
    ibz_set_bound(&mut gen.coord.v[2], f + 10);
    ibz_set_bound(&mut gen.coord.v[3], f + 10);

    // we check if a - i + b* (j+(1+k) /2) is divisible by (1+i)
    quat_alg_elem_set(&mut split_test, 1, 1, 1, 0, 0);
    let t = split_test;
    quat_alg_mul(&mut split_test, &gen, &t, &quatalg_pinfty());
    quat_alg_make_primitive(&mut content, &mut n, &split_test, &maxord_o0());

    // if that's the case we remove it by multiplying by (1 + i) / 2 and recording (i-1) as the
    // split part of the challenge
    if ibz_is_odd(&n) == 0 {
        let t = split_test.coord;
        ibz_vec_4_scalar_div(&mut split_test.coord, &n, &t);
        quat_alg_elem_copy(&mut gen, &split_test);
        quat_alg_elem_set(split, 1, 1, -1, 0, 0);
        ibz_mul_2exp(&mut two_pow, &ibz_const_one(), (f - 1) as u32);
    } else {
        quat_alg_elem_set(split, 1, 1, 0, 0, 0);
    }
    let _even_creation = quat_ideal_create_O0_pow_two(ideal, &gen, &two_pow);
    debug_assert!(_even_creation != 0);
    debug_assert!(ibz_cmp(&ideal.norm, &two_pow) == 0);
}

// finds mat such that (mat*v).B2 = v.B1 where "." is the dot product (v1,v2).(P,Q) = v1*P + v2*Q
fn id2iso_internal_change_of_basis_matrix_tate_impl(
    mat: &mut IbzMat2x2,
    B1: &EcBasis,
    B2: &EcBasis,
    E: &mut EcCurve,
    f: i32,
    invert: bool,
) {
    let mut x1 = [0u64; NWORDS_ORDER];
    let mut x2 = [0u64; NWORDS_ORDER];
    let mut x3 = [0u64; NWORDS_ORDER];
    let mut x4 = [0u64; NWORDS_ORDER];

    if invert {
        pairing_dlog_2_tate(&mut x1, &mut x2, &mut x3, &mut x4, B1, B2, E, f);
    } else {
        pairing_dlog_2_tate(&mut x1, &mut x2, &mut x3, &mut x4, B2, B1, E, f);
    }
    ibz_copy_digits(&mut mat.m[0][0], &x1, NWORDS_ORDER as i32);
    ibz_copy_digits(&mut mat.m[1][0], &x2, NWORDS_ORDER as i32);
    ibz_copy_digits(&mut mat.m[0][1], &x3, NWORDS_ORDER as i32);
    ibz_copy_digits(&mut mat.m[1][1], &x4, NWORDS_ORDER as i32);

    if invert {
        let [r0, r1] = &mut mat.m;
        let [m00, m01] = r0;
        let [m10, m11] = r1;
        ibz_invmat(m00, m10, m01, m11, f);
    }
}

/// C: `id2iso_change_of_basis_matrix_tate`
pub fn id2iso_change_of_basis_matrix_tate(
    mat: &mut IbzMat2x2,
    B1: &EcBasis,
    B2: &EcBasis,
    E: &mut EcCurve,
    f: i32,
) {
    id2iso_internal_change_of_basis_matrix_tate_impl(mat, B1, B2, E, f, false);
}

/// C: `id2iso_change_of_basis_matrix_tate_invert`
pub fn id2iso_change_of_basis_matrix_tate_invert(
    mat: &mut IbzMat2x2,
    B1: &EcBasis,
    B2: &EcBasis,
    E: &mut EcCurve,
    f: i32,
) {
    id2iso_internal_change_of_basis_matrix_tate_impl(mat, B1, B2, E, f, true);
}

/// C: `dim2id2iso_ideal_to_isogeny_qlapoty`
pub fn dim2id2iso_ideal_to_isogeny_qlapoty(
    beta1: &mut QuatAlgElem,
    d1: &mut Ibz,
    codomain: &mut EcCurve,
    basis: &mut EcBasis,
    ideal: &QuatIdeal,
) -> i32 {
    let mut theta = QuatAlgElem::default();
    let mut apply_to_basis = QuatAlgElem::default();
    let mut d1_inv = Ibz::default();
    let mut two_e = Ibz::default();
    let mut ker = ThetaKernelCouplePoints::default();
    let mut E0E0 = ThetaCoupleCurve::default();
    let mut theta_codomain = ThetaCoupleCurve::default();

    let used_torsion = QUAT_qlapoty_used_power_of_two;

    // Compute norm equation of Qlapoty
    let mut ret = quat_qlapoty(beta1, d1, &mut theta, ideal);
    if ret == 0 {
        // Upstream C printed "Qlapoty failed. This should never happen." and called abort() (the first
        // version of this port panicked). A library must not terminate the process: the failure is
        // reported (key generation retries, signing returns an error), as the C library now does.
        return 0;
    }

    let curve_e0 = CURVE_E0();
    let basis_even = BASIS_EVEN();

    // Evaluate theta over basis of E0
    ibz_mul_2exp(&mut two_e, &ibz_const_one(), TORSION_EVEN_POWER as u32);
    let _invertible = ibz_invmod_2e(&mut d1_inv, d1, TORSION_EVEN_POWER as i32);
    ibz_set_bound(&mut d1_inv, ibz_get_bound(&two_e));
    quat_alg_elem_scalar_mul(&mut apply_to_basis, &d1_inv, &theta);

    let mut basis_temp = basis_even;
    id2iso_endomorphism_application_even_basis(
        &mut basis_temp,
        &curve_e0,
        &apply_to_basis,
        TORSION_EVEN_POWER as i32,
        false,
    );

    // Both are normalized to avoid extra scalar mults
    theta_copy_bases_to_kernel(&mut ker, &basis_temp, &basis_even);
    ec_copy_curve(&mut E0E0.E1, &curve_e0);
    ec_copy_curve(&mut E0E0.E2, &curve_e0);
    basis_temp = basis_even;

    // compute to be pushed: apply elem * d1^-1
    quat_alg_elem_scalar_mul(&mut apply_to_basis, &d1_inv, beta1);
    id2iso_endomorphism_application_even_basis(
        &mut basis_temp,
        &curve_e0,
        &apply_to_basis,
        TORSION_EVEN_POWER as i32,
        true,
    );

    let mut push = [ThetaCouplePoint::default(); 3];
    ec_copy_point(&mut push[0].P1, &basis_temp.P);
    ec_copy_point(&mut push[1].P1, &basis_temp.Q);
    ec_copy_point(&mut push[2].P1, &basis_temp.PmQ);
    ec_point_init(&mut push[0].P2);
    ec_point_init(&mut push[1].P2);
    ec_point_init(&mut push[2].P2);

    ret = theta_chain_compute_and_eval_E2(
        used_torsion as u16,
        &mut E0E0,
        &ker,
        &mut theta_codomain,
        &mut push,
        3,
    );
    if ret == 0 {
        return ret;
    }

    // Because we fixed our theta structure, it is always E2
    ec_copy_point(&mut basis.P, &push[0].P2);
    ec_copy_point(&mut basis.Q, &push[1].P2);
    ec_copy_point(&mut basis.PmQ, &push[2].P2);
    ec_copy_curve(codomain, &theta_codomain.E2);
    ret
}

/// C: `dim2id2iso_arbitrary_isogeny_evaluation`
pub fn dim2id2iso_arbitrary_isogeny_evaluation(
    basis: &mut EcBasis,
    codomain: &mut EcCurve,
    ideal: &QuatIdeal,
) -> i32 {
    let mut beta1 = QuatAlgElem::default();
    let mut d1 = Ibz::default();
    dim2id2iso_ideal_to_isogeny_qlapoty(&mut beta1, &mut d1, codomain, basis, ideal)
}
