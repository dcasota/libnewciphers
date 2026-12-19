"""Ideal <-> isogeny translation glue (C: src/id2iso -- id2iso.c, dim2id2iso.c)."""
from .params import (TORSION_EVEN_POWER, CHALLENGE_POWER, NWORDS_ORDER, QUAT_qlapoty_used_power_of_two)
from .ibz import (Ibz, ibz_const_one, ibz_init, ibz_set, ibz_add, ibz_sub, ibz_mul, ibz_mod, ibz_mul_2exp,
                  ibz_copy_digits, ibz_to_digits, ibz_invmat, ibz_invmod_2e, ibz_set_bound, ibz_get_bound,
                  ibz_is_odd)
from .ec import ECBasis, EC_POINT_INFINITY, ec_biscalar_mul, pairing_dlog_2_tate
from .hd import CoupleCurve, theta_copy_bases_to_kernel, theta_chain_compute_and_eval_E2
from .quaternion import (QuatAlgElem, QUATALG_PINFTY, MAXORD_O0, TWO_TO_CHALLENGE_BITS, ACTION_I, ACTION_J,
                         ACTION_GEN2, ACTION_GEN3, ACTION_GEN4, CURVE_E0, BASIS_EVEN,
                         quat_alg_make_primitive, quat_alg_elem_set, quat_alg_mul, quat_alg_elem_scalar_mul,
                         ibz_mat_2x2_eval, ibz_mat_2x2_inv_mod, ibz_vec_4_scalar_div,
                         quat_ideal_create_O0_pow_two, quat_qlapoty)


def id2iso_matrix_application_even_basis(bas, E, mat, f, last_point):
    """Applies the 2x2 matrix to the basis (in place); the matrix entries are reduced mod 2^f in place.
    Returns 1."""
    pow_two = ibz_mul_2exp(ibz_const_one, f)
    tmp_bas = bas.copy()
    m = mat
    m[0][0] = ibz_mod(m[0][0], pow_two)
    m[0][1] = ibz_mod(m[0][1], pow_two)
    m[1][0] = ibz_mod(m[1][0], pow_two)
    m[1][1] = ibz_mod(m[1][1], pow_two)
    _, bas.P = ec_biscalar_mul(m[0][0].v, m[1][0].v, f, tmp_bas, E)
    _, bas.Q = ec_biscalar_mul(m[0][1].v, m[1][1].v, f, tmp_bas, E)
    if last_point:
        s0 = ibz_mod(ibz_sub(m[0][0], m[0][1]), pow_two)
        s1 = ibz_mod(ibz_sub(m[1][0], m[1][1]), pow_two)
        _, bas.PmQ = ec_biscalar_mul(s0.v, s1.v, f, tmp_bas, E)
    return 1


def id2iso_endomorphism_application_even_basis(bas, E, theta, f, last_point):
    two_e = ibz_mul_2exp(ibz_const_one, f)
    coeffs, content = quat_alg_make_primitive(theta, MAXORD_O0)
    coeffs = [ibz_mod(c, two_e) for c in coeffs]
    content = ibz_mod(content, two_e)
    mat = [[ibz_set(0, 0), ibz_set(0, 0)], [ibz_set(0, 0), ibz_set(0, 0)]]
    for i in range(2):
        mat[i][i] = ibz_add(mat[i][i], coeffs[0])
        for j in range(2):
            x = mat[i][j]
            x = ibz_mod(ibz_add(x, ibz_mul(ACTION_GEN2[i][j], coeffs[1])), two_e)
            x = ibz_mod(ibz_add(x, ibz_mul(ACTION_GEN3[i][j], coeffs[2])), two_e)
            x = ibz_mod(ibz_add(x, ibz_mul(ACTION_GEN4[i][j], coeffs[3])), two_e)
            x = ibz_mod(ibz_mul(x, content), two_e)
            mat[i][j] = x
    id2iso_matrix_application_even_basis(bas, E, mat, f, last_point)


def id2iso_kernel_dlogs_to_ideal_even(vec2, f):
    """Returns (ideal, split)."""
    if f == CHALLENGE_POWER:
        two_pow = TWO_TO_CHALLENGE_BITS
    else:
        two_pow = ibz_mul_2exp(ibz_const_one, f)
    mat = [[vec2[0], None], [vec2[1], None]]
    vec = ibz_mat_2x2_eval(ACTION_J, vec2)
    mat[0][1] = vec[0]
    mat[1][1] = vec[1]
    vec = ibz_mat_2x2_eval(ACTION_GEN4, vec2)
    mat[0][1] = ibz_mod(ibz_add(mat[0][1], vec[0]), two_pow)
    mat[1][1] = ibz_mod(ibz_add(mat[1][1], vec[1]), two_pow)
    _, inv = ibz_mat_2x2_inv_mod(mat, two_pow)
    vec = ibz_mat_2x2_eval(ACTION_I, vec2)
    vec = ibz_mat_2x2_eval(inv, vec)
    vec = [ibz_mod(vec[0], two_pow), ibz_mod(vec[1], two_pow)]

    gen = QuatAlgElem()
    gen.denom = ibz_set(2, 3)
    c0 = ibz_add(vec[0], vec[0])
    c1 = ibz_set(-2, 3)
    c2 = ibz_add(vec[1], vec[1])
    c3 = vec[1]
    c0 = ibz_add(c0, vec[1])
    gen.coord = [ibz_set_bound(c0, f + 10), ibz_set_bound(c1, f + 10), ibz_set_bound(c2, f + 10),
                 ibz_set_bound(c3, f + 10)]
    split_test = quat_alg_elem_set(1, 1, 1, 0, 0)
    split_test = quat_alg_mul(gen, split_test, QUATALG_PINFTY)
    content, n = quat_alg_make_primitive(split_test, MAXORD_O0)
    if not ibz_is_odd(n):
        split_test.coord = ibz_vec_4_scalar_div(n, split_test.coord)
        gen = split_test
        split = quat_alg_elem_set(1, 1, -1, 0, 0)
        two_pow = ibz_mul_2exp(ibz_const_one, f - 1)
    else:
        split = quat_alg_elem_set(1, 1, 0, 0, 0)
    _, ideal = quat_ideal_create_O0_pow_two(gen, two_pow)
    return ideal, split


def _change_of_basis_matrix_tate_impl(B1, B2, E, f, invert):
    if invert:
        x1, x2, x3, x4 = pairing_dlog_2_tate(B1, B2, E, f)
    else:
        x1, x2, x3, x4 = pairing_dlog_2_tate(B2, B1, E, f)
    m00 = ibz_copy_digits(x1, NWORDS_ORDER)
    m10 = ibz_copy_digits(x2, NWORDS_ORDER)
    m01 = ibz_copy_digits(x3, NWORDS_ORDER)
    m11 = ibz_copy_digits(x4, NWORDS_ORDER)
    if invert:
        _, m00, m10, m01, m11 = ibz_invmat(m00, m10, m01, m11, f)
    return [[m00, m01], [m10, m11]]


def id2iso_change_of_basis_matrix_tate(B1, B2, E, f):
    return _change_of_basis_matrix_tate_impl(B1, B2, E, f, False)


def id2iso_change_of_basis_matrix_tate_invert(B1, B2, E, f):
    return _change_of_basis_matrix_tate_impl(B1, B2, E, f, True)


def dim2id2iso_ideal_to_isogeny_qlapoty(ideal):
    """Returns (ret, beta1, d1, codomain, basis)."""
    used_torsion = QUAT_qlapoty_used_power_of_two
    ret, beta1, d1, theta = quat_qlapoty(ideal)
    if not ret:
        # Upstream C printed a message and called abort() here (the first version of this port raised
        # RuntimeError).  The failure is reported instead: key generation retries, signing fails.
        return 0, beta1, d1, None, None
    two_e = ibz_mul_2exp(ibz_const_one, TORSION_EVEN_POWER)
    _, d1_inv = ibz_invmod_2e(d1, TORSION_EVEN_POWER)
    d1_inv = ibz_set_bound(d1_inv, ibz_get_bound(two_e))
    apply_to_basis = quat_alg_elem_scalar_mul(d1_inv, theta)
    basis_temp = BASIS_EVEN.copy()
    id2iso_endomorphism_application_even_basis(basis_temp, CURVE_E0.copy(), apply_to_basis, TORSION_EVEN_POWER,
                                               False)
    ker = theta_copy_bases_to_kernel(basis_temp, BASIS_EVEN)
    E0E0 = CoupleCurve(CURVE_E0.copy(), CURVE_E0.copy())
    basis_temp = BASIS_EVEN.copy()
    apply_to_basis = quat_alg_elem_scalar_mul(d1_inv, beta1)
    id2iso_endomorphism_application_even_basis(basis_temp, CURVE_E0.copy(), apply_to_basis, TORSION_EVEN_POWER,
                                               True)
    push = [(basis_temp.P, EC_POINT_INFINITY), (basis_temp.Q, EC_POINT_INFINITY),
            (basis_temp.PmQ, EC_POINT_INFINITY)]
    theta_codomain = CoupleCurve()
    ret, push = theta_chain_compute_and_eval_E2(used_torsion, E0E0, ker, theta_codomain, push)
    if not ret:
        return 0, beta1, d1, None, None
    basis = ECBasis(push[0][1], push[1][1], push[2][1])
    return 1, beta1, d1, theta_codomain.E2, basis


def dim2id2iso_arbitrary_isogeny_evaluation(ideal):
    """Returns (ret, basis, codomain)."""
    ret, _, _, codomain, basis = dim2id2iso_ideal_to_isogeny_qlapoty(ideal)
    return ret, basis, codomain
