"""Quaternion layer of SQIsign (port of upstream src/quaternion/ref/lvlx: lattice.c, ideal.c,
lll_applications.c, stdorder.c, qlapoty.c, protocol.c and ibz_cornacchia_prime of integers.c).

Everything of ``quat_base`` (types, constants, algebra.c, dim2.c, dim4.c, finit.c, integers.c) is
re-exported, so every quaternion name can be imported from this module.

The code follows the C statement by statement (same ibz operations in the same order, same
sampling calls, same loop order): values, bit-length bounds and the PRNG stream positions agree
with the C library.  Only computations whose results the C discards without side effect (dead
stores, assert-only values) are left out.

Conventions (see quat_base): out-parameters are returned in C parameter order after the C
return code; C return codes are kept as C ints -- several functions return the raw value of an
``ibz_is_*`` predicate or of ``ibz_probab_prime``, i.e. ``-1`` for success: test for truth.
When the C leaves an output untouched on a failure path, the "old value" is the corresponding
optional argument (or the C ``*_init`` state when it is not given).
"""
from . import prng as _prng
from .params import (QUAT_primality_num_iter, QUAT_equiv_bound_coeff, QUAT_qlapoty_used_power_of_two)
from .ibz import (Ibz, ibz_const_zero, ibz_const_one, ibz_const_two, ibz_set, ibz_add, ibz_sub, ibz_mul,
                  ibz_neg, ibz_abs, ibz_cneg, ibz_div, ibz_div_2exp, ibz_mul_2exp, ibz_mod, ibz_gcd, ibz_xgcd,
                  ibz_get, ibz_is_one, ibz_is_odd, ibz_divides, ibz_two_adic,
                  ibz_invmod, ibz_crt, ibz_legendre, ibz_sqrt_mod_p, ibz_sqrt_floor, ibz_set_bound,
                  ibz_bitsize, ibz_probab_prime, ibz_sqrt_m1_mod_verified, ibz_rand_interval,
                  ibz_rand_interval_with_domain, ibz_rand_interval_minm_m_with_domain)
from . import quat_base as _qb
from .quat_base import *  # noqa: F401,F403
from .quat_base import (QuatAlgElem, QuatLattice, QuatIdeal, QUATALG_PINFTY, QUAT_prime_cofactor,
                        quat_alg_mul, quat_alg_norm, quat_alg_conj, quat_alg_normalize, quat_alg_add,
                        quat_alg_elem_set, quat_alg_elem_scalar_mul, quat_alg_elem_is_zero,
                        quat_lattice_contains, quat_lattice_O0_set, quat_change_to_O0_basis, quat_mod_O0,
                        ibz_vec_2_set, ibz_vec_2_gaussian_mul, ibz_vec_2_gaussian_gcd,
                        ibz_vec_4_set, ibz_vec_4_content, ibz_vec_4_scalar_div, ibz_vec_4_is_zero,
                        ibz_mat_2x2_eval, ibz_mat_2x2_mul, ibz_mat_2x2_inv_with_det_as_denom,
                        ibz_mat_4x4_eval, ibz_mat_4x4_eval_t, ibz_mat_4x4_gcd, ibz_mat_4x4_scalar_div,
                        ibz_mat_4x4_identity, quat_qf_eval, ibz_sum_two_squares, ibz_rounded_div)
from .lll import (quat_lll_dim2_short_basis, quat_lll_dim2_sumofsquares, quat_lll_reduce_O0_ideal,
                  quat_lll_dual_reduce_ideal)

__all__ = list(_qb.__all__) + [
    # integers.c
    "ibz_cornacchia_prime",
    # lattice.c
    "ibz_mat_4x4_is_triangular", "ibz_mat_4x4_is_hnf", "quat_lattice_reduce_denom",
    "quat_lattice_inclusion", "quat_lattice_equal", "quat_lattice_gram", "quat_lattice_sample_from_ball",
    # lll_applications.c
    "quat_ideal_reduce_basis", "quat_lattice_bound_parallelogram",
    # stdorder.c
    "quat_represent_integer",
    # ideal.c
    "quat_to_lattice", "quat_xyn_to_inert_ideal", "quat_ideal_odd_inert_gen", "quat_ideal_copy",
    "quat_ideal_create_O0_inert_odd", "quat_ideal_create_O0_odd", "quat_ideal_create_O0_pow_two",
    "quat_random_ideal_O0_given_prime_norm", "quat_random_ideal_O0_given_arbitrary_odd_norm",
    "quat_ideal_intersect_O0", "quat_ideal_mul_O0", "quat_ideal_product_gram_matrix",
    "quat_ideal_create_O0_inert", "quat_ideal_shortest_equivalent",
    "quat_ideal_small_equivalent_coprime_enumeration", "quat_ideal_small_equivalent_coprime",
    # qlapoty.c
    "quat_qlapoty_dim2_reduce_last_step", "quat_qlapoty_gen_to_dim2_lattice", "quat_qlapoty_dim2_ct_reduce",
    "quat_qlapoty_get_short_basis", "quat_qlapoty_initialize_bounds", "quat_qlapoty_loop_one",
    "quat_qlapoty_loop_two", "quat_qlapoty_normeq", "quat_qlapoty",
    # protocol.c
    "quat_response_element",
]

_ZERO = ibz_const_zero
_ONE = ibz_const_one
_TWO3 = Ibz(2, 3)
_P = QUATALG_PINFTY.p
_PBITS = ibz_bitsize(_P)
# int(log2(QUAT_equiv_bound_coeff) + 1)
_EQUIV_BOUND_BITS = QUAT_equiv_bound_coeff.bit_length()


def _tdiv2(x):
    """C integer division x / 2 (truncation towards zero)."""
    return x // 2 if x >= 0 else -((-x) // 2)


# ---------------------------------------------------------------------------------------------
# integers.c
# ---------------------------------------------------------------------------------------------

def ibz_cornacchia_prime(x, y, p):
    """Solves x^2 + y^2 = p for a prime p.  Returns (ret, x, y); x and y are the values passed in
    when the C does not write them (ret = 0 before the lattice step)."""
    if p.v == 2:
        return 1, _ONE, _ONE
    if p.v == 1:
        return 1, _ZERO, _ONE
    if (ibz_get(p) & 3) != 1:
        return 0, x, y
    ret, root = ibz_sqrt_m1_mod_verified(p)
    if not ret:
        return 0, x, y
    x, y = quat_lll_dim2_sumofsquares(p, root)
    x2 = ibz_mul(x, x)
    y2 = ibz_mul(y, y)
    x2 = ibz_add(x2, y2)
    if x.v > y.v:
        x, y = y, x
    return (1 if x2.v == p.v else 0), x, y


# ---------------------------------------------------------------------------------------------
# lattice.c
# ---------------------------------------------------------------------------------------------

def ibz_mat_4x4_is_triangular(mat):
    if mat[1][0].v or mat[2][0].v or mat[2][1].v or mat[3][0].v or mat[3][1].v or mat[3][2].v:
        return 0
    return 1


def ibz_mat_4x4_is_hnf(mat):
    res = 1
    ind = 0
    for i in range(4):
        for j in range(i):
            res = res and mat[i][j].v == 0
        found = 0
        for j in range(i, 4):
            if found:
                res = res and mat[i][j].v >= 0
                res = res and mat[i][ind].v > mat[i][j].v
            else:
                if mat[i][j].v != 0:
                    found = 1
                    ind = j
                    res = res and mat[i][j].v > 0
    linestart = -1
    for j in range(4):
        i = 0
        while i < 4 and mat[i][j].v == 0:
            i += 1
        if i != 4:
            res = res and linestart < i
    return 1 if res else 0


def quat_lattice_reduce_denom(lat):
    gcd = ibz_mat_4x4_gcd(lat.basis)
    gcd = ibz_gcd(gcd, lat.denom)
    basis = ibz_mat_4x4_scalar_div(gcd, lat.basis)
    denom, _ = ibz_div(lat.denom, gcd)
    return QuatLattice(ibz_abs(denom), basis)


def quat_lattice_inclusion(sublat, overlat):
    res = 1
    b = sublat.basis
    for i in range(4):
        elem = QuatAlgElem(sublat.denom, [b[0][i], b[1][i], b[2][i], b[3][i]])
        res = res and quat_lattice_contains(overlat, elem)[0]
    return 1 if res else 0


def quat_lattice_equal(a, b):
    return 1 if (quat_lattice_inclusion(a, b) and quat_lattice_inclusion(b, a)) else 0


def quat_lattice_gram(lattice):
    b = lattice.basis
    G = [[None] * 4 for _ in range(4)]
    for i in range(4):
        for j in range(i + 1):
            s = _ZERO
            for k in range(4):
                tmp = ibz_mul(b[k][i], b[k][j])
                if k >= 2:
                    tmp = ibz_mul(tmp, _P)
                s = ibz_add(s, tmp)
            G[i][j] = ibz_mul(s, ibz_const_two)
    for i in range(4):
        for j in range(i + 1, 4):
            G[i][j] = G[j][i]
    return G


def quat_lattice_sample_from_ball(lattice, radius, prng_domain, res=None, want_norm=True):
    """Samples an element of `lattice` (as output by quat_ideal_mul_O0) of norm <= radius.
    Returns (ok, res, res_ideal_norm); on ok = 0 `res` is the value passed in (default: initialised
    element) and the norm is None.  want_norm=False: C res_ideal_norm == NULL (None returned)."""
    basis = lattice.basis
    # Gram matrix of the lattice
    G = quat_ideal_product_gram_matrix(lattice)
    # Correct by 2 (Gram matrix corresponds to twice the norm)
    rad = ibz_mul_2exp(radius, 1)
    ok, box, U = quat_lattice_bound_parallelogram(lattice, rad)
    if not ok:
        return ok, (QuatAlgElem() if res is None else res), None
    x = [_ZERO] * 4
    while True:
        for i in range(4):
            bi = box[i]
            if bi.v == 0:
                x[i] = _ZERO
            else:
                tmp = ibz_mul_2exp(bi, 1)
                r, xi = ibz_rand_interval_with_domain(_ZERO, tmp, prng_domain)
                ok &= r
                xi = ibz_sub(xi, bi)
                x[i] = ibz_set_bound(xi, bi.b)
                if not ok:
                    return ok, (QuatAlgElem() if res is None else res), None
        # Map to parallelogram
        x = ibz_mat_4x4_eval_t(x, U)
        # Evaluate quadratic form
        tmp = quat_qf_eval(G, x)
        if not ((tmp.v & 3) == 0 or tmp.v > rad.v):
            break
    norm = None
    if want_norm:
        norm = ibz_div_2exp(tmp, 1)
    out = quat_alg_normalize(QuatAlgElem(lattice.denom, ibz_mat_4x4_eval(basis, x)))
    out.denom = ibz_set_bound(out.denom, 3)
    n = (radius.b + basis[0][0].b) // 2 + out.denom.b + 3
    out.coord = [ibz_set_bound(c, n) for c in out.coord]
    if want_norm:
        norm = ibz_set_bound(norm, radius.b)
    return ok, out, norm


# ---------------------------------------------------------------------------------------------
# lll_applications.c
# ---------------------------------------------------------------------------------------------

def quat_ideal_reduce_basis(ideal):
    """Reduced basis (columns v1, i*v1, v2, i*v2, denominator 2) of an O0-ideal in inert HNF."""
    ipt = quat_to_lattice(ideal)
    nb = ideal.norm.b
    reduced = quat_lll_reduce_O0_ideal(ipt, QUATALG_PINFTY, nb + 2)
    rb = reduced.basis
    basis = [None] * 4
    for i in range(4):
        b = 1 + (((_PBITS if i < 2 else 0) + nb) // 2)
        basis[i] = [ibz_set_bound(rb[i][j], b) for j in range(4)]
    b = 1 + ((_PBITS // 2 + nb) // 2) + 1
    for j in range(2):
        basis[j][0] = ibz_set_bound(basis[j][0], b)
    b = 1 + (-(_PBITS // 2) + nb) + 1
    if b < 1:
        b = 1
    for j in range(2, 4):
        basis[j][0] = ibz_set_bound(basis[j][0], b)
    return QuatLattice(_TWO3, basis)


def quat_lattice_bound_parallelogram(lat, radius):
    """Returns (ret, box, U): ret = 0 iff the box only contains the origin."""
    _, gram_diag, Ainv = quat_lll_dual_reduce_ideal(lat, QUATALG_PINFTY)
    den = ibz_mul(lat.basis[0][0], _P)
    trivial = 1
    box = [None] * 4
    for i in range(4):
        num = ibz_mul(gram_diag[i], radius)
        num, _ = ibz_div(num, den)
        bx = ibz_sqrt_floor(num)
        if bx.v:
            trivial = 0
        box[i] = ibz_set_bound(bx, ibz_bitsize(bx) + 1)
    U = [[None] * 4 for _ in range(4)]
    for i in range(4):
        for j in range(4):
            u = Ainv[j][i]
            U[i][j] = ibz_set_bound(u, ibz_bitsize(u) + 1)
    return (0 if trivial else 1), box, U


# ---------------------------------------------------------------------------------------------
# stdorder.c
# ---------------------------------------------------------------------------------------------

def quat_represent_integer(gamma, n_gamma, prng_domain):
    """Finds gamma in O0 of norm n_gamma (odd).  Returns (found, gamma); gamma is the value
    passed in when nothing is found."""
    found = 0
    coeffs = [_ZERO] * 4
    bit_bound = _PBITS
    temp = ibz_mul(_P, _P)
    temp = ibz_sqrt_floor(temp)
    counter, temp = ibz_div(n_gamma, temp)
    counter = ibz_set_bound(counter, bit_bound)

    sq_bound, bound = ibz_div(n_gamma, _P)
    sq_bound = ibz_sub(sq_bound, _ONE)
    sq_bound = ibz_set_bound(sq_bound, bit_bound)
    bound = ibz_sqrt_floor(sq_bound)

    while not found and counter.v != 0:
        counter = ibz_sub(counter, _ONE)
        counter = ibz_set_bound(counter, bit_bound)

        ret, coeffs[2] = ibz_rand_interval_with_domain(_ONE, bound, prng_domain)
        if not ret:
            return found, gamma
        cornacchia_target = ibz_mul(coeffs[2], coeffs[2])
        temp = ibz_mul(cornacchia_target, _P)
        temp = ibz_sub(n_gamma, temp)
        temp, sq_bound = ibz_div(temp, _P)
        temp = ibz_set_bound(temp, bit_bound)
        temp = ibz_sqrt_floor(temp)

        if temp.v == 0:
            continue
        ret, coeffs[3] = ibz_rand_interval_with_domain(_ONE, temp, prng_domain)
        if not ret:
            return found, gamma
        temp = ibz_mul(coeffs[3], coeffs[3])
        cornacchia_target = ibz_add(cornacchia_target, temp)
        cornacchia_target = ibz_mul(cornacchia_target, _P)
        cornacchia_target = ibz_sub(n_gamma, cornacchia_target)
        cornacchia_target = ibz_set_bound(cornacchia_target, n_gamma.b)

        if ibz_probab_prime(cornacchia_target, QUAT_primality_num_iter):
            found, coeffs[0], coeffs[1] = ibz_cornacchia_prime(coeffs[0], coeffs[1], cornacchia_target)
        else:
            found = 0

        if found:
            n = cornacchia_target.b // 2 + 2
            coeffs[0] = ibz_set_bound(coeffs[0], n)
            coeffs[1] = ibz_set_bound(coeffs[1], n)

    if found:
        gamma = QuatAlgElem(_ONE, coeffs)
    return found, gamma


# ---------------------------------------------------------------------------------------------
# ideal.c
# ---------------------------------------------------------------------------------------------

def quat_to_lattice(ideal):
    lattice = quat_lattice_O0_set()
    b = lattice.basis
    nb = ideal.norm.b + 1
    b[0][0] = ibz_set_bound(ibz_mul_2exp(ideal.norm, 1), nb)
    b[1][1] = b[0][0]
    b[2][2] = _ONE
    b[0][2] = ibz_set_bound(ibz_mul_2exp(ideal.x, 1), nb)
    b[1][2] = ibz_add(ibz_set_bound(ibz_mul_2exp(ideal.y, 1), nb), _ONE)
    b[1][3] = b[0][2]
    b[0][3] = ibz_set_bound(ibz_sub(b[0][0], b[1][2]), nb)
    return lattice


def quat_xyn_to_inert_ideal(x, y, n):
    return QuatIdeal(ibz_set_bound(x, n.b), ibz_set_bound(y, n.b), n)


def quat_ideal_odd_inert_gen(ideal):
    gen = quat_alg_elem_set(2, 0, 0, 1, 0)
    gen.coord[0] = ibz_add(ideal.x, ideal.x)
    gen.coord[1] = ibz_add(ibz_add(ideal.y, ideal.y), _ONE)
    return gen


def quat_ideal_copy(copied):
    return QuatIdeal(copied.x, copied.y, copied.norm)


def quat_ideal_create_O0_inert_odd(ideal, gen, norm):
    """InertGenToIdOdd.  Returns (1, ideal); `ideal` is the old value of the C output, returned
    unchanged when no inert HNF is found (the C then does not write it)."""
    tmp_gen = quat_alg_normalize(gen)
    tmp_gen = quat_mod_O0(tmp_gen, norm)
    tmp_gen.denom = _ONE
    c = tmp_gen.coord

    # gen = a,b,c,d, s = c^2+d^2 mod n
    tmp = ibz_mul(c[2], c[2])
    r = ibz_mul(c[3], c[3])
    tmp = ibz_add(tmp, r)
    s = ibz_mod(tmp, norm)
    tmp = ibz_gcd(norm, s)

    if tmp.v != 1:
        q = norm
        while tmp.v != 1:
            q, r = ibz_div(q, tmp)
            tmp = ibz_gcd(q, s)
        mul_helper = quat_alg_elem_set(1, 0, 0, 1, 0)
        mul_helper.coord[0] = q
        tmp_gen = quat_alg_mul(mul_helper, tmp_gen, QUATALG_PINFTY)
        tmp_gen.coord = [ibz_mod(x, norm) for x in tmp_gen.coord]
        tmp_gen = quat_alg_normalize(tmp_gen)
        c = tmp_gen.coord
        tmp = ibz_mul(c[2], c[2])
        r = ibz_mul(c[3], c[3])
        s = ibz_add(tmp, r)
        tmp = ibz_gcd(s, norm)
    if tmp.v == 1:
        # t = (2s)^-1 mod n
        tmp = ibz_add(s, s)
        _, t = ibz_invmod(tmp, norm)
        # x = 2 ((ac + bd)t mod N )
        tmp_g = ibz_vec_2_gaussian_mul([c[0], c[1]], [c[2], ibz_neg(c[3])])
        g0 = ibz_mod(tmp_g[0], norm)
        g1 = ibz_mod(tmp_g[1], norm)
        tmp = ibz_mul(g0, t)
        x = ibz_mod(tmp, norm)
        #  y = 1 + 2 ((bc - ad - s)t mod N )
        tmp = ibz_sub(g1, s)
        tmp = ibz_mod(tmp, norm)
        tmp = ibz_mul(tmp, t)
        y = ibz_mod(tmp, norm)
        ideal = quat_xyn_to_inert_ideal(x, y, norm)
    return 1, ideal


def quat_ideal_create_O0_odd(ideal, gen, norm):
    """Returns (ideal, split_gen): the inert part (inert HNF) and the split part u + iv of the
    left O0-ideal of odd norm `norm` generated by gen.  `ideal` is the old value of the C output
    (see quat_ideal_create_O0_inert_odd); pass None for an initialised ideal."""
    if ideal is None:
        ideal = QuatIdeal()
    tmp_gen = quat_mod_O0(gen, norm)
    tmp_gen = quat_alg_normalize(tmp_gen)
    tmp_gen.denom = _ONE
    c = tmp_gen.coord
    # to fix ij -> ji
    uv = ibz_vec_2_gaussian_gcd([c[0], c[1]], [c[2], ibz_neg(c[3])])

    setter = quat_alg_elem_set(1, 0, 0, 0, 0)
    uv = ibz_vec_2_gaussian_gcd(uv, [norm, setter.coord[1]])
    tmp = ibz_neg(uv[1])
    if uv[0].v == 0 and (tmp.v == 1 or uv[1].v == 1):
        uv = ibz_vec_2_set(1, 0)
    n2 = ibz_sum_two_squares(uv[0], uv[1])
    n, tmp = ibz_div(norm, n2)
    setter = quat_alg_elem_set(1, 0, 0, 0, 0)
    setter.coord[0] = uv[0]
    setter.coord[1] = ibz_neg(uv[1])
    setter.denom = n2
    tmp_gen = quat_alg_mul(tmp_gen, setter, QUATALG_PINFTY)
    tmp_gen = quat_mod_O0(tmp_gen, norm)
    tmp_gen = quat_alg_normalize(tmp_gen)

    # Ideal_inert
    _, ideal = quat_ideal_create_O0_inert_odd(ideal, tmp_gen, n)
    split_gen = quat_alg_elem_set(1, 1, 0, 0, 0)
    split_gen.coord[0] = uv[0]
    split_gen.coord[1] = uv[1]
    return ideal, split_gen


def quat_ideal_create_O0_pow_two(gen, norm, ideal=None):
    """GenToIdPowTwo.  Returns (ret, ideal); ret = 0 if i+1 is in ideal + 2*O0 (then the C does
    not write its output: `ideal`, default an initialised ideal, is returned)."""
    if norm.v == 1:
        return 1, QuatIdeal(_ZERO, _ONE, _ONE)
    tmp_gen = quat_alg_normalize(gen)
    tmp_gen = quat_mod_O0(tmp_gen, norm)
    abcd = quat_change_to_O0_basis(tmp_gen)

    if not ((abcd[2].v ^ abcd[3].v) & 1):
        if (abcd[2].v & 1) and (abcd[3].v & 1) and ((abcd[1].v ^ abcd[0].v) & 1):
            setter = quat_alg_elem_set(2, 0, 1, 1, 0)
            tmp_gen = quat_alg_mul(setter, tmp_gen, QUATALG_PINFTY)
            tmp_gen = quat_alg_normalize(tmp_gen)
            tmp_gen = quat_mod_O0(tmp_gen, norm)
            abcd = quat_change_to_O0_basis(tmp_gen)
        else:
            return 0, (QuatIdeal() if ideal is None else ideal)
    if abcd[2].v & 1:
        setter = quat_alg_elem_set(1, 0, 1, 0, 0)
        tmp_gen = quat_alg_mul(setter, tmp_gen, QUATALG_PINFTY)
        tmp_gen = quat_mod_O0(tmp_gen, norm)
        abcd = quat_change_to_O0_basis(tmp_gen)
    a, b, c, d = abcd

    # s = d^2+c^2
    s = ibz_mul(c, c)
    d2 = ibz_mul(d, d)
    s = ibz_add(s, d2)
    # t=s^{-1}[2^e]
    _, t = ibz_invmod(s, norm)

    # x =  2 (t(ac + bd + cd) mod 2e )
    x = ibz_mul(a, c)
    y = ibz_mul(b, d)
    x = ibz_add(x, y)
    y = ibz_mul(c, d)
    x = ibz_add(x, y)
    x = ibz_mod(x, norm)
    x = ibz_mul(t, x)
    x = ibz_mod(x, norm)
    #  y= 1 + 2 t(bc - da -d^2) mod 2^e
    y = ibz_mul(b, c)
    tmp = ibz_mul(a, d)
    y = ibz_sub(y, tmp)
    y = ibz_sub(y, d2)
    y = ibz_mod(y, norm)
    y = ibz_mul(y, t)
    y = ibz_mod(y, norm)
    return 1, quat_xyn_to_inert_ideal(x, y, norm)


def quat_random_ideal_O0_given_prime_norm(norm, prng_domain):
    """PrimeNormIdealInertSampling.  Returns (ret, ideal)."""
    n2 = ibz_add(norm, norm)
    n4 = ibz_add(n2, n2)
    nm1 = ibz_sub(norm, _ONE)
    while True:
        ret, x = ibz_rand_interval_with_domain(_ZERO, nm1, prng_domain)
        if not ret:
            return 0, QuatIdeal()
        x = ibz_add(x, x)
        tmp = ibz_mul(x, x)
        tmp = ibz_mod(tmp, n4)
        tmp = ibz_add(_P, tmp)
        tmp = ibz_neg(tmp)
        tmp = ibz_mod(tmp, n4)
        rp = ibz_mod(tmp, norm)
        if (tmp.v & 3) < 2 and ibz_legendre(rp, norm) == 1:
            break
    _, rp = ibz_sqrt_mod_p(rp, norm)
    r4 = ibz_set(tmp.v & 1, 2)
    y = ibz_set(4, 4)
    y = ibz_crt(r4, rp, y, norm)
    ret, r4 = ibz_rand_interval_with_domain(_ZERO, _ONE, prng_domain)
    if not ret:
        return 0, QuatIdeal()
    y = ibz_cneg(y, r4.v & 1)
    y = ibz_mod(y, n2)

    y = ibz_sub(y, _ONE)
    y = ibz_div_2exp(y, 1)
    x = ibz_div_2exp(x, 1)
    return 1, quat_xyn_to_inert_ideal(x, y, norm)


def quat_random_ideal_O0_given_arbitrary_odd_norm(norm, shift_gen, prng_domain, ideal=None):
    """RandomIdealGivenNorm.  Returns (ret, ideal, split_gen): the output ideal is
    ideal * split_gen.  On failure (ret = 0) the C does not write its outputs: `ideal` (default
    an initialised ideal) and an initialised element are returned."""
    if ideal is None:
        ideal = QuatIdeal()
    n_temp = ibz_mul(QUAT_prime_cofactor, norm)
    found, gen = quat_represent_integer(QuatAlgElem(), n_temp, prng_domain)
    found = found and not quat_alg_elem_is_zero(gen)
    if not found:
        return 0, ideal, QuatAlgElem()

    # now we just have to rerandomize the class of the ideal generated by gen
    gen_rerand = QuatAlgElem()
    rc = gen_rerand.coord
    while True:
        for i in range(4):
            ret, rc[i] = ibz_rand_interval_with_domain(_ONE, norm, prng_domain)
            if not ret:
                return 0, ideal, QuatAlgElem()
        n_temp, _ = quat_alg_norm(gen_rerand, QUATALG_PINFTY)
        disc = ibz_gcd(n_temp, norm)
        if disc.v == 1 and not quat_alg_elem_is_zero(gen_rerand):
            break

    gen = quat_alg_mul(gen, gen_rerand, QUATALG_PINFTY)
    gen = quat_mod_O0(gen, norm)
    # applying the multiplication by shift_gen
    gen_rerand = quat_mod_O0(shift_gen, norm)
    gen = quat_alg_mul(gen, gen_rerand, QUATALG_PINFTY)
    gen = quat_mod_O0(gen, norm)

    ideal, split_gen = quat_ideal_create_O0_odd(ideal, gen, norm)
    return 1, ideal, split_gen


def quat_ideal_intersect_O0(a, b, split_a):
    """Intersect: inert HNF of I with I * split_a = (a * split_a) intersected with b (coprime odd
    norms).  split_a may be None (meaning 1)."""
    if split_a is None:
        x = b.x
        y = b.y
    else:
        sc = split_a.coord
        # setter = x2+iy2
        s0 = ibz_add(b.x, b.x)
        s1 = ibz_add(b.y, b.y)
        s1 = ibz_add(s1, _ONE)

        tmp = [sc[0], ibz_neg(sc[1])]
        t = ibz_add(b.norm, b.norm)
        tmp = ibz_vec_2_gaussian_mul(tmp, tmp)
        tmp = [ibz_mod(tmp[0], t), ibz_mod(tmp[1], t)]
        tmp = ibz_vec_2_gaussian_mul([s0, s1], tmp)
        tmp = [ibz_mod(tmp[0], t), ibz_mod(tmp[1], t)]

        u2 = ibz_mul(sc[0], sc[0])
        v2 = ibz_mul(sc[1], sc[1])
        t = ibz_add(u2, v2)

        # t = (u^2+v^2)^{-1}mod N2
        _, t = ibz_invmod(t, b.norm)
        x = ibz_div_2exp(tmp[0], 1)
        # X2 = (X2 / 2) t mod N2
        x = ibz_mul(x, t)
        x = ibz_mod(x, b.norm)
        # Y2 = ((Y2 - u^2 - v^2 ) / 2) t mod N2
        y = ibz_sub(tmp[1], u2)
        y = ibz_sub(y, v2)
        y = ibz_div_2exp(y, 1)
        y = ibz_mul(y, t)
        y = ibz_mod(y, b.norm)

    # x =  CRT([x1 , X2 ], [N1 , N2 ]),  y =  CRT([y1 , Y2 ], [N1 , N2 ])
    x = ibz_crt(a.x, x, a.norm, b.norm)
    y = ibz_crt(a.y, y, a.norm, b.norm)
    r = ibz_mul(a.norm, b.norm)
    return quat_xyn_to_inert_ideal(x, y, r)


def quat_ideal_mul_O0(a, b):
    """Lattice of the product ideal (denominator 2, inert triangular shape)."""
    an = a.norm
    bn = b.norm
    d, u, v = ibz_xgcd(an, bn)
    # X 1 = N 2 (-vx 1 mod (2N 1 ))
    d = ibz_add(a.x, a.x)
    d = ibz_mul(v, d)
    d = ibz_neg(d)
    an2 = ibz_add(an, an)
    d = ibz_mod(d, an2)
    x1 = ibz_mul(d, bn)
    # X 2 = N 1 (ux 2 mod (2N 2 ))
    d = ibz_add(b.x, b.x)
    d = ibz_mul(u, d)
    bn2 = ibz_add(bn, bn)
    d = ibz_mod(d, bn2)
    x2 = ibz_mul(d, an)
    # Y 1 = N 2 (-vy 1 mod (2N 1 ))
    tmp = ibz_add(a.y, a.y)
    tmp = ibz_add(tmp, _ONE)
    d = ibz_mul(v, tmp)
    d = ibz_neg(d)
    d = ibz_mod(d, an2)
    y1 = ibz_mul(d, bn)
    # Y 2 = N 1 (uy 2 mod (2N 2 ))
    tmp = ibz_add(b.y, b.y)
    tmp = ibz_add(tmp, _ONE)
    d = ibz_mul(u, tmp)
    d = ibz_mod(d, bn2)
    y2 = ibz_mul(d, an)
    # make matrix
    tmp = ibz_mul(an, bn)
    m = ibz_mat_4x4_identity()
    m[0][0] = ibz_add(tmp, tmp)
    m[1][1] = m[0][0]
    m[0][2] = ibz_add(x2, x1)
    m[1][2] = ibz_sub(y2, y1)
    m[1][3] = ibz_sub(x2, x1)
    m[0][3] = ibz_neg(ibz_add(y2, y1))
    return QuatLattice(_TWO3, m)


def quat_ideal_product_gram_matrix(lat):
    """Gram matrix of a lattice that is exactly as output by quat_ideal_mul_O0."""
    b = lat.basis
    b00 = b[0][0]
    # xs
    ax2 = ibz_sub(b[0][2], b[1][3])
    bx2 = ibz_add(b[0][2], b[1][3])
    ax2 = ibz_div_2exp(ax2, 1)
    bx2 = ibz_div_2exp(bx2, 1)
    #  ys
    by = ibz_add(b[0][3], b[1][2])
    by = ibz_neg(by)
    ay = ibz_sub(b[1][2], b[0][3])
    ay = ibz_div_2exp(ay, 1)
    by = ibz_div_2exp(by, 1)
    nanb = ibz_div_2exp(b00, 1)
    # G3,3 = (p + 4(X1 + X2)2 + (Y2 - Y1)^2) / (2N1 N2)
    tmp = ibz_add(ax2, bx2)
    g22 = ibz_mul(tmp, tmp)
    tmp = ibz_sub(ay, by)
    tmp = ibz_mul(tmp, tmp)
    g22 = ibz_add(g22, tmp)
    g22 = ibz_add(g22, _P)
    g22, tmp = ibz_div(g22, b00)
    # A = Y1 Y2
    r = ibz_mul(ay, by)
    # B = 4X1 X2
    s = ibz_mul(ax2, bx2)
    # C = (Y1 + 2X1)(Y2 + 2X2)
    tmp = ibz_add(ax2, by)
    t = ibz_add(bx2, ay)
    t = ibz_mul(t, tmp)
    # G4,4 = G3,3 + (A - B) / (N1 N2)
    g33 = ibz_sub(r, s)
    g33, tmp = ibz_div(g33, nanb)
    g33 = ibz_mul_2exp(g33, 1)
    g33 = ibz_add(g33, g22)
    # G3,4 = (-C + A + B) / (N1 N2)
    g23 = ibz_add(r, s)
    g23 = ibz_sub(g23, t)
    g23, tmp = ibz_div(g23, nanb)
    # G1,3 = 2(X1 + X2)
    g02 = ibz_add(ax2, bx2)
    # G1,4 = -(Y1 + Y2)
    g03 = ibz_neg(ibz_add(ay, by))
    # G2,3 = (Y2 - Y1)
    g12 = ibz_sub(ay, by)
    # G2,4 = 2(X2 - X1)
    g13 = ibz_sub(bx2, ax2)
    upper = nanb.b
    if _PBITS > upper:
        upper = _PBITS
    n = upper + 5
    sb = ibz_set_bound
    g00 = sb(b00, n)
    g01 = sb(_ZERO, n)
    g02 = sb(g02, n)
    g03 = sb(g03, n)
    g12 = sb(g12, n)
    g13 = sb(g13, n)
    g22 = sb(g22, n)
    g23 = sb(g23, n)
    g33 = sb(g33, n)
    return [[g00, g01, g02, g03],
            [g01, g00, g12, g13],
            [g02, g12, g22, g23],
            [g03, g13, g23, g33]]


def quat_ideal_create_O0_inert(gen, norm):
    """Returns (ret, ideal): the inert part of the O0-ideal generated by gen and norm; ret = 1 iff
    the whole ideal is inert."""
    inert_two = 1
    val = ibz_two_adic(norm)
    n_odd = ibz_div_2exp(norm, val)
    elem = gen
    odd, split = quat_ideal_create_O0_odd(None, elem, n_odd)
    n_odd, n_even = quat_alg_norm(split, QUATALG_PINFTY)
    inert_odd = ibz_is_one(n_odd)
    n_even = ibz_mul_2exp(_ONE, val)
    if ibz_two_adic(n_even) > 0:
        elem = quat_mod_O0(elem, n_even)
        co = quat_change_to_O0_basis(elem)
        split = quat_alg_elem_set(2, 1, -1, 0, 0)
        while (n_even.v != 1 and not ((co[2].v ^ co[3].v) & 1) and
               (not ((co[1].v ^ co[0].v) & 1) or not (co[3].v & 1))):
            inert_two = 0
            elem = quat_alg_mul(split, elem, QUATALG_PINFTY)
            elem = quat_mod_O0(elem, n_even)
            co = quat_change_to_O0_basis(elem)
            n_even = ibz_div_2exp(n_even, 1)
    _, even = quat_ideal_create_O0_pow_two(elem, n_even)
    ideal = quat_ideal_intersect_O0(odd, even, None)
    return (1 if (inert_odd and inert_two) else 0), ideal


def quat_ideal_shortest_equivalent(ideal, want_gen=True, want_equiv=True):
    """Returns (gen, equiv, red): red is the shortest ideal equivalent to `ideal` (canonical
    choice), equiv the shortest element of ideal, gen the element red is created from.
    want_gen / want_equiv = False correspond to NULL pointers in C (None is returned)."""
    lat = quat_ideal_reduce_basis(ideal)
    nb = ideal.norm.b
    coord = ibz_mat_4x4_eval(lat.basis, ibz_vec_4_set(1, 0, 0, 0))
    b = (_PBITS // 2 + nb) // 2 + 1
    coord[0] = ibz_set_bound(coord[0], b)
    coord[1] = ibz_set_bound(coord[1], b)
    b = _tdiv2(-(_PBITS // 2) + nb) + 1
    if b < 1:
        b = 1
    coord[2] = ibz_set_bound(coord[2], b)
    coord[3] = ibz_set_bound(coord[3], b)
    elem = QuatAlgElem(ibz_set_bound(lat.denom, 3), coord)
    equiv = elem if want_equiv else None

    n, gcd = quat_alg_norm(elem, QUATALG_PINFTY)
    n, gcd = ibz_div(n, ideal.norm)
    n = ibz_set_bound(n, _PBITS + 1)
    gcd = ibz_gcd(n, ideal.norm)

    elem = quat_alg_conj(elem)
    if gcd.v != 1:
        prod = ibz_mul(n, ideal.norm)
        tmp = QuatAlgElem(lat.denom)
        _, tmp, _ = quat_ideal_small_equivalent_coprime_enumeration(
            tmp, QuatIdeal(), lat, ideal.norm, prod, _prng.default_domain())
        elem = quat_alg_mul(tmp, elem, QUATALG_PINFTY)
        elem.denom = ibz_mul(elem.denom, ideal.norm)
        elem = quat_alg_normalize(elem)
        elem = quat_mod_O0(elem, n)
    _, red = quat_ideal_create_O0_inert(elem, n)
    gen = elem if want_gen else None

    # make canonical choice despite i
    d = ibz_mul_2exp(red.x, 1)
    if d.v > red.norm.v:
        red.x = ibz_sub(red.norm, red.x)
        red.y = ibz_sub(red.norm, red.y)
        red.y = ibz_sub(red.y, _ONE)
        elem = quat_alg_elem_set(1, 0, 1, 0, 0)
        if want_equiv:
            equiv = quat_alg_mul(elem, equiv, QUATALG_PINFTY)
        if want_gen:
            gen = quat_alg_mul(gen, elem, QUATALG_PINFTY)
    return gen, equiv, red


def quat_ideal_small_equivalent_coprime_enumeration(gen, equiv, ideal, ideal_norm, coprime_to, prng_domain):
    """Samples small combinations of the reduced basis `ideal` (a lattice) until the equivalent
    ideal has an odd norm that is prime (coprime_to None or 0), coprime to coprime_to, or just
    odd (coprime_to == 2).
    Returns (found, gen, equiv).  gen: None corresponds to the C gen == NULL (None is returned),
    anything else requests the generator.  equiv: old value of the C output (see
    quat_ideal_create_O0_inert_odd), None for an initialised ideal.  found is the C value
    (-1 when it is the raw result of ibz_is_odd / ibz_is_one / ibz_probab_prime)."""
    found = 0
    prime = coprime_to is None or coprime_to.v == 0
    add_check = coprime_to is None or coprime_to.v != 2
    want_gen = gen is not None
    basis = ideal.basis
    denom = ideal.denom
    m = QUAT_equiv_bound_coeff
    bound = _EQUIV_BOUND_BITS
    b01 = (ideal_norm.b + bound * 2 + _PBITS) // 2
    b23 = (ideal_norm.b + bound * 2) // 2
    coeffs = [_ZERO] * 4
    while not found:
        for i in range(4):
            ret, coeffs[i] = ibz_rand_interval_minm_m_with_domain(m, prng_domain)
            if not ret:
                return found, gen, equiv
        if ibz_vec_4_is_zero(coeffs):
            continue
        n = ibz_vec_4_content(coeffs)
        coeffs = ibz_vec_4_scalar_div(n, coeffs)
        coord = ibz_mat_4x4_eval(basis, coeffs)
        coord[0] = ibz_set_bound(coord[0], b01)
        coord[1] = ibz_set_bound(coord[1], b01)
        coord[2] = ibz_set_bound(coord[2], b23)
        coord[3] = ibz_set_bound(coord[3], b23)
        elem = QuatAlgElem(denom, coord)

        n, d = quat_alg_norm(elem, QUATALG_PINFTY)
        n, d = ibz_div(n, ideal_norm)
        found = ibz_is_odd(n)

        if found and add_check:
            if prime:
                found = ibz_probab_prime(n, QUAT_primality_num_iter)
            else:
                found = ibz_is_one(ibz_gcd(n, coprime_to))

        if found:
            n = ibz_set_bound(n, bound * 2 + _PBITS + 2)
            if want_gen:
                gen = elem
            elem = quat_alg_conj(elem)
            equiv, elem = quat_ideal_create_O0_odd(equiv, elem, n)
            # factoring out the split part
            if want_gen:
                gen = quat_alg_mul(elem, gen, QUATALG_PINFTY)
                n, d = quat_alg_norm(elem, QUATALG_PINFTY)
                gen.coord = ibz_vec_4_scalar_div(n, gen.coord)
    return found, gen, equiv


def quat_ideal_small_equivalent_coprime(ideal, coprime_to, prng_domain, want_gen=True):
    """EquivalentCoprimeIdeal.  Returns (found, gen, equiv): equiv is an odd-norm inert ideal
    equivalent to `ideal` whose norm is prime (coprime_to None or 0), coprime to coprime_to, or
    just odd (coprime_to == 2); gen its generator (None with want_gen=False, the C gen == NULL).
    As in the C callers, the output ideal overwrites the input one (equiv == ideal in C), which
    matters only when the C leaves the output untouched.  found is the C value (may be -1)."""
    red = quat_ideal_reduce_basis(ideal)
    in_b = ideal.norm.b
    found, gen, equiv = quat_ideal_small_equivalent_coprime_enumeration(
        QuatAlgElem() if want_gen else None, ideal, red, ideal.norm, coprime_to, prng_domain)
    if gen is not None:
        gen = quat_alg_normalize(gen)
        n = (in_b + equiv.norm.b) // 2 + 1
        gen.coord = [ibz_set_bound(c, n) for c in gen.coord]
        gen.denom = ibz_set_bound(gen.denom, 3)
    return found, gen, equiv


# ---------------------------------------------------------------------------------------------
# qlapoty.c
# ---------------------------------------------------------------------------------------------

def quat_qlapoty_dim2_reduce_last_step(ipt):
    a00 = ipt[0][0]
    a10 = ipt[1][0]
    n0 = ibz_sum_two_squares(a00, a10)
    tmp = ibz_mul(a00, ipt[0][1])
    t = ibz_mul(a10, ipt[1][1])
    t = ibz_add(tmp, t)
    tmp = ibz_rounded_div(t, n0)
    m01 = ibz_sub(ipt[0][1], ibz_mul(tmp, a00))
    m11 = ibz_sub(ipt[1][1], ibz_mul(tmp, a10))
    return [[a00, m01], [a10, m11]]


def quat_qlapoty_gen_to_dim2_lattice(gen, N, want_target=True):
    """Returns (lat, target); target is None with want_target=False (C target == NULL)."""
    ab0 = gen.coord[0]
    ab1 = gen.coord[1]
    N4 = ibz_mul_2exp(N, 2)
    # set gcd and Bezout coefficients
    gcd = ibz_gcd(ab0, N4)
    N4div, r = ibz_div(N4, gcd)
    c, r = ibz_div(ab0, gcd)
    # compute c
    _, c = ibz_invmod(c, N4div)
    c = ibz_mul(c, ab1)
    c = ibz_neg(c)
    c = ibz_mod(c, N4div)
    lat = [[c, N4div], [gcd, _ZERO]]
    target = None
    if want_target:
        g, u0, u1 = ibz_xgcd(ab0, ab1)
        g, k0, k1 = ibz_xgcd(g, N4)
        g, u0, u1 = ibz_xgcd(ab0, ab1)
        t0 = ibz_mul(k0, u0)
        t1 = ibz_mul(k0, u1)
        target = [ibz_mod(t0, N4), ibz_mod(t1, N4)]
    return lat, target


def quat_qlapoty_dim2_ct_reduce(Li, N):
    """Returns the reduced 2x2 basis (in place in C).  norm/det must be bounded by 4N."""
    swapped = [[Li[0][1], Li[0][0]], [Li[1][1], Li[1][0]]]
    return quat_lll_dim2_short_basis(swapped, N.b + 2)


def quat_qlapoty_get_short_basis(st, alpha0, N):
    """Returns (basis, target)."""
    N4 = ibz_mul_2exp(N, 2)
    basis, target = quat_qlapoty_gen_to_dim2_lattice(alpha0, N)
    c = basis[0][0]
    gcd = basis[1][0]
    # a1
    xy00, r = ibz_div(st[1], gcd)
    # a2
    xy10 = ibz_mul(c, st[1])
    tmp = ibz_mul(gcd, st[0])
    xy10 = ibz_sub(tmp, xy10)
    xy10, r = ibz_div(xy10, N4)
    # a3 a4
    r, xy11, xy01 = ibz_xgcd(xy00, xy10)
    xy01 = ibz_neg(xy01)
    basis = ibz_mat_2x2_mul(basis, [[xy00, xy01], [xy10, xy11]])
    n = N.b + 10
    basis = [[ibz_set_bound(basis[0][0], n), ibz_set_bound(basis[0][1], n)],
             [ibz_set_bound(basis[1][0], n), ibz_set_bound(basis[1][1], n)]]
    return quat_qlapoty_dim2_reduce_last_step(basis), target


def quat_qlapoty_initialize_bounds(gen, N, Li, twoe, ab=None):
    """Returns (ret, ab, omega, gen, f, big_interval).  gen is in/out in C (the possibly modified
    generator is returned); f and big_interval are the two entries of the C f_and_big_interval.
    On ret = 0 the C has not written ab and f_and_big_interval: `ab` (default initialised) and
    (0, 0) are returned."""
    omega = [Li[0][0], Li[1][0]]
    li = ibz_sum_two_squares(omega[0], omega[1])
    # B2 (N) = sqrt(5N/2) , B1 (N ) = sqrt(N/2), squared
    tmp = ibz_set(5, 4)
    B1 = ibz_mul(N, tmp)
    B1 = ibz_div_2exp(B1, 1)
    B0 = ibz_div_2exp(N, 1)
    #  Ba =  sqrt((2 ^(e+3) N ) - 16N 2 )/p), squared
    Ba = ibz_mul_2exp(twoe, 3)
    tmp = ibz_mul_2exp(N, 4)
    Ba = ibz_sub(Ba, tmp)
    Ba = ibz_mul(Ba, N)
    Ba, r = ibz_div(Ba, _P)
    # if li <= 2B[0] /Ba: Return failure
    r = ibz_mul(li, Ba)
    tmp = ibz_mul_2exp(B0, 1)
    if r.v <= tmp.v:
        return 0, ([_ZERO, _ZERO] if ab is None else ab), omega, gen, 0, 0
    # a = B[0]/li
    ab0, r = ibz_div(B0, li)
    if r.v:
        ab0 = ibz_add(ab0, _ONE)
    # b = min Ba/2, B[1]/li
    ab1, r = ibz_div(B1, li)
    tmp = ibz_div_2exp(Ba, 1)
    if ab1.v > tmp.v:
        ab1 = tmp
    # assume log in base 2, and C=1
    tmp = ibz_sub(ab1, ab0)
    cst = ibz_set(ibz_bitsize(N), 32)
    cst = ibz_mul(cst, cst)
    big = 1 if tmp.v > cst.v else 0
    f = 0
    if not big:
        gcd = ibz_gcd(omega[0], omega[1])
        tmp = ibz_set(5, 4)
        fivef = _ONE
        cst2 = ibz_mul(cst, cst)
        while ibz_divides(gcd, tmp) and fivef.v < cst2.v:
            gcd, r = ibz_div(gcd, tmp)
            fivef = ibz_mul(fivef, tmp)
            f += 1
        if f != 0:
            omega[0], r = ibz_div(omega[0], fivef)
            omega[1], r = ibz_div(omega[1], fivef)
            r = ibz_mul_2exp(omega[0], 1)
            r = ibz_sub(r, omega[1])
            fivevec = quat_alg_elem_set(1, 2, 1, 0, 0)
            fc = fivevec.coord
            # tmp is still 5
            if ibz_divides(r, tmp):
                fc[1] = ibz_neg(fc[1])
            for _ in range(1, f):
                fc[0], fc[1] = ibz_vec_2_gaussian_mul([fc[0], fc[1]], [fc[0], fc[1]])
            omega = ibz_vec_2_gaussian_mul([fc[0], fc[1]], omega)
            gen = quat_alg_mul(fivevec, gen, QUATALG_PINFTY)
        ab0 = ibz_mul(fivef, ab0)
        ab1 = ibz_mul(fivef, ab1)
        tmp = ibz_sub(ab1, ab0)
        big = 1 if tmp.v > cst.v else 0
    return 1, [ab0, ab1], omega, gen, f, big


def quat_qlapoty_loop_one(gen, N, absq, omega, f, big_interval):
    """Returns (alpha0, short_solution).  Samples from the default PRNG domain."""
    k0 = _ZERO
    k1 = _ZERO
    # gcd omega
    gcdomega = ibz_gcd(omega[0], omega[1])

    # sqrt{5^fa^2/2}
    tmp = ibz_div_2exp(absq[0], 1)
    ob0 = ibz_sqrt_floor(tmp)
    # rounding up
    s = ibz_mul(ob0, ob0)
    if s.v != tmp.v and not (absq[0].v & 1):
        ob0 = ibz_add(ob0, _ONE)
    # bsqrt{5^f}
    ob1 = ibz_sqrt_floor(absq[1])

    need_random_sampling = 1
    if ob1.v <= 11:      # bounds_1 <= 11 < sqrt(5^3):  sol = (4 + 3i)
        k0 = ibz_set(4, 4)
        k1 = ibz_set(3, 4)
        need_random_sampling = 0
    if ob1.v <= 4:       # bounds_1 <= 4 < 5:  sol = (2 + i)
        k0 = ibz_set(2, 3)
        k1 = ibz_set(1, 3)
        need_random_sampling = 0
    if ob1.v <= 2:       # bounds_1 <= 2 < sqrt(5):  sol = 1
        k0 = ibz_set(1, 2)
        k1 = ibz_set(0, 2)
        need_random_sampling = 0

    kb = (N.b + _PBITS) // 2
    while True:
        if need_random_sampling:
            # sample k1
            _, k0 = ibz_rand_interval(ob0, ob1)
            # sqrt(max (0,(a^2-k1^2)) rounded up
            ksq = ibz_mul(k0, k0)
            if absq[0].v > ksq.v:
                tmp = ibz_sub(absq[0], ksq)
                tb0 = ibz_sqrt_floor(tmp)
                s = ibz_mul(tb0, tb0)
                if s.v < tmp.v:
                    tb0 = ibz_add(tb0, _ONE)
            else:
                tb0 = _ZERO
            # sqrt(b^2-k1^2) rounded down
            tmp = ibz_sub(absq[1], ksq)
            tb1 = ibz_sqrt_floor(tmp)
            # the value of k1 may be too small to permit the existence of a solution: retry
            if tb0.v > tb1.v:
                continue
            # sample k2
            _, k1 = ibz_rand_interval(tb0, tb1)
        if not ((k0.v ^ k1.v) & 1):
            continue
        tmp = ibz_gcd(k1, k0)
        if tmp.v != 1:
            continue
        tmp = ibz_mul(k1, k1)
        ksq = ibz_mul(k0, k0)
        tmp = ibz_add(ksq, tmp)

        if big_interval:
            tmp = ibz_gcd(tmp, N)
        else:
            tmp = ibz_gcd(tmp, gcdomega)
        if tmp.v != 1:
            continue
        if k0.v & 1:
            k0, k1 = k1, k0
        if f & 1:
            k0, k1 = k1, k0
            k0 = ibz_neg(k0)

        # gaussian gcd
        k1 = ibz_neg(k1)
        gamma = ibz_vec_2_gaussian_gcd([k0, k1], omega)
        k1 = ibz_neg(k1)
        ngamma = ibz_sum_two_squares(gamma[0], gamma[1])

        size_k = 2 * k0.b
        if size_k < 2 * k1.b:
            size_k = 2 * k1.b

        while ngamma.v != 1:
            # update k
            gamma = ibz_vec_2_gaussian_mul(gamma, gamma)
            k0, k1 = ibz_vec_2_gaussian_mul([k0, k1], gamma)
            k0, r = ibz_div(k0, ngamma)
            k1, r = ibz_div(k1, ngamma)
            k0 = ibz_set_bound(k0, size_k)
            k1 = ibz_set_bound(k1, size_k)
            # prepare for next test
            k1 = ibz_neg(k1)
            gamma = ibz_vec_2_gaussian_gcd([k0, k1], omega)
            k1 = ibz_neg(k1)
            ngamma = ibz_sum_two_squares(gamma[0], gamma[1])
        gamma = ibz_vec_2_gaussian_mul(gamma, gamma)
        k0, k1 = ibz_vec_2_gaussian_mul([k0, k1], gamma)
        k0, r = ibz_div(k0, ngamma)
        k1, r = ibz_div(k1, ngamma)
        k0 = ibz_set_bound(k0, kb)
        k1 = ibz_set_bound(k1, kb)

        # alpha0
        work = quat_alg_elem_set(1, 0, 0, 0, 0)
        work.coord[0] = k0
        work.coord[1] = k1
        work = quat_alg_mul(work, gen, QUATALG_PINFTY)
        tmp = ibz_gcd(work.coord[0], work.coord[1])
        tmp = ibz_gcd(N, tmp)
        if tmp.v != 1:
            continue
        break
    st = ibz_vec_2_gaussian_mul([k0, k1], omega)
    return work, st


def quat_qlapoty_loop_two(alpha0, r, st0, N, twoe):
    """Returns (found, l, s, t, sc, tc); the outputs the C has not written are initialised
    values (0)."""
    found = 0
    a0 = alpha0.coord[0]
    a1 = alpha0.coord[1]
    sc = _ZERO
    tc = _ZERO
    deltaN = ibz_set(1 + 2 * (0 if (r.v & 1) else 1), 3)
    deltaN = ibz_mul(deltaN, N)
    # setup lattices
    R, target0 = quat_qlapoty_get_short_basis(st0, alpha0, N)
    _, Rinv, Rdet = ibz_mat_2x2_inv_with_det_as_denom(R)
    N_len = N.b
    e = twoe.b
    tb = 2 * N_len + 10
    t00 = ibz_set_bound(ibz_neg(target0[0]), tb)
    t01 = ibz_set_bound(ibz_neg(target0[1]), tb)

    lam = ibz_neg(_ONE)
    rtwo = ibz_mul_2exp(r, 1)
    twoemdN = ibz_sub(twoe, deltaN)     # 2^e - delta N
    quadN = ibz_mul_2exp(N, 2)          # 4N
    bound, z = ibz_div(twoe, r)
    bound = ibz_sqrt_floor(bound)
    target = [_ZERO, _ZERO]

    while lam.v <= bound.v:
        # get lambda
        lam = ibz_add(lam, ibz_const_two)
        lam = ibz_set_bound(lam, 50)

        tmp = ibz_gcd(lam, quadN)
        if tmp.v != 1:
            continue
        # get s,t
        tmp = ibz_mul(rtwo, lam)
        tmp = ibz_mul(tmp, lam)
        sm = ibz_sub(twoemdN, tmp)
        sm = ibz_set_bound(sm, e)

        _, lambdainv = ibz_invmod(lam, quadN)
        tmp = ibz_mul(sm, lambdainv)
        tmp = ibz_mod(tmp, quadN)
        tmp = ibz_set_bound(tmp, N_len + 10)
        tl0 = ibz_mul(t00, tmp)
        tl1 = ibz_mul(t01, tmp)
        tl0 = ibz_neg(tl0)
        tl1 = ibz_neg(tl1)
        tl0 = ibz_mod(tl0, quadN)
        tl1 = ibz_mod(tl1, quadN)

        target = ibz_mat_2x2_eval(Rinv, [tl0, tl1])
        # Rinv is the adjugate: divide by the determinant and round
        target = [ibz_rounded_div(target[0], Rdet), ibz_rounded_div(target[1], Rdet)]
        target = ibz_mat_2x2_eval(R, target)
        target = [ibz_set_bound(ibz_sub(tl0, target[0]), tb), ibz_set_bound(ibz_sub(tl1, target[1]), tb)]

        # Test solution is alternating sign
        if not ((target[0].v ^ target[1].v) & 1):
            continue
        # get k
        k = ibz_add(sm, deltaN)
        tmp = ibz_mul(target[0], a0)
        sm = ibz_mul(target[1], a1)
        sm = ibz_add(tmp, sm)
        tmp = ibz_mul(sm, lam)
        tmp = ibz_set_bound(tmp, 2 * N_len + 20)
        k = ibz_sub(k, tmp)
        k, tmp = ibz_div(k, N)
        k = ibz_set_bound(k, e)

        # z
        z = ibz_add(k, k)
        sm = ibz_mul(target[0], target[0])
        tmp = ibz_mul(target[1], target[1])
        z = ibz_sub(z, tmp)
        z = ibz_sub(z, sm)
        z = ibz_set_bound(z, tb)

        # z size
        if z.v < 0:
            continue

        # Cornacchia
        if (z.v & 3) == 1 and ibz_probab_prime(z, QUAT_primality_num_iter):
            found, sc, tc = ibz_cornacchia_prime(sc, tc, z)
        else:
            found = 0
        if found:
            break
    if found:
        s = ibz_set_bound(target[0], N_len + 10)
        t = ibz_set_bound(target[1], N_len + 10)
        return found, lam, s, t, sc, tc
    return found, _ZERO, _ZERO, _ZERO, sc, tc


def quat_qlapoty_normeq(ideal):
    """Returns (found, mu1, mu2, theta, smallest); on found = 0 the elements the C has not
    written are initialised elements."""
    _, smallest, small = quat_ideal_shortest_equivalent(ideal, want_gen=False)
    small.norm = ibz_set_bound(small.norm, _PBITS // 2 + 10)
    sn = small.norm

    # compute gen
    gen = quat_ideal_odd_inert_gen(small)
    gc = gen.coord
    gc[0] = ibz_set_bound(gc[0], sn.b)
    gc[1] = ibz_set_bound(gc[1], sn.b)
    gc[2] = ibz_set_bound(gc[2], 2)
    gc[3] = ibz_set_bound(gc[3], 1)
    gen.denom = ibz_set_bound(gen.denom, 3)
    # compute 2d basis and minima
    Li, _ = quat_qlapoty_gen_to_dim2_lattice(gen, sn, want_target=False)
    Li = quat_qlapoty_dim2_ct_reduce(Li, sn)

    # bound adjustment
    twoe = ibz_mul_2exp(_ONE, QUAT_qlapoty_used_power_of_two)
    found, ab, omega, gen, f, big = quat_qlapoty_initialize_bounds(gen, sn, Li, twoe)
    if not found:
        return found, QuatAlgElem(), QuatAlgElem(), QuatAlgElem(), smallest

    # find alpha0
    alpha0, st0 = quat_qlapoty_loop_one(gen, sn, ab, omega, f, big)

    # compute r
    r, t = quat_alg_norm(alpha0, QUATALG_PINFTY)
    r, t = ibz_div(r, sn)

    # find lambda
    found, lam, s, t, sc, tc = quat_qlapoty_loop_two(alpha0, r, st0, sn, twoe)
    if not found:
        return found, QuatAlgElem(), QuatAlgElem(), QuatAlgElem(), smallest

    if (s.v ^ sc.v) & 1:
        sc, tc = tc, sc

    # set output
    mu1 = quat_alg_elem_set(2, 0, 0, 0, 0)
    mu2 = quat_alg_elem_set(2, 0, 0, 0, 0)
    mu1.coord[0] = ibz_add(s, sc)
    mu1.coord[1] = ibz_add(t, tc)
    mu2.coord[0] = ibz_sub(s, sc)
    mu2.coord[1] = ibz_sub(t, tc)
    temp = quat_alg_elem_scalar_mul(lam, alpha0)
    mu1 = quat_alg_elem_scalar_mul(sn, mu1)
    mu2 = quat_alg_elem_scalar_mul(sn, mu2)
    mu1 = quat_alg_add(mu1, temp)
    mu2 = quat_alg_add(mu2, temp)

    temp = quat_alg_conj(mu1)
    temp.denom = ibz_mul(temp.denom, sn)
    theta = quat_alg_mul(mu2, temp, QUATALG_PINFTY)
    return found, mu1, mu2, theta, smallest


def quat_qlapoty(ideal):
    """Finds two ideals equivalent to `ideal` (left O0-ideal) whose norms sum to
    2^QUAT_qlapoty_used_power_of_two.  Returns (found, beta1, d1, theta); on found = 0, beta1
    and d1 are initialised values."""
    found, mu1, mu2, theta, small = quat_qlapoty_normeq(ideal)
    beta1 = QuatAlgElem()
    d1 = _ZERO
    if found:
        # theta
        theta = quat_alg_normalize(theta)
        theta = quat_alg_conj(theta)

        # small ideal norm
        n, d = quat_alg_norm(small, QUATALG_PINFTY)
        n, d = ibz_div(n, ideal.norm)
        n = ibz_set_bound(n, _PBITS // 2 + 1)

        # norm d1
        d1, d = quat_alg_norm(mu1, QUATALG_PINFTY)
        d1, d = ibz_div(d1, n)
        d1 = ibz_set_bound(d1, QUAT_qlapoty_used_power_of_two + 2)

        # beta1
        beta1 = quat_alg_mul(mu1, small, QUATALG_PINFTY)
        beta1.denom = ibz_mul(beta1.denom, n)
        beta1 = quat_alg_normalize(beta1)

        nb = (ideal.norm.b + d1.b) // 2 + 3
        beta1.coord = [ibz_set_bound(c, nb) for c in beta1.coord]
        beta1.denom = ibz_set_bound(beta1.denom, 3)

        nb = 2 * (nb + 1)
        theta.coord = [ibz_set_bound(c, nb) for c in theta.coord]
        theta.denom = ibz_set_bound(theta.denom, 4)
    return found, beta1, d1, theta


# ---------------------------------------------------------------------------------------------
# protocol.c
# ---------------------------------------------------------------------------------------------

def quat_response_element(sk_ideal, ideal_chall_two, chall_split, ideal_commit, prng_domain, e):
    """QuaternionResponseComputation.  Returns (sk_chall_ideal, resp_quat, norm, sk_chall_quat).
    Uses the default PRNG domain for the equivalent ideal and `prng_domain` for the response."""
    # intersection of the sk and chall ideals
    sk_chall_ideal = quat_ideal_intersect_O0(ideal_chall_two, sk_ideal, chall_split)

    # computing an equivalent (smaller) ideal of coprime norm
    _, sk_chall_quat, sk_chall_ideal = quat_ideal_small_equivalent_coprime(
        sk_chall_ideal, _ZERO, _prng.default_domain())
    # keeping track of the isomorphism from the old sk_chall_ideal will be important
    sk_chall_quat = quat_alg_conj(sk_chall_quat)

    # computing the multiplication
    prod = quat_ideal_mul_O0(sk_chall_ideal, ideal_commit)

    # sample lattice
    bound = ibz_mul_2exp(_ONE, e)
    bound = ibz_sub(bound, _ONE)
    bound = ibz_set_bound(bound, e + 1)
    _, resp_quat, norm = quat_lattice_sample_from_ball(prod, bound, prng_domain)
    if norm is not None:
        norm = ibz_set_bound(norm, e + 1)
    return sk_chall_ideal, resp_quat, norm, sk_chall_quat
