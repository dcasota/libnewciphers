"""(2,2)-isogeny chains between products of elliptic curves in the theta model
(C: src/hd -- hd.c, theta_structure.c, gluing.c, theta_isogenies.c, splitting.c).

Representation
  * theta point: tuple (x, y, z, t) of GF(p^2) elements.
  * couple point: tuple (P1, P2) of x-only points; kernel: tuple (T1, T2) of couple points.
  * couple curve: ``CoupleCurve`` with fields E1, E2 (``ECCurve`` objects, normalised in place as in C).
"""
from .fp2 import (FP2_ZERO, FP2_ONE, fp2_add, fp2_sub, fp2_neg, fp2_mul, fp2_sqr, fp2_is_zero, fp2_mul_by_i,
                  fp2_batched_inv)
from .ec import (ECCurve, EC_POINT_INFINITY, ec_dbl, ec_is_two_torsion, ec_is_equal, ec_curve_normalize_A24,
                 ec_points_to_bary_coordinates, ec_theta_to_montgomery, ec_apply_isomorphism)


class CoupleCurve:
    __slots__ = ("E1", "E2")

    def __init__(self, E1=None, E2=None):
        self.E1 = E1 if E1 is not None else ECCurve()
        self.E2 = E2 if E2 is not None else ECCurve()


class ThetaStructure:
    __slots__ = ("inv_dual_null_point", "dbl_data", "inv_sqr_null_point", "precomputation")

    def __init__(self):
        self.inv_dual_null_point = None
        self.dbl_data = None
        self.inv_sqr_null_point = None
        self.precomputation = False


# ------------------------------------------------------------------ hd.c
def theta_DBL_couple_point(T, E12):
    return (ec_dbl(T[0], E12.E1), ec_dbl(T[1], E12.E2))


def theta_DBL_couple_point_iter(n, T, E12):
    for _ in range(n):
        T = theta_DBL_couple_point(T, E12)
    return T


def theta_copy_bases_to_kernel(B1, B2):
    return ((B1.P, B2.P), (B1.Q, B2.Q))


# ------------------------------------------------------------------ theta_structure.[ch]
def theta_hadamard(P):
    x, y, z, t = P
    t1 = fp2_add(x, y)
    t2 = fp2_sub(x, y)
    t3 = fp2_add(z, t)
    t4 = fp2_sub(z, t)
    return (fp2_add(t1, t3), fp2_add(t2, t4), fp2_sub(t1, t3), fp2_sub(t2, t4))


def theta_invert_point(P):
    x, y, z, t = P
    a = fp2_mul(x, y)
    d = fp2_mul(z, t)
    return (fp2_mul(y, d), fp2_mul(x, d), fp2_mul(t, a), fp2_mul(z, a))


def pointwise_square(P):
    return (fp2_sqr(P[0]), fp2_sqr(P[1]), fp2_sqr(P[2]), fp2_sqr(P[3]))


def pointwise_product(P, Q):
    return (fp2_mul(P[0], Q[0]), fp2_mul(P[1], Q[1]), fp2_mul(P[2], Q[2]), fp2_mul(P[3], Q[3]))


def to_squared_theta(P):
    return theta_hadamard(pointwise_square(P))


def theta_extract_dual_null_point(A):
    tmp = fp2_mul(A.dbl_data[0], A.dbl_data[3])
    return (fp2_mul(tmp, A.dbl_data[1]), fp2_mul(tmp, A.dbl_data[2]),
            A.inv_dual_null_point[3], A.inv_dual_null_point[2])


def theta_precomputation(A):
    if A.precomputation:
        return
    A.inv_sqr_null_point = theta_invert_point(to_squared_theta(theta_extract_dual_null_point(A)))
    A.precomputation = True


def theta_DBL(A, P):
    if not A.precomputation:
        theta_precomputation(A)
    out = pointwise_square(to_squared_theta(P))
    out = theta_hadamard(pointwise_product(out, A.inv_sqr_null_point))
    return pointwise_product(out, A.inv_dual_null_point)


def theta_DBL_iter(A, P, exp):
    for _ in range(exp):
        P = theta_DBL(A, P)
    return P


def theta_is_product_theta_point(P):
    return fp2_mul(P[0], P[3]) == fp2_mul(P[1], P[2])


# ------------------------------------------------------------------ gluing.c
class ThetaGluing:
    __slots__ = ("inv_imageK1_8", "inv_imageK2_8", "M", "inv_dual_theta_null", "codomain")


def _verify_two_torsion(K1_2, K2_2, E12):
    if not ec_is_two_torsion(K1_2[0], E12.E1) or not ec_is_two_torsion(K1_2[1], E12.E2) or \
            not ec_is_two_torsion(K2_2[0], E12.E1) or not ec_is_two_torsion(K2_2[1], E12.E2):
        return 0
    if ec_is_equal(K1_2[0], K2_2[0]) or ec_is_equal(K1_2[1], K2_2[1]):
        return 0
    return 1


def _gluing_special_xDBLADD(P, Q, PQ, A24):
    """Returns (2P, P+Q); as ec_xDBLADD but assumes PQ.z = 1."""
    t0 = fp2_add(P[0], P[1])
    t1 = fp2_sub(P[0], P[1])
    Rx = fp2_sqr(t0)
    t2 = fp2_sub(Q[0], Q[1])
    Sx = fp2_add(Q[0], Q[1])
    t0 = fp2_mul(t0, t2)
    Rz = fp2_sqr(t1)
    t1 = fp2_mul(t1, Sx)
    t2 = fp2_sub(Rx, Rz)
    Rx = fp2_mul(Rx, Rz)
    Sx = fp2_mul(A24[0], t2)
    Sz = fp2_sub(t0, t1)
    Rz = fp2_add(Rz, Sx)
    Sx = fp2_add(t0, t1)
    Rz = fp2_mul(Rz, t2)
    Sz = fp2_sqr(Sz)
    Sx = fp2_sqr(Sx)
    Sz = fp2_mul(Sz, PQ[0])
    return (Rx, Rz), (Sx, Sz)


def _gluing_ladder(P, Q, PmQ, pow2, curve):
    """Returns (Reven, Rodd)."""
    R1, R0 = P, Q
    A24 = curve.A24
    for _ in range(pow2):
        R1, R0 = _gluing_special_xDBLADD(R1, R0, PmQ, A24)
    return R1, R0


def _gluing_apply_change_coord(M, P, Pt_not_zero):
    x, y, z, t = P
    out = []
    for i in range(4):
        row = M[i]
        v = fp2_add(fp2_add(fp2_mul(x, row[0]), fp2_mul(y, row[1])), fp2_mul(z, row[2]))
        if Pt_not_zero:
            v = fp2_add(v, fp2_mul(t, row[3]))
        out.append(v)
    return tuple(out)


def _gluing_couple_point_to_theta(M, T):
    P1, P2 = T
    null_point = (fp2_mul(P1[0], P2[0]), fp2_mul(P1[0], P2[1]), fp2_mul(P2[0], P1[1]), fp2_mul(P1[1], P2[1]))
    return _gluing_apply_change_coord(M, null_point, True)


def _compute_symmetric_element(T1_4, T2_4):
    """Returns (delta, g1, g2, g3), each g = [s00, s01, s10]."""
    pos = 255
    r1 = fp2_add(T1_4[0], T1_4[1])
    s1 = fp2_sub(T1_4[0], T1_4[1])
    r2 = fp2_add(T2_4[0], T2_4[1])
    s2 = fp2_sub(T2_4[0], T2_4[1])
    if fp2_is_zero(s1):
        pos = 0
    if fp2_is_zero(r1):
        pos = 1
    if fp2_is_zero(s2):
        pos = 2
    if fp2_is_zero(r2):
        pos = 3
    s2 = fp2_mul(r1, s2)
    r1 = fp2_mul_by_i(s2, 1)
    r2 = fp2_mul(r2, s1)
    s1 = fp2_add(r1, r2)
    s2 = fp2_sub(r1, r2)
    if fp2_is_zero(s1):
        pos = 4
    if fp2_is_zero(s2):
        pos = 5
    if (pos >> 1) == 0:
        tmp1, tmp2 = T2_4[0], T2_4[1]
    else:
        tmp1, tmp2 = T1_4[0], T1_4[1]
    s1 = fp2_sqr(tmp1)
    s2 = fp2_sqr(tmp2)
    delta = fp2_sub(s1, s2)
    r1 = fp2_add(s1, s2)
    r2 = fp2_mul(tmp1, tmp2)
    r2 = fp2_add(r2, r2)
    g1 = [fp2_neg(r1), r2, fp2_neg(r2)]
    g2s01 = delta if (pos & 1) else fp2_neg(delta)
    g2 = [FP2_ZERO, g2s01, g2s01]
    if (pos >> 1) == 0:
        g1, g2 = g2, g1
    flg1 = 1 if pos in (0, 3, 4) else 0
    flg2 = 1 if pos in (1, 2, 5) else 0
    g3 = [fp2_mul_by_i(r2, flg1), fp2_mul_by_i(r1, flg2), fp2_mul_by_i(r1, flg1)]
    if (pos >> 1) == 2:
        g2, g3 = g3, g2
    return delta, g1, g2, g3


def _gluing_basis_compute(K1_4, K2_4):
    d1, a1, a2, a3 = _compute_symmetric_element(K1_4[0], K2_4[0])
    d2, b1, b2, b3 = _compute_symmetric_element(K1_4[1], K2_4[1])
    mul, add, sub = fp2_mul, fp2_add, fp2_sub
    delta12 = mul(d1, d2)
    m = [[None] * 4 for _ in range(4)]
    m[0][0] = sub(add(add(delta12, mul(a1[0], b1[0])), mul(a2[0], b2[0])), mul(a3[0], b3[0]))
    m[0][1] = sub(add(mul(a1[0], b1[1]), mul(a2[0], b2[1])), mul(a3[0], b3[1]))
    m[0][2] = sub(add(mul(a1[1], b1[0]), mul(a2[1], b2[0])), mul(a3[1], b3[0]))
    m[0][3] = sub(add(mul(a1[1], b1[1]), mul(a2[1], b2[1])), mul(a3[1], b3[1]))
    m[1][0] = add(mul(b2[0], m[0][0]), mul(b2[2], m[0][1]))
    m[1][1] = sub(mul(b2[1], m[0][0]), mul(b2[0], m[0][1]))
    m[1][2] = add(mul(b2[0], m[0][2]), mul(b2[2], m[0][3]))
    m[1][3] = sub(mul(b2[1], m[0][2]), mul(b2[0], m[0][3]))
    m[2][0] = add(mul(a1[0], m[0][0]), mul(a1[2], m[0][2]))
    m[2][1] = add(mul(a1[0], m[0][1]), mul(a1[2], m[0][3]))
    m[2][2] = sub(mul(a1[1], m[0][0]), mul(a1[0], m[0][2]))
    m[2][3] = sub(mul(a1[1], m[0][1]), mul(a1[0], m[0][3]))
    m[3][0] = add(mul(a1[0], m[1][0]), mul(a1[2], m[1][2]))
    m[3][1] = add(mul(a1[0], m[1][1]), mul(a1[2], m[1][3]))
    m[3][2] = sub(mul(a1[1], m[1][0]), mul(a1[0], m[1][2]))
    m[3][3] = sub(mul(a1[1], m[1][1]), mul(a1[0], m[1][3]))
    for i in range(4):
        m[0][i] = mul(m[0][i], delta12)
        m[1][i] = mul(m[1][i], d1)
        m[2][i] = mul(m[2][i], d2)
    return m


def _gluing_compute(E12, K1_8, K2_8, dual_codomain_bool, verify):
    """Returns (ok, gluing)."""
    K1_4 = theta_DBL_couple_point(K1_8, E12)
    K2_4 = theta_DBL_couple_point(K2_8, E12)
    K1_2 = theta_DBL_couple_point(K1_4, E12)
    K2_2 = theta_DBL_couple_point(K2_4, E12)
    if verify and not _verify_two_torsion(K1_2, K2_2, E12):
        return 0, None
    out = ThetaGluing()
    out.M = _gluing_basis_compute(K1_4, K2_4)
    TT1 = to_squared_theta(_gluing_couple_point_to_theta(out.M, K1_8))
    TT2 = to_squared_theta(_gluing_couple_point_to_theta(out.M, K2_8))
    if not (fp2_is_zero(TT1[3]) and fp2_is_zero(TT2[3])):
        return 0, None
    if fp2_is_zero(TT1[0]) or fp2_is_zero(TT2[0]) or fp2_is_zero(TT1[1]) or fp2_is_zero(TT2[2]) or \
            fp2_is_zero(TT1[2]):
        return 0, None
    cx = fp2_mul(TT1[0], TT2[0])
    cy = fp2_mul(TT1[1], TT2[0])
    cz = fp2_mul(TT1[0], TT2[2])
    out.codomain = (cx, cy, cz, FP2_ZERO)
    idn = (fp2_mul(TT1[1], TT2[2]), cz, cy, FP2_ZERO)
    out.inv_dual_theta_null = idn
    k1x = fp2_mul(TT1[2], idn[2])
    k1z = fp2_mul(TT1[0], idn[0])
    out.inv_imageK1_8 = (k1x, k1x, k1z, k1z)
    k2x = fp2_mul(TT2[1], idn[1])
    k2y = fp2_mul(TT2[0], idn[0])
    out.inv_imageK2_8 = (k2x, k2y, k2x, k2y)
    if not dual_codomain_bool:
        out.codomain = theta_hadamard(out.codomain)
    return 1, out


def _gluing_eval_point_bary(c1, c2, phi, aux_point_inv, dual_codomain_bool):
    u1, v1, w1 = c1
    u2, v2, w2 = c2
    T2t = fp2_mul(v1, v2)
    T1x = fp2_add(fp2_mul(u1, u2), T2t)
    T1 = (T1x, fp2_mul(u1, w2), fp2_mul(w1, u2), fp2_mul(w1, w2))
    T2x = fp2_sub(fp2_mul(fp2_add(u1, v1), fp2_add(u2, v2)), T1x)
    T2 = (T2x, fp2_mul(v1, w2), fp2_mul(w1, v2), FP2_ZERO)
    T1 = pointwise_square(_gluing_apply_change_coord(phi.M, T1, True))
    T2 = pointwise_square(_gluing_apply_change_coord(phi.M, T2, False))
    T1 = theta_hadamard((fp2_sub(T1[0], T2[0]), fp2_sub(T1[1], T2[1]), fp2_sub(T1[2], T2[2]),
                         fp2_sub(T1[3], T2[3])))
    image = pointwise_product(T1, aux_point_inv)
    if not dual_codomain_bool:
        image = theta_hadamard(image)
    return image


def _gluing_eval_point_special_case(P, phi, dual_codomain_bool):
    """Returns (ok, image)."""
    T = to_squared_theta(_gluing_couple_point_to_theta(phi.M, P))
    if not fp2_is_zero(T[3]):
        return 0, None
    idn = phi.inv_dual_theta_null
    image = (fp2_mul(T[0], idn[0]), fp2_mul(T[1], idn[1]), fp2_mul(T[2], idn[2]), FP2_ZERO)
    if not dual_codomain_bool:
        image = theta_hadamard(image)
    return 1, image


def _gluing_start_chain(thetaQ1, thetaQ2, todo, E12, P12, ker, mode):
    """Returns (ok, current, first_step, pts).  thetaQ1/thetaQ2/todo are lists filled in place.

    Note: the C function returns 0 on failure, which its caller cannot distinguish from a valid stack
    position; here failure is reported separately and makes the whole chain fail."""
    current = 0
    kp = [ker[0][0], ker[0][1], ker[1][0], ker[1][1]]
    inv = fp2_batched_inv([q[1] for q in kp])
    kp = [(fp2_mul(q[0], inv[i]), FP2_ONE) for i, q in enumerate(kp)]
    T_11 = [(kp[0], EC_POINT_INFINITY)]
    T_12 = [(kp[1], EC_POINT_INFINITY)]
    T_21 = [(kp[2], EC_POINT_INFINITY)]
    T_22 = [(kp[3], EC_POINT_INFINITY)]
    while todo[current] != 1:
        current += 1
        prev = todo[current - 1]
        num_dbls = prev // 2 if prev >= 16 else prev - 1
        T_11.append(_gluing_ladder(T_11[current - 1][0], T_11[current - 1][1], T_11[0][0], num_dbls, E12.E1))
        T_12.append(_gluing_ladder(T_12[current - 1][0], T_12[current - 1][1], T_12[0][0], num_dbls, E12.E2))
        T_21.append(_gluing_ladder(T_21[current - 1][0], T_21[current - 1][1], T_21[0][0], num_dbls, E12.E1))
        T_22.append(_gluing_ladder(T_22[current - 1][0], T_22[current - 1][1], T_22[0][0], num_dbls, E12.E2))
        todo.append(prev - num_dbls)
        thetaQ1.append(None)
        thetaQ2.append(None)
    K1_8 = (T_11[current][0], T_12[current][0])
    K2_8 = (T_21[current][0], T_22[current][0])
    ok, first_step = _gluing_compute(E12, K1_8, K2_8, False, mode == -1)
    if not ok:
        return 0, 0, None, None
    pts = []
    for P in P12:
        ok, im = _gluing_eval_point_special_case(P, first_step, False)
        if not ok:
            return 0, 0, None, None
        pts.append(im)
    c1 = ec_points_to_bary_coordinates(K1_8[0], T_11[0][0], T_11[current][1])
    c2 = ec_points_to_bary_coordinates(K1_8[1], T_12[0][0], T_12[current][1])
    thetaQ1[0] = _gluing_eval_point_bary(c1, c2, first_step, first_step.inv_imageK1_8, True)
    c1 = ec_points_to_bary_coordinates(K2_8[0], T_21[0][0], T_21[current][1])
    c2 = ec_points_to_bary_coordinates(K2_8[1], T_22[0][0], T_22[current][1])
    thetaQ2[0] = _gluing_eval_point_bary(c1, c2, first_step, first_step.inv_imageK2_8, True)
    todo[0] -= 1
    inv_phiK1 = theta_invert_point(thetaQ1[0])
    inv_phiK2 = theta_invert_point(thetaQ2[0])
    thetaQ1[0] = theta_hadamard(thetaQ1[0])
    thetaQ2[0] = theta_hadamard(thetaQ2[0])
    for j in range(1, current):
        c1 = ec_points_to_bary_coordinates(T_11[j][0], T_11[0][0], T_11[j][1])
        c2 = ec_points_to_bary_coordinates(T_12[j][0], T_12[0][0], T_12[j][1])
        thetaQ1[j] = _gluing_eval_point_bary(c1, c2, first_step, inv_phiK1, False)
        c1 = ec_points_to_bary_coordinates(T_21[j][0], T_21[0][0], T_21[j][1])
        c2 = ec_points_to_bary_coordinates(T_22[j][0], T_22[0][0], T_22[j][1])
        thetaQ2[j] = _gluing_eval_point_bary(c1, c2, first_step, inv_phiK2, False)
        todo[j] -= 1
    return 1, current - 1, first_step, pts


# ------------------------------------------------------------------ theta_isogenies.c
def _theta_isogeny_compute(T1_8, T2_8, dual_domain_bool, verify):
    """Returns (ok, codomain theta structure)."""
    if dual_domain_bool:
        TT1 = to_squared_theta(theta_hadamard(T1_8))
        TT2 = to_squared_theta(theta_hadamard(T2_8))
    else:
        TT1 = to_squared_theta(T1_8)
        TT2 = to_squared_theta(T2_8)
    if verify and (fp2_is_zero(TT2[0]) or fp2_is_zero(TT2[1]) or fp2_is_zero(TT2[2]) or fp2_is_zero(TT2[3]) or
                   fp2_is_zero(TT1[0]) or fp2_is_zero(TT1[1])):
        return 0, None
    t1 = fp2_mul(TT1[1], TT2[3])
    t2 = fp2_mul(TT1[0], TT2[2])
    A = ThetaStructure()
    A.inv_dual_null_point = (fp2_mul(t1, TT2[2]), fp2_mul(t2, TT2[3]), fp2_mul(t1, TT2[0]), fp2_mul(t2, TT2[1]))
    A.dbl_data = (TT2[0], TT1[0], TT1[1], TT2[1])
    if verify:
        if fp2_mul(TT1[2], A.inv_dual_null_point[2]) != fp2_mul(TT1[3], A.inv_dual_null_point[3]):
            return 0, None
    return 1, A


def _theta_isogeny_eval(A, P, dual_domain_bool):
    if dual_domain_bool:
        out = to_squared_theta(theta_hadamard(P))
    else:
        out = to_squared_theta(P)
    return pointwise_product(out, A.inv_dual_null_point)


# ------------------------------------------------------------------ splitting.c
def _splitting_change_coord_to_product_theta_struct(P):
    x, y, z, t = P
    return (fp2_add(x, z), fp2_add(y, t), fp2_sub(y, t), fp2_sub(x, z))


def _splitting_tensor_product_to_couple_point(P):
    """Returns (ok, couple point)."""
    if not theta_is_product_theta_point(P):
        return 0, None
    return 1, ((P[0], P[2]), (P[0], P[1]))


def _splitting_check_valid_theta_null_point(th):
    xx = fp2_sqr(fp2_sqr(th[0]))
    zz = fp2_sqr(fp2_sqr(th[1]))
    return (not fp2_is_zero(th[0])) and (not fp2_is_zero(th[1])) and xx != zz


def _splitting_to_elliptic_product(E12, dual_null_point, pts, index):
    """Returns (ok, list of couple points); writes the codomain curve(s) into E12."""
    dnp = _splitting_change_coord_to_product_theta_struct(dual_null_point)
    if fp2_is_zero(dnp[0]) or fp2_is_zero(dnp[1]) or fp2_is_zero(dnp[2]) or fp2_is_zero(dnp[3]):
        return 0, None
    ok, th1th2 = _splitting_tensor_product_to_couple_point(dnp)
    if not ok:
        return 0, None
    P12 = []
    for pt in pts:
        ok, cp = _splitting_tensor_product_to_couple_point(_splitting_change_coord_to_product_theta_struct(pt))
        if not ok:
            return 0, None
        P12.append(cp)
    if index == -1 and not _splitting_check_valid_theta_null_point(th1th2[1]):
        return 0, None
    if index in (0, 1, -1):
        ok, E, M = ec_theta_to_montgomery(th1th2[0])
        E12.E1 = E
        if not ok:
            return 0, None
        P12 = [(ec_apply_isomorphism(cp[0], M), cp[1]) for cp in P12]
    if index in (0, 2):
        ok, E, M = ec_theta_to_montgomery(th1th2[1])
        E12.E2 = E
        if not ok:
            return 0, None
        P12 = [(cp[0], ec_apply_isomorphism(cp[1], M)) for cp in P12]
    return 1, P12


def _theta_chain_compute_impl(n, E12, ker, E34, P12, mode):
    ec_curve_normalize_A24(E12.E1)
    ec_curve_normalize_A24(E12.E2)
    todo = [n]
    thetaQ1 = [None]
    thetaQ2 = [None]
    ok, current, first_step, pts = _gluing_start_chain(thetaQ1, thetaQ2, todo, E12, P12, ker, mode)
    if not ok:
        return 0, None
    step = ThetaStructure()
    step.inv_dual_null_point = theta_invert_point(first_step.codomain)
    step.inv_sqr_null_point = theta_invert_point(to_squared_theta(first_step.codomain))
    step.precomputation = True
    i = 1
    while current >= 0 and todo[current]:
        is_not_step2 = (i != 1)
        while todo[current] != 1:
            current += 1
            num_dbls = todo[current - 1] // 2
            if current == len(todo):
                todo.append(0)
                thetaQ1.append(None)
                thetaQ2.append(None)
            thetaQ1[current] = theta_DBL_iter(step, thetaQ1[current - 1], num_dbls)
            thetaQ2[current] = theta_DBL_iter(step, thetaQ2[current - 1], num_dbls)
            todo[current] = todo[current - 1] - num_dbls
        if i == n - 1:
            ret, step2 = _theta_isogeny_compute(thetaQ1[current], thetaQ2[current], is_not_step2, False)
        else:
            ret, step2 = _theta_isogeny_compute(thetaQ1[current], thetaQ2[current], is_not_step2, mode == -1)
        if not ret:
            return 0, None
        step = step2
        pts = [_theta_isogeny_eval(step, pt, is_not_step2) for pt in pts]
        for j in range(current):
            thetaQ1[j] = _theta_isogeny_eval(step, thetaQ1[j], is_not_step2)
            thetaQ2[j] = _theta_isogeny_eval(step, thetaQ2[j], is_not_step2)
            todo[j] -= 1
        current -= 1
        i += 1
    dual_null_pt = theta_extract_dual_null_point(step)
    return _splitting_to_elliptic_product(E34, dual_null_pt, pts, mode)


def theta_chain_compute_and_eval(n, E12, ker, E34, P12):
    """(2^n, 2^n)-isogeny from E1 x E2 with kernel <ker> (points of order 2^(n+HD_EXTRA_TORSION));
    writes the codomain into E34 and returns (ok, images of the couple points P12)."""
    return _theta_chain_compute_impl(n, E12, ker, E34, P12, 0)


def theta_chain_compute_and_eval_E1(n, E12, ker, E34, P12):
    return _theta_chain_compute_impl(n, E12, ker, E34, P12, 1)


def theta_chain_compute_and_eval_E2(n, E12, ker, E34, P12):
    return _theta_chain_compute_impl(n, E12, ker, E34, P12, 2)


def theta_chain_compute_and_eval_verify(n, E12, ker, E34, P12):
    return _theta_chain_compute_impl(n, E12, ker, E34, P12, -1)
