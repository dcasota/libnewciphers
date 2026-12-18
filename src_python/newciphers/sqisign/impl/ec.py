"""Montgomery curves, x-only arithmetic, 2^f-torsion bases, 2^n-isogeny chains and pairings
(C: src/ec -- ec.c, basis.c, isog.c, normalize.c, biextension.c).

Representation
  * point: tuple ``(X, Z)`` of GF(p^2) elements (x-only, projective); immutable.
  * curve: ``ECCurve`` with fields A, C, A24, is_A24_computed_and_normalized (mutable: the C code
    normalises curves in place and caches A24; that is mirrored because it changes later results).
  * basis: ``ECBasis`` with fields P, Q, PmQ.
Scalars ("digit arrays" in C) are non-negative Python ints.
"""
from .params import (TORSION_EVEN_POWER, NWORDS_ORDER, P_COFACTOR_FOR_2F_BITLENGTH, p_cofactor_for_2f,
                     BASIS_E0_PX, BASIS_E0_QX)
from .fp2 import (p, FP2_ZERO, FP2_ONE, fp_is_square, fp2_add, fp2_sub, fp2_neg, fp2_mul, fp2_sqr, fp2_inv,
                  fp2_is_zero, fp2_is_one, fp2_is_square, fp2_sqrt, fp2_sqrt_verify, fp2_half, fp2_add_one,
                  fp2_mul_small, fp2_mul_by_i, fp2_frob, fp2_batched_inv, fp2_pow_vartime, fp2_less_than)

P_COFACTOR = p_cofactor_for_2f[0]
EC_POINT_INFINITY = (FP2_ONE, FP2_ZERO)


class ECCurve:
    __slots__ = ("A", "C", "A24", "is_A24_computed_and_normalized")

    def __init__(self, A=FP2_ZERO, C=FP2_ONE, A24=EC_POINT_INFINITY, norm=False):
        self.A = A
        self.C = C
        self.A24 = A24
        self.is_A24_computed_and_normalized = norm

    def copy(self):
        return ECCurve(self.A, self.C, self.A24, self.is_A24_computed_and_normalized)

    def assign(self, other):
        self.A = other.A
        self.C = other.C
        self.A24 = other.A24
        self.is_A24_computed_and_normalized = other.is_A24_computed_and_normalized


class ECBasis:
    __slots__ = ("P", "Q", "PmQ")

    def __init__(self, P=None, Q=None, PmQ=None):
        self.P = P
        self.Q = Q
        self.PmQ = PmQ

    def copy(self):
        return ECBasis(self.P, self.Q, self.PmQ)


# ------------------------------------------------------------------ ec.c
def ec_normalize_point(P):
    return (fp2_mul(P[0], fp2_inv(P[1])), FP2_ONE)


def ec_normalize_curve(E):
    E.A = fp2_mul(E.A, fp2_inv(E.C))
    E.C = FP2_ONE


def ec_curve_normalize_A24(E):
    if not E.is_A24_computed_and_normalized:
        z = fp2_add(E.C, E.C)
        x = fp2_add(E.A, z)
        z = fp2_add(z, z)
        E.A24 = ec_normalize_point((x, z))
        E.is_A24_computed_and_normalized = True


def ec_normalize_curve_and_A24(E):
    if not fp2_is_one(E.C):
        ec_normalize_curve(E)
    if not E.is_A24_computed_and_normalized:
        x = fp2_add_one(fp2_add_one(E.A))
        x = fp2_half(fp2_half(x))
        E.A24 = (x, FP2_ONE)
        E.is_A24_computed_and_normalized = True


def ec_is_zero(P):
    return fp2_is_zero(P[1])


def ec_has_zero_coordinate(P):
    return fp2_is_zero(P[0]) or fp2_is_zero(P[1])


def ec_is_equal(P, Q):
    lz = ec_is_zero(P)
    rz = ec_is_zero(Q)
    if lz and rz:
        return True
    if lz or rz:
        return False
    return fp2_mul(P[0], Q[1]) == fp2_mul(P[1], Q[0])


def ec_is_two_torsion(P, E):
    if ec_is_zero(P):
        return False
    t0 = fp2_sqr(fp2_add(P[0], P[1]))
    t1 = fp2_sqr(fp2_sub(P[0], P[1]))
    t2 = fp2_sub(t0, t1)
    t1 = fp2_add(t0, t1)
    t2 = fp2_mul(t2, E.A)
    t1 = fp2_mul(t1, E.C)
    t1 = fp2_add(t1, t1)
    t0 = fp2_add(t1, t2)
    return fp2_is_zero(P[0]) or fp2_is_zero(t0)


def ec_is_four_torsion(P, E):
    test = ec_xDBL_A24(P, E.A24, E.is_A24_computed_and_normalized)
    return ec_is_two_torsion(test, E)


def ec_curve_verify_A(A):
    if A == (2, 0) or A == (p - 2, 0):
        return 0
    return 1


def ec_curve_init_from_A(A):
    """Returns (ok, curve)."""
    return ec_curve_verify_A(A), ECCurve(A)


def ec_xDBL_E0(P):
    t0 = fp2_sqr(fp2_add(P[0], P[1]))
    t1 = fp2_sqr(fp2_sub(P[0], P[1]))
    t2 = fp2_sub(t0, t1)
    t1 = fp2_add(t1, t1)
    return (fp2_mul(t0, t1), fp2_mul(fp2_add(t1, t2), t2))


def ec_xDBL(P, AC):
    """AC = (A, C) (the C code reinterprets the start of the curve struct as a point)."""
    t0 = fp2_sqr(fp2_add(P[0], P[1]))
    t1 = fp2_sqr(fp2_sub(P[0], P[1]))
    t2 = fp2_sub(t0, t1)
    t3 = fp2_add(AC[1], AC[1])
    t1 = fp2_mul(t1, t3)
    t1 = fp2_add(t1, t1)
    X = fp2_mul(t0, t1)
    t0 = fp2_add(t3, AC[0])
    t0 = fp2_mul(t0, t2)
    t0 = fp2_add(t0, t1)
    return (X, fp2_mul(t0, t2))


def ec_xDBL_A24(P, A24, A24_normalized):
    t0 = fp2_sqr(fp2_add(P[0], P[1]))
    t1 = fp2_sqr(fp2_sub(P[0], P[1]))
    t2 = fp2_sub(t0, t1)
    if not A24_normalized:
        t1 = fp2_mul(t1, A24[1])
    X = fp2_mul(t0, t1)
    t0 = fp2_mul(t2, A24[0])
    t0 = fp2_add(t0, t1)
    return (X, fp2_mul(t0, t2))


def ec_xADD(P, Q, PQ):
    t0 = fp2_add(P[0], P[1])
    t1 = fp2_sub(P[0], P[1])
    t2 = fp2_add(Q[0], Q[1])
    t3 = fp2_sub(Q[0], Q[1])
    t0 = fp2_mul(t0, t3)
    t1 = fp2_mul(t1, t2)
    t2 = fp2_sqr(fp2_add(t0, t1))
    t3 = fp2_sqr(fp2_sub(t0, t1))
    return (fp2_mul(PQ[1], t2), fp2_mul(PQ[0], t3))


def ec_xDBLADD(P, Q, PQ, A24):
    """Returns (2P, P+Q).  Only A24.x is used (A24 is assumed normalised, as in C)."""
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
    Sx = fp2_mul(Sx, PQ[1])
    return (Rx, Rz), (Sx, Sz)


def _xMUL(P, k, kbits, curve):
    if not curve.is_A24_computed_and_normalized:
        x = fp2_add(curve.C, curve.C)
        z = fp2_add(x, x)
        x = fp2_add(x, curve.A)
        A24 = (x, z)
    else:
        A24 = curve.A24
    R0 = EC_POINT_INFINITY
    R1 = P
    prevbit = 0
    for i in range(kbits - 1, -1, -1):
        bit = (k >> i) & 1
        if bit ^ prevbit:
            R0, R1 = R1, R0
        prevbit = bit
        R0, R1 = ec_xDBLADD(R0, R1, P, A24)
    if prevbit:
        R0, R1 = R1, R0
    return R0


def _xDBLMUL(P, k, Q, l, PQ, kbits, curve):
    """Returns (ok, k*P + l*Q)."""
    if ec_has_zero_coordinate(P) or ec_has_zero_coordinate(Q) or ec_has_zero_coordinate(PQ):
        return 0, None
    bitk0 = k & 1
    bitl0 = l & 1
    sigma0 = bitk0 ^ 1
    sigma1 = bitl0 ^ 1
    evens = sigma0 + sigma1
    mevens = evens & 1
    sigma0 = sigma0 & mevens
    sigma1 = (sigma1 & mevens) | (1 ^ mevens)
    mask = (1 << kbits) - 1
    k_t = k if bitk0 else (k - 1) & mask
    l_t = l if bitl0 else (l - 1) & mask
    r = [0] * (2 * kbits)
    pre_sigma = 0
    for i in range(kbits):
        if sigma0 ^ pre_sigma:
            k_t, l_t = l_t, k_t
        if i == kbits - 1:
            bs1_ip1 = 0
            bs2_ip1 = 0
        else:
            bs1_ip1 = k_t & 1
            k_t >>= 1
            bs2_ip1 = l_t & 1
            l_t >>= 1
        r[2 * i] = (k_t & 1) ^ bs1_ip1
        r[2 * i + 1] = (l_t & 1) ^ bs2_ip1
        pre_sigma = sigma0
        if r[2 * i + 1]:
            sigma0, sigma1 = sigma1, sigma0
    R0 = EC_POINT_INFINITY
    if sigma0:
        R1, R2 = Q, P
    else:
        R1, R2 = P, Q
    DIFF1a = R1
    DIFF1b = R2
    R2 = ec_xADD(R1, R2, PQ)
    if ec_has_zero_coordinate(R2):
        return 0, None
    DIFF2a = R2
    DIFF2b = PQ
    A_is_zero = fp2_is_zero(curve.A)
    A24 = curve.A24
    for i in range(kbits - 1, -1, -1):
        h = r[2 * i] + r[2 * i + 1]
        T0 = R1 if (h & 1) else R0
        if h >> 1:
            T0 = R2
        if A_is_zero:
            T0 = ec_xDBL_E0(T0)
        else:
            T0 = ec_xDBL_A24(T0, A24, True)
        if r[2 * i + 1]:
            T1, T2 = R1, R2
            DIFF1a, DIFF1b = DIFF1b, DIFF1a
        else:
            T1, T2 = R0, R1
        T1 = ec_xADD(T1, T2, DIFF1a)
        T2 = ec_xADD(R0, R2, DIFF2a)
        if h & 1:
            DIFF2a, DIFF2b = DIFF2b, DIFF2a
        R0, R1, R2 = T0, T1, T2
    S = R1 if mevens else R0
    if bitk0 & bitl0:
        S = R2
    return 1, S


def ec_ladder3pt(m, P, Q, PQ, E):
    """Returns (ok, P + m*Q)."""
    if not fp2_is_one(E.A24[1]):
        return 0, None
    if ec_has_zero_coordinate(PQ):
        return 0, None
    X0, X1, X2 = Q, P, PQ
    A24 = E.A24
    for i in range(NWORDS_ORDER * 64):
        if (m >> i) & 1:
            X0, X1 = ec_xDBLADD(X0, X1, X2, A24)
        else:
            X0, X2 = ec_xDBLADD(X0, X2, X1, A24)
    return 1, X1


def ec_dbl(P, curve):
    if curve.is_A24_computed_and_normalized:
        return ec_xDBL_A24(P, curve.A24, True)
    return ec_xDBL(P, (curve.A, curve.C))


def ec_dbl_iter(n, P, curve):
    if n == 0:
        return P
    if n > 50:
        ec_curve_normalize_A24(curve)
    if curve.is_A24_computed_and_normalized:
        A24 = curve.A24
        for _ in range(n):
            P = ec_xDBL_A24(P, A24, True)
    else:
        AC = (curve.A, curve.C)
        for _ in range(n):
            P = ec_xDBL(P, AC)
    return P


def ec_dbl_iter_basis(n, B, curve):
    return ECBasis(ec_dbl_iter(n, B.P, curve), ec_dbl_iter(n, B.Q, curve), ec_dbl_iter(n, B.PmQ, curve))


def ec_mul(scalar, kbits, P, curve):
    if kbits > 50:
        ec_curve_normalize_A24(curve)
    return _xMUL(P, scalar, kbits, curve)


def ec_biscalar_mul(scalarP, scalarQ, kbits, PQ, curve):
    """Returns (ok, scalarP*P + scalarQ*Q)."""
    if fp2_is_zero(PQ.PmQ[1]):
        return 0, None
    if kbits == 1:
        if not ec_is_two_torsion(PQ.P, curve) or not ec_is_two_torsion(PQ.Q, curve) or \
                not ec_is_two_torsion(PQ.PmQ, curve):
            return 0, None
        bP = scalarP & 1
        bQ = scalarQ & 1
        if bP:
            return 1, (PQ.PmQ if bQ else PQ.P)
        return 1, (PQ.Q if bQ else EC_POINT_INFINITY)
    E = curve.copy()
    mask = (1 << kbits) - 1
    if not fp2_is_zero(curve.A):
        ec_curve_normalize_A24(E)
    return _xDBLMUL(PQ.P, scalarP & mask, PQ.Q, scalarQ & mask, PQ.PmQ, kbits, E)


def ec_biscalar_mul_verif(scalarP, scalarQ, kbits, PQ, curve):
    """Returns (ok, scalarP*P + scalarQ*Q) (variable-time differential addition chain)."""
    if ec_has_zero_coordinate(PQ.P) or ec_has_zero_coordinate(PQ.Q) or ec_has_zero_coordinate(PQ.PmQ):
        return 0, None
    mask = (1 << kbits) - 1
    s0 = scalarP & mask
    s1 = scalarQ & mask
    if s0 == 0 and s1 == 0:
        return 0, None
    x0, x1, xdiff = PQ.P, PQ.Q, PQ.PmQ
    if not fp2_is_zero(curve.A):
        ec_curve_normalize_A24(curve)
    A24 = curve.A24
    nrm = curve.is_A24_computed_and_normalized
    while s0 != 0:
        if s1 < s0:
            s0, s1 = s1, s0
            x0, x1 = x1, x0
        if s1 < 4 * s0:
            s1 -= s0
            xtmp = x0
            x0 = ec_xADD(x1, x0, xdiff)
            xdiff = xtmp
            if ec_has_zero_coordinate(x0):
                return 0, None
        elif (s1 & 1) == (s0 & 1):
            s1 = (s1 - s0) >> 1
            x0 = ec_xADD(x1, x0, xdiff)
            x1 = ec_xDBL_A24(x1, A24, nrm)
            if ec_has_zero_coordinate(x0) or ec_has_zero_coordinate(x1):
                return 0, None
        elif not (s1 & 1):
            s1 >>= 1
            xdiff = ec_xADD(x1, xdiff, x0)
            x1 = ec_xDBL_A24(x1, A24, nrm)
            if ec_has_zero_coordinate(xdiff) or ec_has_zero_coordinate(x1):
                return 0, None
        else:
            s0 >>= 1
            xdiff = ec_xADD(x0, xdiff, x1)
            x0 = ec_xDBL_A24(x0, A24, nrm)
            if ec_has_zero_coordinate(xdiff) or ec_has_zero_coordinate(x0):
                return 0, None
    while not (s1 & 1):
        s1 >>= 1
        x1 = ec_xDBL_A24(x1, A24, nrm)
    if s1 != 1:
        x1 = ec_mul(s1, kbits, x1, curve)
    if ec_has_zero_coordinate(x1):
        return 0, None
    return 1, x1


def ec_points_to_bary_coordinates(P, Q, PmQ):
    """Returns (u, v, w)."""
    t0 = fp2_add(P[0], P[1])
    t1 = fp2_sub(P[0], P[1])
    t2 = fp2_add(Q[0], Q[1])
    t3 = fp2_sub(Q[0], Q[1])
    t0 = fp2_mul(t0, t3)
    t1 = fp2_mul(t1, t2)
    t2 = fp2_add(t1, t0)
    t3 = fp2_sub(t1, t0)
    t0 = fp2_sqr(fp2_mul(PmQ[1], t2))
    t1 = fp2_mul(t3, PmQ[0])
    t2 = fp2_mul(t3, PmQ[1])
    t3 = fp2_sqr(t1)
    w = fp2_mul(t1, t2)
    return fp2_add(t3, t0), fp2_sub(t3, t0), fp2_add(w, w)


# ------------------------------------------------------------------ normalize.c
def ec_apply_isomorphism(P, M):
    a, b, c, d = M
    return (fp2_add(fp2_mul(P[0], a), fp2_mul(P[1], b)), fp2_add(fp2_mul(P[0], c), fp2_mul(P[1], d)))


def _ec_compute_montgomery_coefficient(th):
    xx = fp2_sqr(fp2_sqr(th[0]))
    zz = fp2_sqr(fp2_sqr(th[1]))
    x = fp2_add(xx, zz)
    return (fp2_add(x, x), fp2_sub(xx, zz))


def ec_theta_to_montgomery(th):
    """Returns (ok, curve, M) with M = (a, b, c, d)."""
    ma = fp2_neg(th[0])
    mb = fp2_neg(th[1])
    ia = fp2_mul_by_i(th[0], 0)
    ib = fp2_mul_by_i(th[1], 0)
    E = ECCurve()
    mont1 = _ec_compute_montgomery_coefficient(th)
    mont2 = _ec_compute_montgomery_coefficient((fp2_add(th[0], th[1]), fp2_sub(th[0], th[1])))
    mont3 = _ec_compute_montgomery_coefficient((fp2_add(ia, th[1]), fp2_add(th[0], ib)))
    inv = fp2_batched_inv([mont1[1], mont2[1], mont3[1]])
    if fp2_is_zero(inv[0]):
        return 0, E, None
    coefs = [fp2_mul(mont1[0], inv[0]), fp2_mul(mont2[0], inv[1]), fp2_mul(mont3[0], inv[2])]
    coefs += [fp2_neg(coefs[0]), fp2_neg(coefs[1]), fp2_neg(coefs[2])]
    mx = 0
    best = coefs[0]
    for i in range(1, 6):
        if fp2_less_than(best, coefs[i]):
            best = coefs[i]
            mx = i
    E.A = best
    ec_normalize_curve_and_A24(E)
    a = th[1]
    b = th[0]
    if mx in (1, 4):
        a = ma
        b = th[1]
    if mx in (2, 5):
        a = ia
        b = ib
    c = mb if mx in (2, 3, 4) else th[1]
    d = ma if mx in (0, 1, 5) else th[0]
    return 1, E, (a, b, c, d)


def ec_normalize_montgomery(E, four_torsion, B=None):
    """Overwrites E with the normalised Montgomery curve attached to the 4-torsion point (theta point)
    and, if given, maps the basis B (in place).  Returns ok."""
    ok, E2, M = ec_theta_to_montgomery(four_torsion)
    E.assign(E2)
    if not ok:
        return 0
    if B is not None:
        B.P = ec_apply_isomorphism(B.P, M)
        B.Q = ec_apply_isomorphism(B.Q, M)
        B.PmQ = ec_apply_isomorphism(B.PmQ, M)
    return 1


# ------------------------------------------------------------------ isog.c
def iso_xisog_4(P):
    """Returns (kps, A24) for the 4-isogeny with kernel <P>."""
    t1 = fp2_sqr(P[0])
    t2 = fp2_sqr(P[1])
    t3 = fp2_add(t2, t1)
    t4 = fp2_sub(t2, t1)
    B = (fp2_mul(t3, t4), fp2_sqr(t2))
    K2 = fp2_add(P[0], P[1])
    K1 = fp2_sub(P[0], P[1])
    t2 = fp2_add(t2, t2)
    K0 = fp2_add(t2, t2)
    return (K0, K1, K2), B


def iso_xeval_4(Q, kps):
    K0, K1, K2 = kps
    t0 = fp2_add(Q[0], Q[1])
    t1 = fp2_sub(Q[0], Q[1])
    Rx = fp2_mul(t0, K1)
    Rz = fp2_mul(t1, K2)
    t0 = fp2_mul(fp2_mul(t0, t1), K0)
    t1 = fp2_add(Rx, Rz)
    Rz = fp2_sub(Rx, Rz)
    t1 = fp2_sqr(t1)
    Rz = fp2_sqr(Rz)
    Rx = fp2_add(t0, t1)
    t0 = fp2_sub(t0, Rz)
    return (fp2_mul(Rx, t1), fp2_mul(Rz, t0))


def iso_isogeny_2chain(curve0, kernel, isog_len):
    """Computes the codomain of the 2^isog_len-isogeny with the given kernel generator.
    Returns (err, image) with err = 0 on success (C returns 0 / 0xFFFFFFFF)."""
    curve = curve0.copy()
    ec_curve_normalize_A24(curve)
    A24 = curve.A24
    splits = [kernel]
    todo = [isog_len]
    current = 0
    for j in range(isog_len // 2 - 1):
        while todo[current] != 2:
            current += 1
            num_dbls = todo[current - 1] // 4 * 2 + todo[current - 1] % 2
            pt = splits[current - 1]
            for _ in range(num_dbls):
                pt = ec_xDBL_A24(pt, A24, False)
            if current < len(splits):
                splits[current] = pt
                todo[current] = todo[current - 1] - num_dbls
            else:
                splits.append(pt)
                todo.append(todo[current - 1] - num_dbls)
        if j == 0:
            if not ec_is_four_torsion(splits[current], curve):
                return -1, curve
            T = ec_xDBL_A24(splits[current], A24, False)
            if fp2_is_zero(T[0]):
                return -1, curve
        kps4, A24 = iso_xisog_4(splits[current])
        for i in range(current):
            splits[i] = iso_xeval_4(splits[i], kps4)
            todo[i] -= 2
        current -= 1
    if not ec_normalize_montgomery(curve, splits[current], None):
        return -1, curve
    return 0, curve


# ------------------------------------------------------------------ basis.c
def difference_point(P, Q, curve):
    """Returns (P+Q, P-Q) for a deterministic choice of the sign."""
    C = curve.C
    t0 = fp2_mul(P[0], Q[0])
    t1 = fp2_mul(P[1], Q[1])
    Bxx = fp2_mul(fp2_sqr(fp2_sub(t0, t1)), C)
    Bxz = fp2_add(t0, t1)
    t0 = fp2_mul(P[0], Q[1])
    t1 = fp2_mul(P[1], Q[0])
    Bzz = fp2_add(t0, t1)
    Bxz = fp2_mul(Bxz, Bzz)
    Bzz = fp2_mul(fp2_sqr(fp2_sub(t0, t1)), C)
    Bxz = fp2_mul(Bxz, C)
    t0 = fp2_mul(fp2_mul(t0, t1), curve.A)
    t0 = fp2_add(t0, t0)
    Bxz = fp2_add(Bxz, t0)
    t0 = fp2_mul(fp2_frob(C), C)
    t0 = fp2_mul(t0, fp2_frob(Bzz))
    Bxx = fp2_mul(Bxx, t0)
    Bxz = fp2_mul(Bxz, t0)
    Bzz = fp2_mul(Bzz, t0)
    t0 = fp2_sqrt(fp2_sub(fp2_sqr(Bxz), fp2_mul(Bxx, Bzz)))
    return (fp2_add(Bxz, t0), Bzz), (fp2_sub(Bxz, t0), Bzz)


def _is_on_curve(x, curve):
    t0 = fp2_add(x, curve.A)
    t0 = fp2_mul(t0, x)
    t0 = fp2_add_one(t0)
    t0 = fp2_mul(t0, x)
    return fp2_is_square(t0)


def _clear_cofactor_for_maximal_even_order(P, curve, f):
    P = ec_mul(P_COFACTOR, P_COFACTOR_FOR_2F_BITLENGTH, P, curve)
    A24 = curve.A24
    nrm = curve.is_A24_computed_and_normalized
    for _ in range(TORSION_EVEN_POWER - f):
        P = ec_xDBL_A24(P, A24, nrm)
    return P


def _find_nqr_factor(curve, start):
    """Returns (hint, P)."""
    n = start
    A2 = fp2_sqr(curve.A)
    while True:
        while True:
            qr_b = fp_is_square((n * n + 1) % p)
            n = (n + 1) & 0xFFFF
            if not qr_b:
                break
        b = (n - 1) % p
        z = (1, b)
        t0 = fp2_sub(fp2_mul((0, b), A2), fp2_sqr(z))
        if not fp2_is_square(t0):
            break
    P = (fp2_neg(curve.A), z)
    hint = (n - 1) if n <= 128 else 0
    return hint, P


def _PQ_from_nqr(curve, start):
    hint, P = _find_nqr_factor(curve, start)
    Q = (fp2_neg(fp2_add(fp2_mul(curve.A, P[1]), P[0])), P[1])
    return hint, P, Q


def _find_nA_x_coord(curve, start):
    n = start
    x = curve.A if n == 1 else fp2_mul_small(curve.A, n)
    while not _is_on_curve(x, curve):
        x = fp2_add(x, curve.A)
        n = (n + 1) & 0xFF
    hint = n if n < 128 else 0
    return hint, x


def _PQ_from_qr(curve, start):
    hint, x = _find_nA_x_coord(curve, start)
    P = (x, FP2_ONE)
    Q = (fp2_neg(fp2_add(curve.A, x)), FP2_ONE)
    return hint, P, Q


def _ec_basis_E0_2f(curve, f):
    P = (BASIS_E0_PX, FP2_ONE)
    Q = (BASIS_E0_QX, FP2_ONE)
    for _ in range(TORSION_EVEN_POWER - f):
        P = ec_xDBL_E0(P)
        Q = ec_xDBL_E0(Q)
    _, PmQ = difference_point(P, Q, curve)
    return ECBasis(P, Q, PmQ)


def ec_curve_to_basis_2f_to_hint(curve, f, e=0):
    """Returns (hint, basis of E[2^f]).  Normalises the curve in place."""
    ec_normalize_curve_and_A24(curve)
    if fp2_is_zero(curve.A):
        return 0, _ec_basis_E0_2f(curve, f)
    hint_A = 1 if fp2_is_square(curve.A) else 0
    if not hint_A:
        hint, P, Q = _PQ_from_qr(curve, 1)
    else:
        hint, P, Q = _PQ_from_nqr(curve, 1)
    P = _clear_cofactor_for_maximal_even_order(P, curve, f)
    Q = _clear_cofactor_for_maximal_even_order(Q, curve, f)
    PQ2 = ECBasis(P, None, Q)
    Psum, PQ2.Q = difference_point(PQ2.P, PQ2.PmQ, curve)
    if e > 0:
        Qe = ec_dbl_iter(f - e, PQ2.Q, curve)
        Q2 = ec_dbl_iter(f - e, Psum, curve)
        t0 = fp2_sub(fp2_mul(Qe[0], Q2[1]), fp2_mul(Q2[0], Qe[1]))
        t1 = fp2_mul(Qe[1], Q2[1])
        t2 = fp2_sqr(fp2_frob(t1))
        t1 = fp2_mul(t1, t2)
        t0 = fp2_mul(t0, t1)
        t1 = fp2_sqrt(fp2_sqr(t0))
        if t0 == t1:
            PQ2.Q = (Psum[0], PQ2.Q[1])
    return (hint << 1) | hint_A, PQ2


def ec_curve_to_basis_2f_from_hint(curve, f, hint):
    """Returns (ok, basis of E[2^f]).  Normalises the curve in place."""
    ec_normalize_curve_and_A24(curve)
    if fp2_is_zero(curve.A):
        return 1, _ec_basis_E0_2f(curve, f)
    hint_A = hint & 1
    hint_P = hint >> 1
    if not hint_P:
        if not hint_A:
            _, P, Q = _PQ_from_qr(curve, 128)
        else:
            _, P, Q = _PQ_from_nqr(curve, 128)
    else:
        if not hint_A:
            x = fp2_mul_small(curve.A, hint_P)
            P = (x, FP2_ONE)
            Q = (fp2_neg(fp2_add(curve.A, x)), FP2_ONE)
        else:
            z = (1, hint_P)
            P = (fp2_neg(curve.A), z)
            Q = (fp2_neg(fp2_add(fp2_mul(curve.A, z), P[0])), z)
    P = _clear_cofactor_for_maximal_even_order(P, curve, f)
    Q = _clear_cofactor_for_maximal_even_order(Q, curve, f)
    PQ2 = ECBasis(P, None, Q)
    _, PQ2.Q = difference_point(PQ2.P, PQ2.PmQ, curve)
    return 1, PQ2


# ------------------------------------------------------------------ biextension.c
def _cubicalADD(P, Q, ixPQ):
    t0 = fp2_add(P[0], P[1])
    t1 = fp2_sub(P[0], P[1])
    t2 = fp2_add(Q[0], Q[1])
    t3 = fp2_sub(Q[0], Q[1])
    t0 = fp2_mul(t0, t3)
    t1 = fp2_mul(t1, t2)
    t2 = fp2_add(t0, t1)
    t3 = fp2_sub(t0, t1)
    return (fp2_mul(ixPQ, fp2_sqr(t2)), fp2_sqr(t3))


def _cubicalDBLADD(P, Q, ixPQ, A24):
    """Returns (P+Q, 2Q)."""
    t0 = fp2_add(P[0], P[1])
    t1 = fp2_sub(P[0], P[1])
    s = fp2_add(Q[0], Q[1])
    t3 = fp2_sub(Q[0], Q[1])
    t2 = fp2_sqr(s)
    QQz = fp2_sqr(t3)
    t0 = fp2_mul(t0, t3)
    t1 = fp2_mul(t1, s)
    s = fp2_add(t0, t1)
    t3 = fp2_sub(t0, t1)
    PpQz = fp2_sqr(t3)
    PpQx = fp2_mul(ixPQ, fp2_sqr(s))
    t3 = fp2_sub(t2, QQz)
    QQx = fp2_mul(t2, QQz)
    t0 = fp2_add(fp2_mul(t3, A24[0]), QQz)
    return (PpQx, PpQz), (QQx, fp2_mul(t0, t3))


def _translate(P, T):
    if fp2_is_zero(T[1]):
        return P
    if fp2_is_zero(T[0]):
        return (P[1], P[0])
    return (fp2_sub(fp2_mul(T[0], P[0]), fp2_mul(T[1], P[1])),
            fp2_sub(fp2_mul(T[1], P[0]), fp2_mul(T[0], P[1])))


def _point_ratio(PnQ, nQ, P):
    return (fp2_mul(nQ[0], P[0]), PnQ[0])


def _clear_cofac(a):
    return fp2_pow_vartime(a, P_COFACTOR)


def pairing_reduced_tate(e, P, Q, PQ, E):
    """Reduced 2^e-Tate pairing of P, Q (PQ = P - Q).  Normalises E.A24 in place."""
    e_diff = TORSION_EVEN_POWER - e
    t = fp2_batched_inv([P[0], P[1], Q[0], Q[1]])
    ixQ = fp2_mul(Q[1], t[2])
    nP = (fp2_mul(P[0], t[1]), FP2_ONE)
    nQ_ = (fp2_mul(Q[0], t[3]), FP2_ONE)
    ec_curve_normalize_A24(E)
    A24 = E.A24
    # monodromy_i with swap_PQ = true: P <- Q, Q <- P, ixP <- ixQ
    Pm, Qm = nQ_, nP
    PnQ, nQ = PQ, Qm
    for _ in range(e - 1):
        PnQ, nQ = _cubicalDBLADD(PnQ, nQ, ixQ, A24)
    PnQ = _translate(PnQ, nQ)
    nQ = _translate(nQ, nQ)
    R = _point_ratio(PnQ, nQ, Pm)
    Rx = fp2_mul(R[1], fp2_frob(R[0]))
    Rz = fp2_mul(R[0], fp2_frob(R[1]))
    r = fp2_mul(fp2_inv(Rx), Rz)
    r = _clear_cofac(r)
    for _ in range(e_diff):
        r = fp2_sqr(r)
    return r


def _fp2_dlog_2e_rec(length, pows_f, pows_g, stacklen):
    """Returns (ok, a)."""
    if length == 0:
        return True, 0
    if length == 1:
        f_is_one = fp2_is_one(pows_f[stacklen - 1])
        f_equals_g = pows_f[stacklen - 1] == pows_g[stacklen - 1]
        a = 0 if f_is_one else 1
        for i in range(stacklen - 1):
            if not f_is_one:
                pows_f[i] = fp2_mul(pows_f[i], pows_g[i])
            pows_g[i] = fp2_sqr(pows_g[i])
        return (f_is_one or f_equals_g), a
    right = length // 2
    left = length - right
    f = pows_f[stacklen - 1]
    g = pows_g[stacklen - 1]
    for _ in range(left):
        f = fp2_sqr(f)
        g = fp2_sqr(g)
    pows_f[stacklen] = f
    pows_g[stacklen] = g
    ok, dlp1 = _fp2_dlog_2e_rec(right, pows_f, pows_g, stacklen + 1)
    if not ok:
        return False, 0
    ok, dlp2 = _fp2_dlog_2e_rec(left, pows_f, pows_g, stacklen)
    if not ok:
        return False, 0
    return True, (dlp2 << right) + dlp1


def _fp2_dlog_2e(f, g_inverse, e):
    log = e.bit_length() + 1
    pows_f = [None] * (log + 1)
    pows_g = [None] * (log + 1)
    pows_f[0] = f
    pows_g[0] = g_inverse
    ok, a = _fp2_dlog_2e_rec(e, pows_f, pows_g, 1)
    return a


def _compute_kappa(P, Q, E):
    xx = fp2_mul(P[0], Q[0])
    xz = fp2_mul(P[0], Q[1])
    zx = fp2_mul(P[1], Q[0])
    zz = fp2_mul(P[1], Q[1])
    k00 = fp2_sqr(fp2_sub(xx, zz))
    k11 = fp2_sqr(fp2_sub(xz, zx))
    k01 = fp2_mul(fp2_mul(xx, zz), E.A)
    k01 = fp2_add(k01, k01)
    t = fp2_mul(fp2_mul(fp2_add(xx, zz), fp2_add(xz, zx)), E.C)
    k01 = fp2_add(k01, t)
    k01 = fp2_add(k01, k01)
    return k00, k01, k11


def _shared_difference_point(P1, P2, P1Q, P2Q, curve):
    k00, k01, k11 = _compute_kappa(P1, P2, curve)
    k00b, k01b, k11b = _compute_kappa(P1Q, P2Q, curve)
    x = fp2_sub(fp2_mul(k01b, k00), fp2_mul(k01, k00b))
    z = fp2_sub(fp2_mul(k11b, k00), fp2_mul(k11, k00b))
    return (x, fp2_mul(z, curve.C))


def pairing_dlog_2_tate(PQ, RS, curve, e):
    """Given bases <P,Q> of E[2^f] (f = TORSION_EVEN_POWER) and <R,S> of E[2^e], returns (r1, r2, s1, s2)
    with R = [2^(f-e)]([r1]P + [r2]Q), S = [2^(f-e)]([s1]P + [s2]Q).  Normalises the curve in place."""
    ec_curve_normalize_A24(curve)
    A24 = curve.A24
    PQ = PQ.copy()
    RS = RS.copy()
    # compute_shared_difference_points
    k00, k01, k11 = _compute_kappa(PQ.P, RS.P, curve)
    z = fp2_mul(k00, k11)
    z = fp2_add(z, z)
    z = fp2_add(z, z)
    _, x = fp2_sqrt_verify(fp2_sub(fp2_sqr(k01), z))
    PmR = (fp2_add(k01, x), fp2_add(k11, k11))
    RmQ = _shared_difference_point(RS.P, PQ.Q, PmR, PQ.PmQ, curve)
    PmS = _shared_difference_point(PQ.P, RS.Q, PmR, RS.PmQ, curve)
    SmQ = _shared_difference_point(RS.Q, PQ.Q, PmS, PQ.PmQ, curve)
    # cubical_normalization_dlog
    t = fp2_batched_inv([curve.C, PQ.P[0], PQ.Q[0], PQ.P[1], PQ.Q[1], RS.P[1], RS.Q[1], PQ.PmQ[1],
                         PmR[1], PmS[1], RmQ[1], SmQ[1]])
    curve.A = fp2_mul(curve.A, t[0])
    curve.C = FP2_ONE
    ixP = fp2_mul(PQ.P[1], t[1])
    ixQ = fp2_mul(PQ.Q[1], t[2])
    Pn = (fp2_mul(PQ.P[0], t[3]), FP2_ONE)
    Qn = (fp2_mul(PQ.Q[0], t[4]), FP2_ONE)
    Rn = (fp2_mul(RS.P[0], t[5]), FP2_ONE)
    Sn = (fp2_mul(RS.Q[0], t[6]), FP2_ONE)
    PmQn = (fp2_mul(PQ.PmQ[0], t[7]), FP2_ONE)
    PmR = (fp2_mul(PmR[0], t[8]), FP2_ONE)
    PmS = (fp2_mul(PmS[0], t[9]), FP2_ONE)
    RmQ = (fp2_mul(RmQ[0], t[10]), FP2_ONE)
    SmQ = (fp2_mul(SmQ[0], t[11]), FP2_ONE)
    # tate_dlog_partial
    e_full = TORSION_EVEN_POWER
    e_diff = e_full - e
    nP, nR, nS, nPQ, PnR, PnS, nRQ, nSQ = Pn, Rn, Sn, PmQn, PmR, PmS, RmQ, SmQ
    for _ in range(e_full - 1):
        nPQ, nP = _cubicalDBLADD(nPQ, nP, ixQ, A24)
    for _ in range(e - 1):
        PnR = _cubicalADD(PnR, nR, ixP)
        nRQ, nR = _cubicalDBLADD(nRQ, nR, ixQ, A24)
        PnS = _cubicalADD(PnS, nS, ixP)
        nSQ, nS = _cubicalDBLADD(nSQ, nS, ixQ, A24)
    nPQ = _translate(nPQ, nP)
    PnR = _translate(PnR, nR)
    nRQ = _translate(nRQ, nR)
    PnS = _translate(PnS, nS)
    nSQ = _translate(nSQ, nS)
    nP = _translate(nP, nP)
    nR = _translate(nR, nR)
    nS = _translate(nS, nS)
    w1 = [None] * 5
    w2 = [None] * 5
    T0 = _point_ratio(nPQ, nP, Qn)
    w1[0], w2[0] = T0
    T0 = _point_ratio(PnR, nR, Pn)
    w1[1], w2[1] = T0
    T0 = _point_ratio(nRQ, nR, Qn)
    w2[2], w1[2] = T0
    T0 = _point_ratio(PnS, nS, Pn)
    w1[3], w2[3] = T0
    T0 = _point_ratio(nSQ, nS, Qn)
    w2[4], w1[4] = T0
    for i in range(5):
        a, b = w1[i], w2[i]
        w1[i] = fp2_mul(b, fp2_frob(a))
        w2[i] = fp2_mul(a, fp2_frob(b))
    w2 = fp2_batched_inv(w2)
    for i in range(5):
        v = _clear_cofac(fp2_mul(w1[i], w2[i]))
        for _ in range(e_diff):
            v = fp2_sqr(v)
        w1[i] = v
    r2 = _fp2_dlog_2e(w1[1], w1[0], e)
    r1 = _fp2_dlog_2e(w1[2], w1[0], e)
    s2 = _fp2_dlog_2e(w1[3], w1[0], e)
    s1 = _fp2_dlog_2e(w1[4], w1[0], e)
    return r1, r2, s1, s2
