"""Quaternion algebra basics of SQIsign (port of upstream src/quaternion/ref/lvlx: finit.c,
algebra.c, dim2.c, dim4.c, integers.c, the lattice membership test of lattice.c and the O0 helpers
of stdorder.c that do not need the lattice reduction of lll.py, except ibz_cornacchia_prime).

Every function performs the same sequence of ``ibz`` operations as the C code, so that values AND
bit-length bounds of all results agree with the C library.

Conventions
    * C names; out-parameters are returned, in C parameter order, after the C return code (if
      any).  A function with exactly one output and no return code returns just that output.
    * vectors are lists of ``Ibz`` (``ibz_vec_2_t`` / ``ibz_vec_4_t``), matrices lists of rows
      (``m[i][j]`` as in C).  Arguments are never mutated; results are new lists / objects.
    * C return codes are kept as C ints.  Note that several C functions return the raw value of
      an ``ibz_is_*`` predicate, i.e. ``-1`` for "true"; test them for truth, not for ``== 1``.
    * ``ibz_vec_4_scalar_div`` returns only the quotient (``ibz_vec_4_scalar_div_ret`` also
      returns the C "all divisions exact" flag); same for ``ibz_mat_4x4_scalar_div``.
"""
from .params import (QUATALG_PINFTY as _P_QUATALG_PINFTY, MAXORD_O0 as _P_MAXORD_O0,
                     QUAT_prime_cofactor as _P_QUAT_prime_cofactor,
                     TWO_TO_SECURITY_BITS as _P_TWO_TO_SECURITY_BITS,
                     TWO_TO_CHALLENGE_BITS as _P_TWO_TO_CHALLENGE_BITS,
                     TWO_TO_CHALLENGE_PLUS_TWO_BITS as _P_TWO_TO_CHALLENGE_PLUS_TWO_BITS,
                     TORSION_PLUS_2POWER as _P_TORSION_PLUS_2POWER,
                     SEC_DEGREE as _P_SEC_DEGREE, COM_DEGREE as _P_COM_DEGREE,
                     CURVE_WITH_ENDOMORPHISMS as _P_CURVE_WITH_ENDOMORPHISMS,
                     QUAT_primality_num_iter)
from .ibz import (Ibz, ibz_const_zero, ibz_const_one, ibz_const_two, ibz_set, ibz_add, ibz_sub, ibz_mul,
                  ibz_neg, ibz_abs, ibz_div, ibz_mod, ibz_gcd, ibz_cmp, ibz_is_one,
                  ibz_invmod, ibz_mul_2exp, ibz_set_bound, ibz_rand_interval, ibz_probab_prime)
from .ec import ECCurve, ECBasis

__all__ = [
    # types
    "QuatAlg", "QuatAlgElem", "QuatLattice", "QuatIdeal",
    # constants
    "QUATALG_PINFTY", "MAXORD_O0", "QUAT_prime_cofactor", "TWO_TO_SECURITY_BITS",
    "TWO_TO_CHALLENGE_BITS", "TWO_TO_CHALLENGE_PLUS_TWO_BITS", "TORSION_PLUS_2POWER", "SEC_DEGREE",
    "COM_DEGREE", "ACTION_I", "ACTION_J", "ACTION_K", "ACTION_GEN2", "ACTION_GEN3", "ACTION_GEN4",
    "CURVE_E0", "BASIS_EVEN",
    # finit.c
    "quat_alg_init_set", "quat_alg_elem_init", "ibz_vec_2_init", "ibz_vec_4_init", "ibz_mat_2x2_init",
    "ibz_mat_4x4_init", "quat_lattice_init", "quat_ideal_init",
    # algebra.c
    "quat_alg_init_set_ui", "quat_alg_coord_mul", "quat_alg_equal_denom", "quat_alg_add",
    "quat_alg_sub", "quat_alg_mul", "quat_alg_norm", "quat_alg_scalar", "quat_alg_conj",
    "quat_alg_make_primitive", "quat_alg_normalize", "quat_alg_elem_equal", "quat_alg_elem_is_zero",
    "quat_alg_elem_set", "quat_alg_elem_copy", "quat_alg_elem_copy_ibz", "quat_alg_elem_scalar_mul",
    # dim2.c
    "ibz_vec_2_set", "ibz_mat_2x2_set", "ibz_mat_2x2_copy", "ibz_mat_2x2_det_from_ibz",
    "ibz_mat_2x2_eval", "ibz_mat_2x2_scalar_mul", "ibz_mat_2x2_mul",
    "ibz_mat_2x2_inv_with_det_as_denom", "ibz_mat_2x2_mul_mod", "ibz_mat_2x2_inv_mod",
    "ibz_mat_2x2_normalize", "ibz_vec_2_add", "ibz_vec_2_sub", "ibz_vec_2_copy", "ibz_vec_2_is_zero",
    "ibz_vec_2_gaussian_is_unit", "ibz_vec_2_gaussian_mul", "ibz_vec_2_gaussian_euclidean_division",
    "ibz_vec_2_gaussian_gcd",
    # dim4.c
    "ibz_mat_4x4_mul", "ibz_vec_4_set", "ibz_vec_4_copy", "ibz_vec_4_copy_ibz", "ibz_vec_4_content",
    "ibz_vec_4_add", "ibz_vec_4_sub", "ibz_vec_4_is_zero", "ibz_vec_4_scalar_mul",
    "ibz_vec_4_scalar_div", "ibz_vec_4_scalar_div_ret", "ibz_mat_4x4_copy", "ibz_mat_4x4_transpose",
    "ibz_mat_4x4_zero", "ibz_mat_4x4_identity", "ibz_mat_4x4_equal", "ibz_mat_4x4_scalar_mul",
    "ibz_mat_4x4_gcd", "ibz_mat_4x4_scalar_div", "ibz_mat_4x4_scalar_div_ret",
    "ibz_mat_4x4_inv_make_coeff_pmp", "ibz_mat_4x4_inv_make_coeff_mpm",
    "ibz_mat_4x4_inv_with_det_as_denom", "ibz_mat_4x4_eval", "ibz_mat_4x4_eval_t", "quat_qf_eval",
    # integers.c (without ibz_cornacchia_prime, which needs lll.py and lives in quaternion.py)
    "ibz_sum_two_squares", "ibz_rounded_div", "ibz_generate_random_prime",
    # lattice.c / stdorder.c parts without lattice reduction
    "quat_lattice_contains", "quat_lattice_O0_set", "quat_change_to_O0_basis", "quat_mod_O0",
]

_ZERO = ibz_const_zero
_ONE = ibz_const_one          # == ibz_set(1, 2)
_MINUS_ONE_2 = Ibz(-1, 2)     # == ibz_set(-1, 2)


# ---------------------------------------------------------------------------------------------
# types (finit.c)
# ---------------------------------------------------------------------------------------------

class QuatAlg:
    """quat_alg_t: the quaternion algebra ramified at p and infinity."""
    __slots__ = ("p",)

    def __init__(self, p=None):
        self.p = _ZERO if p is None else p

    def copy(self):
        return QuatAlg(self.p)

    def __repr__(self):
        return "QuatAlg(%r)" % (self.p,)


class QuatAlgElem:
    """quat_alg_elem_t: coord (4 Ibz, basis 1, i, j, ij) over the common denominator denom."""
    __slots__ = ("denom", "coord")

    def __init__(self, denom=None, coord=None):
        self.denom = _ONE if denom is None else denom
        self.coord = [_ZERO, _ZERO, _ZERO, _ZERO] if coord is None else coord

    def copy(self):
        return QuatAlgElem(self.denom, list(self.coord))

    def __repr__(self):
        return "QuatAlgElem(%r, %r)" % (self.denom, self.coord)


class QuatLattice:
    """quat_lattice_t: columns of basis divided by denom."""
    __slots__ = ("denom", "basis")

    def __init__(self, denom=None, basis=None):
        self.denom = _ONE if denom is None else denom
        self.basis = [[_ZERO] * 4 for _ in range(4)] if basis is None else basis

    def copy(self):
        return QuatLattice(self.denom, [list(r) for r in self.basis])

    def __repr__(self):
        return "QuatLattice(%r, %r)" % (self.denom, self.basis)


class QuatIdeal:
    """quat_ideal_t: left O0-ideal in inert HNF (x, y, norm)."""
    __slots__ = ("x", "y", "norm")

    def __init__(self, x=None, y=None, norm=None):
        self.x = _ZERO if x is None else x
        self.y = _ZERO if y is None else y
        self.norm = _ZERO if norm is None else norm

    def copy(self):
        return QuatIdeal(self.x, self.y, self.norm)

    def __repr__(self):
        return "QuatIdeal(x=%r, y=%r, norm=%r)" % (self.x, self.y, self.norm)


def quat_alg_init_set(p):
    return QuatAlg(p)


def quat_alg_elem_init():
    return QuatAlgElem()


def ibz_vec_2_init():
    return [_ZERO, _ZERO]


def ibz_vec_4_init():
    return [_ZERO, _ZERO, _ZERO, _ZERO]


def ibz_mat_2x2_init():
    return [[_ZERO, _ZERO], [_ZERO, _ZERO]]


def ibz_mat_4x4_init():
    return [[_ZERO] * 4 for _ in range(4)]


def quat_lattice_init():
    return QuatLattice()


def quat_ideal_init():
    return QuatIdeal()


# ---------------------------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------------------------

def _ibz(t):
    return Ibz(t[0], t[1])


def _mat(m):
    return [[_ibz(e) for e in row] for row in m]


QUATALG_PINFTY = QuatAlg(_ibz(_P_QUATALG_PINFTY[0]))
MAXORD_O0 = QuatLattice(_ibz(_P_MAXORD_O0[0]), _mat(_P_MAXORD_O0[1][0]))
QUAT_prime_cofactor = _ibz(_P_QUAT_prime_cofactor)
TWO_TO_SECURITY_BITS = _ibz(_P_TWO_TO_SECURITY_BITS)
TWO_TO_CHALLENGE_BITS = _ibz(_P_TWO_TO_CHALLENGE_BITS)
TWO_TO_CHALLENGE_PLUS_TWO_BITS = _ibz(_P_TWO_TO_CHALLENGE_PLUS_TWO_BITS)
TORSION_PLUS_2POWER = _ibz(_P_TORSION_PLUS_2POWER)
SEC_DEGREE = _ibz(_P_SEC_DEGREE)
COM_DEGREE = _ibz(_P_COM_DEGREE)

_cwe = _P_CURVE_WITH_ENDOMORPHISMS
CURVE_E0 = ECCurve(tuple(_cwe[0][0]), tuple(_cwe[0][1]),
                   (tuple(_cwe[0][2][0]), tuple(_cwe[0][2][1])), bool(_cwe[0][3]))
BASIS_EVEN = ECBasis(*[(tuple(pt[0]), tuple(pt[1])) for pt in _cwe[1]])
ACTION_I = _mat(_cwe[2][0])
ACTION_J = _mat(_cwe[3][0])
ACTION_K = _mat(_cwe[4][0])
ACTION_GEN2 = _mat(_cwe[5][0])
ACTION_GEN3 = _mat(_cwe[6][0])
ACTION_GEN4 = _mat(_cwe[7][0])
del _cwe

_P = QUATALG_PINFTY.p


# ---------------------------------------------------------------------------------------------
# dim4.c
# ---------------------------------------------------------------------------------------------

def ibz_mat_4x4_mul(a, b):
    res = []
    for i in range(4):
        ai = a[i]
        row = []
        for j in range(4):
            s = _ZERO
            for k in range(4):
                s = ibz_add(s, ibz_mul(ai[k], b[k][j]))
            row.append(s)
        res.append(row)
    return res


def ibz_vec_4_set(coord0, coord1, coord2, coord3):
    return [ibz_set(coord0, 32), ibz_set(coord1, 32), ibz_set(coord2, 32), ibz_set(coord3, 32)]


def ibz_vec_4_copy(copied):
    return list(copied)


def ibz_vec_4_copy_ibz(coord0, coord1, coord2, coord3):
    return [coord0, coord1, coord2, coord3]


def ibz_vec_4_content(v):
    content = ibz_gcd(v[0], v[1])
    content = ibz_gcd(v[2], content)
    return ibz_gcd(v[3], content)


def ibz_vec_4_add(a, b):
    return [ibz_add(a[0], b[0]), ibz_add(a[1], b[1]), ibz_add(a[2], b[2]), ibz_add(a[3], b[3])]


def ibz_vec_4_sub(a, b):
    return [ibz_sub(a[0], b[0]), ibz_sub(a[1], b[1]), ibz_sub(a[2], b[2]), ibz_sub(a[3], b[3])]


def ibz_vec_4_is_zero(x):
    return 0 if (x[0].v or x[1].v or x[2].v or x[3].v) else 1


def ibz_vec_4_scalar_mul(scalar, vec):
    return [ibz_mul(vec[0], scalar), ibz_mul(vec[1], scalar), ibz_mul(vec[2], scalar), ibz_mul(vec[3], scalar)]


def ibz_vec_4_scalar_div_ret(scalar, vec):
    """Returns (res, quot) as the C function: res = 1 iff every division was exact."""
    res = 1
    quot = []
    for i in range(4):
        q, r = ibz_div(vec[i], scalar)
        quot.append(q)
        if r.v:
            res = 0
    return res, quot


def ibz_vec_4_scalar_div(scalar, vec):
    """Quotient vector only (see ibz_vec_4_scalar_div_ret for the C return code)."""
    return [ibz_div(vec[0], scalar)[0], ibz_div(vec[1], scalar)[0],
            ibz_div(vec[2], scalar)[0], ibz_div(vec[3], scalar)[0]]


def ibz_mat_4x4_copy(copied):
    return [list(r) for r in copied]


def ibz_mat_4x4_transpose(mat):
    return [[mat[j][i] for j in range(4)] for i in range(4)]


def ibz_mat_4x4_zero():
    return [[_ZERO] * 4 for _ in range(4)]


def ibz_mat_4x4_identity():
    m = [[_ZERO] * 4 for _ in range(4)]
    for i in range(4):
        m[i][i] = _ONE
    return m


def ibz_mat_4x4_equal(mat1, mat2):
    for i in range(4):
        for j in range(4):
            if mat1[i][j].v != mat2[i][j].v:
                return 0
    return 1


def ibz_mat_4x4_scalar_mul(scalar, mat):
    return [[ibz_mul(e, scalar) for e in row] for row in mat]


def ibz_mat_4x4_gcd(mat):
    d = mat[0][0]
    for i in range(4):
        for j in range(4):
            d = ibz_gcd(d, mat[i][j])
    return d


def ibz_mat_4x4_scalar_div_ret(scalar, mat):
    """Returns (res, quot): res = 1 iff every division was exact."""
    res = 1
    quot = []
    for i in range(4):
        row = []
        for j in range(4):
            q, r = ibz_div(mat[i][j], scalar)
            row.append(q)
            if r.v:
                res = 0
        quot.append(row)
    return res, quot


def ibz_mat_4x4_scalar_div(scalar, mat):
    """Quotient matrix only (see ibz_mat_4x4_scalar_div_ret for the C return code)."""
    return ibz_mat_4x4_scalar_div_ret(scalar, mat)[1]


def ibz_mat_4x4_inv_make_coeff_pmp(a1, a2, b1, b2, c1, c2):
    s = ibz_mul(a1, a2)
    prod = ibz_mul(b1, b2)
    s = ibz_sub(s, prod)
    prod = ibz_mul(c1, c2)
    return ibz_add(s, prod)


def ibz_mat_4x4_inv_make_coeff_mpm(a1, a2, b1, b2, c1, c2):
    s = ibz_mul(b1, b2)
    prod = ibz_mul(a1, a2)
    s = ibz_sub(s, prod)
    prod = ibz_mul(c1, c2)
    return ibz_sub(s, prod)


def ibz_mat_4x4_inv_with_det_as_denom(mat, want_inv=True):
    """Returns (res, inv, det): inv is the transposed adjugate (0 matrix if det == 0), or None
    with want_inv=False (C: inv == NULL)."""
    s = [None] * 6
    c = [None] * 6
    for i in range(3):
        s[i] = ibz_mat_2x2_det_from_ibz(mat[0][0], mat[0][i + 1], mat[1][0], mat[1][i + 1])
        c[i] = ibz_mat_2x2_det_from_ibz(mat[2][0], mat[2][i + 1], mat[3][0], mat[3][i + 1])
    for i in range(2):
        s[3 + i] = ibz_mat_2x2_det_from_ibz(mat[0][1], mat[0][2 + i], mat[1][1], mat[1][2 + i])
        c[3 + i] = ibz_mat_2x2_det_from_ibz(mat[2][1], mat[2][2 + i], mat[3][1], mat[3][2 + i])
    s[5] = ibz_mat_2x2_det_from_ibz(mat[0][2], mat[0][3], mat[1][2], mat[1][3])
    c[5] = ibz_mat_2x2_det_from_ibz(mat[2][2], mat[2][3], mat[3][2], mat[3][3])

    work_det = _ZERO
    for i in range(6):
        prod = ibz_mul(s[i], c[5 - i])
        if i != 1 and i != 4:
            work_det = ibz_add(work_det, prod)
        else:
            work_det = ibz_sub(work_det, prod)
    work = [[None] * 4 for _ in range(4)]
    for j in range(4):
        j0 = 1 if j == 0 else 0
        j1 = 1 if j == 1 else 0
        j2 = 1 if j == 2 else 0
        j3 = 1 if j == 3 else 0
        jg = 1 if j > 1 else 0
        for k in range(2):
            f = ibz_mat_4x4_inv_make_coeff_pmp if (k + j + 1) % 2 == 1 else ibz_mat_4x4_inv_make_coeff_mpm
            work[j][k] = f(mat[1 - k][j0], c[6 - j - j0],
                           mat[1 - k][2 - jg], c[4 - j - j1],
                           mat[1 - k][3 - j3], c[3 - j - j1 - j2])
        for k in range(2, 4):
            f = ibz_mat_4x4_inv_make_coeff_pmp if (k + j + 1) % 2 == 1 else ibz_mat_4x4_inv_make_coeff_mpm
            r = 3 - (1 if k == 3 else 0)
            work[j][k] = f(mat[r][j0], s[6 - j - j0],
                           mat[r][2 - jg], s[4 - j - j1],
                           mat[r][3 - j3], s[3 - j - j1 - j2])
    res = 0 if work_det.v == 0 else 1
    inv = None
    if want_inv:
        inv = ibz_mat_4x4_scalar_mul(ibz_set(res, 2), work)
    return res, inv, work_det


def ibz_mat_4x4_eval(mat, vec):
    res = []
    v0, v1, v2, v3 = vec
    for i in range(4):
        r = mat[i]
        s = ibz_add(_ZERO, ibz_mul(r[0], v0))
        s = ibz_add(s, ibz_mul(r[1], v1))
        s = ibz_add(s, ibz_mul(r[2], v2))
        res.append(ibz_add(s, ibz_mul(r[3], v3)))
    return res


def ibz_mat_4x4_eval_t(vec, mat):
    res = []
    for i in range(4):
        s = _ZERO
        for j in range(4):
            s = ibz_add(s, ibz_mul(mat[j][i], vec[j]))
        res.append(s)
    return res


def quat_qf_eval(qf, coord):
    s = ibz_mat_4x4_eval(qf, coord)
    acc = ibz_mul(s[0], coord[0])
    for i in range(1, 4):
        acc = ibz_add(acc, ibz_mul(s[i], coord[i]))
    return acc


# ---------------------------------------------------------------------------------------------
# integers.c (ibz_cornacchia_prime is in quaternion.py)
# ---------------------------------------------------------------------------------------------

def ibz_sum_two_squares(a, b):
    prod = ibz_mul(b, b)
    return ibz_add(ibz_mul(a, a), prod)


def ibz_rounded_div(a, b):
    """a / b rounded to the nearest integer (ties towards zero, as the C)."""
    abs_b = ibz_abs(b)
    sq = (1 if a.v >= 0 else -1) * (1 if b.v >= 0 else -1)
    q, r = ibz_div(a, b)
    r = ibz_abs(r)
    r = ibz_add(r, r)
    adj = (1 - 2 * (sq < 0)) * (1 if r.v > abs_b.v else 0)
    return ibz_add(q, ibz_set(adj, 2))


def ibz_generate_random_prime(is3mod4, bitsize):
    """Returns (found, p); found is the C value (ibz_probab_prime's -1 on success)."""
    found = 0
    two_pow = ibz_mul_2exp(_ONE, (bitsize - 1) - (1 if is3mod4 else 0))
    two_powp = ibz_mul_2exp(_ONE, bitsize - (1 if is3mod4 else 0))
    p = _ZERO
    while not found:
        ret, p = ibz_rand_interval(two_pow, two_powp)
        if not ret:
            break
        p = ibz_mul_2exp(p, 1)
        if is3mod4:
            p = ibz_mul_2exp(p, 1)
            p = ibz_add(ibz_const_two, p)
        p = ibz_add(_ONE, p)
        found = ibz_probab_prime(p, QUAT_primality_num_iter)
    if not found:
        p = _ZERO
    return found, p


# ---------------------------------------------------------------------------------------------
# dim2.c
# ---------------------------------------------------------------------------------------------

def ibz_vec_2_set(a0, a1):
    return [ibz_set(a0, 32), ibz_set(a1, 32)]


def ibz_mat_2x2_set(a00, a01, a10, a11):
    return [[ibz_set(a00, 32), ibz_set(a01, 32)], [ibz_set(a10, 32), ibz_set(a11, 32)]]


def ibz_mat_2x2_copy(copied):
    return [list(copied[0]), list(copied[1])]


def ibz_mat_2x2_det_from_ibz(a11, a12, a21, a22):
    prod = ibz_mul(a12, a21)
    return ibz_sub(ibz_mul(a11, a22), prod)


def ibz_mat_2x2_eval(mat, vec):
    v0 = vec[0]
    v1 = vec[1]
    return [ibz_add(ibz_mul(mat[0][0], v0), ibz_mul(mat[0][1], v1)),
            ibz_add(ibz_mul(mat[1][0], v0), ibz_mul(mat[1][1], v1))]


def ibz_mat_2x2_scalar_mul(scalar, mat):
    return [[ibz_mul(scalar, mat[0][0]), ibz_mul(scalar, mat[0][1])],
            [ibz_mul(scalar, mat[1][0]), ibz_mul(scalar, mat[1][1])]]


def ibz_mat_2x2_mul(mat_a, mat_b):
    res = []
    for i in range(2):
        row = []
        for j in range(2):
            s = _ZERO
            for k in range(2):
                s = ibz_add(s, ibz_mul(mat_a[i][k], mat_b[k][j]))
            row.append(s)
        res.append(row)
    return res


def ibz_mat_2x2_inv_with_det_as_denom(mat, inv=None, want_inv=True):
    """Returns (res, inv, det).  inv is the adjugate when det != 0; otherwise the C leaves its
    output untouched: the `inv` passed in (default: an initialised matrix) is returned.
    want_inv=False corresponds to inv == NULL (None is returned)."""
    deti = ibz_mul(mat[0][0], mat[1][1])
    prod = ibz_mul(mat[0][1], mat[1][0])
    deti = ibz_sub(deti, prod)
    res = 0 if deti.v == 0 else 1
    if not want_inv:
        return res, None, deti
    if res:
        inv = [[mat[1][1], ibz_neg(mat[0][1])], [ibz_neg(mat[1][0]), mat[0][0]]]
    elif inv is None:
        inv = ibz_mat_2x2_init()
    return res, inv, deti


def ibz_mat_2x2_mul_mod(mat_a, mat_b, m):
    res = []
    for i in range(2):
        row = []
        for j in range(2):
            s = _ZERO
            for k in range(2):
                s = ibz_add(s, ibz_mul(mat_a[i][k], mat_b[k][j]))
                s = ibz_mod(s, m)
            row.append(s)
        res.append(row)
    return res


def ibz_mat_2x2_inv_mod(mat, m):
    """Returns (res, inv): res = 1 and inv = mat^-1 mod m, or res = 0 and the zero matrix."""
    det = ibz_mul(mat[0][0], mat[1][1])
    det = ibz_mod(det, m)
    prod = ibz_mul(mat[0][1], mat[1][0])
    det = ibz_sub(det, prod)
    det = ibz_mod(det, m)
    ret, det = ibz_invmod(det, m)
    res = 1 if ret != 0 else 0
    det = ibz_mul(det, ibz_set(res, 2))
    inv = [[mat[1][1], ibz_neg(mat[0][1])], [ibz_neg(mat[1][0]), mat[0][0]]]
    for i in range(2):
        for j in range(2):
            inv[i][j] = ibz_mod(ibz_mul(inv[i][j], det), m)
    return res, inv


def ibz_mat_2x2_normalize(mat, e):
    """NormalizeMatrix(): returns mat or 2^e - mat (entry-wise)."""
    tmp = ibz_mul_2exp(_ONE, e - 1)
    for i in range(2):
        for j in range(2):
            x = mat[i][j]
            if x.v == 0:
                continue
            r = ibz_cmp(x, tmp)
            if r < 0:
                return mat
            if r > 0:
                tmp = ibz_mul_2exp(tmp, 1)
                return [[ibz_sub(tmp, mat[0][0]), ibz_sub(tmp, mat[0][1])],
                        [ibz_sub(tmp, mat[1][0]), ibz_sub(tmp, mat[1][1])]]
    return mat


def ibz_vec_2_add(a, b):
    return [ibz_add(a[0], b[0]), ibz_add(a[1], b[1])]


def ibz_vec_2_sub(a, b):
    return [ibz_sub(a[0], b[0]), ibz_sub(a[1], b[1])]


def ibz_vec_2_copy(copied):
    return [copied[0], copied[1]]


def ibz_vec_2_is_zero(x):
    return 0 if (x[0].v or x[1].v) else 1


def ibz_vec_2_gaussian_is_unit(x):
    return ibz_is_one(ibz_sum_two_squares(x[0], x[1]))


def ibz_vec_2_gaussian_mul(a, b):
    a0 = a[0]
    a1 = a[1]
    b0 = b[0]
    b1 = b[1]
    r = ibz_add(a0, a1)
    s = ibz_sub(a0, a1)
    t = ibz_add(b0, b1)
    r = ibz_mul(r, b0)
    s = ibz_mul(s, b1)
    t = ibz_mul(t, a1)
    return [ibz_sub(r, t), ibz_add(t, s)]


def ibz_vec_2_gaussian_euclidean_division(a, b):
    """Returns (q, r) with a = q*b + r in Z[i]."""
    n = ibz_sum_two_squares(b[0], b[1])
    tmp_q = ibz_vec_2_gaussian_mul([b[0], ibz_neg(b[1])], a)
    q1 = ibz_rounded_div(tmp_q[1], n)
    q0 = ibz_rounded_div(tmp_q[0], n)
    prod = ibz_vec_2_gaussian_mul([q0, q1], b)
    r0 = ibz_sub(a[0], prod[0])
    r1 = ibz_sub(a[1], prod[1])
    max_a = a[1].b
    if a[0].b > max_a:
        max_a = a[0].b
    r0 = ibz_set_bound(r0, b[0].b)
    r1 = ibz_set_bound(r1, b[1].b)
    q0 = ibz_set_bound(q0, max_a)
    q1 = ibz_set_bound(q1, max_a)
    return [q0, q1], [r0, r1]


def ibz_vec_2_gaussian_gcd(a, b):
    r = [b[0], b[1]]
    q = [a[0], a[1]]
    if not (a[0].v or a[1].v):
        r = [a[0], a[1]]
        q = [b[0], b[1]]
    while r[0].v or r[1].v:
        _, q = ibz_vec_2_gaussian_euclidean_division(q, r)
        q, r = r, q
    return q


# ---------------------------------------------------------------------------------------------
# algebra.c
# ---------------------------------------------------------------------------------------------

def quat_alg_init_set_ui(p):
    return QuatAlg(ibz_set(p, 32))


def quat_alg_coord_mul(a, b, alg):
    a0, a1, a2, a3 = a
    b0, b1, b2, b3 = b
    p = alg.p
    # 1 coordinate
    s0 = ibz_sub(_ZERO, ibz_mul(a2, b2))
    s0 = ibz_sub(s0, ibz_mul(a3, b3))
    s0 = ibz_mul(s0, p)
    s0 = ibz_add(s0, ibz_mul(a0, b0))
    s0 = ibz_sub(s0, ibz_mul(a1, b1))
    # i coordinate
    s1 = ibz_add(_ZERO, ibz_mul(a2, b3))
    s1 = ibz_sub(s1, ibz_mul(a3, b2))
    s1 = ibz_mul(s1, p)
    s1 = ibz_add(s1, ibz_mul(a0, b1))
    s1 = ibz_add(s1, ibz_mul(a1, b0))
    # j coordinate
    s2 = ibz_add(_ZERO, ibz_mul(a0, b2))
    s2 = ibz_add(s2, ibz_mul(a2, b0))
    s2 = ibz_sub(s2, ibz_mul(a1, b3))
    s2 = ibz_add(s2, ibz_mul(a3, b1))
    # ij coordinate
    s3 = ibz_add(_ZERO, ibz_mul(a0, b3))
    s3 = ibz_add(s3, ibz_mul(a3, b0))
    s3 = ibz_sub(s3, ibz_mul(a2, b1))
    s3 = ibz_add(s3, ibz_mul(a1, b2))
    return [s0, s1, s2, s3]


def quat_alg_equal_denom(a, b):
    """Returns (res_a, res_b): a and b brought to a common denominator."""
    gcd = ibz_gcd(a.denom, b.denom)
    da, _ = ibz_div(a.denom, gcd)
    db, _ = ibz_div(b.denom, gcd)
    ca = [ibz_mul(a.coord[i], db) for i in range(4)]
    cb = [ibz_mul(b.coord[i], da) for i in range(4)]
    da = ibz_mul(da, db)
    db = ibz_mul(da, gcd)
    da = ibz_mul(da, gcd)
    return QuatAlgElem(da, ca), QuatAlgElem(db, cb)


def quat_alg_add(a, b):
    res_a, res_b = quat_alg_equal_denom(a, b)
    return QuatAlgElem(res_a.denom, ibz_vec_4_add(res_a.coord, res_b.coord))


def quat_alg_sub(a, b):
    res_a, res_b = quat_alg_equal_denom(a, b)
    return QuatAlgElem(res_a.denom, ibz_vec_4_sub(res_a.coord, res_b.coord))


def quat_alg_mul(a, b, alg):
    return QuatAlgElem(ibz_mul(a.denom, b.denom), quat_alg_coord_mul(a.coord, b.coord, alg))


def quat_alg_norm(a, alg):
    """Returns (res_num, res_denom): the reduced norm of a as a reduced fraction."""
    c = a.coord
    nd = ibz_mul(c[2], c[2])
    norm = ibz_mul(c[3], c[3])
    norm = ibz_add(norm, nd)
    norm = ibz_mul(norm, alg.p)
    nd = ibz_mul(c[0], c[0])
    norm = ibz_add(norm, nd)
    nd = ibz_mul(c[1], c[1])
    norm = ibz_add(norm, nd)
    nd = ibz_mul(a.denom, a.denom)
    g = ibz_gcd(norm, nd)
    res_num, _ = ibz_div(norm, g)
    res_denom, _ = ibz_div(nd, g)
    return ibz_abs(res_num), ibz_abs(res_denom)


def quat_alg_scalar(numerator, denominator):
    return QuatAlgElem(denominator, [numerator, _ZERO, _ZERO, _ZERO])


def quat_alg_conj(x):
    c = x.coord
    return QuatAlgElem(x.denom, [c[0], ibz_neg(c[1]), ibz_neg(c[2]), ibz_neg(c[3])])


def quat_alg_make_primitive(x, order):
    """Returns (primitive_x, content): coordinates of x / content in the basis of order."""
    _, primitive_x = quat_lattice_contains(order, x)
    content = ibz_vec_4_content(primitive_x)
    if content.v:
        primitive_x = [ibz_div(primitive_x[i], content)[0] for i in range(4)]
    return primitive_x, content


def quat_alg_normalize(x):
    """Returns the normalised element (in place in C)."""
    gcd = ibz_vec_4_content(x.coord)
    gcd = ibz_gcd(gcd, x.denom)
    denom, _ = ibz_div(x.denom, gcd)
    coord = ibz_vec_4_scalar_div(gcd, x.coord)
    sign = _ONE if denom.v > 0 else _MINUS_ONE_2
    coord = ibz_vec_4_scalar_mul(sign, coord)
    denom = ibz_mul(sign, denom)
    return QuatAlgElem(denom, coord)


def quat_alg_elem_equal(a, b):
    return quat_alg_elem_is_zero(quat_alg_sub(a, b))


def quat_alg_elem_is_zero(x):
    return ibz_vec_4_is_zero(x.coord)


def quat_alg_elem_set(denom, coord0, coord1, coord2, coord3):
    return QuatAlgElem(ibz_set(denom, 32),
                       [ibz_set(coord0, 32), ibz_set(coord1, 32), ibz_set(coord2, 32), ibz_set(coord3, 32)])


def quat_alg_elem_copy(copied):
    return QuatAlgElem(copied.denom, list(copied.coord))


def quat_alg_elem_copy_ibz(denom, coord0, coord1, coord2, coord3):
    return QuatAlgElem(denom, [coord0, coord1, coord2, coord3])


def quat_alg_elem_scalar_mul(scalar, elem):
    c = elem.coord
    return QuatAlgElem(elem.denom,
                       [ibz_mul(c[0], scalar), ibz_mul(c[1], scalar), ibz_mul(c[2], scalar), ibz_mul(c[3], scalar)])


# ---------------------------------------------------------------------------------------------
# lattice.c: membership (needed by quat_alg_make_primitive)
# ---------------------------------------------------------------------------------------------

def quat_lattice_contains(lat, elem):
    """Returns (res, coords): res = 1 iff elem is in lat (triangular basis required); coords are
    the coordinates of elem in the basis of lat (meaningful only if res = 1)."""
    res = 1
    coords = [None] * 4
    elem_vec = ibz_vec_4_scalar_mul(lat.denom, elem.coord)
    prod = ibz_mat_4x4_scalar_mul(elem.denom, lat.basis)
    for i in range(3, -1, -1):
        q, r = ibz_div(elem_vec[i], prod[i][i])
        coords[i] = q
        if r.v:
            res = 0
        tmp = [ibz_mul(prod[0][i], q), ibz_mul(prod[1][i], q), ibz_mul(prod[2][i], q), ibz_mul(prod[3][i], q)]
        elem_vec = ibz_vec_4_sub(elem_vec, tmp)
    return res, coords


# ---------------------------------------------------------------------------------------------
# stdorder.c: O0 helpers without lattice reduction
# ---------------------------------------------------------------------------------------------

_TWO3 = Ibz(2, 3)


def quat_lattice_O0_set():
    b = [[_ZERO] * 4 for _ in range(4)]
    b[0][0] = _TWO3
    b[1][1] = _TWO3
    b[2][2] = _ONE
    b[1][2] = _ONE
    b[3][3] = _ONE
    b[0][3] = _ONE
    return QuatLattice(_TWO3, b)


def quat_change_to_O0_basis(el):
    """Coordinates of el (an element of O0) in the basis (1, i, (i+j)/2, (1+ij)/2)."""
    c = el.coord
    d = el.denom
    v2 = ibz_mul_2exp(c[2], 1)
    v3 = ibz_mul_2exp(c[3], 1)
    v0 = ibz_sub(c[0], c[3])
    v1 = ibz_sub(c[1], c[2])
    return [ibz_div(v0, d)[0], ibz_div(v1, d)[0], ibz_div(v2, d)[0], ibz_div(v3, d)[0]]


_O0_DENOM = MAXORD_O0.denom
_O0_BASIS = MAXORD_O0.basis


def quat_mod_O0(x, mod):
    """x reduced modulo mod*O0 (coordinates in the O0 basis taken in [0, mod))."""
    coords = quat_change_to_O0_basis(x)
    coords = [ibz_mod(coords[0], mod), ibz_mod(coords[1], mod), ibz_mod(coords[2], mod), ibz_mod(coords[3], mod)]
    coord = ibz_mat_4x4_eval(_O0_BASIS, coords)
    n = mod.b + 2
    return QuatAlgElem(_O0_DENOM, [ibz_set_bound(coord[0], n), ibz_set_bound(coord[1], n),
                                   ibz_set_bound(coord[2], n), ibz_set_bound(coord[3], n)])
