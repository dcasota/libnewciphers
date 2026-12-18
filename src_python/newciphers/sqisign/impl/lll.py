"""Constant-time lattice reduction of SQIsign (port of upstream
src/quaternion/ref/lvlx/lll/: lll_config.h, lll_lg2.c, lehmer_xgcd.c, gaussian_xgcd.c, lll_dim4.c).

The C code is a set of fixed-iteration algorithms on truncated fixed-point values.  Every
intermediate there has a PUBLIC bit bound that is set explicitly (``ibz_set_bound_ct``,
``*_and_set_bound``, ``out_bitlen``), so inside this module the big integers are plain Python
ints and each C statement group is reproduced as "exact integer result, wrapped to the C bound"
(``_sb``).  That is equivalent to the C sequence of ibz operations because add / sub / mul /
shift-left / truncation are ring homomorphisms modulo 2^n; every operation that is NOT one
(arithmetic right shift, high multiplication, comparison, bit size, 64-bit window extraction)
is applied to the value wrapped exactly as the C operand is.  ``Ibz`` objects (value + bound)
appear only at the interface.

Masked ("valid_mask") inner loops of the C are left as soon as the mask is zero: the mask can
only lose bits and every later update of an output is masked by it.  Outer loops are left when
an iteration provably maps the state to itself (all remaining iterations would be identical).

Conventions: out-parameters are returned (C parameter order); a lattice argument is any object
with ``.denom`` (Ibz) and ``.basis`` (4x4 list of lists of Ibz); an algebra is any object with
``.p`` (Ibz).
"""
from math import isqrt as _isqrt

from .ibz import (Ibz, ibz_set_bound, ibz_mul, ibz_add, ibz_sub, ibz_mul_2exp, ibz_ct_fp_recip,
                  ibz_add_and_set_bound)
from .params import (SECURITY_BITS, QUAT_P_BITS, QUAT_SQRT_P_BITS, QUAT_SQRT_P_HEX, IBZ_MAX_BITS)

__all__ = [
    "quat_lll_dim2_short_basis", "quat_lll_dim2_sumofsquares", "quat_lll_reduce_O0_ideal",
    "quat_lll_dual_reduce_ideal", "quat_lll_materialise_block", "quat_lll_gram_lehmer",
    "lg_outer_its_for_round", "QuatLllGram2",
]

_M64 = (1 << 64) - 1
_M32 = (1 << 32) - 1
_MAX = IBZ_MAX_BITS

# debug/test hook: when set, called as _TRACE(tag, list_of_ints) at the stage boundaries
_TRACE = None


def _limb_align(bits):
    return (bits + 63) & ~63


def _sb(v, n):
    """v wrapped to a signed two's complement integer of n bits."""
    h = 1 << (n - 1)
    return ((v + h) & ((h << 1) - 1)) - h


def _s64(x):
    return ((x + 0x8000000000000000) & _M64) - 0x8000000000000000


def _s32(x):
    return ((x + 0x80000000) & _M32) - 0x80000000


def _s8(x):
    return ((x + 0x80) & 0xFF) - 0x80


def _effmask(max_shift):
    """Mask selecting the bits of a secret shift amount that mp_shl_ct / mp_shift_ct apply for
    the public bound max_shift (all bit-shift bits, and the word-ladder stages it covers)."""
    return (((1 << (max_shift >> 6).bit_length()) - 1) << 6) | 63


def _xu64(v, off):
    """ibz_extract_u64: 64 bits of |v| starting at bit `off` (off may be negative)."""
    if v < 0:
        v = -v
    if off >= 0:
        return (v >> off) & _M64
    return (v << -off) & _M64


def _xi64(v, off):
    """ibz_extract_i64: sign(v) * (63 bits of |v| starting at bit `off`)."""
    if v < 0:
        v = -v
        if off >= 0:
            return -((v >> off) & 0x7FFFFFFFFFFFFFFF)
        return -((v << -off) & 0x7FFFFFFFFFFFFFFF)
    if off >= 0:
        return (v >> off) & 0x7FFFFFFFFFFFFFFF
    return (v << -off) & 0x7FFFFFFFFFFFFFFF


def _vb(x, n):
    """Value of the Ibz x after ibz_set_bound_ct(x, n)."""
    if n >= x.b:
        return x.v
    return ibz_set_bound(x, n).v


# ---------------------------------------------------------------------------------------------
# lll_config.h
# ---------------------------------------------------------------------------------------------

FP_LAMBDA = SECURITY_BITS
FP_PRIME = QUAT_P_BITS
FP_NORM = FP_PRIME + FP_LAMBDA
FP_GAP_PUB = 2 * FP_NORM - FP_PRIME
FP_U_BITS = _limb_align(FP_GAP_PUB // 4 + FP_LAMBDA // 2)
FP_P_BITS = _limb_align(2 * FP_U_BITS + FP_LAMBDA)
FP_HEAD = FP_U_BITS
FP_L_BITS = _limb_align(FP_P_BITS + FP_HEAD)
FP_D_SHIFT = FP_PRIME - FP_LAMBDA - FP_LAMBDA // 2
FP_E_BITS = _limb_align(2 * FP_NORM) - FP_D_SHIFT
BLOCK_U_BITS = _limb_align(FP_GAP_PUB // 4 + FP_LAMBDA // 2)
LG_OUTER_ITS = BLOCK_U_BITS // 8
LG_OUTER_MIN = 4
LG_OUTER_HALVE_ROUNDS = 3
GRAM_TOT_BITS = _limb_align(max(FP_GAP_PUB + FP_LAMBDA, 0))
GRAM_WORK_BITS = GRAM_TOT_BITS + 32
FP_NR_ROUNDS = 5
CT_LLL_TOURS = (FP_GAP_PUB.bit_length() - 1) + 4
QUAT_HNF_BITS = FP_NORM + 2
QUAT_AINV_BITS = FP_U_BITS + 32
QUAT_AINVOUT_BITS = QUAT_AINV_BITS
QUAT_BASIS_BITS = _limb_align(QUAT_HNF_BITS + QUAT_AINVOUT_BITS + 2)
QUAT_GRAM_BITS = FP_E_BITS + 40
QUAT_GRAM_SHIFT = FP_D_SHIFT
QUAT_GRAM_OUT_BITS = QUAT_GRAM_BITS + QUAT_GRAM_SHIFT

DIM2_THRESHOLD = 30
DIM2_W = 2 * DIM2_THRESHOLD + 3
DIM2I_THRESHOLD = 27
DIM2I_W = 2 * DIM2I_THRESHOLD + 5
DIM2I_UP_SHIFT = 3
DIM2I_INNER_ITS = DIM2I_THRESHOLD + 1

assert FP_L_BITS == FP_P_BITS + BLOCK_U_BITS and FP_U_BITS == BLOCK_U_BITS
assert FP_U_BITS % 64 == 0 and FP_P_BITS % 64 == 0
assert _MAX >= FP_L_BITS + BLOCK_U_BITS and _MAX >= FP_E_BITS + BLOCK_U_BITS
assert _MAX >= QUAT_GRAM_OUT_BITS and _MAX >= QUAT_BASIS_BITS
assert _MAX >= QUAT_HNF_BITS + QUAT_AINVOUT_BITS


def lg_outer_its_for_round(round):
    shift = (round - 1 if round > 1 else 0) // LG_OUTER_HALVE_ROUNDS
    its = LG_OUTER_ITS >> (24 if shift > 24 else shift)
    return its if its > LG_OUTER_MIN else LG_OUTER_MIN


def _dim2_outer_its(n):
    return n // (DIM2_THRESHOLD - 1) + 1


def _dim2i_outer_its(n):
    req_drop = (max(n - QUAT_SQRT_P_BITS, 0) + 1) // 2 + 1
    return (req_drop + DIM2I_THRESHOLD - 2) // (DIM2I_THRESHOLD - 1) + 4


# ---------------------------------------------------------------------------------------------
# lll_lg2.c -- part 1: the block Gram from the LDL state
# ---------------------------------------------------------------------------------------------

LG_LDL_WBITS = FP_E_BITS + 16
_GT = GRAM_TOT_BITS
_GW = GRAM_WORK_BITS
_GW_H = 1 << (_GW - 1)
_GW_M = (1 << _GW) - 1
_GWC1 = _limb_align(min(_GW + 1, _MAX))  # container of the difference c - a
_FU = FP_U_BITS
_FU_H = 1 << (_FU - 1)
_FU_M = (1 << _FU) - 1


class QuatLllGram2:
    """quat_lll_gram2_t: positive-definite binary form [[a, b], [b, c]] scaled by 2^-e."""
    __slots__ = ("a", "b", "c", "e")

    def __init__(self, a=None, b=None, c=None, e=0):
        z = Ibz(0, 1)
        self.a = z if a is None else a
        self.b = z if b is None else b
        self.c = z if c is None else c
        self.e = e


def _materialise(dk, bdk, dkp1, mu, P):
    """Integer core of quat_lll_materialise_block; bdk is the bound of Dk.  Returns (a, b, c, e)
    with a, b, c of bound GRAM_TOT_BITS."""
    W = LG_LDL_WBITS
    b_full = _sb((mu * dk) >> P, W)
    mu_bfull = _sb((mu * b_full) >> P, W)
    c_full = _sb(dkp1 + mu_bfull, W)
    # sum_ac = ibz_add_and_set_bound(Dk, c_full, W + 1)
    n = (bdk if bdk > W else W) + 1
    if n > _MAX:
        n = _MAX
    sum_ac = _sb(dk + c_full, (n + 63) & ~63)
    if W + 1 < n:
        sum_ac = _sb(sum_ac, W + 1)
    e = abs(sum_ac).bit_length() - (_GT - 1)
    if e < 0:
        e = 0
    es = e & _effmask(W + 1)
    return _sb(dk >> es, _GT), _sb(b_full >> es, _GT), _sb(c_full >> es, _GT), e


def quat_lll_materialise_block(Dk, Dkp1, mu, P):
    """Returns the QuatLllGram2 (a, b, c) = (D_k, mu*D_k, D_{k+1} + mu^2*D_k) truncated to a
    common scale 2^-e."""
    a, b, c, e = _materialise(Dk.v, Dk.b, Dkp1.v, mu.v, P)
    return QuatLllGram2(Ibz(a, _GT), Ibz(b, _GT), Ibz(c, _GT), e)


# ---------------------------------------------------------------------------------------------
# lll_lg2.c -- part 2: Lehmer Lagrange-Gauss kernel on the Gram matrix
# ---------------------------------------------------------------------------------------------

_THRESHOLD_PARAM = 29
_EXTRACT_W_PARAM = 2 * _THRESHOLD_PARAM + 3
LG_EXTRA_SHIFT_MAX = (GRAM_TOT_BITS - _THRESHOLD_PARAM + 2) // 2
_LG_EM1 = _effmask(LG_EXTRA_SHIFT_MAX)
_LG_EM2 = _effmask(2 * LG_EXTRA_SHIFT_MAX)
_PGM_ITS = _THRESHOLD_PARAM // 2 + 2
_PGM_CLZ = 64 - (64 - _EXTRACT_W_PARAM + _THRESHOLD_PARAM)  # stop when bit length <= this


def _partial_gram_msb(a, b, c, swap):
    """a, c: uint64, b: int64.  Returns the int32 transform (u00, u01, u10, u11)."""
    u00 = 1
    u01 = 0
    u10 = 0
    u11 = 1
    for _ in range(_PGM_ITS):
        # 1. either is zero
        if a == 0 or c == 0:
            break
        # 2. conditional negation of b (b becomes |b| as uint64)
        if b < 0:
            b = -b
            u00 = _s32(-u00)
            u10 = _s32(-u10)
        # 2. conditional swap on length
        if c < a:
            if not swap:
                break
            a, c = c, a
            u00, u01 = u01, u00
            u10, u11 = u11, u10
        # 3. global stopping condition
        if ((b << 1) & _M64) <= a:
            break
        # 4. local stopping condition
        la = a.bit_length()
        if la <= _PGM_CLZ or c.bit_length() <= _PGM_CLZ:
            break
        # 5. shift calculation: fast_log2_ratio(b_abs, a, clz_a), clamped at 0
        lb = b.bit_length()
        norm_b = ((b << (64 - lb)) & _M64) >> 2
        three_a = 3 * (((a << (64 - la)) & _M64) >> 2)
        k = lb - la
        if (norm_b << 1) >= three_a:
            k += 1
        if (norm_b << 2) < three_a:
            k -= 1
        if k < 0:
            k = 0
        # 6. update remainder and matrix
        c = (c - ((b << (k + 1)) - (a << (2 * k)))) & _M64
        b = _s64(b - (a << k))
        u01 = _s32(u01 - (u00 << k))
        u11 = _s32(u11 - (u10 << k))
    return u00, u01, u10, u11


def _gram_lehmer(a, b, c, outer_iters):
    """Integer core of quat_lll_gram_lehmer.  a, b, c: values of bound GRAM_WORK_BITS.  Returns
    (a, b, c, u00, u01, u10, u11); the form has bound GRAM_WORK_BITS, U has bound FP_U_BITS."""
    u00 = 1
    u01 = 0
    u10 = 0
    u11 = 1
    GH = _GW_H
    GM = _GW_M
    FH = _FU_H
    FM = _FU_M
    for _ in range(outer_iters):
        # 1. swap if C < A
        d = c - a
        if not -GH <= d < GH:
            d = _sb(d, _GWC1)
        borrow = d < 0
        if borrow:
            a, c = c, a
            u00, u01 = u01, u00
            u10, u11 = u11, u10
        # 2. shift / MSB extraction
        bits_a = abs(a).bit_length()
        bits_c = abs(c).bit_length()
        rho = bits_c - bits_a
        bits_from_c = bits_c - _EXTRACT_W_PARAM
        if bits_from_c < 0:
            bits_from_c = 0
        if rho >= _THRESHOLD_PARAM:
            large_diff = True
            extra_shift = (rho - _THRESHOLD_PARAM + 2) // 2
            bits_from_a = bits_from_c - 2 * extra_shift
            bits_from_b = bits_from_c - extra_shift
        else:
            large_diff = False
            extra_shift = 0
            bits_from_a = bits_from_b = bits_from_c
        # 3. extract MSB
        pa = _xu64(a, bits_from_a)
        pb = _xi64(b, bits_from_b)
        pc = _xu64(c, bits_from_c)
        # 5. partial xgcd on the MSBs
        m00, m01, m10, m11 = _partial_gram_msb(pa, pb, pc, not large_diff)
        # 6. apply the transform
        if m01 == 0 and m10 == 0 and m00 == 1 and m11 == 1:
            na = ((a + GH) & GM) - GH
            nb = ((b + GH) & GM) - GH
            nc = ((c + GH) & GM) - GH
            if not borrow and na == a and nb == b and nc == c:
                break  # fixed point: every remaining iteration is the identity
            a = na
            b = nb
            c = nc
            continue
        if -32768 < m00 < 32768 and -32768 < m01 < 32768 and -32768 < m10 < 32768 and -32768 < m11 < 32768:
            c_a0 = m00 * m00
            c_a1 = 2 * m00 * m10
            c_a2 = m10 * m10
            c_b0 = m00 * m01
            c_b1 = m00 * m11 + m01 * m10
            c_b2 = m10 * m11
            c_c0 = m01 * m01
            c_c1 = 2 * m01 * m11
            c_c2 = m11 * m11
        else:
            c_a0 = _s32(m00 * m00)
            c_a1 = _s32(2 * m00 * m10)
            c_a2 = _s32(m10 * m10)
            c_b0 = _s32(m00 * m01)
            c_b1 = _s32(m00 * m11 + m01 * m10)
            c_b2 = _s32(m10 * m11)
            c_c0 = _s32(m01 * m01)
            c_c1 = _s32(2 * m01 * m11)
            c_c2 = _s32(m11 * m11)
        e1 = extra_shift & _LG_EM1
        e2 = (2 * extra_shift) & _LG_EM2
        na = ((a * c_a0 + b * c_a1 + c * c_a2 + GH) & GM) - GH
        nb = ((((a << e1) * c_b0) + b * c_b1 + c * c_b2 + GH) & GM) - GH
        nc = ((((a << e2) * c_c0) + ((b << e1) * c_c1) + c * c_c2 + GH) & GM) - GH
        a = na
        b = nb
        c = nc
        n00 = ((u00 * m00 + u01 * m10 + FH) & FM) - FH
        n10 = ((u10 * m00 + u11 * m10 + FH) & FM) - FH
        n01 = ((((u00 << e1) * m01) + u01 * m11 + FH) & FM) - FH
        n11 = ((((u10 << e1) * m01) + u11 * m11 + FH) & FM) - FH
        u00 = n00
        u01 = n01
        u10 = n10
        u11 = n11
    return a, b, c, u00, u01, u10, u11


def quat_lll_gram_lehmer(g, outer_iters):
    """Lagrange-Gauss reduce the form g.  Returns (g_reduced, U) with U the 2x2 unimodular
    transform (column convention), entries of bound FP_U_BITS; g.e is kept."""
    a, b, c, u00, u01, u10, u11 = _gram_lehmer(_vb(g.a, _GW), _vb(g.b, _GW), _vb(g.c, _GW), outer_iters)
    out = QuatLllGram2(Ibz(a, _GW), Ibz(b, _GW), Ibz(c, _GW), g.e)
    return out, [[Ibz(u00, _FU), Ibz(u01, _FU)], [Ibz(u10, _FU), Ibz(u11, _FU)]]


# ---------------------------------------------------------------------------------------------
# lehmer_xgcd.c -- dimension 2 over Z
# ---------------------------------------------------------------------------------------------

def _partial_xgcd_msb(a, b, sqrta, swap):
    """a, b, sqrta: uint64.  Returns the int32 transform (u00, u01, u10, u11)."""
    u00 = 1
    u01 = 0
    u10 = 0
    u11 = 1
    for _ in range(DIM2_THRESHOLD + 1):
        # 1. either is zero
        if a == 0 or b == 0:
            break
        # 2. conditional swap
        if a < b:
            if not swap:
                break
            a, b = b, a
            u00, u10 = u10, u00
            u01, u11 = u11, u01
        # 3. global stopping condition
        if b < sqrta:
            break
        # 4. local stopping condition (lz > DIM2_THRESHOLD)
        la = a.bit_length()
        lb = b.bit_length()
        if la < 64 - DIM2_THRESHOLD or lb < 64 - DIM2_THRESHOLD:
            break
        # 5. shift calculation
        k = la - lb
        if ((b << k) & _M64) > a:
            k = (k - 1) & _M32
        # 6. update remainder and matrix
        a = (a - (b << k)) & _M64
        u00 = _s32(u00 - (u10 << k))
        u01 = _s32(u01 - (u11 << k))
    return u00, u01, u10, u11


def _lg_window_u64(v, off):
    if off >= 0:
        return _xu64(v, off)
    return (_xu64(v, 0) << -off) & _M64


def _lg_window_i64(v, off):
    if off >= 0:
        return _xi64(v, off)
    return _s64(_xi64(v, 0) << -off)


def _partial_xgcd_lehmer(A, B, C, D, outer_iters, det_bits):
    """In/out values of bound DIM2_VAL_BITS(det_bits)."""
    vb = det_bits + 1
    VC = (vb + 63) & ~63
    DC = (min(vb + 1, _MAX) + 63) & ~63
    em = _effmask(max(vb - DIM2_THRESHOLD, 0))

    det = _sb(A * D, vb)
    ba = abs(det).bit_length()
    shift_2k = (ba - DIM2_THRESHOLD) & ~1
    shift_k = shift_2k // 2
    a_trunc = _lg_window_u64(det, shift_2k) & _M32
    sqrta_trunc = _isqrt(a_trunc)

    for _ in range(outer_iters):
        # 1. swap if A < B
        borrow = _sb(A - B, DC) < 0
        if borrow:
            A, B = B, A
            C, D = D, C
        # 2. shift / MSB extraction
        bits_a = abs(A).bit_length()
        bits_b = abs(B).bit_length()
        rho = bits_a - bits_b + 1
        bits_from_a = bits_a - DIM2_W
        if rho >= DIM2_THRESHOLD:
            large_diff = True
            bits_from_b = bits_b - (DIM2_W - DIM2_THRESHOLD + 1)
            extra_shift = rho - DIM2_THRESHOLD
        else:
            large_diff = False
            bits_from_b = bits_from_a
            extra_shift = 0
        # 3. extract MSB
        pa = _lg_window_u64(A, bits_from_a)
        pb = _lg_window_u64(B, bits_from_b)
        # 4. approximation of sqrt(a) >> bits_from_b
        diff_sh = bits_from_b - shift_k
        if diff_sh <= -48:
            psqrta = _M64
        elif diff_sh > 0:
            psqrta = sqrta_trunc >> (16 if diff_sh > 16 else diff_sh)
        else:
            psqrta = sqrta_trunc << -diff_sh
        # 5. partial xgcd on the MSBs
        m00, m01, m10, m11 = _partial_xgcd_msb(pa, pb, psqrta, not large_diff)
        # 6. apply the transform
        e = extra_shift & em
        nA = _sb(A * m00 + (B << e) * m01, vb)
        nB = _sb(B * m11 + A * m10, vb)
        nC = _sb(C * m00 + (D << e) * m01, vb)
        nD = _sb(D * m11 + C * m10, vb)
        # 7. back to normal form A >= 0, B >= 0
        if nA < 0:
            nA = _sb(-nA, VC)
            nC = _sb(-nC, VC)
        if nB < 0:
            nB = _sb(-nB, VC)
            nD = _sb(-nD, VC)
        if not borrow and nA == A and nB == B and nC == C and nD == D:
            break  # fixed point
        A = nA
        B = nB
        C = nC
        D = nD
    return A, B, C, D


def _sizered_msb(a, b, c, d):
    """a, b: uint64, c, d: int64.  Returns the int32 mu with v2 + mu*v1 size-reduced."""
    v1 = 63 - (b | 1).bit_length()
    d1 = d | 1
    cl = 63 - (d1.bit_length() if d1 >= 0 else (~d1).bit_length())
    sh = (v1 if v1 < cl else cl) & 63
    b_shifted = _s64(b << sh)
    d_shifted = _s64(d << sh)
    num = _s64((((_s64(a) * b_shifted) >> 64) >> 1) + (((c * d_shifted) >> 64) >> 1))
    denom = _s64((((_s64(b) * b_shifted) >> 64) >> 1) + (((d * d_shifted) >> 64) >> 1))
    num_abs = -num if num < 0 else num
    x = (2 * num_abs + denom) & _M64
    y = (2 * denom) & _M64
    k_abs = x // y if y else _M64
    k = _s64(-k_abs if num < 0 else k_abs)
    return _s32(-_s32(k))


def _sizered_lehmer(A, B, C, D, outer_iters, det_bits):
    vb = det_bits + 1
    VC = (vb + 63) & ~63
    em = _effmask(max(vb - DIM2_THRESHOLD, 0))
    for _ in range(outer_iters):
        # 1. shifts
        bits_b = abs(B).bit_length()
        bits_d = abs(D).bit_length()
        bits_v1 = bits_b if bits_b > bits_d else bits_d
        bits_a = abs(A).bit_length()
        bits_c = abs(C).bit_length()
        bits_v2 = bits_a if bits_a > bits_c else bits_c
        bits_max = bits_v1 if bits_v1 > bits_v2 else bits_v2
        rho = bits_max - bits_v1 + 1
        bits_from_v2 = bits_max - DIM2_W
        if rho >= DIM2_THRESHOLD:
            bits_from_v1 = bits_v1 - (DIM2_W - DIM2_THRESHOLD + 1)
            extra_shift = rho - DIM2_THRESHOLD
        else:
            bits_from_v1 = bits_from_v2
            extra_shift = 0
        # 2. MSBs
        pa = _lg_window_u64(A, bits_from_v2)
        pb = _lg_window_u64(B, bits_from_v1)
        pc = _lg_window_i64(C, bits_from_v2)
        pd = _lg_window_i64(D, bits_from_v1)
        # 3. partial size reduction
        mu = _sizered_msb(pa, pb, pc, pd)
        # 4. apply
        e = extra_shift & em
        nA = _sb(A + (B << e) * mu, vb)
        nC = _sb(C + (D << e) * mu, vb)
        nB = B
        nD = D
        # 5. normalise
        if nA < 0:
            nA = _sb(-nA, VC)
            nC = _sb(-nC, VC)
        if nB < 0:
            nB = _sb(-nB, VC)
            nD = _sb(-nD, VC)
        if nA == A and nB == B and nC == C and nD == D:
            break  # fixed point
        A = nA
        B = nB
        C = nC
        D = nD
    return A, B, C, D


def quat_lll_dim2_short_basis(basis, det_bits):
    """Lagrange-Gauss reduce a 2x2 basis in HNF form [[A/g, 0], [B, g]] (det <= 2^det_bits).
    Returns the reduced 2x2 matrix; every entry has bound det_bits + 1."""
    outer_iters = _dim2_outer_its(det_bits)
    vb = det_bits + 1
    m00 = _vb(basis[0][0], vb)
    m01 = _vb(basis[0][1], vb)
    m10 = _vb(basis[1][0], vb)
    m11 = _vb(basis[1][1], vb)

    m00, m01, m10, m11 = _partial_xgcd_lehmer(m00, m01, m10, m11, outer_iters, det_bits)
    if _TRACE is not None:
        _TRACE("pxl", [m00, m01, m10, m11])
    m00, m01, m10, m11 = _sizered_lehmer(m00, m01, m10, m11, outer_iters, det_bits)
    if _TRACE is not None:
        _TRACE("sr1", [m00, m01, m10, m11])
    m01, m00, m11, m10 = _sizered_lehmer(m01, m00, m11, m10, 1, det_bits)
    if _TRACE is not None:
        _TRACE("sr2", [m00, m01, m10, m11])

    # 3. swap based on norm
    bits_a = abs(m00).bit_length()
    bits_b = abs(m01).bit_length()
    bits_c = abs(m10).bit_length()
    bits_d = abs(m11).bit_length()
    bits_max = max(bits_a, bits_b, bits_c, bits_d)
    bits_from_vecs = bits_max - DIM2_W if bits_max >= DIM2_W else 0
    up = DIM2_W - 1 - bits_max
    if up < 0:
        up = 0
    pa = _s64(_xi64(m00, bits_from_vecs) << up)
    pb = _s64(_xi64(m01, bits_from_vecs) << up)
    pc = _s64(_xi64(m10, bits_from_vecs) << up)
    pd = _s64(_xi64(m11, bits_from_vecs) << up)
    norm_v1 = (((pa * pa) >> 64) + ((pc * pc) >> 64)) & _M64
    norm_v2 = (((pb * pb) >> 64) + ((pd * pd) >> 64)) & _M64
    if norm_v1 > norm_v2:
        m00, m01 = m01, m00
        m10, m11 = m11, m10
    return [[Ibz(m00, vb), Ibz(m01, vb)], [Ibz(m10, vb), Ibz(m11, vb)]]


def quat_lll_dim2_sumofsquares(p, r):
    """Given a prime p and r with r^2 = -1 mod p, returns (x, y) with x^2 + y^2 = p."""
    det_bits = p.b if p.b > r.b else r.b
    outer_iters = _dim2_outer_its(det_bits)
    vb = det_bits + 1
    VC = (vb + 63) & ~63
    A, B, C, D = _partial_xgcd_lehmer(_vb(p, vb), _vb(r, vb), 0, 1, outer_iters, det_bits)
    if B < 0:
        B = _sb(-B, VC)
    if D < 0:
        D = _sb(-D, VC)
    return Ibz(B, vb), Ibz(D, vb)


# ---------------------------------------------------------------------------------------------
# gaussian_xgcd.c -- dimension 2 over Z[i]
# ---------------------------------------------------------------------------------------------

_LGI_STOP = DIM2I_THRESHOLD + (64 - DIM2I_UP_SHIFT - DIM2I_W)


def _ceil_log2_diff_u64(a, b):
    d = (a | 1).bit_length() - (b | 1).bit_length()
    if d < 0:
        a = (a << -d) & _M64
    else:
        b = (b << d) & _M64
    return d + (((b - a) & _M64) >> 63)


def _round_ratio_62bit(A, B):
    m = -A if A < 0 else A
    t1 = B >> 1
    r = (1 if m > t1 else 0) + (1 if m > ((B + t1) & _M64) else 0)
    return -r if A < 0 else r


def _lg_gaussian_inner(ar, ai, br, bi, cr, ci, dr, di, swap, bf1, bf2):
    """a, b, c, d: complex int64 (v1 = (a, c), v2 = (b, d)).  Returns the complex int32
    transform as (u00r, u00i, u01r, u01i, u10r, u10i, u11r, u11i)."""
    u00r = 1
    u00i = 0
    u01r = 0
    u01i = 0
    u10r = 0
    u10i = 0
    u11r = 1
    u11i = 0
    for _ in range(DIM2I_INNER_ITS):
        # 1. local stopping condition
        clz_a = 64 - (abs(ar) | abs(ai) | 1).bit_length()
        clz_b = 64 - (abs(br) | abs(bi) | 1).bit_length()
        clz_c = 64 - (abs(cr) | abs(ci) | 1).bit_length()
        clz_d = 64 - (abs(dr) | abs(di) | 1).bit_length()
        bs1 = (clz_a if clz_a < clz_c else clz_c) - DIM2I_UP_SHIFT
        if bs1 < 0:
            bs1 = 0
        bs2 = (clz_b if clz_b < clz_d else clz_d) - DIM2I_UP_SHIFT
        if bs2 < 0:
            bs2 = 0
        if (bs1 > _LGI_STOP and bf1 > 0) or (bs2 > _LGI_STOP and bf2 > 0):
            break
        # 2. base shift for accuracy
        abr = _s64(ar << bs1)
        abi = _s64(ai << bs1)
        bbr = _s64(br << bs2)
        bbi = _s64(bi << bs2)
        cbr = _s64(cr << bs1)
        cbi = _s64(ci << bs1)
        dbr = _s64(dr << bs2)
        dbi = _s64(di << bs2)
        na = (((abr * abr) >> 64) + ((abi * abi) >> 64) + ((cbr * cbr) >> 64) + ((cbi * cbi) >> 64)) & _M64
        nb = (((bbr * bbr) >> 64) + ((bbi * bbi) >> 64) + ((dbr * dbr) >> 64) + ((dbi * dbi) >> 64)) & _M64
        # 3. conditional swap based on norms
        rel = bs2 - bs1
        x1 = na
        x2 = nb
        if rel < 0:
            x1 = (na >> (-2 * rel)) if -2 * rel < 64 else 0
        elif rel > 0:
            x2 = (nb >> (2 * rel)) if 2 * rel < 64 else 0
        if ((x1 - x2) & _M64) >> 63:
            if not swap:
                break
            na, nb = nb, na
            ar, br = br, ar
            ai, bi = bi, ai
            cr, dr = dr, cr
            ci, di = di, ci
            u00r, u10r = u10r, u00r
            u00i, u10i = u10i, u00i
            u01r, u11r = u11r, u01r
            u01i, u11i = u11i, u01i
            abr, bbr = bbr, abr
            abi, bbi = bbi, abi
            cbr, dbr = dbr, cbr
            cbi, dbi = dbi, cbi
            bs1, bs2 = bs2, bs1
            bf1, bf2 = bf2, bf1
            rel = -rel
        # 4. X + iY = <v1, v2> up to scaling
        X = _s64(((abr * bbr) >> 64) + ((abi * bbi) >> 64) + ((cbr * dbr) >> 64) + ((cbi * dbi) >> 64))
        Y = _s64(((abi * bbr) >> 64) - ((abr * bbi) >> 64) + ((cbi * dbr) >> 64) - ((cbr * dbi) >> 64))
        xa = -X if X < 0 else X
        ya = -Y if Y < 0 else Y
        # 5. normalise
        s = _ceil_log2_diff_u64(xa if xa > ya else ya, nb) - 1
        k = rel + s
        if k < 0:
            k = 0
        shift_diff = rel - k
        if shift_diff >= 0:
            X_adj = _s64(X << shift_diff)
            Y_adj = _s64(Y << shift_diff)
            nb_adj = nb
        else:
            X_adj = X
            Y_adj = Y
            nb_adj = (nb << -shift_diff) & _M64
        # 6. rounding
        xr = _round_ratio_62bit(X_adj, nb_adj)
        yr = _round_ratio_62bit(Y_adj, nb_adj)
        # 7. global stopping condition (q = 0)
        if xr == 0 and yr == 0:
            break
        # 8. update remainder and matrix
        k64 = k & 63
        k32 = k & 31
        bsr = br << k64
        bsi = bi << k64
        dsr = dr << k64
        dsi = di << k64
        ar = _s64(ar - (xr * bsr - yr * bsi))
        ai = _s64(ai - (xr * bsi + yr * bsr))
        cr = _s64(cr - (xr * dsr - yr * dsi))
        ci = _s64(ci - (xr * dsi + yr * dsr))
        tr = u10r << k32
        ti = u10i << k32
        u00r = _s32(u00r - (xr * tr - yr * ti))
        u00i = _s32(u00i - (xr * ti + yr * tr))
        tr = u11r << k32
        ti = u11i << k32
        u01r = _s32(u01r - (xr * tr - yr * ti))
        u01i = _s32(u01i - (xr * ti + yr * tr))
    return u00r, u00i, u01r, u01i, u10r, u10i, u11r, u11i


def _orient_canonical(key, others, C):
    """key and others: [re, im] lists (modified in place), all of a bound with container C."""
    neg_re = key[0] < 0
    neg_im = key[1] < 0
    if neg_re != neg_im:
        for t in (key,) + others:
            re = t[1]
            t[1] = t[0]
            t[0] = _sb(-re, C)
    if key[0] < 0 or key[1] < 0:
        for t in (key,) + others:
            t[0] = _sb(-t[0], C)
            t[1] = _sb(-t[1], C)


def _lehmer_gaussian(AA, BB, CC, DD, EE, FF, outer_iters, in_bits):
    """AA..FF: [re, im] lists of values of bound DIM2_VAL_BITS(in_bits); modified in place and
    returned in the final order (AA, BB, CC, DD, EE, FF)."""
    vb = in_bits + 1
    wb = vb + 32
    em = _effmask(max(vb - DIM2I_THRESHOLD, 0))
    H = 1 << (vb - 1)
    M = (1 << vb) - 1
    pairs = ((AA, BB), (CC, DD), (EE, FF))
    for _ in range(outer_iters):
        # 1. rough swap based on bit size
        bits_a = max(abs(AA[0]).bit_length(), abs(AA[1]).bit_length())
        bits_b = max(abs(BB[0]).bit_length(), abs(BB[1]).bit_length())
        bits_c = max(abs(CC[0]).bit_length(), abs(CC[1]).bit_length())
        bits_d = max(abs(DD[0]).bit_length(), abs(DD[1]).bit_length())
        bits_v1 = bits_a if bits_a > bits_c else bits_c
        bits_v2 = bits_b if bits_b > bits_d else bits_d
        swapped = bits_v1 < bits_v2
        if swapped:
            for x, y in pairs:
                x[0], y[0] = y[0], x[0]
                x[1], y[1] = y[1], x[1]
            bits_v1, bits_v2 = bits_v2, bits_v1
        # 2. MSB window
        rho = bits_v1 - bits_v2 + 1
        bits_from_v1 = bits_v1 - DIM2I_W if bits_v1 >= DIM2I_W else 0
        if rho >= DIM2I_THRESHOLD:
            large_diff = True
            bits_from_v2 = bits_v2 - (DIM2I_W - DIM2I_THRESHOLD + 1)
            if bits_from_v2 < 0:
                bits_from_v2 = 0
            extra_shift = rho - DIM2I_THRESHOLD
        else:
            large_diff = False
            bits_from_v2 = bits_from_v1
            extra_shift = 0
        # 3. inner LG reduction
        m00r, m00i, m01r, m01i, m10r, m10i, m11r, m11i = _lg_gaussian_inner(
            _xi64(AA[0], bits_from_v1), _xi64(AA[1], bits_from_v1),
            _xi64(BB[0], bits_from_v2), _xi64(BB[1], bits_from_v2),
            _xi64(CC[0], bits_from_v1), _xi64(CC[1], bits_from_v1),
            _xi64(DD[0], bits_from_v2), _xi64(DD[1], bits_from_v2),
            not large_diff, bits_from_v1, bits_from_v2)
        # ct_complex_mul_si multiplies the imaginary part by the int32 negation of scalar.im
        n00i = _s32(-m00i)
        n01i = _s32(-m01i)
        n10i = _s32(-m10i)
        n11i = _s32(-m11i)
        e = extra_shift & em
        changed = swapped
        for x, y in pairs:
            xr = x[0]
            xi = x[1]
            yr = y[0]
            yi = y[1]
            sr = _sb(yr << e, wb)
            si = _sb(yi << e, wb)
            nxr = ((xr * m00r + xi * n00i + sr * m01r + si * n01i + H) & M) - H
            nxi = ((xr * m00i + xi * m00r + sr * m01i + si * m01r + H) & M) - H
            nyr = ((yr * m11r + yi * n11i + xr * m10r + xi * n10i + H) & M) - H
            nyi = ((yr * m11i + yi * m11r + xr * m10i + xi * m10r + H) & M) - H
            if nxr != xr or nxi != xi or nyr != yr or nyi != yi:
                changed = True
                x[0] = nxr
                x[1] = nxi
                y[0] = nyr
                y[1] = nyi
        if not changed:
            break  # fixed point
    # unconditional swap
    for x, y in pairs:
        x[0], y[0] = y[0], x[0]
        x[1], y[1] = y[1], x[1]
    C = (vb + 63) & ~63
    _orient_canonical(AA, (CC, EE), C)
    _orient_canonical(BB, (DD, FF), C)


def _ct_zi_hermitian(v1, v2, w1, w2, p, hbits):
    """Exact Z[i]-Hermitian inner product conj(v1)*w1 + p*conj(v2)*w2 on (re, im) Ibz pairs."""
    sb = ibz_set_bound
    t1 = sb(ibz_mul(v2[0], w2[0]), hbits)
    t2 = sb(ibz_mul(v2[1], w2[1]), hbits)
    t3 = ibz_add_and_set_bound(t1, t2, hbits)
    acc = sb(ibz_mul(t3, p), hbits)
    t1 = sb(ibz_mul(v1[0], w1[0]), hbits)
    t2 = sb(ibz_mul(v1[1], w1[1]), hbits)
    t3 = ibz_add_and_set_bound(t1, t2, hbits)
    hre = ibz_add_and_set_bound(t3, acc, hbits)

    t1 = sb(ibz_mul(v2[0], w2[1]), hbits)
    t2 = sb(ibz_mul(v2[1], w2[0]), hbits)
    t3 = sb(ibz_sub(t1, t2), hbits)
    acc = sb(ibz_mul(t3, p), hbits)
    t1 = sb(ibz_mul(v1[0], w1[1]), hbits)
    t2 = sb(ibz_mul(v1[1], w1[0]), hbits)
    t3 = sb(ibz_sub(t1, t2), hbits)
    him = ibz_add_and_set_bound(t3, acc, hbits)
    return hre, him


class _Lattice:
    """Result lattice (same fields as quat_lattice_t)."""
    __slots__ = ("denom", "basis")

    def __init__(self, denom, basis):
        self.denom = denom
        self.basis = basis


_SQRT_P = int(QUAT_SQRT_P_HEX, 16) if isinstance(QUAT_SQRT_P_HEX, str) else QUAT_SQRT_P_HEX


def quat_lll_reduce_O0_ideal(hnf, alg, bound):
    """Reduced basis (columns v1, i*v1, v2, i*v2) of an O0-ideal given in inert HNF form."""
    s = _SQRT_P
    in_bits = bound if bound > QUAT_SQRT_P_BITS + 1 else QUAT_SQRT_P_BITS + 1
    wbits = in_bits + 1
    hbits = 2 * wbits + QUAT_P_BITS + 3
    hb = hnf.basis

    AA = [_vb(hb[0][0], wbits), _vb(hb[1][0], wbits)]
    EE = [_vb(hb[2][0], wbits), _vb(hb[3][0], wbits)]
    BB = [_vb(hb[0][2], wbits), _vb(hb[1][2], wbits)]
    FF = [_vb(hb[2][2], wbits), _vb(hb[3][2], wbits)]
    CC = [_sb(EE[0] * s, wbits), _sb(EE[1] * s, wbits)]
    DD = [_sb(FF[0] * s, wbits), _sb(FF[1] * s, wbits)]

    _lehmer_gaussian(AA, BB, CC, DD, EE, FF, _dim2i_outer_its(in_bits), in_bits)
    if _TRACE is not None:
        _TRACE("lg", AA + BB + CC + DD + EE + FF)

    def mk(z):
        return (Ibz(z[0], wbits), Ibz(z[1], wbits))

    hre, him = _ct_zi_hermitian(mk(AA), mk(EE), mk(BB), mk(FF), alg.p, hbits)
    H = [hre.v, him.v]
    if _TRACE is not None:
        _TRACE("herm", H)
    # H has bound hbits, BB/DD/FF bound wbits: the conditional negations wrap at each
    # operand's own container
    neg_re = H[0] < 0
    neg_im = H[1] < 0
    C = (wbits + 63) & ~63
    if neg_re != neg_im:
        HC = (hbits + 63) & ~63
        re = H[1]
        H[1] = H[0]
        H[0] = _sb(-re, HC)
        for t in (BB, DD, FF):
            re = t[1]
            t[1] = t[0]
            t[0] = _sb(-re, C)
    if H[0] < 0 or H[1] < 0:
        for t in (BB, DD, FF):
            t[0] = _sb(-t[0], C)
            t[1] = _sb(-t[1], C)

    basis = [[None] * 4 for _ in range(4)]
    for c, z1, z2 in ((0, AA, EE), (2, BB, FF)):
        basis[0][c] = Ibz(z1[0], wbits)
        basis[1][c] = Ibz(z1[1], wbits)
        basis[2][c] = Ibz(z2[0], wbits)
        basis[3][c] = Ibz(z2[1], wbits)
        basis[0][c + 1] = Ibz(_sb(-z1[1], C), wbits)
        basis[1][c + 1] = Ibz(z1[0], wbits)
        basis[2][c + 1] = Ibz(_sb(-z2[1], C), wbits)
        basis[3][c + 1] = Ibz(z2[0], wbits)
    return _Lattice(hnf.denom, basis)


# ---------------------------------------------------------------------------------------------
# lll_dim4.c -- part 1: LDL state (D: bound FP_E_BITS, L: scale 2^P, Ainv: bound FP_U_BITS)
# ---------------------------------------------------------------------------------------------

_P = FP_P_BITS
_FL = FP_L_BITS
_EB = FP_E_BITS
_FL_H = 1 << (_FL - 1)
_FL_M = (1 << _FL) - 1
_EB_H = 1 << (_EB - 1)
_EB_M = (1 << _EB) - 1
_P_H = 1 << (_P - 1)
_P_M = (1 << _P) - 1
_RW_H = 1 << (_P + 3)  # ibz_ct_fp_recip works at P + 4 bits
_RW_M = (1 << (_P + 4)) - 1
assert _EB < 2 * _P and _P > 64
_EM_FL = _effmask(_FL)
_EM_EB = _effmask(_EB)


def _fp_size_reduce_from(L, A, k):
    P = _P
    FH = _FL_H
    FM = _FL_M
    UH = _FU_H
    UM = _FU_M
    for r in range(k, 4):
        Lr = L[r]
        for j in range(r - 1, -1, -1):
            x = Lr[j]
            if not -FH <= x < FH:
                x = ((x + FH) & FM) - FH  # ibz_set_bound_ct to FP_L_BITS (wider after the init)
                Lr[j] = x
            # q = round(x / 2^P), ties towards +infinity, bound FP_HEAD
            q = ((((x >> P) + ((x >> (P - 1)) & 1)) + UH) & UM) - UH
            Lj = L[j]
            for m in range(j):
                v = Lj[m]
                if not -_P_H <= v < _P_H:
                    v = ((v + _P_H) & _P_M) - _P_H  # ibz_set_bound_ct(&L[j][m], FP_P_BITS)
                    Lj[m] = v
                if q:
                    Lr[m] = ((Lr[m] - v * q + FH) & FM) - FH
            if q:
                Lr[j] = ((x - (q << P) + FH) & FM) - FH
                for i in range(4):
                    Ai = A[i]
                    Ai[j] = ((Ai[j] + Ai[r] * q + UH) & UM) - UH


def _fp_ldl_init_dual(twoN, B, C, Dq, E, p):
    """twoN, B, C, Dq, E, p: Ibz of bound QUAT_HNF_BITS.  Returns the state (D, L, Ainv)."""
    P = _P
    L = [[0] * 4 for _ in range(4)]
    for i in range(4):
        L[i][i] = 1 << P
    d01 = _sb((twoN.v * twoN.v) >> FP_D_SHIFT, _EB)
    d23 = _sb(p.v >> FP_D_SHIFT, _EB)
    D = [d01, d01, d23, d23]

    R, s2N = ibz_ct_fp_recip(twoN, P, FP_NR_ROUNDS)
    r = R.v
    CE = (_EB + 63) & ~63
    if s2N > 0:
        sh = s2N & _effmask(twoN.b)

        def neg_ratio(X):
            return _sb(-_sb((X.v * r) >> sh, _EB), CE)
    else:
        def neg_ratio(X):
            return _sb(-_sb(X.v * r, _EB), CE)
    L[2][0] = neg_ratio(E)
    L[2][1] = neg_ratio(Dq)
    L[3][0] = neg_ratio(C)
    L[3][1] = neg_ratio(B)

    A = [[1 if i == j else 0 for j in range(4)] for i in range(4)]
    _fp_size_reduce_from(L, A, 0)
    return D, L, A


def _fp_update_block(D, L, A, k, u00, u01, u10, u11):
    """Apply the 2x2 unimodular U (bound BLOCK_U_BITS) to block (k, k+1) of the LDL state."""
    P = _P
    FH = _FL_H
    FM = _FL_M
    EH = _EB_H
    EM = _EB_M
    UH = _FU_H
    UM = _FU_M
    kp1 = k + 1
    Lk = L[k]
    Lk1 = L[kp1]
    mu_old = Lk1[k]

    det = _sb(u00 * u11 - u01 * u10, 32)
    negate_det = det < 0

    # STEP 1: local 2x2 Gram in the orthogonalised space
    eta0 = _sb((u00 << P) + mu_old * u10, P + 2)
    eta1 = (((u01 << P) + mu_old * u11 + FH) & FM) - FH
    eta0_sq = _sb((eta0 * eta0) >> P, P + 2)
    Dk = D[k]
    Dk1 = D[kp1]
    g00 = ((((eta0_sq * Dk) >> P) + Dk1 * u10 * u10 + EH) & EM) - EH
    eta0_eta1 = ((((eta0 * eta1) >> P) + EH) & EM) - EH
    g01 = ((((eta0_eta1 * Dk) >> P) + Dk1 * u10 * u11 + EH) & EM) - EH

    # STEP 2: diagonal norms and the block coefficient
    if g00 > 0:
        # ibz_ct_fp_recip(g00, P, FP_NR_ROUNDS) on plain ints (g00 > 0, bound FP_E_BITS: every
        # shift amount is within its public bound and no intermediate leaves P + 4 bits)
        s = g00.bit_length()
        Dn = (g00 << (P - s)) if s <= P else (g00 >> (s - P))
        w = (0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF // (Dn >> (P - 64))) << (P - 63)
        two_scaled = 1 << (P + 1)
        for _ in range(FP_NR_ROUNDS):
            w = (((w * (two_scaled - ((Dn * w) >> P))) >> P) + _RW_H & _RW_M) - _RW_H
    else:
        W, s = ibz_ct_fp_recip(Ibz(g00, _EB), P, FP_NR_ROUNDS)
        w = W.v
    new_mu = ((((g01 * w) >> (s & _EM_FL)) + FH) & FM) - FH
    temp_inv = ((((Dk1 * w) >> (s & _EM_EB)) + EH) & EM) - EH
    D[kp1] = ((((temp_inv * Dk) >> P) + EH) & EM) - EH
    D[k] = g00
    Lk1[k] = new_mu

    # STEP 3: left-tail projections (j < k)
    for j in range(k):
        x = Lk[j]
        y = Lk1[j]
        Lk[j] = ((x * u00 + y * u10 + FH) & FM) - FH
        Lk1[j] = ((x * u01 + y * u11 + FH) & FM) - FH

    # STEP 4: right-tail projections (i > k+1), with the old mu
    for i in range(kp1 + 1, 4):
        Li = L[i]
        old_Lik = Li[k]
        old_Likp1 = Li[kp1]
        M_ikp1 = ((((mu_old * old_Likp1) >> P) + FH) & FM) - FH
        eta0_L = ((old_Likp1 * u00 + M_ikp1 * u10 + FH) & FM) - FH
        eta1_L = ((old_Likp1 * u01 + M_ikp1 * u11 + FH) & FM) - FH
        new_Likp1 = ((eta0_L - old_Lik * u10 + FH) & FM) - FH
        T_0 = ((old_Lik * u11 - eta1_L + FH) & FM) - FH
        if negate_det:
            new_Likp1 = ((FH - new_Likp1) & FM) - FH
            T_0 = ((FH - T_0) & FM) - FH
        hm = ((((new_mu * new_Likp1) >> P) + FH) & FM) - FH
        Li[k] = ((T_0 + hm + FH) & FM) - FH
        Li[kp1] = new_Likp1

    # Ainv column update
    for Ar in A:
        x = Ar[k]
        y = Ar[kp1]
        newk = ((u11 * x - u01 * y + UH) & UM) - UH
        newkp1 = ((u00 * y - u10 * x + UH) & UM) - UH
        if negate_det:
            newk = ((UH - newk) & UM) - UH
            newkp1 = ((UH - newkp1) & UM) - UH
        Ar[k] = newk
        Ar[kp1] = newkp1


# ---------------------------------------------------------------------------------------------
# lll_dim4.c -- part 2: the LLL driver
# ---------------------------------------------------------------------------------------------

def _ct_reduce_block(D, L, A, k, round):
    kp1 = k + 1
    a, b, c, e = _materialise(D[k], _EB, D[kp1], L[kp1][k], _P)
    ra, rb, rc, u00, u01, u10, u11 = _gram_lehmer(a, b, c, lg_outer_its_for_round(round))
    if _TRACE is not None:
        _TRACE("gram", [a, b, c, e, ra, rb, rc, u00, u01, u10, u11])
    _fp_update_block(D, L, A, k, u00, u01, u10, u11)
    _fp_size_reduce_from(L, A, k)
    if _TRACE is not None:
        _TRACE("blk", D + [x for row in L for x in row] + [x for row in A for x in row])


def _ct_lll_tour4(D, L, A):
    for t in range(CT_LLL_TOURS):
        _ct_reduce_block(D, L, A, 1, 3 * t)
        _ct_reduce_block(D, L, A, 0, 3 * t + 1)
        _ct_reduce_block(D, L, A, 2, 3 * t + 2)


# ---------------------------------------------------------------------------------------------
# lll_dim4.c -- part 3: Minkowski reduction
# ---------------------------------------------------------------------------------------------

_NB = QUAT_GRAM_BITS  # MK_NORM_BITS = MK_KEY_BITS
_NB_H = 1 << (_NB - 1)
_NB_M = (1 << _NB) - 1
_MK_T0_BITS = FP_L_BITS - FP_P_BITS + 16
_ATB = QUAT_AINV_BITS  # MK_ATOTAL_BITS
_MK_N_REAL = 27
_MK_N_TOTAL = 32

_MK_T_SUB = (
    (0, 0, 1), (0, 1, -1), (0, 1, 0), (0, 1, 1), (1, -1, -1), (1, -1, 0), (1, -1, 1),
    (1, 0, -1), (1, 0, 0), (1, 0, 1), (1, 1, -1), (1, 1, 0), (1, 1, 1),
)

# the fixed compare-exchange schedule of bitonic_sort32: (i, l, ascending)
_BITONIC = []
_k = 2
while _k <= _MK_N_TOTAL:
    _j = _k >> 1
    while _j > 0:
        for _i in range(_MK_N_TOTAL):
            _l = _i ^ _j
            if _l > _i:
                _BITONIC.append((_i, _l, (_i & _k) == 0))
        _j >>= 1
    _k <<= 1
_BITONIC = tuple(_BITONIC)


def _ct_mk_build_gram(D, L):
    """Lower triangle of G[i][j] = sum_k D_k L[i][k] L[j][k] (bound MK_NORM_BITS)."""
    P = _P
    H = _NB_H
    M = _NB_M
    DL = [[0] * 4 for _ in range(4)]
    for i in range(4):
        for k in range(i):
            DL[k][i] = ((((D[k] * L[i][k]) >> P) + H) & M) - H
        DL[i][i] = D[i]
    G = [[0] * 4 for _ in range(4)]
    for i in range(4):
        for j in range(i + 1):
            acc = DL[j][i]
            for k in range(j):
                p = ((((DL[k][i] * L[j][k]) >> P) + H) & M) - H
                acc = ((acc + p + H) & M) - H
            G[i][j] = acc
    return G


def _ct_mk_eval_norm(G, t):
    t0, t1, t2, t3 = t
    G1 = G[1]
    G2 = G[2]
    G3 = G[3]
    total = (G[0][0] * (t0 * t0)
             + G1[0] * (2 * t1 * t0) + G1[1] * (t1 * t1)
             + G2[0] * (2 * t2 * t0) + G2[1] * (2 * t2 * t1) + G2[2] * (t2 * t2)
             + G3[0] * (2 * t3 * t0) + G3[1] * (2 * t3 * t1) + G3[2] * (2 * t3 * t2) + G3[3] * (t3 * t3))
    return ((total + _NB_H) & _NB_M) - _NB_H


def _ct_mk_eval_inner(G, t, u):
    total = 0
    for i in range(4):
        Gi = G[i]
        for j in range(i):
            total += Gi[j] * (t[i] * u[j] + t[j] * u[i])
        total += Gi[i] * (t[i] * u[i])
    return ((total + _NB_H) & _NB_M) - _NB_H


def _ct_mk_t0_floor(L, t123):
    shift = _sb(L[1][0] * t123[0] + L[2][0] * t123[1] + L[3][0] * t123[2], _FL)
    neg_shift = _sb(-shift, _FL)
    t0f = _sb(neg_shift >> (_P & _EM_FL), _MK_T0_BITS)
    return _s32(t0f)


def _select_basis(sorted_t):
    T = [[0, 0, 0, 0] for _ in range(4)]
    slot_count = 0
    for idx in range(_MK_N_TOTAL):
        v0, v1, v2, v3 = sorted_t[idx]
        if slot_count == 0:
            accept = 1
        elif slot_count == 1:
            a0, a1, a2, a3 = T[0]
            accept = 1 if (a0 * v1 - a1 * v0) | (a0 * v2 - a2 * v0) | (a0 * v3 - a3 * v0) | (
                a1 * v2 - a2 * v1) | (a1 * v3 - a3 * v1) | (a2 * v3 - a3 * v2) else 0
        elif slot_count < 4:
            a0, a1, a2, a3 = T[0]
            b0, b1, b2, b3 = T[1]
            M01 = a0 * b1 - a1 * b0
            M02 = a0 * b2 - a2 * b0
            M03 = a0 * b3 - a3 * b0
            M12 = a1 * b2 - a2 * b1
            M13 = a1 * b3 - a3 * b1
            M23 = a2 * b3 - a3 * b2
            if slot_count == 2:
                accept = 1 if (v0 * M12 - v1 * M02 + v2 * M01) | (v0 * M13 - v1 * M03 + v3 * M01) | (
                    v0 * M23 - v2 * M03 + v3 * M02) | (v1 * M23 - v2 * M13 + v3 * M12) else 0
            else:
                c0, c1, c2, c3 = T[2]
                C012 = c0 * M12 - c1 * M02 + c2 * M01
                C013 = c0 * M13 - c1 * M03 + c3 * M01
                C023 = c0 * M23 - c2 * M03 + c3 * M02
                C123 = c1 * M23 - c2 * M13 + c3 * M12
                accept = 1 if (v3 * C012 - v2 * C013 + v1 * C023 - v0 * C123) else 0
        else:
            break
        if accept:
            T[slot_count] = [v0, v1, v2, v3]
            slot_count += 1
    return T


def _ct_mk_invert_transpose_int(U):
    m01 = U[0][0] * U[1][1] - U[0][1] * U[1][0]
    m02 = U[0][0] * U[1][2] - U[0][2] * U[1][0]
    m03 = U[0][0] * U[1][3] - U[0][3] * U[1][0]
    m12 = U[0][1] * U[1][2] - U[0][2] * U[1][1]
    m13 = U[0][1] * U[1][3] - U[0][3] * U[1][1]
    m23 = U[0][2] * U[1][3] - U[0][3] * U[1][2]

    n01 = U[2][0] * U[3][1] - U[2][1] * U[3][0]
    n02 = U[2][0] * U[3][2] - U[2][2] * U[3][0]
    n03 = U[2][0] * U[3][3] - U[2][3] * U[3][0]
    n12 = U[2][1] * U[3][2] - U[2][2] * U[3][1]
    n13 = U[2][1] * U[3][3] - U[2][3] * U[3][1]
    n23 = U[2][2] * U[3][3] - U[2][3] * U[3][2]

    C = [
        [(U[1][1] * n23 - U[1][2] * n13 + U[1][3] * n12),
         -(U[1][0] * n23 - U[1][2] * n03 + U[1][3] * n02),
         (U[1][0] * n13 - U[1][1] * n03 + U[1][3] * n01),
         -(U[1][0] * n12 - U[1][1] * n02 + U[1][2] * n01)],
        [-(U[0][1] * n23 - U[0][2] * n13 + U[0][3] * n12),
         (U[0][0] * n23 - U[0][2] * n03 + U[0][3] * n02),
         -(U[0][0] * n13 - U[0][1] * n03 + U[0][3] * n01),
         (U[0][0] * n12 - U[0][1] * n02 + U[0][2] * n01)],
        [(U[3][1] * m23 - U[3][2] * m13 + U[3][3] * m12),
         -(U[3][0] * m23 - U[3][2] * m03 + U[3][3] * m02),
         (U[3][0] * m13 - U[3][1] * m03 + U[3][3] * m01),
         -(U[3][0] * m12 - U[3][1] * m02 + U[3][2] * m01)],
        [-(U[2][1] * m23 - U[2][2] * m13 + U[2][3] * m12),
         (U[2][0] * m23 - U[2][2] * m03 + U[2][3] * m02),
         -(U[2][0] * m13 - U[2][1] * m03 + U[2][3] * m01),
         (U[2][0] * m12 - U[2][1] * m02 + U[2][2] * m01)],
    ]
    det_U = 0
    for j in range(4):
        det_U += U[0][j] * C[0][j]
    return [[_s64(C[i][j] * det_U) for j in range(4)] for i in range(4)]


def _ct_minkowski_reduce(D, L, A):
    """Returns (T, Ainv_total, G): T the selected candidates' t-coefficients (rows), Ainv_total
    = Ainv * T^-1 (bound QUAT_AINV_BITS), G the lower-triangular Gram matrix."""
    G = _ct_mk_build_gram(D, L)
    # gen_candidates
    key = [_ct_mk_eval_norm(G, (1, 0, 0, 0))]
    tv = [[1, 0, 0, 0]]
    for t123 in _MK_T_SUB:
        t0 = _ct_mk_t0_floor(L, t123)
        for which in (0, 1):
            t = [_s8(t0 + which), t123[0], t123[1], t123[2]]
            key.append(_ct_mk_eval_norm(G, t))
            tv.append(t)
    sentinel = _sb(1 << (_NB - 4), _NB)
    for _ in range(_MK_N_REAL, _MK_N_TOTAL):
        key.append(sentinel)
        tv.append([0, 0, 0, 0])
    if _TRACE is not None:
        _TRACE("cand", key + [x for t in tv for x in t])
    # bitonic_sort32
    for i, l, ascending in _BITONIC:
        if (key[l] < key[i]) == ascending:
            key[i], key[l] = key[l], key[i]
            tv[i], tv[l] = tv[l], tv[i]
    if _TRACE is not None:
        _TRACE("sorted", key + [x for t in tv for x in t])
    T = _select_basis(tv)
    if _TRACE is not None:
        _TRACE("sel", [x for t in T for x in t])
    # ct_mk_canonicalize_T
    for i in range(1, 4):
        if _ct_mk_eval_inner(G, T[0], T[i]) < 0:
            T[i] = [_s8(-x) for x in T[i]]
    if _TRACE is not None:
        _TRACE("canon", [x for t in T for x in t])
    V = _ct_mk_invert_transpose_int(T)
    AH = 1 << (_ATB - 1)
    AM = (1 << _ATB) - 1
    At = [[0] * 4 for _ in range(4)]
    for i in range(4):
        Ai = A[i]
        for j in range(4):
            Vj = V[j]
            acc = Ai[0] * _s32(Vj[0]) + Ai[1] * _s32(Vj[1]) + Ai[2] * _s32(Vj[2]) + Ai[3] * _s32(Vj[3])
            At[i][j] = ((acc + AH) & AM) - AH
    return T, At, G


# ---------------------------------------------------------------------------------------------
# lll_dim4.c -- part 5: the public ideal-level entry point
# ---------------------------------------------------------------------------------------------

_QUAT_SIGMA = (2, 3, 0, 1)


def quat_lll_dual_reduce_ideal(hnf, alg):
    """Dual-Minkowski-reduced basis of an ideal lattice in inert triangular shape.
    Returns (reduced, gram_diag, Ainv): reduced.basis == hnf.basis * Ainv, gram_diag the
    approximate dual Gram diagonal (list of 4 Ibz), Ainv the 4x4 integer transform."""
    HB = QUAT_HNF_BITS
    hb = hnf.basis
    sb = ibz_set_bound
    twoN = sb(hb[0][0], HB)
    p = sb(alg.p, HB)
    E = sb(hb[0][2], HB)
    Dq = sb(hb[0][3], HB)
    C = sb(hb[1][2], HB)
    B = sb(hb[1][3], HB)

    D, L, A = _fp_ldl_init_dual(twoN, B, C, Dq, E, p)
    if _TRACE is not None:
        _TRACE("init", D + [x for row in L for x in row] + [x for row in A for x in row])
    _ct_lll_tour4(D, L, A)
    T, At, G = _ct_minkowski_reduce(D, L, A)

    # Aout = P * Ainv_total with the column order reversed
    ATB = QUAT_AINVOUT_BITS
    Aout = [[None] * 4 for _ in range(4)]
    for i in range(4):
        row = At[_QUAT_SIGMA[i]]
        for c in range(4):
            Aout[i][3 - c] = Ibz(row[c], ATB)

    # reduced->basis = hnf->basis * Aout
    BB = QUAT_BASIS_BITS
    zero = Ibz(0, BB)
    Bout = [[None] * 4 for _ in range(4)]
    for r in range(4):
        hrow = [sb(hb[r][m], HB) for m in range(4)]
        for c in range(4):
            acc = zero
            for m in range(4):
                acc = sb(ibz_add(acc, ibz_mul(hrow[m], Aout[m][c])), BB)
            Bout[r][c] = acc

    gram_diag = [None] * 4
    for i in range(4):
        nrm = Ibz(_ct_mk_eval_norm(G, T[i]), _NB)
        gram_diag[3 - i] = ibz_mul_2exp(nrm, QUAT_GRAM_SHIFT)

    return _Lattice(hnf.denom, Bout), gram_diag, Aout
