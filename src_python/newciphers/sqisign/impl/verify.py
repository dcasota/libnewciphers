"""Public keys, signatures (encodings) and verification (C: src/verification)."""
import hashlib

from .params import (FP2_ENCODED_BYTES, RESPONSE_BYTES, CHALLENGE_BYTES, PUBLICKEY_BYTES, SIGNATURE_BYTES,
                     RESPONSE_BITS, CHALLENGE_BITS, HD_EXTRA_TORSION, EC_EXTRA_TORSION)
from .fp2 import FP2_ONE, fp2_encode, fp2_decode, fp2_inv, fp2_mul
from .ec import (ECCurve, ECBasis, ec_curve_verify_A, ec_curve_init_from_A, ec_curve_to_basis_2f_from_hint,
                 ec_ladder3pt, iso_isogeny_2chain, ec_biscalar_mul_verif)
from .hd import CoupleCurve, theta_copy_bases_to_kernel, theta_chain_compute_and_eval_verify


class Signature:
    __slots__ = ("E_aux_A", "mat_Bchall_can_to_B_chall", "chall_coeff", "hint_aux", "hint_chall")

    def __init__(self):
        self.E_aux_A = None
        self.mat_Bchall_can_to_B_chall = [[0, 0], [0, 0]]
        self.chall_coeff = 0
        self.hint_aux = 0
        self.hint_chall = 0


class PublicKey:
    __slots__ = ("curve", "hint_pk")

    def __init__(self):
        self.curve = ECCurve()
        self.hint_pk = 0


# ------------------------------------------------------------------ encode_public.c
def _proj_to_bytes(x, z):
    return fp2_encode(fp2_mul(x, fp2_inv(z)))


def public_key_to_bytes(pk):
    return _proj_to_bytes(pk.curve.A, pk.curve.C) + bytes([pk.hint_pk])


def public_key_from_bytes(enc):
    pk = PublicKey()
    _, A = fp2_decode(enc)  # as in C, a non-canonical coordinate decodes to 0
    pk.curve = ECCurve(A, FP2_ONE)
    pk.hint_pk = enc[FP2_ENCODED_BYTES]
    return pk


def public_key_from_bytes_checked(enc):
    """Strict decoding (C: public_key_from_bytes_checked).  Returns (canonical, pk): canonical is False
    if a coordinate of the curve coefficient is >= p (public_key_from_bytes silently decodes it as 0)."""
    ok, _ = fp2_decode(enc)
    return bool(ok), public_key_from_bytes(enc)


def signature_from_bytes_checked(enc):
    """Strict decoding (C: signature_from_bytes_checked).  Returns (canonical, sig)."""
    ok, _ = fp2_decode(enc)
    return bool(ok), signature_from_bytes(enc)


def signature_to_bytes(sig):
    out = fp2_encode(sig.E_aux_A)
    m = sig.mat_Bchall_can_to_B_chall
    mask = (1 << (8 * RESPONSE_BYTES)) - 1
    for v in (m[0][0], m[0][1], m[1][0], m[1][1]):
        out += (v & mask).to_bytes(RESPONSE_BYTES, "little")
    out += (sig.chall_coeff & ((1 << (8 * CHALLENGE_BYTES)) - 1)).to_bytes(CHALLENGE_BYTES, "little")
    out += bytes([sig.hint_aux, sig.hint_chall])
    assert len(out) == SIGNATURE_BYTES
    return out


def signature_from_bytes(enc):
    sig = Signature()
    _, sig.E_aux_A = fp2_decode(enc)
    off = FP2_ENCODED_BYTES
    for i in range(2):
        for j in range(2):
            sig.mat_Bchall_can_to_B_chall[i][j] = int.from_bytes(enc[off:off + RESPONSE_BYTES], "little")
            off += RESPONSE_BYTES
    sig.chall_coeff = int.from_bytes(enc[off:off + CHALLENGE_BYTES], "little")
    off += CHALLENGE_BYTES
    sig.hint_aux = enc[off]
    sig.hint_chall = enc[off + 1]
    return sig


# ------------------------------------------------------------------ common.c
def hash_to_challenge(pk, com_curve, message):
    h = hashlib.shake_256()
    h.update(b"SQI")
    h.update(public_key_to_bytes(pk))
    h.update(fp2_encode(com_curve.A))
    h.update(message)
    return int.from_bytes(h.digest(CHALLENGE_BYTES), "little")


# ------------------------------------------------------------------ verify.c
def _check_canonical_basis_change_matrix(sig):
    mid = 1 << (RESPONSE_BITS + HD_EXTRA_TORSION - 1)
    bound = mid << 1
    normal = False
    for i in range(2):
        for j in range(2):
            tmp = sig.mat_Bchall_can_to_B_chall[i][j]
            if tmp >= bound:
                return 0
            if normal:
                continue
            if tmp > mid:
                return 0
            normal = tmp < mid and tmp != 0
    return 1


def _compute_challenge_verify(sig, Epk, hint_pk):
    """Returns (ok, E_chall)."""
    curve = Epk.copy()
    length = CHALLENGE_BITS + EC_EXTRA_TORSION
    ok, bas_EA = ec_curve_to_basis_2f_from_hint(curve, length, hint_pk)
    if not ok:
        return 0, None
    ok, kernel = ec_ladder3pt(sig.chall_coeff, bas_EA.P, bas_EA.Q, bas_EA.PmQ, curve)
    if not ok:
        return 0, None
    err, E_chall = iso_isogeny_2chain(curve, kernel, length)
    if err:
        return 0, None
    return 1, E_chall


def _matrix_scalar_application_even_basis(bas, E, mat, f):
    tmp = bas.copy()
    ok, P = ec_biscalar_mul_verif(mat[0][0], mat[1][0], f, tmp, E)
    if not ok:
        return 0
    bas.P = P
    ok, Q = ec_biscalar_mul_verif(mat[0][1], mat[1][1], f, tmp, E)
    if not ok:
        return 0
    bas.Q = Q
    return 1


def protocols_verify(sig, pk, m):
    if not _check_canonical_basis_change_matrix(sig):
        return 0
    if not ec_curve_verify_A(pk.curve.A):
        return 0
    ok, E_aux = ec_curve_init_from_A(sig.E_aux_A)
    if not ok:
        return 0
    ok, E_chall = _compute_challenge_verify(sig, pk.curve, pk.hint_pk)
    if not ok:
        return 0
    f = RESPONSE_BITS + HD_EXTRA_TORSION
    ok, B_chall_can = ec_curve_to_basis_2f_from_hint(E_chall, f, sig.hint_chall)
    if not ok:
        return 0
    ok, B_aux_can = ec_curve_to_basis_2f_from_hint(E_aux, f, sig.hint_aux)
    if not ok:
        return 0
    if not _matrix_scalar_application_even_basis(B_chall_can, E_chall, sig.mat_Bchall_can_to_B_chall, f):
        return 0
    EchallxEaux = CoupleCurve(E_chall.copy(), E_aux.copy())
    ker = theta_copy_bases_to_kernel(B_chall_can, B_aux_can)
    codomain = CoupleCurve()
    ok, _ = theta_chain_compute_and_eval_verify(RESPONSE_BITS, EchallxEaux, ker, codomain, [])
    if not ok:
        return 0
    E_com = codomain.E1
    chk_chall = hash_to_challenge(pk, E_com, m)
    if sig.chall_coeff != chk_chall:
        return 0
    return 1
