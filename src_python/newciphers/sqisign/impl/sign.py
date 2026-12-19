"""Secret keys, key generation and signing (C: src/signature -- keygen.c, sign.c, encode_secret.c)."""
from .params import (TORSION_EVEN_POWER, CHALLENGE_BITS, CHALLENGE_BYTES, RESPONSE_BITS, HD_EXTRA_TORSION,
                     EC_EXTRA_TORSION, FP_ENCODED_BYTES, NWORDS_ORDER, SECRETKEY_BYTES, PUBLICKEY_BYTES)
from . import prng
from .ibz import (ibz_const_zero, ibz_const_one, ibz_const_two, ibz_set, ibz_sub, ibz_mul, ibz_gcd, ibz_is_one,
                  ibz_mul_2exp, ibz_mod2exp, ibz_invmod_2e, ibz_set_bound, ibz_get_bound, ibz_copy_digits,
                  ibz_to_digits, ibz_probab_prime)
from .fp2 import FP2_ONE
from .ec import (ECCurve, ECBasis, EC_POINT_INFINITY, ec_mul, ec_normalize_curve, ec_dbl_iter_basis,
                 ec_curve_to_basis_2f_to_hint, ec_curve_verify_A)
from .hd import CoupleCurve, theta_copy_bases_to_kernel, theta_chain_compute_and_eval
from .verify import (Signature, PublicKey, hash_to_challenge, public_key_to_bytes, public_key_from_bytes,
                     public_key_from_bytes_checked, signature_to_bytes)
from .quaternion import (QuatIdeal, QUATALG_PINFTY, SEC_DEGREE, COM_DEGREE, ibz_mat_2x2_eval,
                         ibz_mat_2x2_normalize, quat_alg_mul, quat_random_ideal_O0_given_prime_norm,
                         quat_ideal_small_equivalent_coprime, quat_response_element,
                         quat_random_ideal_O0_given_arbitrary_odd_norm, quat_ideal_intersect_O0)
from .id2iso import (dim2id2iso_arbitrary_isogeny_evaluation, dim2id2iso_ideal_to_isogeny_qlapoty,
                     id2iso_change_of_basis_matrix_tate, id2iso_change_of_basis_matrix_tate_invert,
                     id2iso_matrix_application_even_basis, id2iso_endomorphism_application_even_basis,
                     id2iso_kernel_dlogs_to_ideal_even)

_REMAIN_EXP = RESPONSE_BITS + HD_EXTRA_TORSION


class SecretKey:
    __slots__ = ("curve", "secret_ideal", "mat_BAcan_to_BA0_two", "canonical_basis")

    def __init__(self):
        self.curve = ECCurve()
        self.secret_ideal = QuatIdeal()
        self.mat_BAcan_to_BA0_two = None
        self.canonical_basis = None


# ------------------------------------------------------------------ encode_secret.c
def _ibz_to_bytes(x, nbytes):
    return (ibz_to_digits(x) & ((1 << (8 * nbytes)) - 1)).to_bytes(nbytes, "little")


def _ibz_from_bytes(enc, nbytes):
    ndigits = (nbytes + 7) // 8
    return ibz_copy_digits(int.from_bytes(enc[:nbytes], "little"), ndigits)


def secret_key_to_bytes(sk, pk):
    out = public_key_to_bytes(pk)
    out += _ibz_to_bytes(sk.secret_ideal.norm, FP_ENCODED_BYTES)
    out += _ibz_to_bytes(sk.secret_ideal.x, FP_ENCODED_BYTES)
    out += _ibz_to_bytes(sk.secret_ideal.y, FP_ENCODED_BYTES)
    m = sk.mat_BAcan_to_BA0_two
    for v in (m[0][0], m[0][1], m[1][0], m[1][1]):
        out += _ibz_to_bytes(v, CHALLENGE_BYTES)
    assert len(out) == SECRETKEY_BYTES
    return out


def secret_key_from_bytes(enc):
    """Returns (sk, pk)."""
    pk = public_key_from_bytes(enc)
    off = PUBLICKEY_BYTES
    sk = SecretKey()
    vals = []
    for n in (FP_ENCODED_BYTES, FP_ENCODED_BYTES, FP_ENCODED_BYTES, CHALLENGE_BYTES, CHALLENGE_BYTES,
              CHALLENGE_BYTES, CHALLENGE_BYTES):
        vals.append(_ibz_from_bytes(enc[off:off + n], n))
        off += n
    sk.secret_ideal.norm, sk.secret_ideal.x, sk.secret_ideal.y = vals[0], vals[1], vals[2]
    sk.mat_BAcan_to_BA0_two = [[vals[3], vals[4]], [vals[5], vals[6]]]
    sk.curve = pk.curve.copy()
    return sk, pk


def secret_key_from_bytes_checked(enc):
    """Decodes a secret key and validates its structure (C: secret_key_from_bytes_checked).
    Returns (ok, sk, pk).

    secret_key_from_bytes performs no validation; signing with a corrupted or malformed key then divides
    by zero, loops forever or returns a signature that does not verify.  Checked here (everything that can
    be checked without the secret isogeny): canonical public-key encoding and valid curve coefficient; the
    ideal norm n is an odd (BPSW probable) prime below p; 0 <= x, y < n; (2x)^2 + (2y+1)^2 + p = 0 mod 4n
    (i.e. (x, y, n) is a left O0-ideal of norm n in the inert form of QuatIdeal); the basis-change matrix
    has an odd determinant.  No randomness is used.  A key that passes may still not belong to the public
    key; the caller catches that by verifying the signature it produced."""
    canonical, _ = public_key_from_bytes_checked(enc)
    sk, pk = secret_key_from_bytes(enc)
    ok = canonical and bool(ec_curve_verify_A(pk.curve.A))
    n, x, y = sk.secret_ideal.norm.v, sk.secret_ideal.x.v, sk.secret_ideal.y.v
    p = QUATALG_PINFTY.p.v
    ok = ok and n & 1 == 1 and 3 <= n < p
    ok = ok and 0 <= x < n and 0 <= y < n
    ok = ok and ((2 * x) ** 2 + (2 * y + 1) ** 2 + p) % (4 * n) == 0
    # BPSW only: reps <= 24 draws no random witnesses, so no PRNG is needed (and none is consumed)
    ok = ok and ibz_probab_prime(sk.secret_ideal.norm, 1) != 0
    if ok:
        m = sk.mat_BAcan_to_BA0_two
        ok = (m[0][0].v * m[1][1].v - m[0][1].v * m[1][0].v) & 1 == 1
    return bool(ok), sk, pk


# ------------------------------------------------------------------ keygen.c
KEYGEN_MAX_ATTEMPTS = 64  # C: NC_SQISIGN_KEYGEN_MAX_ATTEMPTS


def protocols_keygen():
    """Returns (found, pk, sk)."""
    pk = PublicKey()
    sk = SecretKey()
    prng.prng_seed()
    try:
        return _protocols_keygen(pk, sk)
    finally:
        prng.prng_clear()


def _protocols_keygen(pk, sk):
    dom = prng.prng_domain_seed(prng.DS_KEYGEN_DOMAIN)
    found = 0
    # Bounded (upstream: while (!found)): an attempt fails only on negligible events, so honest runs succeed
    # in the first iteration; after KEYGEN_MAX_ATTEMPTS failures key generation reports an error.
    for _attempt in range(KEYGEN_MAX_ATTEMPTS):
        if found:
            break
        found, sk.secret_ideal = quat_random_ideal_O0_given_prime_norm(SEC_DEGREE, dom)
        if found:
            found, _, sk.secret_ideal = quat_ideal_small_equivalent_coprime(sk.secret_ideal, ibz_const_zero, dom, want_gen=False)
        if found:
            found, B_0_two, sk.curve = dim2id2iso_arbitrary_isogeny_evaluation(sk.secret_ideal)
    if not found:
        return 0, pk, sk
    f = CHALLENGE_BITS + EC_EXTRA_TORSION
    pk.hint_pk, sk.canonical_basis = ec_curve_to_basis_2f_to_hint(sk.curve, f, 0)
    mat = id2iso_change_of_basis_matrix_tate(sk.canonical_basis, B_0_two, sk.curve, f)
    mat = [[ibz_mod2exp(mat[0][0], CHALLENGE_BITS), ibz_mod2exp(mat[0][1], CHALLENGE_BITS)],
           [ibz_mod2exp(mat[1][0], CHALLENGE_BITS), ibz_mod2exp(mat[1][1], CHALLENGE_BITS)]]
    mat = ibz_mat_2x2_normalize(mat, CHALLENGE_BITS)
    pk.curve = sk.curve.copy()
    pk.curve.is_A24_computed_and_normalized = False
    b = 8 * FP_ENCODED_BYTES + 1
    sk.secret_ideal.norm = ibz_set_bound(sk.secret_ideal.norm, b)
    sk.secret_ideal.x = ibz_set_bound(sk.secret_ideal.x, b)
    sk.secret_ideal.y = ibz_set_bound(sk.secret_ideal.y, b)
    b = 8 * CHALLENGE_BYTES + 1
    sk.mat_BAcan_to_BA0_two = [[ibz_set_bound(mat[0][0], b), ibz_set_bound(mat[0][1], b)],
                               [ibz_set_bound(mat[1][0], b), ibz_set_bound(mat[1][1], b)]]
    return found, pk, sk


# ------------------------------------------------------------------ sign.c
def _invmod_remain(a, remain):
    _, inv = ibz_invmod_2e(a, _REMAIN_EXP)
    return ibz_set_bound(inv, ibz_get_bound(remain))


def _mod_remain(a, remain):
    return ibz_set_bound(ibz_mod2exp(a, _REMAIN_EXP), ibz_get_bound(remain))


def _commit(dom):
    """Returns (found, E_com, basis_even_com, ideal_com)."""
    found, ideal_com = quat_random_ideal_O0_given_prime_norm(COM_DEGREE, dom)
    E_com = basis = None
    if found:
        found, _, ideal_com = quat_ideal_small_equivalent_coprime(ideal_com, ibz_const_two, dom, want_gen=False)
    if found:
        found, basis, E_com = dim2id2iso_arbitrary_isogeny_evaluation(ideal_com)
    return found, E_com, basis, ideal_com


def _compute_challenge_ideal_signature(sig, sk):
    vec = [ibz_set(1, 2), ibz_copy_digits(sig.chall_coeff, NWORDS_ORDER)]
    vec = ibz_mat_2x2_eval(sk.mat_BAcan_to_BA0_two, vec)
    return id2iso_kernel_dlogs_to_ideal_even(vec, CHALLENGE_BITS)


def _compute_dim2_isogeny_challenge(dE1, dE2, dB1, dB2, degree_resp_inv):
    """Returns (ok, E1, E2, B1, B2) of the codomain (curves/bases already swapped as in C)."""
    reduced_order = RESPONSE_BITS + HD_EXTRA_TORSION
    EcomXEaux = CoupleCurve(dE1.copy(), dE2.copy())
    (T1P1, T1P2), (T2P1, T2P2) = theta_copy_bases_to_kernel(dB1, dB2)
    scalar = ibz_to_digits(degree_resp_inv)
    T1P2 = ec_mul(scalar, reduced_order, T1P2, EcomXEaux.E2)
    T2P2 = ec_mul(scalar, reduced_order, T2P2, EcomXEaux.E2)
    ker = ((T1P1, T1P2), (T2P1, T2P2))
    pushed = [(dB1.P, EC_POINT_INFINITY), (dB1.Q, EC_POINT_INFINITY), (dB1.PmQ, EC_POINT_INFINITY)]
    codomain_product = CoupleCurve()
    ok, pushed = theta_chain_compute_and_eval(RESPONSE_BITS, EcomXEaux, ker, codomain_product, pushed)
    if not ok:
        return 0, None, None, None, None
    B1 = ECBasis(pushed[0][1], pushed[1][1], pushed[2][1])
    B2 = ECBasis(pushed[0][0], pushed[1][0], pushed[2][0])
    return 1, codomain_product.E2, codomain_product.E1, B1, B2


def _compute_and_set_basis_change_matrix(sig, B_aux_2, B_chall_2, E_aux_2, E_chall, f):
    sig.hint_chall, B_can_chall = ec_curve_to_basis_2f_to_hint(E_chall, TORSION_EVEN_POWER, f)
    sig.hint_aux, B_aux_2_can = ec_curve_to_basis_2f_to_hint(E_aux_2, TORSION_EVEN_POWER, f)
    mat_aux = id2iso_change_of_basis_matrix_tate_invert(B_aux_2_can, B_aux_2, E_aux_2, f)
    id2iso_matrix_application_even_basis(B_chall_2, E_chall, mat_aux, f, True)
    mat = id2iso_change_of_basis_matrix_tate(B_chall_2, B_can_chall, E_chall, f)
    mat = ibz_mat_2x2_normalize(mat, f)
    sig.mat_Bchall_can_to_B_chall = [[ibz_to_digits(mat[0][0]), ibz_to_digits(mat[0][1])],
                                     [ibz_to_digits(mat[1][0]), ibz_to_digits(mat[1][1])]]


def protocols_sign(pk, sk, m):
    """Returns (ret, signature)."""
    sig = Signature()
    prng.prng_seed()
    try:
        reduced_order = RESPONSE_BITS + HD_EXTRA_TORSION
        dom = prng.prng_domain_seed(prng.DS_COMMITMENT_DOMAIN)
        ret, E_com, B_com, ideal_commit = _commit(dom)
        if not ret:
            return 0, sig
        sig.chall_coeff = hash_to_challenge(pk, E_com, m)

        ideal_chall_two, chall_split = _compute_challenge_ideal_signature(sig, sk)
        rdom = prng.prng_domain_seed(prng.DS_RESPONSE_DOMAIN)
        ideal_skchall, resp_quat, deg_odd, sk_chall_quat = quat_response_element(
            sk.secret_ideal, ideal_chall_two, chall_split, ideal_commit, rdom, RESPONSE_BITS - 1)
        if not ibz_is_one(ibz_gcd(ideal_skchall.norm, ideal_commit.norm)):
            return 0, sig
        remain = ibz_mul_2exp(ibz_const_one, RESPONSE_BITS)
        random_aux_norm = ibz_set_bound(ibz_sub(remain, deg_odd), RESPONSE_BITS + 1)
        remain = ibz_mul_2exp(remain, HD_EXTRA_TORSION)
        ok, aux_ideal, aux_split = quat_random_ideal_O0_given_arbitrary_odd_norm(random_aux_norm, sk_chall_quat,
                                                                                 rdom)
        if not ok:
            return 0, sig
        if not ibz_is_one(ibz_gcd(aux_ideal.norm, ideal_skchall.norm)) or \
                not ibz_is_one(ibz_gcd(aux_ideal.norm, sk.secret_ideal.norm)):
            return 0, sig
        ideal_skchall_aux = quat_ideal_intersect_O0(aux_ideal, ideal_skchall, aux_split)

        qlapoty, b1, d1, E_aux, B_aux = dim2id2iso_ideal_to_isogeny_qlapoty(ideal_skchall_aux)
        if not qlapoty:  # fail closed (upstream: assert only)
            return 0, sig
        degree_resp_inv = _invmod_remain(ideal_skchall.norm, remain)
        c = aux_split.coord
        c[0] = _mod_remain(ibz_mul(c[0], degree_resp_inv), remain)
        c[1] = _mod_remain(ibz_mul(c[1], degree_resp_inv), remain)
        c[2] = ibz_set_bound(c[2], ibz_get_bound(remain))
        c[3] = ibz_set_bound(c[3], ibz_get_bound(remain))
        resp_aux_quat = quat_alg_mul(aux_split, resp_quat, QUATALG_PINFTY)
        id2iso_endomorphism_application_even_basis(B_aux, E_aux, resp_aux_quat, TORSION_EVEN_POWER, False)
        B_com = ec_dbl_iter_basis(TORSION_EVEN_POWER - reduced_order, B_com, E_com)
        B_aux = ec_dbl_iter_basis(TORSION_EVEN_POWER - reduced_order, B_aux, E_aux)
        degree_resp_inv = _invmod_remain(deg_odd, remain)
        ret, E_aux2, E_chall2, B_aux2, B_chall2 = _compute_dim2_isogeny_challenge(E_com, E_aux, B_com, B_aux,
                                                                                degree_resp_inv)
        if not ret:
            return 0, sig
        ec_normalize_curve(E_aux2)
        sig.E_aux_A = E_aux2.A
        _compute_and_set_basis_change_matrix(sig, B_aux2, B_chall2, E_aux2, E_chall2, reduced_order)
        return 1, sig
    finally:
        prng.prng_clear()
