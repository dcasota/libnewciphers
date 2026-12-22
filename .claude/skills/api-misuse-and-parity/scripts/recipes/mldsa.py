"""Misuse recipe of nc_mldsa (include/nc_mldsa.h)."""

from . import Baseline, Expect, Limit

H = "include/nc_mldsa.h"
PSETS = ("44", "65", "87")

# Prehash identifiers NC_MLDSA_PH_* and their digest lengths (header, "#define NC_MLDSA_PH_")
PH_LEN = {1: 28, 2: 32, 3: 48, 4: 64, 5: 28, 6: 32, 7: 28, 8: 32, 9: 48, 10: 64, 11: 32, 12: 64}
IDS = {"hashalg": tuple(PH_LEN)}

# The secret key and the seed are secret; rnd is the signing randomness.
SECRET = {"sk", "xi", "rnd"}
# pk_from_sk is the key-format check of an imported secret key (header): a key it refuses must
# not be usable for signing either. That is how the range check of PR #6 is found at the commit
# before it: pk_from_sk refused an out-of-range s1/s2, sign accepted it.
VALIDATORS = [r"nc_mldsa_\d+_pk_from_sk"]
ALIASES = {}            # "Input and output buffers must not overlap."
RANDOMIZED = r"nc_mldsa_\d+_(keypair|sign|sign_ctx|sign_extmu|hash_sign_digest)"
ERROR_CODES = "verdict"
ZERO_ON_ERROR = None    # the header states it per function (sign: all-zero signature)

AUTHENTICATED = {r"nc_mldsa_\d+_verify(_ctx|_internal|_extmu)?": ["sig", "m", "ctx", "mprime", "mu", "pk"],
                 r"nc_mldsa_\d+_hash_verify_digest": ["sig", "ph", "ctx", "pk"]}

MSG, CTX = b"misuse message", b"misuse-ctx"


def _seed(ps):
    return bytes((int(ps) * 7 + 3 * i) & 0xFF for i in range(32))


def _ps(nc, ps):
    from newciphers._native import _schemes
    return _schemes._find_parameter_set(nc.mldsa, "mldsa", ps)


def baselines(nc, cite):
    global ZERO_ON_ERROR
    ZERO_ON_ERROR = Expect("reject", cite(H, "On failure, sign writes an"))
    out = []
    for ps in PSETS:
        p = _ps(nc, ps)
        v = "ps=%s" % ps
        f = "nc_mldsa_%s_" % ps
        pk, sk = p.keypair_internal(_seed(ps))
        mu = p.compute_mu(MSG, CTX, pk)
        mprime = b"\x00" + bytes([len(CTX)]) + CTX + MSG
        rnd = bytes(range(32))
        ph2 = bytes(range(32))                      # a SHA-256 digest length, hashalg 2
        out += [
            Baseline(f + "keypair_internal", v, {"xi": _seed(ps)}),
            Baseline(f + "pk_from_sk", v, {"sk": sk}),
            Baseline(f + "sign", v, {"m": MSG, "sk": sk}),
            Baseline(f + "sign_ctx", v, {"m": MSG, "ctx": CTX, "sk": sk}),
            Baseline(f + "sign_ctx_deterministic", v, {"m": MSG, "ctx": CTX, "sk": sk}),
            Baseline(f + "sign_internal", v, {"mprime": mprime, "rnd": rnd, "sk": sk}),
            Baseline(f + "sign_extmu", v, {"mu": mu, "sk": sk}),
            Baseline(f + "sign_extmu_deterministic", v, {"mu": mu, "sk": sk}),
            Baseline(f + "hash_sign_digest", v, {"ph": ph2, "ctx": CTX, "hashalg": 2, "sk": sk}),
            Baseline(f + "hash_sign_digest_deterministic", v, {"ph": ph2, "ctx": CTX, "hashalg": 2, "sk": sk}),
            Baseline(f + "compute_mu", v, {"m": MSG, "ctx": CTX, "pk": pk}),
            Baseline(f + "verify", v, {"sig": p.sign_internal(b"\x00\x00" + MSG, rnd, sk), "m": MSG, "pk": pk}),
            Baseline(f + "verify_ctx", v, {"sig": p.sign_ctx_deterministic(MSG, CTX, sk), "m": MSG,
                                           "ctx": CTX, "pk": pk}),
            Baseline(f + "verify_internal", v, {"sig": p.sign_internal(mprime, rnd, sk), "mprime": mprime,
                                                "pk": pk}),
            Baseline(f + "verify_extmu", v, {"sig": p.sign_extmu_deterministic(mu, sk), "mu": mu, "pk": pk}),
            Baseline(f + "hash_verify_digest", v, {"sig": p.hash_sign_digest_deterministic(ph2, CTX, 2, sk),
                                                   "ph": ph2, "ctx": CTX, "hashalg": 2, "pk": pk}),
        ]
    return out


def limits(call, nc):
    cite, a, f = call.cite, call.args, call.function
    lim = {}
    if "ctx" in a:
        lim["ctx"] = Limit(cite(H, "ctxlen > 255 is an error"), max=255)
    if "ph" in a:
        lim["ph"] = Limit(cite(H, "phlen must be exactly the"), exact=PH_LEN[a["hashalg"]])
    # fixed key lengths: the _spec size of pk and sk (NC_MLDSA_<ps>_PUBLICKEYBYTES / SECRETKEYBYTES)
    keys = cite(H, "Keys use the FIPS 204")
    if "sk" in a:
        lim["sk"] = Limit(keys, exact=len(a["sk"]))
    if "pk" in a:
        lim["pk"] = Limit(keys, exact=len(a["pk"]))
    if "sig" in a:
        lim["sig"] = Limit(cite(H, "Signatures are detached and always"), exact=len(a["sig"]))
    if "xi" in a:
        lim["xi"] = Limit(cite(H, "32-byte seed xi"), exact=32)
    if "rnd" in a:
        lim["rnd"] = Limit(cite(H, "signing takes the 32-byte rnd explicitly"), exact=32)
    if "mu" in a:
        lim["mu"] = Limit(cite(H, "that 64-byte mu"), exact=64)
    return lim


def content_expect(call, param, kind, nc):
    """All-zero and all-0xFF secret keys: s1 and s2 then decode out of [-eta, eta] (0xFF..),
    or a key whose tr and t0 do not match (0x00..). The header states the range check for
    every signing function and the whole check for pk_from_sk."""
    f, cite = call.function, call.cite
    if param != "sk":
        return None
    if f.endswith("_pk_from_sk"):
        return Expect("reject", cite(H, "Non-zero return (pk zeroized) if sk is not a consistent"))
    if kind == "ff":
        # all-0xFF bytes decode to coefficients eta - 0xF.. < -eta: outside the range
        return Expect("reject", cite(H, "first checks that all coefficients of s1 and s2 in sk are in"))
    return Expect("any", "an all-zero key has s1, s2 in range; t0 and tr are not checked by signing (header)")


# Behaviour the header states: an all-zero sk has s1 and s2 in range, and signing checks only
# that range, not t0 and tr; pk_from_sk refuses it (compare lists these apart).
DOCUMENTED = [("validation-inconsistent", r"nc_mldsa_\d+_(sign.*|hash_sign_digest.*)", "zero", "sk",
               (H, "not replace pk_from_sk for an imported key: it does not look at t0 and tr"))]


def value_domain(call, param):
    if param in ("sk", "pk"):
        return "ps=%s:%s" % (call.function.split("_")[2], param)
    return None


def authenticated_why(call):
    return call.cite(H, "neither verifies as the other") if "hash_" in call.function else \
        call.cite(H, "FIPS 204 ML-DSA.KeyGen / ML-DSA.Sign / ML-DSA.Verify")
