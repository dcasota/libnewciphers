"""HPKE: RFC 9180 and, PROVISIONAL, draft-ietf-hpke-pq-05 (pure Python; see the package docstring).

Mirrors ../../src/hpke/nc_hpke.c function by function. Not constant time (see README).
"""

import hashlib
import hmac as _hmac
from typing import NamedTuple

from .. import aead as _aead
from .. import ecdh as _ecdh
from .. import mlkem as _mlkem
from .. import x25519 as _x25519
from ..common import NcError, randombytes

# ---- error codes of the C library ----
ERR_FAIL = -1
ERR_KEY = -2
ERR_OPEN = -3
ERR_LIMIT = -4
ERR_RNG = -5
ERR_UNSUPPORTED = -6


class HpkeError(NcError):
    """An HPKE failure; ``code`` is the return value of the C function (``ERR_*``)."""

    def __init__(self, code, message):
        super().__init__("hpke: " + message)
        self.code = code


MODE_BASE = 0x00
MODE_PSK = 0x01
MODE_AUTH = 0x02
MODE_AUTH_PSK = 0x03

KEM_DHKEM_P256_HKDF_SHA256 = 0x0010
KEM_DHKEM_P384_HKDF_SHA384 = 0x0011
KEM_DHKEM_X25519_HKDF_SHA256 = 0x0020
KEM_MLKEM_512 = 0x0040  # PROVISIONAL
KEM_MLKEM_768 = 0x0041  # PROVISIONAL
KEM_MLKEM_1024 = 0x0042  # PROVISIONAL
KEM_MLKEM768_P256 = 0x0050  # PROVISIONAL
KEM_MLKEM1024_P384 = 0x0051  # PROVISIONAL
KEM_MLKEM768_X25519 = 0x647A  # PROVISIONAL; the X-Wing construction
KEM_XWING = KEM_MLKEM768_X25519

KDF_HKDF_SHA256 = 0x0001
KDF_HKDF_SHA384 = 0x0002
KDF_HKDF_SHA512 = 0x0003
KDF_SHAKE128 = 0x0010  # PROVISIONAL, one-stage
KDF_SHAKE256 = 0x0011  # PROVISIONAL, one-stage
KDF_TURBOSHAKE128 = 0x0012  # PROVISIONAL, one-stage
KDF_TURBOSHAKE256 = 0x0013  # PROVISIONAL, one-stage

AEAD_AES_128_GCM = 0x0001
AEAD_AES_256_GCM = 0x0002
AEAD_CHACHA20_POLY1305 = 0x0003
AEAD_EXPORT_ONLY = 0xFFFF

MAX_NSECRET = 48
MAX_NENC = 1665
MAX_NPK = 1665
MAX_NSK = 64
MAX_NH = 64
MAX_NK = 32
NN = 12
NT = 16
MAX_IKME = 160
# A PSK must have at least 32 bytes of entropy (RFC 9180 sections 5.1.2 and 9.5); shorter ones
# are refused. RFC 9180 section 9.5 continues: the PSK "SHOULD be of length Nh bytes or longer.
# Using a PSK longer than 32 bytes but shorter than Nh bytes is permitted." Decision: the
# minimum is 32 bytes for every KDF, not Nh. 32 bytes of entropy (256 bits) meet the security
# level of every suite of this library, and the RFC's own test vectors use 32-byte PSKs with
# HKDF-SHA512 (Nh = 64), which a minimum of Nh would refuse. Callers that can should use Nh
# bytes (hpke_kdf_nh). A password is not a PSK.
MIN_PSKBYTES = 32
ONESTAGE_MAX_INPUT = 65535

ROLE_SENDER = 1
ROLE_RECEIVER = 2

_SEQ_MAX = (1 << 64) - 1  # the C library keeps the sequence number in 64 bits


class HpkeSuite(NamedTuple):
    """A ciphersuite: KEM, KDF and AEAD identifiers."""

    kem: int
    kdf: int
    aead: int


class _Kem:
    def __init__(self, id, nsecret, nenc, npk, nsk, nrandom, kind, grp=None, ml=None, hash=None, label=b""):
        self.id, self.nsecret, self.nenc, self.npk, self.nsk, self.nrandom = id, nsecret, nenc, npk, nsk, nrandom
        self.kind, self.grp, self.ml, self.hash, self.label = kind, grp, ml, hash, label
        self.suite_id = b"KEM" + id.to_bytes(2, "big")


class _X25519Group:
    """X25519 with the interface of an ecdh curve object."""

    SECRETKEYBYTES = 32
    PUBLICKEYBYTES = 32

    @staticmethod
    def public_from_private(sk):
        return _x25519.x25519_public_from_private(sk)

    @staticmethod
    def validate_public(pk):
        return isinstance(pk, (bytes, bytearray)) and len(pk) == 32

    @staticmethod
    def shared_secret(sk, pk):  # with the all-zero check (RFC 9180 section 7.1.4)
        return _x25519.x25519_shared_secret(sk, pk)

    @staticmethod
    def shared_secret_raw(sk, pk):  # the bare function, as the hybrid KEM specifies
        return _x25519.x25519_shared_secret_raw(sk, pk)


_X = _X25519Group()

class _IdTable(dict):
    """Table indexed by a registry identifier. Only an ``int`` is an identifier: ``1.0`` and
    ``True`` compare equal to 1 but do not name an algorithm."""

    @staticmethod
    def _is_id(k):
        return isinstance(k, int) and not isinstance(k, bool)

    def __contains__(self, k):
        return self._is_id(k) and dict.__contains__(self, k)

    def __getitem__(self, k):
        if not self._is_id(k):
            raise KeyError(k)
        return dict.__getitem__(self, k)

    def get(self, k, default=None):
        return dict.get(self, k, default) if self._is_id(k) else default


_KEMS = {
    k.id: k
    for k in (
        _Kem(0x0010, 32, 65, 65, 32, 32, "dh", _ecdh.p256, hash="sha256"),
        _Kem(0x0011, 48, 97, 97, 48, 48, "dh", _ecdh.p384, hash="sha384"),
        _Kem(0x0020, 32, 32, 32, 32, 32, "dh", _X, hash="sha256"),
        _Kem(0x0040, 32, 768, 800, 64, 32, "mlkem", ml=_mlkem.mlkem_512),
        _Kem(0x0041, 32, 1088, 1184, 64, 32, "mlkem", ml=_mlkem.mlkem_768),
        _Kem(0x0042, 32, 1568, 1568, 64, 32, "mlkem", ml=_mlkem.mlkem_1024),
        # draft-irtf-cfrg-concrete-hybrid-kems-04 section 4; nrandom = 32 + Nseed of the group
        _Kem(0x0050, 32, 1153, 1249, 32, 32 + 128, "hybrid", _ecdh.p256, _mlkem.mlkem_768, label=b"MLKEM768-P256"),
        _Kem(0x0051, 32, 1665, 1665, 32, 32 + 48, "hybrid", _ecdh.p384, _mlkem.mlkem_1024, label=b"MLKEM1024-P384"),
        _Kem(0x647A, 32, 1120, 1216, 32, 32 + 32, "hybrid", _X, _mlkem.mlkem_768, label=b"\\.//^\\"),
    )
}
_KEMS = _IdTable(_KEMS)

# id -> (Nh, HKDF hash or None, XOF or None)
_KDFS = {
    0x0001: (32, "sha256", None),
    0x0002: (48, "sha384", None),
    0x0003: (64, "sha512", None),
    0x0010: (32, None, "shake128"),
    0x0011: (64, None, "shake256"),
    0x0012: (32, None, "turbo128"),
    0x0013: (64, None, "turbo256"),
}
_KDFS = _IdTable(_KDFS)
_AEADS = _IdTable({0x0001: 16, 0x0002: 32, 0x0003: 32, 0xFFFF: 0})

# RFC 9180 section 7.2.1, table 4, for HKDF-SHA256
_SHA256_MAX_PSK = (1 << 61) - 88
_SHA256_MAX_PSK_ID = (1 << 61) - 93
_SHA256_MAX_INFO = (1 << 61) - 91
_SHA256_MAX_EXPCTX = (1 << 61) - 120
_SHA256_MAX_IKM = (1 << 61) - 84


def _ikm_too_long(k, n):
    """The ikm limit of table 4 applies to the DHKEMs with HKDF-SHA256 only: the ML-KEM and
    hybrid KEMs derive with SHAKE256 (draft-ietf-hpke-pq-05 sections 3 and 4), which has no
    input limit. Checked in _dhkem_derive, before ikm is read, as in C and Rust."""
    return k.kind == "dh" and k.hash == "sha256" and n > _SHA256_MAX_IKM


def _kem(kem):
    k = _KEMS.get(kem) if isinstance(kem, int) else None
    if k is None:
        raise HpkeError(ERR_UNSUPPORTED, "unknown KEM")
    return k


def _suite(suite):
    try:
        kem, kdf, aead = suite
    except (TypeError, ValueError):
        raise HpkeError(ERR_FAIL, "suite must be (kem, kdf, aead)") from None
    if kem not in _KEMS or kdf not in _KDFS or aead not in _AEADS:
        raise HpkeError(ERR_UNSUPPORTED, "unknown algorithm in the suite")
    return HpkeSuite(kem, kdf, aead)


def _b(x, what, code=ERR_FAIL):
    if x is None:
        return b""
    if not isinstance(x, (bytes, bytearray, memoryview)):
        raise HpkeError(code, "%s must be bytes" % what)
    return bytes(x)


def _key(x, n, what):
    if not isinstance(x, (bytes, bytearray, memoryview)):
        raise HpkeError(ERR_FAIL, "%s must be bytes" % what)
    if len(x) != n:
        raise HpkeError(ERR_KEY, "%s must be %d bytes" % (what, n))
    return bytes(x)


def hpke_kem_nsecret(kem):
    """Nsecret; 0 for an unknown identifier (as all the lookups)."""
    return _KEMS[kem].nsecret if kem in _KEMS else 0


def hpke_kem_nenc(kem):
    return _KEMS[kem].nenc if kem in _KEMS else 0


def hpke_kem_npk(kem):
    return _KEMS[kem].npk if kem in _KEMS else 0


def hpke_kem_nsk(kem):
    return _KEMS[kem].nsk if kem in _KEMS else 0


def hpke_kem_nrandom(kem):
    """Length of ``ikmE`` for ``hpke_setup_sender_derand``; for a DHKEM (any length) Nsk."""
    return _KEMS[kem].nrandom if kem in _KEMS else 0


def hpke_kem_has_auth(kem):
    return kem in _KEMS and _KEMS[kem].kind == "dh"


def hpke_kdf_nh(kdf):
    return _KDFS[kdf][0] if kdf in _KDFS else 0


def hpke_kdf_is_one_stage(kdf):
    return kdf in _KDFS and _KDFS[kdf][2] is not None


def hpke_aead_nk(aead):
    return _AEADS.get(aead, 0)


def hpke_aead_nn(aead):
    return NN if _AEADS.get(aead, 0) else 0


def hpke_aead_nt(aead):
    return NT if _AEADS.get(aead, 0) else 0


def hpke_suite_is_supported(suite):
    try:
        _suite(suite)
    except NcError:
        return False
    return True


def hpke_suite_is_provisional(suite):
    try:
        s = _suite(suite)
    except NcError:
        return False
    return _KEMS[s.kem].kind != "dh" or _KDFS[s.kdf][2] is not None


# ---- two-stage KDF (RFC 9180 section 4) ----

def _labeled_extract(h, salt, sid, label, ikm):
    return _hmac.new(salt, b"HPKE-v1" + sid + label + ikm, h).digest()


def _labeled_expand(h, prk, sid, label, info, L):
    nh = hashlib.new(h).digest_size
    if L > 255 * nh:
        raise HpkeError(ERR_FAIL, "output longer than 255 * Nh")
    labeled = L.to_bytes(2, "big") + b"HPKE-v1" + sid + label + info
    out, t, i = b"", b"", 0
    while len(out) < L:
        i += 1
        t = _hmac.new(prk, t + labeled + bytes([i]), h).digest()
        out += t
    return out[:L]


# ---- one-stage KDF: SHAKE (hashlib) and TurboSHAKE (RFC 9861) ----

_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_ROT = (1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44)
_PI = (10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1)
_M64 = (1 << 64) - 1


def _keccak_p1600_12(s):
    """Keccak-p[1600, 12 rounds] on a list of 25 lanes: the last 12 rounds of Keccak-f[1600]."""
    for rnd in range(12, 24):
        bc = [s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20] for i in range(5)]
        for i in range(5):
            b = bc[(i + 1) % 5]
            t = bc[(i + 4) % 5] ^ (((b << 1) | (b >> 63)) & _M64)
            for j in range(0, 25, 5):
                s[j + i] ^= t
        t = s[1]
        for i in range(24):
            j = _PI[i]
            r = _ROT[i]
            s[j], t = ((t << r) | (t >> (64 - r))) & _M64, s[j]
        for j in range(0, 25, 5):
            a0, a1, a2, a3, a4 = s[j:j + 5]
            s[j] = a0 ^ (~a1 & a2 & _M64)
            s[j + 1] = a1 ^ (~a2 & a3 & _M64)
            s[j + 2] = a2 ^ (~a3 & a4 & _M64)
            s[j + 3] = a3 ^ (~a4 & a0 & _M64)
            s[j + 4] = a4 ^ (~a0 & a1 & _M64)
        s[0] ^= _RC[rnd]


def _turboshake(rate, msg, L):
    """TurboSHAKE128 (rate 168) / TurboSHAKE256 (rate 136) with D = 0x1F."""
    s = [0] * 25
    padded = bytearray(msg) + b"\x1f"
    padded += bytes(-len(padded) % rate)
    padded[-1] ^= 0x80
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_p1600_12(s)
    out = bytearray()
    while True:
        for i in range(rate // 8):
            out += s[i].to_bytes(8, "little")
        if len(out) >= L:
            return bytes(out[:L])
        _keccak_p1600_12(s)


def _derive(xof, ikm, L):
    if xof == "shake128":
        return hashlib.shake_128(ikm).digest(L)
    if xof == "shake256":
        return hashlib.shake_256(ikm).digest(L)
    return _turboshake(168 if xof == "turbo128" else 136, ikm, L)


def _labeled_derive(xof, ikm, sid, label, context, L):
    if L > ONESTAGE_MAX_INPUT:
        raise HpkeError(ERR_FAIL, "output longer than 65535 bytes")
    return _derive(xof, ikm + b"HPKE-v1" + sid + len(label).to_bytes(2, "big") + label
                   + L.to_bytes(2, "big") + context, L)


def hpke_kdf_derive(kdf, outlen, ikm):
    """PROVISIONAL. ``Derive(ikm, L)`` of a one-stage KDF (draft-ietf-hpke-pq-05 section 5)."""
    if kdf not in _KDFS or _KDFS[kdf][2] is None:
        raise HpkeError(ERR_UNSUPPORTED, "not a one-stage KDF")
    return _derive(_KDFS[kdf][2], _b(ikm, "ikm"), outlen)


# ---- groups ----

def _grp_pk(g, sk):
    try:
        return g.public_from_private(sk)
    except NcError:
        raise HpkeError(ERR_KEY, "invalid private key") from None


def _grp_dh(g, sk, pk, check_zero=True):
    try:
        if g is _X and not check_zero:
            return g.shared_secret_raw(sk, pk)
        return g.shared_secret(sk, pk)
    except NcError:
        raise HpkeError(ERR_KEY, "invalid key in the Diffie-Hellman step") from None


# ---- DHKEM (RFC 9180 section 4.1) ----

def _dhkem_derive(k, ikm):
    """DeriveKeyPair of RFC 9180 section 7.1.3 -> (pk, sk).

    RFC 9180 section 7.1.3: "For a given KEM, the ikm parameter given to DeriveKeyPair() SHOULD
    have length at least Nsk, and SHOULD have at least Nsk bytes of entropy." This library makes
    the length part a requirement for the DHKEMs: ``ikm`` shorter than Nsk is ``ERR_FAIL`` (an
    empty ``ikm`` would give a fixed key pair that anyone can compute). The entropy cannot be
    checked. Every DHKEM derivation comes through here: ``hpke_derive_key_pair``,
    ``hpke_generate_key_pair`` (always Nsk random bytes) and the deterministic encapsulation,
    whose ``ikmE`` is the ``ikm`` of the ephemeral key pair."""
    if len(ikm) < k.nsk:
        raise HpkeError(ERR_FAIL, "ikm must be at least Nsk = %d bytes for this KEM" % k.nsk)
    if _ikm_too_long(k, len(ikm)):  # RFC 9180 table 4, as in C and Rust
        raise HpkeError(ERR_FAIL, "ikm too long")
    prk =_labeled_extract(k.hash, b"", k.suite_id, b"dkp_prk", ikm)
    if k.grp is _X:
        sk = _labeled_expand(k.hash, prk, k.suite_id, b"sk", b"", k.nsk)
        return _grp_pk(k.grp, sk), sk
    for counter in range(256):  # rejection sampling
        cand = bytearray(_labeled_expand(k.hash, prk, k.suite_id, b"candidate", bytes([counter]), k.nsk))
        # the bitmask of RFC 9180 section 7.1.3 is 0xFF for P-256 and P-384: nothing to clear
        try:
            return k.grp.public_from_private(bytes(cand)), bytes(cand)
        except NcError:
            continue
    raise HpkeError(ERR_KEY, "DeriveKeyPair failed")


def _dhkem_extract_and_expand(k, dh, kem_context):
    prk = _labeled_extract(k.hash, b"", k.suite_id, b"eae_prk", dh)
    return _labeled_expand(k.hash, prk, k.suite_id, b"shared_secret", kem_context, k.nsecret)


def _dhkem_encap(k, pkR, skS, ikmE):
    enc, skE = _dhkem_derive(k, ikmE)
    dh = _grp_dh(k.grp, skE, pkR)
    ctx = enc + pkR
    if skS is not None:
        dh += _grp_dh(k.grp, skS, pkR)
        ctx += _grp_pk(k.grp, skS)
    return _dhkem_extract_and_expand(k, dh, ctx), enc


def _dhkem_decap(k, enc, skR, pkS):
    dh = _grp_dh(k.grp, skR, enc)
    ctx = enc + _grp_pk(k.grp, skR)
    if pkS is not None:
        dh += _grp_dh(k.grp, skR, pkS)
        ctx += pkS
    return _dhkem_extract_and_expand(k, dh, ctx)


# ---- ML-KEM and the hybrid KEMs (PROVISIONAL) ----

def _ml_keypair(ml, seed):
    try:
        return ml.keypair_derand(seed)
    except NcError:
        raise HpkeError(ERR_KEY, "ML-KEM key generation failed") from None


def _ml_encaps(ml, pk, m):
    try:
        return ml.encaps_derand(pk, m)
    except NcError:
        raise HpkeError(ERR_KEY, "invalid ML-KEM encapsulation key") from None


def _ml_decaps(ml, ct, dk):
    try:
        return ml.decaps(ct, dk)
    except NcError:
        raise HpkeError(ERR_KEY, "ML-KEM decapsulation failed") from None


def _pq_derive_seed(k, ikm):
    """SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", Nsk) with suite_id = "KEM" || kem_id.

    ``ikm`` shorter than Nsk (64 bytes for ML-KEM, 32 for the hybrid KEMs) is ``ERR_FAIL``, as
    for the DHKEMs (see ``_dhkem_derive``): the SHOULD of RFC 9180 section 7.1.3 holds for
    every KEM, and draft-ietf-hpke-pq-05 section 4 says of the hybrid KEMs: "The input to this
    function SHOULD be at least 32 bytes long." Its section 3 (ML-KEM) states no length; the
    library applies Nsk there too. A hardening choice of this library, not a MUST of a draft."""
    if len(ikm) < k.nsk:
        raise HpkeError(ERR_FAIL, "ikm must be at least Nsk = %d bytes for this KEM" % k.nsk)
    return _labeled_derive("shake256", ikm, k.suite_id, b"DeriveKeyPair", b"", k.nsk)


def _hyb_nseed(g):
    return 128 if g is _ecdh.p256 else 48 if g is _ecdh.p384 else 32


def _hyb_random_scalar(g, seed):
    """RandomScalar(seed) and its group element -> (sk, pk); rejection sampling for P-256/P-384."""
    n = g.SECRETKEYBYTES
    for off in range(0, len(seed) - n + 1, n):
        try:
            return seed[off:off + n], g.public_from_private(seed[off:off + n])
        except NcError:
            continue
    raise HpkeError(ERR_KEY, "RandomScalar: rejection sampling failed")


def _hyb_expand(k, seed):
    """expandDecapsKeyG -> (ek, dk_PQ, dk_T) with ek = ek_PQ || ek_T."""
    full = hashlib.shake_256(seed).digest(64 + _hyb_nseed(k.grp))
    ek_pq, dk_pq = _ml_keypair(k.ml, full[:64])
    dk_t, ek_t = _hyb_random_scalar(k.grp, full[64:])
    return ek_pq + ek_t, dk_pq, dk_t


def _hyb_combine(k, ss_pq, ss_t, ct_t, ek_t):
    return hashlib.sha3_256(ss_pq + ss_t + ct_t + ek_t + k.label).digest()


def _hyb_encap(k, pkR, rnd):
    nek = k.ml.PUBLICKEYBYTES
    ek_pq, ek_t = pkR[:nek], pkR[nek:]
    ct_pq, ss_pq = _ml_encaps(k.ml, ek_pq, rnd[:32])
    skE, ct_t = _hyb_random_scalar(k.grp, rnd[32:])
    ss_t = _grp_dh(k.grp, skE, ek_t, check_zero=False)
    return _hyb_combine(k, ss_pq, ss_t, ct_t, ek_t), ct_pq + ct_t


def _hyb_decap(k, enc, seed):
    ek, dk_pq, dk_t = _hyb_expand(k, seed)
    nct = k.ml.CIPHERTEXTBYTES
    ct_pq, ct_t = enc[:nct], enc[nct:]
    ss_pq = _ml_decaps(k.ml, ct_pq, dk_pq)
    ss_t = _grp_dh(k.grp, dk_t, ct_t, check_zero=False)
    return _hyb_combine(k, ss_pq, ss_t, ct_t, ek[k.ml.PUBLICKEYBYTES:])


# ---- keys ----

def _public_from_private(k, sk):
    if k.kind == "dh":
        return _grp_pk(k.grp, sk)
    if k.kind == "mlkem":
        return _ml_keypair(k.ml, sk)[0]
    return _hyb_expand(k, sk)[0]


def _validate_public(k, pk):
    if not isinstance(pk, (bytes, bytearray, memoryview)) or len(pk) != k.npk:
        return False
    pk = bytes(pk)
    if k.kind == "dh":
        return bool(k.grp.validate_public(pk))
    if k.kind == "mlkem":
        return bool(k.ml.check_pk(pk))
    nek = k.ml.PUBLICKEYBYTES
    return bool(k.ml.check_pk(pk[:nek])) and bool(k.grp.validate_public(pk[nek:]))


def hpke_public_from_private(kem, sk):
    """``pk(sk)``. ``HpkeError`` (ERR_KEY) if ``sk`` is not a valid private key."""
    k = _kem(kem)
    return _public_from_private(k, _key(sk, k.nsk, "private key"))


def hpke_deserialize_public_key(kem, data):
    """DeserializePublicKey with the validation of RFC 9180 section 7.1.4; returns the key."""
    k = _kem(kem)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise HpkeError(ERR_FAIL, "public key must be bytes")
    if not _validate_public(k, data):
        raise HpkeError(ERR_KEY, "invalid public key")
    return bytes(data)


def hpke_deserialize_private_key(kem, data):
    """DeserializePrivateKey: checks length and range; returns the key."""
    hpke_public_from_private(kem, data)
    return bytes(data)


def hpke_derive_key_pair(kem, ikm):
    """DeriveKeyPair(ikm) -> ``(pk, sk)`` (RFC 9180 section 7.1.3; draft-ietf-hpke-pq-05).

    ``ikm`` is secret and should have at least Nsk bytes of entropy. The length is enforced
    for every KEM, as a hardening: ``len(ikm) < hpke_kem_nsk(kem)`` raises ``HpkeError`` with
    ``ERR_FAIL`` (Nsk = 32 for P-256, X25519 and the hybrid KEMs, 48 for P-384, 64 for ML-KEM;
    RFC 9180 section 7.1.3: "the ikm parameter given to DeriveKeyPair() SHOULD have length at
    least Nsk").

    The caller's duty, RFC 9180 section 9.2.3: "An ikm input to DeriveKeyPair() (Section 7.1.3)
    MUST NOT be reused elsewhere, in particular not with DeriveKeyPair() of a different KEM."
    Use an ``ikm`` for one key pair of one KEM only."""
    k = _kem(kem)
    ikm = _b(ikm, "ikm")
    if k.kind == "dh":
        return _dhkem_derive(k, ikm)
    sk = _pq_derive_seed(k, ikm)
    return _public_from_private(k, sk), sk


def _random(n):
    try:
        r = randombytes(n)
    except Exception:
        raise HpkeError(ERR_RNG, "random number generator failed") from None
    if not isinstance(r, (bytes, bytearray)) or len(r) != n:
        raise HpkeError(ERR_RNG, "random number generator failed")
    return bytes(r)


def hpke_generate_key_pair(kem):
    """GenerateKeyPair() -> ``(pk, sk)``; one call of ``randombytes`` (Nsk bytes)."""
    k = _kem(kem)
    rnd = _random(k.nsk)
    if k.kind == "dh":
        return _dhkem_derive(k, rnd)
    return _public_from_private(k, rnd), rnd


def hpke_kem_encap_derand(kem, pkR, skS, ikmE):
    """Encap / AuthEncap (``skS`` not None) with caller-supplied randomness -> ``(shared_secret, enc)``."""
    k = _kem(kem)
    if skS is not None and k.kind != "dh":
        raise HpkeError(ERR_UNSUPPORTED, "this KEM has no authenticated encapsulation")
    pkR = _key(pkR, k.npk, "recipient public key")
    if skS is not None:
        skS = _key(skS, k.nsk, "sender private key")
    ikmE = _b(ikmE, "ikmE")
    if k.kind == "dh":
        return _dhkem_encap(k, pkR, skS, ikmE)
    if len(ikmE) != k.nrandom:
        raise HpkeError(ERR_FAIL, "ikmE must be %d bytes" % k.nrandom)
    if k.kind == "mlkem":
        ct, ss = _ml_encaps(k.ml, pkR, ikmE)
        return ss, ct
    return _hyb_encap(k, pkR, ikmE)


def hpke_kem_decap(kem, enc, skR, pkS=None):
    """Decap / AuthDecap (``pkS`` not None) -> shared secret."""
    k = _kem(kem)
    if pkS is not None and k.kind != "dh":
        raise HpkeError(ERR_UNSUPPORTED, "this KEM has no authenticated encapsulation")
    enc = _key(enc, k.nenc, "enc")
    skR = _key(skR, k.nsk, "recipient private key")
    if pkS is not None:
        pkS = _key(pkS, k.npk, "sender public key")
    if k.kind == "dh":
        return _dhkem_decap(k, enc, skR, pkS)
    if k.kind == "mlkem":
        return _ml_decaps(k.ml, enc, _ml_keypair(k.ml, skR)[1])
    return _hyb_decap(k, enc, skR)


# ---- key schedule and context ----

def _check_schedule_inputs(kdf, mode, info, psk, psk_id):
    if mode not in (MODE_BASE, MODE_PSK, MODE_AUTH, MODE_AUTH_PSK):
        raise HpkeError(ERR_FAIL, "unknown mode")
    want = mode in (MODE_PSK, MODE_AUTH_PSK)
    if bool(psk) != bool(psk_id):
        raise HpkeError(ERR_FAIL, "inconsistent PSK inputs: psk and psk_id go together")
    if bool(psk) != want:
        raise HpkeError(ERR_FAIL, "PSK input missing" if want else "PSK input provided when not needed")
    if psk and len(psk) < MIN_PSKBYTES:
        raise HpkeError(ERR_FAIL, "a PSK must be at least 32 bytes")
    nh, h, xof = _KDFS[kdf]
    if xof is not None:
        if max(len(psk), len(psk_id), len(info)) > ONESTAGE_MAX_INPUT:
            raise HpkeError(ERR_FAIL, "psk, psk_id and info are limited to 65535 bytes with a one-stage KDF")
    elif h == "sha256":
        if len(psk) > _SHA256_MAX_PSK or len(psk_id) > _SHA256_MAX_PSK_ID or len(info) > _SHA256_MAX_INFO:
            raise HpkeError(ERR_FAIL, "input too long")


class HpkeKatTrace:
    """Intermediate values of the two-stage key schedule (for known-answer tests; secret)."""

    def __init__(self):
        self.key_schedule_context = b""
        self.secret = b""


class HpkeContext:
    """An encryption context (RFC 9180 section 5.2). Create it with ``hpke_setup_sender`` /
    ``hpke_setup_receiver``. Do not copy a sender context: two copies reuse nonces."""

    def __init__(self, suite, role, key, base_nonce, exporter_secret):
        self._suite, self._role = suite, role
        self._key, self._base_nonce, self._exporter_secret = key, base_nonce, exporter_secret
        self._seq = 0

    def __copy__(self):
        raise NcError("hpke: a context must not be copied (nonce reuse)")

    def __deepcopy__(self, memo):
        raise NcError("hpke: a context must not be copied (nonce reuse)")

    def __reduce__(self):
        raise NcError("hpke: a context must not be pickled (nonce reuse)")

    @property
    def role(self):
        """ROLE_SENDER, ROLE_RECEIVER, or 0 after ``clear``."""
        return self._role

    @property
    def seq(self):
        """Number of messages processed = next sequence number."""
        return self._seq

    @property
    def suite(self):
        return self._suite

    def _nonce(self):
        return (int.from_bytes(self._base_nonce, "big") ^ self._seq).to_bytes(NN, "big")

    def _aead_ready(self, role):
        if self._role != role:
            raise HpkeError(ERR_FAIL, "wrong role or cleared context")
        if self._suite.aead == AEAD_EXPORT_ONLY:
            raise HpkeError(ERR_UNSUPPORTED, "export-only context")
        if self._seq >= _SEQ_MAX:
            raise HpkeError(ERR_LIMIT, "message limit reached")

    def seal(self, aad, pt):
        """ContextS.Seal -> ``ciphertext || tag``. The sequence number advances only on success.

        The caller's duty, RFC 9180 section 9.7.1: "Whatever information is used to determine
        the ordering of HPKE-encrypted messages SHOULD be included in the associated data passed
        to ContextS.Seal() and ContextR.Open()." Put the message number into ``aad``, on both
        sides."""
        aad, pt = _b(aad, "aad"), _b(pt, "plaintext")
        self._aead_ready(ROLE_SENDER)
        try:
            if self._suite.aead == AEAD_CHACHA20_POLY1305:
                ct = _aead.aead_chacha20_poly1305_seal(self._key, self._nonce(), aad, pt)
            else:
                ct = _aead.aead_aes_gcm_seal(self._key, self._nonce(), aad, pt)
        except NcError:
            raise HpkeError(ERR_FAIL, "seal failed") from None
        self._seq += 1
        return ct

    def open(self, aad, ct):
        """ContextR.Open -> plaintext. On failure (ERR_OPEN) nothing is released, the sequence
        number is unchanged and the context stays usable."""
        aad, ct = _b(aad, "aad"), _b(ct, "ciphertext")
        self._aead_ready(ROLE_RECEIVER)
        try:
            if self._suite.aead == AEAD_CHACHA20_POLY1305:
                pt = _aead.aead_chacha20_poly1305_open(self._key, self._nonce(), aad, ct)
            else:
                pt = _aead.aead_aes_gcm_open(self._key, self._nonce(), aad, ct)
        except NcError:
            raise HpkeError(ERR_OPEN, "ciphertext authentication failed") from None
        self._seq += 1
        return pt

    def export(self, exporter_context, outlen):
        """Context.Export -> ``outlen`` secret bytes. Not replay protected."""
        exporter_context = _b(exporter_context, "exporter_context")
        if self._role not in (ROLE_SENDER, ROLE_RECEIVER):
            raise HpkeError(ERR_FAIL, "cleared context")
        if not isinstance(outlen, int) or outlen < 0:
            raise HpkeError(ERR_FAIL, "bad output length")
        nh, h, xof = _KDFS[self._suite.kdf]
        sid = _suite_id(self._suite)
        if xof is None:
            if outlen > 255 * nh or (h == "sha256" and len(exporter_context) > _SHA256_MAX_EXPCTX):
                raise HpkeError(ERR_FAIL, "export length above 255 * Nh")
            return _labeled_expand(h, self._exporter_secret, sid, b"sec", exporter_context, outlen)
        return _labeled_derive(xof, self._exporter_secret, sid, b"sec", exporter_context, outlen)

    def clear(self):
        """Drop the keys; every later call fails. (Python cannot wipe immutable bytes.)"""
        self._key = self._base_nonce = self._exporter_secret = b""
        self._seq = 0
        self._role = 0


def _suite_id(s):
    return b"HPKE" + s.kem.to_bytes(2, "big") + s.kdf.to_bytes(2, "big") + s.aead.to_bytes(2, "big")


def hpke_key_schedule(suite, role, mode, shared_secret, info=b"", psk=b"", psk_id=b"", trace=None):
    """KeySchedule<ROLE> (RFC 9180 section 5.1; one-stage form of draft-ietf-hpke-hpke-05) -> context."""
    s = _suite(suite)
    k = _KEMS[s.kem]
    if role not in (ROLE_SENDER, ROLE_RECEIVER):
        raise HpkeError(ERR_FAIL, "unknown role")
    shared_secret = _b(shared_secret, "shared secret")
    if len(shared_secret) != k.nsecret:
        raise HpkeError(ERR_FAIL, "shared secret must be %d bytes" % k.nsecret)
    info, psk, psk_id = _b(info, "info"), _b(psk, "psk"), _b(psk_id, "psk_id")
    _check_schedule_inputs(s.kdf, mode, info, psk, psk_id)
    if mode in (MODE_AUTH, MODE_AUTH_PSK) and k.kind != "dh":
        raise HpkeError(ERR_UNSUPPORTED, "this KEM has no Auth mode")
    nk = _AEADS[s.aead]
    nn = NN if nk else 0
    nh, h, xof = _KDFS[s.kdf]
    sid = _suite_id(s)
    if xof is None:
        ksc = bytes([mode]) + _labeled_extract(h, b"", sid, b"psk_id_hash", psk_id) \
            + _labeled_extract(h, b"", sid, b"info_hash", info)
        secret = _labeled_extract(h, shared_secret, sid, b"secret", psk)
        key = _labeled_expand(h, secret, sid, b"key", ksc, nk)
        base_nonce = _labeled_expand(h, secret, sid, b"base_nonce", ksc, nn)
        exporter_secret = _labeled_expand(h, secret, sid, b"exp", ksc, nh)
        if trace is not None:
            trace.key_schedule_context, trace.secret = ksc, secret
    else:
        secrets = len(psk).to_bytes(2, "big") + psk + len(shared_secret).to_bytes(2, "big") + shared_secret
        context = bytes([mode]) + len(psk_id).to_bytes(2, "big") + psk_id + len(info).to_bytes(2, "big") + info
        secret = _labeled_derive(xof, secrets, sid, b"secret", context, nk + nn + nh)
        key, base_nonce, exporter_secret = secret[:nk], secret[nk:nk + nn], secret[nk + nn:]
        if trace is not None:
            trace.key_schedule_context, trace.secret = b"", b""
    return HpkeContext(s, role, key, base_nonce, exporter_secret)


def _setup_checks(suite, mode, info, psk, psk_id, auth_key):
    s = _suite(suite)
    k = _KEMS[s.kem]
    info, psk, psk_id = _b(info, "info"), _b(psk, "psk"), _b(psk_id, "psk_id")
    _check_schedule_inputs(s.kdf, mode, info, psk, psk_id)
    if mode in (MODE_AUTH, MODE_AUTH_PSK):
        if k.kind != "dh":
            raise HpkeError(ERR_UNSUPPORTED, "this KEM has no Auth mode; use the PSK mode or a signature")
        if auth_key is None:
            raise HpkeError(ERR_FAIL, "the Auth modes need the sender's key")
    elif auth_key is not None:
        raise HpkeError(ERR_FAIL, "sender key given outside the Auth modes")
    return s, k, info, psk, psk_id


def _setup_sender(suite, mode, pkR, info, psk, psk_id, skS, ikmE):
    s, k, info, psk, psk_id = _setup_checks(suite, mode, info, psk, psk_id, skS)
    if ikmE is None:
        if not isinstance(pkR, (bytes, bytearray, memoryview)):
            raise HpkeError(ERR_FAIL, "recipient public key must be bytes")
        if not _validate_public(k, pkR):  # before randomness is drawn
            raise HpkeError(ERR_KEY, "invalid recipient public key")
        ikmE = _random(k.nrandom)
    ss, enc = hpke_kem_encap_derand(s.kem, pkR, skS, ikmE)
    return enc, hpke_key_schedule(s, ROLE_SENDER, mode, ss, info, psk, psk_id)


def hpke_setup_sender(suite, mode, pkR, info=b"", psk=b"", psk_id=b"", skS=None):
    """Setup<MODE>S -> ``(enc, sender context)``. ``psk`` and ``psk_id`` both empty (Base, Auth)
    or both non-empty (PSK, AuthPSK; at least 32 bytes of PSK); ``skS`` only in the Auth modes.

    Lengths: ``psk``, ``psk_id`` and ``info`` are accepted up to the limits of RFC 9180 table 4
    (HKDF-SHA256: about 2^61 bytes; one-stage KDFs: ``ONESTAGE_MAX_INPUT``). RFC 9180 section
    7.2.1: "The RECOMMENDED limit for these values is 64 bytes. This would enable
    interoperability with implementations that statically allocate memory for these inputs to
    avoid memory allocations." This library does not impose 64 bytes, so that it can talk to
    every peer that uses longer values; a caller that must interoperate with such
    implementations keeps ``psk``, ``psk_id``, ``info`` and the exporter context within 64
    bytes."""
    return _setup_sender(suite, mode, pkR, info, psk, psk_id, skS, None)


def hpke_setup_sender_derand(suite, mode, pkR, info, psk, psk_id, skS, ikmE):
    """The same with caller-supplied encapsulation randomness ``ikmE``. FOR KNOWN-ANSWER TESTS:
    ``ikmE`` must be fresh, uniform and secret for every call. DHKEM: at least Nsk bytes
    (shorter: ``ERR_FAIL``); other KEMs: exactly ``hpke_kem_nrandom(kem)`` bytes."""
    return _setup_sender(suite, mode, pkR, info, psk, psk_id, skS, _b(ikmE, "ikmE"))


def hpke_setup_receiver(suite, mode, enc, skR, info=b"", psk=b"", psk_id=b"", pkS=None):
    """Setup<MODE>R -> receiver context. ``pkS`` only in the Auth modes."""
    s, k, info, psk, psk_id = _setup_checks(suite, mode, info, psk, psk_id, pkS)
    ss = hpke_kem_decap(s.kem, enc, skR, pkS)
    return hpke_key_schedule(s, ROLE_RECEIVER, mode, ss, info, psk, psk_id)


def hpke_context_seal(ctx, aad, pt):
    return ctx.seal(aad, pt)


def hpke_context_open(ctx, aad, ct):
    return ctx.open(aad, ct)


def hpke_context_export(ctx, outlen, exporter_context):
    return ctx.export(exporter_context, outlen)


def hpke_context_clear(ctx):
    if ctx is not None:
        ctx.clear()


# ---- single-shot (RFC 9180 section 6.1) ----

def _seal_any(suite, mode, pkR, info, aad, pt, psk, psk_id, skS):
    if _suite(suite).aead == AEAD_EXPORT_ONLY:
        raise HpkeError(ERR_UNSUPPORTED, "export-only suite")
    aad, pt = _b(aad, "aad"), _b(pt, "plaintext")
    enc, ctx = hpke_setup_sender(suite, mode, pkR, info, psk, psk_id, skS)
    try:
        return enc, ctx.seal(aad, pt)
    finally:
        ctx.clear()


def _open_any(suite, mode, enc, skR, info, aad, ct, psk, psk_id, pkS):
    if _suite(suite).aead == AEAD_EXPORT_ONLY:
        raise HpkeError(ERR_UNSUPPORTED, "export-only suite")
    aad, ct = _b(aad, "aad"), _b(ct, "ciphertext")
    ctx = hpke_setup_receiver(suite, mode, enc, skR, info, psk, psk_id, pkS)
    try:
        return ctx.open(aad, ct)
    finally:
        ctx.clear()


def hpke_seal(suite, pkR, info, aad, pt):
    """Base mode: encrypt one message to ``pkR`` -> ``(enc, ciphertext || tag)``."""
    return _seal_any(suite, MODE_BASE, pkR, info, aad, pt, b"", b"", None)


def hpke_open(suite, enc, skR, info, aad, ct):
    """Base mode: decrypt one message -> plaintext; ``HpkeError`` if it does not verify."""
    return _open_any(suite, MODE_BASE, enc, skR, info, aad, ct, b"", b"", None)


def hpke_seal_psk(suite, pkR, info, aad, pt, psk, psk_id):
    return _seal_any(suite, MODE_PSK, pkR, info, aad, pt, psk, psk_id, None)


def hpke_open_psk(suite, enc, skR, info, aad, ct, psk, psk_id):
    return _open_any(suite, MODE_PSK, enc, skR, info, aad, ct, psk, psk_id, None)


def _auth_key(key, what):
    if key is None:
        raise HpkeError(ERR_FAIL, "%s is required" % what)
    return key


def hpke_seal_auth(suite, pkR, info, aad, pt, skS):
    """Auth mode (DHKEMs only); subject to key-compromise impersonation (RFC 9180 section 9.1.1)."""
    return _seal_any(suite, MODE_AUTH, pkR, info, aad, pt, b"", b"", _auth_key(skS, "skS"))


def hpke_open_auth(suite, enc, skR, info, aad, ct, pkS):
    return _open_any(suite, MODE_AUTH, enc, skR, info, aad, ct, b"", b"", _auth_key(pkS, "pkS"))


def hpke_seal_auth_psk(suite, pkR, info, aad, pt, psk, psk_id, skS):
    return _seal_any(suite, MODE_AUTH_PSK, pkR, info, aad, pt, psk, psk_id, _auth_key(skS, "skS"))


def hpke_open_auth_psk(suite, enc, skR, info, aad, ct, psk, psk_id, pkS):
    return _open_any(suite, MODE_AUTH_PSK, enc, skR, info, aad, ct, psk, psk_id, _auth_key(pkS, "pkS"))
