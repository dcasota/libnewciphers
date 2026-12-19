"""Optional import checks that need the scheme itself. The scheme packages are imported only
when one of these functions is called, so ``newciphers.keys`` on its own loads no scheme.

Each function takes a decoded ``PrivateKey`` of its scheme, checks everything that can be
checked and returns ``(public key, private key in the library's format)``.

- ``mlkem_import`` (RFC 9935 section 8, FIPS 203 section 7.3): seed -> KeyGen_internal;
  both -> the same and bytewise equal to expandedKey; expanded only -> hash check, then a
  pairwise consistency test (encapsulate, decapsulate, compare; draws randomness).
- ``mldsa_import`` (RFC 9881 section 8.2): seed -> KeyGen_internal; both -> bytewise equal;
  expanded only -> ``pk_from_sk`` (ranges, t0 and tr recomputed).
- ``slhdsa_import`` (FIPS 205): recomputes PK.root from the seeds (a full key generation; slow
  in pure Python, above all for the "s" parameter sets).

A public key in the OneAsymmetricKey must equal the derived one. A failed check raises
``KeysError("mismatch")``. The scheme operations run in whichever backend is selected
(``newciphers.backend``)."""

from ..common import NcError, ct_eq
from .alg import alg_info
from .errors import KeysError
from .pkix import BOTH, EXPANDED, RAW, SEED, PrivateKey


def _mismatch(what):
    return KeysError("mismatch", "inconsistent private key: " + what)


def _shape(key, family, forms, seed_len):
    if not isinstance(key, PrivateKey):
        raise KeysError("arg", "PrivateKey expected")
    a = alg_info(key.alg)
    if a is None or int(a.alg) >> 8 != family or key.form not in forms:
        raise KeysError("arg", "not a key of this scheme")
    need_seed = key.form in (SEED, BOTH)
    need_key = key.form != SEED
    if (need_seed and key.seed is None) or (need_key and key.key is None):
        raise KeysError("arg", "inconsistent key description")
    if (need_seed and len(key.seed) != seed_len) or (need_key and len(key.key) != a.sk_len) \
            or (key.public is not None and len(key.public) != a.pk_len):
        raise KeysError("length", "wrong key length")
    return a, need_seed, need_key


def _finish(key, pk, sk):
    if key.public is not None and not ct_eq(bytes(pk), bytes(key.public)):
        raise _mismatch("publicKey does not belong to the private key")
    return bytes(pk), bytes(sk)


def mlkem_import(key):
    """ML-KEM private-key import with consistency checks -> ``(pk, sk)``."""
    a, has_seed, has_key = _shape(key, 0x01, (SEED, EXPANDED, BOTH), 64)
    from .. import mlkem
    ps = getattr(mlkem, a.name)
    if has_seed:
        pk, sk = ps.keypair_derand(bytes(key.seed))
        if has_key and not ct_eq(bytes(sk), bytes(key.key)):
            raise _mismatch("seed and expandedKey")  # RFC 9935 section 8
    else:
        sk = bytes(key.key)
        if not ps.check_sk(sk):  # FIPS 203 section 7.3
            raise _mismatch("hash check H(ek)")
        off = a.sk_len - 64 - a.pk_len
        pk = sk[off:off + a.pk_len]  # dk = dk_PKE || ek || H(ek) || z
        # pairwise consistency: the only way to see that dk_PKE and ek belong together
        if not ps.check_pk(pk):  # FIPS 203 section 7.2 (encaps would refuse it)
            raise _mismatch("embedded encapsulation key")
        ct, ss1 = ps.encaps(pk)  # an RNG failure propagates unchanged
        ss2 = ps.decaps(ct, sk)
        if not ct_eq(bytes(ss1), bytes(ss2)):
            raise _mismatch("pairwise consistency test")
    return _finish(key, pk, sk)


def mldsa_import(key):
    """ML-DSA private-key import with consistency checks -> ``(pk, sk)``."""
    a, has_seed, has_key = _shape(key, 0x02, (SEED, EXPANDED, BOTH), 32)
    from .. import mldsa
    ps = getattr(mldsa, a.name)
    if has_seed:
        pk, sk = ps.keypair_internal(bytes(key.seed))
        if has_key and not ct_eq(bytes(sk), bytes(key.key)):
            raise _mismatch("seed and expandedKey")  # RFC 9881 section 8.2
    else:
        sk = bytes(key.key)
        try:
            pk = ps.pk_from_sk(sk)
        except NcError:
            raise _mismatch("t0 / tr / range check") from None
    return _finish(key, pk, sk)


def slhdsa_import(key):
    """SLH-DSA private-key import with a consistency check -> ``(pk, sk)``."""
    a, _, _ = _shape(key, 0x03, (RAW,), 0)
    from .. import slhdsa
    ps = slhdsa.PARAMETER_SETS[a.name[len("slhdsa_"):]]
    n = a.sk_len // 4
    sk_in = bytes(key.key)
    # sk = SK.seed || SK.prf || PK.seed || PK.root; recompute PK.root
    pk, sk = ps.keypair_internal(sk_in[:n], sk_in[n:2 * n], sk_in[2 * n:3 * n])
    if not ct_eq(bytes(sk), sk_in):
        raise _mismatch("PK.root")
    return _finish(key, pk, sk)
