"""ML-DSA (FIPS 204), pure Python port of ``../src/mldsa`` (API of ``include/nc_mldsa.h``).

One object per parameter set: ``mldsa_44``, ``mldsa_65``, ``mldsa_87``. Each offers

- ``keypair() -> (pk, sk)``                         ML-DSA.KeyGen (32 random bytes xi)
- ``sign(msg, sk) -> sig``                          pure ML-DSA, empty context, hedged
- ``verify(sig, msg, pk) -> bool``
- ``sign_ctx(msg, ctx, sk) -> sig``                 context string of 0..255 bytes
- ``verify_ctx(sig, msg, ctx, pk) -> bool``
- ``sign_ctx_deterministic(msg, ctx, sk) -> sig``   deterministic variant (rnd = 0^32)
- ``hash_sign_digest(ph, ctx, hashalg, sk) -> sig`` / ``hash_sign_digest_deterministic(...)`` /
  ``hash_verify_digest(sig, ph, ctx, hashalg, pk) -> bool``
                                                    HashML-DSA on the digest ph = PH(M),
                                                    ``hashalg`` a ``Prehash`` member
- ``compute_mu(msg, ctx, pk) -> mu`` / ``sign_extmu(mu, sk)`` /
  ``sign_extmu_deterministic(mu, sk)`` / ``verify_extmu(sig, mu, pk)``   external mu
- ``pk_from_sk(sk) -> pk``                          secret-key validation (raises ``NcError``)
- ``keypair_internal(xi) -> (pk, sk)``              ML-DSA.KeyGen_internal (key pair from the seed)
- ``sign_internal(mprime, rnd, sk) -> sig``         ML-DSA.Sign_internal on a formatted M'
- ``verify_internal(sig, mprime, pk) -> bool``      ML-DSA.Verify_internal
- ``PUBLICKEYBYTES``, ``SECRETKEYBYTES``, ``BYTES``

Not constant-time: for study, testing and interoperability only.
"""

from .mldsa import (
    CTX_MAXBYTES,
    MLDSA,
    MUBYTES,
    RNDBYTES,
    Prehash,
    SEEDBYTES,
    mldsa_44,
    mldsa_65,
    mldsa_87,
)

__all__ = [
    "MLDSA",
    "mldsa_44",
    "mldsa_65",
    "mldsa_87",
    "SEEDBYTES",
    "RNDBYTES",
    "CTX_MAXBYTES",
    "MUBYTES",
    "Prehash",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
