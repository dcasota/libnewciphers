"""ML-DSA (FIPS 204), pure Python port of ``../src/mldsa`` (API of ``include/nc_mldsa.h``).

One object per parameter set: ``mldsa_44``, ``mldsa_65``, ``mldsa_87``. Each offers

- ``keypair() -> (pk, sk)``                         ML-DSA.KeyGen (32 random bytes xi)
- ``sign(msg, sk) -> sig``                          pure ML-DSA, empty context, hedged
- ``verify(sig, msg, pk) -> bool``
- ``sign_ctx(msg, ctx, sk) -> sig``                 context string of 0..255 bytes
- ``verify_ctx(sig, msg, ctx, pk) -> bool``
- ``keypair_internal(xi) -> (pk, sk)``              ML-DSA.KeyGen_internal
- ``sign_internal(mprime, rnd, sk) -> sig``         ML-DSA.Sign_internal on a formatted M'
- ``verify_internal(sig, mprime, pk) -> bool``      ML-DSA.Verify_internal
- ``PUBLICKEYBYTES``, ``SECRETKEYBYTES``, ``BYTES``

Not constant-time: for study, testing and interoperability only.
"""

from .mldsa import (
    CTX_MAXBYTES,
    MLDSA,
    RNDBYTES,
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
]
