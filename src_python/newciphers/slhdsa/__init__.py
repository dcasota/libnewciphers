"""SLH-DSA (FIPS 205), pure Python port of ``../src/slhdsa`` (API of ``include/nc_slhdsa.h``).

One object per parameter set, named like the C suffix: ``sha2_128s``, ``sha2_128f``,
``sha2_192s``, ``sha2_192f``, ``sha2_256s``, ``sha2_256f``, ``shake_128s``, ``shake_128f``,
``shake_192s``, ``shake_192f``, ``shake_256s``, ``shake_256f`` (also in the dict
``PARAMETER_SETS``, keyed by these names). Each offers

- ``keypair() -> (pk, sk)``
- ``sign(msg, sk) -> sig`` / ``verify(sig, msg, pk) -> bool``          pure, empty context, hedged
- ``sign_ctx(msg, ctx, sk)`` / ``sign_ctx_deterministic(msg, ctx, sk)`` / ``verify_ctx(sig, msg, ctx, pk)``
- ``hash_sign(msg, ctx, ph, sk)`` / ``hash_sign_deterministic(msg, ctx, ph, sk)`` /
  ``hash_verify(sig, msg, ctx, ph, pk)``                               HashSLH-DSA, ``ph`` a ``Prehash``
- ``keypair_internal(sk_seed, sk_prf, pk_seed) -> (pk, sk)``
- ``sign_internal(msg, sk, addrnd=None) -> sig`` / ``verify_internal(sig, msg, pk) -> bool``
- ``N``, ``PUBLICKEYBYTES``, ``SECRETKEYBYTES``, ``BYTES``

Not constant-time: for study, testing and interoperability only.
"""

from .slhdsa import (
    MAX_CONTEXTBYTES,
    PARAMETER_SETS,
    SLHDSA,
    Prehash,
    sha2_128f,
    sha2_128s,
    sha2_192f,
    sha2_192s,
    sha2_256f,
    sha2_256s,
    shake_128f,
    shake_128s,
    shake_192f,
    shake_192s,
    shake_256f,
    shake_256s,
)

__all__ = [
    "SLHDSA",
    "Prehash",
    "PARAMETER_SETS",
    "MAX_CONTEXTBYTES",
    "sha2_128s",
    "sha2_128f",
    "sha2_192s",
    "sha2_192f",
    "sha2_256s",
    "sha2_256f",
    "shake_128s",
    "shake_128f",
    "shake_192s",
    "shake_192f",
    "shake_256s",
    "shake_256f",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
