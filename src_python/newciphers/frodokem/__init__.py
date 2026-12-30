"""FrodoKEM (standard, salted variant): FrodoKEM-640/976/1344 with AES or SHAKE.

Binding of ``src/frodokem`` (C API: ``include/nc_frodokem.h``), the official FrodoKEM
implementation PQCrypto-LWEKE v1.1. This package has no pure-Python port yet: every operation
runs in the C library through the native backend, and the backend ``pure`` raises an error for
it. One namespace per parameter set, created when the package is wired:

    from newciphers import frodokem

    p = frodokem.frodokem_640_aes        # also _640_shake, _976_aes, _976_shake, _1344_...
    pk, sk = p.keypair()
    ct, ss = p.encaps(pk)
    ss2 = p.decaps(ct, sk)               # == ss

``keypair`` and ``encaps`` draw from the library RNG (``newciphers.common.set_randombytes_hook``
replaces it). ``decaps`` uses implicit rejection: an invalid ciphertext of the right length
yields a pseudorandom shared secret, not an error. Inputs of the wrong type or length raise
``NcError``.
"""

__all__ = []

# Route the public operations of this package through the selected backend. Without a pure
# port, the parameter sets are the native-only objects of newciphers._native._schemes.
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
