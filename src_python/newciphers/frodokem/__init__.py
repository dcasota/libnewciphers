"""FrodoKEM (standard, salted variant): FrodoKEM-640/976/1344 with AES or SHAKE.

Port of ``src/frodokem`` (C API: ``include/nc_frodokem.h``), i.e. of the official FrodoKEM
implementation PQCrypto-LWEKE v1.1. One namespace per parameter set:

    from newciphers.frodokem import frodokem_640_aes      # also _640_shake, _976_*, _1344_*

    pk, sk = frodokem_640_aes.keypair()
    ct, ss = frodokem_640_aes.encaps(pk)
    ss2 = frodokem_640_aes.decaps(ct, sk)                  # == ss

Size constants: ``PUBLICKEYBYTES``, ``SECRETKEYBYTES``, ``CIPHERTEXTBYTES``, ``BYTES`` (the
shared secret: 16, 24 or 32 bytes). ``keypair`` and ``encaps`` draw from
``newciphers.common.randombytes`` (one call each). ``decaps`` uses implicit rejection: an
invalid ciphertext of the right length yields a pseudorandom shared secret, not an error.
Inputs of the wrong type or length raise ``NcError``. The ephemeral eFrodoKEM variants are
not part of the library.
"""

from .core import (
    PARAMETER_SETS,
    FrodoKem,
    frodokem_640_aes,
    frodokem_640_shake,
    frodokem_976_aes,
    frodokem_976_shake,
    frodokem_1344_aes,
    frodokem_1344_shake,
)

__all__ = [
    "FrodoKem", "PARAMETER_SETS",
    "frodokem_640_aes", "frodokem_640_shake",
    "frodokem_976_aes", "frodokem_976_shake",
    "frodokem_1344_aes", "frodokem_1344_shake",
]

# Route the public operations of this package through the selected backend: the C library by
# default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
