"""Rijndael-256: Rijndael with a 256-bit block and a 256-bit key (Nb = 8, Nk = 8, Nr = 14).

Port of ``src/rijndael256`` (C API: ``include/nc_rijndael256.h``). ShiftRows offsets are
(0, 1, 3, 4); the key expansion is the standard Rijndael one.

Two ways to use it:

- the class ``Rijndael256(key)`` with ``encrypt_block``, ``decrypt_block``,
  ``encrypt_blocks`` (many blocks at once, ECB, fast) and ``clear``;
- functions named like the C ones: ``rijndael256_init``, ``rijndael256_encrypt_block``,
  ``rijndael256_decrypt_block``, ``rijndael256_clear``.

Errors raise ``NcError``. This code uses table lookups: it is NOT constant-time.
"""

from .core import (
    BLOCKBYTES,
    KEYBYTES,
    ROUNDS,
    Rijndael256,
    rijndael256_clear,
    rijndael256_decrypt_block,
    rijndael256_encrypt_block,
    rijndael256_init,
)

__all__ = [
    "BLOCKBYTES",
    "KEYBYTES",
    "ROUNDS",
    "Rijndael256",
    "rijndael256_init",
    "rijndael256_encrypt_block",
    "rijndael256_decrypt_block",
    "rijndael256_clear",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
