"""Accordion modes: HCTR2, CHCTR2 and an experimental HCTR2 over Rijndael-256.

Port of ``src/accordion`` (C API: ``include/nc_accordion.h``). None of these functions is
a NIST accordion (Acc128, Acc256 and BBBAcc are not specified yet); see README.md.

Every function has the form ``f(key, tweak, data) -> bytes`` and is length-preserving:

- ``accordion_hctr2_aes128_encrypt`` / ``_decrypt``   HCTR2 over AES-128 (16-byte key)
- ``accordion_hctr2_aes192_encrypt`` / ``_decrypt``   HCTR2 over AES-192 (24-byte key)
- ``accordion_hctr2_aes256_encrypt`` / ``_decrypt``   HCTR2 over AES-256 (32-byte key)
- ``accordion_chctr2_aes128_encrypt`` / ``_decrypt``  CHCTR2, key = K1 || K2 (32 bytes)
- ``accordion_chctr2_aes256_encrypt`` / ``_decrypt``  CHCTR2, key = K1 || K2 (64 bytes)
- ``accordion_hctr2_r256_encrypt`` / ``_decrypt``     EXPERIMENTAL, Rijndael-256 (32-byte key)

Bad arguments (key size, data shorter than one block, data or tweak above the mode's cap)
raise ``NcError``. There is no authentication tag: decrypting any input "succeeds".
"""

from .hctr2 import (
    CHCTR2_AES128_KEYBYTES,
    CHCTR2_AES256_KEYBYTES,
    CHCTR2_MAX_BITS_LOG2,
    CHCTR2_MAXBYTES,
    HCTR2_AES128_KEYBYTES,
    HCTR2_AES192_KEYBYTES,
    HCTR2_AES256_KEYBYTES,
    HCTR2_BLOCKBYTES,
    HCTR2_MAX_BITS_LOG2,
    HCTR2_MAXBYTES,
    HCTR2_MINBYTES,
    HCTR2_R256_BLOCKBYTES,
    HCTR2_R256_EXPERIMENTAL,
    HCTR2_R256_KEYBYTES,
    HCTR2_R256_MAXBYTES,
    HCTR2_R256_MINBYTES,
    accordion_chctr2_aes128_decrypt,
    accordion_chctr2_aes128_encrypt,
    accordion_chctr2_aes256_decrypt,
    accordion_chctr2_aes256_encrypt,
    accordion_hctr2_aes128_decrypt,
    accordion_hctr2_aes128_encrypt,
    accordion_hctr2_aes192_decrypt,
    accordion_hctr2_aes192_encrypt,
    accordion_hctr2_aes256_decrypt,
    accordion_hctr2_aes256_encrypt,
    accordion_hctr2_r256_decrypt,
    accordion_hctr2_r256_encrypt,
    get_caps,
    set_max_bits_log2,
)

__all__ = [n for n in dir() if n.startswith(("accordion_", "HCTR2_", "CHCTR2_"))] + [
    "get_caps",
    "set_max_bits_log2",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
