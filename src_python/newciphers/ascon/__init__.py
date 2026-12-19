"""Ascon (NIST SP 800-232): Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128.

Port of ``src/ascon`` (C API: ``include/nc_ascon.h``). Arguments follow the C order,
without the output buffers:

- ``ascon_aead128_encrypt(m, ad, npub, k) -> c``     c = ciphertext || 16-byte tag
- ``ascon_aead128_decrypt(c, ad, npub, k) -> m``     raises ``NcError`` if the tag is wrong
- ``ascon_hash256(data) -> bytes``                   32 bytes
- ``ascon_xof128(outlen, data) -> bytes``            any output length
- ``ascon_cxof128(outlen, data, cs) -> bytes``       customization string of at most 256 bytes
- ``ascon_aead128_encrypt_ex(m, ad, npub, k, taglen=16)`` / ``ascon_aead128_decrypt_ex(c, ...)``
  the SP 800-232 Sec. 4.2 options: tag truncated to 4..16 bytes, and nonce masking with a
  32-byte key K1 || K2
- ``AsconHash256`` (``update`` / ``final``), ``AsconXof128`` and ``AsconCxof128(cs)``
  (``absorb`` / ``squeeze``): incremental interfaces for inputs that come in pieces

Bad arguments raise ``NcError``. A (key, nonce) pair must never be reused for encryption.
"""

from .core import (
    AEAD128_KEYBYTES,
    AEAD128_MIN_TAGBYTES,
    AEAD128_NM_KEYBYTES,
    AEAD128_NONCEBYTES,
    AEAD128_TAGBYTES,
    CXOF128_MAX_CUSTOMBYTES,
    HASH256_BYTES,
    AsconCxof128,
    AsconHash256,
    AsconXof128,
    ascon_aead128_decrypt,
    ascon_aead128_decrypt_ex,
    ascon_aead128_encrypt,
    ascon_aead128_encrypt_ex,
    ascon_cxof128,
    ascon_hash256,
    ascon_xof128,
)

__all__ = [
    "AEAD128_KEYBYTES",
    "AEAD128_NONCEBYTES",
    "AEAD128_TAGBYTES",
    "HASH256_BYTES",
    "CXOF128_MAX_CUSTOMBYTES",
    "ascon_aead128_encrypt",
    "ascon_aead128_decrypt",
    "ascon_hash256",
    "ascon_xof128",
    "ascon_cxof128",
    "AEAD128_NM_KEYBYTES",
    "AEAD128_MIN_TAGBYTES",
    "ascon_aead128_encrypt_ex",
    "ascon_aead128_decrypt_ex",
    "AsconHash256",
    "AsconXof128",
    "AsconCxof128",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
