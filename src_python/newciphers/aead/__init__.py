"""Classical authenticated encryption and key wrapping: port of ``src/aead`` (C API:
``include/nc_aead.h``); see README.md.

AES-GCM (NIST SP 800-38D; AES-128/192/256, AES-256-GCM is the default choice):

- ``aead_aes_gcm_encrypt(key, nonce, aad, pt, taglen=16) -> (ct, tag)``     96-bit nonce
- ``aead_aes_gcm_decrypt(key, nonce, aad, ct, tag) -> pt``
- ``aead_aes_gcm_encrypt_iv(key, iv, aad, pt, taglen=16)``, ``aead_aes_gcm_decrypt_iv(...)``
  IV of any length from 1 byte (interoperability only)
- ``aead_aes_gcm_seal(key, nonce, aad, pt) -> ct || tag``, ``aead_aes_gcm_open(key, nonce, aad, data) -> pt``

ChaCha20-Poly1305 (RFC 8439):

- ``aead_chacha20_poly1305_encrypt(key, nonce, aad, pt) -> (ct, tag)``, ``..._decrypt(key, nonce, aad, ct, tag) -> pt``
- ``aead_chacha20_poly1305_seal(...)``, ``aead_chacha20_poly1305_open(...)``
- ``aead_chacha20_xor(key, nonce, counter, data)``, ``aead_poly1305(key, msg)``  (sharp edges: read their docs)

AES Key Wrap (NIST SP 800-38F; RFC 3394 and RFC 5649):

- ``aead_aes_kw_wrap(kek, pt)``, ``aead_aes_kw_unwrap(kek, ct)``
- ``aead_aes_kwp_wrap(kek, pt)``, ``aead_aes_kwp_unwrap(kek, ct)``

Nonce helper: ``aead_noncegen_init_deterministic(fixed)``, ``aead_noncegen_init_random()``,
``aead_noncegen_next(g)``, ``aead_random_nonce()``.

NONCE REUSE IS CATASTROPHIC for both AEADs: a nonce must never be used twice with one key. The
encrypt functions cannot detect reuse; that is the caller's responsibility unless the nonce
generator is used (one per key).

Invalid parameters and a failed tag or integrity check raise ``NcError`` (no plaintext is
returned). ``None`` stands for an empty byte string.

With the default backend every function is one call of the C library; this pure code runs only
with ``NEWCIPHERS_BACKEND=pure`` (see ``newciphers.backend``).
"""

from .core import (
    AES128_KEYBYTES,
    AES192_KEYBYTES,
    AES256_KEYBYTES,
    AES_GCM_KEYBYTES,
    AES_GCM_MAX_AAD_BYTES,
    AES_GCM_MAX_IV_BYTES,
    AES_GCM_MAX_PT_BYTES,
    AES_GCM_MINTAGBYTES,
    AES_GCM_NONCEBYTES,
    AES_GCM_TAGBYTES,
    AES_KW_MAX_PT_BYTES,
    AES_KW_MIN_PT_BYTES,
    AES_KW_OVERHEAD,
    AES_KWP_MAX_PT_BYTES,
    CHACHA20_POLY1305_KEYBYTES,
    CHACHA20_POLY1305_MAX_PT_BYTES,
    CHACHA20_POLY1305_NONCEBYTES,
    CHACHA20_POLY1305_TAGBYTES,
    NONCE_COUNTERBYTES,
    NONCE_FIXEDBYTES,
    NONCE_MAX_DETERMINISTIC,
    NONCE_MAX_RANDOM,
    NONCEBYTES,
    AeadNoncegen,
    aead_aes_gcm_decrypt,
    aead_aes_gcm_decrypt_iv,
    aead_aes_gcm_encrypt,
    aead_aes_gcm_encrypt_iv,
    aead_aes_gcm_open,
    aead_aes_gcm_seal,
    aead_aes_kw_unwrap,
    aead_aes_kw_wrap,
    aead_aes_kwp_unwrap,
    aead_aes_kwp_wrap,
    aead_chacha20_poly1305_decrypt,
    aead_chacha20_poly1305_encrypt,
    aead_chacha20_poly1305_open,
    aead_chacha20_poly1305_seal,
    aead_chacha20_xor,
    aead_noncegen_init_deterministic,
    aead_noncegen_init_random,
    aead_noncegen_next,
    aead_poly1305,
    aead_random_nonce,
    aes_kwp_ctbytes,
)

__all__ = [
    "AES128_KEYBYTES", "AES192_KEYBYTES", "AES256_KEYBYTES", "AES_GCM_KEYBYTES", "AES_GCM_NONCEBYTES",
    "AES_GCM_TAGBYTES", "AES_GCM_MINTAGBYTES", "AES_GCM_MAX_PT_BYTES", "AES_GCM_MAX_AAD_BYTES",
    "AES_GCM_MAX_IV_BYTES", "CHACHA20_POLY1305_KEYBYTES", "CHACHA20_POLY1305_NONCEBYTES",
    "CHACHA20_POLY1305_TAGBYTES", "CHACHA20_POLY1305_MAX_PT_BYTES", "AES_KW_OVERHEAD",
    "AES_KW_MIN_PT_BYTES", "AES_KW_MAX_PT_BYTES", "AES_KWP_MAX_PT_BYTES", "NONCEBYTES",
    "NONCE_FIXEDBYTES", "NONCE_COUNTERBYTES", "NONCE_MAX_DETERMINISTIC", "NONCE_MAX_RANDOM",
    "AeadNoncegen",
    "aead_aes_gcm_encrypt", "aead_aes_gcm_decrypt", "aead_aes_gcm_encrypt_iv", "aead_aes_gcm_decrypt_iv",
    "aead_aes_gcm_seal", "aead_aes_gcm_open",
    "aead_chacha20_poly1305_encrypt", "aead_chacha20_poly1305_decrypt", "aead_chacha20_poly1305_seal",
    "aead_chacha20_poly1305_open", "aead_chacha20_xor", "aead_poly1305",
    "aead_aes_kw_wrap", "aead_aes_kw_unwrap", "aead_aes_kwp_wrap", "aead_aes_kwp_unwrap", "aes_kwp_ctbytes",
    "aead_noncegen_init_deterministic", "aead_noncegen_init_random", "aead_noncegen_next",
    "aead_random_nonce",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
