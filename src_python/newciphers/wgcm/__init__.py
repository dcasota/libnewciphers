"""wGCM ("wide" GCM over Rijndael-256) - PROVISIONAL, not a NIST-specified construction.

Port of ``src/wgcm`` (C API: ``include/nc_wgcm.h``); see README.md for what is fixed by
whom. Key 32 bytes, IV exactly 24 bytes, tag 16, 24 or 32 bytes, three hash profiles.

- ``wgcm_encrypt(key, nonce, aad, pt, taglen) -> (ct, tag)``            default profile
- ``wgcm_decrypt(key, nonce, aad, ct, tag) -> pt``                      default profile
- ``wgcm_encrypt_profile(profile, key, nonce, aad, pt, taglen) -> (ct, tag)``
- ``wgcm_decrypt_profile(profile, key, nonce, aad, ct, tag) -> pt``
- ``wgcm_hash(profile, h, blocks) -> bytes``     the profile's raw 256-bit polynomial hash
- ``wgcm_ivgen_init_deterministic(fixed) -> WgcmIvgen``, ``wgcm_ivgen_init_random() -> WgcmIvgen``,
  ``wgcm_ivgen_next(g) -> iv``

Invalid parameters and a failed tag check raise ``NcError`` (no plaintext is returned).
"""

from .core import (
    BLOCKBYTES,
    FIXEDBYTES,
    INVOCBYTES,
    KEYBYTES,
    MAX_AAD_BLOCKS,
    MAX_INVOCATIONS,
    MAX_PT_BLOCKS,
    MAXTAGBYTES,
    NONCEBYTES,
    PROFILE_AVANZI,
    PROFILE_DEFAULT,
    PROFILE_DGGP,
    PROFILE_WGHASH,
    PROVISIONAL,
    WgcmIvgen,
    wgcm_decrypt,
    wgcm_decrypt_profile,
    wgcm_encrypt,
    wgcm_encrypt_profile,
    wgcm_hash,
    wgcm_ivgen_init_deterministic,
    wgcm_ivgen_init_random,
    wgcm_ivgen_next,
)

__all__ = [
    "PROVISIONAL", "KEYBYTES", "NONCEBYTES", "BLOCKBYTES", "MAXTAGBYTES", "FIXEDBYTES", "INVOCBYTES",
    "PROFILE_WGHASH", "PROFILE_DGGP", "PROFILE_AVANZI", "PROFILE_DEFAULT",
    "MAX_PT_BLOCKS", "MAX_AAD_BLOCKS", "MAX_INVOCATIONS",
    "WgcmIvgen", "wgcm_encrypt", "wgcm_decrypt", "wgcm_encrypt_profile", "wgcm_decrypt_profile",
    "wgcm_hash", "wgcm_ivgen_init_deterministic", "wgcm_ivgen_init_random", "wgcm_ivgen_next",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
