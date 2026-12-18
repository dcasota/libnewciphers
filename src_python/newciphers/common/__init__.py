"""Shared foundation of the Python port (see ``PORTING.md``, section "Common API").

Public names:

- ``randombytes(n)``              random bytes (system RNG unless a hook is installed)
- ``set_randombytes_hook(fn)``    install / remove (``None``) a deterministic RNG
- ``NistCtrDrbg(seed48)``         the NIST AES-256 CTR_DRBG used by the KAT files
- ``aes``                         AES-128/192/256 (``aes.AES``, ``aes.ctr_keystream``, ``aes.ecb_encrypt``)
- ``ct_eq(a, b)``                 byte string comparison (``hmac.compare_digest``)
- ``NcError``                     the exception every scheme raises on failure
"""

from . import aes
from .ct import ct_eq
from .drbg import NistCtrDrbg
from .errors import NcError
from .rng import randombytes, set_randombytes_hook

__all__ = [
    "randombytes",
    "set_randombytes_hook",
    "NistCtrDrbg",
    "aes",
    "ct_eq",
    "NcError",
]
