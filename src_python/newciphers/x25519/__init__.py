"""X25519 (RFC 7748): Diffie-Hellman on Curve25519, the classical half of the hybrid KEMs.

Port of ``src/x25519`` (C API: ``include/nc_x25519.h``). Arguments follow the C order,
without the output buffers; every input and output is 32 bytes:

- ``x25519_keypair() -> (pk, sk)``              sk = 32 random bytes, stored unclamped
- ``x25519_public_from_private(sk) -> pk``      X25519(sk, 9)
- ``x25519_shared_secret(sk, peer_pk) -> ss``   X25519(sk, peer_pk); raises ``NcError`` if the
  result is all zero (the check of RFC 7748 Sec. 6.1)
- ``x25519_shared_secret_raw(sk, peer_pk) -> ss``  the same without the check: a low-order
  peer key returns 32 zero bytes
- ``x25519_scalarmult(scalar, u) -> bytes``     the function X25519(k, u) of RFC 7748 Sec. 5
  (same computation as ``_raw``)
- ``x25519_check_nonzero(ss) -> bool``          ``True`` if ``ss`` is not all zero

Wrong types or lengths raise ``NcError``. X25519 alone is not post-quantum secure. This pure
port is not constant-time.
"""

from .core import (
    BYTES,
    PUBLICKEYBYTES,
    SCALARBYTES,
    SECRETKEYBYTES,
    x25519_check_nonzero,
    x25519_keypair,
    x25519_public_from_private,
    x25519_scalarmult,
    x25519_shared_secret,
    x25519_shared_secret_raw,
)

__all__ = [
    "PUBLICKEYBYTES",
    "SECRETKEYBYTES",
    "BYTES",
    "SCALARBYTES",
    "x25519_keypair",
    "x25519_public_from_private",
    "x25519_shared_secret",
    "x25519_shared_secret_raw",
    "x25519_scalarmult",
    "x25519_check_nonzero",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
