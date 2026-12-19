"""Ed25519, Ed25519ctx and Ed25519ph (RFC 8032): classical EdDSA signatures on edwards25519.

Port of ``src/ed25519`` (C API: ``include/nc_ed25519.h``). Arguments follow the C order,
without the output buffers and lengths:

- ``ed25519_keypair() -> (pk, sk)``                 sk = 32 random bytes (the seed)
- ``ed25519_keypair_derand(seed) -> (pk, sk)``      the same from a given seed; sk is the seed
- ``ed25519_public_from_private(sk) -> pk``
- ``ed25519_sign(msg, sk) -> sig``                  64 bytes, deterministic
- ``ed25519_verify(sig, msg, pk) -> bool``
- ``ed25519_sign_ctx(msg, ctx, sk)`` / ``ed25519_verify_ctx(sig, msg, ctx, pk)``   Ed25519ctx,
  context of 1 to 255 bytes
- ``ed25519_sign_ph(msg, ctx, sk)`` / ``ed25519_verify_ph(sig, msg, ctx, pk)``     Ed25519ph,
  the message is hashed with SHA-512 by the function, context of 0 to 255 bytes

The private key is the 32-byte seed of RFC 8032 (the CurvePrivateKey of RFC 8410). Wrong types,
a key of the wrong length or a bad context raise ``NcError``; a signature of the wrong length
is ``False``. Verification is strict and cofactorless (rules: ``core.py`` and the README).
Ed25519 is not post-quantum secure. This pure port is not constant-time.
"""

from .core import (
    BYTES,
    CTX_MAXBYTES,
    PUBLICKEYBYTES,
    SECRETKEYBYTES,
    SEEDBYTES,
    ed25519_keypair,
    ed25519_keypair_derand,
    ed25519_public_from_private,
    ed25519_sign,
    ed25519_sign_ctx,
    ed25519_sign_ph,
    ed25519_verify,
    ed25519_verify_ctx,
    ed25519_verify_ph,
)

__all__ = [
    "PUBLICKEYBYTES",
    "SECRETKEYBYTES",
    "SEEDBYTES",
    "BYTES",
    "CTX_MAXBYTES",
    "ed25519_keypair",
    "ed25519_keypair_derand",
    "ed25519_public_from_private",
    "ed25519_sign",
    "ed25519_verify",
    "ed25519_sign_ctx",
    "ed25519_verify_ctx",
    "ed25519_sign_ph",
    "ed25519_verify_ph",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
