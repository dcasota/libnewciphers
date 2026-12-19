"""Elliptic-curve Diffie-Hellman on NIST P-256, P-384 and P-521: the classical half of the
hybrid key exchanges SecP256r1MLKEM768 and SecP384r1MLKEM1024.

Port of ``src/ecdh`` (C API: ``include/nc_ecdh.h``). One object per curve: ``p256``, ``p384``,
``p521`` (also ``PARAMETER_SETS["p256"]`` ...), each with

- ``keypair() -> (pk, sk)``                 d uniform in [1, n-1] by rejection sampling
- ``public_from_private(sk) -> pk``         Q = d * G
- ``shared_secret(sk, peer_pk) -> ss``      x-coordinate of d * Q (SP 800-56A Rev. 3 Sec. 5.7.1.2,
  RFC 8446 Sec. 7.4.2); the peer key is fully validated first, ``NcError`` if it is invalid
- ``validate_public(pk) -> bool``           full public-key validation (SP 800-56A Rev. 3
  Sec. 5.6.2.3.3)
- ``PUBLICKEYBYTES`` (65 / 97 / 133), ``SECRETKEYBYTES`` (32 / 48 / 66), ``BYTES`` (32 / 48 / 66)

Public keys are SEC 1 uncompressed points ``0x04 || X || Y``; private keys and shared secrets are
fixed-length big-endian byte strings. Wrong types or lengths raise ``NcError``.

Not implemented: ECDSA, compressed points, other curves. ECDH on these curves is broken by a
quantum computer (Shor's algorithm); it is here for hybrid key exchange. This pure port is not
constant-time.
"""

from .core import KEYPAIR_MAX_TRIES, PARAMETER_SETS, Curve, p256, p384, p521

__all__ = ["PARAMETER_SETS", "p256", "p384", "p521"]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
