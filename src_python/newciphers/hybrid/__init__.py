"""Hybrid (post-quantum / traditional) key establishment. Port of ``src/hybrid``
(C API: ``include/nc_hybrid.h``).

``xwing``  -  X-Wing, draft-connolly-cfrg-xwing-kem-11 (PROVISIONAL: an Internet-Draft that may
change before publication). A general-purpose KEM: X25519 + ML-KEM-768 with a SHA3-256 combiner.

- ``keypair() -> (pk, sk)``                  sk is the 32-byte seed, pk is 1216 bytes
- ``keypair_derand(seed) -> (pk, sk)``       GenerateKeyPairDerand; ``sk == seed``
- ``derive_keypair(ikm) -> (pk, sk)``        HPKE DeriveKeyPair: seed = SHAKE256(ikm, 32);
                                             ikm of at least 32 bytes
- ``encaps(pk) -> (ct, ss)``                 ct is 1120 bytes, ss 32 bytes
- ``encaps_derand(pk, eseed) -> (ct, ss)``   EncapsulateDerand; eseed = m (32) || X25519 key (32)
- ``decaps(ct, sk) -> ss``

``x25519mlkem768``, ``secp256r1mlkem768``, ``secp384r1mlkem1024``  -  the TLS 1.3 hybrid groups
of RFC 10024 (August 2026). Key-agreement building blocks for a TLS stack: the result is the
plain concatenation of the two component secrets and must only be fed into the TLS 1.3 key
schedule (or another KDF), never used as a key. For general use take X-Wing or HPKE.

- ``keypair() -> (client_share, sk)``                 client; sk is the private state
- ``keypair_derand(coins) -> (client_share, sk)``     coins = ML-KEM d || z (64) || ECDH private key
- ``encaps(client_share) -> (server_share, ss)``      server
- ``encaps_derand(client_share, coins) -> (server_share, ss)``   coins = ML-KEM m (32) || ECDH private key
- ``decaps(server_share, sk) -> ss``                  client
- ``GROUP`` (TLS code point), ``PUBLICKEYBYTES`` = ``CLIENTSHAREBYTES``, ``CIPHERTEXTBYTES`` =
  ``SERVERSHAREBYTES``, ``SECRETKEYBYTES``, ``BYTES``, ``KEYPAIR_SEEDBYTES``, ``ENCAPS_SEEDBYTES``

Wrong types or lengths raise ``NcError``; so does every validation failure. This pure port is
not constant-time.
"""

from .core import (
    PARAMETER_SETS,
    XWING_LABEL,
    TlsHybridGroup,
    XWing,
    secp256r1mlkem768,
    secp384r1mlkem1024,
    x25519mlkem768,
    xwing,
)

__all__ = [
    "PARAMETER_SETS",
    "xwing",
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
