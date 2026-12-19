"""Key encodings of libnewciphers (encoding layer of ``nc_keys``), pure Python port of
``../src/keys`` (API of ``include/nc_keys.h``).

- ``der``: a minimal, strict DER reader and writer (definite lengths, canonical encoding
  enforced) for exactly the structures needed here.
- ``spki_encode`` / ``spki_decode``: SubjectPublicKeyInfo (RFC 5280).
- ``pkcs8_encode`` / ``pkcs8_decode``: PKCS#8 PrivateKeyInfo / OneAsymmetricKey (RFC 5958) with
  the key formats of RFC 9935 (ML-KEM), RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA), RFC 8410 (X25519, Ed25519).
- ``pem``: the textual encoding of RFC 7468 (labels ``PUBLIC KEY`` and ``PRIVATE KEY``).
- ``Alg``, ``alg_info``: a stable identifier for every KEM and signature parameter set of the
  library, with name, object identifier and key lengths.
- ``check``: optional import checks that need the scheme (seed against expanded key, private
  against public key); the scheme packages are imported only when they are called.

HQC and the round-3 signature candidates have NO standard object identifier; none is invented
here. For them there is only the library's own raw container (``raw_encode``), which other
software does not read.

Not implemented: BER, X.509 certificates, CMS, JOSE/COSE, encrypted PKCS#8 (PBES2).

Errors are ``KeysError`` (a subclass of ``newciphers.common.NcError``) with a ``code``.

Not constant-time (``base64`` module, Python itself): for study, testing and interoperability
only. With the default backend the functions of this package are calls of the C library
(``nc_keys``, ``nc_keys_envelope``); this pure code runs only with ``NEWCIPHERS_BACKEND=pure``.
"""

from . import check, der, pem
# Key management layer (wrapped-key container, re-wrap, key hierarchy). The modules import
# HPKE, AES-KWP and HKDF only when one of their functions is called.
from . import envelope, hierarchy  # noqa: E402
from .alg import (
    ALGS,
    DH,
    KEM,
    SIG,
    SKFMT_CURVE,
    SKFMT_NONE,
    SKFMT_RAW,
    SKFMT_SEED_CHOICE,
    Alg,
    AlgInfo,
    alg_from_name,
    alg_from_oid,
    alg_info,
)
from .errors import KeysError
from .pkix import (
    BOTH,
    EXPANDED,
    RAW,
    RAW_HEADERBYTES,
    SEED,
    Pkcs8Raw,
    PrivateKey,
    SpkiRaw,
    pkcs8_decode,
    pkcs8_encode,
    pkcs8_parse,
    raw_decode,
    raw_encode,
    spki_decode,
    spki_encode,
    spki_parse,
)

__all__ = [
    "Alg", "AlgInfo", "ALGS", "alg_info", "alg_from_name", "alg_from_oid",
    "KEM", "SIG", "DH", "SKFMT_NONE", "SKFMT_SEED_CHOICE", "SKFMT_RAW", "SKFMT_CURVE",
    "KeysError", "der", "pem", "check", "envelope", "hierarchy",
    "SpkiRaw", "spki_parse", "spki_encode", "spki_decode",
    "Pkcs8Raw", "PrivateKey", "SEED", "EXPANDED", "BOTH", "RAW",
    "pkcs8_parse", "pkcs8_encode", "pkcs8_decode",
    "RAW_HEADERBYTES", "raw_encode", "raw_decode",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
