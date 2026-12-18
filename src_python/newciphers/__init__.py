"""newciphers: a pure-Python port of the libnewciphers C library.

Each scheme lives in its own subpackage (``newciphers.mlkem``, ``newciphers.hqc``, ...).
Shared helpers (RNG, NIST CTR_DRBG, AES, errors) live in ``newciphers.common``.

Pure Python cannot be made constant-time. This port is for study, testing and
interoperability, not for protecting secrets.
"""

__version__ = "0.1.0"
