"""newciphers: the Python package of the libnewciphers C library.

Each scheme lives in its own subpackage (``newciphers.mlkem``, ``newciphers.hqc``, ...).
Shared helpers (RNG, NIST CTR_DRBG, AES, errors) live in ``newciphers.common``.

Two backends sit behind one API (``newciphers.backend``):

- ``native`` (default): the operations run in the constant-time C library, loaded as the shared
  library ``newciphers_native`` (build it with ``src_python/native/build.py``). If it is missing,
  operations raise ``BackendUnavailableError``; nothing falls back to pure Python.
- ``pure``: a pure-Python port, bit-compatible with the C library. Pure Python cannot be made
  constant-time; this backend is for study, testing and interoperability, not for protecting
  secrets, and has to be selected explicitly (``NEWCIPHERS_BACKEND=pure``).
"""

__version__ = "0.1.0"

from . import backend  # noqa: E402,F401  (validates NEWCIPHERS_BACKEND at import)
