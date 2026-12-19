"""HQC (Hamming Quasi-Cyclic) KEM: HQC-1, HQC-3, HQC-5.

Port of ``src/hqc`` (C API: ``include/nc_hqc.h``), i.e. of the official HQC reference
implementation v5.1.1. One namespace per parameter set:

    from newciphers.hqc import hqc_1, hqc_3, hqc_5

    pk, sk = hqc_1.keypair()
    ct, ss = hqc_1.encaps(pk)
    ss2 = hqc_1.decaps(ct, sk)          # == ss

Size constants: ``PUBLICKEYBYTES``, ``SECRETKEYBYTES``, ``CIPHERTEXTBYTES``, ``BYTES``.
``keypair`` and ``encaps`` draw from ``newciphers.common.randombytes``. ``decaps`` uses
implicit rejection: an invalid ciphertext of the right length yields a pseudorandom shared
secret, not an error. Inputs of the wrong type or length raise ``NcError``.
"""

from .core import Hqc, hqc_1, hqc_3, hqc_5

__all__ = ["Hqc", "hqc_1", "hqc_3", "hqc_5"]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
