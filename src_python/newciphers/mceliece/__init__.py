"""Classic McEliece KEM: mceliece348864, 460896, 6688128, 6960119, 8192128 and their f variants.

Native only: the functions run in the C library (``src/mceliece``, C API
``include/nc_mceliece.h``, the vec implementation of libmceliece-20260622). There is no
pure-Python port yet, so the backend ``pure`` raises ``BackendError`` for every operation of this
package. One namespace per parameter set, named after the C suffix:

    from newciphers.mceliece import mceliece_6960119

    pk, sk = mceliece_6960119.keypair()
    ct, ss = mceliece_6960119.encaps(pk)
    ss2 = mceliece_6960119.decaps(ct, sk)        # == ss

Namespaces: ``mceliece_348864``, ``mceliece_348864f``, ``mceliece_460896``, ``mceliece_460896f``,
``mceliece_6688128``, ``mceliece_6688128f``, ``mceliece_6960119``, ``mceliece_6960119f``,
``mceliece_8192128``, ``mceliece_8192128f``. Size constants (``PUBLICKEYBYTES``,
``SECRETKEYBYTES``, ``CIPHERTEXTBYTES``, ``BYTES``) come from the loaded library. Public keys
have 261,120 to 1,357,824 bytes. ``decaps`` uses implicit rejection; for mceliece6960119{,f} a
public key or ciphertext whose padding bits are not zero raises ``NcError``.
"""

PARAMETER_SETS = {}     # filled by the wiring below with the native-only parameter sets

# Route the public operations of this package through the selected backend (newciphers.backend).
# Every parameter set of the C header becomes a native-only namespace of this module.
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)

__all__ = ["PARAMETER_SETS"] + sorted("mceliece_" + ps for ps in PARAMETER_SETS)
