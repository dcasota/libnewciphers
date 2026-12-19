"""HMAC (FIPS 198-1 / RFC 2104) and HKDF (RFC 5869) behind the API of ``include/nc_kdf.h``.

The hash is chosen with an identifier of ``newciphers.hash`` (``hash.SHA256``, ``hash.SHA384``,
``hash.SHA512``, ``hash.SHA3_256`` ...; every fixed-length hash, not the XOFs). Arguments
follow the C order, without the output buffers:

- ``kdf_hmac(id, key, msg)``                    -> tag (``hash_digest_len(id)`` bytes)
- ``kdf_hmac_verify(id, tag, key, msg)``        -> ``bool`` (full or truncated tag)
- ``Hmac(id, key)``: ``update`` / ``final`` / ``final_verify(tag)`` / ``copy`` / ``clear``
- ``kdf_hkdf_extract(id, salt, ikm)``           -> PRK
- ``kdf_hkdf_expand(id, okmlen, prk, info)``    -> ``okmlen`` bytes
- ``kdf_hkdf(id, okmlen, salt, ikm, info)``     -> ``okmlen`` bytes

Bad arguments (unknown or XOF identifier, wrong types, tag length outside
``min(L/2, 16) .. L``, output above ``255 * HashLen``, PRK shorter than HashLen) raise
``NcError``.
"""

from .core import (
    HKDF_MAX_BLOCKS,
    HMAC_MAX_BYTES,
    Hmac,
    kdf_hkdf,
    kdf_hkdf_expand,
    kdf_hkdf_extract,
    kdf_hmac,
    kdf_hmac_verify,
)

__all__ = [
    "HMAC_MAX_BYTES",
    "HKDF_MAX_BLOCKS",
    "kdf_hmac",
    "kdf_hmac_verify",
    "Hmac",
    "kdf_hkdf_extract",
    "kdf_hkdf_expand",
    "kdf_hkdf",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
