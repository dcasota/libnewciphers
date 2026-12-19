"""SHA-2 (FIPS 180-4), SHA-3 and SHAKE (FIPS 202) behind the API of ``include/nc_hash.h``.

``hashlib`` does the work; this package only gives it the names and rules of the C library.
Arguments follow the C order, without the output buffers:

- ``hash_sha224(data)``, ``hash_sha256``, ``hash_sha384``, ``hash_sha512``, ``hash_sha512_256``,
  ``hash_sha3_224``, ``hash_sha3_256``, ``hash_sha3_384``, ``hash_sha3_512``  -> digest
- ``hash_shake128(outlen, data)``, ``hash_shake256(outlen, data)``              -> ``outlen`` bytes
- generic layer by identifier (``HashId`` / the constants ``SHA256``, ``SHA3_256``, ``SHAKE128`` ...):
  ``hash_digest_len(id)``, ``hash_block_len(id)``, ``hash_digest(id, data)``,
  ``hash_xof(id, outlen, data)``
- ``Hash(id)``: incremental, ``update`` / ``final`` for hashes, ``update`` / ``squeeze`` for
  the XOFs, ``copy``, ``clear``

Bad arguments raise ``NcError``.
"""

from .core import (
    HASHLIB_SHA512_256,
    MAX_BLOCKBYTES,
    MAX_BYTES,
    SHA3_224,
    SHA3_224_BLOCKBYTES,
    SHA3_224_BYTES,
    SHA3_256,
    SHA3_256_BLOCKBYTES,
    SHA3_256_BYTES,
    SHA3_384,
    SHA3_384_BLOCKBYTES,
    SHA3_384_BYTES,
    SHA3_512,
    SHA3_512_BLOCKBYTES,
    SHA3_512_BYTES,
    SHA224,
    SHA224_BLOCKBYTES,
    SHA224_BYTES,
    SHA256,
    SHA256_BLOCKBYTES,
    SHA256_BYTES,
    SHA384,
    SHA384_BLOCKBYTES,
    SHA384_BYTES,
    SHA512,
    SHA512_256,
    SHA512_256_BLOCKBYTES,
    SHA512_256_BYTES,
    SHA512_BLOCKBYTES,
    SHA512_BYTES,
    SHAKE128,
    SHAKE128_BLOCKBYTES,
    SHAKE256,
    SHAKE256_BLOCKBYTES,
    Hash,
    HashId,
    hash_block_len,
    hash_digest,
    hash_digest_len,
    hash_sha3_224,
    hash_sha3_256,
    hash_sha3_384,
    hash_sha3_512,
    hash_sha224,
    hash_sha256,
    hash_sha384,
    hash_sha512,
    hash_sha512_256,
    hash_shake128,
    hash_shake256,
    hash_xof,
)

__all__ = [
    "HashId",
    "SHA224", "SHA256", "SHA384", "SHA512", "SHA512_256",
    "SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512", "SHAKE128", "SHAKE256",
    "SHA224_BYTES", "SHA256_BYTES", "SHA384_BYTES", "SHA512_BYTES", "SHA512_256_BYTES",
    "SHA3_224_BYTES", "SHA3_256_BYTES", "SHA3_384_BYTES", "SHA3_512_BYTES",
    "SHA224_BLOCKBYTES", "SHA256_BLOCKBYTES", "SHA384_BLOCKBYTES", "SHA512_BLOCKBYTES",
    "SHA512_256_BLOCKBYTES", "SHA3_224_BLOCKBYTES", "SHA3_256_BLOCKBYTES", "SHA3_384_BLOCKBYTES",
    "SHA3_512_BLOCKBYTES", "SHAKE128_BLOCKBYTES", "SHAKE256_BLOCKBYTES",
    "MAX_BYTES", "MAX_BLOCKBYTES", "HASHLIB_SHA512_256",
    "hash_sha224", "hash_sha256", "hash_sha384", "hash_sha512", "hash_sha512_256",
    "hash_sha3_224", "hash_sha3_256", "hash_sha3_384", "hash_sha3_512",
    "hash_shake128", "hash_shake256",
    "hash_digest_len", "hash_block_len", "hash_digest", "hash_xof",
    "Hash",
]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
