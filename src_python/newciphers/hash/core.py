"""SHA-2, SHA-3 and SHAKE behind the API of ``include/nc_hash.h``.

Nothing is re-implemented here: ``hashlib`` computes everything. The one exception is
SHA-512/256 on a Python build whose ``hashlib`` lacks it (``sha512t.py``).
"""

import enum
import hashlib

from ..common import NcError
from .sha512t import Sha512_256Pure


class HashId(enum.IntEnum):
    """Algorithm identifiers; the values equal the C enum ``nc_hash_id``."""

    SHA224 = 1
    SHA256 = 2
    SHA384 = 3
    SHA512 = 4
    SHA512_256 = 5
    SHA3_224 = 6
    SHA3_256 = 7
    SHA3_384 = 8
    SHA3_512 = 9
    SHAKE128 = 10
    SHAKE256 = 11


SHA224 = HashId.SHA224
SHA256 = HashId.SHA256
SHA384 = HashId.SHA384
SHA512 = HashId.SHA512
SHA512_256 = HashId.SHA512_256
SHA3_224 = HashId.SHA3_224
SHA3_256 = HashId.SHA3_256
SHA3_384 = HashId.SHA3_384
SHA3_512 = HashId.SHA3_512
SHAKE128 = HashId.SHAKE128
SHAKE256 = HashId.SHAKE256

SHA224_BYTES = 28
SHA256_BYTES = 32
SHA384_BYTES = 48
SHA512_BYTES = 64
SHA512_256_BYTES = 32
SHA3_224_BYTES = 28
SHA3_256_BYTES = 32
SHA3_384_BYTES = 48
SHA3_512_BYTES = 64

SHA224_BLOCKBYTES = 64
SHA256_BLOCKBYTES = 64
SHA384_BLOCKBYTES = 128
SHA512_BLOCKBYTES = 128
SHA512_256_BLOCKBYTES = 128
SHA3_224_BLOCKBYTES = 144
SHA3_256_BLOCKBYTES = 136
SHA3_384_BLOCKBYTES = 104
SHA3_512_BLOCKBYTES = 72
SHAKE128_BLOCKBYTES = 168
SHAKE256_BLOCKBYTES = 136

MAX_BYTES = 64
MAX_BLOCKBYTES = 168

# id -> (hashlib name, digest length (0 = XOF), block length)
_ALGS = {
    1: ("sha224", 28, 64),
    2: ("sha256", 32, 64),
    3: ("sha384", 48, 128),
    4: ("sha512", 64, 128),
    5: ("sha512_256", 32, 128),
    6: ("sha3_224", 28, 144),
    7: ("sha3_256", 32, 136),
    8: ("sha3_384", 48, 104),
    9: ("sha3_512", 64, 72),
    10: ("shake_128", 0, 168),
    11: ("shake_256", 0, 136),
}


def _hashlib_has_sha512_256():
    try:
        hashlib.new("sha512_256")
        return True
    except (ValueError, TypeError):
        return False


#: False on a Python build whose hashlib lacks SHA-512/256; the pure fallback is then used.
HASHLIB_SHA512_256 = _hashlib_has_sha512_256()


def _alg(id):
    """The table entry of an identifier; None if it is not one (wrong type included)."""
    if isinstance(id, bool) or not isinstance(id, int):
        return None
    return _ALGS.get(int(id))


def _need(id):
    a = _alg(id)
    if a is None:
        raise NcError("nc_hash: unknown hash identifier %r" % (id,))
    return a


def _bytes(data, what="data"):
    """bytes-like -> bytes; None is the empty input (the C API takes NULL with length 0)."""
    if data is None:
        return b""
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise NcError("nc_hash: %s must be bytes" % what)


def _outlen(outlen):
    if isinstance(outlen, bool) or not isinstance(outlen, int) or outlen < 0:
        raise NcError("nc_hash: output length must be a non-negative integer")
    return outlen


def _new(name):
    if name == "sha512_256" and not HASHLIB_SHA512_256:
        return Sha512_256Pure()
    return hashlib.new(name)


def hash_digest_len(id):
    """Digest length in bytes; 0 for the XOFs and for an unknown identifier."""
    a = _alg(id)
    return a[1] if a else 0


def hash_block_len(id):
    """Block length in bytes (compression-function block or sponge rate); 0 if unknown."""
    a = _alg(id)
    return a[2] if a else 0


class Hash:
    """Incremental hash or XOF selected by identifier (C: ``nc_hash_ctx``).

    - fixed-length hash: ``Hash(id)``, ``update(data)``\\*, ``final()``
    - XOF: ``Hash(id)``, ``update(data)``\\* (absorb), ``squeeze(n)``\\+, ``clear()``

    ``final`` returns the digest and ends the object. ``squeeze`` may be called repeatedly;
    the outputs concatenate to the one-shot output, and ``update`` fails after the first
    squeeze. ``final`` on an XOF and ``squeeze`` on a hash raise ``NcError``, as does any use
    after ``final`` or ``clear``. ``copy()`` returns an independent copy of the state.

    ``hashlib`` can only return the first n bytes of a SHAKE output, so ``squeeze``
    recomputes the output up to the current position on every call (quadratic in the number
    of calls; fine for the sizes key derivation uses).
    """

    def __init__(self, id):
        name, digest, block = _need(id)
        self._id = HashId(int(id))
        self._digest = digest
        self._h = _new(name)
        self._squeezed = None  # XOF: number of output bytes already returned

    @property
    def id(self):
        """The identifier this object was created with."""
        return self._id

    def _live(self):
        if self._h is None:
            raise NcError("nc_hash: context is not initialised (already finished or cleared)")

    def update(self, data):
        """Absorb more input (bytes-like; ``None`` = empty)."""
        self._live()
        if self._squeezed is not None:
            raise NcError("nc_hash: update after squeeze")
        self._h.update(_bytes(data))

    def final(self):
        """Return the digest and end the object (C: ``nc_hash_final``)."""
        self._live()
        if self._digest == 0:
            raise NcError("nc_hash: final on an XOF (use squeeze)")
        out = self._h.digest()
        self.clear()
        return out

    def squeeze(self, outlen):
        """Return the next ``outlen`` bytes of XOF output (C: ``nc_hash_squeeze``)."""
        self._live()
        if self._digest != 0:
            raise NcError("nc_hash: squeeze on a fixed-length hash (use final)")
        outlen = _outlen(outlen)
        start = self._squeezed or 0
        self._squeezed = start + outlen
        if outlen == 0:
            return b""
        return self._h.digest(start + outlen)[start:]

    def copy(self):
        """An independent copy of the state (C: ``nc_hash_copy``)."""
        self._live()
        other = Hash.__new__(Hash)
        other._id = self._id
        other._digest = self._digest
        other._h = self._h.copy()
        other._squeezed = self._squeezed
        return other

    def clear(self):
        """End the object; every later call raises ``NcError`` (C: ``nc_hash_clear``).
        Python cannot wipe the memory of the underlying hash object."""
        self._h = None
        self._squeezed = None


def hash_digest(id, data):
    """One-shot hash by identifier. ``NcError`` for an XOF or unknown identifier."""
    name, digest, _ = _need(id)
    if digest == 0:
        raise NcError("nc_hash: hash_digest with an XOF identifier (use hash_xof)")
    h = _new(name)
    h.update(_bytes(data))
    return h.digest()


def hash_xof(id, outlen, data):
    """One-shot XOF by identifier (SHAKE128 / SHAKE256): ``outlen`` bytes."""
    name, digest, _ = _need(id)
    if digest != 0:
        raise NcError("nc_hash: hash_xof with a fixed-length hash identifier")
    outlen = _outlen(outlen)
    data = _bytes(data)
    if outlen == 0:
        return b""
    return hashlib.new(name, data).digest(outlen)


def hash_sha224(data):
    """SHA-224."""
    return hash_digest(SHA224, data)


def hash_sha256(data):
    """SHA-256."""
    return hash_digest(SHA256, data)


def hash_sha384(data):
    """SHA-384."""
    return hash_digest(SHA384, data)


def hash_sha512(data):
    """SHA-512."""
    return hash_digest(SHA512, data)


def hash_sha512_256(data):
    """SHA-512/256."""
    return hash_digest(SHA512_256, data)


def hash_sha3_224(data):
    """SHA3-224."""
    return hash_digest(SHA3_224, data)


def hash_sha3_256(data):
    """SHA3-256."""
    return hash_digest(SHA3_256, data)


def hash_sha3_384(data):
    """SHA3-384."""
    return hash_digest(SHA3_384, data)


def hash_sha3_512(data):
    """SHA3-512."""
    return hash_digest(SHA3_512, data)


def hash_shake128(outlen, data):
    """SHAKE128: ``outlen`` bytes of output."""
    return hash_xof(SHAKE128, outlen, data)


def hash_shake256(outlen, data):
    """SHAKE256: ``outlen`` bytes of output."""
    return hash_xof(SHAKE256, outlen, data)
