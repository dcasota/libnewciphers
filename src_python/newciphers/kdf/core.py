"""HMAC (FIPS 198-1 / RFC 2104) and HKDF (RFC 5869) behind the API of ``include/nc_kdf.h``.

Built on ``newciphers.hash`` (that is, on ``hashlib``). HMAC is written out over that layer
instead of calling the standard ``hmac`` module so that every hash of the library works on
every Python build (``hmac`` cannot use SHA-512/256 where OpenSSL lacks it); the tests compare
the two wherever ``hmac`` has the hash.
"""

from ..common import NcError, ct_eq
from ..hash import Hash, hash_block_len, hash_digest, hash_digest_len

HMAC_MAX_BYTES = 64
HKDF_MAX_BLOCKS = 255

_IPAD = bytes(x ^ 0x36 for x in range(256))
_OPAD = bytes(x ^ 0x5C for x in range(256))


def _lens(id):
    """(digest length, block length) of a fixed-length hash; NcError for XOFs and unknown ids."""
    digest, block = hash_digest_len(id), hash_block_len(id)
    if digest == 0 or block == 0:
        raise NcError("nc_kdf: %r is not a fixed-length hash identifier" % (id,))
    return digest, block


def _bytes(data, what):
    """bytes-like -> bytes; None is the empty input (the C API takes NULL with length 0)."""
    if data is None:
        return b""
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise NcError("nc_kdf: %s must be bytes" % what)


def _taglen_ok(digest, taglen):
    return min(digest // 2, 16) <= taglen <= digest


def _okmlen(okmlen, digest):
    if isinstance(okmlen, bool) or not isinstance(okmlen, int) or okmlen < 0:
        raise NcError("nc_kdf: output length must be a non-negative integer")
    if okmlen > HKDF_MAX_BLOCKS * digest:
        raise NcError("nc_kdf: HKDF output is limited to 255 * HashLen = %d bytes" % (HKDF_MAX_BLOCKS * digest))
    return okmlen


class Hmac:
    """Incremental HMAC (C: ``nc_kdf_hmac_ctx``).

    ``Hmac(id, key)``, ``update(data)``\\*, then ``final()`` (the full tag) or
    ``final_verify(tag)`` (``True`` / ``False``). Both end the object; any later call raises
    ``NcError``. ``copy()`` returns an independent copy of the keyed state.
    """

    def __init__(self, id, key):
        digest, block = _lens(id)
        key = _bytes(key, "key")
        if len(key) > block:  # FIPS 198-1 section 4, step 2
            key = hash_digest(id, key)
        k0 = key.ljust(block, b"\x00")
        self._id = id
        self._digest = digest
        self._inner = Hash(id)
        self._inner.update(k0.translate(_IPAD))
        self._outer = Hash(id)
        self._outer.update(k0.translate(_OPAD))

    @property
    def id(self):
        """The hash identifier of this computation."""
        return self._id

    def _live(self):
        if self._inner is None:
            raise NcError("nc_kdf: HMAC context is not initialised (already finished or cleared)")

    def update(self, data):
        """Absorb more of the message."""
        self._live()
        self._inner.update(_bytes(data, "data"))

    def final(self):
        """Return the full tag (``hash_digest_len(id)`` bytes) and end the object."""
        self._live()
        inner, outer = self._inner, self._outer
        self.clear()
        outer.update(inner.final())
        return outer.final()

    def final_verify(self, tag):
        """End the object and compare ``tag`` (full, or the leftmost bytes) without an early
        exit. ``NcError`` for a tag length outside ``min(L/2, 16) .. L``."""
        self._live()
        try:
            tag = _bytes(tag, "tag")
            if not _taglen_ok(self._digest, len(tag)):
                raise NcError("nc_kdf: tag length %d not accepted" % len(tag))
        except NcError:
            self.clear()
            raise
        return ct_eq(self.final()[:len(tag)], tag)

    def copy(self):
        """An independent copy of the keyed state (C: ``nc_kdf_hmac_copy``)."""
        self._live()
        other = Hmac.__new__(Hmac)
        other._id = self._id
        other._digest = self._digest
        other._inner = self._inner.copy()
        other._outer = self._outer.copy()
        return other

    def clear(self):
        """End the object (C: ``nc_kdf_hmac_clear``). Python cannot wipe the memory."""
        self._inner = None
        self._outer = None


def kdf_hmac(id, key, msg):
    """One-shot HMAC: the full tag. The key may have any length, including 0."""
    h = Hmac(id, key)
    h.update(_bytes(msg, "msg"))
    return h.final()


def kdf_hmac_verify(id, tag, key, msg):
    """``True`` iff ``tag`` equals the first ``len(tag)`` bytes of HMAC(key, msg); compared
    with ``ct_eq``. Accepted tag lengths: ``min(L/2, 16) <= len(tag) <= L``; another length,
    like any other bad argument, raises ``NcError``."""
    digest, _ = _lens(id)
    tag = _bytes(tag, "tag")
    if not _taglen_ok(digest, len(tag)):
        raise NcError("nc_kdf: tag length %d not accepted" % len(tag))
    h = Hmac(id, key)
    h.update(_bytes(msg, "msg"))
    return h.final_verify(tag)


def kdf_hkdf_extract(id, salt, ikm):
    """HKDF-Extract (RFC 5869 section 2.2): PRK = HMAC-Hash(salt, IKM). An empty salt (or
    ``None``) means HashLen zero bytes."""
    digest, _ = _lens(id)
    salt = _bytes(salt, "salt")
    if not salt:
        salt = bytes(digest)
    return kdf_hmac(id, salt, _bytes(ikm, "ikm"))


def kdf_hkdf_expand(id, okmlen, prk, info):
    """HKDF-Expand (RFC 5869 section 2.3): ``okmlen`` bytes. ``prk`` must be at least HashLen
    bytes; ``okmlen`` at most ``255 * HashLen`` (``NcError`` otherwise)."""
    digest, _ = _lens(id)
    okmlen = _okmlen(okmlen, digest)
    prk = _bytes(prk, "prk")
    info = _bytes(info, "info")
    if len(prk) < digest:
        raise NcError("nc_kdf: HKDF-Expand needs a PRK of at least HashLen bytes")
    base = Hmac(id, prk)
    okm = b""
    t = b""
    counter = 0
    while len(okm) < okmlen:
        counter += 1
        h = base.copy()
        h.update(t + info + bytes([counter]))
        t = h.final()
        okm += t
    base.clear()
    return okm[:okmlen]


def kdf_hkdf(id, okmlen, salt, ikm, info):
    """HKDF, extract-then-expand (RFC 5869 section 2.1)."""
    digest, _ = _lens(id)
    _okmlen(okmlen, digest)
    _bytes(info, "info")
    return kdf_hkdf_expand(id, okmlen, kdf_hkdf_extract(id, salt, ikm), info)
