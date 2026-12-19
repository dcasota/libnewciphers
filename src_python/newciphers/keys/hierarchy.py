"""Key hierarchy: purpose-bound subkeys from a master key with HKDF (RFC 5869; the HMAC option
of the two-step derivation of NIST SP 800-56C Rev. 2). Pure Python port of
``src/keys/nc_keys_hierarchy.c``.

``derive(master, purpose, key_id, epoch, outlen)`` = HKDF-Hash(salt = none, IKM = master,
info, L = outlen) with ::

    info = len(label) (1) | label | version (1) | len(purpose) (2) | purpose |
           len(key_id) (2) | key_id | epoch (8) | outlen (4)          (all big endian)
    label = "newciphers key hierarchy", version = 1

Every variable field is length-prefixed, so two different (purpose, key_id, epoch, outlen)
never give the same ``info``; the output length is part of ``info``, so a shorter subkey is not
a prefix of a longer one.

This is NOT a password hash: ``master`` must be a uniformly random key of at least 32 bytes.
"""

from .errors import KeysError

LABEL = b"newciphers key hierarchy"
VERSION = 1
SHA256, SHA384, SHA512 = 2, 3, 4      # nc_hash identifiers
DEFAULT_HASH = SHA384
MIN_MASTERBYTES = 32
MAX_MASTERBYTES = 1024
MAX_PURPOSEBYTES = 255
MAX_KEYIDBYTES = 255
_DIGEST = {SHA256: 32, SHA384: 48, SHA512: 64}


def derive_info(purpose, key_id=b"", epoch=0, outlen=32):
    """The ``info`` octets of ``derive`` (public; exposed for documentation and tests)."""
    if isinstance(purpose, str):
        purpose = purpose.encode("utf-8")
    for x, what, lo, hi in ((purpose, "purpose", 1, MAX_PURPOSEBYTES), (key_id, "key_id", 0, MAX_KEYIDBYTES)):
        if not isinstance(x, (bytes, bytearray, memoryview)):
            raise KeysError("arg", "%s must be bytes" % what)
        if not lo <= len(x) <= hi:
            raise KeysError("length", "%s has the wrong length" % what)
    if not isinstance(epoch, int) or isinstance(epoch, bool) or not 0 <= epoch < 1 << 64:
        raise KeysError("arg", "epoch must be an integer of 64 bits")
    if not isinstance(outlen, int) or isinstance(outlen, bool) or not 1 <= outlen < 1 << 32:
        raise KeysError("length", "invalid output length")
    return (bytes([len(LABEL)]) + LABEL + bytes([VERSION]) + len(purpose).to_bytes(2, "big") + bytes(purpose)
            + len(key_id).to_bytes(2, "big") + bytes(key_id) + epoch.to_bytes(8, "big") + outlen.to_bytes(4, "big"))


def derive(master, purpose, key_id=b"", epoch=0, outlen=32, hash=DEFAULT_HASH):
    """Subkey of ``outlen`` bytes (1 .. 255 * HashLen) for ``purpose`` (1..255 bytes; ``str``
    is taken as UTF-8), ``key_id`` (0..255 bytes) and ``epoch`` (generation number).
    ``hash``: ``SHA256``, ``SHA384`` (default) or ``SHA512``."""
    if hash not in _DIGEST:
        raise KeysError("unsupported", "hash must be SHA-256, SHA-384 or SHA-512")
    if not isinstance(master, (bytes, bytearray, memoryview)):
        raise KeysError("arg", "master must be bytes")
    if not MIN_MASTERBYTES <= len(master) <= MAX_MASTERBYTES:
        raise KeysError("length", "the master key must have 32 .. 1024 bytes")
    info = derive_info(purpose, key_id, epoch, outlen)
    if outlen > 255 * _DIGEST[hash]:
        raise KeysError("length", "output longer than 255 * HashLen")
    from .. import kdf
    return bytes(kdf.kdf_hkdf(hash, outlen, b"", bytes(master), info))
