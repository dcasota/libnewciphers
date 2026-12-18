"""NIST AES-256 CTR_DRBG, exactly as in NIST's ``rng.c`` (PQCgenKAT).

This is the deterministic generator behind the known-answer files in ``tests/kat``:
no derivation function, no personalization string, 48 bytes of entropy.
It exists for tests only; it is not a general-purpose RNG.
"""

from .aes import AES
from .errors import NcError

_MASK128 = (1 << 128) - 1


class NistCtrDrbg:
    """``NistCtrDrbg(seed48)`` equals ``randombytes_init(seed48, NULL, 256)`` in rng.c;
    ``random_bytes(n)`` equals ``randombytes(buf, n)``.

    Typical use in a KAT test::

        drbg = NistCtrDrbg(seed)
        set_randombytes_hook(drbg.random_bytes)
    """

    __slots__ = ("_key", "_v")

    def __init__(self, seed48: bytes):
        seed48 = bytes(seed48)
        if len(seed48) != 48:
            raise NcError("NistCtrDrbg: the seed must be 48 bytes")
        self._key = bytes(32)
        self._v = 0  # the 16-byte counter V as a big-endian integer
        self._update(seed48)

    def _update(self, provided: bytes | None) -> None:
        enc = AES(self._key)._encrypt_int
        v = self._v
        temp = 0
        for _ in range(3):
            v = (v + 1) & _MASK128
            temp = (temp << 128) | enc(v)
        if provided is not None:
            temp ^= int.from_bytes(provided, "big")
        t = temp.to_bytes(48, "big")
        self._key = t[:32]
        self._v = int.from_bytes(t[32:], "big")

    def random_bytes(self, n: int) -> bytes:
        """Return the next ``n`` bytes of the generator."""
        if not isinstance(n, int) or isinstance(n, bool) or n < 0:
            raise NcError("NistCtrDrbg: n must be a non-negative integer")
        enc = AES(self._key)._encrypt_int
        v = self._v
        blocks = []
        for _ in range((n + 15) >> 4):
            v = (v + 1) & _MASK128
            blocks.append(enc(v).to_bytes(16, "big"))
        self._v = v
        self._update(None)
        return b"".join(blocks)[:n]
