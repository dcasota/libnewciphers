"""wGCM core: the three 256-bit polynomial hashes, GCTR over Rijndael-256, IV generators.

Field elements are Python integers with bit i = coefficient of x^i:

- WGHASH: SP 800-38D bit order (bit 0 = MSB of byte 0 = x^0), so a block is bit-reversed
  inside each byte and then read as a little-endian integer; f = x^256 + x^10 + x^5 + x^2 + 1.
- DGGP:   a block is a little-endian integer; same f; ordinary reduction.
- AVANZI: a block is a little-endian integer; p = x^256 + x^254 + x^251 + x^246 + 1;
  dot(a, b) = a * b * x^-256 mod p (Montgomery reduction).

Every hash step is ``Y <- mul(Y ^ X, H)``. The multiplication by the fixed H uses a table
of the 256 unreduced products ``v * H`` (one per byte value): 32 lookups, shifts and XORs
per block, then one reduction.
"""

from ..common import NcError, ct_eq, randombytes
from ..rijndael256 import Rijndael256

PROVISIONAL = 1
KEYBYTES = 32
NONCEBYTES = 24
BLOCKBYTES = 32
MAXTAGBYTES = 32
FIXEDBYTES = 12
INVOCBYTES = 12

PROFILE_WGHASH = 0
PROFILE_DGGP = 1
PROFILE_AVANZI = 2
PROFILE_DEFAULT = PROFILE_WGHASH

MAX_PT_BLOCKS = 0xFFFFFFFFFFFFFFFE
MAX_AAD_BLOCKS = 0xFFFFFFFFFFFFFFFF
MAX_INVOCATIONS = 0xFFFFFFFFFFFFFFFF

_MASK256 = (1 << 256) - 1
_M246 = (1 << 246) - 1
_BITREV = bytes(int("{:08b}".format(i)[::-1], 2) for i in range(256))


def _reduce_f(p):
    """p mod (x^256 + x^10 + x^5 + x^2 + 1) for deg p < 512: fold the high half twice."""
    hi = p >> 256
    p = (p & _MASK256) ^ hi ^ (hi << 2) ^ (hi << 5) ^ (hi << 10)
    hi = p >> 256
    return (p & _MASK256) ^ hi ^ (hi << 2) ^ (hi << 5) ^ (hi << 10)


def _mont_p(p):
    """p * x^-256 mod (x^256 + x^254 + x^251 + x^246 + 1) for deg p < 511.

    p(x) = 1 + x^246 * (...), so adding l * p(x) for the low 246 bits l clears them; the
    remaining 10 bits are cleared the same way.
    """
    l = p & _M246
    p = (p ^ l ^ (l << 246) ^ (l << 251) ^ (l << 254) ^ (l << 256)) >> 246
    l = p & 1023
    return (p ^ l ^ (l << 246) ^ (l << 251) ^ (l << 254) ^ (l << 256)) >> 10


def _profile_ok(profile):
    return (
        isinstance(profile, int)
        and not isinstance(profile, bool)
        and profile in (PROFILE_WGHASH, PROFILE_DGGP, PROFILE_AVANZI)
    )


class _Hash:
    """Y_0 = 0, Y_i = mul(Y_(i-1) ^ X_i, H) in the profile's field and orientation."""

    __slots__ = ("_reflect", "_table", "_red", "_y")

    def __init__(self, profile, h):
        self._reflect = profile == PROFILE_WGHASH
        self._red = _mont_p if profile == PROFILE_AVANZI else _reduce_f
        if self._reflect:
            h = h.translate(_BITREV)
        hi = int.from_bytes(h, "little")
        table = [0] * 256
        for v in range(1, 256):
            table[v] = (table[v >> 1] << 1) ^ (hi if v & 1 else 0)
        self._table = table
        self._y = 0

    def update(self, data):
        """Absorb ``data``; a trailing partial block is zero-padded."""
        n = len(data)
        if n & 31:
            data = data + bytes(32 - (n & 31))
        if self._reflect:
            data = data.translate(_BITREV)
        table = self._table
        red = self._red
        y = self._y
        from_bytes = int.from_bytes
        for off in range(0, len(data), 32):
            x = (y ^ from_bytes(data[off : off + 32], "little")).to_bytes(32, "little")
            p = 0
            shift = 0
            for b in x:
                if b:
                    p ^= table[b] << shift
                shift += 8
            y = red(p)
        self._y = y

    def digest(self):
        out = self._y.to_bytes(32, "little")
        return out.translate(_BITREV) if self._reflect else out


def _is_bytes(x):
    return isinstance(x, (bytes, bytearray, memoryview))


def _nblocks(n):
    return (n + 31) // 32


def _core(profile, key, iv, aad, data, tag=None):
    """Encryption (``tag is None``): return (ciphertext, full 32-byte tag value E_K(J0) ^ S).
    Decryption: verify ``tag`` against the first ``len(tag)`` bytes of the tag value before
    any keystream is produced (``NcError`` on mismatch), then return (plaintext, None)."""
    dec = tag is not None
    if not _profile_ok(profile):
        raise NcError("wGCM: unknown profile")
    if aad is None:
        aad = b""
    if data is None:
        data = b""
    if not (_is_bytes(key) and _is_bytes(iv) and _is_bytes(aad) and _is_bytes(data)):
        raise NcError("wGCM: key, nonce, aad and data must be bytes")
    if len(key) != KEYBYTES:
        raise NcError("wGCM: the key must be 32 bytes")
    if len(iv) != NONCEBYTES:
        raise NcError("wGCM: the nonce must be 24 bytes")
    aadlen = len(aad)
    length = len(data)
    # length limits (see nc_wgcm.h); unreachable with real Python buffers, kept for fidelity
    cb = _nblocks(length)
    ab = _nblocks(aadlen)
    if cb > MAX_PT_BLOCKS or ab > MAX_AAD_BLOCKS or ab + cb + 1 > (1 << 64):
        raise NcError("wGCM: input too long")
    key = bytes(key)
    iv = bytes(iv)
    aad = bytes(aad)
    data = bytes(data)
    cipher = Rijndael256(key)

    g = _Hash(profile, cipher.encrypt_block(bytes(32)))   # H = E_K(0^256)
    g.update(aad)

    def gctr():
        # GCTR from inc64(J0); J0 = IV || [1]_64 (big-endian counter in all profiles)
        if not length:
            return b""
        ctr = b"".join([iv + i.to_bytes(8, "big") for i in range(2, 2 + cb)])
        ks = cipher.encrypt_blocks(ctr)[:length]
        return (int.from_bytes(data, "little") ^ int.from_bytes(ks, "little")).to_bytes(length, "little")

    def tag_value(c):
        g.update(c)
        # length block (bit lengths): WGHASH big-endian, DGGP / AVANZI little-endian
        order = "big" if profile == PROFILE_WGHASH else "little"
        g.update((8 * aadlen).to_bytes(16, order) + (8 * length).to_bytes(16, order))
        ej0 = cipher.encrypt_block(iv + (1).to_bytes(8, "big"))
        return (int.from_bytes(ej0, "little") ^ int.from_bytes(g.digest(), "little")).to_bytes(32, "little")

    if dec:
        if not ct_eq(tag_value(data)[: len(tag)], tag):
            raise NcError("wGCM: tag mismatch")
        return gctr(), None
    out = gctr()
    return out, tag_value(out)


def _taglen_ok(t):
    return isinstance(t, int) and not isinstance(t, bool) and t in (16, 24, 32)


def wgcm_encrypt_profile(profile, key, nonce, aad, pt, taglen=MAXTAGBYTES):
    """Encrypt ``pt``; returns ``(ct, tag)`` with a ``taglen``-byte tag (16, 24 or 32)."""
    if not _taglen_ok(taglen):
        raise NcError("wGCM: the tag length must be 16, 24 or 32 bytes")
    ct, full = _core(profile, key, nonce, aad, pt)
    return ct, full[:taglen]


def wgcm_decrypt_profile(profile, key, nonce, aad, ct, tag):
    """Verify ``tag`` (16, 24 or 32 bytes) and decrypt; raises ``NcError`` on mismatch."""
    if not _is_bytes(tag) or not _taglen_ok(len(tag)):
        raise NcError("wGCM: the tag must be 16, 24 or 32 bytes")
    tag = bytes(tag)
    pt, _ = _core(profile, key, nonce, aad, ct, tag)
    return pt


def wgcm_encrypt(key, nonce, aad, pt, taglen=MAXTAGBYTES):
    """``wgcm_encrypt_profile`` with the default profile (WGHASH)."""
    return wgcm_encrypt_profile(PROFILE_DEFAULT, key, nonce, aad, pt, taglen)


def wgcm_decrypt(key, nonce, aad, ct, tag):
    """``wgcm_decrypt_profile`` with the default profile (WGHASH)."""
    return wgcm_decrypt_profile(PROFILE_DEFAULT, key, nonce, aad, ct, tag)


def wgcm_hash(profile, h, blocks):
    """The profile's raw polynomial hash over whole 32-byte blocks (no padding, no length
    block): Y_0 = 0, Y_i = mul(Y_(i-1) ^ X_i, H)."""
    if not _profile_ok(profile):
        raise NcError("wGCM: unknown profile")
    if blocks is None:
        blocks = b""
    if not _is_bytes(h) or not _is_bytes(blocks):
        raise NcError("wGCM: h and blocks must be bytes")
    if len(h) != 32:
        raise NcError("wGCM: h must be 32 bytes")
    if len(blocks) % 32:
        raise NcError("wGCM: blocks must be a multiple of 32 bytes")
    g = _Hash(profile, bytes(h))
    g.update(bytes(blocks))
    return g.digest()


# ---------------------------------------------------------------------- IV generators
class WgcmIvgen:
    """IV generator, one per key (the C struct ``nc_wgcm_ivgen``).

    deterministic: IV = fixed (96 bits) || invocation counter (96-bit big-endian, from 0);
    random:        IV = 192 bits from ``randombytes``.
    ``next()`` raises ``NcError`` once ``MAX_INVOCATIONS`` IVs were issued.
    """

    __slots__ = ("fixed", "count", "random")

    def __init__(self, fixed=None):
        if fixed is None:
            self.fixed = bytes(FIXEDBYTES)
            self.random = 1
        else:
            if not _is_bytes(fixed) or len(fixed) != FIXEDBYTES:
                raise NcError("wGCM: the fixed field must be 12 bytes")
            self.fixed = bytes(fixed)
            self.random = 0
        self.count = 0

    def next(self) -> bytes:
        if self.count >= MAX_INVOCATIONS:   # per-key invocation limit
            raise NcError("wGCM: invocation limit reached")
        if self.random:
            iv = randombytes(NONCEBYTES)
        else:
            iv = self.fixed + self.count.to_bytes(INVOCBYTES, "big")
        self.count += 1
        return iv


def wgcm_ivgen_init_deterministic(fixed) -> WgcmIvgen:
    if fixed is None:
        raise NcError("wGCM: the fixed field must be 12 bytes")
    return WgcmIvgen(fixed)


def wgcm_ivgen_init_random() -> WgcmIvgen:
    return WgcmIvgen()


def wgcm_ivgen_next(g: WgcmIvgen) -> bytes:
    if not isinstance(g, WgcmIvgen):
        raise NcError("wGCM: not an IV generator")
    return g.next()
