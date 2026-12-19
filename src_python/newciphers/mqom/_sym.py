"""Symmetric building blocks of MQOM v3: block cipher helpers, SHAKE, salt tweaks.

The block cipher ``Enc`` maps lambda bits to lambda bits under a lambda-bit key
(``enc_local.h`` of the C code), and the XOF/hash follows the category:

- category 1 (lambda = 128): AES-128, SHAKE-128;
- category 5 (lambda = 256): Rijndael-256-256 (256-bit block and key), SHAKE-256;
- category 3 (lambda = 192): Rijndael-256-256 with the 192-bit key and the 192-bit plaintext
  each padded with 64 zero bits and the ciphertext truncated to 192 bits, SHAKE-256.

``Sym(seed_bytes)`` bundles the primitives of one category (``xof``, ``ecb``, ``ecb_multi``,
``lin_ortho``, ``derive``, ``derive_multi``).  The Rijndael-256 paths use the byte-sliced
batched implementation of ``newciphers.sdith.rijndael`` (many blocks and/or many keys per
call), which SDitH needs for the same reason.

Two AES-128 entry points are used by the category-1 sets:

- ``ecb(key, data)``: many blocks under ONE key (delegates to ``newciphers.common.aes``);
- ``ecb_multi(keys, data)``: block ``i`` is encrypted under key ``i``.  The One-Tree (OT)
  GGM tree derives every node with its own tweaked-salt key, which is far too slow one key
  schedule at a time; here all key schedules and all rounds run on big integers, one
  128-bit lane per block (same technique as ``common.aes``: ``bytes.translate`` for
  SubBytes, masks and shifts for the linear layers).

Nothing here is constant-time.
"""

import hashlib

from ..common import aes as _aes
from ..sdith.rijndael import RIJNDAEL256 as _RIJ

SBOX = _aes.SBOX
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_CHUNK = 2048  # blocks per big integer


def shake128(data: bytes, n: int) -> bytes:
    """XOF / Hash of MQOM cat-1: SHAKE-128, ``n`` output bytes."""
    return hashlib.shake_128(data).digest(n)


def ecb(key: bytes, data: bytes) -> bytes:
    """AES-128-ECB of whole blocks under one key."""
    return _aes.AES(key).encrypt_blocks(data)


# ------------------------------------------------------------------ multi-key AES-128
_mask_cache = {}


def _masks(n):
    m = _mask_cache.get(n)
    if m is None:
        def rep(pattern):
            return int.from_bytes(bytes(pattern) * n, "big")

        def row(r, cols):  # state byte 4*c + r is row r of column c
            return rep([0xFF if (i & 3) == r and (i >> 2) in cols else 0 for i in range(16)])

        m = (
            rep([0x7F] * 16), rep([0x01] * 16),
            rep([0, 255, 255, 255] * 4), rep([0, 0, 0, 255] * 4), rep([0, 0, 255, 255] * 4),
            row(0, (0, 1, 2, 3)),
            row(1, (1, 2, 3)), row(1, (0,)),
            row(2, (2, 3)), row(2, (0, 1)),
            row(3, (3,)), row(3, (0, 1, 2)),
            # key-schedule masks (per 128-bit lane, word 3 is the least significant)
            rep([0] * 12 + [255] * 4),           # W3: last word
            rep([0] * 15 + [255]),               # B15: last byte
            rep([0] * 4 + [255] * 12),           # low 96 bits
            rep([0] * 8 + [255] * 8),            # low 64 bits
            tuple(rep([0] * 12 + [rc, 0, 0, 0]) for rc in _RCON),
        )
        if len(_mask_cache) >= 16:
            _mask_cache.clear()
        _mask_cache[n] = m
    return m


def _ecb_multi_chunk(keys: bytes, data: bytes) -> bytes:
    size = len(data)
    n = size >> 4
    (M7F, M01, L8, R8, H16, A0, A1, B1, A2, B2, A3, B3,
     W3, B15, LOW96, LOW64, RC) = _masks(n)
    from_bytes = int.from_bytes
    sbox = SBOX
    k = from_bytes(keys, "big")
    x = from_bytes(data, "big") ^ k
    for rnd in range(10):
        # next round key: t = SubWord(RotWord(w3)) ^ rcon; w0 ^= t; w1 ^= w0; w2 ^= w1; w3 ^= w2
        s3 = from_bytes((k & W3).to_bytes(size, "big").translate(sbox), "big") & W3
        t = (((s3 << 8) & W3) | ((s3 >> 24) & B15)) ^ RC[rnd]
        y = k ^ (t << 96)
        k = y ^ ((y >> 32) & LOW96) ^ ((y >> 64) & LOW64) ^ ((y >> 96) & W3)
        # SubBytes + ShiftRows
        x = from_bytes(x.to_bytes(size, "big").translate(sbox), "big")
        x = (
            (x & A0)
            | ((x & A1) << 32) | ((x & B1) >> 96)
            | ((x & A2) << 64) | ((x & B2) >> 64)
            | ((x & A3) << 96) | ((x & B3) >> 32)
        )
        if rnd < 9:  # MixColumns
            r8 = ((x & L8) << 8) | ((x >> 24) & R8)
            u = x ^ r8
            x = (
                (((u & M7F) << 1) ^ (((u >> 7) & M01) * 0x1B))
                ^ r8 ^ ((u & H16) << 16) ^ ((u >> 16) & H16) ^ k
            )
        else:
            x ^= k
    return x.to_bytes(size, "big")


def ecb_multi(keys: bytes, data: bytes) -> bytes:
    """AES-128: block ``i`` of ``data`` encrypted under the 16-byte key ``i`` of ``keys``."""
    size = len(data)
    if size != len(keys) or size & 15:
        raise ValueError("ecb_multi: keys and data must be the same whole number of blocks")
    if not size:
        return b""
    step = _CHUNK * 16
    if size <= step:
        return _ecb_multi_chunk(keys, data)
    return b"".join(
        [_ecb_multi_chunk(keys[i:i + step], data[i:i + step]) for i in range(0, size, step)]
    )


# ------------------------------------------------------------------ block-array helpers
_lo_hi_cache = {}


def _lo_hi(n, sd=16):
    m = _lo_hi_cache.get((n, sd))
    if m is None:
        h = sd // 2
        hi = int.from_bytes((b"\xff" * h + b"\x00" * h) * n, "big")
        m = (hi, hi >> (8 * h))
        if len(_lo_hi_cache) >= 32:
            _lo_hi_cache.clear()
        _lo_hi_cache[(n, sd)] = m
    return m


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def lin_ortho(blocks: bytes, sd: int = 16) -> bytes:
    """LinOrtho applied to every ``sd``-byte block: (L, R) -> (L ^ R, L)."""
    size = len(blocks)
    hi, lo = _lo_hi(size // sd, sd)
    half = 4 * sd                                   # bits of one half block
    x = int.from_bytes(blocks, "big")
    xh = x & hi
    return (((x & lo) << half) ^ xh ^ (xh >> half)).to_bytes(size, "big")


def derive(key: bytes, seeds: bytes) -> bytes:
    """SeedDerive for many seeds under one tweaked salt: Enc_key(seed) ^ LinOrtho(seed)."""
    return xor_bytes(ecb(key, seeds), lin_ortho(seeds))


def derive_multi(keys: bytes, seeds: bytes) -> bytes:
    """SeedDerive where seed ``i`` uses key ``i``."""
    return xor_bytes(ecb_multi(keys, seeds), lin_ortho(seeds))


def interleave(a: bytes, b: bytes, w: int = 16) -> bytes:
    """(a0, b0, a1, b1, ...) for two arrays of ``w``-byte items."""
    out = bytearray(2 * len(a))
    w2 = 2 * w
    for c in range(w):
        out[c::w2] = a[c::w]
        out[w + c::w2] = b[c::w]
    return bytes(out)


def tweak_salt(salt: bytes, sel: int, v: int, dsb: int) -> bytes:
    """TweakSalt: the last ``dsb`` bytes of the salt are replaced by LE(sel + 4*v)."""
    return salt[:len(salt) - dsb] + ((sel + 4 * v) & ((1 << (8 * dsb)) - 1)).to_bytes(dsb, "little")


# ------------------------------------------------------------------ Rijndael-256 (cat 3 / 5)
_RIJ_CHUNK = 8192  # blocks per batch


def _rij_chunk(key_vecs, data, sd, n, single):
    """``n`` blocks of ``sd`` (24 or 32) bytes through Rijndael-256-256, zero padded/truncated."""
    fb = int.from_bytes
    st = [fb(data[j::sd], "little") for j in range(sd)] + [0] * (32 - sd)
    if single:
        rks = _RIJ.key_schedule_single(key_vecs, n)
    else:
        rks = _RIJ.key_schedule(key_vecs, n)
    res = _RIJ.encrypt(st, rks, n)
    out = bytearray(n * sd)
    for j in range(sd):
        out[j::sd] = res[j].to_bytes(n, "little")
    return bytes(out)


def rij_ecb(key: bytes, data: bytes, sd: int) -> bytes:
    """Enc for lambda = 8*sd in {192, 256}: whole ``sd``-byte blocks under one key."""
    size = len(data)
    if len(key) != sd or size % sd:
        raise ValueError("rij_ecb: bad key or data length")
    if not size:
        return b""
    key32 = bytes(key) + bytes(32 - sd)
    step = _RIJ_CHUNK * sd
    return b"".join(
        [_rij_chunk(key32, data[i:i + step], sd, len(data[i:i + step]) // sd, True)
         for i in range(0, size, step)]
    )


def rij_ecb_multi(keys: bytes, data: bytes, sd: int) -> bytes:
    """Enc for lambda = 8*sd in {192, 256}: block ``i`` under the ``sd``-byte key ``i``."""
    size = len(data)
    if size != len(keys) or size % sd:
        raise ValueError("rij_ecb_multi: keys and data must be the same whole number of blocks")
    if not size:
        return b""
    fb = int.from_bytes
    step = _RIJ_CHUNK * sd
    out = []
    for i in range(0, size, step):
        kc = keys[i:i + step]
        n = len(kc) // sd
        kv = [fb(kc[j::sd], "little") for j in range(sd)] + [0] * (32 - sd)
        out.append(_rij_chunk(kv, data[i:i + step], sd, n, False))
    return b"".join(out)


class Sym:
    """The symmetric primitives of one security category (``sd`` = lambda / 8 = 16, 24, 32)."""

    def __init__(self, sd):
        if sd not in (16, 24, 32):
            raise ValueError("unsupported seed size")
        self.sd = sd
        self._shake = hashlib.shake_128 if sd == 16 else hashlib.shake_256

    def xof(self, data: bytes, n: int) -> bytes:
        """XOF / Hash: SHAKE-128 (category 1) or SHAKE-256 (categories 3 and 5)."""
        return self._shake(data).digest(n)

    def ecb(self, key: bytes, data: bytes) -> bytes:
        """Enc of whole blocks under one key."""
        if self.sd == 16:
            return ecb(key, data)
        return rij_ecb(key, data, self.sd)

    def ecb_multi(self, keys: bytes, data: bytes) -> bytes:
        """Enc where block ``i`` uses key ``i``."""
        if self.sd == 16:
            return ecb_multi(keys, data)
        return rij_ecb_multi(keys, data, self.sd)

    def lin_ortho(self, blocks: bytes) -> bytes:
        return lin_ortho(blocks, self.sd)

    def derive(self, key: bytes, seeds: bytes) -> bytes:
        """SeedDerive for many seeds under one tweaked salt: Enc_key(seed) ^ LinOrtho(seed)."""
        return xor_bytes(self.ecb(key, seeds), lin_ortho(seeds, self.sd))

    def derive_multi(self, keys: bytes, seeds: bytes) -> bytes:
        """SeedDerive where seed ``i`` uses key ``i``."""
        return xor_bytes(self.ecb_multi(keys, seeds), lin_ortho(seeds, self.sd))
