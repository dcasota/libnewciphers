"""Symmetric building blocks of MQOM v3 (category 1): AES-128 helpers, SHAKE-128, salt tweaks.

Every category-1 parameter set uses plain AES-128 (16-byte key, 16-byte block) as its block
cipher and SHAKE-128 as XOF/hash, so no wide-block Rijndael is needed here.

Two AES entry points are used by the scheme:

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


def _lo_hi(n):
    m = _lo_hi_cache.get(n)
    if m is None:
        hi = int.from_bytes((b"\xff" * 8 + b"\x00" * 8) * n, "big")
        m = (hi, hi >> 64)
        if len(_lo_hi_cache) >= 32:
            _lo_hi_cache.clear()
        _lo_hi_cache[n] = m
    return m


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def lin_ortho(blocks: bytes) -> bytes:
    """LinOrtho applied to every 16-byte block: (L, R) -> (L ^ R, L)."""
    size = len(blocks)
    hi, lo = _lo_hi(size >> 4)
    x = int.from_bytes(blocks, "big")
    xh = x & hi
    return (((x & lo) << 64) ^ xh ^ (xh >> 64)).to_bytes(size, "big")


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
