"""SHA-512/224 and SHA-512/256 (FIPS 180-4 sections 5.3.6 and 6.7) without OpenSSL.

``hashlib`` always has SHA-512 (CPython ships its own implementation), but the truncated
variants SHA-512/224 and SHA-512/256 exist only as ``hashlib.new("sha512_224")`` /
``hashlib.new("sha512_256")`` when Python is linked against an OpenSSL that provides them.
HashSLH-DSA needs both as pre-hash functions, so this module carries a pure-Python SHA-512
compression function that is used whenever ``hashlib`` cannot supply them. The initial hash
values of SHA-512/t are generated as FIPS 180-4 section 5.3.6 prescribes (SHA-512 with a
modified initial value applied to the string "SHA-512/t"), not stored.

``sha512_224(data)`` / ``sha512_256(data)`` pick ``hashlib`` when available and the pure
code otherwise; ``sha512_t_pure(data, t)`` is always the pure code (the tests compare both).
"""

import hashlib
import struct

_MASK = 0xFFFFFFFFFFFFFFFF

_K = (
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
)

_IV512 = (
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
)


def _rotr(x, r):
    return ((x >> r) | (x << (64 - r))) & _MASK


def _compress(state, block):
    w = list(struct.unpack(">16Q", block))
    for i in range(16, 80):
        x = w[i - 15]
        y = w[i - 2]
        s0 = _rotr(x, 1) ^ _rotr(x, 8) ^ (x >> 7)
        s1 = _rotr(y, 19) ^ _rotr(y, 61) ^ (y >> 6)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & _MASK)
    a, b, c, d, e, f, g, h = state
    for i in range(80):
        t1 = (h + (_rotr(e, 14) ^ _rotr(e, 18) ^ _rotr(e, 41)) + ((e & f) ^ (~e & g))
              + _K[i] + w[i]) & _MASK
        t2 = ((_rotr(a, 28) ^ _rotr(a, 34) ^ _rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))) & _MASK
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & _MASK, c, b, a, (t1 + t2) & _MASK
    return tuple((x + y) & _MASK for x, y in zip(state, (a, b, c, d, e, f, g, h)))


def _sha512_iv(iv, data):
    """SHA-512 with the initial hash value ``iv``: the full 64-byte result."""
    data = bytes(data)
    padded = data + b"\x80" + bytes((111 - len(data)) % 128) + (8 * len(data)).to_bytes(16, "big")
    state = iv
    for off in range(0, len(padded), 128):
        state = _compress(state, padded[off:off + 128])
    return struct.pack(">8Q", *state)


_IV_CACHE = {}


def _iv_t(t):
    """Initial hash value of SHA-512/t (FIPS 180-4 section 5.3.6)."""
    iv = _IV_CACHE.get(t)
    if iv is None:
        start = tuple(x ^ 0xa5a5a5a5a5a5a5a5 for x in _IV512)
        iv = struct.unpack(">8Q", _sha512_iv(start, b"SHA-512/%d" % t))
        _IV_CACHE[t] = iv
    return iv


def sha512_t_pure(data, t):
    """SHA-512/t for t = 224 or 256, pure Python (no OpenSSL)."""
    if t not in (224, 256):
        raise ValueError("SHA-512/t is supported for t = 224 and t = 256 only")
    return _sha512_iv(_iv_t(t), data)[:t // 8]


def _hashlib_has(name):
    """True if this Python's hashlib offers ``name`` and matches the pure code on a test input."""
    try:
        return hashlib.new(name, b"abc").digest() == sha512_t_pure(b"abc", int(name[-3:]))
    except (ValueError, TypeError):
        return False


HAVE_HASHLIB_SHA512_224 = _hashlib_has("sha512_224")
HAVE_HASHLIB_SHA512_256 = _hashlib_has("sha512_256")


def sha512_224(data):
    """SHA-512/224 digest of ``data`` (28 bytes)."""
    if HAVE_HASHLIB_SHA512_224:
        return hashlib.new("sha512_224", data).digest()
    return sha512_t_pure(data, 224)


def sha512_256(data):
    """SHA-512/256 digest of ``data`` (32 bytes)."""
    if HAVE_HASHLIB_SHA512_256:
        return hashlib.new("sha512_256", data).digest()
    return sha512_t_pure(data, 256)
