"""SHA-512/256 (FIPS 180-4 sections 5.3.6.2 and 6.7) without OpenSSL.

``hashlib`` always has SHA-512 (CPython ships its own implementation), but SHA-512/256
exists only as ``hashlib.new("sha512_256")`` when Python is linked against an OpenSSL that
provides it. This module is the fallback for builds without it: a pure-Python SHA-512
compression function with the SHA-512/256 initial value, behind the small part of the
``hashlib`` object interface that ``core.py`` uses (``update``, ``digest``, ``copy``).

Modelled on ``newciphers/slhdsa/sha512t.py``. The tests compare it with ``hashlib`` where
``hashlib`` has the function, and with the NIST CAVP vectors in any case.
"""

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

# FIPS 180-4 section 5.3.6.2
_IV512_256 = (
    0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
    0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2,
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
        s1 = _rotr(e, 14) ^ _rotr(e, 18) ^ _rotr(e, 41)
        ch = (e & f) ^ (~e & g & _MASK)
        t1 = (h + s1 + ch + _K[i] + w[i]) & _MASK
        s0 = _rotr(a, 28) ^ _rotr(a, 34) ^ _rotr(a, 39)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & _MASK
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & _MASK, c, b, a, (t1 + t2) & _MASK
    return tuple((x + y) & _MASK for x, y in zip(state, (a, b, c, d, e, f, g, h)))


class Sha512_256Pure:
    """Pure-Python SHA-512/256 with the ``hashlib`` object interface (update/digest/copy)."""

    digest_size = 32
    block_size = 128
    name = "sha512_256"

    def __init__(self, data=b""):
        self._state = _IV512_256
        self._buf = b""
        self._total = 0
        if data:
            self.update(data)

    def update(self, data):
        data = bytes(data)
        self._total += len(data)
        buf = self._buf + data
        n = len(buf) - len(buf) % 128
        state = self._state
        for off in range(0, n, 128):
            state = _compress(state, buf[off:off + 128])
        self._state = state
        self._buf = buf[n:]

    def digest(self):
        """The digest of the input so far; the object can be updated further (as in hashlib)."""
        pad = b"\x80" + b"\x00" * ((111 - len(self._buf)) % 128) + (self._total * 8).to_bytes(16, "big")
        buf = self._buf + pad
        state = self._state
        for off in range(0, len(buf), 128):
            state = _compress(state, buf[off:off + 128])
        return struct.pack(">8Q", *state)[:32]

    def hexdigest(self):
        return self.digest().hex()

    def copy(self):
        other = Sha512_256Pure()
        other._state = self._state
        other._buf = self._buf
        other._total = self._total
        return other
