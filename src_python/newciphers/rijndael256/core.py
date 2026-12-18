"""Rijndael-256 core (see the package docstring).

State layout as in the C code: byte (row r, column c) is byte ``4 * c + r`` of the block.
A column is handled as one 32-bit big-endian word (row 0 in the top byte).

- single blocks: four 32-bit T-tables per direction;
- many blocks (``encrypt_blocks``): all blocks packed into one big integer, so that a round
  is a few C-speed operations (``bytes.translate`` for SubBytes, masks and shifts for
  ShiftRows and MixColumns).

All tables are computed at import time from the S-box of ``newciphers.common.aes``.
"""

from ..common import NcError
from ..common.aes import INV_SBOX, SBOX

BLOCKBYTES = 32
KEYBYTES = 32
ROUNDS = 14

_NB = 8
_OFF = (0, 1, 3, 4)  # ShiftRows offsets for Nb = 8


def _xtime(x):
    return ((x << 1) ^ (0x1B if x & 0x80 else 0)) & 0xFF


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _build_tables():
    te = [[0] * 256 for _ in range(4)]
    td = [[0] * 256 for _ in range(4)]
    for a in range(256):
        s = SBOX[a]
        w = (_gmul(s, 2) << 24) | (s << 16) | (s << 8) | _gmul(s, 3)
        i = INV_SBOX[a]
        d = (_gmul(i, 14) << 24) | (_gmul(i, 9) << 16) | (_gmul(i, 13) << 8) | _gmul(i, 11)
        for t in range(4):
            te[t][a] = w
            td[t][a] = d
            w = ((w >> 8) | (w << 24)) & 0xFFFFFFFF
            d = ((d >> 8) | (d << 24)) & 0xFFFFFFFF
    return te, td


_TE, _TD = _build_tables()
_TE0, _TE1, _TE2, _TE3 = _TE
_TD0, _TD1, _TD2, _TD3 = _TD


def _expand_key(key):
    """Return the 15 round keys, each a tuple of 8 column words."""
    S = SBOX
    nk = 8
    total = _NB * (ROUNDS + 1)
    w = [int.from_bytes(key[4 * i : 4 * i + 4], "big") for i in range(nk)]
    rcon = 1
    for i in range(nk, total):
        t = w[i - 1]
        if i % nk == 0:
            t = (
                (S[(t >> 16) & 0xFF] << 24)
                | (S[(t >> 8) & 0xFF] << 16)
                | (S[t & 0xFF] << 8)
                | S[t >> 24]
            ) ^ (rcon << 24)
            rcon = _xtime(rcon)
        elif i % nk == 4:
            t = (
                (S[t >> 24] << 24)
                | (S[(t >> 16) & 0xFF] << 16)
                | (S[(t >> 8) & 0xFF] << 8)
                | S[t & 0xFF]
            )
        w.append(w[i - nk] ^ t)
    return [tuple(w[_NB * r : _NB * r + _NB]) for r in range(ROUNDS + 1)]


def _invert_schedule(rk):
    """Round keys of the equivalent inverse cipher (InvMixColumns on the middle keys)."""
    S = SBOX
    out = [rk[-1]]
    for r in range(ROUNDS - 1, 0, -1):
        out.append(
            tuple(
                _TD0[S[x >> 24]] ^ _TD1[S[(x >> 16) & 0xFF]] ^ _TD2[S[(x >> 8) & 0xFF]] ^ _TD3[S[x & 0xFF]]
                for x in rk[r]
            )
        )
    out.append(rk[0])
    return out


# ------------------------------------------------------- many blocks in one big integer
_BATCH = 1024  # blocks per big integer (32 KiB)
_mask_cache = {}


def _masks(n):
    m = _mask_cache.get(n)
    if m is None:
        def rep(pattern):
            return int.from_bytes(bytes(pattern) * n, "big")

        def row(r, cols):
            return rep([0xFF if (i & 3) == r and (i >> 2) in cols else 0 for i in range(32)])

        m = [rep([0x7F] * 32), rep([0x01] * 32),
             rep([0, 255, 255, 255] * 8), rep([0, 0, 0, 255] * 8), rep([0, 0, 255, 255] * 8),
             row(0, range(8))]
        for r in (1, 2, 3):
            off = _OFF[r]
            m.append(row(r, range(off, 8)))   # moves left by 32 * off bits
            m.append(row(r, range(off)))      # wraps: moves right by 32 * (8 - off) bits
        m = tuple(m)
        if len(_mask_cache) >= 64:
            _mask_cache.clear()
        _mask_cache[n] = m
    return m


def _encrypt_many(rk, data):
    size = len(data)
    n = size >> 5
    M7F, M01, L8, R8, H16, A0, A1, B1, A2, B2, A3, B3 = _masks(n)
    from_bytes = int.from_bytes
    keys = [
        from_bytes(b"".join([w.to_bytes(4, "big") for w in k]) * n, "big")
        for k in rk
    ]
    x = from_bytes(data, "big") ^ keys[0]
    last = len(keys) - 1
    for r in range(1, last + 1):
        x = from_bytes(x.to_bytes(size, "big").translate(SBOX), "big")
        x = (
            (x & A0)
            | ((x & A1) << 32) | ((x & B1) >> 224)
            | ((x & A2) << 96) | ((x & B2) >> 160)
            | ((x & A3) << 128) | ((x & B3) >> 128)
        )
        if r != last:
            r8 = ((x & L8) << 8) | ((x >> 24) & R8)
            u = x ^ r8
            x = (
                (((u & M7F) << 1) ^ (((u >> 7) & M01) * 0x1B))
                ^ r8 ^ ((u & H16) << 16) ^ ((u >> 16) & H16)
            )
        x ^= keys[r]
    return x.to_bytes(size, "big")


# ------------------------------------------------------------------------------ cipher
class Rijndael256:
    """Rijndael-256 with a 32-byte key (the only key size; 16/24 bytes are rejected)."""

    __slots__ = ("_rk", "_drk")

    def __init__(self, key: bytes):
        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise NcError("Rijndael-256: the key must be bytes")
        key = bytes(key)
        if len(key) != KEYBYTES:
            raise NcError("Rijndael-256: the key must be 32 bytes")
        self._rk = _expand_key(key)
        self._drk = None

    def _check(self):
        if self._rk is None:
            raise NcError("Rijndael-256: the context was cleared")

    def encrypt_block(self, block: bytes) -> bytes:
        """Encrypt one 32-byte block."""
        self._check()
        if len(block) != BLOCKBYTES:
            raise NcError("Rijndael-256: a block must be 32 bytes")
        T0 = _TE0; T1 = _TE1; T2 = _TE2; T3 = _TE3
        rk = self._rk
        x = int.from_bytes(block, "big")
        s = [((x >> (224 - 32 * c)) & 0xFFFFFFFF) ^ rk[0][c] for c in range(8)]
        for r in range(1, ROUNDS):
            k = rk[r]
            s = [
                T0[s[0] >> 24] ^ T1[(s[1] >> 16) & 255] ^ T2[(s[3] >> 8) & 255] ^ T3[s[4] & 255] ^ k[0],
                T0[s[1] >> 24] ^ T1[(s[2] >> 16) & 255] ^ T2[(s[4] >> 8) & 255] ^ T3[s[5] & 255] ^ k[1],
                T0[s[2] >> 24] ^ T1[(s[3] >> 16) & 255] ^ T2[(s[5] >> 8) & 255] ^ T3[s[6] & 255] ^ k[2],
                T0[s[3] >> 24] ^ T1[(s[4] >> 16) & 255] ^ T2[(s[6] >> 8) & 255] ^ T3[s[7] & 255] ^ k[3],
                T0[s[4] >> 24] ^ T1[(s[5] >> 16) & 255] ^ T2[(s[7] >> 8) & 255] ^ T3[s[0] & 255] ^ k[4],
                T0[s[5] >> 24] ^ T1[(s[6] >> 16) & 255] ^ T2[(s[0] >> 8) & 255] ^ T3[s[1] & 255] ^ k[5],
                T0[s[6] >> 24] ^ T1[(s[7] >> 16) & 255] ^ T2[(s[1] >> 8) & 255] ^ T3[s[2] & 255] ^ k[6],
                T0[s[7] >> 24] ^ T1[(s[0] >> 16) & 255] ^ T2[(s[2] >> 8) & 255] ^ T3[s[3] & 255] ^ k[7],
            ]
        S = SBOX
        k = rk[ROUNDS]
        out = 0
        for c in range(8):
            out = (out << 32) | (
                (
                    (S[s[c] >> 24] << 24)
                    | (S[(s[(c + 1) & 7] >> 16) & 255] << 16)
                    | (S[(s[(c + 3) & 7] >> 8) & 255] << 8)
                    | S[s[(c + 4) & 7] & 255]
                )
                ^ k[c]
            )
        return out.to_bytes(32, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        """Decrypt one 32-byte block."""
        self._check()
        if len(block) != BLOCKBYTES:
            raise NcError("Rijndael-256: a block must be 32 bytes")
        drk = self._drk
        if drk is None:
            drk = self._drk = _invert_schedule(self._rk)
        T0 = _TD0; T1 = _TD1; T2 = _TD2; T3 = _TD3
        x = int.from_bytes(block, "big")
        s = [((x >> (224 - 32 * c)) & 0xFFFFFFFF) ^ drk[0][c] for c in range(8)]
        for r in range(1, ROUNDS):
            k = drk[r]
            s = [
                T0[s[0] >> 24] ^ T1[(s[7] >> 16) & 255] ^ T2[(s[5] >> 8) & 255] ^ T3[s[4] & 255] ^ k[0],
                T0[s[1] >> 24] ^ T1[(s[0] >> 16) & 255] ^ T2[(s[6] >> 8) & 255] ^ T3[s[5] & 255] ^ k[1],
                T0[s[2] >> 24] ^ T1[(s[1] >> 16) & 255] ^ T2[(s[7] >> 8) & 255] ^ T3[s[6] & 255] ^ k[2],
                T0[s[3] >> 24] ^ T1[(s[2] >> 16) & 255] ^ T2[(s[0] >> 8) & 255] ^ T3[s[7] & 255] ^ k[3],
                T0[s[4] >> 24] ^ T1[(s[3] >> 16) & 255] ^ T2[(s[1] >> 8) & 255] ^ T3[s[0] & 255] ^ k[4],
                T0[s[5] >> 24] ^ T1[(s[4] >> 16) & 255] ^ T2[(s[2] >> 8) & 255] ^ T3[s[1] & 255] ^ k[5],
                T0[s[6] >> 24] ^ T1[(s[5] >> 16) & 255] ^ T2[(s[3] >> 8) & 255] ^ T3[s[2] & 255] ^ k[6],
                T0[s[7] >> 24] ^ T1[(s[6] >> 16) & 255] ^ T2[(s[4] >> 8) & 255] ^ T3[s[3] & 255] ^ k[7],
            ]
        S = INV_SBOX
        k = drk[ROUNDS]
        out = 0
        for c in range(8):
            out = (out << 32) | (
                (
                    (S[s[c] >> 24] << 24)
                    | (S[(s[(c - 1) & 7] >> 16) & 255] << 16)
                    | (S[(s[(c - 3) & 7] >> 8) & 255] << 8)
                    | S[s[(c - 4) & 7] & 255]
                )
                ^ k[c]
            )
        return out.to_bytes(32, "big")

    def encrypt_blocks(self, data: bytes) -> bytes:
        """Encrypt any number of whole 32-byte blocks independently (ECB)."""
        self._check()
        size = len(data)
        if size & 31:
            raise NcError("Rijndael-256: the data length must be a multiple of 32 bytes")
        if size <= 32:
            return self.encrypt_block(data) if size else b""
        data = bytes(data)
        step = _BATCH * 32
        if size <= step:
            return _encrypt_many(self._rk, data)
        return b"".join([_encrypt_many(self._rk, data[i : i + step]) for i in range(0, size, step)])

    def clear(self) -> None:
        """Drop the expanded key (best effort: Python cannot wipe memory reliably)."""
        self._rk = None
        self._drk = None


# ---------------------------------------------------------- C-style function interface
def rijndael256_init(key: bytes) -> Rijndael256:
    """Expand ``key`` (exactly 32 bytes) and return the context."""
    return Rijndael256(key)


def _ctx(ctx):
    if not isinstance(ctx, Rijndael256):
        raise NcError("Rijndael-256: not a context")
    return ctx


def rijndael256_encrypt_block(ctx: Rijndael256, block: bytes) -> bytes:
    return _ctx(ctx).encrypt_block(block)


def rijndael256_decrypt_block(ctx: Rijndael256, block: bytes) -> bytes:
    return _ctx(ctx).decrypt_block(block)


def rijndael256_clear(ctx: Rijndael256) -> None:
    _ctx(ctx).clear()
