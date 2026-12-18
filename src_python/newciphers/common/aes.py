"""AES-128/192/256 (FIPS 197) in pure Python.

Several schemes call AES heavily, so there are two code paths:

- single blocks use four 32-bit T-tables per direction;
- many blocks at once (``AES.encrypt_blocks``, ``ecb_encrypt``, ``ctr_keystream``) are
  packed into one big integer, so that every round is a handful of C-speed operations
  (``bytes.translate`` for SubBytes, masks and shifts for ShiftRows and MixColumns).
  This is 10 to 20 times faster per block: batch your blocks whenever you can.

All tables are computed at import time from the GF(2^8) definition; nothing is
hard-coded. Table lookups are data-dependent: this code is NOT constant-time.

Public API:

- ``AES(key)`` with ``encrypt_block(b16)``, ``decrypt_block(b16)`` and
  ``encrypt_blocks(data)`` (any number of whole blocks, ECB)
- ``ctr_keystream(key, iv16, n)``   n bytes of AES-CTR keystream
- ``ecb_encrypt(key, data)``        ECB encryption of whole blocks
- ``SBOX`` / ``INV_SBOX``           the AES S-box and its inverse (``bytes`` of length 256)
"""

from functools import lru_cache

from .errors import NcError

__all__ = ["AES", "ctr_keystream", "ecb_encrypt", "SBOX", "INV_SBOX", "BLOCK_SIZE"]

BLOCK_SIZE = 16
_MASK128 = (1 << 128) - 1


# ----------------------------------------------------------------------------- tables
def _build_tables():
    # exp/log tables of GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, generator 3
    exp = [0] * 510
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x ^= ((x << 1) ^ (0x11B if x & 0x80 else 0)) & 0x1FF  # x *= 3
        x &= 0xFF
    for i in range(255, 510):
        exp[i] = exp[i - 255]

    def mul(a, b):
        return exp[log[a] + log[b]] if a and b else 0

    sbox = [0] * 256
    inv = [0] * 256
    for a in range(256):
        b = exp[255 - log[a]] if a else 0  # multiplicative inverse (0 -> 0)
        s = b
        for sh in (1, 2, 3, 4):  # affine transformation
            s ^= ((b << sh) | (b >> (8 - sh))) & 0xFF
        s ^= 0x63
        sbox[a] = s
        inv[s] = a

    te = [[0] * 256 for _ in range(4)]
    td = [[0] * 256 for _ in range(4)]
    for a in range(256):
        s = sbox[a]
        w = (mul(s, 2) << 24) | (s << 16) | (s << 8) | mul(s, 3)
        i = inv[a]
        d = (mul(i, 14) << 24) | (mul(i, 9) << 16) | (mul(i, 13) << 8) | mul(i, 11)
        for t in range(4):
            te[t][a] = w
            td[t][a] = d
            w = ((w >> 8) | (w << 24)) & 0xFFFFFFFF
            d = ((d >> 8) | (d << 24)) & 0xFFFFFFFF
    return sbox, inv, te, td


_S, _SI, _TE, _TD = _build_tables()
_TE0, _TE1, _TE2, _TE3 = _TE
_TD0, _TD1, _TD2, _TD3 = _TD

SBOX = bytes(_S)
INV_SBOX = bytes(_SI)

_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]  # x^i in GF(2^8)


# ----------------------------------------------------------------------- key schedule
@lru_cache(maxsize=256)
def _expand_key(key: bytes):
    """Return the encryption round keys as a tuple of (w0, w1, w2, w3) per round."""
    nk = len(key) >> 2
    nr = nk + 6
    S = _S
    w = [int.from_bytes(key[4 * i : 4 * i + 4], "big") for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = (
                (S[(t >> 16) & 0xFF] << 24)
                | (S[(t >> 8) & 0xFF] << 16)
                | (S[t & 0xFF] << 8)
                | S[t >> 24]
            ) ^ (_RCON[i // nk - 1] << 24)
        elif nk > 6 and i % nk == 4:
            t = (
                (S[t >> 24] << 24)
                | (S[(t >> 16) & 0xFF] << 16)
                | (S[(t >> 8) & 0xFF] << 8)
                | S[t & 0xFF]
            )
        w.append(w[i - nk] ^ t)
    return tuple(tuple(w[4 * r : 4 * r + 4]) for r in range(nr + 1))


def _invert_schedule(rk):
    """Round keys of the equivalent inverse cipher (FIPS 197, section 5.3.5)."""
    S = _S
    out = [rk[-1]]
    for r in range(len(rk) - 2, 0, -1):
        out.append(
            tuple(
                _TD0[S[x >> 24]]
                ^ _TD1[S[(x >> 16) & 0xFF]]
                ^ _TD2[S[(x >> 8) & 0xFF]]
                ^ _TD3[S[x & 0xFF]]
                for x in rk[r]
            )
        )
    out.append(rk[0])
    return tuple(out)


# ------------------------------------------------------- many blocks in one big integer
_BATCH = 2048  # blocks per big integer (32 KiB): keeps the operands cache-friendly
_mask_cache = {}


def _masks(n):
    """Bit masks for ``n`` blocks packed big-endian into one integer."""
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
        )
        if len(_mask_cache) >= 64:
            _mask_cache.clear()
        _mask_cache[n] = m
    return m


def _encrypt_many(rk, data):
    """Encrypt ``len(data) // 16`` blocks at once; ``rk`` is the word schedule."""
    size = len(data)
    n = size >> 4
    M7F, M01, L8, R8, H16, A0, A1, B1, A2, B2, A3, B3 = _masks(n)
    from_bytes = int.from_bytes
    keys = [
        from_bytes(((w[0] << 96) | (w[1] << 64) | (w[2] << 32) | w[3]).to_bytes(16, "big") * n, "big")
        for w in rk
    ]
    sbox = SBOX
    x = from_bytes(data, "big") ^ keys[0]
    for k in keys[1:-1]:
        # SubBytes
        x = from_bytes(x.to_bytes(size, "big").translate(sbox), "big")
        # ShiftRows: row r moves r columns (32 bits each) to the left, cyclically
        x = (
            (x & A0)
            | ((x & A1) << 32) | ((x & B1) >> 96)
            | ((x & A2) << 64) | ((x & B2) >> 64)
            | ((x & A3) << 96) | ((x & B3) >> 32)
        )
        # MixColumns: 2*(x ^ rotl8 x) ^ rotl8 x ^ rotl16 (x ^ rotl8 x), per 32-bit column
        r8 = ((x & L8) << 8) | ((x >> 24) & R8)
        u = x ^ r8
        x = (
            (((u & M7F) << 1) ^ (((u >> 7) & M01) * 0x1B))
            ^ r8 ^ ((u & H16) << 16) ^ ((u >> 16) & H16) ^ k
        )
    x = from_bytes(x.to_bytes(size, "big").translate(sbox), "big")
    x = (
        (x & A0)
        | ((x & A1) << 32) | ((x & B1) >> 96)
        | ((x & A2) << 64) | ((x & B2) >> 64)
        | ((x & A3) << 96) | ((x & B3) >> 32)
    )
    return (x ^ keys[-1]).to_bytes(size, "big")


# ------------------------------------------------------------------------------ cipher
class AES:
    """AES with a 16-, 24- or 32-byte key (AES-128, AES-192, AES-256).

    ``encrypt_block`` / ``decrypt_block`` process exactly one 16-byte block.
    Wrong key or block lengths raise ``NcError``.
    """

    __slots__ = ("_rk", "_first", "_mid", "_last", "_drk")

    def __init__(self, key: bytes):
        key = bytes(key)
        if len(key) not in (16, 24, 32):
            raise NcError("AES: the key must be 16, 24 or 32 bytes")
        rk = _expand_key(key)
        self._rk = rk
        self._first = rk[0]
        self._mid = rk[1:-1]
        self._last = rk[-1]
        self._drk = None  # decryption schedule, built on first use

    # -- core, on 128-bit big-endian integers (also used by the DRBG and CTR mode)
    def _encrypt_int(self, x: int) -> int:
        T0 = _TE0; T1 = _TE1; T2 = _TE2; T3 = _TE3
        k0, k1, k2, k3 = self._first
        s0 = (x >> 96) ^ k0
        s1 = ((x >> 64) & 0xFFFFFFFF) ^ k1
        s2 = ((x >> 32) & 0xFFFFFFFF) ^ k2
        s3 = (x & 0xFFFFFFFF) ^ k3
        for k0, k1, k2, k3 in self._mid:
            t0 = T0[s0 >> 24] ^ T1[(s1 >> 16) & 0xFF] ^ T2[(s2 >> 8) & 0xFF] ^ T3[s3 & 0xFF] ^ k0
            t1 = T0[s1 >> 24] ^ T1[(s2 >> 16) & 0xFF] ^ T2[(s3 >> 8) & 0xFF] ^ T3[s0 & 0xFF] ^ k1
            t2 = T0[s2 >> 24] ^ T1[(s3 >> 16) & 0xFF] ^ T2[(s0 >> 8) & 0xFF] ^ T3[s1 & 0xFF] ^ k2
            s3 = T0[s3 >> 24] ^ T1[(s0 >> 16) & 0xFF] ^ T2[(s1 >> 8) & 0xFF] ^ T3[s2 & 0xFF] ^ k3
            s0 = t0; s1 = t1; s2 = t2
        S = _S
        k0, k1, k2, k3 = self._last
        return (
            ((((S[s0 >> 24] << 24) | (S[(s1 >> 16) & 0xFF] << 16) | (S[(s2 >> 8) & 0xFF] << 8) | S[s3 & 0xFF]) ^ k0) << 96)
            | ((((S[s1 >> 24] << 24) | (S[(s2 >> 16) & 0xFF] << 16) | (S[(s3 >> 8) & 0xFF] << 8) | S[s0 & 0xFF]) ^ k1) << 64)
            | ((((S[s2 >> 24] << 24) | (S[(s3 >> 16) & 0xFF] << 16) | (S[(s0 >> 8) & 0xFF] << 8) | S[s1 & 0xFF]) ^ k2) << 32)
            | (((S[s3 >> 24] << 24) | (S[(s0 >> 16) & 0xFF] << 16) | (S[(s1 >> 8) & 0xFF] << 8) | S[s2 & 0xFF]) ^ k3)
        )

    def _decrypt_int(self, x: int) -> int:
        drk = self._drk
        if drk is None:
            drk = self._drk = _invert_schedule(self._rk)
        T0 = _TD0; T1 = _TD1; T2 = _TD2; T3 = _TD3
        k0, k1, k2, k3 = drk[0]
        s0 = (x >> 96) ^ k0
        s1 = ((x >> 64) & 0xFFFFFFFF) ^ k1
        s2 = ((x >> 32) & 0xFFFFFFFF) ^ k2
        s3 = (x & 0xFFFFFFFF) ^ k3
        for k0, k1, k2, k3 in drk[1:-1]:
            t0 = T0[s0 >> 24] ^ T1[(s3 >> 16) & 0xFF] ^ T2[(s2 >> 8) & 0xFF] ^ T3[s1 & 0xFF] ^ k0
            t1 = T0[s1 >> 24] ^ T1[(s0 >> 16) & 0xFF] ^ T2[(s3 >> 8) & 0xFF] ^ T3[s2 & 0xFF] ^ k1
            t2 = T0[s2 >> 24] ^ T1[(s1 >> 16) & 0xFF] ^ T2[(s0 >> 8) & 0xFF] ^ T3[s3 & 0xFF] ^ k2
            s3 = T0[s3 >> 24] ^ T1[(s2 >> 16) & 0xFF] ^ T2[(s1 >> 8) & 0xFF] ^ T3[s0 & 0xFF] ^ k3
            s0 = t0; s1 = t1; s2 = t2
        S = _SI
        k0, k1, k2, k3 = drk[-1]
        return (
            ((((S[s0 >> 24] << 24) | (S[(s3 >> 16) & 0xFF] << 16) | (S[(s2 >> 8) & 0xFF] << 8) | S[s1 & 0xFF]) ^ k0) << 96)
            | ((((S[s1 >> 24] << 24) | (S[(s0 >> 16) & 0xFF] << 16) | (S[(s3 >> 8) & 0xFF] << 8) | S[s2 & 0xFF]) ^ k1) << 64)
            | ((((S[s2 >> 24] << 24) | (S[(s1 >> 16) & 0xFF] << 16) | (S[(s0 >> 8) & 0xFF] << 8) | S[s3 & 0xFF]) ^ k2) << 32)
            | (((S[s3 >> 24] << 24) | (S[(s2 >> 16) & 0xFF] << 16) | (S[(s1 >> 8) & 0xFF] << 8) | S[s0 & 0xFF]) ^ k3)
        )

    # -- public block API
    def encrypt_block(self, block: bytes) -> bytes:
        """Encrypt one 16-byte block."""
        if len(block) != 16:
            raise NcError("AES: a block must be 16 bytes")
        return self._encrypt_int(int.from_bytes(block, "big")).to_bytes(16, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        """Decrypt one 16-byte block."""
        if len(block) != 16:
            raise NcError("AES: a block must be 16 bytes")
        return self._decrypt_int(int.from_bytes(block, "big")).to_bytes(16, "big")

    def encrypt_blocks(self, data: bytes) -> bytes:
        """Encrypt any number of whole 16-byte blocks independently (ECB).

        Much faster per block than calling ``encrypt_block`` in a loop.
        """
        size = len(data)
        if size & 15:
            raise NcError("AES: the data length must be a multiple of 16 bytes")
        if size <= 16:
            if not size:
                return b""
            return self._encrypt_int(int.from_bytes(data, "big")).to_bytes(16, "big")
        rk = self._rk
        step = _BATCH * 16
        if size <= step:
            return _encrypt_many(rk, data)
        data = bytes(data)
        return b"".join([_encrypt_many(rk, data[i : i + step]) for i in range(0, size, step)])


# ------------------------------------------------------------------------------- modes
def ctr_keystream(key: bytes, iv16: bytes, n: int) -> bytes:
    """Return ``n`` bytes of AES-CTR keystream.

    The counter block starts at ``iv16`` and is incremented as one 128-bit
    big-endian integer (wrapping modulo 2^128), as in NIST SP 800-38A:
    ``E(iv) || E(iv + 1) || ...``, truncated to ``n`` bytes.
    XOR the result with the data to encrypt or decrypt.
    """
    if len(iv16) != 16:
        raise NcError("AES-CTR: the IV must be 16 bytes")
    if not isinstance(n, int) or isinstance(n, bool) or n < 0:
        raise NcError("AES-CTR: n must be a non-negative integer")
    cipher = AES(key)
    ctr = int.from_bytes(iv16, "big")
    nblocks = (n + 15) >> 4
    parts = []
    for start in range(0, nblocks, _BATCH):
        stop = min(start + _BATCH, nblocks)
        if ctr + stop <= _MASK128 + 1:
            counters = b"".join([i.to_bytes(16, "big") for i in range(ctr + start, ctr + stop)])
        else:
            counters = b"".join(
                [((ctr + i) & _MASK128).to_bytes(16, "big") for i in range(start, stop)]
            )
        parts.append(cipher.encrypt_blocks(counters))
    out = b"".join(parts)
    return out if len(out) == n else out[:n]


def ecb_encrypt(key: bytes, data: bytes) -> bytes:
    """Encrypt ``data`` (a multiple of 16 bytes) block by block in ECB mode."""
    if len(data) % 16:
        raise NcError("AES-ECB: the data length must be a multiple of 16 bytes")
    return AES(key).encrypt_blocks(data)
