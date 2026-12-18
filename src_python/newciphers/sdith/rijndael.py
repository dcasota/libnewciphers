"""Batched AES-128 / Rijndael-256 for SDitH (many keys or many blocks at once).

SDitH uses two block ciphers, both in encryption direction only:

- category 1:      AES-128                       (16-byte block, 16-byte key, 10 rounds)
- category 3 / 5:  Rijndael with a 256-bit block (32-byte block, 32-byte key, 14 rounds,
                   ShiftRows offsets 0, 1, 3, 4)

``newciphers.common.aes`` offers AES with one key per call. The GGM tree of SDitH needs
the opposite: tens of thousands of *different* keys, each encrypting a handful of blocks.
This module therefore works "byte-sliced": the state is a list of ``4 * Nb`` Python
integers, integer number ``j`` packing byte ``j`` of every block of the batch (block ``k``
in bits ``8k .. 8k+7``). Then

- SubBytes is one ``bytes.translate`` per state byte position,
- ShiftRows is a renaming of the list entries (free),
- MixColumns and AddRoundKey are a few XOR / shift / mask operations on big integers,

so the interpreter overhead is per round, not per block. The key schedule is done the same
way for all keys of a batch at once.

Table lookups are data-dependent: this code is NOT constant-time.
"""

import sys
from array import array

from ..common import aes as _aes

__all__ = ["BatchRijndael", "AES128", "RIJNDAEL256", "low_bytes", "rep_byte"]

_SBOX = _aes.SBOX
_ARR = "I" if array("I").itemsize == 4 else "L"
assert array(_ARR).itemsize == 4


def _rcon(count):
    out = []
    x = 1
    for _ in range(count):
        out.append(x)
        x = ((x << 1) ^ (0x11B if x & 0x80 else 0)) & 0xFF
    return out


_ones_cache = {}


def ones(n):
    """The integer 0x0101..01 with ``n`` bytes."""
    m = _ones_cache.get(n)
    if m is None:
        if len(_ones_cache) > 256:
            _ones_cache.clear()
        m = _ones_cache[n] = int.from_bytes(b"\x01" * n, "little")
    return m


def rep_byte(b, n):
    """The byte value ``b`` repeated ``n`` times, as an integer."""
    return b * ones(n) if b else 0


def low_bytes(rng):
    """Split the 32-bit integers of ``rng`` (a ``range``) into four byte vectors.

    Returns ``(b0, b1, b2, b3)``: ``b0[k]`` is the least significant byte of the
    k-th value, and so on. Used to build little-endian counter blocks.
    """
    a = array(_ARR, rng)
    if sys.byteorder != "little":
        a.byteswap()
    raw = a.tobytes()
    return raw[0::4], raw[1::4], raw[2::4], raw[3::4]


class BatchRijndael:
    """Rijndael with ``Nb = Nk`` 32-bit columns (4: AES-128, 8: Rijndael-256/256)."""

    def __init__(self, nb):
        self.nb = nb
        self.nk = nb
        self.nr = nb + 6
        self.block_bytes = 4 * nb
        self.key_bytes = 4 * nb
        self.shift = (0, 1, 2, 3) if nb == 4 else (0, 1, 3, 4)
        self.rcon = _rcon((nb * (self.nr + 1)) // self.nk)

    # ------------------------------------------------------------------ key schedule
    def key_schedule(self, key_vecs, n):
        """Expand ``n`` keys at once.

        ``key_vecs[j]`` is an integer packing byte ``j`` of the n keys. Returns the round
        keys as a list of ``Nr + 1`` lists of ``4 * Nb`` integers (same packing).
        """
        nb, nk, nr = self.nb, self.nk, self.nr
        sbox = _SBOX
        fb = int.from_bytes
        one = ones(n)
        w = [list(key_vecs[4 * i : 4 * i + 4]) for i in range(nk)]
        for i in range(nk, nb * (nr + 1)):
            t = w[i - 1]
            if i % nk == 0:
                t = [fb(x.to_bytes(n, "little").translate(sbox), "little") for x in (t[1], t[2], t[3], t[0])]
                t[0] ^= self.rcon[i // nk - 1] * one
            elif nk > 6 and i % nk == 4:
                t = [fb(x.to_bytes(n, "little").translate(sbox), "little") for x in t]
            p = w[i - nk]
            w.append([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]])
        return [[b for wd in w[nb * r : nb * (r + 1)] for b in wd] for r in range(nr + 1)]

    def key_schedule_single(self, key, n):
        """Round keys of one key, replicated for a batch of ``n`` blocks."""
        rks = self.key_schedule(list(key), 1)
        one = ones(n)
        return [[b * one for b in rk] for rk in rks]

    # --------------------------------------------------------------------- encryption
    def encrypt(self, state, rks, n):
        """Encrypt ``n`` blocks; ``state`` and the result are lists of ``4 * Nb`` integers."""
        nb, nr = self.nb, self.nr
        sbox = _SBOX
        fb = int.from_bytes
        m01 = ones(n)
        m7f = m01 * 0x7F
        order = [4 * ((c + self.shift[i]) % nb) + i for c in range(nb) for i in range(4)]
        st = [a ^ k for a, k in zip(state, rks[0])]
        for r in range(1, nr + 1):
            sb = [fb(x.to_bytes(n, "little").translate(sbox), "little") for x in st]
            rk = rks[r]
            if r < nr:
                st = []
                for c in range(nb):
                    o = 4 * c
                    a0 = sb[order[o]]
                    a1 = sb[order[o + 1]]
                    a2 = sb[order[o + 2]]
                    a3 = sb[order[o + 3]]
                    al = a0 ^ a1 ^ a2 ^ a3
                    t = a0 ^ a1
                    st.append((((t & m7f) << 1) ^ (((t >> 7) & m01) * 0x1B)) ^ al ^ a0 ^ rk[o])
                    t = a1 ^ a2
                    st.append((((t & m7f) << 1) ^ (((t >> 7) & m01) * 0x1B)) ^ al ^ a1 ^ rk[o + 1])
                    t = a2 ^ a3
                    st.append((((t & m7f) << 1) ^ (((t >> 7) & m01) * 0x1B)) ^ al ^ a2 ^ rk[o + 2])
                    t = a3 ^ a0
                    st.append((((t & m7f) << 1) ^ (((t >> 7) & m01) * 0x1B)) ^ al ^ a3 ^ rk[o + 3])
            else:
                st = [sb[order[j]] ^ rk[j] for j in range(4 * nb)]
        return st

    # ------------------------------------------------------------------- conveniences
    def encrypt_block(self, key, block):
        """Encrypt one block with one key (bytes in, bytes out). For tests."""
        rks = self.key_schedule(list(key), 1)
        return bytes(self.encrypt(list(block), rks, 1))

    def ctr_blocks(self, rks, n, const_block, counters):
        """Encrypt the ``n`` counter blocks ``const_block | counter`` (little-endian).

        ``counters`` is a ``range`` of ``n`` values below 2^32 whose bits must not overlap
        the non-zero bits of ``const_block`` in its first four bytes. ``rks`` are round
        keys for a batch of ``n``. Returns ``4 * Nb`` byte strings of length n (byte j of
        every output block).
        """
        low = low_bytes(counters)
        fb = int.from_bytes
        st = []
        for j in range(self.block_bytes):
            c = const_block[j]
            if j < 4:
                v = fb(low[j], "little")
                st.append(v | (c * ones(n)) if c else v)
            else:
                st.append(c * ones(n) if c else 0)
        return [x.to_bytes(n, "little") for x in self.encrypt(st, rks, n)]


AES128 = BatchRijndael(4)
RIJNDAEL256 = BatchRijndael(8)
