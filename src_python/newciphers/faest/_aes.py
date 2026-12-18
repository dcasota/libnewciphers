"""AES / Rijndael pieces of FAEST.

Two implementations with different jobs:

- ``Rijndael``: a plain byte-oriented cipher with 128-, 192- or 256-bit blocks.
  It is slow but exposes its round functions, which the witness extension and
  the Even-Mansour one-way functions need.  It runs a few times per signature.
- ``prg_lanes``: the seed-expansion PRG (AES-128/192/256 in counter mode, one
  key per seed).  FAEST calls it for every node of the GGM tree, so here many
  seeds ("lanes") are encrypted at once: the bytes of all lanes are packed
  into one big integer and every AES step is a handful of big-integer
  operations (``bytes.translate`` for SubBytes, masks and shifts for the rest),
  key schedule included.
"""

import struct
from array import array

from ..common import aes as _caes

SBOX = _caes.SBOX

RCON = (
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
    0x2F, 0x5E, 0xBC, 0x63, 0xC6, 0x97, 0x35, 0x6A, 0xD4, 0xB3, 0x7D, 0xFA, 0xEF, 0xC5, 0x91,
)

_XT = bytes(((x << 1) ^ (0x1B if x & 0x80 else 0)) & 0xFF for x in range(256))


def expand_key(key, key_words, block_words, num_rounds):
    """Rijndael key schedule; returns the round keys as a list of ``bytes`` (4*block_words each)."""
    w = [bytes(key[4 * k:4 * k + 4]) for k in range(key_words)]
    for k in range(key_words, block_words * (num_rounds + 1)):
        t = w[k - 1]
        if k % key_words == 0:
            t = bytes((SBOX[t[1]] ^ RCON[k // key_words - 1], SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]))
        elif key_words > 6 and k % key_words == 4:
            t = t.translate(SBOX)
        p = w[k - key_words]
        w.append(bytes((p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3])))
    return [b"".join(w[r * block_words:(r + 1) * block_words]) for r in range(num_rounds + 1)]


class Rijndael:
    """Rijndael with ``block_words`` 32-bit columns; the state is ``bytes`` (column-major, as in FIPS 197)."""

    def __init__(self, key, key_words, block_words, num_rounds):
        self.nb = block_words
        self.rounds = num_rounds
        self.round_keys = expand_key(key, key_words, block_words, num_rounds)
        offs = (0, 1, 3, 4) if block_words == 8 else (0, 1, 2, 3)
        self._shift = [4 * ((c + offs[r]) % block_words) + r for c in range(block_words) for r in range(4)]

    def add_round_key(self, state, r):
        rk = self.round_keys[r]
        return bytes(a ^ b for a, b in zip(state, rk))

    @staticmethod
    def sub_bytes(state):
        return state.translate(SBOX)

    def shift_rows(self, state):
        return bytes(state[i] for i in self._shift)

    def mix_columns(self, state):
        out = bytearray(len(state))
        xt = _XT
        for c in range(0, len(state), 4):
            a0, a1, a2, a3 = state[c:c + 4]
            s = a0 ^ a1 ^ a2 ^ a3
            out[c] = a0 ^ s ^ xt[a0 ^ a1]
            out[c + 1] = a1 ^ s ^ xt[a1 ^ a2]
            out[c + 2] = a2 ^ s ^ xt[a2 ^ a3]
            out[c + 3] = a3 ^ s ^ xt[a3 ^ a0]
        return bytes(out)

    def encrypt(self, block):
        s = self.add_round_key(bytes(block), 0)
        for r in range(1, self.rounds):
            s = self.add_round_key(self.mix_columns(self.shift_rows(self.sub_bytes(s))), r)
        return self.add_round_key(self.shift_rows(self.sub_bytes(s)), self.rounds)


# --------------------------------------------------------------------------- PRG on lanes
_LANES = 512  # lanes per big integer (bigger is not faster: the operands leave the CPU cache)
_masks_cache = {}


def _rep(pattern, n):
    return int.from_bytes(bytes(pattern) * n, "big")


def _masks(n):
    m = _masks_cache.get(n)
    if m is None:
        col = 4 * n  # bytes per column block
        def rows(r, cols):
            return int.from_bytes(
                b"".join((bytes([0xFF if i == r else 0 for i in range(4)]) if c in cols else bytes(4)) * n
                         for c in range(4)), "big")
        m = dict(
            m7f=_rep([0x7F] * 4, 4 * n), m01=_rep([0x01] * 4, 4 * n),
            l8=_rep([0, 255, 255, 255], 4 * n), r8=_rep([0, 0, 0, 255], 4 * n),
            h16=_rep([0, 0, 255, 255], 4 * n),
            a0=rows(0, (0, 1, 2, 3)),
            a1=rows(1, (1, 2, 3)), b1=rows(1, (0,)),
            a2=rows(2, (2, 3)), b2=rows(2, (0, 1)),
            a3=rows(3, (3,)), b3=rows(3, (0, 1, 2)),
            wl8=_rep([0, 255, 255, 255], n), wr8=_rep([0, 0, 0, 255], n),
            rcon=[_rep([rc, 0, 0, 0], n) for rc in RCON[:10]],
            s=8 * col,
        )
        if len(_masks_cache) > 16:
            _masks_cache.clear()
        _masks_cache[n] = m
    return m


def _lane_round_keys(keys, n, nk, m):
    """Key schedules of ``n`` AES keys at once; returns one integer per round key.

    Layout of every returned integer (and of the cipher state): four blocks of
    ``4*n`` bytes, block ``c`` holding column ``c`` of all lanes (big-endian words).
    """
    fb = int.from_bytes
    ka = array("I", keys)
    size = 4 * n
    w = [fb(ka[j::nk].tobytes(), "big") for j in range(nk)]
    wl8 = m["wl8"]
    wr8 = m["wr8"]
    rcon = m["rcon"]
    nr = nk + 6
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = ((t & wl8) << 8) | ((t >> 24) & wr8)
            t = fb(t.to_bytes(size, "big").translate(SBOX), "big") ^ rcon[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = fb(t.to_bytes(size, "big").translate(SBOX), "big")
        w.append(w[i - nk] ^ t)
    s = m["s"]
    return [(w[4 * r] << (3 * s)) | (w[4 * r + 1] << (2 * s)) | (w[4 * r + 2] << s) | w[4 * r + 3]
            for r in range(nr + 1)]


def _lane_encrypt(rks, x, n, m):
    """Encrypt one block per lane; ``x`` and the result use the column-block layout."""
    size = 16 * n
    fb = int.from_bytes
    sbox = SBOX
    m7f = m["m7f"]; m01 = m["m01"]; l8 = m["l8"]; r8m = m["r8"]; h16 = m["h16"]
    a0 = m["a0"]; a1 = m["a1"]; b1 = m["b1"]; a2 = m["a2"]; b2 = m["b2"]; a3 = m["a3"]; b3 = m["b3"]
    s = m["s"]; s2 = 2 * s; s3 = 3 * s
    x ^= rks[0]
    for k in rks[1:-1]:
        x = fb(x.to_bytes(size, "big").translate(sbox), "big")
        x = ((x & a0)
             | ((x & a1) << s) | ((x & b1) >> s3)
             | ((x & a2) << s2) | ((x & b2) >> s2)
             | ((x & a3) << s3) | ((x & b3) >> s))
        r8 = ((x & l8) << 8) | ((x >> 24) & r8m)
        u = x ^ r8
        x = ((((u & m7f) << 1) ^ (((u >> 7) & m01) * 0x1B))
             ^ r8 ^ ((u & h16) << 16) ^ ((u >> 16) & h16) ^ k)
    x = fb(x.to_bytes(size, "big").translate(sbox), "big")
    x = ((x & a0)
         | ((x & a1) << s) | ((x & b1) >> s3)
         | ((x & a2) << s2) | ((x & b2) >> s2)
         | ((x & a3) << s3) | ((x & b3) >> s))
    return x ^ rks[-1]


def prg_lanes(keys, key_bytes, iv, tweaks, nblocks):
    """Run the FAEST PRG for many seeds.

    ``keys``: the seeds, concatenated (``key_bytes`` each: 16, 24 or 32).
    ``iv``: the 16-byte IV; ``tweaks``: one 32-bit tweak for all lanes or a
    sequence with one tweak per lane (added to the upper IV word).
    Returns ``16 * nblocks`` output bytes per lane, lanes concatenated.
    The counter (lower IV word, little-endian) is incremented per block.
    """
    total = len(keys) // key_bytes
    nk = key_bytes // 4
    iv0, iv1, iv2, iv3 = struct.unpack("<4I", iv)
    per_lane = not isinstance(tweaks, int)
    out = []
    for start in range(0, total, _LANES):
        n = min(_LANES, total - start)
        m = _masks(n)
        rks = _lane_round_keys(keys[start * key_bytes:(start + n) * key_bytes], n, nk, m)
        if per_lane:
            col3 = struct.pack("<%dI" % n, *[(iv3 + t) & 0xFFFFFFFF for t in tweaks[start:start + n]])
        else:
            col3 = struct.pack("<I", (iv3 + tweaks) & 0xFFFFFFFF) * n
        tail = int.from_bytes(struct.pack("<I", iv1) * n + struct.pack("<I", iv2) * n + col3, "big")
        shift = 96 * n
        size = 16 * n
        buf = array("I", bytes(size * nblocks))
        step = 4 * nblocks
        for b in range(nblocks):
            c0 = int.from_bytes(struct.pack("<I", (iv0 + b) & 0xFFFFFFFF) * n, "big")
            y = _lane_encrypt(rks, (c0 << shift) | tail, n, m).to_bytes(size, "big")
            for c in range(4):
                buf[4 * b + c::step] = array("I", y[4 * n * c:4 * n * (c + 1)])
        out.append(buf.tobytes())
    return out[0] if len(out) == 1 else b"".join(out)


def prg(key, iv, tweak, outlen):
    """The PRG for a single seed, truncated to ``outlen`` bytes."""
    return prg_lanes(key, len(key), iv, tweak, (outlen + 15) >> 4)[:outlen]
