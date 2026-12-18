"""Field arithmetic of MQOM v3.

Base fields: GF(2) and GF(16).  Extension fields: GF(256) (Rijndael polynomial
x^8 + x^4 + x^3 + x + 1) and GF(256^2) = GF(256)[X] / (X^2 + X + 32), stored as a 16-bit
value ``a1 << 8 | a0`` and serialised little-endian.  GF(16) is embedded in GF(256) through
the basis (1, 0xE0, 0x5D, 0xB0); GF(256) is the constant-polynomial subfield of GF(256^2).

Extension-field vectors are plain Python lists of ints.  The only heavy operation of the
scheme, a product of the (triangular) MQ matrices with a vector, is done as a linear
combination of whole rows: a row times a scalar is one ``bytes.translate`` through a
256-entry multiplication row, and rows are added as big integers.

All tables are computed at import time; lookups are data-dependent (not constant-time).
"""


def _build_gf256():
    exp = [0] * 510
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x ^= (x << 1) ^ (0x11B if x & 0x80 else 0)  # x *= 3
        x &= 0xFF
    for i in range(255, 510):
        exp[i] = exp[i - 255]
    rows = [bytes(256)]
    for a in range(1, 256):
        la = log[a]
        rows.append(bytes([0] + [exp[la + log[b]] for b in range(1, 256)]))
    return rows


#: MUL[a][b] = a * b in GF(256); each row is a ``bytes`` usable with ``bytes.translate``.
MUL = _build_gf256()
_MUL32 = MUL[32]

#: lift of a GF(16) element into GF(256)
GF16_LIFT = bytes(
    (a & 1) ^ (0xE0 if a & 2 else 0) ^ (0x5D if a & 4 else 0) ^ (0xB0 if a & 8 else 0)
    for a in range(16)
)
_LIFT_LO = bytes(GF16_LIFT[b & 15] for b in range(256))
_LIFT_HI = bytes(GF16_LIFT[b >> 4] for b in range(256))


def lift_base(data: bytes, base_bits: int, n: int):
    """Unpack ``n`` base-field elements and lift them to the extension field (list of ints)."""
    if base_bits == 1:
        v = int.from_bytes(data, "little")
        return [(v >> i) & 1 for i in range(n)]
    out = [0] * n
    out[0::2] = data.translate(_LIFT_LO)[: (n + 1) // 2]
    out[1::2] = data.translate(_LIFT_HI)[: n // 2]
    return out


class Gf256:
    """GF(256), one byte per element."""

    nbytes = 1

    @staticmethod
    def parse(data: bytes):
        return list(data)

    @staticmethod
    def serialize(v) -> bytes:
        return bytes(v)

    @staticmethod
    def mul(a: int, b: int) -> int:
        return MUL[a][b]

    @staticmethod
    def dot(a, b) -> int:
        m = MUL
        r = 0
        for x, y in zip(a, b):
            r ^= m[x][y]
        return r

    @staticmethod
    def scale(c: int, v):
        return list(bytes(v).translate(MUL[c]))

    @staticmethod
    def prep_row(data: bytes):
        return data

    @staticmethod
    def combine(rows, coeffs, n: int):
        """sum_r coeffs[r] * rows[r] (rows may be shorter than ``n``: zero-padded)."""
        m = MUL
        fb = int.from_bytes
        acc = 0
        for row, c in zip(rows, coeffs):
            if c:
                acc ^= fb(row.translate(m[c]), "little")
        return list(acc.to_bytes(n, "little"))


class Gf256to2:
    """GF(256^2) = GF(256)[X]/(X^2 + X + 32), two bytes per element (low coefficient first)."""

    nbytes = 2

    @staticmethod
    def parse(data: bytes):
        lo = data[0::2]
        hi = data[1::2]
        return [a | (b << 8) for a, b in zip(lo, hi)]

    @staticmethod
    def serialize(v) -> bytes:
        return b"".join([x.to_bytes(2, "little") for x in v])

    @staticmethod
    def mul(a: int, b: int) -> int:
        m = MUL
        a0 = a & 255
        a1 = a >> 8
        b0 = b & 255
        b1 = b >> 8
        a0b0 = m[a0][b0]
        a1b1 = m[a1][b1]
        return ((a0b0 ^ m[a0 ^ a1][b0 ^ b1]) << 8) | (a0b0 ^ _MUL32[a1b1])

    @staticmethod
    def dot(a, b) -> int:
        m = MUL
        s00 = 0  # sum a0*b0
        s11 = 0  # sum a1*b1
        sxx = 0  # sum (a0^a1)*(b0^b1)
        for x, y in zip(a, b):
            if x and y:
                a0 = x & 255
                a1 = x >> 8
                b0 = y & 255
                b1 = y >> 8
                s00 ^= m[a0][b0]
                s11 ^= m[a1][b1]
                sxx ^= m[a0 ^ a1][b0 ^ b1]
        return ((s00 ^ sxx) << 8) | (s00 ^ _MUL32[s11])

    @classmethod
    def scale(cls, c: int, v):
        mul = cls.mul
        return [mul(c, x) for x in v]

    @staticmethod
    def prep_row(data: bytes):
        return (data[0::2], data[1::2])

    @staticmethod
    def combine(rows, coeffs, n: int):
        m = MUL
        fb = int.from_bytes
        acc_lo = 0
        acc_hi = 0
        for (lo, hi), c in zip(rows, coeffs):
            if c:
                c0 = c & 255
                c1 = c >> 8
                # (a1 X + a0)(c1 X + c0) = (a1(c0+c1) + a0 c1) X + (a0 c0 + 32 a1 c1)
                if c1:
                    acc_lo ^= fb(lo.translate(m[c0]), "little") ^ fb(hi.translate(m[_MUL32[c1]]), "little")
                    acc_hi ^= fb(hi.translate(m[c0 ^ c1]), "little") ^ fb(lo.translate(m[c1]), "little")
                else:
                    acc_lo ^= fb(lo.translate(m[c0]), "little")
                    acc_hi ^= fb(hi.translate(m[c0]), "little")
        lo = acc_lo.to_bytes(n, "little")
        hi = acc_hi.to_bytes(n, "little")
        return [a | (b << 8) for a, b in zip(lo, hi)]


def vec_add(a, b):
    return [x ^ y for x, y in zip(a, b)]
