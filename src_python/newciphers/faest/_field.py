"""Binary-field arithmetic for FAEST on Python integers.

A field element is an ``int`` whose bit ``i`` is the coefficient of ``X^i``
(the C code loads elements from little-endian bytes, so
``int.from_bytes(b, "little")`` is the same value).

Fields (same reduction polynomials as ``fields.c``):

- GF(2^128): X^128 + X^7 + X^2 + X + 1
- GF(2^192): X^192 + X^7 + X^2 + X + 1
- GF(2^256): X^256 + X^10 + X^5 + X^2 + 1
- GF(2^384): X^384 + X^12 + X^3 + X^2 + 1
- GF(2^576): X^576 + X^13 + X^4 + X^3 + 1
- GF(2^768): X^768 + X^19 + X^17 + X^4 + 1

Python has no carry-less multiplication, so ``clmul`` uses one ordinary big
multiplication: every bit of an operand is moved into a byte of its own
("spread"), the two spread numbers are multiplied, and the parity of every
byte of the product is the wanted coefficient.  A byte cannot overflow as long
as fewer than 256 partial products meet in it; the one input pattern that
reaches 256 is handled separately.
"""

from ._tables import FIELD_CONSTANTS

_PARITY = bytes(48 + (b & 1) for b in range(256))  # byte -> ASCII '0' / '1'
_ONES = {}


def _ones(n):
    m = _ONES.get(n)
    if m is None:
        m = _ONES[n] = int.from_bytes(b"\x01" * n, "big")
    return m


def spread(x, nbits):
    """Move bit ``i`` of ``x`` (``x < 2**nbits``) to bit ``8*i``."""
    return int.from_bytes(format(x, "0%db" % nbits).encode("ascii"), "big") & _ones(nbits)


def unspread(p, nbits):
    """Collect the parities of the low ``nbits`` bytes of ``p`` into an integer."""
    return int(p.to_bytes(nbits, "big").translate(_PARITY), 2)


def clmul(a, b, abits, bbits):
    """Carry-less product of ``a`` (< 2**abits) and ``b`` (< 2**bbits)."""
    if bbits > 255 and b.bit_count() > 255:
        # 256 partial products could meet in one byte: split b
        half = bbits >> 1
        lo = b & ((1 << half) - 1)
        return clmul(a, lo, abits, half) ^ (clmul(a, b >> half, abits, bbits - half) << half)
    return unspread(spread(a, abits) * spread(b, bbits), abits + bbits - 1)


class Field:
    """GF(2^bits) with modulus ``X^bits + sum(X^e for e in taps) + 1``."""

    def __init__(self, bits, taps):
        self.bits = bits
        self.nbytes = bits // 8
        self.mask = (1 << bits) - 1
        self.taps = tuple(taps)
        self._fmt = "0%db" % bits
        self._ones = _ones(bits)
        self._plen = 2 * bits - 1
        self._safe = bits < 256

    def reduce(self, x):
        bits = self.bits
        mask = self.mask
        taps = self.taps
        hi = x >> bits
        while hi:
            x &= mask
            x ^= hi
            for t in taps:
                x ^= hi << t
            hi = x >> bits
        return x

    def mul(self, a, b):
        if self._safe or b.bit_count() < 256:
            ones = self._ones
            fmt = self._fmt
            p = (int.from_bytes(format(a, fmt).encode("ascii"), "big") & ones) * (
                int.from_bytes(format(b, fmt).encode("ascii"), "big") & ones
            )
            x = int(p.to_bytes(self._plen, "big").translate(_PARITY), 2)
        else:
            x = clmul(a, b, self.bits, self.bits)
        # reduction (inlined; two folds are always enough for the small taps used)
        bits = self.bits
        hi = x >> bits
        if hi:
            x &= self.mask
            x ^= hi
            for t in self.taps:
                x ^= hi << t
            hi = x >> bits
            if hi:
                x &= self.mask
                x ^= hi
                for t in self.taps:
                    x ^= hi << t
        return x

    def fixed(self, b, bbits=None):
        """Return ``f(a) = a * b`` for a multiplier that is used many times."""
        if bbits is None:
            bbits = self.bits
        if bbits > 255 and b.bit_count() > 255:
            return lambda a: self.mul_wide(a, b, bbits)
        bs = spread(b, bbits)
        ones = self._ones
        fmt = self._fmt
        plen = self.bits + bbits - 1
        bits = self.bits
        mask = self.mask
        taps = self.taps
        fb = int.from_bytes
        par = _PARITY

        def mul_fixed(a):
            x = int(((fb(format(a, fmt).encode("ascii"), "big") & ones) * bs).to_bytes(plen, "big").translate(par), 2)
            hi = x >> bits
            while hi:
                x &= mask
                x ^= hi
                for t in taps:
                    x ^= hi << t
                hi = x >> bits
            return x

        return mul_fixed

    def sq(self, a):
        # reading the binary digits in base 4 puts a zero between neighbouring bits
        return self.reduce(int(format(a, "b"), 4))

    def mul_wide(self, a, b, bbits):
        """Product of a field element with a shorter polynomial ``b`` (< 2**bbits)."""
        return self.reduce(clmul(a, b, self.bits, bbits))

    def load(self, data, off=0):
        return int.from_bytes(data[off:off + self.nbytes], "little")

    def store(self, x):
        return x.to_bytes(self.nbytes, "little")


class ProofField(Field):
    """GF(2^lambda) plus the constants used by the AES constraints."""

    def __init__(self, bits, taps):
        super().__init__(bits, taps)
        alpha, c = FIELD_CONSTANTS[bits]
        self.alpha = tuple(alpha)  # alpha^1 .. alpha^7 (alpha generates GF(2^8) inside the field)
        self.c = tuple(c)
        self.bc2 = alpha[0]  # ByteCombine of the byte 0x02
        # ByteCombine of a constant byte
        tbl = []
        for x in range(256):
            v = x & 1
            for i in range(1, 8):
                if (x >> i) & 1:
                    v ^= alpha[i - 1]
            tbl.append(v)
        self.bc_bits = tuple(tbl)
        self._alpha_spread = tuple(spread(a, bits) for a in alpha)

    def byte_combine(self, x, off=0):
        """x[off] + sum(x[off+i] * alpha^i): lift 8 bit commitments to a byte commitment."""
        if not self._safe:
            mul = self.mul
            al = self.alpha
            r = x[off]
            for i in range(1, 8):
                v = x[off + i]
                if v:
                    r ^= mul(v, al[i - 1])
            return r
        # sum the seven unreduced products, reduce once
        ones = self._ones
        fmt = self._fmt
        asp = self._alpha_spread
        fb = int.from_bytes
        acc = 0
        for i in range(1, 8):
            v = x[off + i]
            if v:
                p = (fb(format(v, fmt).encode("ascii"), "big") & ones) * asp[i - 1]
                acc ^= int(p.to_bytes(self._plen, "big").translate(_PARITY), 2)
        return x[off] ^ self.reduce(acc)

    @staticmethod
    def sq_bit(t, off=0):
        """Bit commitments of the square of the GF(2^8) element with bit commitments t[off:off+8]."""
        i0, i1, i2, i3, i4, i5, i6, i7 = t[off:off + 8]
        o7 = i6 ^ i7
        o1 = i4 ^ o7
        return [i0 ^ i4 ^ i6, o1, i1 ^ i5, o1 ^ i5, i2 ^ i4 ^ i7, i5 ^ i6, i3 ^ i5, o7]

    def byte_combine_sq(self, x, off=0):
        return self.byte_combine(self.sq_bit(x, off))


GF128 = ProofField(128, (7, 2, 1))
GF192 = ProofField(192, (7, 2, 1))
GF256 = ProofField(256, (10, 5, 2))
GF384 = Field(384, (12, 3, 2))
GF576 = Field(576, (13, 4, 3))
GF768 = Field(768, (19, 17, 4))

PROOF_FIELDS = {128: GF128, 192: GF192, 256: GF256}
LEAF_FIELDS = {128: GF384, 192: GF576, 256: GF768}
