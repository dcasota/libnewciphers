"""The binary fields GF(2^128), GF(2^192) and GF(2^256) of SDitH.

Elements are Python integers below 2^lambda (bit i = coefficient of X^i, the same as the
little-endian byte strings of the C code). Reduction polynomials (``vole_private.h``):

- lambda = 128, 192:  X^lambda + X^7 + X^2 + X + 1
- lambda = 256:       X^256 + X^10 + X^5 + X^2 + 1

Python has no carry-less multiplication, so ``clmul`` borrows the ordinary big-integer
multiplication: every bit of an operand is moved into its own byte ("spread"), the spread
operands are multiplied as integers, and byte k of the product then counts the pairs
(i, j) with i + j = k; its parity is coefficient k of the carry-less product. A byte holds
counts up to 255, so one operand is cut into chunks of at most 192 bits.

Nothing here is constant-time.
"""

__all__ = ["GF"]

# byte -> ASCII '0' / '1' according to the parity of the byte
_PARITY = bytes(0x30 + (i & 1) for i in range(256))


class GF:
    def __init__(self, lam):
        if lam not in (128, 192, 256):
            raise ValueError("unsupported field size")
        self.lam = lam
        self.nbytes = lam // 8
        self.mask = (1 << lam) - 1
        self.taps = (1, 2, 7) if lam != 256 else (2, 5, 10)
        self.poly = (1 << lam) | 1 | sum(1 << t for t in self.taps)
        # multiplicand: spread whole; multiplier: spread in chunks (counts must stay < 256)
        self._fmt_a = "0%db" % lam
        self._c_a = int.from_bytes(b"0" * lam, "big")
        self._chunk = lam if lam < 256 else 128
        self._nchunks = lam // self._chunk
        self._fmt_b = "0%db" % self._chunk
        self._c_b = int.from_bytes(b"0" * self._chunk, "big")
        self._cmask = (1 << self._chunk) - 1
        self._plen = lam + self._chunk  # bytes of a spread product

    # ------------------------------------------------------------------ reduction
    def red(self, x):
        """Reduce a polynomial of degree < 2 * lambda."""
        lam = self.lam
        t0, t1, t2 = self.taps
        h = x >> lam
        if h:
            x = (x & self.mask) ^ h ^ (h << t0) ^ (h << t1) ^ (h << t2)
            h = x >> lam
            if h:
                x = (x & self.mask) ^ h ^ (h << t0) ^ (h << t1) ^ (h << t2)
        return x

    # ------------------------------------------------------------- multiplication
    def spread(self, a):
        """Spread form of a multiplicand (pass it to ``clmul_pre``)."""
        return int.from_bytes(format(a, self._fmt_a).encode("ascii"), "big") ^ self._c_a

    def pre(self, b):
        """Prepared form of a multiplier that is used many times."""
        fmt = self._fmt_b
        c = self._c_b
        if self._nchunks == 1:
            return (int.from_bytes(format(b, fmt).encode("ascii"), "big") ^ c,)
        m = self._cmask
        return tuple(
            int.from_bytes(format((b >> (self._chunk * k)) & m, fmt).encode("ascii"), "big") ^ c
            for k in range(self._nchunks)
        )

    def clmul_pre(self, sa, pb):
        """Carry-less product (not reduced) of ``spread(a)`` and ``pre(b)``."""
        plen = self._plen
        if len(pb) == 1:
            return int((sa * pb[0]).to_bytes(plen, "big").translate(_PARITY), 2)
        r = 0
        sh = 0
        for sb in pb:
            r ^= int((sa * sb).to_bytes(plen, "big").translate(_PARITY), 2) << sh
            sh += self._chunk
        return r

    def clmul(self, a, b):
        return self.clmul_pre(self.spread(a), self.pre(b))

    def mul(self, a, b):
        if not a or not b:
            return 0
        return self.red(self.clmul_pre(self.spread(a), self.pre(b)))

    def mul_pre(self, a, pb):
        """a * b with ``pb = pre(b)``."""
        if not a:
            return 0
        return self.red(self.clmul_pre(self.spread(a), pb))

    def mulx(self, a):
        """a * X."""
        a <<= 1
        if a >> self.lam:
            a ^= self.poly
        return a

    def pow(self, a, e):
        r = 1
        while e:
            if e & 1:
                r = self.mul(r, a)
            e >>= 1
            if e:
                a = self.mul(a, a)
        return r

    def inv(self, a):
        """Multiplicative inverse (extended Euclid on polynomials); a must be non-zero."""
        if not a:
            raise ZeroDivisionError("inverse of 0")
        u, v = a, self.poly
        g1, g2 = 1, 0
        while u != 1:
            j = u.bit_length() - v.bit_length()
            if j < 0:
                u, v = v, u
                g1, g2 = g2, g1
                j = -j
            u ^= v << j
            g1 ^= g2 << j
        return g1

    def echelon(self, k, xs):
        """sum_i X^(k*i) * xs[i]  (k * len(xs) <= lambda)."""
        acc = 0
        sh = 0
        for x in xs:
            acc ^= x << sh
            sh += k
        return self.red(acc)
