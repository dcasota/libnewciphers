"""POLYVAL (RFC 8452) and POLYVAL-256, on Python integers.

A block is a little-endian integer: bit i is the coefficient of x^i.

- n = 128: GF(2^128) modulo x^128 + x^127 + x^126 + x^121 + 1   (POLYVAL, RFC 8452)
- n = 256: GF(2^256) modulo x^256 + x^10 + x^5 + x^2 + 1         (POLYVAL-256)

``dot(a, b) = a * b * x^-n``; POLYVAL(H, X_1..X_s): S_0 = 0, S_j = dot(S_(j-1) ^ X_j, H).

A step multiplies by the fixed key, using a 256-entry table of the (unreduced) products
``v * h`` for all byte values ``v``: one block costs n/8 table lookups, shifts and XORs on
big integers, followed by one reduction.

- n = 256: like the C code, the key is turned into ``h = H * x^-256`` once, so every step is
  an ordinary multiplication by ``h`` and a reduction that folds the high half.
- n = 128: the table holds ``H`` itself and the reduction is a Montgomery reduction, which
  supplies the factor x^-128 (two folds, because f = 1 + x^121 * (...)).
"""

_F256 = (1 << 256) | (1 << 10) | (1 << 5) | (1 << 2) | 1


def _reduce256(p):
    """p mod (x^256 + x^10 + x^5 + x^2 + 1) for deg p < 512: fold the high half twice."""
    mask = (1 << 256) - 1
    hi = p >> 256
    p = (p & mask) ^ hi ^ (hi << 2) ^ (hi << 5) ^ (hi << 10)
    hi = p >> 256
    return (p & mask) ^ hi ^ (hi << 2) ^ (hi << 5) ^ (hi << 10)


_M121 = (1 << 121) - 1


def _mont128(p):
    """p * x^-128 mod (x^128 + x^127 + x^126 + x^121 + 1) for deg p < 255 (Montgomery).

    f = 1 + x^121 * (...), so adding l * f for the low 121 bits l clears them; the
    remaining 7 bits are cleared the same way.
    """
    l = p & _M121
    p = (p ^ l ^ (l << 121) ^ (l << 126) ^ (l << 127) ^ (l << 128)) >> 121
    l = p & 127
    return (p ^ l ^ (l << 121) ^ (l << 126) ^ (l << 127) ^ (l << 128)) >> 7


class Polyval:
    """POLYVAL state for one hash key; ``copy()`` forks it (used for the tweak prefix)."""

    __slots__ = ("_n", "_nbytes", "_table", "_red", "s")

    def __init__(self, key: bytes):
        nbytes = len(key)
        if nbytes not in (16, 32):
            raise ValueError("POLYVAL key must be 16 or 32 bytes")
        n = 8 * nbytes
        h = int.from_bytes(key, "little")
        if n == 256:
            # h <- H * x^-256: 256 divisions by x (add f when the constant term is set, shift)
            for _ in range(n):
                if h & 1:
                    h ^= _F256
                h >>= 1
        table = [0] * 256
        for v in range(1, 256):
            table[v] = (table[v >> 1] << 1) ^ (h if v & 1 else 0)
        self._n = n
        self._nbytes = nbytes
        self._table = table
        self._red = _mont128 if n == 128 else _reduce256
        self.s = 0

    def copy(self):
        c = Polyval.__new__(Polyval)
        c._n = self._n
        c._nbytes = self._nbytes
        c._table = self._table
        c._red = self._red
        c.s = self.s
        return c

    def update(self, data: bytes) -> None:
        """Absorb whole blocks (``len(data)`` must be a multiple of the block size)."""
        nb = self._nbytes
        table = self._table
        red = self._red
        s = self.s
        from_bytes = int.from_bytes
        for off in range(0, len(data), nb):
            x = (s ^ from_bytes(data[off : off + nb], "little")).to_bytes(nb, "little")
            p = 0
            shift = 0
            for b in x:
                if b:
                    p ^= table[b] << shift
                shift += 8
            s = red(p)
        self.s = s

    def digest(self) -> bytes:
        return self.s.to_bytes(self._nbytes, "little")
