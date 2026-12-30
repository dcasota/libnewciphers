"""FrodoKEM, standard (salted) variant: ``kem.c``, ``noise.c``, ``util.c``, ``frodo_macrify.c``
(FAST_GENERIC) and ``frodo<n>.c`` of PQCrypto-LWEKE v1.1, as vendored in ``src/frodokem``.

Matrices are flat lists of integers mod 2^16 in the row-major order of the C arrays. The
arithmetic is that of the C code: everything mod 2^16 (q divides 2^16), reduced to log q bits
where the C code masks. The products with the large matrix A use two big-integer tricks so
that the interpreter does not loop over the n * n * 8 multiplications one by one:

- ``A * S`` (key generation): the 8 entries of column j of S^T are packed into one integer
  with 64-bit lanes, so a row of B is ``sum(A[i][j] * packed_j)``, one C-level ``sum(map())``
  per row;
- ``S' * A`` (encapsulation, decapsulation): a whole row of A is packed into one integer with
  64-bit lanes, so a row of B' accumulates ``S'[j][p] * row_p`` with n big-integer operations.

No lane can overflow: every lane collects at most n products of two numbers below 2^16, less
than 2^44.
"""

import hashlib
from bisect import bisect_left
from functools import lru_cache
import hmac
import sys
from array import array
from operator import mul

from ..common import NcError, randombytes
from ..common.aes import AES

_NBAR = 8
_SEED_A_BYTES = 16
_BIG = sys.byteorder == "big"
_M16 = 0xFFFF


def _u16_array(data):
    """Little-endian 16-bit values of ``data`` as an array('H')."""
    a = array("H")
    a.frombytes(data)
    if _BIG:
        a.byteswap()
    return a


def _u16_bytes(values):
    """Values (mod 2^16) as little-endian 16-bit bytes."""
    a = array("H", values)
    if _BIG:
        a.byteswap()
    return a.tobytes()


def _lanes64(row):
    """An array('H') row as one integer with one 64-bit lane per entry (entry 0 lowest)."""
    w = array("Q", row)
    if _BIG:
        w.byteswap()
    return int.from_bytes(w.tobytes(), "little")


def _unlanes64(x, n):
    """The n 64-bit lanes of x (each lane below 2^64)."""
    w = array("Q")
    w.frombytes(x.to_bytes(8 * n, "little"))
    if _BIG:
        w.byteswap()
    return w


def _pack(values, bits):
    """``frodo_pack``: the low ``bits`` bits of each value, most significant bit first."""
    if bits == 16:
        a = array("H", values)
        if not _BIG:
            a.byteswap()
        return a.tobytes()
    mask = (1 << bits) - 1
    acc = 0
    for v in values:
        acc = (acc << bits) | (v & mask)
    return acc.to_bytes(len(values) * bits // 8, "big")


def _unpack(data, count, bits):
    """``frodo_unpack``: ``count`` values of ``bits`` bits, most significant bit first."""
    if bits == 16:
        a = array("H")
        a.frombytes(data)
        if not _BIG:
            a.byteswap()
        return list(a)
    s = format(int.from_bytes(data, "big"), "0%db" % (len(data) * 8))
    return [int(s[k : k + bits], 2) for k in range(0, count * bits, bits)]


@lru_cache(maxsize=None)
def _sample_table(cdf):
    """``frodo_sample_n`` as a table over the 16-bit input: the sign is bit 0, the magnitude
    is the number of entries CDF[0..len-2] below the upper 15 bits (noise.c)."""
    head = cdf[:-1]
    table = []
    for r in range(1 << 16):
        sample = bisect_left(head, r >> 1)
        table.append((-sample) & _M16 if r & 1 else sample)
    return table


class FrodoKem:
    """One FrodoKEM parameter set. Use the ready-made instances ``frodokem_640_aes``, ...,
    ``frodokem_1344_shake`` (also in ``PARAMETER_SETS`` under ``"640_aes"`` etc.)."""

    def __init__(self, name, n, logq, extracted_bits, ss_bytes, cdf, aes_for_a):
        self.name = name
        self.n = n
        self.logq = logq
        self.b = extracted_bits
        self.ss_bytes = ss_bytes
        self.aes_for_a = aes_for_a
        self._qmask = (1 << logq) - 1
        self._shake = hashlib.shake_128 if n == 640 else hashlib.shake_256
        self._mu_bytes = extracted_bits * _NBAR * _NBAR // 8
        self._salt_bytes = 2 * ss_bytes
        self._seed_se_bytes = 2 * ss_bytes
        self._pkh_bytes = ss_bytes
        self._c1_bytes = logq * n * _NBAR // 8
        self._c2_bytes = logq * _NBAR * _NBAR // 8

        self._cdf = tuple(cdf)

        self.PUBLICKEYBYTES = _SEED_A_BYTES + self._c1_bytes
        self.SECRETKEYBYTES = ss_bytes + self.PUBLICKEYBYTES + 2 * n * _NBAR + self._pkh_bytes
        self.CIPHERTEXTBYTES = self._c1_bytes + self._c2_bytes + self._salt_bytes
        self.BYTES = ss_bytes

    def __repr__(self):
        return "<%s>" % self.name

    # ---------------------------------------------------------------- helpers
    def _h(self, data, n):
        return self._shake(data).digest(n)

    def _sample(self, r16):
        return list(map(_sample_table(self._cdf).__getitem__, r16))

    def _a_rows(self, seed_a, chunk=16):
        """Rows of A (array('H') each), generated as in frodo_macrify.c."""
        n = self.n
        if not self.aes_for_a:
            sep = bytearray(2 + _SEED_A_BYTES)
            sep[2:] = seed_a
            for i in range(n):
                sep[0], sep[1] = i & 0xFF, i >> 8
                yield _u16_array(hashlib.shake_128(bytes(sep)).digest(2 * n))
            return
        cipher = AES(bytes(seed_a))
        blocks = n // 8
        # block (i, j): little-endian 16-bit i, little-endian 16-bit j, 12 zero bytes
        tmpl = bytearray(16 * blocks)
        for b in range(blocks):
            j = 8 * b
            tmpl[16 * b + 2], tmpl[16 * b + 3] = j & 0xFF, j >> 8
        for i0 in range(0, n, chunk):
            rows = range(i0, min(i0 + chunk, n))
            parts = []
            for i in rows:
                tmpl[0::16] = bytes([i & 0xFF]) * blocks
                tmpl[1::16] = bytes([i >> 8]) * blocks
                parts.append(bytes(tmpl))
            out = cipher.encrypt_blocks(b"".join(parts))
            for k in range(len(rows)):
                yield _u16_array(out[2 * n * k : 2 * n * (k + 1)])

    def _mul_add_as_plus_e(self, s, e, seed_a):
        """B = A * S + E (n x nbar); s is S^T (nbar x n), e is n x nbar."""
        n = self.n
        packed = [sum(s[k * n + j] << (64 * k) for k in range(_NBAR)) for j in range(n)]
        out = []
        for i, row in enumerate(self._a_rows(seed_a)):
            v = sum(map(mul, row, packed))
            base = i * _NBAR
            out.extend(((v >> (64 * k)) + e[base + k]) & _M16 for k in range(_NBAR))
        return out

    def _mul_add_sa_plus_e(self, s, e, seed_a):
        """B' = S' * A + E' (nbar x n); s and e are nbar x n."""
        n = self.n
        acc = [0] * _NBAR
        for p, row in enumerate(self._a_rows(seed_a)):
            r = _lanes64(row)
            for j in range(_NBAR):
                sp = s[j * n + p]
                if sp:
                    acc[j] += sp * r
        out = []
        for j in range(_NBAR):
            lanes = _unlanes64(acc[j], n)
            ej = e[j * n : (j + 1) * n]
            out.extend((x + y) & _M16 for x, y in zip(lanes, ej))
        return out

    def _mul_add_sb_plus_e(self, b, s, e):
        """V = S' * B + E'' (nbar x nbar), masked to log q bits; b is n x nbar."""
        n = self.n
        cols = [b[i::_NBAR] for i in range(_NBAR)]
        out = []
        for k in range(_NBAR):
            sk = s[k * n : (k + 1) * n]
            out.extend((e[k * _NBAR + i] + sum(map(mul, sk, cols[i]))) & self._qmask for i in range(_NBAR))
        return out

    def _mul_bs(self, b, s):
        """B' * S (nbar x nbar), masked; b is nbar x n, s is S^T (nbar x n)."""
        n = self.n
        srows = [s[j * n : (j + 1) * n] for j in range(_NBAR)]
        out = []
        for i in range(_NBAR):
            bi = b[i * n : (i + 1) * n]
            out.extend(sum(map(mul, bi, srows[j])) & self._qmask for j in range(_NBAR))
        return out

    def _encode(self, mu):
        x = int.from_bytes(mu, "little")
        m, shift = (1 << self.b) - 1, self.logq - self.b
        return [((x >> (self.b * k)) & m) << shift for k in range(_NBAR * _NBAR)]

    def _decode(self, w):
        m, shift = (1 << self.b) - 1, self.logq - self.b
        x = 0
        for k, v in enumerate(w):
            x |= ((((v & self._qmask) + (1 << (shift - 1))) >> shift) & m) << (self.b * k)
        return x.to_bytes(self._mu_bytes, "little")

    def _check(self, x, length, what):
        if not isinstance(x, (bytes, bytearray, memoryview)):
            raise NcError("%s: %s must be bytes" % (self.name, what))
        x = bytes(x)
        if len(x) != length:
            raise NcError("%s: %s must be %d bytes" % (self.name, what, length))
        return x

    def _se(self, seed_se):
        """S', E', E'' from seed_SE (domain 0x96)."""
        n = self.n
        r = _u16_array(self._h(b"\x96" + seed_se, 2 * (2 * n + _NBAR) * _NBAR))
        v = self._sample(r)
        return v[: n * _NBAR], v[n * _NBAR : 2 * n * _NBAR], v[2 * n * _NBAR :]

    # ---------------------------------------------------------------- KEM
    def keypair(self):
        """Generate a key pair; returns ``(pk, sk)``."""
        n, ssb = self.n, self.ss_bytes
        rnd = randombytes(ssb + self._seed_se_bytes + _SEED_A_BYTES)
        s = rnd[:ssb]
        seed_se = rnd[ssb : ssb + self._seed_se_bytes]
        z = rnd[ssb + self._seed_se_bytes :]
        seed_a = self._h(z, _SEED_A_BYTES)
        r = _u16_array(self._h(b"\x5f" + seed_se, 2 * 2 * n * _NBAR))
        v = self._sample(r)
        s_t, e = v[: n * _NBAR], v[n * _NBAR :]
        b = self._mul_add_as_plus_e(s_t, e, seed_a)
        pk = seed_a + _pack(b, self.logq)
        sk = s + pk + _u16_bytes(s_t) + self._h(pk, self._pkh_bytes)
        return pk, sk

    def _encrypt(self, pk, mu, seed_se):
        """c1 || c2 of the PKE for message ``mu`` (S', E', E'' from seed_SE)."""
        n = self.n
        seed_a = pk[:_SEED_A_BYTES]
        sp, ep, epp = self._se(seed_se)
        bp = self._mul_add_sa_plus_e(sp, ep, seed_a)
        b = _unpack(pk[_SEED_A_BYTES:], n * _NBAR, self.logq)
        v = self._mul_add_sb_plus_e(b, sp, epp)
        c = [(x + y) & self._qmask for x, y in zip(v, self._encode(mu))]
        return bp, c

    def encaps(self, pk: bytes):
        """Encapsulate to ``pk``; returns ``(ct, ss)``."""
        pk = self._check(pk, self.PUBLICKEYBYTES, "the public key")
        pkh = self._h(pk, self._pkh_bytes)
        rnd = randombytes(self._mu_bytes + self._salt_bytes)
        mu, salt = rnd[: self._mu_bytes], rnd[self._mu_bytes :]
        g = self._h(pkh + mu + salt, self._seed_se_bytes + self.ss_bytes)
        seed_se, k = g[: self._seed_se_bytes], g[self._seed_se_bytes :]
        bp, c = self._encrypt(pk, mu, seed_se)
        ct = _pack(bp, self.logq) + _pack(c, self.logq) + salt
        return ct, self._h(ct + k, self.ss_bytes)

    def decaps(self, ct: bytes, sk: bytes) -> bytes:
        """Decapsulate ``ct`` with ``sk``; returns the shared secret. An invalid ciphertext
        of the right length gives F(ct || s), a pseudorandom secret (implicit rejection)."""
        ct = self._check(ct, self.CIPHERTEXTBYTES, "the ciphertext")
        sk = self._check(sk, self.SECRETKEYBYTES, "the secret key")
        n, ssb = self.n, self.ss_bytes
        s = sk[:ssb]
        pk = sk[ssb : ssb + self.PUBLICKEYBYTES]
        s_t = list(_u16_array(sk[ssb + self.PUBLICKEYBYTES : ssb + self.PUBLICKEYBYTES + 2 * n * _NBAR]))
        pkh = sk[-self._pkh_bytes :]
        bp = _unpack(ct[: self._c1_bytes], n * _NBAR, self.logq)
        c = _unpack(ct[self._c1_bytes : self._c1_bytes + self._c2_bytes], _NBAR * _NBAR, self.logq)
        salt = ct[self._c1_bytes + self._c2_bytes :]
        w = [(x - y) & self._qmask for x, y in zip(c, self._mul_bs(bp, s_t))]
        mu = self._decode(w)
        g = self._h(pkh + mu + salt, self._seed_se_bytes + ssb)
        seed_se, k = g[: self._seed_se_bytes], g[self._seed_se_bytes :]
        bbp, cc = self._encrypt(pk, mu, seed_se)
        bbp = [x & self._qmask for x in bbp]
        ok = hmac.compare_digest(_u16_bytes(bp) + _u16_bytes(c), _u16_bytes(bbp) + _u16_bytes(cc))
        return self._h(ct + (k if ok else s), ssb)


_CDF_640 = (4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767)
_CDF_976 = (5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767)
_CDF_1344 = (9142, 23462, 30338, 32361, 32725, 32765, 32767)


def _make(n, logq, b, ssb, cdf):
    return (FrodoKem("FrodoKEM-%d-AES" % n, n, logq, b, ssb, cdf, True),
            FrodoKem("FrodoKEM-%d-SHAKE" % n, n, logq, b, ssb, cdf, False))


frodokem_640_aes, frodokem_640_shake = _make(640, 15, 2, 16, _CDF_640)
frodokem_976_aes, frodokem_976_shake = _make(976, 16, 3, 24, _CDF_976)
frodokem_1344_aes, frodokem_1344_shake = _make(1344, 16, 4, 32, _CDF_1344)

PARAMETER_SETS = {
    "640_aes": frodokem_640_aes,
    "640_shake": frodokem_640_shake,
    "976_aes": frodokem_976_aes,
    "976_shake": frodokem_976_shake,
    "1344_aes": frodokem_1344_aes,
    "1344_shake": frodokem_1344_shake,
}
