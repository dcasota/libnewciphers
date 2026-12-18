"""UOV (pqov round-3 code base of libnewciphers), pure Python.

Port of ``src/uov/pqov/src`` (portable ``ref`` build).  A "batch vector" (one field element
per public equation) is held in one Python integer, so adding two of them is one XOR;
multiplying one by a field constant is a ``bytes.translate``.

Layouts (as in pqov):
  P1   upper triangular v x v, row major, entries are batch vectors of o elements
  P2/S v x o, row major
  P3   upper triangular o x o
  O    o columns of v elements (column major)
GF(16) elements are nibble-packed (element 2i in the low nibble of byte i).
"""

from hashlib import shake_256

from ..common import NcError, aes, randombytes

LEN_PKSEED = 16
LEN_SKSEED = 32
SALT_BYTE = 16
MAX_ATTEMPT_VINEGAR = 256


def _gf16_mul(a, b):
    r = 0
    for i in range(4):
        if (a >> i) & 1:
            r ^= b << i
    for i in (6, 5, 4):
        if (r >> i) & 1:
            r ^= 0x13 << (i - 4)
    return r & 15


def _gf256_mul(a, b):
    r = 0
    for i in range(8):
        if (b >> i) & 1:
            r ^= a << i
    for i in range(14, 7, -1):
        if (r >> i) & 1:
            r ^= 0x11B << (i - 8)
    return r & 255


class _Field:
    """Scalar tables plus byte-wise 'multiply every element by c' translate tables."""

    def __init__(self, q):
        self.q = q
        if q == 16:
            self.mul = [[_gf16_mul(a, b) for b in range(16)] for a in range(16)]
            self.vtab = [bytes(self.mul[c][x & 15] | (self.mul[c][x >> 4] << 4) for x in range(256))
                         for c in range(16)]
        else:
            self.mul = [[0] * 256] + [None] * 255
            # log/antilog (generator 3) to fill the table quickly
            exp, log = [0] * 510, [0] * 256
            x = 1
            for i in range(255):
                exp[i] = exp[i + 255] = x
                log[x] = i
                x = _gf256_mul(x, 3)
            for a in range(1, 256):
                la = log[a]
                self.mul[a] = [0] + [exp[la + log[b]] for b in range(1, 256)]
            self.vtab = [bytes(self.mul[c]) for c in range(256)]
        self.inv = [0] * q
        for a in range(1, q):
            self.inv[a] = self.mul[a].index(1)

    # ---- element vectors <-> lists of field elements
    def elements(self, data, n):
        if self.q == 256:
            return list(data[:n])
        out = []
        for byte in data[: (n + 1) // 2]:
            out.append(byte & 15)
            out.append(byte >> 4)
        del out[n:]
        return out

    def pack(self, elems):
        if self.q == 256:
            return bytes(elems)
        n = len(elems)
        out = bytearray((n + 1) // 2)
        for i in range(n // 2):
            out[i] = elems[2 * i] | (elems[2 * i + 1] << 4)
        if n & 1:
            out[n // 2] = elems[n - 1]
        return bytes(out)

    def vec_mul(self, x, c, nbytes):
        """Multiply every element of the integer-held vector ``x`` by ``c``."""
        if c == 0 or x == 0:
            return 0
        if c == 1:
            return x
        return int.from_bytes(x.to_bytes(nbytes, "little").translate(self.vtab[c]), "little")

    def lincomb(self, vecs, coeffs, nbytes):
        """sum_i coeffs[i] * vecs[i]  (vectors as integers of ``nbytes`` bytes)."""
        fb = int.from_bytes
        vtab = self.vtab
        if self.q == 16:
            bins = [0] * 16
            for p, c in zip(vecs, coeffs):
                bins[c] ^= p
            acc = bins[1]
            for a in range(2, 16):
                b = bins[a]
                if b:
                    acc ^= fb(b.to_bytes(nbytes, "little").translate(vtab[a]), "little")
            return acc
        lo = [0] * 16
        hi = [0] * 16
        for p, c in zip(vecs, coeffs):
            lo[c & 15] ^= p
            hi[c >> 4] ^= p
        acc = lo[1]
        for a in range(2, 16):
            b = lo[a]
            if b:
                acc ^= fb(b.to_bytes(nbytes, "little").translate(vtab[a]), "little")
        for a in range(1, 16):
            b = hi[a]
            if b:
                acc ^= fb(b.to_bytes(nbytes, "little").translate(vtab[a << 4]), "little")
        return acc


_FIELDS = {}


def _field(q):
    f = _FIELDS.get(q)
    if f is None:
        f = _FIELDS[q] = _Field(q)
    return f


def _tri(n):
    return n * (n + 1) // 2


class Uov:
    """One UOV parameter set and key format.

    ``variant`` is ``"classic"`` (expanded pk and sk), ``"pkc"`` (compressed pk) or
    ``"pkc_skc"`` (compressed pk, 32-byte sk seed).
    """

    def __init__(self, name, q, n, m, variant):
        if variant not in ("classic", "pkc", "pkc_skc"):
            raise ValueError(variant)
        self.name = name
        self.q, self.n, self.m, self.variant = q, n, m, variant
        self.o = o = m
        self.v = v = n - m
        d = 2 if q == 16 else 1
        self.V_BYTE = v // d
        self.O_BYTE = o // d            # batch vector length (bytes)
        self.N_BYTE = n // d
        self.P1_BYTE = self.O_BYTE * _tri(v)
        self.P2_BYTE = self.O_BYTE * v * o
        self.P3_BYTE = self.O_BYTE * _tri(o)
        self.SK_UNCOMPRESSED = LEN_SKSEED + self.V_BYTE * o + self.P1_BYTE + self.P2_BYTE
        self.PK_UNCOMPRESSED = self.O_BYTE * _tri(n)
        self.PK_COMPRESSED = LEN_PKSEED + self.P3_BYTE
        self.PUBLICKEYBYTES = self.PK_UNCOMPRESSED if variant == "classic" else self.PK_COMPRESSED
        self.SECRETKEYBYTES = LEN_SKSEED if variant == "pkc_skc" else self.SK_UNCOMPRESSED
        self.BYTES = self.N_BYTE + SALT_BYTE
        self.ALGNAME = "OV(%d,%d,%d)-%s" % (q, n, m, variant.replace("_", "-"))

    @property
    def F(self):
        return _field(self.q)

    # ------------------------------------------------------------------ helpers
    def _vecs(self, data, count, size=None):
        size = size or self.O_BYTE
        fb = int.from_bytes
        return [fb(data[i * size:(i + 1) * size], "little") for i in range(count)]

    def _tri_rows(self, flat, dim):
        rows, idx = [], 0
        for i in range(dim):
            rows.append(flat[idx:idx + dim - i])
            idx += dim - i
        return rows

    def _derive(self, sk_seed):
        """sk_seed -> (pk_seed, O bytes, P1 bytes, P2 bytes)."""
        obytes = self.V_BYTE * self.o
        buf = shake_256(sk_seed).digest(LEN_PKSEED + obytes)
        pk_seed, O = buf[:LEN_PKSEED], buf[LEN_PKSEED:]
        ks = aes.ctr_keystream(pk_seed, bytes(16), self.P1_BYTE + self.P2_BYTE)
        return pk_seed, O, ks[: self.P1_BYTE], ks[self.P1_BYTE:]

    def _ocols(self, O):
        vb = self.V_BYTE
        return [self.F.elements(O[k * vb:(k + 1) * vb], self.v) for k in range(self.o)]

    def _solve(self, cols, rhs):
        """Solve sum_k cols[k] * x_k = rhs over the field; None when singular.

        cols[k] and rhs are lists of o elements (one per equation).  For a regular system the
        solution is unique, so it equals what pqov's Gaussian elimination + back substitution
        return; a singular system makes pqov retry with the next vinegar vector.
        """
        o = self.o
        F = self.F
        mul, inv = F.mul, F.inv
        rows = [[cols[k][e] for k in range(o)] + [rhs[e]] for e in range(o)]
        for i in range(o):
            ai = rows[i]
            if not ai[i]:
                for j in range(i + 1, o):
                    aj = rows[j]
                    if aj[i]:
                        ai = rows[i] = [x ^ y for x, y in zip(ai, aj)]
                        break
                else:
                    return None
            if ai[i] != 1:
                mi = mul[inv[ai[i]]]
                ai = rows[i] = [mi[x] for x in ai]
            for j in range(i + 1, o):
                aj = rows[j]
                c = aj[i]
                if c:
                    mc = mul[c]
                    rows[j] = [x ^ mc[y] for x, y in zip(aj, ai)]
        x = [0] * o
        for i in range(o - 1, -1, -1):
            ai = rows[i]
            acc = ai[o]
            for k in range(i + 1, o):
                acc ^= mul[ai[k]][x[k]]
            x[i] = acc
        return x

    # ------------------------------------------------------------------ key generation
    def keypair(self):
        sk_seed = randombytes(LEN_SKSEED)
        if len(sk_seed) != LEN_SKSEED:
            raise NcError("randombytes returned the wrong length")
        return self._keypair_from_seed(sk_seed)

    def _keypair_from_seed(self, sk_seed):
        v, o, B, F = self.v, self.o, self.O_BYTE, self.F
        lincomb = F.lincomb
        pk_seed, O, P1b, P2b = self._derive(sk_seed)
        Ocol = self._ocols(O)
        P1 = self._tri_rows(self._vecs(P1b, _tri(v)), v)
        S = self._vecs(P2b, v * o)
        # S <- P1 * O + P2
        for i in range(v):
            row = P1[i]
            base = i * o
            for k in range(o):
                S[base + k] ^= lincomb(row, Ocol[k][i:], B)
        # P3 = Upper(O^T * S)
        rowlen = o * B
        Srows = [int.from_bytes(b"".join([x.to_bytes(B, "little") for x in S[i * o:(i + 1) * o]]), "little")
                 for i in range(v)]
        M = [self._vecs(lincomb(Srows, Ocol[i], rowlen).to_bytes(rowlen, "little"), o) for i in range(o)]
        P3 = []
        for i in range(o):
            P3.append(M[i][i].to_bytes(B, "little"))
            for j in range(i + 1, o):
                P3.append((M[i][j] ^ M[j][i]).to_bytes(B, "little"))
        P3 = b"".join(P3)
        if self.variant == "classic":
            pk = P1b + P2b + P3
        else:
            pk = pk_seed + P3
        if self.variant == "pkc_skc":
            return pk, sk_seed
        # S <- S + P1^T * O   ( = (P1 + P1^T) O + P2 )
        for i in range(v):
            col = [P1[j][i - j] for j in range(i + 1)]
            base = i * o
            for k in range(o):
                S[base + k] ^= lincomb(col, Ocol[k], B)
        sk = sk_seed + O + P1b + b"".join([x.to_bytes(B, "little") for x in S])
        return pk, sk

    # ------------------------------------------------------------------ signing
    def sign(self, msg, sk):
        msg, sk = bytes(msg), bytes(sk)
        if len(sk) != self.SECRETKEYBYTES:
            raise NcError("%s: wrong secret key length" % self.name)
        v, o, B, F = self.v, self.o, self.O_BYTE, self.F
        lincomb = F.lincomb
        implicit = self.variant == "pkc_skc"
        if implicit:
            sk_seed = sk
            _, O, P1b, P2b = self._derive(sk_seed)
        else:
            sk_seed = sk[:LEN_SKSEED]
            off = LEN_SKSEED
            O = sk[off:off + self.V_BYTE * o]
            off += self.V_BYTE * o
            P1b = sk[off:off + self.P1_BYTE]
            P2b = sk[off + self.P1_BYTE:]          # holds S
        Ocol = self._ocols(O)
        P1 = self._tri_rows(self._vecs(P1b, _tri(v)), v)
        rowlen = o * B
        Srows = self._vecs(P2b, v, rowlen)         # S (or P2 when implicit), one big row per vinegar

        salt = randombytes(SALT_BYTE)
        if len(salt) != SALT_BYTE:
            raise NcError("randombytes returned the wrong length")
        h = shake_256(msg + salt)
        y = int.from_bytes(h.digest(B), "little")
        hv = shake_256(msg + salt + sk_seed)
        for ctr in range(MAX_ATTEMPT_VINEGAR):
            h2 = hv.copy()
            h2.update(bytes([ctr]))
            vinegar = h2.digest(self.V_BYTE)
            vin = F.elements(vinegar, v)
            # P1 * vinegar, row by row
            p1v = [lincomb(P1[i], vin[i:], B) for i in range(v)]
            mat = lincomb(Srows, vin, rowlen)
            if implicit:
                # (P1 + P1^T) * vinegar, then times O
                p1tv = [lincomb([P1[j][i - j] for j in range(i)], vin, B) if i else 0 for i in range(v)]
                # p1v includes the diagonal term; (P1 + P1^T) has a zero diagonal
                w = []
                for i in range(v):
                    w.append(p1v[i] ^ p1tv[i] ^ F.vec_mul(P1[i][0], vin[i], B))
                matv = self._vecs(mat.to_bytes(rowlen, "little"), o)
                for k in range(o):
                    matv[k] ^= lincomb(w, Ocol[k], B)
            else:
                matv = self._vecs(mat.to_bytes(rowlen, "little"), o)
            r = y ^ lincomb(p1v, vin, B)
            cols = [F.elements(c.to_bytes(B, "little"), o) for c in matv]
            x = self._solve(cols, F.elements(r.to_bytes(B, "little"), o))
            if x is not None:
                break
        else:
            raise NcError("%s: signing failed" % self.name)
        # w = [vinegar + O x | x]
        Ocolv = self._vecs(O, o, self.V_BYTE)
        ox = lincomb(Ocolv, x, self.V_BYTE)
        w = (int.from_bytes(vinegar, "little") ^ ox).to_bytes(self.V_BYTE, "little")
        return w + F.pack(x) + salt

    # ------------------------------------------------------------------ verification
    def verify(self, sig, msg, pk):
        sig, msg, pk = bytes(sig), bytes(msg), bytes(pk)
        if len(pk) != self.PUBLICKEYBYTES:
            raise NcError("%s: wrong public key length" % self.name)
        if len(sig) != self.BYTES:
            return False
        v, o, n, B, F = self.v, self.o, self.n, self.O_BYTE, self.F
        lincomb = F.lincomb
        if self.variant == "classic":
            full = pk
        else:
            full = aes.ctr_keystream(pk[:LEN_PKSEED], bytes(16), self.P1_BYTE + self.P2_BYTE) + pk[LEN_PKSEED:]
        P1 = self._tri_rows(self._vecs(full, _tri(v)), v)
        P2 = self._vecs(full[self.P1_BYTE:], v * o)
        P3 = self._tri_rows(self._vecs(full[self.P1_BYTE + self.P2_BYTE:], _tri(o)), o)
        x = F.elements(sig, n)
        rows = []
        for i in range(v):
            if x[i]:
                rows.append(lincomb(P1[i] + P2[i * o:(i + 1) * o], x[i:], B))
            else:
                rows.append(0)
        for i in range(o):
            if x[v + i]:
                rows.append(lincomb(P3[i], x[v + i:], B))
            else:
                rows.append(0)
        z = lincomb(rows, x, B)
        correct = shake_256(msg + sig[self.N_BYTE:]).digest(B)
        return z.to_bytes(B, "little") == correct
