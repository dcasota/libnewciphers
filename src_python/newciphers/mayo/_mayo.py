"""MAYO (round-3 code base of libnewciphers), pure Python.

Port of ``src/mayo/upstream/src/mayo.c`` and its generic arithmetic.  An "m-vector"
(m elements of GF(16), nibble-packed, element 0 in the low nibble of byte 0) is held in
one Python integer, so adding two m-vectors is a single XOR and multiplying one by a
field constant is four integer multiplications.
"""

from hashlib import shake_256

from ..common import NcError, aes, randombytes

LAMBDA_SEED_BYTES = 32
F_TAIL_LEN = 4

# GF(16) = GF(2)[x] / (x^4 + x + 1)
def _mul_f(a, b):
    p = 0
    for i in range(4):
        if (a >> i) & 1:
            p ^= b << i
    top = p & 0xF0
    return (p ^ (top >> 4) ^ (top >> 3)) & 0x0F


_MUL = [[_mul_f(a, b) for b in range(16)] for a in range(16)]
_INV = [0] * 16
for _a in range(1, 16):
    for _b in range(1, 16):
        if _MUL[_a][_b] == 1:
            _INV[_a] = _b
# _TAB[a] = (a*1, a*x, a*x^2, a*x^3)
_TAB = [(_MUL[a][1], _MUL[a][2], _MUL[a][4], _MUL[a][8]) for a in range(16)]

_LOW_CACHE = {}


def _low_mask(nibbles):
    """0x1111...1 covering ``nibbles`` nibbles."""
    m = _LOW_CACHE.get(nibbles)
    if m is None:
        m = int.from_bytes(b"\x11" * ((nibbles + 1) // 2), "little") & ((1 << (4 * nibbles)) - 1)
        _LOW_CACHE[nibbles] = m
    return m


def _vec_mul(v, a, low):
    """Multiply every nibble of ``v`` by the GF(16) constant ``a``."""
    if a == 0 or v == 0:
        return 0
    if a == 1:
        return v
    t0, t1, t2, t3 = _TAB[a]
    return ((v & low) * t0) ^ (((v >> 1) & low) * t1) ^ (((v >> 2) & low) * t2) ^ (((v >> 3) & low) * t3)


def _bins_combine(bins, low):
    """sum_a a * bins[a] over GF(16)."""
    b = bins
    s0 = b[1] ^ b[3] ^ b[5] ^ b[7] ^ b[9] ^ b[11] ^ b[13] ^ b[15]
    s1 = b[2] ^ b[3] ^ b[6] ^ b[7] ^ b[10] ^ b[11] ^ b[14] ^ b[15]
    s2 = b[4] ^ b[5] ^ b[6] ^ b[7] ^ b[12] ^ b[13] ^ b[14] ^ b[15]
    s3 = b[8] ^ b[9] ^ b[10] ^ b[11] ^ b[12] ^ b[13] ^ b[14] ^ b[15]
    return s0 ^ _vec_mul(s1, 2, low) ^ _vec_mul(s2, 4, low) ^ _vec_mul(s3, 8, low)


def _lincomb(vecs, coeffs, low):
    """sum_i coeffs[i] * vecs[i]; ``vecs`` are nibble vectors, ``coeffs`` field elements."""
    bins = [0] * 16
    for p, a in zip(vecs, coeffs):
        bins[a] ^= p
    return _bins_combine(bins, low)


def _decode(data, n):
    """Nibble-unpack ``n`` field elements (low nibble first)."""
    out = []
    for byte in data[: (n + 1) // 2]:
        out.append(byte & 15)
        out.append(byte >> 4)
    del out[n:]
    return out


def _encode(nibs):
    n = len(nibs)
    out = bytearray((n + 1) // 2)
    for i in range(n // 2):
        out[i] = nibs[2 * i] | (nibs[2 * i + 1] << 4)
    if n & 1:
        out[n // 2] = nibs[n - 1]
    return bytes(out)


def _nibbles(x, n):
    return _decode(x.to_bytes((n + 1) // 2, "little"), n)


def _from_nibbles(nibs):
    return int.from_bytes(_encode(nibs), "little")


class Mayo:
    """One MAYO parameter set: ``keypair()``, ``sign(msg, sk)``, ``verify(sig, msg, pk)``."""

    def __init__(self, name, n, m, o, k, f_tail, whip_pos, salt_bytes, digest_bytes, sk_seed_bytes):
        self.name = name
        self.n, self.m, self.o, self.k = n, m, o, k
        self.v = v = n - o
        self.f_tail = f_tail
        self.whip = [(whip_pos[2 * i], whip_pos[2 * i + 1]) for i in range(len(whip_pos) // 2)]
        assert len(self.whip) == k * (k + 1) // 2 and m % 2 == 0
        self.salt_bytes = salt_bytes
        self.digest_bytes = digest_bytes
        self.sk_seed_bytes = sk_seed_bytes
        self.pk_seed_bytes = 16
        self.m_bytes = m // 2
        self.O_bytes = (v * o + 1) // 2
        self.v_bytes = (v + 1) // 2
        self.r_bytes = (k * o + 1) // 2
        self.P1_vecs = v * (v + 1) // 2
        self.P2_vecs = v * o
        self.P3_vecs = o * (o + 1) // 2
        self.P1_bytes = self.P1_vecs * self.m_bytes
        self.P2_bytes = self.P2_vecs * self.m_bytes
        self.A_cols = k * o + 1
        self.low = _low_mask(m)
        self.mask = (1 << (4 * m)) - 1
        self.PUBLICKEYBYTES = self.pk_seed_bytes + self.P3_vecs * self.m_bytes
        self.SECRETKEYBYTES = sk_seed_bytes
        self.BYTES = (n * k + 1) // 2 + salt_bytes

    # ------------------------------------------------------------------ helpers
    def _unpack_vecs(self, data, count):
        mb = self.m_bytes
        fb = int.from_bytes
        return [fb(data[i * mb:(i + 1) * mb], "little") for i in range(count)]

    def _expand_P1_P2(self, seed_pk):
        ks = aes.ctr_keystream(seed_pk, bytes(16), self.P1_bytes + self.P2_bytes)
        P1 = self._unpack_vecs(ks, self.P1_vecs)
        P2 = self._unpack_vecs(ks[self.P1_bytes:], self.P2_vecs)
        return P1, P2

    def _derive_lambda(self, seed):
        nbytes = self.n * self.m_bytes
        nb = (nbytes + 15) // 16
        key, iv = seed[:16], seed[16:32]
        head = iv[:12]
        ivc = int.from_bytes(iv[12:], "big")
        blocks = b"".join([head + (ivc ^ c).to_bytes(4, "big") for c in range(nb)])
        ks = aes.ecb_encrypt(key, blocks)
        return self._unpack_vecs(ks, self.n)

    def _expand_sk(self, sk):
        S = shake_256(sk).digest(self.pk_seed_bytes + self.O_bytes)
        seed_pk = S[: self.pk_seed_bytes]
        Oflat = _decode(S[self.pk_seed_bytes:], self.v * self.o)
        o = self.o
        O = [Oflat[r * o:(r + 1) * o] for r in range(self.v)]
        return seed_pk, O

    def _compute_rhs(self, vPv, t):
        """y = t - (whipped sum of vPv) as an m-vector integer."""
        k, m, low, mask = self.k, self.m, self.low, self.mask
        ftail = 0
        for jj in range(F_TAIL_LEN):
            ftail |= self.f_tail[jj] << (4 * jj)
        top_shift = 4 * (m - 1)
        temp = 0
        for l in range(len(self.whip) - 1, -1, -1):
            row, col = self.whip[l]
            top = temp >> top_shift
            temp = ((temp << 4) & mask) ^ _vec_mul(ftail, top, low)
            temp ^= vPv[row * k + col]
            if row != col:
                temp ^= vPv[col * k + row]
        return t ^ temp

    def _compute_A_cols(self, M):
        """Columns of the m x (k*o) matrix A, each as an m-vector integer."""
        k, o, m, low, mask = self.k, self.o, self.m, self.low, self.mask
        cols = [0] * (k * o)
        for l, (row, col) in enumerate(self.whip):
            sh = 4 * l
            for c in range(o):
                cols[o * row + c] ^= M[col * o + c] << sh
            if row != col:
                for c in range(o):
                    cols[o * col + c] ^= M[row * o + c] << sh
        fm = 4 * m
        ft = self.f_tail
        for i in range(k * o):
            x = cols[i]
            hi = x >> fm
            if hi:
                x &= mask
                for t in range(F_TAIL_LEN):
                    if ft[t]:
                        x ^= _vec_mul(hi, ft[t], low) << (4 * t)
                cols[i] = x
        return cols

    @staticmethod
    def _ef(rows, nrows, ncols):
        """Row echelon form, same procedure (and same result) as upstream's EF()."""
        low = _low_mask(ncols)
        pivot_row = 0
        for pivot_col in range(ncols):
            lb = max(0, pivot_col + nrows - ncols)
            ub = min(nrows - 1, pivot_col)
            pr = 0
            pivot = 0
            sh = 4 * pivot_col
            for row in range(lb, min(nrows - 1, ub + 32) + 1):
                if row == pivot_row or (row > pivot_row and pivot == 0):
                    pr ^= rows[row]
                pivot = (pr >> sh) & 15
            pr2 = _vec_mul(pr, _INV[pivot], low)
            if pivot and lb <= pivot_row <= ub:
                rows[pivot_row] = pr2
            if pr2:
                for row in range(max(lb, pivot_row + 1), nrows):
                    e = (rows[row] >> sh) & 15
                    if e:
                        rows[row] ^= _vec_mul(pr2, e, low)
            if pivot:
                pivot_row += 1

    def _sample_solution(self, Acols, y, r):
        """Solve A x = y with randomness r; returns x (list) or None when A is rank deficient."""
        k, o, m = self.k, self.o, self.m
        ko = k * o
        ncols = self.A_cols
        last = y ^ _lincomb(Acols, r, self.low)        # y - A r
        colnibs = [_nibbles(c, m) for c in Acols]
        colnibs.append(_nibbles(last, m))
        rows = [_from_nibbles([cn[i] for cn in colnibs]) for i in range(m)]
        self._ef(rows, m, ncols)
        A = [_nibbles(rw, ncols) for rw in rows]
        if not any(A[m - 1][:ko]):
            return None
        x = list(r[:ko])
        for row in range(m - 1, -1, -1):
            Arow = A[row]
            cub = min(row + (32 // (m - row)), ko)
            for col in range(row, cub + 1):
                if Arow[col]:
                    u = Arow[ko]
                    if u:
                        x[col] ^= u
                        mu = _MUL[u]
                        for i in range(row):
                            Ai = A[i]
                            Ai[ko] ^= mu[Ai[col]]
                    break
        return x

    # ------------------------------------------------------------------ public API
    def keypair(self):
        v, o, low = self.v, self.o, self.low
        sk = randombytes(self.sk_seed_bytes)
        if len(sk) != self.sk_seed_bytes:
            raise NcError("randombytes returned the wrong length")
        seed_pk, O = self._expand_sk(sk)
        P1, P2 = self._expand_P1_P2(seed_pk)
        # P2 <- P1 * O + P2
        Ocols = [[O[r][c] for r in range(v)] for c in range(o)]
        idx = 0
        for r in range(v):
            p1row = P1[idx:idx + v - r]
            idx += v - r
            base = r * o
            for c in range(o):
                P2[base + c] ^= _lincomb(p1row, Ocols[c][r:], low)
        # P3 = O^t * (P1*O + P2)
        P3 = [0] * (o * o)
        for kk in range(o):
            colvecs = P2[kk::o]
            for r in range(o):
                P3[r * o + kk] = _lincomb(colvecs, Ocols[r], low)
        mb = self.m_bytes
        out = [seed_pk]
        for r in range(o):
            for c in range(r, o):
                x = P3[r * o + c]
                if r != c:
                    x ^= P3[c * o + r]
                out.append(x.to_bytes(mb, "little"))
        return b"".join(out), sk

    def sign(self, msg, sk):
        msg, sk = bytes(msg), bytes(sk)
        if len(sk) != self.SECRETKEYBYTES:
            raise NcError("%s: wrong secret key length" % self.name)
        n, v, o, k, m, low = self.n, self.v, self.o, self.k, self.m, self.low
        seed_pk, O = self._expand_sk(sk)
        P1, P2 = self._expand_P1_P2(seed_pk)
        digest = shake_256(msg).digest(self.digest_bytes)
        rnd = randombytes(self.salt_bytes)
        if len(rnd) != self.salt_bytes:
            raise NcError("randombytes returned the wrong length")
        salt = shake_256(digest + rnd + sk).digest(self.salt_bytes)
        tenc = shake_256(digest + salt).digest(self.m_bytes + LAMBDA_SEED_BYTES)
        t = int.from_bytes(tenc[: self.m_bytes], "little")
        lam = self._derive_lambda(tenc[self.m_bytes:])
        Ocols = [[O[r][c] for r in range(v)] for c in range(o)]
        # row r of upper-triangular P1 starts at offs[r]
        offs = [0] * (v + 1)
        for r in range(v):
            offs[r + 1] = offs[r] + v - r
        # column c of P1 (entries (r, c), r <= c)
        P1cols = [[P1[offs[r] + c - r] for r in range(c + 1)] for c in range(v)]
        vb, rb = self.v_bytes, self.r_bytes
        for ctr in range(256):
            V = shake_256(digest + salt + sk + bytes([ctr])).digest(k * vb + rb)
            Vdec = [_decode(V[i * vb:(i + 1) * vb], v) for i in range(k)]
            # Pv = P1 * V^t, Pt = P1^t * V^t   (v x k m-vectors)
            Pv = [0] * (v * k)
            Pt = [0] * (v * k)
            for r in range(v):
                p1row = P1[offs[r]:offs[r + 1]]
                p1col = P1cols[r]
                for j in range(k):
                    Vj = Vdec[j]
                    Pv[r * k + j] = _lincomb(p1row, Vj[r:], low)
                    Pt[r * k + j] = _lincomb(p1col, Vj, low)
            for r in range(v):
                Pv[r * k] ^= lam[r]
            VPV = [0] * (k * k)
            for j in range(k):
                colv = Pv[j::k]
                for i in range(k):
                    VPV[i * k + j] = _lincomb(colv, Vdec[i], low)
            W = [a ^ b for a, b in zip(Pv, Pt)]
            M = [0] * (k * o)
            for j in range(k):
                Wj = W[j::k]
                for l in range(o):
                    M[j * o + l] = _lincomb(Wj, Ocols[l], low)
            for l in range(o):
                P2l = P2[l::o]
                for i in range(k):
                    M[i * o + l] ^= _lincomb(P2l, Vdec[i], low)
            for c in range(o):
                M[c] ^= lam[v + c]
            y = self._compute_rhs(VPV, t)
            Acols = self._compute_A_cols(M)
            r_ = _decode(V[k * vb:], k * o)
            x = self._sample_solution(Acols, y, r_)
            if x is not None:
                break
        else:
            raise NcError("%s: signing failed" % self.name)
        s = []
        for i in range(k):
            xi = x[i * o:(i + 1) * o]
            vi = Vdec[i]
            for rr in range(v):
                acc = 0
                Or = O[rr]
                for c in range(o):
                    acc ^= _MUL[Or[c]][xi[c]]
                s.append(vi[rr] ^ acc)
            s.extend(xi)
        return _encode(s) + salt

    def verify(self, sig, msg, pk):
        sig, msg, pk = bytes(sig), bytes(msg), bytes(pk)
        if len(pk) != self.PUBLICKEYBYTES:
            raise NcError("%s: wrong public key length" % self.name)
        if len(sig) != self.BYTES:
            return False
        n, v, o, k, low = self.n, self.v, self.o, self.k, self.low
        P1, P2 = self._expand_P1_P2(pk[: self.pk_seed_bytes])
        P3 = self._unpack_vecs(pk[self.pk_seed_bytes:], self.P3_vecs)
        digest = shake_256(msg).digest(self.digest_bytes)
        salt = sig[self.BYTES - self.salt_bytes:]
        tenc = shake_256(digest + salt).digest(self.m_bytes + LAMBDA_SEED_BYTES)
        t = int.from_bytes(tenc[: self.m_bytes], "little")
        lam = self._derive_lambda(tenc[self.m_bytes:])
        sflat = _decode(sig, k * n)
        S = [sflat[i * n:(i + 1) * n] for i in range(k)]
        # PS (n x k)
        PS = [0] * (n * k)
        i1 = 0
        i3 = 0
        for row in range(n):
            if row < v:
                vecs = P1[i1:i1 + v - row] + P2[row * o:(row + 1) * o]
                i1 += v - row
            else:
                vecs = P3[i3:i3 + n - row]
                i3 += n - row
            for col in range(k):
                PS[row * k + col] = _lincomb(vecs, S[col][row:], low)
        for r in range(n):
            PS[r * k] ^= lam[r]
        SPS = [0] * (k * k)
        for col in range(k):
            colv = PS[col::k]
            for row in range(k):
                SPS[row * k + col] = _lincomb(colv, S[row], low)
        return self._compute_rhs(SPS, t) == 0
