"""SNOVA (round 3, v3.1; q = 16, l = 4 or 5), pure Python.

Port of ``src/snova/upstream/snova_opt.c`` (the C code is a bitsliced, table-driven
implementation; this port computes the same maps with plain linear algebra over GF(16)).

Notation.  A signature is n = v + o blocks of l x r matrices, stacked into X (n*l rows of r
elements).  S is the fixed symmetric l x l matrix; "whipping" builds
W[x][a*r + j] = (S^a X)[x][j].  With the public matrices P_i (n*l x n*l) the public map is

    H_i = sum_alpha A_{i,alpha} * ( sum_{a,b} q1[a] q2[b] (S^a X)^t P_{i'} (S^b X) ) * B_{i,alpha}

with i' = (i + alpha) mod m1.  Rows of GF(16) elements are held nibble-packed in Python
integers (element 0 in the low nibble), so adding rows is one XOR.
"""

from hashlib import shake_128, shake_256

from ..common import NcError, randombytes
from . import _tables

SEED_LENGTH_PUBLIC = 16
SEED_LENGTH_PRIVATE = 32
BYTES_SALT = 16
BYTES_DIGEST = 64
BYTES_PK_HASH = 48


# ---------------------------------------------------------------- GF(16) = GF(2)[x]/(x^4+x+1)
def _mul_f(a, b):
    r = 0
    for i in range(4):
        if (a >> i) & 1:
            r ^= b << i
    for i in (6, 5, 4):
        if (r >> i) & 1:
            r ^= 0x13 << (i - 4)
    return r & 15


_MUL = [[_mul_f(a, b) for b in range(16)] for a in range(16)]
_INV = [0] + [_MUL[a].index(1) for a in range(1, 16)]
_TAB = [(_MUL[a][1], _MUL[a][2], _MUL[a][4], _MUL[a][8]) for a in range(16)]
_LOW = int.from_bytes(b"\x11" * 256, "little")        # 512 nibbles, enough for every row here
_LOW_NIBBLES = 512
_LO_T = bytes(i & 15 for i in range(256))
_HI_T = bytes(i >> 4 for i in range(256))


def _vec_mul(v, a):
    """Multiply every nibble of ``v`` by the constant ``a``."""
    if a == 0 or v == 0:
        return 0
    if a == 1:
        return v
    t0, t1, t2, t3 = _TAB[a]
    low = _LOW
    return ((v & low) * t0) ^ (((v >> 1) & low) * t1) ^ (((v >> 2) & low) * t2) ^ (((v >> 3) & low) * t3)


def _lincomb(vecs, coeffs):
    """sum_i coeffs[i] * vecs[i] (vectors: nibble-packed integers, coefficients: field elements)."""
    b = [0] * 16
    for p, a in zip(vecs, coeffs):
        b[a] ^= p
    s0 = b[1] ^ b[3] ^ b[5] ^ b[7] ^ b[9] ^ b[11] ^ b[13] ^ b[15]
    s1 = b[2] ^ b[3] ^ b[6] ^ b[7] ^ b[10] ^ b[11] ^ b[14] ^ b[15]
    s2 = b[4] ^ b[5] ^ b[6] ^ b[7] ^ b[12] ^ b[13] ^ b[14] ^ b[15]
    s3 = b[8] ^ b[9] ^ b[10] ^ b[11] ^ b[12] ^ b[13] ^ b[14] ^ b[15]
    return s0 ^ _vec_mul(s1, 2) ^ _vec_mul(s2, 4) ^ _vec_mul(s3, 8)


def _to_gf(data, num):
    """convert_bytes_to_GF: ``num`` elements, low nibble first, one element per output byte."""
    nb = (num + 1) // 2
    out = bytearray(2 * nb)
    out[0::2] = data[:nb].translate(_LO_T)
    out[1::2] = data[:nb].translate(_HI_T)
    return bytes(out[:num])


def _compress(gf):
    """compress_gf: pack two elements per byte, low nibble first."""
    n = len(gf)
    out = bytearray((n + 1) // 2)
    for i in range(n // 2):
        out[i] = gf[2 * i] | (gf[2 * i + 1] << 4)
    if n & 1:
        out[n // 2] = gf[n - 1]
    return bytes(out)


def _pack(elems):
    """Elements (iterable of nibbles) -> nibble-packed integer."""
    return int.from_bytes(_compress(bytes(elems)), "little")


def _unpack(x, n):
    return _to_gf(x.to_bytes((n + 1) // 2, "little"), n)


class Snova:
    """One SNOVA parameter set: ``keypair()``, ``sign(msg, sk)``, ``verify(sig, msg, pk)``."""

    def __init__(self, name, v, o, r, A_hex, B_hex, q12_hex, l=4, m1=5):
        if l not in (4, 5):
            raise ValueError("only l = 4 and l = 5 are supported")
        self.name = name
        self.v, self.o, self.l, self.r, self.m1 = v, o, l, r, m1
        self.n = n = v + o
        self.l2, self.lr, self.r2 = l * l, l * r, r * r
        self.alpha = l * r + 2 * r
        self.vl, self.ol, self.nl = v * l, o * l, n * l
        self.olr = o * l * r
        self.NUMGF_PK = m1 * o * o * self.l2
        self.NUMGF_SIG = n * self.lr
        self.NUM_GEN_PUB_GF = m1 * (v * v + 2 * v * o) * self.l2
        self.NUM_GEN_SEC_BYTES = (v * self.lr + 1) // 2
        self.BYTES_HASH = (self.olr + 1) // 2
        self.PUBLICKEYBYTES = (self.NUMGF_PK + 1) // 2 + SEED_LENGTH_PUBLIC
        self.SECRETKEYBYTES = SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE + BYTES_PK_HASH
        self.BYTES = (self.NUMGF_SIG + 1) // 2 + BYTES_SALT
        oa = o * self.alpha
        A = bytes.fromhex("".join("0" + c for c in A_hex))
        B = bytes.fromhex("".join("0" + c for c in B_hex))
        q12 = bytes.fromhex("".join("0" + c for c in q12_hex))
        assert len(A) == oa * self.r2 and len(B) == oa * self.lr and len(q12) == oa * self.l2
        # per (equation, alpha): A (r x r, rows as byte strings), B (r x l), q12 (l*l coefficients)
        self.A = [[A[i * self.r2 + k * r:i * self.r2 + (k + 1) * r] for k in range(r)] for i in range(oa)]
        self.Bn = [[B[i * self.lr + k * l:i * self.lr + (k + 1) * l] for k in range(r)] for i in range(oa)]
        self.Bp = [[_pack(row) for row in rows] for rows in self.Bn]
        self.q12 = [q12[i * self.l2:(i + 1) * self.l2] for i in range(oa)]
        # the widest nibble-packed row handled by _vec_mul / _lincomb (a Gauss row: o*l*r + 1)
        assert max(n * l, o * l * r + 1, l * r * l) <= _LOW_NIBBLES
        S = bytes.fromhex("".join("0" + c for c in (_tables.GF_S_L4 if l == 4 else _tables.GF_S_L5)))
        # S^a as l rows of l elements
        self.S = [[S[a * self.l2 + i * l:a * self.l2 + (i + 1) * l] for i in range(l)] for a in range(l)]

    # ------------------------------------------------------------------ expansion
    def _expand_public(self, seed):
        """snova_pk_expand: block i is SHAKE128(seed || i as 8 little-endian bytes), 168 bytes."""
        nbytes = (self.NUM_GEN_PUB_GF + 1) // 2
        blocks = (nbytes + 167) // 168
        data = b"".join([shake_128(seed + i.to_bytes(8, "little")).digest(168) for i in range(blocks)])
        return _to_gf(data, self.NUM_GEN_PUB_GF)

    def _block_rows(self, blocks, ncols):
        """A row of ``ncols`` l x l blocks (bytes, one element each) -> its l rows (bytes)."""
        l, l2 = self.l, self.l2
        rows = []
        for i1 in range(l):
            out = bytearray(ncols * l)
            for j1 in range(l):
                out[j1::l] = blocks[i1 * l + j1::l2]
            rows.append(bytes(out))
        return rows

    def _split_public(self, P):
        """Element stream -> per mi: rows of P11 (vl x vl), P12 (vl x ol), P21 (ol x vl) as bytes."""
        v, o, l2, m1 = self.v, self.o, self.l2, self.m1
        P11, P12, P21 = [], [], []
        off12 = m1 * v * v * l2
        off21 = m1 * v * (v + o) * l2
        for mi in range(m1):
            r11, r12, r21 = [], [], []
            for ni in range(v):
                base = (mi * v + ni) * v * l2
                r11.extend(self._block_rows(P[base:base + v * l2], v))
                base = off12 + (mi * v + ni) * o * l2
                r12.extend(self._block_rows(P[base:base + o * l2], o))
            for ni in range(o):
                base = off21 + (mi * o + ni) * v * l2
                r21.extend(self._block_rows(P[base:base + v * l2], v))
            P11.append(r11)
            P12.append(r12)
            P21.append(r21)
        return P11, P12, P21

    def _expand_T12(self, sk_seed):
        """T12 as vl rows of ol elements (nibble-packed integers); its blocks are sums q_j S^j."""
        v, o, l, l2 = self.v, self.o, self.l, self.l2
        ncoef = o * v * l
        coef = _to_gf(shake_256(sk_seed).digest((ncoef + 1) // 2), ncoef)
        S = self.S
        rows = [[0] * (o * l) for _ in range(v * l)]
        for ni in range(v):
            for nj in range(o):
                q = coef[(ni * o + nj) * l:(ni * o + nj + 1) * l]
                for i1 in range(l):
                    row = rows[ni * l + i1]
                    for j1 in range(l):
                        acc = 0
                        for j in range(l):
                            acc ^= _MUL[q[j]][S[j][i1][j1]]
                        row[nj * l + j1] = acc
        return [_pack(r) for r in rows]

    # ------------------------------------------------------------------ shared maps
    def _whip(self, Xrows, nblocks):
        """Rows of X (nblocks*l integers of r elements) -> rows of W (l*r elements)."""
        l, r, S = self.l, self.r, self.S
        out = []
        for ni in range(nblocks):
            blk = Xrows[ni * l:(ni + 1) * l]
            for i1 in range(l):
                acc = 0
                for a in range(l):
                    acc ^= _lincomb(blk, S[a][i1]) << (4 * a * r)
                out.append(acc)
        return out

    def _apply_E(self, T1):
        """T1[mi] = lr rows of W^t P_mi W (integers) -> the o*l*r elements of the map (bytes)."""
        o, l, r, m1, alpha = self.o, self.l, self.r, self.m1, self.alpha
        mask = (1 << (4 * r)) - 1
        M = []                                  # M[mi][a*l + b]: r x r matrix as one integer
        for mi in range(m1):
            rows = T1[mi]
            lst = []
            for a in range(l):
                for b in range(l):
                    acc = 0
                    sh = 4 * b * r
                    for i in range(r):
                        acc |= ((rows[a * r + i] >> sh) & mask) << (4 * r * i)
                    lst.append(acc)
            M.append(lst)
        res = bytearray()
        for mi in range(o):
            total = [0] * r
            for al in range(alpha):
                idx = mi * alpha + al
                mat = _unpack(_lincomb(M[(al + mi) % m1], self.q12[idx]), r * r)
                Bp = self.Bp[idx]
                z = [_lincomb(Bp, mat[i * r:(i + 1) * r]) for i in range(r)]        # mat * B
                A = self.A[idx]
                for i in range(r):
                    total[i] ^= _lincomb(z, A[i])                                    # A * mat * B
            for i in range(r):
                res += _unpack(total[i], l)
        return bytes(res)

    def _hash(self, pk_hash, digest, salt):
        return _to_gf(shake_256(pk_hash + digest + salt).digest(self.BYTES_HASH), self.olr)

    # ------------------------------------------------------------------ key generation
    def keypair(self):
        seed = randombytes(SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE)
        if len(seed) != SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE:
            raise NcError("randombytes returned the wrong length")
        o, l, m1, vl, ol = self.o, self.l, self.m1, self.vl, self.ol
        pk_seed = seed[:SEED_LENGTH_PUBLIC]
        T = self._expand_T12(seed[SEED_LENGTH_PUBLIC:])
        Tn = [_unpack(t, ol) for t in T]
        Tcols = [bytes(Tn[x][s] for x in range(vl)) for s in range(ol)]
        P11, P12, P21 = self._split_public(self._expand_public(pk_seed))
        P22 = bytearray(self.NUMGF_PK)
        for mi in range(m1):
            # F12 = P11 * T12 + P12
            F12 = [_pack(P12[mi][x]) ^ _lincomb(T, P11[mi][x]) for x in range(vl)]
            for s in range(ol):
                # row s of T12^t * F12 + P21 * T12
                row = _unpack(_lincomb(F12, Tcols[s]) ^ _lincomb(T, P21[mi][s]), ol)
                nk, i1 = divmod(s, l)
                for ni in range(o):
                    base = ((mi * o + nk) * o + ni) * self.l2 + i1 * l
                    P22[base:base + l] = row[ni * l:(ni + 1) * l]
        pk = pk_seed + _compress(P22)
        sk = seed + shake_256(pk).digest(BYTES_PK_HASH)
        return pk, sk

    # ------------------------------------------------------------------ signing
    def sign(self, msg, sk):
        msg, sk = bytes(msg), bytes(sk)
        if len(sk) != self.SECRETKEYBYTES:
            raise NcError("%s: wrong secret key length" % self.name)
        v, o, l, r, m1, alpha = self.v, self.o, self.l, self.r, self.m1, self.alpha
        vl, ol, lr, olr = self.vl, self.ol, self.lr, self.olr
        pk_seed = sk[:SEED_LENGTH_PUBLIC]
        sk_seed = sk[SEED_LENGTH_PUBLIC:SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE]
        pk_hash = sk[SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE:]
        # --- sk_expand: T12, F12 = P11 T12 + P12, F21^t = P21^t + P11^t T12
        T = self._expand_T12(sk_seed)
        P11, P12, P21 = self._split_public(self._expand_public(pk_seed))
        F12, F21t = [], []
        for mi in range(m1):
            flat = b"".join(P11[mi])
            F12.append([_pack(P12[mi][x]) ^ _lincomb(T, P11[mi][x]) for x in range(vl)])
            F21t.append([_pack(bytes(P21[mi][y][x] for y in range(ol))) ^ _lincomb(T, flat[x::vl])
                         for x in range(vl)])
        salt = randombytes(BYTES_SALT)
        if len(salt) != BYTES_SALT:
            raise NcError("randombytes returned the wrong length")
        digest = shake_256(msg).digest(BYTES_DIGEST)
        hash_gf = self._hash(pk_hash, digest, salt)
        S = self.S
        mask_r = (1 << (4 * r)) - 1
        for num_sign in range(1, 255):
            vin = _to_gf(shake_256(sk_seed + digest + salt + bytes([num_sign])).digest(self.NUM_GEN_SEC_BYTES),
                         v * lr)
            Xv = [_pack(vin[x * r:(x + 1) * r]) for x in range(vl)]
            W = self._whip(Xv, v)
            Wn = [_unpack(w, lr) for w in W]
            Wcols = [bytes(Wn[x][s] for x in range(vl)) for s in range(lr)]
            T1, G12, G21 = [], [], []
            for mi in range(m1):
                PW = [_lincomb(W, P11[mi][x]) for x in range(vl)]                  # P11 * W
                T1.append([_lincomb(PW, Wcols[s]) for s in range(lr)])             # W^t P11 W
                G12.append([_lincomb(F12[mi], Wcols[s]) for s in range(lr)])       # W^t F12   (lr x ol)
                G21.append([_lincomb(F21t[mi], Wcols[s]) for s in range(lr)])      # (F21 W)^t (lr x ol)
            Fvv = self._apply_E(T1)
            # GS[mi][s][c] = row s of G with every block multiplied by S^c
            GS12 = [[self._mul_S_all(g) for g in G12[mi]] for mi in range(m1)]
            GS21 = [[self._mul_S_all(g) for g in G21[mi]] for mi in range(m1)]
            rows = []
            for mi in range(o):
                AK, BK = [], []            # per alpha: A * K12 (r rows), B^t * K21 (l rows)
                for al in range(alpha):
                    idx = mi * alpha + al
                    mp = (al + mi) % m1
                    q12 = self.q12[idx]
                    g12, g21 = GS12[mp], GS21[mp]
                    K12, K21 = [], []
                    for j in range(r):
                        K12.append(_lincomb([g12[a * r + j][b] for a in range(l) for b in range(l)], q12))
                        K21.append(_lincomb([g21[b * r + j][a] for a in range(l) for b in range(l)], q12))
                    A, Bn = self.A[idx], self.Bn[idx]
                    AK.append([_lincomb(K12, A[i]) for i in range(r)])
                    BK.append([_lincomb(K21, bytes(Bn[k][i] for k in range(r))) for i in range(l)])
                for ti1 in range(r):
                    ak = [AK[al][ti1] for al in range(alpha)]
                    for ti2 in range(l):
                        bk = [BK[al][ti2] for al in range(alpha)]
                        acc = 0
                        for t in range(r):
                            ca = bytes(self.A[mi * alpha + al][ti1][t] for al in range(alpha))
                            cb = bytes(self.Bn[mi * alpha + al][t][ti2] for al in range(alpha))
                            acc |= (_lincomb(bk, ca) ^ _lincomb(ak, cb)) << (4 * t * ol)
                        e = mi * lr + ti1 * l + ti2
                        rows.append(acc | ((hash_gf[e] ^ Fvv[e]) << (4 * olr)))
            sol = self._solve(rows)
            if sol is not None:
                break
        else:
            raise NcError("%s: signing failed" % self.name)
        # oil rows Xo[y] (r elements): solution index is t*ol + y
        Xo = [_pack(bytes(sol[t * ol + y] for t in range(r))) for y in range(ol)]
        Tn = [_unpack(t, ol) for t in T]
        out = bytearray()
        for x in range(vl):
            out += _unpack(Xv[x] ^ _lincomb(Xo, Tn[x]), r)
        for y in range(ol):
            out += _unpack(Xo[y], r)
        return _compress(out) + salt

    def _mul_S_all(self, g):
        """Row of o blocks of l elements -> [row with every block multiplied by S^c for c < l]."""
        o, l, S = self.o, self.l, self.S
        gn = _unpack(g, o * l)
        res = []
        for c in range(l):
            Sc = S[c]
            out = bytearray(o * l)
            for nj in range(o):
                blk = gn[nj * l:(nj + 1) * l]
                for i1 in range(l):
                    acc = 0
                    row = Sc[i1]
                    for k1 in range(l):
                        acc ^= _MUL[row[k1]][blk[k1]]
                    out[nj * l + i1] = acc
            res.append(_pack(out))
        return res

    def _solve(self, rows):
        """Solve the olr x olr system (rows: olr coefficients + right-hand side); None if singular."""
        n = self.olr
        rows = list(rows)
        for i in range(n):
            sh = 4 * i
            piv = (rows[i] >> sh) & 15
            if not piv:
                for j in range(i + 1, n):
                    if (rows[j] >> sh) & 15:
                        rows[i] ^= rows[j]
                        break
                else:
                    return None
                piv = (rows[i] >> sh) & 15
            ri = rows[i] = _vec_mul(rows[i], _INV[piv])
            for j in range(i + 1, n):
                c = (rows[j] >> sh) & 15
                if c:
                    rows[j] ^= _vec_mul(ri, c)
        sol = [0] * n
        for i in range(n - 1, -1, -1):
            rn = _unpack(rows[i], n + 1)
            acc = rn[n]
            for k in range(i + 1, n):
                if rn[k]:
                    acc ^= _MUL[rn[k]][sol[k]]
            sol[i] = acc
        return sol

    # ------------------------------------------------------------------ verification
    def verify(self, sig, msg, pk):
        sig, msg, pk = bytes(sig), bytes(msg), bytes(pk)
        if len(pk) != self.PUBLICKEYBYTES:
            raise NcError("%s: wrong public key length" % self.name)
        if len(sig) != self.BYTES:
            return False
        o, l, r, m1, n = self.o, self.l, self.r, self.m1, self.n
        vl, ol, nl, lr = self.vl, self.ol, self.nl, self.lr
        pk_hash = shake_256(pk).digest(BYTES_PK_HASH)
        P22 = _to_gf(pk[SEED_LENGTH_PUBLIC:], self.NUMGF_PK)
        P11, P12, P21 = self._split_public(self._expand_public(pk[:SEED_LENGTH_PUBLIC]))
        sgf = _to_gf(sig, self.NUMGF_SIG)
        X = [_pack(sgf[x * r:(x + 1) * r]) for x in range(nl)]
        W = self._whip(X, n)
        Wn = [_unpack(w, lr) for w in W]
        Wcols = [bytes(Wn[x][s] for x in range(nl)) for s in range(lr)]
        T1 = []
        for mi in range(m1):
            PW = [_lincomb(W, P11[mi][x] + P12[mi][x]) for x in range(vl)]
            for ni in range(o):
                base = (mi * o + ni) * o * self.l2
                p22rows = self._block_rows(P22[base:base + o * self.l2], o)
                for i1 in range(l):
                    PW.append(_lincomb(W, P21[mi][ni * l + i1] + p22rows[i1]))
            T1.append([_lincomb(PW, Wcols[s]) for s in range(lr)])
        salt = sig[self.BYTES - BYTES_SALT:]
        digest = shake_256(msg).digest(BYTES_DIGEST)
        return self._apply_E(T1) == self._hash(pk_hash, digest, salt)
