"""QR-UOV (round-3 reference code base of libnewciphers), pure Python.

Port of ``src/qruov/upstream/src`` (``ref`` build) with the libnewciphers leak-free signing
mode as default and the spec-exact round-3 signing procedure as ``spec_compat=True``.

Arithmetic.  The scheme works over R = F_q[x] / (x^L - fc x^fe - fc0) with q in {7, 31, 127}.
An element of R is kept as a Python integer with one ``w``-bit slot per coefficient
(Kronecker substitution); a vector of n elements is one integer with n "entry" slots of
(2L-1) coefficient slots each, so that the unreduced product of two elements fits into its
entry.  A matrix-vector product is then a sum of (small integer) x (big integer) products,
and the reductions modulo q (a Mersenne prime) and modulo the ring polynomial are done on
all slots at once with masks and shifts.
"""

from hashlib import shake_128, shake_256
from operator import itemgetter, mul

from ..common import NcError, aes, randombytes

SEED_PK_LEN = 16
SEED_SK_LEN = 32
SALT_LEN = {1: 16, 3: 24, 5: 32}     # by NIST security category
MAX_VINEGAR_ATTEMPTS = 64


class Qruov:
    """One QR-UOV parameter set: ``keypair()``, ``sign(msg, sk)``, ``verify(sig, msg, pk)``."""

    def __init__(self, name, q, L, v, m, fc, fc0, fe, taus, prg, category=1):
        self.name = name
        self.category = category
        self.SALT_LEN = SALT_LEN[category]
        self.q, self.L, self.v, self.m = q, L, v, m
        self.fc, self.fc0, self.fe = fc, fc0, fe
        self.tau_n1, self.tau_n2, self.tau_v, self.tau_m = taus
        self.prg = prg                              # "aes" or "shake"
        self.n = v + m
        self.N, self.V, self.M = self.n // L, v // L, m // L
        self.n1 = L * self.V * (self.V + 1) // 2
        self.n2 = L * self.V * self.M
        self.k = k = q.bit_length()                 # q = 2^k - 1
        self.delta = {127: 2, 31: 3, 7: 4}[q]
        self.perm = [(fe - 1 - t) if t <= fe - 1 else (L + fe - 1 - t) for t in range(L)]
        self.perm0 = self.perm[0]
        self.P3_EQ = L * self.M * (self.M + 1) // 2
        self.P3_COEFF = m * self.P3_EQ
        self.SIG_S_COEFF = L * self.N
        self.P3_BYTES = (k * self.P3_COEFF + 7) // 8
        self.SIG_S_BYTES = (k * self.SIG_S_COEFF + 7) // 8
        self.PUBLICKEYBYTES = SEED_PK_LEN + self.P3_BYTES
        self.SECRETKEYBYTES = SEED_SK_LEN
        self.BYTES = self.SALT_LEN + self.SIG_S_BYTES
        self.ALGNAME = "qruov%dq%dl%dv%dm%d%s" % (category, q, L, v, m, prg)

        # ---- packed arithmetic layout
        bound = max(self.V, self.M) * L * (q - 1) * (q - 1)     # largest unreduced coefficient
        wb = 1
        while (1 << (8 * wb)) <= bound:
            wb += 1
        self.wb = wb                                 # bytes per coefficient slot
        self.w = w = 8 * wb
        self.Eb = (2 * L - 1) * wb                   # bytes per entry slot
        self.Lb = L * wb                             # bytes of a reduced element
        self._iters_full = self._modq_iters((1 << w) - 1)
        growth = 1 + fc0 + fc
        self.folds = 1 if fe == 1 else 2
        self._iters_fold = self._modq_iters(q * growth ** self.folds)
        self._masks = {}
        self._and_q = bytes(i & q for i in range(256))
        self._qb = bytes([q])
        self._inv = [0] + [pow(a, q - 2, q) for a in range(1, q)]
        self._sym_idx = {}
        self._pk_cache = None

    # ------------------------------------------------------------------ packed arithmetic
    def _modq_iters(self, bound):
        k, q, it = self.k, self.q, 0
        while bound > q + 1:
            bound = q + (bound >> k)
            it += 1
        return it

    def _mk(self, n):
        """Masks for a vector of n entries."""
        mk = self._masks.get(n)
        if mk is None:
            L, wb, w, k, q = self.L, self.wb, self.w, self.k, self.q
            slots = n * (2 * L - 1)
            fb = int.from_bytes
            lowk = fb((q).to_bytes(wb, "little") * slots, "little")
            hik = fb(((1 << (w - k)) - 1).to_bytes(wb, "little") * slots, "little")
            ones = fb((1).to_bytes(wb, "little") * slots, "little")
            lowL = fb((b"\xff" * (L * wb) + bytes((L - 1) * wb)) * n, "little")
            lowLm1 = fb((b"\xff" * ((L - 1) * wb) + bytes(L * wb)) * n, "little")
            mk = self._masks[n] = (lowk, hik, ones, lowL, lowLm1)
        return mk

    def _modq(self, X, mk, iters):
        lowk, hik, ones = mk[0], mk[1], mk[2]
        k = self.k
        for _ in range(iters):
            X = (X & lowk) + ((X >> k) & hik)
        return (X + (((X + ones) >> k) & ones)) & lowk

    def _reduce(self, X, n):
        """Reduce every entry modulo q and modulo the ring polynomial."""
        mk = self._mk(n)
        X = self._modq(X, mk, self._iters_full)
        lowL, lowLm1 = mk[3], mk[4]
        Lw, few, fc, fc0 = self.L * self.w, self.fe * self.w, self.fc, self.fc0
        for _ in range(self.folds):
            H = (X >> Lw) & lowLm1
            X = (X & lowL) + fc0 * H + fc * (H << few)
        return self._modq(X, mk, self._iters_fold)

    def _pack(self, data, n):
        """n ring elements given as n*L coefficient bytes -> packed integer."""
        L, wb, Eb = self.L, self.wb, self.Eb
        ba = bytearray(n * Eb)
        for l in range(L):
            ba[l * wb::Eb] = data[l::L]
        return ba

    def _unpack(self, X, n):
        """Packed (reduced) vector of n elements -> n*L coefficient bytes."""
        L, wb, Eb = self.L, self.wb, self.Eb
        raw = X.to_bytes(n * Eb, "little")
        out = bytearray(n * L)
        for l in range(L):
            out[l::L] = raw[l * wb::Eb]
        return bytes(out)

    def _rows(self, data, nrows, ncols):
        """nrows x ncols elements (row major coefficient bytes) -> list of packed row integers."""
        ba = self._pack(data, nrows * ncols)
        step = ncols * self.Eb
        fb = int.from_bytes
        return [fb(ba[i * step:(i + 1) * step], "little") for i in range(nrows)]

    def _ints(self, data, n):
        """n ring elements (coefficient bytes) -> list of small integers (L slots each)."""
        return self._split(int.from_bytes(self._pack(data, n), "little"), n)

    def _split(self, X, n):
        """Packed reduced vector -> list of its n elements as small integers."""
        Eb, Lb = self.Eb, self.Lb
        raw = X.to_bytes(n * Eb, "little")
        fb = int.from_bytes
        return [fb(raw[i:i + Lb], "little") for i in range(0, n * Eb, Eb)]

    def _sym_rows(self, upper, dim):
        """Upper-triangular packed symmetric dim x dim matrix -> packed rows of the full matrix."""
        L = self.L
        getter = self._sym_idx.get(dim)
        if getter is None:
            off = [i * dim - i * (i - 1) // 2 for i in range(dim)]
            idx = []
            for i in range(dim):
                for j in range(dim):
                    a, b = (i, j) if i <= j else (j, i)
                    idx.append(off[a] + b - a)
            getter = self._sym_idx[dim] = itemgetter(*idx)
        entries = [upper[i:i + L] for i in range(0, len(upper), L)]
        return self._rows(b"".join(getter(entries)), dim, dim)

    # ------------------------------------------------------------------ sampling, hashing
    def _rejsample(self, raw, length):
        """fastop_rejection_sample: mask to q_LOG bits, replace rejected bytes from the tail."""
        buf = raw.translate(self._and_q)
        main = buf[:length]
        qb = self._qb
        if qb not in main:
            return main
        aux = buf[length:].replace(qb, b"")
        parts = main.split(qb)
        nrej = len(parts) - 1
        repl = [aux[i:i + 1] for i in range(min(nrej, len(aux)))]
        if len(repl) < nrej:
            repl.extend([b"\x00"] * (nrej - len(repl)))
        out = [None] * (2 * nrej + 1)
        out[0::2] = parts
        out[1::2] = repl
        return b"".join(out)

    def _prg(self, seed_pk, index, length):
        if self.prg == "aes":
            return aes.ctr_keystream(seed_pk, bytes(6) + index.to_bytes(2, "big") + bytes(8), length)
        return shake_128(seed_pk + index.to_bytes(2, "big")).digest(length)

    def _expand_pk(self, seed_pk):
        """Per equation: (upper-packed pi1 coefficients, pi2 coefficients), public data."""
        cache = self._pk_cache
        if cache is not None and cache[0] == seed_pk:
            return cache[1]
        out = []
        for eq in range(self.m):
            p1 = self._rejsample(self._prg(seed_pk, 2 * eq, self.tau_n1), self.n1)
            p2 = self._rejsample(self._prg(seed_pk, 2 * eq + 1, self.tau_n2), self.n2)
            out.append((p1, p2))
        self._pk_cache = (seed_pk, out)       # one-entry cache of the expanded public seed
        return out

    @staticmethod
    def _seed_pk(seed_sk):
        return shake_256(seed_sk + b"\x00\x01").digest(SEED_PK_LEN)

    def _sd(self, seed_sk):
        return self._rejsample(shake_256(seed_sk + b"\x00\x00").digest(self.tau_n2), self.n2)

    def _hash_t(self, mu, salt):
        return self._rejsample(shake_256(mu + salt).digest(self.tau_m), self.m)

    def _store_fq(self, coeffs):
        k = self.k
        out = bytearray()
        acc = bits = 0
        for c in coeffs:
            acc |= c << bits
            bits += k
            if bits >= 64:
                out += (acc & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
                acc >>= 64
                bits -= 64
        out += acc.to_bytes((bits + 7) // 8, "little")
        return bytes(out)

    def _load_fq_checked(self, src, count):
        """Unpack ``count`` coefficients; None if trailing bits are set or a coefficient equals q."""
        k, q = self.k, self.q
        used = (k * count) & 7
        if used and (src[-1] >> used):
            return None
        out = bytearray(count)
        acc = bits = 0
        pos = 0
        n = len(src)
        fb = int.from_bytes
        for i in range(count):
            if bits < k:
                chunk = src[pos:pos + 7]
                acc |= fb(chunk, "little") << bits
                bits += 8 * len(chunk)
                pos += 7
            out[i] = acc & q
            acc >>= k
            bits -= k
        if q in out:
            return None
        return bytes(out)

    # ------------------------------------------------------------------ key generation
    def keypair(self):
        seed_sk = randombytes(SEED_SK_LEN)
        if len(seed_sk) != SEED_SK_LEN:
            raise NcError("randombytes returned the wrong length")
        seed_pk = self._seed_pk(seed_sk)
        return seed_pk + self._keygen_p3(seed_pk, seed_sk), seed_sk

    def _keygen_p3(self, seed_pk, seed_sk):
        q, L, V, M = self.q, self.L, self.V, self.M
        sd = self._sd(seed_sk)
        Srows = self._rows(sd, V, M)                      # S row k: M elements
        Sints = [self._split(r, M) for r in Srows]
        Scols = [[Sints[k][i] for k in range(V)] for i in range(M)]
        reduce_, split, unpack = self._reduce, self._split, self._unpack
        coeffs = bytearray()
        for p1, p2 in self._expand_pk(seed_pk):
            P1rows = self._sym_rows(p1, V)
            P2rows = self._rows(p2, V, M)
            B, C = [], []
            for i in range(M):
                sc = Scols[i]
                a = reduce_(sum(map(mul, sc, P1rows)), V)                 # row i of S^T P1
                B.append(unpack(reduce_(sum(map(mul, split(a, V), Srows)), M), M))   # S^T P1 S
                C.append(unpack(reduce_(sum(map(mul, sc, P2rows)), M), M))           # S^T P2
            for i in range(M):
                Bi, Ci = B[i], C[i]
                for j in range(i, M):
                    Cj = C[j]
                    bo, co = j * L, i * L
                    for l in range(L):
                        coeffs.append((q - Bi[bo + l] + Ci[bo + l] + Cj[co + l]) % q)
        return self._store_fq(coeffs)

    # ------------------------------------------------------------------ linear system
    def _lu(self, mat):
        """linsys_lu_decompose: returns (rank, orig, index); mat (list of rows) is modified."""
        m, q, inv = self.m, self.q, self._inv
        orig = list(range(m))
        index = [0xFF] * m
        rank = 0
        for c in range(m):
            j = -1
            for r in range(rank, m):
                if mat[r][c]:
                    j = r
                    break
            if j < 0:
                continue
            row_i, row_j = mat[rank], mat[j]
            pivot = row_j[c]
            iv = inv[pivot]
            pv = list(row_j)
            pv[rank] = pivot
            for kk in range(c + 1, m):
                pv[kk] = (iv * pv[kk]) % q
            if j != rank:
                mat[j] = row_i
                orig[rank], orig[j] = orig[j], orig[rank]
            mat[rank] = pv
            tail = pv[c + 1:]
            for r in range(rank + 1, m):
                dst = mat[r]
                mu_ = dst[c]
                dst[rank] = mu_
                if mu_:
                    mm = q - mu_
                    dst[c + 1:] = [(x + mm * y) % q for x, y in zip(dst[c + 1:], tail)]
            index[rank] = c
            rank += 1
        return rank, orig, index

    def _consistency_cache(self, mat, rank, orig):
        m, q, inv = self.m, self.q, self._inv
        pivot_inv = [inv[mat[kk][kk]] for kk in range(rank)]
        cache = []
        for s in range(rank, m):
            qv = [0] * m
            rs = mat[s]
            for kk in range(rank - 1, -1, -1):
                acc = rs[kk]
                for p in range(kk + 1, rank):
                    acc += qv[p] * mat[p][kk]
                qv[kk] = (-(acc % q) * pivot_inv[kk]) % q
            row = [0] * m
            row[orig[s]] = 1
            for kk in range(rank):
                row[orig[kk]] |= qv[kk]
            cache.append(row)
        return cache

    def _sample_solution(self, mat, rank, orig, index, b, free_x):
        m, q, inv = self.m, self.q, self._inv
        b2 = [0] * m
        for i in range(rank):
            row = mat[i]
            acc = sum(map(mul, row[:i], b2))
            b2[i] = ((b[orig[i]] - acc) * inv[row[i]]) % q
        x = [0] * m
        pidx1 = rank
        free_pos = 0
        for col in range(m - 1, -1, -1):
            if pidx1 > 0 and index[pidx1 - 1] == col:
                row = mat[pidx1 - 1]
                acc = sum(map(mul, row[col + 1:], x[col + 1:]))
                x[col] = (b2[pidx1 - 1] - acc) % q
                pidx1 -= 1
            else:
                x[col] = free_x[free_pos]
                free_pos += 1
        return x

    # ------------------------------------------------------------------ signing
    def _sign_core(self, seed_pk, seed_sk, seed_y, seed_r, seed_sol, msg, spec_compat):
        """qruov_sign: returns (0, salt, sig_s), (1, ..) on failure, (2, ..) = resample vinegar."""
        q, L, V, M, m = self.q, self.L, self.V, self.M, self.m
        w, perm, perm0 = self.w, self.perm, self.perm0
        reduce_, split, unpack = self._reduce, self._split, self._unpack
        sd = self._sd(seed_sk)
        Srows = self._rows(sd, V, M)
        ybytes = self._rejsample(shake_256(seed_y).digest(self.tau_v), self.v)
        y = self._ints(ybytes, V)
        eqn, u = [], []
        for p1, p2 in self._expand_pk(seed_pk):
            P1rows = self._sym_rows(p1, V)
            P2rows = self._rows(p2, V, M)
            p1y = split(reduce_(sum(map(mul, y, P1rows)), V), V)          # pi1 * y
            ypy = reduce_(sum(map(mul, y, p1y)), 1)                        # y . pi1 y
            a = unpack(reduce_(sum(map(mul, p1y, Srows)), M), M)           # S^T pi1 y
            b = unpack(reduce_(sum(map(mul, y, P2rows)), M), M)            # pi2^T y
            row = [0] * m
            for i in range(M):
                base = i * L
                for l in range(L):
                    d = b[base + l] - a[base + l]
                    row[base + perm[l]] = (d + d) % q
            eqn.append(row)
            u.append((ypy >> (perm0 * w)) & 0xFF)
        # --- qruov_common_sign_solve_oil
        mu = shake_256(seed_pk + msg).digest(64)
        free_oil = self._rejsample(shake_256(seed_sol).digest(self.tau_m), m)
        rank, orig, index = self._lu(eqn)
        if not spec_compat and rank != m:
            return 2, None, None                       # leak-free mode: never use a deficient system
        if rank < m - self.delta:
            return 1, None, None
        if rank < m:
            cache = self._consistency_cache(eqn, rank, orig)
            crhs = [sum(map(mul, row, u)) % q for row in cache]
        salt_len = self.SALT_LEN
        stream_len = salt_len
        pos = 0
        stream = b""
        while True:
            if pos + salt_len > len(stream):
                stream_len *= 4
                stream = shake_256(seed_r).digest(stream_len)
            salt = stream[pos:pos + salt_len]
            pos += salt_len
            t = self._hash_t(mu, salt)
            if rank == m or all(sum(map(mul, row, t)) % q == r for row, r in zip(cache, crhs)):
                rhs = [(ti - ui) % q for ti, ui in zip(t, u)]
                oil = self._sample_solution(eqn, rank, orig, index, rhs, free_oil)
                break
        # --- qruov_common_sig_s
        oil_b = bytes(oil)
        o = self._ints(oil_b, M)
        sd_o = self._s_times_oil(sd, o)
        s = bytearray((yb - so) % q for yb, so in zip(ybytes, sd_o))
        s += oil_b
        self._canonicalize(s)
        return 0, salt, bytes(s)

    def _s_times_oil(self, sd, o):
        """S (V x M) times the oil vector (M elements): V*L coefficient bytes."""
        V, M = self.V, self.M
        # column j of S as a packed vector of V elements
        L, wb, Eb = self.L, self.wb, self.Eb
        acc = 0
        fb = int.from_bytes
        step = M * L
        for j in range(M):
            ba = bytearray(V * Eb)
            for l in range(L):
                ba[l * wb::Eb] = sd[j * L + l::step]
            acc += o[j] * fb(ba, "little")
        return self._unpack(self._reduce(acc, V), V)

    def _is_canonical(self, s):
        half = (self.q - 1) // 2
        for a in s:
            if a:
                return a <= half
        return True

    def _canonicalize(self, s):
        if not self._is_canonical(s):
            q = self.q
            for i, a in enumerate(s):
                if a:
                    s[i] = q - a

    def sign(self, msg, sk, spec_compat=False):
        """Sign ``msg``.

        Default: the leak-free procedure of libnewciphers (a rank-deficient oil system is never
        used; the vinegar is resampled).  ``spec_compat=True``: the exact QR-UOV round-3
        procedure, which reproduces the official known-answer signatures.
        """
        return self._sign(msg, sk, spec_compat)[0]

    def _sign(self, msg, sk, spec_compat=False):
        """Returns (signature, number of vinegar resamplings)."""
        msg, sk = bytes(msg), bytes(sk)
        if len(sk) != SEED_SK_LEN:
            raise NcError("%s: wrong secret key length" % self.name)
        seed_pk = self._seed_pk(sk)
        seed_y = randombytes(SEED_SK_LEN)
        seed_r = randombytes(SEED_SK_LEN)
        seed_sol = randombytes(SEED_SK_LEN)
        if not (len(seed_y) == len(seed_r) == len(seed_sol) == SEED_SK_LEN):
            raise NcError("randombytes returned the wrong length")
        attempt = 0
        while True:
            ret, salt, s = self._sign_core(seed_pk, sk, seed_y, seed_r, seed_sol, msg, spec_compat)
            if ret != 2:
                break
            attempt += 1
            if attempt >= MAX_VINEGAR_ATTEMPTS:
                raise NcError("%s: signing failed" % self.name)
            seed_y = randombytes(SEED_SK_LEN)
        if ret != 0:
            raise NcError("%s: signing failed" % self.name)
        return salt + self._store_fq(s), attempt

    # ------------------------------------------------------------------ verification
    def verify(self, sig, msg, pk):
        sig, msg, pk = bytes(sig), bytes(msg), bytes(pk)
        if len(pk) != self.PUBLICKEYBYTES:
            raise NcError("%s: wrong public key length" % self.name)
        if len(sig) != self.BYTES:
            return False
        q, L, V, M, m, w, perm0 = self.q, self.L, self.V, self.M, self.m, self.w, self.perm0
        seed_pk = pk[:SEED_PK_LEN]
        salt = sig[:self.SALT_LEN]
        s = self._load_fq_checked(sig[self.SALT_LEN:], self.SIG_S_COEFF)
        if s is None or not self._is_canonical(s):
            return False
        t = self._hash_t(shake_256(seed_pk + msg).digest(64), salt)
        p3 = self._load_fq_checked(pk[SEED_PK_LEN:], self.P3_COEFF)
        if p3 is None:
            return False
        vin = self._ints(s[:V * L], V)
        oil = self._ints(s[V * L:], M)
        reduce_, split = self._reduce, self._split
        shift = perm0 * w
        ok = True
        E = self.P3_EQ
        for eq, (p1, p2) in enumerate(self._expand_pk(seed_pk)):
            P1rows = self._sym_rows(p1, V)
            P2rows = self._rows(p2, V, M)
            P3rows = self._sym_rows(p3[eq * E:(eq + 1) * E], M)
            a = reduce_(sum(map(mul, vin, split(reduce_(sum(map(mul, vin, P1rows)), V), V))), 1)
            b = reduce_(sum(map(mul, oil, split(reduce_(sum(map(mul, vin, P2rows)), M), M))), 1)
            c = reduce_(sum(map(mul, oil, split(reduce_(sum(map(mul, oil, P3rows)), M), M))), 1)
            lhs = (((a >> shift) & 0xFF) + 2 * ((b >> shift) & 0xFF) + ((c >> shift) & 0xFF)) % q
            if lhs != t[eq]:
                ok = False
        return ok
