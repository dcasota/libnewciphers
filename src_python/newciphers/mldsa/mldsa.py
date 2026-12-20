"""ML-DSA (FIPS 204): key generation, signing and verification.

Polynomials are lists of 256 integers in [0, q). Bit packing goes through Python big
integers (little-endian, FIPS 204 Algorithms 16 to 21).
"""

import enum
import hashlib

from ..common import NcError, ct_eq, randombytes

Q = 8380417
N = 256
D = 13
SEEDBYTES = 32       # xi for keypair_internal
RNDBYTES = 32        # rnd for sign_internal
CTX_MAXBYTES = 255   # maximum context-string length
MUBYTES = 64         # external mu


class Prehash(enum.IntEnum):
    """Pre-hash functions of HashML-DSA (values as ``NC_MLDSA_PH_*`` in the C header)."""

    SHA2_224 = 1
    SHA2_256 = 2
    SHA2_384 = 3
    SHA2_512 = 4
    SHA2_512_224 = 5
    SHA2_512_256 = 6
    SHA3_224 = 7
    SHA3_256 = 8
    SHA3_384 = 9
    SHA3_512 = 10
    SHAKE_128 = 11   # 256-bit output
    SHAKE_256 = 12   # 512-bit output


# NIST CSOR hash-function OIDs 2.16.840.1.101.3.4.2.x, DER encoded
_OID_PREFIX = bytes.fromhex("06096086480165030402")

# Prehash -> (ACVP name, last OID byte, digest length in bytes)
_PREHASH = {
    Prehash.SHA2_224: ("SHA2-224", 0x04, 28),
    Prehash.SHA2_256: ("SHA2-256", 0x01, 32),
    Prehash.SHA2_384: ("SHA2-384", 0x02, 48),
    Prehash.SHA2_512: ("SHA2-512", 0x03, 64),
    Prehash.SHA2_512_224: ("SHA2-512/224", 0x05, 28),
    Prehash.SHA2_512_256: ("SHA2-512/256", 0x06, 32),
    Prehash.SHA3_224: ("SHA3-224", 0x07, 28),
    Prehash.SHA3_256: ("SHA3-256", 0x08, 32),
    Prehash.SHA3_384: ("SHA3-384", 0x09, 48),
    Prehash.SHA3_512: ("SHA3-512", 0x0A, 64),
    Prehash.SHAKE_128: ("SHAKE-128", 0x0B, 32),
    Prehash.SHAKE_256: ("SHAKE-256", 0x0C, 64),
}
_PREHASH_BY_NAME = {v[0]: k for k, v in _PREHASH.items()}

_HALF_Q = (Q - 1) // 2


def _bitrev8(x):
    return int(format(x, "08b")[::-1], 2)


# zeta = 1753 is a primitive 512th root of unity modulo q
_ZETAS = [pow(1753, _bitrev8(i), Q) for i in range(N)]
_INV256 = pow(256, -1, Q)  # 8347681


def _ntt(w):
    """FIPS 204 Algorithm 41 (returns a new list)."""
    w = list(w)
    m = 0
    length = 128
    while length >= 1:
        for start in range(0, N, 2 * length):
            m += 1
            z = _ZETAS[m]
            mid = start + length
            lo = w[start:mid]
            t = [z * x % Q for x in w[mid:mid + length]]
            w[start:mid] = [(a + b) % Q for a, b in zip(lo, t)]
            w[mid:mid + length] = [(a - b) % Q for a, b in zip(lo, t)]
        length >>= 1
    return w


def _intt(w):
    """FIPS 204 Algorithm 42 (returns a new list)."""
    w = list(w)
    m = N
    length = 1
    while length < N:
        for start in range(0, N, 2 * length):
            m -= 1
            z = Q - _ZETAS[m]
            mid = start + length
            lo = w[start:mid]
            hi = w[mid:mid + length]
            w[start:mid] = [(a + b) % Q for a, b in zip(lo, hi)]
            w[mid:mid + length] = [z * (a - b) % Q for a, b in zip(lo, hi)]
        length <<= 1
    return [x * _INV256 % Q for x in w]


def _mul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def _add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def _sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def _dot(row, vec):
    """Inner product of two vectors of NTT-domain polynomials."""
    acc = [0] * N
    for a, b in zip(row, vec):
        acc = [s + x * y for s, x, y in zip(acc, a, b)]
    return [x % Q for x in acc]


def _inf_norm(vec):
    """Largest absolute value of the centered coefficients of a vector of polynomials."""
    best = 0
    for p in vec:
        cand = max(x if x <= _HALF_Q else Q - x for x in p)
        if cand > best:
            best = cand
    return best


def _pack(values, bits):
    """Little-endian bit packing of 256 non-negative integers of ``bits`` bits each."""
    v = 0
    for x in reversed(values):
        v = (v << bits) | x
    return v.to_bytes(32 * bits, "little")


def _unpack(data, bits):
    v = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(v >> (bits * i)) & mask for i in range(N)]


def _bit_pack(p, b, bits):
    """BitPack(w, a, b) (Algorithm 17): encodes b - w for coefficients in [-a, b]."""
    return _pack([(b - x) % Q for x in p], bits)


def _bit_unpack(data, b, bits):
    """BitUnpack (Algorithm 19): w = b - z, reduced modulo q."""
    return [(b - z) % Q for z in _unpack(data, bits)]


def _rej_ntt_poly(seed34):
    """Algorithm 30: uniform polynomial in the NTT domain from SHAKE128."""
    want = 894
    while True:
        buf = hashlib.shake_128(seed34).digest(want)
        out = []
        for i in range(0, want - 2, 3):
            z = buf[i] | (buf[i + 1] << 8) | ((buf[i + 2] & 0x7F) << 16)
            if z < Q:
                out.append(z)
        if len(out) >= N:
            return out[:N]
        want += 336


def _rej_bounded_poly(seed66, eta):
    """Algorithm 31: polynomial with coefficients in [-eta, eta] from SHAKE256."""
    want = 272
    while True:
        buf = hashlib.shake_256(seed66).digest(want)
        out = []
        if eta == 2:
            for byte in buf:
                z0 = byte & 15
                z1 = byte >> 4
                if z0 < 15:
                    out.append((2 - z0 % 5) % Q)
                if z1 < 15:
                    out.append((2 - z1 % 5) % Q)
        else:
            for byte in buf:
                z0 = byte & 15
                z1 = byte >> 4
                if z0 < 9:
                    out.append((4 - z0) % Q)
                if z1 < 9:
                    out.append((4 - z1) % Q)
        if len(out) >= N:
            return out[:N]
        want += 136


def _as_bytes(name, value):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise NcError("%s must be bytes" % name)
    return bytes(value)


def _need_bytes(name, value, length):
    value = _as_bytes(name, value)
    if len(value) != length:
        raise NcError("%s must be %d bytes, got %d" % (name, length, len(value)))
    return value


class MLDSA:
    """One ML-DSA parameter set."""

    def __init__(self, name, k, l, eta, tau, lam, gamma1_bits, gamma2, omega):
        self.name = name
        self.k = k
        self.l = l
        self.eta = eta
        self.tau = tau
        self.ctilde_bytes = lam // 4
        self.gamma1 = 1 << gamma1_bits
        self.gamma2 = gamma2
        self.omega = omega
        self.beta = tau * eta
        self._eta_bits = 3 if eta == 2 else 4
        self._z_bits = gamma1_bits + 1
        self._w1_bits = ((Q - 1) // (2 * gamma2) - 1).bit_length()
        self.PUBLICKEYBYTES = 32 + 320 * k
        self.SECRETKEYBYTES = 128 + 32 * (self._eta_bits * (k + l) + D * k)
        self.BYTES = self.ctilde_bytes + 32 * self._z_bits * l + omega + k
        self.SEEDBYTES = SEEDBYTES
        self.RNDBYTES = RNDBYTES
        self.CTX_MAXBYTES = CTX_MAXBYTES

    def __repr__(self):
        return "<%s>" % self.name

    # ---- helpers ----

    def _expand_a(self, rho):
        """Algorithm 32: A_hat[r][s] = RejNTTPoly(rho || s || r)."""
        return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(self.l)]
                for r in range(self.k)]

    def _decompose(self, r):
        """Algorithm 36 for r in [0, q): returns (r1, r0) with r0 centered."""
        g2 = 2 * self.gamma2
        r0 = r % g2
        if r0 > self.gamma2:
            r0 -= g2
        if r - r0 == Q - 1:
            return 0, r0 - 1
        return (r - r0) // g2, r0

    def _high_bits(self, p):
        dec = self._decompose
        return [dec(x)[0] for x in p]

    def _sample_in_ball(self, ctilde):
        """Algorithm 29: polynomial with tau coefficients +-1 and the rest 0."""
        tau = self.tau
        want = 8 + 2 * tau + 64
        while True:
            buf = hashlib.shake_256(ctilde).digest(want)
            signs = int.from_bytes(buf[:8], "little")
            c = [0] * N
            pos = 8
            ok = True
            for i in range(N - tau, N):
                while True:
                    if pos >= want:
                        ok = False
                        break
                    j = buf[pos]
                    pos += 1
                    if j <= i:
                        break
                if not ok:
                    break
                c[i] = c[j]
                c[j] = Q - 1 if (signs >> (i + tau - N)) & 1 else 1
            if ok:
                return c
            want += 136

    def _hint_pack(self, h):
        """Algorithm 20 (HintBitPack)."""
        y = bytearray(self.omega + self.k)
        index = 0
        for i, p in enumerate(h):
            for j, bit in enumerate(p):
                if bit:
                    y[index] = j
                    index += 1
            y[self.omega + i] = index
        return bytes(y)

    def _hint_unpack(self, y):
        """Algorithm 21 (HintBitUnpack): the hint vector, or None if malformed."""
        omega = self.omega
        h = []
        index = 0
        for i in range(self.k):
            end = y[omega + i]
            if end < index or end > omega:
                return None
            p = [0] * N
            first = index
            while index < end:
                if index > first and y[index - 1] >= y[index]:
                    return None
                p[y[index]] = 1
                index += 1
            h.append(p)
        if any(y[index:omega]):
            return None
        return h

    def _use_hint(self, h, p):
        """Algorithm 40 applied to a whole polynomial."""
        m = (Q - 1) // (2 * self.gamma2)
        out = []
        dec = self._decompose
        for bit, x in zip(h, p):
            r1, r0 = dec(x)
            if bit:
                r1 = (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
            out.append(r1)
        return out

    # ---- ML-DSA.KeyGen ----

    def keypair_internal(self, xi):
        """ML-DSA.KeyGen_internal (Algorithm 6): returns (pk, sk) for the 32-byte seed xi."""
        xi = _need_bytes("xi", xi, SEEDBYTES)
        k, l, eta = self.k, self.l, self.eta
        seed = hashlib.shake_256(xi + bytes([k, l])).digest(128)
        rho, rho_p, key = seed[:32], seed[32:96], seed[96:]
        a = self._expand_a(rho)
        s1 = [_rej_bounded_poly(rho_p + bytes([r, 0]), eta) for r in range(l)]
        s2 = [_rej_bounded_poly(rho_p + bytes([r + l, 0]), eta) for r in range(k)]
        s1_hat = [_ntt(p) for p in s1]
        t = [_add(_intt(_dot(a[r], s1_hat)), s2[r]) for r in range(k)]
        # Power2Round (Algorithm 35)
        t1 = [[(x + (1 << (D - 1)) - 1) >> D for x in p] for p in t]
        t0 = [[(x - (y << D)) % Q for x, y in zip(p, p1)] for p, p1 in zip(t, t1)]
        pk = rho + b"".join(_pack(p, 10) for p in t1)
        tr = hashlib.shake_256(pk).digest(64)
        sk = (rho + key + tr
              + b"".join(_bit_pack(p, eta, self._eta_bits) for p in s1)
              + b"".join(_bit_pack(p, eta, self._eta_bits) for p in s2)
              + b"".join(_bit_pack(p, 1 << (D - 1), D) for p in t0))
        return pk, sk

    def keypair(self):
        """ML-DSA.KeyGen (Algorithm 1): returns (pk, sk)."""
        return self.keypair_internal(randombytes(SEEDBYTES))

    # ---- ML-DSA.Sign ----

    def _signing_key(self, sk):
        """The secret key of a signing call: right type and length, s1 and s2 in range.

        skEncode stores a coefficient c of s1 and s2 as eta - c in 3 or 4 bits, so a stored
        value above 2*eta is a coefficient below -eta; the encoding has room for such
        values. The rejection sampling of ML-DSA.Sign hides the secret key only if these
        coefficients are in [-eta, eta], so a signature made with a key outside that range
        can leak secret information. Every signing function therefore refuses such a key
        with ``NcError``, before it asks for random bytes, as the C library does. This is
        the range check alone; the full consistency check of an imported key is
        ``pk_from_sk``.
        """
        sk = _need_bytes("sk", sk, self.SECRETKEYBYTES)
        bits = self._eta_bits
        eb = 32 * bits                      # bytes of one packed polynomial of s1 or s2
        for i in range(self.l + self.k):
            if max(_unpack(sk[128 + eb * i:128 + eb * (i + 1)], bits)) > 2 * self.eta:
                raise NcError("%s: invalid secret key (s1 or s2 out of range)" % self.name)
        return sk

    def sign_internal(self, mprime, rnd, sk):
        """ML-DSA.Sign_internal (Algorithm 7) on the already formatted message M'.

        rnd is 32 bytes (all zero = the deterministic variant). Bypasses domain separation:
        for known-answer testing only.
        """
        mprime = _as_bytes("mprime", mprime)
        rnd = _need_bytes("rnd", rnd, RNDBYTES)
        sk = self._signing_key(sk)
        # Algorithm 7 line 6: mu = H(tr || M', 64)
        return self._sign_mu(hashlib.shake_256(sk[64:128] + mprime).digest(64), rnd, sk)

    def _sign_mu(self, mu, rnd, sk):
        """Algorithm 7 from line 7 on: sign the 64-byte message representative mu."""
        k, l, eta = self.k, self.l, self.eta
        gamma1, gamma2, beta = self.gamma1, self.gamma2, self.beta
        eb = 32 * self._eta_bits
        rho, key = sk[:32], sk[32:64]
        off = 128
        s1 = [_bit_unpack(sk[off + eb * i:off + eb * (i + 1)], eta, self._eta_bits)
              for i in range(l)]
        off += eb * l
        s2 = [_bit_unpack(sk[off + eb * i:off + eb * (i + 1)], eta, self._eta_bits)
              for i in range(k)]
        off += eb * k
        t0 = [_bit_unpack(sk[off + 416 * i:off + 416 * (i + 1)], 1 << (D - 1), D)
              for i in range(k)]
        s1_hat = [_ntt(p) for p in s1]
        s2_hat = [_ntt(p) for p in s2]
        t0_hat = [_ntt(p) for p in t0]
        a = self._expand_a(rho)
        rho_pp = hashlib.shake_256(key + rnd + mu).digest(64)
        zb = self._z_bits
        kappa = 0
        while True:
            if kappa + l > 0x10000:
                # The 16-bit counter of ExpandMask is exhausted. For a valid key the
                # probability is negligible (FIPS 204 Appendix C); a malformed secret key
                # can make every attempt fail, and must end in an error, not in a loop.
                raise NcError("%s: signing attempts exhausted" % self.name)
            # ExpandMask (Algorithm 34)
            y = [_bit_unpack(
                hashlib.shake_256(rho_pp + (kappa + r).to_bytes(2, "little")).digest(32 * zb),
                gamma1, zb) for r in range(l)]
            kappa += l
            y_hat = [_ntt(p) for p in y]
            w = [_intt(_dot(a[r], y_hat)) for r in range(k)]
            w1 = [self._high_bits(p) for p in w]
            ctilde = hashlib.shake_256(
                mu + b"".join(_pack(p, self._w1_bits) for p in w1)).digest(self.ctilde_bytes)
            c_hat = _ntt(self._sample_in_ball(ctilde))
            z = [_add(y[i], _intt(_mul(c_hat, s1_hat[i]))) for i in range(l)]
            if _inf_norm(z) >= gamma1 - beta:
                continue
            # r = w - c*s2; r0 = LowBits(r)
            r = [_sub(w[i], _intt(_mul(c_hat, s2_hat[i]))) for i in range(k)]
            dec = self._decompose
            if any(abs(dec(x)[1]) >= gamma2 - beta for p in r for x in p):
                continue
            ct0 = [_intt(_mul(c_hat, t0_hat[i])) for i in range(k)]
            if _inf_norm(ct0) >= gamma2:
                continue
            # MakeHint(-ct0, w - cs2 + ct0): the high bits change when ct0 is added
            h = []
            count = 0
            for i in range(k):
                hp = [int(dec((x + e) % Q)[0] != dec(x)[0]) for x, e in zip(r[i], ct0[i])]
                count += sum(hp)
                h.append(hp)
            if count > self.omega:
                continue
            return (ctilde
                    + b"".join(_bit_pack(p, gamma1, zb) for p in z)
                    + self._hint_pack(h))

    def _format(self, msg, ctx):
        msg = _as_bytes("msg", msg)
        ctx = _as_bytes("ctx", ctx)
        if len(ctx) > CTX_MAXBYTES:
            raise NcError("%s: context string longer than 255 bytes" % self.name)
        return bytes([0, len(ctx)]) + ctx + msg

    def sign_ctx(self, msg, ctx, sk):
        """ML-DSA.Sign (Algorithm 2), hedged, with a context string of 0..255 bytes."""
        mprime = self._format(msg, ctx)
        sk = self._signing_key(sk)
        return self.sign_internal(mprime, randombytes(RNDBYTES), sk)

    def sign_ctx_deterministic(self, msg, ctx, sk):
        """ML-DSA.Sign, deterministic variant (rnd = 0^32, FIPS 204 Algorithm 2 line 7)."""
        mprime = self._format(msg, ctx)
        sk = self._signing_key(sk)
        return self.sign_internal(mprime, bytes(RNDBYTES), sk)

    def sign(self, msg, sk):
        """ML-DSA.Sign with the empty context string (hedged)."""
        return self.sign_ctx(msg, b"", sk)

    # ---- HashML-DSA (pre-hash), FIPS 204 Algorithms 4 and 5 ----

    def _format_prehash(self, ph, ctx, hashalg):
        """M' = 0x01 || |ctx| || ctx || OID(PH) || PH(M) for a caller-computed digest."""
        ph = _as_bytes("ph", ph)
        ctx = _as_bytes("ctx", ctx)
        if len(ctx) > CTX_MAXBYTES:
            raise NcError("%s: context string longer than 255 bytes" % self.name)
        if isinstance(hashalg, str):
            hashalg = _PREHASH_BY_NAME.get(hashalg)
        if isinstance(hashalg, bool) or hashalg not in _PREHASH:
            raise NcError("%s: unknown pre-hash function" % self.name)
        name, oid_last, length = _PREHASH[hashalg]
        if len(ph) != length:
            raise NcError("%s: a %s digest is %d bytes, got %d" % (self.name, name, length, len(ph)))
        return bytes([1, len(ctx)]) + ctx + _OID_PREFIX + bytes([oid_last]) + ph

    def hash_sign_digest(self, ph, ctx, hashalg, sk):
        """HashML-DSA.Sign (Algorithm 4), hedged, on the digest ph = PH(M).

        hashalg: a ``Prehash`` member (or its ACVP name); len(ph) must be its output length.
        """
        mprime = self._format_prehash(ph, ctx, hashalg)
        sk = self._signing_key(sk)
        return self.sign_internal(mprime, randombytes(RNDBYTES), sk)

    def hash_sign_digest_deterministic(self, ph, ctx, hashalg, sk):
        """HashML-DSA.Sign, deterministic variant (rnd = 0^32)."""
        mprime = self._format_prehash(ph, ctx, hashalg)
        sk = self._signing_key(sk)
        return self.sign_internal(mprime, bytes(RNDBYTES), sk)

    def hash_verify_digest(self, sig, ph, ctx, hashalg, pk):
        """HashML-DSA.Verify (Algorithm 5) on the digest ph: True if the signature is valid."""
        return self.verify_internal(sig, self._format_prehash(ph, ctx, hashalg), pk)

    # ---- external mu (FIPS 204 Algorithm 7 line 6 done by the caller) ----

    def compute_mu(self, msg, ctx, pk):
        """mu = H(H(pk, 64) || 0x00 || |ctx| || ctx || M, 64) for pure ML-DSA."""
        mprime = self._format(msg, ctx)
        pk = _need_bytes("pk", pk, self.PUBLICKEYBYTES)
        return hashlib.shake_256(hashlib.shake_256(pk).digest(64) + mprime).digest(MUBYTES)

    def sign_extmu(self, mu, sk):
        """ML-DSA.Sign_internal on a caller-computed mu (hedged)."""
        mu = _need_bytes("mu", mu, MUBYTES)
        sk = self._signing_key(sk)
        return self._sign_mu(mu, randombytes(RNDBYTES), sk)

    def sign_extmu_deterministic(self, mu, sk):
        """ML-DSA.Sign_internal on a caller-computed mu, deterministic variant (rnd = 0^32)."""
        mu = _need_bytes("mu", mu, MUBYTES)
        sk = self._signing_key(sk)
        return self._sign_mu(mu, bytes(RNDBYTES), sk)

    def verify_extmu(self, sig, mu, pk):
        """ML-DSA.Verify_internal on a caller-computed mu: True if the signature is valid."""
        mu = _need_bytes("mu", mu, MUBYTES)
        return self._verify_mu(sig, mu, pk)

    # ---- secret-key validation ----

    def pk_from_sk(self, sk):
        """Validate a secret key and return its public key.

        Checks that s1 and s2 are in [-eta, eta], recomputes t = A*s1 + s2 and compares the
        stored t0 and tr = H(pk, 64). Raises ``NcError`` if sk is not a consistent ML-DSA
        secret key (the counterpart of ``nc_mldsa_<ps>_pk_from_sk``).
        """
        sk = _need_bytes("sk", sk, self.SECRETKEYBYTES)
        k, l, eta = self.k, self.l, self.eta
        bits = self._eta_bits
        eb = 32 * bits
        rho, tr = sk[:32], sk[64:128]
        off = 128
        raw1 = [_unpack(sk[off + eb * i:off + eb * (i + 1)], bits) for i in range(l)]
        off += eb * l
        raw2 = [_unpack(sk[off + eb * i:off + eb * (i + 1)], bits) for i in range(k)]
        off += eb * k
        ok = all(z <= 2 * eta for p in raw1 for z in p) and all(z <= 2 * eta for p in raw2 for z in p)
        s1_hat = [_ntt([(eta - z) % Q for z in p]) for p in raw1]
        s2 = [[(eta - z) % Q for z in p] for p in raw2]
        a = self._expand_a(rho)
        t = [_add(_intt(_dot(a[r], s1_hat)), s2[r]) for r in range(k)]
        t1 = [[(x + (1 << (D - 1)) - 1) >> D for x in p] for p in t]
        t0 = [[(x - (y << D)) % Q for x, y in zip(p, p1)] for p, p1 in zip(t, t1)]
        pk = rho + b"".join(_pack([x & 0x3FF for x in p], 10) for p in t1)
        t0_packed = b"".join(_bit_pack(p, 1 << (D - 1), D) for p in t0)
        ok = ok and ct_eq(t0_packed, sk[off:])
        ok = ok and ct_eq(hashlib.shake_256(pk).digest(64), tr)
        if not ok:
            raise NcError("%s: invalid secret key" % self.name)
        return pk

    # ---- ML-DSA.Verify ----

    def verify_internal(self, sig, mprime, pk):
        """ML-DSA.Verify_internal (Algorithm 8) on the already formatted message M'."""
        mprime = _as_bytes("mprime", mprime)
        pk = _need_bytes("pk", pk, self.PUBLICKEYBYTES)
        # Algorithm 8 lines 6 and 7: tr = H(pk, 64), mu = H(tr || M', 64)
        mu = hashlib.shake_256(hashlib.shake_256(pk).digest(64) + mprime).digest(64)
        return self._verify_mu(sig, mu, pk)

    def _verify_mu(self, sig, mu, pk):
        """Algorithm 8 for a given message representative mu."""
        sig = _as_bytes("sig", sig)
        pk = _need_bytes("pk", pk, self.PUBLICKEYBYTES)
        if len(sig) != self.BYTES:
            return False
        k, l = self.k, self.l
        gamma1, zb, cb = self.gamma1, self._z_bits, self.ctilde_bytes
        rho = pk[:32]
        t1 = [_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(k)]
        ctilde = sig[:cb]
        zlen = 32 * zb
        z = [_bit_unpack(sig[cb + zlen * i:cb + zlen * (i + 1)], gamma1, zb) for i in range(l)]
        h = self._hint_unpack(sig[cb + zlen * l:])
        if h is None:
            return False
        if _inf_norm(z) >= gamma1 - self.beta:
            return False
        a = self._expand_a(rho)
        c_hat = _ntt(self._sample_in_ball(ctilde))
        z_hat = [_ntt(p) for p in z]
        w1 = []
        for i in range(k):
            t1_hat = _ntt([x << D for x in t1[i]])
            w_approx = _intt(_sub(_dot(a[i], z_hat), _mul(c_hat, t1_hat)))
            w1.append(self._use_hint(h[i], w_approx))
        ctilde2 = hashlib.shake_256(
            mu + b"".join(_pack(p, self._w1_bits) for p in w1)).digest(cb)
        return ct_eq(ctilde, ctilde2)

    def verify_ctx(self, sig, msg, ctx, pk):
        """ML-DSA.Verify (Algorithm 3) with a context string: True if the signature is valid."""
        return self.verify_internal(sig, self._format(msg, ctx), pk)

    def verify(self, sig, msg, pk):
        """ML-DSA.Verify with the empty context string."""
        return self.verify_ctx(sig, msg, b"", pk)


mldsa_44 = MLDSA("ML-DSA-44", 4, 4, 2, 39, 128, 17, (Q - 1) // 88, 80)
mldsa_65 = MLDSA("ML-DSA-65", 6, 5, 4, 49, 192, 19, (Q - 1) // 32, 55)
mldsa_87 = MLDSA("ML-DSA-87", 8, 7, 2, 60, 256, 19, (Q - 1) // 32, 75)
