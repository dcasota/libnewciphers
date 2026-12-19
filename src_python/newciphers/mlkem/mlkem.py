"""ML-KEM (FIPS 203): K-PKE and the KEM built on it.

Polynomials are lists of 256 integers in [0, q). Byte encodings are done through Python
big integers (little-endian bit packing, FIPS 203 Algorithms 5 and 6).
"""

import hashlib

from ..common import NcError, ct_eq, randombytes

Q = 3329
N = 256
KEYPAIR_SEEDBYTES = 64  # d || z
ENCAPS_SEEDBYTES = 32   # m


def _bitrev7(x):
    return int(format(x, "07b")[::-1], 2)


# zeta = 17 is a primitive 256th root of unity modulo q
_ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
_GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]
_INV128 = pow(128, -1, Q)  # 3303


def _ntt(f):
    """FIPS 203 Algorithm 9 (returns a new list)."""
    f = list(f)
    k = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = _ZETAS[k]
            k += 1
            mid = start + length
            lo = f[start:mid]
            t = [zeta * x % Q for x in f[mid:mid + length]]
            f[start:mid] = [(a + b) % Q for a, b in zip(lo, t)]
            f[mid:mid + length] = [(a - b) % Q for a, b in zip(lo, t)]
        length >>= 1
    return f


def _intt(f):
    """FIPS 203 Algorithm 10 (returns a new list)."""
    f = list(f)
    k = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = _ZETAS[k]
            k -= 1
            mid = start + length
            lo = f[start:mid]
            hi = f[mid:mid + length]
            f[start:mid] = [(a + b) % Q for a, b in zip(lo, hi)]
            f[mid:mid + length] = [zeta * (b - a) % Q for a, b in zip(lo, hi)]
        length <<= 1
    return [x * _INV128 % Q for x in f]


def _basemul_acc(acc, a, b):
    """acc += a * b in the NTT domain (FIPS 203 Algorithms 11 and 12), unreduced."""
    for i in range(128):
        a0 = a[2 * i]
        a1 = a[2 * i + 1]
        b0 = b[2 * i]
        b1 = b[2 * i + 1]
        acc[2 * i] += a0 * b0 + a1 * b1 % Q * _GAMMAS[i]
        acc[2 * i + 1] += a0 * b1 + a1 * b0


def _dot(avec, bvec):
    """Inner product of two vectors of NTT-domain polynomials."""
    acc = [0] * N
    for a, b in zip(avec, bvec):
        _basemul_acc(acc, a, b)
    return [x % Q for x in acc]


def _byte_encode(f, d):
    """FIPS 203 Algorithm 5: 256 d-bit integers -> 32*d bytes."""
    v = 0
    for x in reversed(f):
        v = (v << d) | x
    return v.to_bytes(32 * d, "little")


def _byte_decode(b, d):
    """FIPS 203 Algorithm 6 without the reduction modulo q (callers handle d = 12)."""
    v = int.from_bytes(b, "little")
    mask = (1 << d) - 1
    return [(v >> (d * i)) & mask for i in range(N)]


def _compress(f, d):
    mask = (1 << d) - 1
    return [(((x << d) + 1664) // Q) & mask for x in f]


def _decompress(f, d):
    half = 1 << (d - 1)
    return [(y * Q + half) >> d for y in f]


def _sample_ntt(seed34):
    """FIPS 203 Algorithm 7: uniform polynomial in the NTT domain from SHAKE128."""
    want = 840
    while True:
        buf = hashlib.shake_128(seed34).digest(want)
        out = []
        for i in range(0, want - 2, 3):
            b1 = buf[i + 1]
            d1 = buf[i] | ((b1 & 15) << 8)
            d2 = (b1 >> 4) | (buf[i + 2] << 4)
            if d1 < Q:
                out.append(d1)
            if d2 < Q:
                out.append(d2)
        if len(out) >= N:
            return out[:N]
        want += 504


def _sample_cbd(buf, eta):
    """FIPS 203 Algorithm 8: centered binomial distribution from 64*eta bytes."""
    v = int.from_bytes(buf, "little")
    mask = (1 << eta) - 1
    out = []
    for _ in range(N):
        x = (v & mask).bit_count()
        y = ((v >> eta) & mask).bit_count()
        out.append((x - y) % Q)
        v >>= 2 * eta
    return out


def _prf(sigma, nonce, eta):
    return hashlib.shake_256(sigma + bytes([nonce])).digest(64 * eta)


def _need_bytes(name, value, length):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise NcError("%s must be bytes" % name)
    value = bytes(value)
    if len(value) != length:
        raise NcError("%s must be %d bytes, got %d" % (name, length, len(value)))
    return value


class MLKEM:
    """One ML-KEM parameter set."""

    def __init__(self, name, k, eta1, eta2, du, dv):
        self.name = name
        self.k = k
        self.eta1 = eta1
        self.eta2 = eta2
        self.du = du
        self.dv = dv
        self.PUBLICKEYBYTES = 384 * k + 32
        self.SECRETKEYBYTES = 768 * k + 96
        self.CIPHERTEXTBYTES = 32 * (du * k + dv)
        self.BYTES = 32
        self.KEYPAIR_SEEDBYTES = KEYPAIR_SEEDBYTES
        self.ENCAPS_SEEDBYTES = ENCAPS_SEEDBYTES

    def __repr__(self):
        return "<%s>" % self.name

    # ---- K-PKE (FIPS 203 section 5) ----

    def _gen_matrix(self, rho, transposed):
        """A_hat (or its transpose): a[i][j] = SampleNTT(rho || j || i)."""
        k = self.k
        if transposed:
            return [[_sample_ntt(rho + bytes([i, j])) for j in range(k)] for i in range(k)]
        return [[_sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]

    def _pke_keygen(self, d):
        k = self.k
        g = hashlib.sha3_512(d + bytes([k])).digest()
        rho, sigma = g[:32], g[32:]
        a = self._gen_matrix(rho, False)
        s = [_ntt(_sample_cbd(_prf(sigma, i, self.eta1), self.eta1)) for i in range(k)]
        e = [_ntt(_sample_cbd(_prf(sigma, k + i, self.eta1), self.eta1)) for i in range(k)]
        t = [[(x + y) % Q for x, y in zip(_dot(a[i], s), e[i])] for i in range(k)]
        ek = b"".join(_byte_encode(p, 12) for p in t) + rho
        dk = b"".join(_byte_encode(p, 12) for p in s)
        return ek, dk

    def _pke_encrypt(self, ek, m, r):
        k = self.k
        t = [_byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(k)]
        rho = ek[384 * k:]
        at = self._gen_matrix(rho, True)
        y = [_ntt(_sample_cbd(_prf(r, i, self.eta1), self.eta1)) for i in range(k)]
        e1 = [_sample_cbd(_prf(r, k + i, self.eta2), self.eta2) for i in range(k)]
        e2 = _sample_cbd(_prf(r, 2 * k, self.eta2), self.eta2)
        u = [[(x + z) % Q for x, z in zip(_intt(_dot(at[i], y)), e1[i])] for i in range(k)]
        mu = _decompress(_byte_decode(m, 1), 1)
        v = [(x + z + w) % Q for x, z, w in zip(_intt(_dot(t, y)), e2, mu)]
        c1 = b"".join(_byte_encode(_compress(p, self.du), self.du) for p in u)
        c2 = _byte_encode(_compress(v, self.dv), self.dv)
        return c1 + c2

    def _pke_decrypt(self, dk, c):
        k, du, dv = self.k, self.du, self.dv
        step = 32 * du
        u = [_decompress(_byte_decode(c[step * i:step * (i + 1)], du), du) for i in range(k)]
        v = _decompress(_byte_decode(c[step * k:], dv), dv)
        s = [[x % Q for x in _byte_decode(dk[384 * i:384 * (i + 1)], 12)] for i in range(k)]
        w = _intt(_dot(s, [_ntt(p) for p in u]))
        return _byte_encode(_compress([(a - b) % Q for a, b in zip(v, w)], 1), 1)

    # ---- input checks (FIPS 203 section 7.2 / 7.3) ----

    def check_pk(self, pk):
        """Modulus check: every 12-bit coefficient of the encapsulation key is below q."""
        pk = _need_bytes("pk", pk, self.PUBLICKEYBYTES)
        v = int.from_bytes(pk[:384 * self.k], "little")
        for _ in range(N * self.k):
            if (v & 0xFFF) >= Q:
                return False
            v >>= 12
        return True

    def check_sk(self, sk):
        """Hash check: H(ek) stored in the decapsulation key matches the embedded ek."""
        sk = _need_bytes("sk", sk, self.SECRETKEYBYTES)
        k = self.k
        ek = sk[384 * k:768 * k + 32]
        return ct_eq(hashlib.sha3_256(ek).digest(), sk[768 * k + 32:768 * k + 64])

    # ---- ML-KEM ----

    def keypair_derand(self, coins):
        """ML-KEM.KeyGen_internal(d, z) with coins = d || z (64 bytes).

        The key pair is a function of the seed, so the 64-byte seed can be stored instead of
        the decapsulation key and re-expanded here. It must come from a cryptographic RNG.
        """
        coins = _need_bytes("coins", coins, KEYPAIR_SEEDBYTES)
        d, z = coins[:32], coins[32:]
        ek, dk_pke = self._pke_keygen(d)
        return ek, dk_pke + ek + hashlib.sha3_256(ek).digest() + z

    def keypair(self):
        """ML-KEM.KeyGen: returns (pk, sk)."""
        return self.keypair_derand(randombytes(KEYPAIR_SEEDBYTES))

    def encaps_derand(self, pk, m):
        """ML-KEM.Encaps_internal(ek, m), including the modulus check.

        For known-answer tests and for callers with their own RNG: m must be 32 fresh,
        uniformly random, secret bytes for every call.
        """
        pk = _need_bytes("pk", pk, self.PUBLICKEYBYTES)
        m = _need_bytes("m", m, ENCAPS_SEEDBYTES)
        if not self.check_pk(pk):
            raise NcError("%s: invalid public key (modulus check failed)" % self.name)
        g = hashlib.sha3_512(m + hashlib.sha3_256(pk).digest()).digest()
        ss, r = g[:32], g[32:]
        return self._pke_encrypt(pk, m, r), ss

    def encaps(self, pk):
        """ML-KEM.Encaps: returns (ct, ss)."""
        pk = _need_bytes("pk", pk, self.PUBLICKEYBYTES)
        if not self.check_pk(pk):
            raise NcError("%s: invalid public key (modulus check failed)" % self.name)
        return self.encaps_derand(pk, randombytes(ENCAPS_SEEDBYTES))

    def decaps(self, ct, sk):
        """ML-KEM.Decaps: returns ss. A modified ciphertext yields J(z || ct), no error."""
        ct = _need_bytes("ct", ct, self.CIPHERTEXTBYTES)
        sk = _need_bytes("sk", sk, self.SECRETKEYBYTES)
        if not self.check_sk(sk):
            raise NcError("%s: invalid secret key (hash check failed)" % self.name)
        k = self.k
        dk_pke = sk[:384 * k]
        ek = sk[384 * k:768 * k + 32]
        h = sk[768 * k + 32:768 * k + 64]
        z = sk[768 * k + 64:]
        m = self._pke_decrypt(dk_pke, ct)
        g = hashlib.sha3_512(m + h).digest()
        ss, r = g[:32], g[32:]
        k_bar = hashlib.shake_256(z + ct).digest(32)
        if not ct_eq(ct, self._pke_encrypt(ek, m, r)):
            ss = k_bar
        return ss


mlkem_512 = MLKEM("ML-KEM-512", 2, 3, 2, 10, 4)
mlkem_768 = MLKEM("ML-KEM-768", 3, 2, 2, 10, 4)
mlkem_1024 = MLKEM("ML-KEM-1024", 4, 2, 2, 11, 5)
