"""HQC KEM and the underlying HQC-PKE (``hqc-kem.c``, ``hqc.c``, ``vector.c``,
``parsing.c``, ``symmetric.c`` of the reference implementation v5.1.1).

A vector of GF(2)^n is a Python integer (bit i = coordinate i = coefficient of X^i), which
is also the little-endian byte string the C code stores. Every multiplication in
GF(2)[X] / (X^n - 1) has one sparse factor (a secret of small fixed weight), so the product
is the XOR of shifted copies of the dense factor, one per support position.
"""

import hashlib

from ..common import NcError, randombytes
from .codes import ReedMuller, ReedSolomon

_SEED_BYTES = 32
_SALT_BYTES = 16
_SS_BYTES = 32

# domain separators (symmetric.h)
_G_DOMAIN = b"\x00"
_H_DOMAIN = b"\x01"
_I_DOMAIN = b"\x02"
_J_DOMAIN = b"\x03"


class _Xof:
    """SHAKE256 as a byte stream (``xof_init`` + repeated ``xof_get_bytes``).

    hashlib cannot squeeze incrementally, so the output is recomputed with a larger
    length whenever more bytes are needed than were generated so far.
    """

    __slots__ = ("_h", "_buf", "_pos")

    def __init__(self, data: bytes):
        self._h = hashlib.shake_256(data)
        self._buf = b""
        self._pos = 0

    def read(self, n: int) -> bytes:
        end = self._pos + n
        if end > len(self._buf):
            self._buf = self._h.digest(max(end, 2 * len(self._buf), 1024))
        out = self._buf[self._pos : end]
        self._pos = end
        return out


class Hqc:
    """One HQC parameter set. Use the ready-made instances ``hqc_1``, ``hqc_3``, ``hqc_5``."""

    def __init__(self, name, n, n1, n2, omega, omega_e, omega_r, k, t):
        self.name = name
        self.n = n
        self.n1 = n1
        self.n2 = n2
        self.n1n2 = n1 * n2
        self.omega = omega
        self.omega_e = omega_e
        self.omega_r = omega_r
        self.k = k                                  # message bytes (PARAM_K)
        self.t = t
        self._n_bytes = (n + 7) // 8                # VEC_N_SIZE_BYTES
        self._n1n2_bytes = (self.n1n2 + 7) // 8     # VEC_N1N2_SIZE_BYTES
        self._n_mask = (1 << n) - 1
        self._n1n2_mask = (1 << self.n1n2) - 1
        self._threshold = ((1 << 24) // n) * n      # UTILS_REJECTION_THRESHOLD
        self._rs = ReedSolomon(n1, k, t)
        self._rm = ReedMuller(n2)

        self.PUBLICKEYBYTES = _SEED_BYTES + self._n_bytes
        self.SECRETKEYBYTES = _SEED_BYTES
        self.CIPHERTEXTBYTES = self._n_bytes + self._n1n2_bytes + _SALT_BYTES
        self.BYTES = _SS_BYTES

    def __repr__(self):
        return "<%s>" % self.name

    # ---------------------------------------------------------------- sampling
    def _support1(self, xof, weight):
        """Rejection sampling of ``weight`` distinct positions (keys x, y): 3 bytes per draw."""
        n = self.n
        threshold = self._threshold
        support = []
        seen = set()
        while len(support) < weight:
            # draws are consumed one by one from the stream; reading ahead is equivalent
            # because the stream is continued by the next sampler
            chunk = xof.read(3)
            cand = chunk[0] | (chunk[1] << 8) | (chunk[2] << 16)
            if cand >= threshold:
                continue
            cand %= n
            if cand in seen:
                continue
            seen.add(cand)
            support.append(cand)
        return support

    def _support2(self, xof, weight):
        """Fixed-length sampling of ``weight`` distinct positions (r1, r2, e)."""
        n = self.n
        raw = xof.read(4 * weight)
        support = [
            i + ((int.from_bytes(raw[4 * i : 4 * i + 4], "little") * (n - i)) >> 32)
            for i in range(weight)
        ]
        later = {support[weight - 1]} if weight else set()
        for i in range(weight - 2, -1, -1):
            if support[i] in later:
                support[i] = i
            later.add(support[i])
        return support

    @staticmethod
    def _to_vector(support):
        v = 0
        for p in support:
            v |= 1 << p
        return v

    def _mul(self, support, dense):
        """(sparse * dense) mod X^n - 1, with the reduction of the C code: fold the bits
        from position n upwards once, then keep n bits."""
        p = 0
        for s in support:
            p ^= dense << s
        return (p ^ (p >> self.n)) & self._n_mask

    # --------------------------------------------------------------------- PKE
    def _pke_keygen(self, seed_pke):
        """Returns (ek_pke, seed_dk, y_support)."""
        keypair_seed = hashlib.sha3_512(seed_pke + _I_DOMAIN).digest()
        seed_dk = keypair_seed[:_SEED_BYTES]
        seed_ek = keypair_seed[_SEED_BYTES:]
        dk_xof = _Xof(seed_dk)
        y = self._support1(dk_xof, self.omega)
        x = self._support1(dk_xof, self.omega)
        h = int.from_bytes(_Xof(seed_ek).read(self._n_bytes), "little") & self._n_mask
        s = self._mul(y, h) ^ self._to_vector(x)
        return seed_ek + s.to_bytes(self._n_bytes, "little"), seed_dk, y

    def _pke_encrypt(self, ek_pke, m, theta):
        """Returns (u, v) as integers."""
        xof = _Xof(theta)
        h = int.from_bytes(_Xof(ek_pke[:_SEED_BYTES]).read(self._n_bytes), "little") & self._n_mask
        s = int.from_bytes(ek_pke[_SEED_BYTES:], "little")
        r2 = self._support2(xof, self.omega_r)
        e = self._to_vector(self._support2(xof, self.omega_e))
        r1 = self._to_vector(self._support2(xof, self.omega_r))
        u = self._mul(r2, h) ^ r1
        code = int.from_bytes(self._rm.encode(self._rs.encode(m)), "little")
        v = code ^ ((self._mul(r2, s) ^ e) & self._n1n2_mask)
        return u, v

    def _pke_decrypt(self, y, u, v):
        tmp = v ^ (self._mul(y, u) & self._n1n2_mask)
        word = tmp.to_bytes(self._n1n2_bytes, "little")
        return self._rs.decode(self._rm.decode(word, self.n1))

    # --------------------------------------------------------------------- KEM
    def _check(self, x, length, what):
        if not isinstance(x, (bytes, bytearray, memoryview)):
            raise NcError("%s: %s must be bytes" % (self.name, what))
        x = bytes(x)
        if len(x) != length:
            raise NcError("%s: %s must be %d bytes" % (self.name, what, length))
        return x

    def _keygen_internal(self, seed_kem):
        seed_pke = _Xof(seed_kem + bytes([self.k])).read(_SEED_BYTES)
        ek_pke, _, _ = self._pke_keygen(seed_pke)
        return ek_pke, seed_kem

    def keypair(self):
        """Generate a key pair; returns ``(pk, sk)``. The secret key is the 32-byte seed."""
        return self._keygen_internal(randombytes(_SEED_BYTES))

    def _encaps_internal(self, pk, m, salt):
        hash_ek = hashlib.sha3_256(pk + _H_DOMAIN).digest()
        k_theta = hashlib.sha3_512(hash_ek + m + salt + _G_DOMAIN).digest()
        u, v = self._pke_encrypt(pk, m, k_theta[_SS_BYTES:])
        ct = u.to_bytes(self._n_bytes, "little") + v.to_bytes(self._n1n2_bytes, "little") + salt
        return ct, k_theta[:_SS_BYTES]

    def encaps(self, pk: bytes):
        """Encapsulate to ``pk``; returns ``(ct, ss)``."""
        pk = self._check(pk, self.PUBLICKEYBYTES, "the public key")
        m = randombytes(self.k)
        salt = randombytes(_SALT_BYTES)
        return self._encaps_internal(pk, m, salt)

    def decaps(self, ct: bytes, sk: bytes) -> bytes:
        """Decapsulate ``ct`` with ``sk``; returns the shared secret. An invalid ciphertext
        gives a pseudorandom secret derived from the key and the ciphertext (implicit
        rejection)."""
        ct = self._check(ct, self.CIPHERTEXTBYTES, "the ciphertext")
        sk = self._check(sk, self.SECRETKEYBYTES, "the secret key")
        nb = self._n_bytes
        # re-derive seed_pke and sigma from the master seed, then the PKE key pair
        xof = _Xof(sk + bytes([self.k]))
        seed_pke = xof.read(_SEED_BYTES)
        sigma = xof.read(self.k)
        ek_pke, _, y = self._pke_keygen(seed_pke)

        u_bytes = ct[:nb]
        v_bytes = ct[nb : nb + self._n1n2_bytes]
        salt = ct[nb + self._n1n2_bytes :]
        u = int.from_bytes(u_bytes, "little")
        v = int.from_bytes(v_bytes, "little")

        m_prime = self._pke_decrypt(y, u, v)
        hash_ek = hashlib.sha3_256(ek_pke + _H_DOMAIN).digest()
        k_theta = hashlib.sha3_512(hash_ek + m_prime + salt + _G_DOMAIN).digest()
        u2, v2 = self._pke_encrypt(ek_pke, m_prime, k_theta[_SS_BYTES:])
        k_bar = hashlib.sha3_256(hash_ek + sigma + u_bytes + v_bytes + salt + _J_DOMAIN).digest()
        # the C code compares the stored bytes of u and v (the salt is copied, so equal)
        if u == u2 and v == v2:
            return k_theta[:_SS_BYTES]
        return k_bar


hqc_1 = Hqc("HQC-1", n=17669, n1=46, n2=384, omega=67, omega_e=76, omega_r=76, k=16, t=15)
hqc_3 = Hqc("HQC-3", n=35851, n1=56, n2=640, omega=101, omega_e=114, omega_r=114, k=24, t=16)
hqc_5 = Hqc("HQC-5", n=57637, n1=90, n2=640, omega=132, omega_e=150, omega_r=150, k=32, t=29)
