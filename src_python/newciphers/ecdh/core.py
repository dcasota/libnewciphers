"""ECDH on NIST P-256, P-384 and P-521 with Python integers. NOT constant-time (see the README).

The structure follows ``src/ecdh/ecdh_curve.inc``: full public-key validation, a fixed 4-bit
window scalar multiplication over the complete addition formulas of Renes, Costello and Batina
(EUROCRYPT 2016, Algorithms 4 and 6 for a = -3), one field inversion at the end. Python integers
make every step data-dependent in time; the shape is kept only so that the three ports can be
compared step by step.
"""

from ..common import NcError, randombytes

# Number of candidates keypair() draws before it gives up (same bound as the C library). A
# candidate is rejected with probability < 2^-32 (P-256), < 2^-190 (P-384), < 2^-260 (P-521), so
# the bound is only ever reached with a broken random number generator.
KEYPAIR_MAX_TRIES = 64


class Curve:
    """One curve y^2 = x^3 - 3x + b over GF(p) with prime order n (cofactor 1)."""

    def __init__(self, name, bits, p, b, gx, gy, n):
        self.name = name
        self.bits = bits
        self.p = p
        self.b = b
        self.n = n
        self.gx = gx
        self.gy = gy
        #: bytes of a field element, of a private key and of a shared secret
        self.BYTES = (bits + 7) // 8
        self.SECRETKEYBYTES = self.BYTES
        #: SEC 1 uncompressed point: 0x04 || X || Y
        self.PUBLICKEYBYTES = 1 + 2 * self.BYTES
        # mask for the first byte of a key-generation candidate (P-521: 521 = 65 * 8 + 1)
        self._top_mask = 0xFF >> (8 * self.BYTES - bits)

    def __repr__(self):
        return "<newciphers.ecdh %s>" % self.name

    # ---- argument checks -------------------------------------------------------------------

    def _bytes(self, value, length, what):
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise NcError("ecdh %s: %s must be bytes" % (self.name, what))
        value = bytes(value)
        if len(value) != length:
            raise NcError("ecdh %s: %s must be %d bytes, got %d" % (self.name, what, length, len(value)))
        return value

    def _scalar(self, sk):
        d = int.from_bytes(self._bytes(sk, self.SECRETKEYBYTES, "private key"), "big")
        if not 1 <= d < self.n:
            raise NcError("ecdh %s: private key is not in [1, n-1]" % self.name)
        return d

    # ---- public-key validation (public data) -----------------------------------------------

    def _decode_public(self, pk):
        """Affine (x, y) of a fully validated public key, or None."""
        if not isinstance(pk, (bytes, bytearray, memoryview)):
            return None
        pk = bytes(pk)
        if len(pk) != self.PUBLICKEYBYTES or pk[0] != 0x04:
            return None  # wrong length, compressed / hybrid form, or the encoding of infinity
        x = int.from_bytes(pk[1:1 + self.BYTES], "big")
        y = int.from_bytes(pk[1 + self.BYTES:], "big")
        p = self.p
        if x >= p or y >= p:
            return None
        if (y * y - (x * x * x - 3 * x + self.b)) % p != 0:
            return None
        return x, y

    def validate_public(self, pk) -> bool:
        """Full public-key validation of SP 800-56A Rev. 3 Sec. 5.6.2.3.3.

        ``True`` only for 0x04 || X || Y of the right length with X, Y < p and (X, Y) on the
        curve. The point at infinity has no uncompressed encoding; the check n*Q = O of the
        standard holds for every point of the curve because the group order n is prime
        (cofactor 1) and is therefore not computed.
        """
        return self._decode_public(pk) is not None

    # ---- group law: complete formulas, homogeneous projective coordinates ------------------

    def _add(self, P, Q):
        """Renes-Costello-Batina 2016, Algorithm 4 (complete addition, a = -3)."""
        p, b = self.p, self.b
        X1, Y1, Z1 = P
        X2, Y2, Z2 = Q
        t0 = X1 * X2 % p
        t1 = Y1 * Y2 % p
        t2 = Z1 * Z2 % p
        t3 = (X1 + Y1) * (X2 + Y2) % p
        t4 = (t0 + t1) % p
        t3 = (t3 - t4) % p
        t4 = (Y1 + Z1) * (Y2 + Z2) % p
        X3 = (t1 + t2) % p
        t4 = (t4 - X3) % p
        X3 = (X1 + Z1) * (X2 + Z2) % p
        Y3 = (t0 + t2) % p
        Y3 = (X3 - Y3) % p
        Z3 = b * t2 % p
        X3 = (Y3 - Z3) % p
        Z3 = (X3 + X3) % p
        X3 = (X3 + Z3) % p
        Z3 = (t1 - X3) % p
        X3 = (t1 + X3) % p
        Y3 = b * Y3 % p
        t1 = (t2 + t2) % p
        t2 = (t1 + t2) % p
        Y3 = (Y3 - t2) % p
        Y3 = (Y3 - t0) % p
        t1 = (Y3 + Y3) % p
        Y3 = (t1 + Y3) % p
        t1 = (t0 + t0) % p
        t0 = (t1 + t0) % p
        t0 = (t0 - t2) % p
        t1 = t4 * Y3 % p
        t2 = t0 * Y3 % p
        Y3 = X3 * Z3 % p
        Y3 = (Y3 + t2) % p
        X3 = t3 * X3 % p
        X3 = (X3 - t1) % p
        Z3 = t4 * Z3 % p
        t1 = t3 * t0 % p
        Z3 = (Z3 + t1) % p
        return X3, Y3, Z3

    def _double(self, P):
        """Renes-Costello-Batina 2016, Algorithm 6 (exception-free doubling, a = -3)."""
        p, b = self.p, self.b
        X, Y, Z = P
        t0 = X * X % p
        t1 = Y * Y % p
        t2 = Z * Z % p
        t3 = X * Y % p
        t3 = (t3 + t3) % p
        Z3 = X * Z % p
        Z3 = (Z3 + Z3) % p
        Y3 = b * t2 % p
        Y3 = (Y3 - Z3) % p
        X3 = (Y3 + Y3) % p
        Y3 = (X3 + Y3) % p
        X3 = (t1 - Y3) % p
        Y3 = (t1 + Y3) % p
        Y3 = X3 * Y3 % p
        X3 = X3 * t3 % p
        t3 = (t2 + t2) % p
        t2 = (t2 + t3) % p
        Z3 = b * Z3 % p
        Z3 = (Z3 - t2) % p
        Z3 = (Z3 - t0) % p
        t3 = (Z3 + Z3) % p
        Z3 = (Z3 + t3) % p
        t3 = (t0 + t0) % p
        t0 = (t3 + t0) % p
        t0 = (t0 - t2) % p
        t0 = t0 * Z3 % p
        Y3 = (Y3 + t0) % p
        t0 = Y * Z % p
        t0 = (t0 + t0) % p
        Z3 = t0 * Z3 % p
        X3 = (X3 - Z3) % p
        Z3 = t0 * t1 % p
        Z3 = (Z3 + Z3) % p
        Z3 = (Z3 + Z3) % p
        return X3, Y3, Z3

    def _scalar_mult(self, d, x, y):
        """d * (x, y) as projective (X, Y, Z): one hex digit of d per step, most significant first."""
        table = [(0, 1, 0), (x, y, 1)]
        for i in range(2, 16):
            table.append(self._double(table[i // 2]) if i % 2 == 0 else self._add(table[i - 1], table[1]))
        R = (0, 1, 0)
        for shift in range(8 * self.BYTES - 4, -4, -4):
            R = self._double(self._double(self._double(self._double(R))))
            R = self._add(R, table[(d >> shift) & 15])
        return R

    def _affine(self, R):
        X, Y, Z = R
        if Z == 0:
            return None
        zi = pow(Z, self.p - 2, self.p)
        return X * zi % self.p, Y * zi % self.p

    # ---- public operations -----------------------------------------------------------------

    def public_from_private(self, sk) -> bytes:
        """Q = d * G as 0x04 || X || Y. ``sk`` is the big-endian scalar d in [1, n-1]."""
        d = self._scalar(sk)
        aff = self._affine(self._scalar_mult(d, self.gx, self.gy))
        if aff is None:  # unreachable for d in [1, n-1]
            raise NcError("ecdh %s: internal error" % self.name)
        return b"\x04" + aff[0].to_bytes(self.BYTES, "big") + aff[1].to_bytes(self.BYTES, "big")

    def keypair(self):
        """New key pair ``(pk, sk)``.

        Rejection sampling as in FIPS 186-5 A.2.2 / SP 800-56A Rev. 3 Sec. 5.6.1.2.2: draw
        ``SECRETKEYBYTES`` random bytes, keep the low ``bits`` bits as c (P-521 clears the seven
        surplus bits of the first byte), start again if c > n - 2, otherwise d = c + 1.
        """
        for _ in range(KEYPAIR_MAX_TRIES):
            raw = randombytes(self.SECRETKEYBYTES)
            if not isinstance(raw, (bytes, bytearray)) or len(raw) != self.SECRETKEYBYTES:
                raise NcError("ecdh %s: random number generator failed" % self.name)
            c = int.from_bytes(bytes([raw[0] & self._top_mask]) + bytes(raw[1:]), "big")
            if c > self.n - 2:
                continue
            sk = (c + 1).to_bytes(self.SECRETKEYBYTES, "big")
            return self.public_from_private(sk), sk
        raise NcError("ecdh %s: random number generator keeps returning rejected candidates" % self.name)

    def shared_secret(self, sk, peer_pk) -> bytes:
        """ECC CDH primitive of SP 800-56A Rev. 3 Sec. 5.7.1.2 (cofactor 1).

        Returns the x-coordinate of d * Q as ``BYTES`` big-endian bytes (RFC 8446 Sec. 7.4.2).
        ``peer_pk`` is fully validated first; an invalid peer key or private key raises
        ``NcError`` and nothing is returned.
        """
        d = self._scalar(sk)
        if not isinstance(peer_pk, (bytes, bytearray, memoryview)):
            raise NcError("ecdh %s: peer public key must be bytes" % self.name)
        q = self._decode_public(peer_pk)
        if q is None:
            raise NcError("ecdh %s: invalid peer public key" % self.name)
        aff = self._affine(self._scalar_mult(d, q[0], q[1]))
        if aff is None:  # unreachable: Q has prime order n and 0 < d < n
            raise NcError("ecdh %s: shared point is the point at infinity" % self.name)
        return aff[0].to_bytes(self.BYTES, "big")


# Domain parameters: FIPS 186-4 D.1.2.3 - D.1.2.5 / SP 800-186 Sec. 3.2.1.3 - 3.2.1.5 (= SEC 2
# secp256r1, secp384r1, secp521r1). The tests check p and n for primality, G for being on the
# curve and n * G for being the point at infinity.
p256 = Curve(
    "p256", 256,
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)

p384 = Curve(
    "p384", 384,
    p=(1 << 384) - (1 << 128) - (1 << 96) + (1 << 32) - 1,
    b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
)

p521 = Curve(
    "p521", 521,
    p=(1 << 521) - 1,
    b=0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
    gx=0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
    gy=0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
    n=0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
)

PARAMETER_SETS = {"p256": p256, "p384": p384, "p521": p521}
