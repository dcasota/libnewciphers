"""Tests of newciphers.ecdh (counterpart of ../tests/test_ecdh.c).

Run from src_python:   NEWCIPHERS_BACKEND=pure python -m unittest tests.test_ecdh

Vector files from ../tests/kat/ecdh/ (sources and versions: README.md there):
- KAS_ECC_CDH_PrimitiveTest.txt  NIST CAVP ECC CDH primitive, 25 vectors per curve
- KeyPair.rsp                    NIST CAVP key pairs d -> Q, 10 per curve
- PKV.rsp                        NIST CAVP public-key validation, 12 per curve
- rfc5903_sec8.txt               RFC 5903 Section 8
- wycheproof_ecdh_ecpoint.txt    Project Wycheproof ecdh_secp*r1_ecpoint_test (355 + 790 + 661)
- own_public_keys.txt            SELF-MADE keys for the validation tests (not a standard)
plus invalid-curve / invalid-encoding tests built here (labelled "own"), a check of the complete
addition formulas against an independent affine implementation, and API tests.
"""

import os
import random
import unittest

from newciphers import ecdh
from newciphers.common import NcError, set_randombytes_hook

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "ecdh")
)
CURVES = {"P-256": ecdh.p256, "P-384": ecdh.p384, "P-521": ecdh.p521}


def read_sections(name):
    """{section: [record]}; a record is a dict of the ``key = value`` lines of one paragraph."""
    out = {}
    cur = None
    rec = {}
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in list(f) + [""]:
            line = line.strip()
            if line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                if line[1:-1] in CURVES:
                    cur = out.setdefault(line[1:-1], [])
                continue
            if not line:
                if rec and cur is not None:
                    cur.append(rec)
                rec = {}
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                rec[k.strip()] = v.strip()
    return out


def fixed(hexstr, length):
    """Big-endian integer in hex -> ``length`` bytes, or None if it does not fit."""
    v = int(hexstr, 16) if hexstr else 0
    if v >> (8 * length):
        return None
    return v.to_bytes(length, "big")


def point(c, xhex, yhex):
    x, y = fixed(xhex, c.BYTES), fixed(yhex, c.BYTES)
    if x is None or y is None:
        return None
    return b"\x04" + x + y


def enc(c, x, y):
    return b"\x04" + x.to_bytes(c.BYTES, "big") + y.to_bytes(c.BYTES, "big")


# ---- independent reference: textbook affine arithmetic (None = point at infinity) -------------

def ref_add(c, P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    p = c.p
    if P[0] == Q[0]:
        if (P[1] + Q[1]) % p == 0:
            return None
        lam = (3 * P[0] * P[0] - 3) * pow(2 * P[1], -1, p) % p
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (lam * lam - P[0] - Q[0]) % p
    return x, (lam * (P[0] - x) - P[1]) % p


def ref_mul(c, k, P):
    R = None
    while k:
        if k & 1:
            R = ref_add(c, R, P)
        P = ref_add(c, P, P)
        k >>= 1
    return R


def is_probable_prime(n):
    if n < 2:
        return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def sqrt_mod(a, p):
    """Square root for p = 3 mod 4 (all three primes), or None."""
    r = pow(a, (p + 1) // 4, p)
    return r if r * r % p == a % p else None


class TestDomainParameters(unittest.TestCase):
    def test_parameters(self):
        for name, c in CURVES.items():
            self.assertTrue(is_probable_prime(c.p), name)
            self.assertTrue(is_probable_prime(c.n), name)
            self.assertEqual(c.p % 4, 3, name)
            self.assertEqual((c.gy * c.gy - (c.gx ** 3 - 3 * c.gx + c.b)) % c.p, 0, name)
            self.assertIsNone(ref_mul(c, c.n, (c.gx, c.gy)), name)
            # Hasse bound: |n - (p + 1)| <= 2 sqrt(p), so n is the full group order (cofactor 1)
            self.assertLessEqual((c.n - c.p - 1) ** 2, 4 * c.p, name)
        self.assertEqual([(c.PUBLICKEYBYTES, c.SECRETKEYBYTES, c.BYTES) for c in CURVES.values()],
                         [(65, 32, 32), (97, 48, 48), (133, 66, 66)])
        self.assertEqual(sorted(ecdh.PARAMETER_SETS), ["p256", "p384", "p521"])

    def test_complete_formulas_against_affine_reference(self):
        rnd = random.Random(5903)
        for name, c in CURVES.items():
            G = (c.gx, c.gy)

            def proj(P, scale=True):
                if P is None:
                    z = rnd.randrange(1, c.p) if scale else 1
                    return 0, z, 0
                z = rnd.randrange(1, c.p) if scale else 1
                return P[0] * z % c.p, P[1] * z % c.p, z

            pts = [None, G, ref_mul(c, 2, G), ref_mul(c, c.n - 1, G), ref_mul(c, c.n - 2, G)]
            pts += [ref_mul(c, rnd.randrange(1, c.n), G) for _ in range(6)]
            for P in pts:
                self.assertEqual(c._affine(c._double(proj(P))), ref_add(c, P, P), name)
                for Q in pts:
                    self.assertEqual(c._affine(c._add(proj(P), proj(Q))), ref_add(c, P, Q), name)
            for k in (1, 2, 3, 15, 16, 17, c.n - 1, c.n, c.n + 1, 0, rnd.randrange(c.n), (1 << c.bits) - 1):
                self.assertEqual(c._affine(c._scalar_mult(k, c.gx, c.gy)), ref_mul(c, k % c.n, G), name)


class TestVectors(unittest.TestCase):
    def test_cavp_ecc_cdh(self):
        data = read_sections("KAS_ECC_CDH_PrimitiveTest.txt")
        for name, c in CURVES.items():
            self.assertEqual(len(data[name]), 25)
            for r in data[name]:
                msg = "%s COUNT %s" % (name, r["COUNT"])
                d = fixed(r["dIUT"], c.SECRETKEYBYTES)
                peer = point(c, r["QCAVSx"], r["QCAVSy"])
                self.assertTrue(c.validate_public(peer), msg)
                self.assertEqual(c.public_from_private(d), point(c, r["QIUTx"], r["QIUTy"]), msg)
                self.assertEqual(c.shared_secret(d, peer), fixed(r["ZIUT"], c.BYTES), msg)

    def test_cavp_keypair(self):
        data = read_sections("KeyPair.rsp")
        for name, c in CURVES.items():
            recs = [r for r in data[name] if "d" in r]
            self.assertEqual(len(recs), 10)
            for r in recs:
                d = fixed(r["d"], c.SECRETKEYBYTES)
                q = point(c, r["Qx"], r["Qy"])
                self.assertEqual(c.public_from_private(d), q, name)
                self.assertTrue(c.validate_public(q), name)
                # keypair() from the candidate c = d - 1 (FIPS 186-5 A.2.2: d = c + 1)
                cand = (int.from_bytes(d, "big") - 1).to_bytes(c.SECRETKEYBYTES, "big")
                set_randombytes_hook(lambda n, cand=cand: cand)
                try:
                    self.assertEqual(c.keypair(), (q, d), name)
                finally:
                    set_randombytes_hook(None)

    def test_cavp_pkv(self):
        data = read_sections("PKV.rsp")
        total = unencodable = 0
        for name, c in CURVES.items():
            recs = [r for r in data[name] if "Result" in r]
            self.assertEqual(len(recs), 12)
            for r in recs:
                total += 1
                expect = r["Result"].startswith("P")
                q = point(c, r["Qx"], r["Qy"])
                if q is None:
                    # a coordinate >= 2^(8 * BYTES) has no fixed-length encoding at all
                    self.assertFalse(expect, name)
                    unencodable += 1
                    continue
                self.assertEqual(c.validate_public(q), expect, "%s %s" % (name, r["Qx"]))
                if not expect:
                    with self.assertRaises(NcError):
                        c.shared_secret((1).to_bytes(c.SECRETKEYBYTES, "big"), q)
        self.assertEqual(total, 36)
        self.assertLess(unencodable, total)

    def test_rfc5903(self):
        data = read_sections("rfc5903_sec8.txt")
        for name, c in CURVES.items():
            (r,) = data[name]
            i, rr = fixed(r["i"], c.SECRETKEYBYTES), fixed(r["r"], c.SECRETKEYBYTES)
            gi, gr = point(c, r["gix"], r["giy"]), point(c, r["grx"], r["gry"])
            z = fixed(r["girx"], c.BYTES)
            self.assertEqual(c.public_from_private(i), gi, name)
            self.assertEqual(c.public_from_private(rr), gr, name)
            self.assertEqual(c.shared_secret(i, gr), z, name)
            self.assertEqual(c.shared_secret(rr, gi), z, name)
            # giry is not an output of the library; check it with the reference arithmetic
            self.assertEqual(ref_mul(c, int(r["i"], 16), (int(r["grx"], 16), int(r["gry"], 16))),
                             (int(r["girx"], 16), int(r["giry"], 16)), name)

    def test_wycheproof(self):
        data = read_sections("wycheproof_ecdh_ecpoint.txt")
        counts = {}
        for name, c in CURVES.items():
            for t in data[name]:
                msg = "%s tcId %s (%s)" % (name, t["tcId"], t["comment"])
                pub = bytes.fromhex(t["public"])
                priv = fixed(t["private"], c.SECRETKEYBYTES)
                self.assertIsNotNone(priv, msg)
                counts[(name, t["result"])] = counts.get((name, t["result"]), 0) + 1
                if t["result"] == "valid":
                    self.assertTrue(c.validate_public(pub), msg)
                    self.assertEqual(c.shared_secret(priv, pub).hex(), t["shared"], msg)
                else:
                    # "invalid", and "acceptable" = compressed point (not implemented: rejected)
                    if t["result"] == "acceptable":
                        self.assertIn("CompressedPoint", t["flags"], msg)
                    self.assertFalse(c.validate_public(pub), msg)
                    with self.assertRaises(NcError, msg=msg):
                        c.shared_secret(priv, pub)
        self.assertEqual(counts, {
            ("P-256", "valid"): 330, ("P-256", "invalid"): 24, ("P-256", "acceptable"): 1,
            ("P-384", "valid"): 771, ("P-384", "invalid"): 18, ("P-384", "acceptable"): 1,
            ("P-521", "valid"): 632, ("P-521", "invalid"): 28, ("P-521", "acceptable"): 1,
        })


class TestInvalidKeysOwn(unittest.TestCase):
    """Own tests (not from a standard): inputs built here, expected result = rejection."""

    def reject(self, c, pk, msg):
        self.assertFalse(c.validate_public(pk), msg)
        with self.assertRaises(NcError, msg=msg):
            c.shared_secret((2).to_bytes(c.SECRETKEYBYTES, "big"), pk)

    def test_own_public_keys_file(self):
        """The self-made keys of own_public_keys.txt, the file the C and Rust tests read."""
        data = read_sections("own_public_keys.txt")
        valid = invalid = 0
        for name, c in CURVES.items():
            for r in data[name]:
                pub = bytes.fromhex(r["public"])
                self.assertEqual(len(pub), c.PUBLICKEYBYTES)
                if r["result"] == "valid":
                    valid += 1
                    self.assertTrue(c.validate_public(pub), "%s %s" % (name, r["kind"]))
                    self.assertTrue(any(c.shared_secret((2).to_bytes(c.SECRETKEYBYTES, "big"), pub)))
                else:
                    invalid += 1
                    self.reject(c, pub, "%s %s" % (name, r["kind"]))
        self.assertEqual((valid, invalid), (48, 218))

    def test_invalid_curve_points(self):
        rnd = random.Random(8446)
        for name, c in CURVES.items():
            p = c.p
            n_wrong_b = n_twist = 0
            for _ in range(40):
                # a point of y^2 = x^3 - 3x + b' with b' != b: the invalid-curve attack input
                x, y = rnd.randrange(p), rnd.randrange(p)
                b2 = (y * y - x ** 3 + 3 * x) % p
                if b2 == c.b:
                    continue
                self.reject(c, enc(c, x, y), "%s: point on the curve with b' = %x" % (name, b2))
                n_wrong_b += 1
            while n_twist < 10:
                # x for which x^3 - 3x + b is a non-residue: a point of the quadratic twist
                x = rnd.randrange(p)
                rhs = (x ** 3 - 3 * x + c.b) % p
                if sqrt_mod(rhs, p) is not None:
                    continue
                for y in (0, 1, sqrt_mod(-rhs % p, p), rnd.randrange(p)):
                    self.reject(c, enc(c, x, y), "%s: twist point" % name)
                n_twist += 1
            self.assertGreaterEqual(n_wrong_b, 39)

    def test_small_changes_to_a_valid_point(self):
        for name, c in CURVES.items():
            p, L = c.p, c.BYTES
            good = enc(c, c.gx, c.gy)
            self.assertTrue(c.validate_public(good))
            self.assertTrue(c.validate_public(enc(c, c.gx, p - c.gy)))
            # every single-bit change of the encoding must be rejected: a bit flip in X or Y of
            # a curve point gives a point of the curve only if both (x', y) and (x, y) are on
            # it, which no flipped bit of G satisfies (checked against the curve equation here)
            for bit in range(8 * len(good)):
                bad = bytearray(good)
                bad[bit // 8] ^= 0x80 >> (bit % 8)
                x = int.from_bytes(bad[1:1 + L], "big")
                y = int.from_bytes(bad[1 + L:], "big")
                on = bad[0] == 4 and x < p and y < p and (y * y - x ** 3 + 3 * x - c.b) % p == 0
                self.assertFalse(on)
                self.reject(c, bytes(bad), "%s: bit %d flipped" % (name, bit))
            # coordinates that are not reduced: x + p and y + p where they fit into the encoding
            for dx, dy in ((p, 0), (0, p), (p, p)):
                x, y = c.gx + dx, c.gy + dy
                if x >> (8 * L) or y >> (8 * L):
                    continue
                self.reject(c, enc(c, x, y), "%s: unreduced coordinate" % name)
            # a point with a small x whose x + p fits (P-256: p < 2^256, so x < 2^256 - p works)
            for x in range(0, 50):
                y = sqrt_mod((x ** 3 - 3 * x + c.b) % p, p)
                if y is None or (x + p) >> (8 * L):
                    continue
                self.assertTrue(c.validate_public(enc(c, x, y)))
                self.reject(c, enc(c, x + p, y), "%s: x + p" % name)
            self.reject(c, enc(c, p, c.gy), "x = p")
            self.reject(c, enc(c, c.gx, p), "y = p")
            self.reject(c, enc(c, 0, 0), "(0, 0)")
            self.reject(c, b"\x04" + b"\xff" * (2 * L), "all ones")
            # other SEC 1 forms and lengths
            for prefix in (0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0x84, 0xFF):
                self.reject(c, bytes([prefix]) + good[1:], "%s: prefix %02x" % (name, prefix))
            ysign = 2 + (c.gy & 1)
            for bad in (b"", b"\x00", b"\x04", bytes([ysign]) + good[1:1 + L], good[:-1], good + b"\x00",
                        good[1:], bytes(len(good)), bytes([ysign]) + good[1:1 + L] + bytes(L)):
                self.reject(c, bad, "%s: %d bytes" % (name, len(bad)))

    def test_private_key_range(self):
        for name, c in CURVES.items():
            L = c.SECRETKEYBYTES
            G = enc(c, c.gx, c.gy)
            for d in (0, c.n, c.n + 1, (1 << (8 * L)) - 1):
                sk = d.to_bytes(L, "big")
                with self.assertRaises(NcError):
                    c.public_from_private(sk)
                with self.assertRaises(NcError):
                    c.shared_secret(sk, G)
            self.assertEqual(c.public_from_private((1).to_bytes(L, "big")), G)
            self.assertEqual(c.public_from_private((c.n - 1).to_bytes(L, "big")), enc(c, c.gx, c.p - c.gy))
            self.assertEqual(c.shared_secret((1).to_bytes(L, "big"), G), c.gx.to_bytes(L, "big"))
            self.assertEqual(c.shared_secret((c.n - 1).to_bytes(L, "big"), G), c.gx.to_bytes(L, "big"))


class TestApi(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_wrong_lengths_and_types(self):
        for c in CURVES.values():
            sk = (5).to_bytes(c.SECRETKEYBYTES, "big")
            pk = c.public_from_private(sk)
            for bad in (b"", sk[:-1], sk + b"\x00", None, 5, "00" * c.SECRETKEYBYTES):
                with self.assertRaises(NcError):
                    c.public_from_private(bad)
                with self.assertRaises(NcError):
                    c.shared_secret(bad, pk)
            for bad in (b"", pk[:-1], pk + b"\x00", None, 5, pk.hex()):
                with self.assertRaises(NcError):
                    c.shared_secret(sk, bad)
                self.assertFalse(c.validate_public(bad))
            self.assertEqual(c.shared_secret(bytearray(sk), memoryview(pk)), c.shared_secret(sk, pk))

    def test_round_trip(self):
        for c in CURVES.values():
            for _ in range(3):
                pk_a, sk_a = c.keypair()
                pk_b, sk_b = c.keypair()
                self.assertEqual((len(pk_a), len(sk_a)), (c.PUBLICKEYBYTES, c.SECRETKEYBYTES))
                self.assertTrue(c.validate_public(pk_a))
                self.assertEqual(c.public_from_private(sk_a), pk_a)
                ss = c.shared_secret(sk_a, pk_b)
                self.assertEqual(len(ss), c.BYTES)
                self.assertEqual(ss, c.shared_secret(sk_b, pk_a))
                self.assertNotEqual(sk_a, sk_b)

    def test_keypair_rejection_sampling(self):
        for c in CURVES.values():
            L = c.SECRETKEYBYTES
            top = (1 << c.bits) - 1

            def run(cands):
                calls = []
                it = iter(cands)

                def rng(n):
                    calls.append(n)
                    return next(it).to_bytes(L, "big")

                set_randombytes_hook(rng)
                try:
                    return c.keypair(), len(calls)
                finally:
                    set_randombytes_hook(None)

            # boundaries: c = 0 -> d = 1, c = n - 2 -> d = n - 1
            (pk, sk), calls = run([0])
            self.assertEqual((int.from_bytes(sk, "big"), calls), (1, 1))
            self.assertEqual(pk, enc(c, c.gx, c.gy))
            (pk, sk), calls = run([c.n - 2])
            self.assertEqual((int.from_bytes(sk, "big"), calls), (c.n - 1, 1))
            # c = n - 1, c = n and the largest candidate are rejected, the next one is taken
            (pk, sk), calls = run([c.n - 1, c.n, top, 41])
            self.assertEqual((int.from_bytes(sk, "big"), calls), (42, 4))
            self.assertEqual(pk, c.public_from_private(sk))
            if c.bits % 8:
                # P-521: the seven surplus bits of the first byte are discarded, not rejected
                (pk, sk), calls = run([(0xFE << (8 * (L - 1))) | 7])
                self.assertEqual((int.from_bytes(sk, "big"), calls), (8, 1))
            # a generator that only returns rejected candidates: error after KEYPAIR_MAX_TRIES draws
            calls = []

            def stuck(n):
                calls.append(n)
                return b"\xff" * n

            set_randombytes_hook(stuck)
            with self.assertRaises(NcError):
                c.keypair()
            self.assertEqual(calls, [L] * ecdh.KEYPAIR_MAX_TRIES)

    def test_rng_failure(self):
        class Boom(Exception):
            pass

        def failing(n):
            raise Boom()

        for c in CURVES.values():
            set_randombytes_hook(failing)
            with self.assertRaises(Boom):
                c.keypair()
            set_randombytes_hook(lambda n: b"\x01" * (n - 1))
            with self.assertRaises(NcError):
                c.keypair()


if __name__ == "__main__":
    unittest.main()
