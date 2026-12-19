"""Tests of newciphers.mldsa (ML-DSA, FIPS 204); the counterpart of ../tests/test_mldsa.c.

Run from src_python:   python -m unittest tests.test_mldsa

1. NIST ACVP vectors, read at run time from ../tests/kat/mldsa/ (all 228):
     mldsa_keygen.txt      12 vectors: xi -> pk, sk; pk_from_sk(sk) == pk
     mldsa_siggen.txt      42 vectors: deterministic and hedged, external (pure, with context)
                           and internal (M') interface; every signature is also verified
     mldsa_sigver.txt      30 vectors: 6 valid, 24 invalid
     mldsa_siggen_ext.txt  66 vectors: HashML-DSA (preHash, all 12 hash functions) and
                           externalMu, deterministic and hedged
     mldsa_sigver_ext.txt  78 vectors: HashML-DSA and externalMu, 16 valid, 62 invalid
2. Round trips, tamper rejection, context handling, wrong lengths, RNG hook behaviour, for the
   pure, deterministic, HashML-DSA and external-mu interfaces; pk_from_sk key validation.

The whole file runs well inside the time limit, so no vector is left out (NC_FULL_KAT
changes nothing).
"""

import hashlib
import os
import unittest

from newciphers.common import NcError, set_randombytes_hook
from newciphers.mldsa import Prehash, mldsa_44, mldsa_65, mldsa_87
from newciphers.slhdsa import sha512t

KAT_DIR = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "mldsa"))

SETS = {"44": mldsa_44, "65": mldsa_65, "87": mldsa_87}
SIZES = {"44": (1312, 2560, 2420), "65": (1952, 4032, 3309), "87": (2592, 4896, 4627)}
HEX_FIELDS = ("seed", "rnd", "ctx", "msg", "pk", "sk", "sig", "ph", "mu")

# ACVP hashAlg name -> (Prehash member, independent digest function)
PREHASH = {
    "SHA2-224": (Prehash.SHA2_224, lambda m: hashlib.sha224(m).digest()),
    "SHA2-256": (Prehash.SHA2_256, lambda m: hashlib.sha256(m).digest()),
    "SHA2-384": (Prehash.SHA2_384, lambda m: hashlib.sha384(m).digest()),
    "SHA2-512": (Prehash.SHA2_512, lambda m: hashlib.sha512(m).digest()),
    "SHA2-512/224": (Prehash.SHA2_512_224, sha512t.sha512_224),
    "SHA2-512/256": (Prehash.SHA2_512_256, sha512t.sha512_256),
    "SHA3-224": (Prehash.SHA3_224, lambda m: hashlib.sha3_224(m).digest()),
    "SHA3-256": (Prehash.SHA3_256, lambda m: hashlib.sha3_256(m).digest()),
    "SHA3-384": (Prehash.SHA3_384, lambda m: hashlib.sha3_384(m).digest()),
    "SHA3-512": (Prehash.SHA3_512, lambda m: hashlib.sha3_512(m).digest()),
    "SHAKE-128": (Prehash.SHAKE_128, lambda m: hashlib.shake_128(m).digest(32)),
    "SHAKE-256": (Prehash.SHAKE_256, lambda m: hashlib.shake_256(m).digest(64)),
}

# digest length in bytes of every pre-hash function (SHAKE128: 256 bits, SHAKE256: 512 bits)
PHLEN = {
    Prehash.SHA2_224: 28, Prehash.SHA2_256: 32, Prehash.SHA2_384: 48, Prehash.SHA2_512: 64,
    Prehash.SHA2_512_224: 28, Prehash.SHA2_512_256: 32, Prehash.SHA3_224: 28,
    Prehash.SHA3_256: 32, Prehash.SHA3_384: 48, Prehash.SHA3_512: 64,
    Prehash.SHAKE_128: 32, Prehash.SHAKE_256: 64,
}


def failing_rng(n):
    raise NcError("rng failure")


def read_records(name):
    """Parse "key = value" records terminated by an "end" line."""
    records = []
    cur = {}
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            if line == "end":
                records.append(cur)
                cur = {}
                continue
            key, sep, value = line.partition(" =")
            if not sep or key in cur:
                raise ValueError("malformed line in %s: %r" % (name, line[:40]))
            value = value.strip()
            cur[key] = bytes.fromhex(value) if key in HEX_FIELDS else value
    if cur:
        raise ValueError("unterminated record in %s" % name)
    return records


def flip(data, pos, mask=0x01):
    out = bytearray(data)
    out[pos] ^= mask
    return bytes(out)


class FixedRng:
    """Delivers one fixed 32-byte value; any other request size is an error."""

    def __init__(self, value):
        self.value = value
        self.calls = 0

    def __call__(self, n):
        if n != len(self.value):
            raise NcError("unexpected RNG request of %d bytes" % n)
        self.calls += 1
        return self.value


class TestSizes(unittest.TestCase):
    def test_sizes(self):
        for tag, ps in SETS.items():
            self.assertEqual((ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.BYTES), SIZES[tag])


class TestAcvp(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_keygen(self):
        records = read_records("mldsa_keygen.txt")
        seen = set()
        for v in records:
            ps = SETS[v["ps"]]
            where = "%s keyGen tcId %s" % (ps.name, v["tcId"])
            pk, sk = ps.keypair_internal(v["seed"])
            self.assertEqual(pk, v["pk"], where)
            self.assertEqual(sk, v["sk"], where)
            self.assertEqual(ps.pk_from_sk(v["sk"]), v["pk"], where + ": pk_from_sk")
            seen.add(v["ps"])
        self.assertEqual(len(records), 12)
        self.assertEqual(seen, set(SETS))

    def test_siggen(self):
        records = read_records("mldsa_siggen.txt")
        seen = set()
        for v in records:
            ps = SETS[v["ps"]]
            where = "%s sigGen tcId %s" % (ps.name, v["tcId"])
            ext = v["iface"] == "external"
            self.assertIn(v["iface"], ("external", "internal"), where)
            self.assertEqual(ext, "ctx" in v, where)
            self.assertIn(v["det"], ("0", "1"), where)
            self.assertEqual(v["det"] == "0", "rnd" in v, where)
            # rnd = 0^32 is the deterministic variant (FIPS 204 Algorithm 2 line 7)
            rnd = bytes(32) if v["det"] == "1" else v["rnd"]
            msg, pk, sk, want = v["msg"], v["pk"], v["sk"], v["sig"]
            if ext:
                ctx = v["ctx"]
                # the public hedged API, with the vector's rnd delivered through randombytes()
                rng = FixedRng(rnd)
                set_randombytes_hook(rng)
                sig = ps.sign_ctx(msg, ctx, sk)
                set_randombytes_hook(None)
                self.assertEqual(rng.calls, 1, where)
                self.assertEqual(sig, want, where + ": sign_ctx")
                if not ctx:
                    set_randombytes_hook(FixedRng(rnd))
                    sig2 = ps.sign(msg, sk)
                    set_randombytes_hook(None)
                    self.assertEqual(sig2, want, where + ": sign")
                    self.assertTrue(ps.verify(sig2, msg, pk), where)
                self.assertTrue(ps.verify_ctx(sig, msg, ctx, pk), where)
                # the same result through the internal interface on M'
                mprime = bytes([0, len(ctx)]) + ctx + msg
                self.assertEqual(ps.sign_internal(mprime, rnd, sk), want, where + ": internal")
                self.assertTrue(ps.verify_internal(want, mprime, pk), where)
                if v["det"] == "1":
                    # the deterministic API needs no RNG; external mu gives the same signature
                    set_randombytes_hook(failing_rng)
                    self.assertEqual(ps.sign_ctx_deterministic(msg, ctx, sk), want, where + ": det")
                    mu = ps.compute_mu(msg, ctx, pk)
                    self.assertEqual(ps.sign_extmu_deterministic(mu, sk), want, where + ": extmu")
                    set_randombytes_hook(None)
                    self.assertTrue(ps.verify_extmu(want, mu, pk), where)
            else:
                sig = ps.sign_internal(msg, rnd, sk)
                self.assertEqual(sig, want, where + ": sign_internal")
                self.assertTrue(ps.verify_internal(sig, msg, pk), where)
            seen.add((v["ps"], v["iface"], v["det"]))
        self.assertEqual(len(records), 42)
        self.assertEqual(len(seen), 12, "every set x interface x det/hedged must occur")

    def test_sigver(self):
        records = read_records("mldsa_sigver.txt")
        valid = invalid = 0
        seen = set()
        for v in records:
            ps = SETS[v["ps"]]
            where = "%s sigVer tcId %s (%s)" % (ps.name, v["tcId"], v["reason"])
            ext = v["iface"] == "external"
            self.assertIn(v["iface"], ("external", "internal"), where)
            self.assertEqual(ext, "ctx" in v, where)
            self.assertIn(v["pass"], ("0", "1"), where)
            if ext:
                got = ps.verify_ctx(v["sig"], v["msg"], v["ctx"], v["pk"])
            else:
                got = ps.verify_internal(v["sig"], v["msg"], v["pk"])
            self.assertIs(got, v["pass"] == "1", where)
            if got:
                valid += 1
            else:
                invalid += 1
            seen.add(v["ps"])
        self.assertEqual((valid, invalid), (6, 24))
        self.assertEqual(seen, set(SETS))


    def test_siggen_prehash_extmu(self):
        records = read_records("mldsa_siggen_ext.txt")
        seen = set()
        hashes = set()
        for v in records:
            ps = SETS[v["ps"]]
            where = "%s sigGen tcId %s (%s)" % (ps.name, v["tcId"], v["iface"])
            self.assertIn(v["iface"], ("prehash", "extmu"), where)
            self.assertIn(v["det"], ("0", "1"), where)
            self.assertEqual(v["det"] == "0", "rnd" in v, where)
            det = v["det"] == "1"
            sk, want = v["sk"], v["sig"]
            pk = ps.pk_from_sk(sk)   # the vectors carry no pk
            rng = failing_rng if det else FixedRng(v["rnd"])
            set_randombytes_hook(rng)
            if v["iface"] == "prehash":
                alg, fn = PREHASH[v["hash"]]
                ph = fn(v["msg"])
                self.assertEqual(ph, v["ph"], where + ": digest in the vector file")
                if det:
                    sig = ps.hash_sign_digest_deterministic(ph, v["ctx"], alg, sk)
                else:
                    sig = ps.hash_sign_digest(ph, v["ctx"], alg, sk)
                set_randombytes_hook(None)
                self.assertEqual(sig, want, where)
                self.assertTrue(ps.hash_verify_digest(sig, ph, v["ctx"], v["hash"], pk), where)
                self.assertFalse(ps.verify_ctx(sig, ph, v["ctx"], pk), where)
                hashes.add(v["hash"])
            else:
                self.assertNotIn("ctx", v, where)
                if det:
                    sig = ps.sign_extmu_deterministic(v["mu"], sk)
                else:
                    sig = ps.sign_extmu(v["mu"], sk)
                set_randombytes_hook(None)
                self.assertEqual(sig, want, where)
                self.assertTrue(ps.verify_extmu(sig, v["mu"], pk), where)
            if not det:
                self.assertEqual(rng.calls, 1, where)
            seen.add((v["ps"], v["iface"], v["det"]))
        self.assertEqual(len(records), 66)
        self.assertEqual(len(seen), 12, "every set x interface x det/hedged must occur")
        self.assertEqual(hashes, set(PREHASH), "every pre-hash function must occur")

    def test_sigver_prehash_extmu(self):
        records = read_records("mldsa_sigver_ext.txt")
        valid = invalid = 0
        seen = set()
        for v in records:
            ps = SETS[v["ps"]]
            where = "%s sigVer tcId %s (%s, %s)" % (ps.name, v["tcId"], v["iface"], v["reason"])
            self.assertIn(v["pass"], ("0", "1"), where)
            if v["iface"] == "prehash":
                alg, fn = PREHASH[v["hash"]]
                ph = fn(v["msg"])
                self.assertEqual(ph, v["ph"], where + ": digest in the vector file")
                got = ps.hash_verify_digest(v["sig"], ph, v["ctx"], alg, v["pk"])
            else:
                self.assertEqual(v["iface"], "extmu", where)
                got = ps.verify_extmu(v["sig"], v["mu"], v["pk"])
            self.assertIs(got, v["pass"] == "1", where)
            if got:
                valid += 1
            else:
                invalid += 1
            seen.add((v["ps"], v["iface"]))
        self.assertEqual((valid, invalid), (16, 62))
        self.assertEqual(len(seen), 6)


class TestRoundTrip(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def _roundtrip(self, ps):
        pk, sk = ps.keypair()
        self.assertEqual((len(pk), len(sk)), (ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES))
        self.assertEqual(pk[:32], sk[:32], "rho")
        msg = bytes(range(100))
        ctx_full = bytes((7 * i + 3) & 0xFF for i in range(255))

        for ctxlen in (0, 85, 255):
            ctx = ctx_full[:ctxlen]
            sig = ps.sign_ctx(msg, ctx, sk)
            self.assertEqual(len(sig), ps.BYTES)
            self.assertTrue(ps.verify_ctx(sig, msg, ctx, pk))
            self.assertEqual(ps.verify(sig, msg, pk), ctxlen == 0)
            # tampered message, message length, signature (c~, z, hint area), length, pk
            self.assertFalse(ps.verify_ctx(sig, flip(msg, 3), ctx, pk))
            self.assertFalse(ps.verify_ctx(sig, msg[:-1], ctx, pk))
            for pos in (0, ps.BYTES // 2, ps.BYTES - 1, ps.BYTES - ps.omega - ps.k):
                self.assertFalse(ps.verify_ctx(flip(sig, pos), msg, ctx, pk), pos)
            self.assertFalse(ps.verify_ctx(sig[:-1], msg, ctx, pk))
            self.assertFalse(ps.verify_ctx(sig + b"\x00", msg, ctx, pk))
            self.assertFalse(ps.verify_ctx(sig, msg, ctx, flip(pk, 40)))
            if ctxlen:
                # context changed, shortened, dropped
                self.assertFalse(ps.verify_ctx(sig, msg, flip(ctx, 7, 2), pk))
                self.assertFalse(ps.verify_ctx(sig, msg, ctx[:-1], pk))
                self.assertFalse(ps.verify_ctx(sig, msg, b"", pk))
            # the internal interface has no domain separation prefix
            self.assertFalse(ps.verify_internal(sig, msg, pk))
            self.assertTrue(ps.verify_internal(sig, bytes([0, ctxlen]) + ctx + msg, pk))

        # empty message; hedged signatures differ, both verify
        sig = ps.sign(b"", sk)
        self.assertTrue(ps.verify(sig, b"", pk))
        sig1 = ps.sign(msg, sk)
        sig2 = ps.sign(msg, sk)
        self.assertNotEqual(sig1, sig2)
        self.assertTrue(ps.verify(sig1, msg, pk) and ps.verify(sig2, msg, pk))
        # deterministic variant is reproducible
        self.assertEqual(ps.sign_internal(msg, bytes(32), sk), ps.sign_internal(msg, bytes(32), sk))

        # keypair() draws exactly xi, sign() exactly rnd
        xi = bytes((5 * i + 1) & 0xFF for i in range(32))
        rng = FixedRng(xi)
        set_randombytes_hook(rng)
        pk2, sk2 = ps.keypair()
        sig3 = ps.sign(msg, sk2)
        set_randombytes_hook(None)
        self.assertEqual(rng.calls, 2)
        self.assertEqual(ps.keypair_internal(xi), (pk2, sk2))
        self.assertEqual(ps.sign_internal(bytes([0, 0]) + msg, xi, sk2), sig3)

        # context of 256 bytes is rejected
        with self.assertRaises(NcError):
            ps.sign_ctx(msg, bytes(256), sk)
        with self.assertRaises(NcError):
            ps.verify_ctx(sig1, msg, bytes(256), pk)
        # wrong lengths
        for bad in (sk[:-1], sk + b"\x00", pk):
            with self.assertRaises(NcError):
                ps.sign(msg, bad)
            with self.assertRaises(NcError):
                ps.sign_internal(msg, bytes(32), bad)
        for bad in (pk[:-1], pk + b"\x00", sk):
            with self.assertRaises(NcError):
                ps.verify(sig1, msg, bad)
            with self.assertRaises(NcError):
                ps.verify_internal(sig1, msg, bad)
        with self.assertRaises(NcError):
            ps.keypair_internal(xi[:31])
        with self.assertRaises(NcError):
            ps.sign_internal(msg, bytes(31), sk)
        with self.assertRaises(NcError):
            ps.sign("text", sk)

        # deterministic variant: reproducible, equals rnd = 0^32, verifies
        ctx = ctx_full[:20]
        det = ps.sign_ctx_deterministic(msg, ctx, sk)
        self.assertEqual(det, ps.sign_ctx_deterministic(msg, ctx, sk))
        self.assertEqual(det, ps.sign_internal(bytes([0, 20]) + ctx + msg, bytes(32), sk))
        self.assertTrue(ps.verify_ctx(det, msg, ctx, pk))
        self.assertNotEqual(det, ps.sign_ctx(msg, ctx, sk))
        with self.assertRaises(NcError):
            ps.sign_ctx_deterministic(msg, bytes(256), sk)

        # HashML-DSA on a digest: every pre-hash function, domain separation, length checks
        for i, alg in enumerate(Prehash):
            if ps is not mldsa_44 and i % 4 != ps.k % 4:
                continue   # all 12 for ML-DSA-44, three each for the larger sets
            phlen = PHLEN[alg]
            ph = bytes((i + 3 * j) & 0xFF for j in range(phlen))
            ctx = ctx_full[:(i * 51) % 256]
            hsig = ps.hash_sign_digest(ph, ctx, alg, sk)
            self.assertEqual(len(hsig), ps.BYTES)
            self.assertTrue(ps.hash_verify_digest(hsig, ph, ctx, alg, pk), alg)
            self.assertFalse(ps.hash_verify_digest(hsig, flip(ph, 0), ctx, alg, pk), alg)
            self.assertFalse(ps.verify_ctx(hsig, ph, ctx, pk), alg)
            self.assertFalse(ps.verify_internal(hsig, ph, pk), alg)
            self.assertFalse(ps.hash_verify_digest(hsig[:-1], ph, ctx, alg, pk), alg)
            other = [a for a in Prehash if a != alg and PHLEN[a] == phlen][0]
            self.assertFalse(ps.hash_verify_digest(hsig, ph, ctx, other, pk), alg)
            if ctx:
                self.assertFalse(ps.hash_verify_digest(hsig, ph, ctx[:-1], alg, pk), alg)
            d1 = ps.hash_sign_digest_deterministic(ph, ctx, alg, sk)
            self.assertEqual(d1, ps.hash_sign_digest_deterministic(ph, ctx, alg, sk))
            self.assertTrue(ps.hash_verify_digest(d1, ph, ctx, alg, pk), alg)
            for bad in (ph[:-1], ph + b"\x00", b""):
                with self.assertRaises(NcError):
                    ps.hash_sign_digest(bad, ctx, alg, sk)
                with self.assertRaises(NcError):
                    ps.hash_verify_digest(hsig, bad, ctx, alg, pk)
        ph = bytes(32)
        for bad_alg in (0, 13, -1, True, "SHA-256", None):
            with self.assertRaises(NcError):
                ps.hash_sign_digest(ph, b"", bad_alg, sk)
            with self.assertRaises(NcError):
                ps.hash_verify_digest(sig1, ph, b"", bad_alg, pk)
        with self.assertRaises(NcError):
            ps.hash_sign_digest(ph, bytes(256), Prehash.SHA2_256, sk)

        # external mu: an ordinary pure signature, in both directions
        ctx = ctx_full[:33]
        mu = ps.compute_mu(msg, ctx, pk)
        esig = ps.sign_extmu(mu, sk)
        self.assertTrue(ps.verify_extmu(esig, mu, pk))
        self.assertTrue(ps.verify_ctx(esig, msg, ctx, pk))
        self.assertFalse(ps.verify_ctx(esig, msg, ctx[:-1], pk))
        self.assertFalse(ps.verify_extmu(esig, flip(mu, 63, 0x80), pk))
        self.assertFalse(ps.verify_extmu(esig + b"\x00", mu, pk))
        self.assertTrue(ps.verify_extmu(ps.sign_ctx(msg, ctx, sk), mu, pk))
        self.assertEqual(ps.sign_extmu_deterministic(mu, sk), ps.sign_ctx_deterministic(msg, ctx, sk))
        self.assertNotEqual(ps.compute_mu(msg, ctx[:-1], pk), mu)
        for bad in (mu[:-1], mu + b"\x00"):
            with self.assertRaises(NcError):
                ps.sign_extmu(bad, sk)
            with self.assertRaises(NcError):
                ps.verify_extmu(esig, bad, pk)
        with self.assertRaises(NcError):
            ps.compute_mu(msg, bytes(256), pk)
        with self.assertRaises(NcError):
            ps.compute_mu(msg, b"", pk[:-1])

        # pk_from_sk: recovers pk; rejects modified rho, tr, t0 and an out-of-range s1
        self.assertEqual(ps.pk_from_sk(sk), pk)
        bad_s1 = bytearray(sk)
        bad_s1[128] = 0xFF
        for bad in (flip(sk, 3, 0x10), flip(sk, 64 + 17, 0x10), flip(sk, len(sk) - 5, 0x10),
                    bytes(bad_s1), sk[:-1]):
            with self.assertRaises(NcError):
                ps.pk_from_sk(bad)

        # a failing RNG is reported by every function that draws randomness ...
        set_randombytes_hook(failing_rng)
        with self.assertRaises(NcError):
            ps.keypair()
        with self.assertRaises(NcError):
            ps.sign(msg, sk)
        with self.assertRaises(NcError):
            ps.sign_ctx(msg, ctx, sk)
        with self.assertRaises(NcError):
            ps.hash_sign_digest(ph, b"", Prehash.SHA2_256, sk)
        with self.assertRaises(NcError):
            ps.sign_extmu(mu, sk)
        # ... and the deterministic functions do not touch it
        self.assertTrue(ps.verify(ps.sign_ctx_deterministic(msg, b"", sk), msg, pk))
        dsig = ps.hash_sign_digest_deterministic(ph, b"", Prehash.SHA2_256, sk)
        self.assertTrue(ps.hash_verify_digest(dsig, ph, b"", Prehash.SHA2_256, pk))
        self.assertTrue(ps.verify_extmu(ps.sign_extmu_deterministic(mu, sk), mu, pk))
        set_randombytes_hook(None)

    def test_mldsa_44(self):
        self._roundtrip(mldsa_44)

    def test_mldsa_65(self):
        self._roundtrip(mldsa_65)

    def test_mldsa_87(self):
        self._roundtrip(mldsa_87)

    def test_malformed_secret_key_ends_in_error(self):
        # A secret key whose s1/s2 fields are all-ones decodes to coefficients far outside
        # [-eta, eta] for ML-DSA-65 (eta = 4: 4 - 15 = -11). Signing must not loop forever and
        # must not leak a non-NcError exception; pk_from_sk must reject the key.
        ps = mldsa_65
        pk, sk = ps.keypair_internal(bytes(range(32)))
        bad = bytearray(sk)
        eb = 32 * 4 * (ps.k + ps.l)
        bad[128:128 + eb] = b"\xff" * eb
        bad = bytes(bad)
        with self.assertRaises(NcError):
            ps.pk_from_sk(bad)
        try:
            sig = ps.sign_internal(b"m", bytes(32), bad)
        except NcError:
            sig = None
        if sig is not None:
            self.assertEqual(len(sig), ps.BYTES)

    def test_parameter_sets_do_not_interoperate(self):
        pk, sk = mldsa_44.keypair()
        with self.assertRaises(NcError):
            mldsa_65.sign(b"m", sk)
        with self.assertRaises(NcError):
            mldsa_65.verify(bytes(mldsa_65.BYTES), b"m", pk)


if __name__ == "__main__":
    unittest.main()
