"""Tests of newciphers.mldsa (ML-DSA, FIPS 204); the counterpart of ../tests/test_mldsa.c.

Run from src_python:   python -m unittest tests.test_mldsa

1. NIST ACVP vectors, read at run time from ../tests/kat/mldsa/ (all 84):
     mldsa_keygen.txt  12 vectors: xi -> pk, sk
     mldsa_siggen.txt  42 vectors: deterministic and hedged, external (pure, with context)
                       and internal (M') interface; every signature is also verified
     mldsa_sigver.txt  30 vectors: 6 valid, 24 invalid
2. Round trips, tamper rejection, context handling, wrong lengths, RNG hook behaviour.

The whole file runs well inside the time limit, so no vector is left out (NC_FULL_KAT
changes nothing).
"""

import os
import unittest

from newciphers.common import NcError, set_randombytes_hook
from newciphers.mldsa import mldsa_44, mldsa_65, mldsa_87

KAT_DIR = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "mldsa"))

SETS = {"44": mldsa_44, "65": mldsa_65, "87": mldsa_87}
SIZES = {"44": (1312, 2560, 2420), "65": (1952, 4032, 3309), "87": (2592, 4896, 4627)}
HEX_FIELDS = ("seed", "rnd", "ctx", "msg", "pk", "sk", "sig")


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

        # a failing RNG is reported
        def failing_rng(n):
            raise NcError("rng failure")

        set_randombytes_hook(failing_rng)
        with self.assertRaises(NcError):
            ps.keypair()
        with self.assertRaises(NcError):
            ps.sign(msg, sk)
        set_randombytes_hook(None)

    def test_mldsa_44(self):
        self._roundtrip(mldsa_44)

    def test_mldsa_65(self):
        self._roundtrip(mldsa_65)

    def test_mldsa_87(self):
        self._roundtrip(mldsa_87)

    def test_parameter_sets_do_not_interoperate(self):
        pk, sk = mldsa_44.keypair()
        with self.assertRaises(NcError):
            mldsa_65.sign(b"m", sk)
        with self.assertRaises(NcError):
            mldsa_65.verify(bytes(mldsa_65.BYTES), b"m", pk)


if __name__ == "__main__":
    unittest.main()
