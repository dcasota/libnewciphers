"""Tests of newciphers.mlkem (ML-KEM, FIPS 203); the counterpart of ../tests/test_mlkem.c.

Run from src_python:   python -m unittest tests.test_mlkem

1. NIST ACVP vectors, read at run time from ../tests/kat/mlkem/acvp_mlkem.txt (all 240):
     keygen   KeyGen_internal(d, z) -> ek, dk
     encaps   Encaps_internal(ek, m) -> c, K
     decaps   Decaps(dk, c) -> K, including implicit rejection for modified ciphertexts
     dkcheck  FIPS 203 7.3 hash check (decaps must reject an invalid dk)
     ekcheck  FIPS 203 7.2 modulus check (encaps must reject an invalid ek)
2. Random round trips, tampered ciphertext / keys, wrong lengths, RNG hook behaviour.

The whole file runs in a few seconds, so no vector is left out (NC_FULL_KAT changes nothing).
"""

import os
import unittest

from newciphers.common import NcError, set_randombytes_hook
from newciphers.mlkem import mlkem_512, mlkem_768, mlkem_1024

KAT_FILE = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "mlkem",
    "acvp_mlkem.txt"))

SETS = {"512": mlkem_512, "768": mlkem_768, "1024": mlkem_1024}
SIZES = {"512": (800, 1632, 768), "768": (1184, 2400, 1088), "1024": (1568, 3168, 1568)}
CATEGORIES = ("keygen", "encaps", "decaps_valid", "decaps_modified", "dkcheck", "ekcheck")

H = bytes.fromhex


def flip(data, pos, mask):
    out = bytearray(data)
    out[pos] ^= mask
    return bytes(out)


class TestSizes(unittest.TestCase):
    def test_sizes(self):
        for tag, ps in SETS.items():
            pk, sk, ct = SIZES[tag]
            self.assertEqual(
                (ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.CIPHERTEXTBYTES, ps.BYTES),
                (pk, sk, ct, 32))


class TestAcvp(unittest.TestCase):
    def test_acvp_vectors(self):
        counts = {tag: dict.fromkeys(CATEGORIES, 0) for tag in SETS}
        total = 0
        with open(KAT_FILE, "r", encoding="ascii") as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                tok = line.split(" ")
                kind, tag, tc = tok[0], tok[1], tok[2]
                self.assertIn(tag, SETS, "line %d" % lineno)
                ps = SETS[tag]
                where = "%s %s tc %s" % (ps.name, kind, tc)
                if kind == "keygen":
                    self.assertEqual(len(tok), 7, where)
                    d, z, ek, dk = (H(t) for t in tok[3:])
                    pk, sk = ps.keypair_derand(d + z)
                    self.assertEqual(pk, ek, where + ": ek mismatch")
                    self.assertEqual(sk, dk, where + ": dk mismatch")
                    counts[tag]["keygen"] += 1
                elif kind == "encaps":
                    self.assertEqual(len(tok), 7, where)
                    ek, m, c, k = (H(t) for t in tok[3:])
                    ct, ss = ps.encaps_derand(ek, m)
                    self.assertEqual(ct, c, where + ": c mismatch")
                    self.assertEqual(ss, k, where + ": K mismatch")
                    counts[tag]["encaps"] += 1
                elif kind == "decaps":
                    self.assertEqual(len(tok), 7, where)
                    self.assertIn(tok[3], ("0", "1"), where)
                    dk, c, k = (H(t) for t in tok[4:])
                    # valid and modified ciphertexts both succeed; a modified one yields
                    # the implicit-rejection key given in the vector
                    self.assertEqual(ps.decaps(c, dk), k, where + ": K mismatch")
                    counts[tag]["decaps_valid" if tok[3] == "1" else "decaps_modified"] += 1
                elif kind == "dkcheck":
                    self.assertEqual(len(tok), 5, where)
                    self.assertIn(tok[3], ("0", "1"), where)
                    dk = H(tok[4])
                    ct = b"\x5a" * ps.CIPHERTEXTBYTES
                    if tok[3] == "1":
                        self.assertTrue(ps.check_sk(dk), where)
                        self.assertEqual(len(ps.decaps(ct, dk)), 32, where)
                    else:
                        self.assertFalse(ps.check_sk(dk), where)
                        with self.assertRaises(NcError, msg=where):
                            ps.decaps(ct, dk)
                    counts[tag]["dkcheck"] += 1
                elif kind == "ekcheck":
                    self.assertEqual(len(tok), 5, where)
                    self.assertIn(tok[3], ("0", "1"), where)
                    ek = H(tok[4])
                    m = b"\x33" * 32
                    if tok[3] == "1":
                        self.assertTrue(ps.check_pk(ek), where)
                        ct, ss = ps.encaps_derand(ek, m)
                        self.assertEqual((len(ct), len(ss)), (ps.CIPHERTEXTBYTES, 32), where)
                    else:
                        self.assertFalse(ps.check_pk(ek), where)
                        with self.assertRaises(NcError, msg=where):
                            ps.encaps_derand(ek, m)
                    counts[tag]["ekcheck"] += 1
                else:
                    self.fail("line %d: unknown record %r" % (lineno, kind))
                total += 1
        for tag in SETS:
            for cat in CATEGORIES:
                self.assertGreater(counts[tag][cat], 0, "%s: no %s vectors" % (tag, cat))
        self.assertEqual(total, 240, "expected 240 ACVP vectors")


class TestRoundTrip(unittest.TestCase):
    ITERS = 5

    def tearDown(self):
        set_randombytes_hook(None)

    def _roundtrip(self, ps):
        pklen, sklen, ctlen = ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.CIPHERTEXTBYTES
        for i in range(self.ITERS):
            pk, sk = ps.keypair()
            self.assertEqual((len(pk), len(sk)), (pklen, sklen))
            self.assertTrue(ps.check_pk(pk) and ps.check_sk(sk))
            self.assertEqual(sk[sklen - 64 - pklen:sklen - 64], pk, "dk does not embed ek")
            ct, ss = ps.encaps(pk)
            self.assertEqual((len(ct), len(ss)), (ctlen, 32))
            self.assertEqual(ps.decaps(ct, sk), ss)

            # tampered ciphertext -> implicit rejection: no error, different key
            bad = ps.decaps(flip(ct, (i * 997) % ctlen, 0x04), sk)
            self.assertEqual(len(bad), 32)
            self.assertNotEqual(bad, ss)
            # tampered dk_PKE (the hash check still passes) -> different key
            self.assertNotEqual(ps.decaps(ct, flip(sk, i % 64, 0x01)), ss)
            # tampered ek copy / H(ek) inside dk -> hash check fails
            for bad_sk in (flip(sk, sklen - 64 - pklen + i, 0x10), flip(sk, sklen - 64 + i, 0x80)):
                self.assertFalse(ps.check_sk(bad_sk))
                with self.assertRaises(NcError):
                    ps.decaps(ct, bad_sk)
            # tampered z: a valid ciphertext still decapsulates (z is only used on rejection)
            self.assertEqual(ps.decaps(ct, flip(sk, sklen - 1, 0x01)), ss)

            # ek with a coefficient >= q (0xFFF) -> modulus check fails
            bad_pk = bytearray(pk)
            bad_pk[3 * i] = 0xFF
            bad_pk[3 * i + 1] |= 0x0F
            bad_pk = bytes(bad_pk)
            self.assertFalse(ps.check_pk(bad_pk))
            with self.assertRaises(NcError):
                ps.encaps(bad_pk)
            # coefficient q - 1 = 0xD00 is still valid
            ok_pk = bytearray(pk)
            ok_pk[0] = 0x00
            ok_pk[1] = (ok_pk[1] & 0xF0) | 0x0D
            self.assertTrue(ps.check_pk(bytes(ok_pk)))

        # the randomized functions consume exactly d || z and m from randombytes()
        fixed = bytes((3 * i + 1) & 0xFF for i in range(64))
        requests = []

        def fixed_rng(n):
            requests.append(n)
            return fixed[:n]

        set_randombytes_hook(fixed_rng)
        pk, sk = ps.keypair()
        ct, ss = ps.encaps(pk)
        set_randombytes_hook(None)
        self.assertEqual(requests, [64, 32])
        self.assertEqual(ps.keypair_derand(fixed), (pk, sk))
        self.assertEqual(ps.encaps_derand(pk, fixed[:32]), (ct, ss))

        # a failing RNG is reported
        def failing_rng(n):
            raise NcError("rng failure")

        set_randombytes_hook(failing_rng)
        with self.assertRaises(NcError):
            ps.keypair()
        with self.assertRaises(NcError):
            ps.encaps(pk)
        set_randombytes_hook(None)

        # wrong lengths
        for bad_len in (pk[:-1], pk + b"\x00", b""):
            with self.assertRaises(NcError):
                ps.encaps(bad_len)
            with self.assertRaises(NcError):
                ps.encaps_derand(bad_len, fixed[:32])
            with self.assertRaises(NcError):
                ps.check_pk(bad_len)
        for bad_len in (sk[:-1], sk + b"\x00"):
            with self.assertRaises(NcError):
                ps.decaps(ct, bad_len)
            with self.assertRaises(NcError):
                ps.check_sk(bad_len)
        for bad_len in (ct[:-1], ct + b"\x00"):
            with self.assertRaises(NcError):
                ps.decaps(bad_len, sk)
        with self.assertRaises(NcError):
            ps.keypair_derand(fixed[:63])
        with self.assertRaises(NcError):
            ps.encaps_derand(pk, fixed[:31])
        with self.assertRaises(NcError):
            ps.encaps("not bytes")

    def test_mlkem_512(self):
        self._roundtrip(mlkem_512)

    def test_mlkem_768(self):
        self._roundtrip(mlkem_768)

    def test_mlkem_1024(self):
        self._roundtrip(mlkem_1024)

    def test_parameter_sets_do_not_interoperate(self):
        pk, _ = mlkem_512.keypair()
        with self.assertRaises(NcError):
            mlkem_768.encaps(pk)


if __name__ == "__main__":
    unittest.main()
