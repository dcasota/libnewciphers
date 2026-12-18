"""Tests of newciphers.sqisign (SQIsign "nist-v3", levels 1, 3 and 5).

Run from src_python:   python -m unittest tests.test_sqisign

Expected values come from the known-answer files in ../tests/kat/sqisign (read at run time, never
copied): the first vectors of upstream's PQCsignKAT_*.rsp, the same ones the C test
(../tests/test_sqisign.c) reproduces.  As there, the NIST AES-256 CTR_DRBG is seeded with the "seed"
field and installed as the randombytes hook; keypair() and sign() must then reproduce pk, sk and the
signature (sm = sig || msg) bit for bit.

The KAT files hold 3 vectors per level.  All of them run by default (keygen + sign + verify, about
3 minutes for the whole file, well under 2 minutes per parameter set), so NC_FULL_KAT=1 changes nothing
here; DEFAULT_SIGN_VECTORS is kept as the knob PORTING.md asks for.
"""

import os
import re
import time
import unittest

from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook
from newciphers import sqisign

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "sqisign")
)

KAT_FILES = {
    "lvl1": "PQCsignKAT_270_SQIsign_p324_3.rsp",
    "lvl3": "PQCsignKAT_417_SQIsign_p500_27.rsp",
    "lvl5": "PQCsignKAT_549_SQIsign_p664_17.rsp",
}
SIZES = {"lvl1": (83, 270, 200), "lvl3": (129, 417, 306), "lvl5": (169, 549, 406)}

FULL = os.environ.get("NC_FULL_KAT") == "1"
# number of KAT vectors run through keypair() + sign() by default (all of them with NC_FULL_KAT=1)
DEFAULT_SIGN_VECTORS = {"lvl1": 3, "lvl3": 3, "lvl5": 3}


def read_rsp(name):
    """Parses a NIST .rsp file into a list of dicts (bytes / int values)."""
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        text = f.read()
    records = []
    for block in re.split(r"(?m)^count = ", text)[1:]:
        rec = {"count": int(block.split()[0])}
        for key, val in re.findall(r"(?m)^(\w+) = ([0-9A-Fa-f]*)\s*$", block):
            rec[key] = int(val) if key in ("mlen", "smlen") else bytes.fromhex(val)
        records.append(rec)
    return records


def param_set(name):
    return getattr(sqisign, name)


class TestApi(unittest.TestCase):
    def test_sizes(self):
        for name, (pk, sk, sig) in SIZES.items():
            ps = param_set(name)
            self.assertEqual((ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.BYTES), (pk, sk, sig))

    def test_kat_files_well_formed(self):
        for name, fname in KAT_FILES.items():
            pk, sk, sig = SIZES[name]
            recs = read_rsp(fname)
            self.assertGreaterEqual(len(recs), 1)
            for i, r in enumerate(recs):
                self.assertEqual(r["count"], i)
                self.assertEqual(len(r["seed"]), 48)
                self.assertEqual(len(r["msg"]), r["mlen"])
                self.assertEqual(len(r["pk"]), pk)
                self.assertEqual(len(r["sk"]), sk)
                self.assertEqual(len(r["sm"]), r["smlen"])
                self.assertEqual(r["smlen"], sig + r["mlen"])
                self.assertEqual(r["sm"][sig:], r["msg"])


class VerifyKatMixin:
    """Verification of the signatures stored in the KAT files (all vectors, all levels)."""

    name = None

    def test_verify_kat_signatures(self):
        ps = param_set(self.name)
        for r in read_rsp(KAT_FILES[self.name]):
            sig = r["sm"][: ps.BYTES]
            with self.subTest(count=r["count"]):
                self.assertIs(ps.verify(sig, r["msg"], r["pk"]), True)

    def test_verify_rejects_modifications(self):
        ps = param_set(self.name)
        r = read_rsp(KAT_FILES[self.name])[0]
        sig, msg, pk = r["sm"][: ps.BYTES], r["msg"], r["pk"]
        # modified message
        bad = bytearray(msg)
        bad[5] ^= 1
        self.assertIs(ps.verify(sig, bytes(bad), pk), False)
        self.assertIs(ps.verify(sig, msg + b"\x00", pk), False)
        self.assertIs(ps.verify(sig, b"", pk), False)
        # modified signature: one bit in every field (aux curve, matrix, challenge, hints)
        fp2 = (ps.PUBLICKEYBYTES - 1)
        positions = [0, fp2 // 2, fp2 - 1, fp2 + 3, ps.BYTES // 2, ps.BYTES - 20, ps.BYTES - 2, ps.BYTES - 1]
        for pos in positions:
            bad = bytearray(sig)
            bad[pos] ^= 0x10
            with self.subTest(sig_byte=pos):
                self.assertIs(ps.verify(bytes(bad), msg, pk), False)
        # modified public key (curve coefficient and hint)
        for pos in (0, 7, ps.PUBLICKEYBYTES - 1):
            bad = bytearray(pk)
            bad[pos] ^= 0x02
            with self.subTest(pk_byte=pos):
                self.assertIs(ps.verify(sig, msg, bytes(bad)), False)
        # a signature of another vector
        other = read_rsp(KAT_FILES[self.name])[1]
        self.assertIs(ps.verify(other["sm"][: ps.BYTES], msg, pk), False)

    def test_verify_degenerate_inputs_rejected(self):
        ps = param_set(self.name)
        r = read_rsp(KAT_FILES[self.name])[0]
        self.assertIs(ps.verify(bytes(ps.BYTES), r["msg"], r["pk"]), False)
        self.assertIs(ps.verify(b"\xff" * ps.BYTES, r["msg"], r["pk"]), False)
        self.assertIs(ps.verify(r["sm"][: ps.BYTES], r["msg"], bytes(ps.PUBLICKEYBYTES)), False)
        self.assertIs(ps.verify(r["sm"][: ps.BYTES], r["msg"], b"\xff" * ps.PUBLICKEYBYTES), False)

    def test_wrong_lengths_raise(self):
        ps = param_set(self.name)
        r = read_rsp(KAT_FILES[self.name])[0]
        sig, msg, pk = r["sm"][: ps.BYTES], r["msg"], r["pk"]
        with self.assertRaises(NcError):
            ps.verify(sig[:-1], msg, pk)
        with self.assertRaises(NcError):
            ps.verify(sig + b"\x00", msg, pk)
        with self.assertRaises(NcError):
            ps.verify(sig, msg, pk[:-1])
        with self.assertRaises(NcError):
            ps.verify(sig, msg, pk + b"\x00")
        with self.assertRaises(NcError):
            ps.sign(msg, r["sk"][:-1])
        with self.assertRaises(NcError):
            ps.sign(msg, r["sk"] + b"\x00")
        with self.assertRaises(NcError):
            ps.verify("not bytes", msg, pk)


class SignKatMixin:
    """Bit-exact reproduction of pk, sk and signature of the KAT vectors, plus a round trip."""

    name = None

    def test_kat_keypair_sign(self):
        ps = param_set(self.name)
        recs = read_rsp(KAT_FILES[self.name])
        if not FULL:
            recs = recs[: DEFAULT_SIGN_VECTORS[self.name]]
        for r in recs:
            with self.subTest(count=r["count"]):
                t0 = time.time()
                set_randombytes_hook(NistCtrDrbg(r["seed"]).random_bytes)
                try:
                    pk, sk = ps.keypair()
                    t1 = time.time()
                    sig = ps.sign(r["msg"], sk)
                finally:
                    set_randombytes_hook(None)
                t2 = time.time()
                self.assertEqual(pk, r["pk"], "public key differs from the KAT")
                self.assertEqual(sk, r["sk"], "secret key differs from the KAT")
                self.assertEqual(sig, r["sm"][: ps.BYTES], "signature differs from the KAT")
                self.assertIs(ps.verify(sig, r["msg"], pk), True)
                print("\n  sqisign %s KAT %d: keypair %.1f s, sign %.1f s" % (self.name, r["count"], t1 - t0,
                                                                            t2 - t1), end="")

    def test_sign_with_kat_key_roundtrip(self):
        """System randomness: sign with the KAT secret key (no key generation), verify, tamper."""
        ps = param_set(self.name)
        r = read_rsp(KAT_FILES[self.name])[0]
        for msg in (bytes((31 + j) & 0xFF for j in range(64)), b""):
            sig = ps.sign(msg, r["sk"])
            self.assertEqual(len(sig), ps.BYTES)
            self.assertIs(ps.verify(sig, msg, r["pk"]), True)
            self.assertIs(ps.verify(sig, msg + b"!", r["pk"]), False)
            bad = bytearray(sig)
            bad[ps.BYTES // 2] ^= 0x10
            self.assertIs(ps.verify(bytes(bad), msg, r["pk"]), False)
            # signing is randomised: a second signature differs but verifies as well
        sig2 = ps.sign(b"", r["sk"])
        self.assertNotEqual(sig, sig2)
        self.assertIs(ps.verify(sig2, b"", r["pk"]), True)

    def test_fresh_keypair_roundtrip(self):
        """System randomness: fresh key pair, sign, verify."""
        ps = param_set(self.name)
        pk, sk = ps.keypair()
        self.assertEqual((len(pk), len(sk)), (ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES))
        self.assertEqual(sk[: ps.PUBLICKEYBYTES], pk)
        msg = b"libnewciphers sqisign round trip"
        sig = ps.sign(msg, sk)
        self.assertIs(ps.verify(sig, msg, pk), True)
        self.assertIs(ps.verify(sig, msg[:-1], pk), False)


class TestLvl1Verify(VerifyKatMixin, unittest.TestCase):
    name = "lvl1"


class TestLvl3Verify(VerifyKatMixin, unittest.TestCase):
    name = "lvl3"


class TestLvl5Verify(VerifyKatMixin, unittest.TestCase):
    name = "lvl5"


class TestLvl1Sign(SignKatMixin, unittest.TestCase):
    name = "lvl1"


class TestLvl3Sign(SignKatMixin, unittest.TestCase):
    name = "lvl3"


class TestLvl5Sign(SignKatMixin, unittest.TestCase):
    name = "lvl5"


if __name__ == "__main__":
    unittest.main()
