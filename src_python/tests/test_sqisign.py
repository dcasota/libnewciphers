"""Tests of newciphers.sqisign (SQIsign "nist-v3", levels 1, 3 and 5).

Run from src_python:   python -m unittest tests.test_sqisign

Expected values come from the known-answer files in ../tests/kat/sqisign (read at run time, never
copied): complete copies of upstream's PQCsignKAT_*.rsp (100 vectors per level), the same ones the C test
(../tests/test_sqisign.c) reproduces.  As there, the NIST AES-256 CTR_DRBG is seeded with the "seed"
field and installed as the randombytes hook; keypair() and sign() must then reproduce pk, sk and the
signature (sm = sig || msg) bit for bit.

Pure Python is slow (see the README), so the default run uses the first vectors only: 3 / 2 / 1 vectors
of lvl1 / lvl3 / lvl5 through keypair() + sign() (bit-exact pk, sk, signature) and the first 5 stored
signatures per level through verify().  NC_FULL_KAT=1 runs all 100 vectors of every level through both
(about an hour).
"""

import os
import re
import threading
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
DEFAULT_SIGN_VECTORS = {"lvl1": 3, "lvl3": 2, "lvl5": 1}
# number of stored KAT signatures verified by default
DEFAULT_VERIFY_VECTORS = 5
# layout: FP_ENCODED_BYTES, RESPONSE_BYTES
LAYOUT = {"lvl1": (41, 25), "lvl3": (64, 38), "lvl5": (84, 51)}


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


def param_set_prime(name):
    return {"lvl1": 3 * 2 ** 324 - 1, "lvl3": 27 * 2 ** 500 - 1, "lvl5": 17 * 2 ** 664 - 1}[name]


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
        recs = read_rsp(KAT_FILES[self.name])
        self.assertEqual(len(recs), 100)
        if not FULL:
            recs = recs[:DEFAULT_VERIFY_VECTORS]
        for r in recs:
            sig = r["sm"][: ps.BYTES]
            with self.subTest(count=r["count"]):
                self.assertIs(ps.verify(sig, r["msg"], r["pk"]), True)

    def test_verify_malformed_inputs(self):
        """Verification parses attacker-controlled data: malformed signatures and public keys give False,
        never an exception (mirrors negative() of ../tests/test_sqisign.c on a sample of positions)."""
        ps = param_set(self.name)
        fp, resp = LAYOUT[self.name]
        r = read_rsp(KAT_FILES[self.name])[2]
        sig, msg, pk = r["sm"][: ps.BYTES], r["msg"], r["pk"]
        self.assertIs(ps.verify(sig, msg, pk), True)
        mat0 = 2 * fp
        # one flipped bit per field of the signature: curve coefficient (re, im), the four matrix entries
        # (low byte, a middle byte, and bit 2 of the last byte: the top two bits of an entry are the only
        # bits the specification's verification may ignore), challenge, hints
        positions = [(1, 0), (fp + 2, 3)]
        for e in range(4):
            positions += [(mat0 + e * resp, 1), (mat0 + e * resp + resp // 2, 5), (mat0 + e * resp + resp - 1, 2)]
        positions += [(mat0 + 4 * resp, 0), (ps.BYTES - 3, 7), (ps.BYTES - 2, 0), (ps.BYTES - 1, 3)]
        if self.name != "lvl1" and not FULL:
            positions = positions[::3]
        for pos, bit in positions:
            bad = bytearray(sig)
            bad[pos] ^= 1 << bit
            with self.subTest(sig_byte=pos, bit=bit):
                self.assertIs(ps.verify(bytes(bad), msg, pk), False)
        # non-canonical field coordinates (>= p) in the public key and in the signature
        for part in range(4):
            s, k = bytearray(sig), bytearray(pk)
            dst = k if part < 2 else s
            off = (part & 1) * fp
            dst[off:off + fp] = b"\xff" * fp
            with self.subTest(non_canonical=part):
                self.assertIs(ps.verify(bytes(s), msg, bytes(k)), False)
        # special curve coefficients A = 0, 2 (singular), p - 2 (singular) in the public key / signature
        p = param_set_prime(self.name)
        for which in ("pk", "sig"):
            for a in (0, 2, p - 2):
                s, k = bytearray(sig), bytearray(pk)
                dst = k if which == "pk" else s
                dst[: 2 * fp] = a.to_bytes(fp, "little") + bytes(fp)
                with self.subTest(special=which, A=min(a, 3)):
                    self.assertIs(ps.verify(bytes(s), msg, bytes(k)), False)
        # hint bytes with out-of-range looking values
        for pos_from_end, target in ((2, "sig"), (1, "sig"), (1, "pk")):
            for val in (0, 0x7F, 0x80, 0xFF):
                s, k = bytearray(sig), bytearray(pk)
                dst = k if target == "pk" else s
                if dst[-pos_from_end] == val:
                    continue
                dst[-pos_from_end] = val
                with self.subTest(hint=target, pos=pos_from_end, val=val):
                    self.assertIs(ps.verify(bytes(s), msg, bytes(k)), False)
        # constant fillings of both inputs together
        for fill in (0x00, 0xFF, 0x01, 0x80):
            self.assertIs(ps.verify(bytes([fill]) * ps.BYTES, msg, bytes([fill]) * ps.PUBLICKEYBYTES), False)

    def test_strict_decoding(self):
        """The checked decoders flag a coordinate >= p; the plain (upstream) decoders map it to 0."""
        from newciphers.sqisign._loader import load
        v = load(int(self.name[3:]), "verify")
        fp, _ = LAYOUT[self.name]
        r = read_rsp(KAT_FILES[self.name])[0]
        ps = param_set(self.name)
        sig, pk = r["sm"][: ps.BYTES], r["pk"]
        self.assertIs(v.public_key_from_bytes_checked(pk)[0], True)
        self.assertIs(v.signature_from_bytes_checked(sig)[0], True)
        for part in range(2):
            bad = bytearray(pk)
            bad[part * fp:(part + 1) * fp] = b"\xff" * fp
            zero = bytearray(pk)
            zero[part * fp:(part + 1) * fp] = bytes(fp)
            ok, dec = v.public_key_from_bytes_checked(bytes(bad))
            self.assertIs(ok, False)
            self.assertEqual(v.public_key_to_bytes(dec), bytes(zero))
            bad = bytearray(sig)
            bad[part * fp:(part + 1) * fp] = b"\xff" * fp
            self.assertIs(v.signature_from_bytes_checked(bytes(bad))[0], False)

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
        # a signature of the wrong length is simply not valid (PORTING.md), as in C
        self.assertIs(ps.verify(sig[:-1], msg, pk), False)
        self.assertIs(ps.verify(sig + b"\x00", msg, pk), False)
        self.assertIs(ps.verify(b"", msg, pk), False)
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

    def test_malformed_secret_keys(self):
        """Signing with a malformed or inconsistent secret key raises NcError: no foreign exception, no
        endless loop, no signature that does not verify."""
        ps = param_set(self.name)
        fp, _ = LAYOUT[self.name]
        r = read_rsp(KAT_FILES[self.name])[1]
        sk = r["sk"]
        msg = b"malformed secret key test"
        for fill in (0x00, 0xFF, 0x55):
            with self.subTest(fill=fill), self.assertRaises(NcError):
                ps.sign(msg, bytes([fill]) * ps.SECRETKEYBYTES)
        o_n = ps.PUBLICKEYBYTES
        o_x, o_y, o_m = o_n + fp, o_n + 2 * fp, o_n + 3 * fp
        # structural validation: norm, x, y (fast)
        for k, off in enumerate((o_n, o_n + 7, o_x + 1, o_x + 9, o_y, o_y + 11)):
            bad = bytearray(sk)
            bad[off] ^= 1 << (k % 8)
            with self.subTest(sk_byte=off), self.assertRaises(NcError):
                ps.sign(msg, bytes(bad))
        # not visible to the structural validation (a different but valid curve coefficient; a matrix
        # entry changed in a low bit): caught because the signature is verified before it is returned
        offs = (3, o_m) if (self.name == "lvl1" or FULL) else (o_m,)
        for off in offs:
            bad = bytearray(sk)
            bad[off] ^= 2
            with self.subTest(sk_byte=off), self.assertRaises(NcError):
                ps.sign(msg, bytes(bad))

    def test_rng_failure(self):
        ps = param_set(self.name)
        r = read_rsp(KAT_FILES[self.name])[0]

        def broken(n):
            raise NcError("no randomness")

        set_randombytes_hook(broken)
        try:
            with self.assertRaises(NcError):
                ps.keypair()
            with self.assertRaises(NcError):
                ps.sign(b"x", r["sk"])
        finally:
            set_randombytes_hook(None)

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


class TestThreads(unittest.TestCase):
    def test_prng_state_is_per_thread(self):
        """The PRNG root seed is thread-local: seeding in one thread does not change (or seed) another."""
        from newciphers.sqisign._loader import load
        prng = load(1, "prng")
        prng.prng_seed()
        try:
            mine = prng.default_domain().random_bytes(16)
            result = {}

            def worker():
                try:
                    prng.default_domain()
                    result["unseeded"] = False
                except NcError:
                    result["unseeded"] = True
                prng.prng_seed()
                result["bytes"] = prng.prng_domain_seed(prng.DS_DEFAULT_DOMAIN).random_bytes(16)
                prng.prng_clear()

            t = threading.Thread(target=worker)
            t.start()
            t.join()
            self.assertIs(result["unseeded"], True)
            # this thread's root is untouched by the other thread's seed/clear
            again = prng.prng_domain_seed(prng.DS_DEFAULT_DOMAIN).random_bytes(16)
            self.assertEqual(again, mine)
            self.assertNotEqual(result["bytes"], mine)
        finally:
            prng.prng_clear()

    def test_concurrent_signing(self):
        """Two threads sign at the same time with the same key; both signatures verify and differ."""
        ps = sqisign.lvl1
        r = read_rsp(KAT_FILES["lvl1"])[0]
        out = [None, None]

        def worker(i):
            out[i] = ps.sign(b"thread %d" % i, r["sk"])

        ts = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        for i in range(2):
            self.assertIsNotNone(out[i])
            self.assertIs(ps.verify(out[i], b"thread %d" % i, r["pk"]), True)
        self.assertNotEqual(out[0], out[1])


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
