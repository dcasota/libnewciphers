"""Tests of newciphers.mqom (MQOM v3, NIST round 3), all six category-1 parameter sets.

Run from src_python:   python -m unittest tests.test_mqom

Known-answer vectors: ../tests/kat/mqom/PQCsignKAT_<set>.rsp (read at run time, never copied).
As in ../tests/test_mqom.c, the NIST AES-256 CTR_DRBG is seeded with the "seed" field of each
vector and feeds keypair() and sign(); pk, sk and the signature (sm = msg || sig) must match
byte for byte, and the signature must verify.

The KAT files hold 3 vectors per parameter set; all of them are fast enough to run by default
(N = 3 = the full set, so NC_FULL_KAT=1 changes nothing for MQOM).
"""

import os
import re
import unittest

from newciphers import mqom
from newciphers.common import NcError, NistCtrDrbg, aes, set_randombytes_hook
from newciphers.mqom import _fields, _sym

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
KAT_DIR = os.path.join(ROOT, "tests", "kat", "mqom")
HEADER = os.path.join(ROOT, "include", "nc_mqom.h")

SETS = [
    "cat1_gf16_fast_ct",
    "cat1_gf16_fast_ot",
    "cat1_gf16_short_ct",
    "cat1_gf16_short_ot",
    "cat1_gf2_shorter_ct",
    "cat1_gf2_shorter_ot",
]

# Every vector of the trimmed KAT files is run by default; the switch is kept for uniformity.
KAT_VECTORS = None if os.environ.get("NC_FULL_KAT") == "1" else 3


def read_rsp(name):
    records = []
    with open(os.path.join(KAT_DIR, "PQCsignKAT_%s.rsp" % name), "r", encoding="ascii") as f:
        for line in f:
            m = re.match(r"^(\w+) = (.*)$", line.strip())
            if not m:
                continue
            if m.group(1) == "count":
                records.append({})
            if records:
                records[-1][m.group(1)] = m.group(2)
    return records


def header_sizes():
    """The size macros of include/nc_mqom.h: {(SET, KIND): value}."""
    sizes = {}
    with open(HEADER, "r", encoding="utf-8") as f:
        for m in re.finditer(r"#define NC_MQOM_(\w+?)_(PUBLICKEYBYTES|SECRETKEYBYTES|BYTES) (\d+)",
                             f.read()):
            sizes[(m.group(1).lower(), m.group(2))] = int(m.group(3))
    return sizes


class TestMqomApi(unittest.TestCase):
    def test_parameter_sets_match_header(self):
        sizes = header_sizes()
        self.assertEqual(sorted({k[0] for k in sizes}), sorted(SETS))
        self.assertEqual(sorted(mqom.PARAMETER_SETS), sorted(SETS))
        for name in SETS:
            ps = getattr(mqom, name)
            self.assertIs(ps, mqom.PARAMETER_SETS[name])
            self.assertEqual(ps.PUBLICKEYBYTES, sizes[(name, "PUBLICKEYBYTES")], name)
            self.assertEqual(ps.SECRETKEYBYTES, sizes[(name, "SECRETKEYBYTES")], name)
            self.assertEqual(ps.BYTES, sizes[(name, "BYTES")], name)


class TestMqomKat(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def run_kat(self, name):
        ps = getattr(mqom, name)
        records = read_rsp(name)
        self.assertGreaterEqual(len(records), 3)
        if KAT_VECTORS is not None:
            records = records[:KAT_VECTORS]
        for rec in records:
            with self.subTest(set=name, count=rec["count"]):
                msg = bytes.fromhex(rec["msg"])
                self.assertEqual(len(msg), int(rec["mlen"]))
                sm = bytes.fromhex(rec["sm"])
                self.assertEqual(len(sm), int(rec["smlen"]))
                self.assertEqual(sm[:len(msg)], msg)
                drbg = NistCtrDrbg(bytes.fromhex(rec["seed"]))
                set_randombytes_hook(drbg.random_bytes)
                pk, sk = ps.keypair()
                sig = ps.sign(msg, sk)
                set_randombytes_hook(None)
                self.assertEqual(pk, bytes.fromhex(rec["pk"]))
                self.assertEqual(sk, bytes.fromhex(rec["sk"]))
                self.assertEqual(sig, sm[len(msg):])
                self.assertTrue(ps.verify(sig, msg, pk))

    def test_kat_cat1_gf16_fast_ct(self):
        self.run_kat("cat1_gf16_fast_ct")

    def test_kat_cat1_gf16_fast_ot(self):
        self.run_kat("cat1_gf16_fast_ot")

    def test_kat_cat1_gf16_short_ct(self):
        self.run_kat("cat1_gf16_short_ct")

    def test_kat_cat1_gf16_short_ot(self):
        self.run_kat("cat1_gf16_short_ot")

    def test_kat_cat1_gf2_shorter_ct(self):
        self.run_kat("cat1_gf2_shorter_ct")

    def test_kat_cat1_gf2_shorter_ot(self):
        self.run_kat("cat1_gf2_shorter_ot")


class TestMqomRoundTrip(unittest.TestCase):
    """System RNG: round trip, tampering and wrong lengths (as run_roundtrip in test_mqom.c)."""

    def run_roundtrip(self, name):
        ps = getattr(mqom, name)
        msg = os.urandom(35)
        pk, sk = ps.keypair()
        self.assertEqual(len(pk), ps.PUBLICKEYBYTES)
        self.assertEqual(len(sk), ps.SECRETKEYBYTES)
        sig = ps.sign(msg, sk)
        self.assertEqual(len(sig), ps.BYTES)
        self.assertTrue(ps.verify(sig, msg, pk))
        # tampered message
        bad_msg = bytes([msg[0] ^ 1]) + msg[1:]
        self.assertFalse(ps.verify(sig, bad_msg, pk))
        # tampered signature: Fiat-Shamir digest, grinding nonce, middle and end of the opening
        for pos, bit in ((0, 0x01), (50, 0x01), (len(sig) // 2, 0x10), (len(sig) - 1, 0x80)):
            bad = bytearray(sig)
            bad[pos] ^= bit
            self.assertFalse(ps.verify(bytes(bad), msg, pk), "tampered byte %d accepted" % pos)
        # another key pair does not verify it
        pk2, _sk2 = ps.keypair()
        self.assertNotEqual(pk, pk2)
        self.assertFalse(ps.verify(sig, msg, pk2))
        # wrong lengths
        with self.assertRaises(NcError):
            ps.verify(sig[:-1], msg, pk)
        with self.assertRaises(NcError):
            ps.verify(sig + b"\x00", msg, pk)
        with self.assertRaises(NcError):
            ps.verify(sig, msg, pk[:-1])
        with self.assertRaises(NcError):
            ps.sign(msg, sk[:-1])
        with self.assertRaises(NcError):
            ps.sign(msg, sk + b"\x00")
        with self.assertRaises(NcError):
            ps.sign("not bytes", sk)

    def test_roundtrip_cat1_gf16_fast_ct(self):
        self.run_roundtrip("cat1_gf16_fast_ct")

    def test_roundtrip_cat1_gf16_fast_ot(self):
        self.run_roundtrip("cat1_gf16_fast_ot")

    def test_roundtrip_cat1_gf16_short_ct(self):
        self.run_roundtrip("cat1_gf16_short_ct")

    def test_roundtrip_cat1_gf16_short_ot(self):
        self.run_roundtrip("cat1_gf16_short_ot")

    def test_roundtrip_cat1_gf2_shorter_ct(self):
        self.run_roundtrip("cat1_gf2_shorter_ct")

    def test_roundtrip_cat1_gf2_shorter_ot(self):
        self.run_roundtrip("cat1_gf2_shorter_ot")

    def test_empty_and_long_messages(self):
        ps = mqom.cat1_gf16_fast_ct
        pk, sk = ps.keypair()
        for msg in (b"", os.urandom(5000)):
            sig = ps.sign(msg, sk)
            self.assertTrue(ps.verify(sig, msg, pk))
            self.assertFalse(ps.verify(sig, msg + b"\x00", pk))

    def test_signatures_are_randomized(self):
        ps = mqom.cat1_gf16_fast_ct
        pk, sk = ps.keypair()
        self.assertNotEqual(ps.sign(b"m", sk), ps.sign(b"m", sk))


class TestMqomInternals(unittest.TestCase):
    def test_multi_key_aes_matches_common_aes(self):
        for n in (1, 2, 7, 2049):
            keys = os.urandom(16 * n)
            data = os.urandom(16 * n)
            out = _sym.ecb_multi(keys, data)
            for i in sorted({0, n // 2, n - 1}):
                expected = aes.AES(keys[16 * i:16 * i + 16]).encrypt_block(data[16 * i:16 * i + 16])
                self.assertEqual(out[16 * i:16 * i + 16], expected)

    def test_lin_ortho(self):
        s = os.urandom(48)
        out = _sym.lin_ortho(s)
        for i in range(0, 48, 16):
            left, right = s[i:i + 8], s[i + 8:i + 16]
            self.assertEqual(out[i:i + 8], bytes(a ^ b for a, b in zip(left, right)))
            self.assertEqual(out[i + 8:i + 16], left)

    def test_gf256_is_the_rijndael_field(self):
        mul = _fields.Gf256.mul
        self.assertEqual(mul(0x57, 0x83), 0xC1)          # FIPS 197, section 4.2
        self.assertEqual(mul(0x57, 0x13), 0xFE)          # FIPS 197, section 4.2.1
        for a in range(1, 256):
            self.assertEqual(mul(a, 1), a)

    def test_gf16_embedding_is_a_field_morphism(self):
        # GF(16) = GF(2)[x]/(x^4 + x + 1): the lift must respect products
        def mul16(a, b):
            r = 0
            for i in range(4):
                if (b >> i) & 1:
                    r ^= a << i
            for i in (6, 5, 4):
                if (r >> i) & 1:
                    r ^= 0b10011 << (i - 4)
            return r
        lift = _fields.GF16_LIFT
        for a in range(16):
            for b in range(16):
                self.assertEqual(_fields.Gf256.mul(lift[a], lift[b]), lift[mul16(a, b)])

    def test_gf256to2_arithmetic(self):
        ext = _fields.Gf256to2
        rnd = [int.from_bytes(os.urandom(2), "little") for _ in range(60)]
        a, b, c = rnd[0], rnd[1], rnd[2]
        self.assertEqual(ext.mul(a, 1), a)
        self.assertEqual(ext.mul(a, b), ext.mul(b, a))
        self.assertEqual(ext.mul(ext.mul(a, b), c), ext.mul(a, ext.mul(b, c)))
        self.assertEqual(ext.mul(a, b ^ c), ext.mul(a, b) ^ ext.mul(a, c))
        # X^2 = X + 32 (X is 0x0100)
        self.assertEqual(ext.mul(0x0100, 0x0100), 0x0100 ^ 32)
        u, v = rnd[:30], rnd[30:]
        expected = 0
        for x, y in zip(u, v):
            expected ^= ext.mul(x, y)
        self.assertEqual(ext.dot(u, v), expected)
        self.assertEqual(ext.parse(ext.serialize(u)), u)

    def test_row_combination_matches_scalar_arithmetic(self):
        for ext in (_fields.Gf256, _fields.Gf256to2):
            w = ext.nbytes
            n = 9
            rows_raw = [ext.parse(os.urandom((j + 1) * w)) for j in range(n)]
            rows = [ext.prep_row(ext.serialize(r)) for r in rows_raw]
            coeffs = ext.parse(os.urandom(n * w))
            coeffs[3] = 0
            expected = [0] * n
            for row, c in zip(rows_raw, coeffs):
                for j, x in enumerate(row):
                    expected[j] ^= ext.mul(c, x)
            self.assertEqual(ext.combine(rows, coeffs, n), expected)
            self.assertEqual(ext.scale(coeffs[0], rows_raw[-1]),
                             [ext.mul(coeffs[0], x) for x in rows_raw[-1]])


if __name__ == "__main__":
    unittest.main()
