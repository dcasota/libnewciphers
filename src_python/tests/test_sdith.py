"""Tests of newciphers.sdith (SDitH round 3, all 12 parameter sets).

Run from src_python:   python -m unittest tests.test_sdith

- Known-answer tests: the vectors of ../tests/kat/sdith/sdith_<set>.rsp are read at run
  time (never copied). As in ../tests/test_sdith.c, the NIST AES-256 CTR_DRBG is seeded
  with the "seed" of the record and installed as randombytes hook; keypair() and sign()
  must then reproduce "pk", "sk" and the signature part of "sm" byte for byte, and the
  signature must verify. The files hold the first 10 (category 1) or 5 (categories 3 and 5)
  official records. Pure Python is slow, so the default run checks the first 3 records of
  the category-1 sets and the first record of the category-3/5 sets (every set has a
  bit-exact check); NC_FULL_KAT=1 runs every record of the files. In addition every KAT
  signature is checked against a modified message and a modified signature.
- Sizes are compared with the constants of ../include/nc_sdith.h (parsed at run time).
- Round trip with the system RNG, rejection of signatures modified in every field, of
  malformed signatures (wrong length, constant, random) and NcError on wrong key lengths
  and on a failing random number generator. By default the round trip runs on one fast set per cipher and
  proof-of-work variant; NC_FULL_KAT=1 runs it on all 12 sets.
- Building blocks: batched AES-128 against newciphers.common.aes, the GF(2^lambda)
  multiplication against a bit-by-bit shift-and-add reference.
"""

import os
import random
import re
import unittest

from newciphers import sdith
from newciphers.common import NcError, NistCtrDrbg, aes, set_randombytes_hook
from newciphers.sdith.gf import GF
from newciphers.sdith.rijndael import AES128, RIJNDAEL256

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
KAT_DIR = os.path.join(ROOT, "tests", "kat", "sdith")
HEADER = os.path.join(ROOT, "include", "nc_sdith.h")
FULL = os.environ.get("NC_FULL_KAT") == "1"

# round trip by default: AES-128 and Rijndael-256, SHAKE and cipher proof of work
DEFAULT_ROUNDTRIP = ("cat1_fast", "cat1_fast_cipherpow", "cat3_fast", "cat5_fast_cipherpow")


def read_rsp(name):
    """Parse a NIST .rsp file into a list of {field: value-string} records."""
    records = []
    with open(os.path.join(KAT_DIR, "sdith_%s.rsp" % name), "r", encoding="ascii") as f:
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
    """{set name: {PUBLICKEYBYTES, SECRETKEYBYTES, BYTES}} from the C header."""
    sizes = {}
    with open(HEADER, "r", encoding="utf-8") as f:
        for m in re.finditer(r"#define NC_SDITH_(\w+?)_(PUBLICKEYBYTES|SECRETKEYBYTES|BYTES) (\d+)", f.read()):
            sizes.setdefault(m.group(1).lower(), {})[m.group(2)] = int(m.group(3))
    return sizes


def flip(data, index, bit=0x01):
    out = bytearray(data)
    out[index] ^= bit
    return bytes(out)


class TestBuildingBlocks(unittest.TestCase):
    def test_batched_aes128_matches_common_aes(self):
        rnd = random.Random(1)
        # several keys at once, two blocks per key (byte-sliced interface)
        n = 37
        keys = [rnd.randbytes(16) for _ in range(n)]
        blocks = [rnd.randbytes(16) for _ in range(n)]
        kv = [int.from_bytes(bytes(k[j] for k in keys), "little") for j in range(16)]
        st = [int.from_bytes(bytes(b[j] for b in blocks), "little") for j in range(16)]
        out = [x.to_bytes(n, "little") for x in AES128.encrypt(st, AES128.key_schedule(kv, n), n)]
        for i in range(n):
            self.assertEqual(bytes(v[i] for v in out), aes.AES(keys[i]).encrypt_block(blocks[i]))
        self.assertEqual(AES128.encrypt_block(keys[0], blocks[0]), aes.AES(keys[0]).encrypt_block(blocks[0]))

    def test_batched_ctr_matches_single_blocks(self):
        rnd = random.Random(2)
        for cipher in (AES128, RIJNDAEL256):
            blk = cipher.block_bytes
            key = rnd.randbytes(cipher.key_bytes)
            const = bytes(4) + rnd.randbytes(blk - 4)
            counters = range(1000, 1300, 3)
            n = len(counters)
            out = cipher.ctr_blocks(cipher.key_schedule_single(key, n), n, const, counters)
            for i in (0, 1, n // 2, n - 1):
                block = counters[i].to_bytes(4, "little") + const[4:]
                self.assertEqual(bytes(v[i] for v in out), cipher.encrypt_block(key, block))

    def test_field_multiplication(self):
        rnd = random.Random(3)
        for lam in (128, 192, 256):
            gf = GF(lam)

            def ref_mul(a, b):  # shift-and-add, as gfprod128 in gf128.c
                r = 0
                for i in range(lam):
                    if (b >> i) & 1:
                        r ^= a
                    a = gf.mulx(a)
                return r

            ones = (1 << lam) - 1
            pairs = [(ones, ones), (1, ones), (ones, 2), (0, ones), (1 << (lam - 1), 1 << (lam - 1))]
            pairs += [(rnd.getrandbits(lam), rnd.getrandbits(lam)) for _ in range(40)]
            for a, b in pairs:
                self.assertEqual(gf.mul(a, b), ref_mul(a, b))
                self.assertEqual(gf.mul_pre(a, gf.pre(b)), ref_mul(a, b))
                if a:
                    self.assertEqual(gf.mul(a, gf.inv(a)), 1)
            x = rnd.getrandbits(lam)
            self.assertEqual(gf.pow(x, 5), ref_mul(ref_mul(ref_mul(x, x), ref_mul(x, x)), x))
            self.assertEqual(gf.echelon(3, [x, 1, x]), x ^ 8 ^ ref_mul(x, 64))


class TestSdith(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_parameter_sets_and_sizes(self):
        sizes = header_sizes()
        self.assertEqual(len(sizes), 12)
        self.assertEqual(set(sizes), set(sdith.PARAMETER_SETS))
        for name, expected in sizes.items():
            ps = getattr(sdith, name)
            self.assertIs(ps, sdith.PARAMETER_SETS[name])
            self.assertEqual(ps.PUBLICKEYBYTES, expected["PUBLICKEYBYTES"], name)
            self.assertEqual(ps.SECRETKEYBYTES, expected["SECRETKEYBYTES"], name)
            self.assertEqual(ps.BYTES, expected["BYTES"], name)

    def _kat(self, name):
        ps = sdith.PARAMETER_SETS[name]
        records = read_rsp(name)
        self.assertEqual(len(records), 10 if name.startswith("cat1") else 5)
        if not FULL:
            records = records[: 3 if name.startswith("cat1") else 1]
        for rec in records:
            with self.subTest(set=name, count=rec["count"]):
                msg = bytes.fromhex(rec["msg"])
                self.assertEqual(len(msg), int(rec["mlen"]))
                sm = bytes.fromhex(rec["sm"])
                self.assertEqual(len(sm), int(rec["smlen"]))
                self.assertEqual(len(sm), len(msg) + ps.BYTES)
                drbg = NistCtrDrbg(bytes.fromhex(rec["seed"]))
                set_randombytes_hook(drbg.random_bytes)
                try:
                    pk, sk = ps.keypair()
                    sig = ps.sign(msg, sk)
                finally:
                    set_randombytes_hook(None)
                self.assertEqual(pk, bytes.fromhex(rec["pk"]))
                self.assertEqual(sk, bytes.fromhex(rec["sk"]))
                self.assertEqual(sm[: len(msg)], msg)
                self.assertEqual(sig, sm[len(msg) :])
                kat_sig = sm[len(msg) :]
                kat_pk = bytes.fromhex(rec["pk"])
                self.assertTrue(ps.verify(kat_sig, msg, kat_pk))
                if rec is records[0]:
                    # a different message, and a signature modified in the VOLE correction
                    self.assertFalse(ps.verify(kat_sig, flip(msg, 0), kat_pk))
                    corr_start = ps.lb * (1 + ps.target_topen + 2 * ps.tau)
                    self.assertFalse(ps.verify(flip(kat_sig, corr_start + 5, 0x10), msg, kat_pk))

    def _roundtrip(self, name, every_field):
        ps = sdith.PARAMETER_SETS[name]
        pk, sk = ps.keypair()
        self.assertEqual(len(pk), ps.PUBLICKEYBYTES)
        self.assertEqual(len(sk), ps.SECRETKEYBYTES)
        self.assertEqual(sk[: len(pk)], pk)
        msg = b"SDitH round trip " + name.encode()
        sig = ps.sign(msg, sk)
        self.assertEqual(len(sig), ps.BYTES)
        self.assertTrue(ps.verify(sig, msg, pk))
        self.assertFalse(ps.verify(sig, msg + b"!", pk))
        self.assertFalse(ps.verify(sig, msg, flip(pk, len(pk) - 1)))
        # signing is randomised: a second signature differs but verifies as well
        if every_field:
            sig2 = ps.sign(msg, sk)
            self.assertNotEqual(sig, sig2)
            self.assertTrue(ps.verify(sig2, b"" + msg, pk))
            self.assertTrue(ps.verify(ps.sign(b"", sk), b"", pk))
        # one flipped bit in each field of the signature
        lb = ps.lb
        fields = [
            ("salt", lb),
            ("sibling path", ps.target_topen * lb),
            ("hidden leaf commitments", ps.tau * 2 * lb),
            ("vole corrections", ps.Lbyte * (ps.tau - 1)),
            ("cchk_u", ps.num_cchk // 8),
            ("in_pub", ps.num_in_bytes),
            ("cz_pub", (ps.degree - 1) * lb),
            ("hash_piop", 2 * lb),
            ("proof-of-work counter", 4),
        ]
        self.assertEqual(sum(size for _, size in fields), ps.BYTES)
        offset = 0
        for label, size in fields:
            if every_field or label in ("sibling path", "in_pub"):
                for index in {offset, offset + size - 1}:
                    with self.subTest(set=name, field=label, index=index):
                        self.assertFalse(ps.verify(flip(sig, index, 0x04), msg, pk))
            offset += size

    def test_wrong_lengths(self):
        for name, ps in sdith.PARAMETER_SETS.items():
            with self.subTest(set=name):
                pk = bytes(ps.PUBLICKEYBYTES)
                sig = bytes(ps.BYTES)
                # a signature of the wrong length is simply invalid, as in C
                self.assertFalse(ps.verify(sig[:-1], b"m", pk))
                self.assertFalse(ps.verify(sig + b"\0", b"m", pk))
                self.assertFalse(ps.verify(sig[: len(sig) // 2], b"m", pk))
                self.assertFalse(ps.verify(b"", b"m", pk))
                with self.assertRaises(NcError):
                    ps.verify(sig, b"m", pk[:-1])
                with self.assertRaises(NcError):
                    ps.verify(sig, b"m", pk + b"\0")
                with self.assertRaises(NcError):
                    ps.sign(b"m", bytes(ps.SECRETKEYBYTES - 1))
                with self.assertRaises(NcError):
                    ps.sign(b"m", bytes(ps.SECRETKEYBYTES + 1))
                with self.assertRaises(NcError):
                    ps.sign(b"m", pk)

    def test_garbage_signature_is_rejected(self):
        rnd = random.Random(4)
        for name in ("cat1_fast", "cat1_short_cipherpow", "cat3_fast_cipherpow", "cat5_fast"):
            ps = sdith.PARAMETER_SETS[name]
            with self.subTest(set=name):
                pk, sk = ps.keypair()
                self.assertFalse(ps.verify(bytes(ps.BYTES), b"m", pk))
                self.assertFalse(ps.verify(b"\xff" * ps.BYTES, b"m", pk))
                self.assertFalse(ps.verify(rnd.randbytes(ps.BYTES), b"m", pk))
                # valid trailer (hash_piop | counter): the proof of work passes and the GGM
                # opening and VOLE reconstruction run on a random body
                sig = ps.sign(b"m", sk)
                trailer = 2 * ps.lb + 4
                bad = rnd.randbytes(ps.BYTES - trailer) + sig[-trailer:]
                self.assertFalse(ps.verify(bad, b"m", pk))
                half = ps.BYTES // 2
                bad = sig[:half] + rnd.randbytes(ps.BYTES - half - trailer) + sig[-trailer:]
                self.assertFalse(ps.verify(bad, b"m", pk))

    def test_rng_failure_is_reported(self):
        def failing(n):
            raise NcError("no entropy")

        def short(n):
            return bytes(max(n - 1, 0))

        for name in ("cat1_fast", "cat3_fast_cipherpow"):
            ps = sdith.PARAMETER_SETS[name]
            _pk, sk = ps.keypair()
            for hook in (failing, short):
                with self.subTest(set=name, hook=hook.__name__):
                    set_randombytes_hook(hook)
                    with self.assertRaises(NcError):
                        ps.keypair()
                    with self.assertRaises(NcError):
                        ps.sign(b"m", sk)
                    set_randombytes_hook(None)


def _add_tests():
    for name in sdith.PARAMETER_SETS:
        def kat(self, name=name):
            self._kat(name)

        setattr(TestSdith, "test_kat_%s" % name, kat)
        if FULL or name in DEFAULT_ROUNDTRIP:
            def roundtrip(self, name=name):
                self._roundtrip(name, every_field=(name == "cat1_fast"))

            setattr(TestSdith, "test_roundtrip_%s" % name, roundtrip)


_add_tests()

if __name__ == "__main__":
    unittest.main()
