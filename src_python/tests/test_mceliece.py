"""Tests of newciphers.mceliece (counterpart of ../tests/test_mceliece.c).

Run from src_python:   python -m unittest tests.test_mceliece

newciphers.mceliece is native only (no pure-Python port yet): every test here runs the C
library through the Python API and is skipped when the backend is ``pure`` or the library cannot
be loaded.

1. KAT, as the C test does it: the NIST AES-256 CTR_DRBG seeded with the bytes 00..2F yields the
   seeds of the official round-4 known answers (mceliece-kat-20221023.tar.gz); for each seed the
   DRBG is installed as the RNG hook and keypair and encaps run. The fields are compared with
   ../tests/kat/mceliece/kat_<set>.txt (seed, ct, ss copied from the official file, pk and sk as
   SHA-256). The default run checks the first 2 records of each set; ``NC_FULL_KAT=1`` checks
   all 10 and also the SHA-256 of the regenerated .rsp text against the official file's.
2. Sizes, round trip, implicit rejection, wrong lengths, and the padding checks of
   mceliece6960119{,f}.
"""

import hashlib
import os
import unittest

from newciphers import backend
from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook
from newciphers import mceliece

FULL = os.environ.get("NC_FULL_KAT") == "1"
KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "mceliece")
)
# (parameter set, digest file, sizes of include/nc_mceliece.h)
SETS = (
    ("348864", "kat_348864.txt", (261120, 6492, 96, 32)),
    ("348864f", "kat_348864f.txt", (261120, 6492, 96, 32)),
    ("460896", "kat_460896.txt", (524160, 13608, 156, 32)),
    ("460896f", "kat_460896f.txt", (524160, 13608, 156, 32)),
    ("6688128", "kat_6688128.txt", (1044992, 13932, 208, 32)),
    ("6688128f", "kat_6688128f.txt", (1044992, 13932, 208, 32)),
    ("6960119", "kat_6960119.txt", (1047319, 13948, 194, 32)),
    ("6960119f", "kat_6960119f.txt", (1047319, 13948, 194, 32)),
    ("8192128", "kat_8192128.txt", (1357824, 14120, 208, 32)),
    ("8192128f", "kat_8192128f.txt", (1357824, 14120, 208, 32)),
)


def read_digest_file(name):
    """The format of ../tests/kat/mceliece/tools/digest_rsp.py: header, then records."""
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        lines = f.read().split("\n")
    head = {}
    for line in lines[1:4]:
        key, val = line.split(" = ")
        head[key] = val
    records, cur = [], None
    for line in lines[4:]:
        if not line:
            continue
        key, val = line.split(" = ")
        if key == "count":
            cur = {"count": int(val)}
            records.append(cur)
        else:
            cur[key] = val
    assert len(records) == int(head["records"])
    return lines[0], head, records


def native_or_skip(test):
    if backend.current() == "pure":
        test.skipTest("newciphers.mceliece has no pure-Python port (native only)")
    if not backend.native_available():
        test.skipTest("native library not available: %s" % backend.native_error())


class TestMcElieceKat(unittest.TestCase):
    def setUp(self):
        native_or_skip(self)

    def tearDown(self):
        set_randombytes_hook(None)

    def test_kat(self):
        for ps, name, _ in SETS:
            with self.subTest(ps=ps):
                o = getattr(mceliece, "mceliece_" + ps)
                header, head, records = read_digest_file(name)
                self.assertEqual(header, "# kem/mceliece%s" % ps)
                master = NistCtrDrbg(bytes(range(48)))
                seeds = [master.random_bytes(48) for _ in records]
                n = len(records) if FULL else 2
                h = hashlib.sha256(("%s\n\n" % header).encode("ascii"))
                for i in range(n):
                    rec = records[i]
                    self.assertEqual(seeds[i].hex().upper(), rec["seed"], "%s KAT %d seed" % (ps, i))
                    set_randombytes_hook(NistCtrDrbg(seeds[i]).random_bytes)
                    pk, sk = o.keypair()
                    ct, ss = o.encaps(pk)
                    set_randombytes_hook(None)
                    self.assertEqual(hashlib.sha256(pk).hexdigest(), rec["pk_sha256"], "%s KAT %d pk" % (ps, i))
                    self.assertEqual(hashlib.sha256(sk).hexdigest(), rec["sk_sha256"], "%s KAT %d sk" % (ps, i))
                    self.assertEqual(ct.hex().upper(), rec["ct"], "%s KAT %d ct" % (ps, i))
                    self.assertEqual(ss.hex().upper(), rec["ss"], "%s KAT %d ss" % (ps, i))
                    self.assertEqual(o.decaps(ct, sk), ss, "%s KAT %d decaps" % (ps, i))
                    h.update(("count = %d\n" % i).encode("ascii"))
                    for label, value in (("seed", seeds[i]), ("pk", pk), ("sk", sk), ("ct", ct), ("ss", ss)):
                        h.update(("%s = %s\n" % (label, value.hex().upper())).encode("ascii"))
                    h.update(b"\n")
                if n == len(records):
                    self.assertEqual(h.hexdigest(), head["rsp_sha256"], "%s: digest of the whole .rsp" % ps)


class TestMcElieceProperties(unittest.TestCase):
    def setUp(self):
        native_or_skip(self)

    def test_sizes_round_trip_rejection(self):
        for ps, _, sizes in SETS:
            with self.subTest(ps=ps):
                o = getattr(mceliece, "mceliece_" + ps)
                self.assertEqual((o.PUBLICKEYBYTES, o.SECRETKEYBYTES, o.CIPHERTEXTBYTES, o.BYTES), sizes)
                pk, sk = o.keypair()
                ct, ss = o.encaps(pk)
                self.assertEqual((len(pk), len(sk), len(ct), len(ss)), sizes)
                self.assertEqual(o.decaps(ct, sk), ss)
                bad = bytes([ct[0] ^ 1]) + ct[1:]
                rejected = o.decaps(bad, sk)
                self.assertEqual(len(rejected), 32)
                self.assertNotEqual(rejected, ss)
                self.assertEqual(o.decaps(bad, sk), rejected)       # deterministic
                for args, fn in (((pk[:-1],), o.encaps), ((ct[:-1], sk), o.decaps), ((ct, sk + b"\0"), o.decaps)):
                    with self.assertRaises(NcError):
                        fn(*args)
                if ps.startswith("6960119"):
                    # mt = 1547 and k = 5413 are not multiples of 8: the top bits of the last
                    # ciphertext byte and of the last byte of every public-key row are padding
                    with self.assertRaises(NcError):
                        o.decaps(ct[:-1] + bytes([ct[-1] | 0x80]), sk)
                    row = 677
                    badpk = bytearray(pk)
                    badpk[row - 1] |= 0x80
                    with self.assertRaises(NcError):
                        o.encaps(bytes(badpk))


if __name__ == "__main__":
    unittest.main()
