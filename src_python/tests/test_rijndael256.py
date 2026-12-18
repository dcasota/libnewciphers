"""Tests of newciphers.rijndael256 (counterpart of ../tests/test_rijndael256.c).

Run from src_python:   python -m unittest tests.test_rijndael256

1. Published vector (Gladman's Rijndael set, as shipped in Bouncy Castle RijndaelTest #21),
   the same constant the C test uses.
2. ../tests/kat/rijndael256/ecb_vk.txt, ecb_vt.txt, ecb_tbl.txt (576 vectors, read at run time).
3. 1000-fold iterated encryption chain (reference value from the C test), round trips,
   batched encryption against single blocks, argument checks.
"""

import os
import random
import unittest

from newciphers.common import NcError
from newciphers import rijndael256 as rj
from newciphers.rijndael256 import Rijndael256

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "rijndael256")
)
H = bytes.fromhex


def read_kat(name):
    """Yield (key, pt, ct); KEY / PT given once in the header stay valid (as in the C test)."""
    key = pt = bytes(32)
    out = []
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            line = line.strip()
            if line.startswith("KEY="):
                key = H(line[4:])
            elif line.startswith("PT="):
                pt = H(line[3:])
            elif line.startswith("CT="):
                out.append((key, pt, H(line[3:])))
    return out


class TestRijndael256(unittest.TestCase):
    def test_constants(self):
        self.assertEqual((rj.BLOCKBYTES, rj.KEYBYTES, rj.ROUNDS), (32, 32, 14))

    def test_published_vector(self):
        key = H("2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfe")
        pt = H("3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8")
        exp = H("a49406115dfb30a40418aafa4869b7c6a886ff31602a7dd19c889dc64f7e4e7a")
        c = Rijndael256(key)
        self.assertEqual(c.encrypt_block(pt), exp)
        self.assertEqual(c.decrypt_block(exp), pt)
        self.assertEqual(c.encrypt_blocks(pt * 3), exp * 3)

    def _run_file(self, name, expected_count):
        vectors = read_kat(name)
        self.assertEqual(len(vectors), expected_count)
        for i, (key, pt, ct) in enumerate(vectors):
            ctx = rj.rijndael256_init(key)
            self.assertEqual(rj.rijndael256_encrypt_block(ctx, pt), ct, "%s #%d encrypt" % (name, i + 1))
            self.assertEqual(rj.rijndael256_decrypt_block(ctx, ct), pt, "%s #%d decrypt" % (name, i + 1))
            # the batched code path must agree as well
            self.assertEqual(ctx.encrypt_blocks(pt + pt), ct + ct, "%s #%d batched" % (name, i + 1))

    def test_kat_ecb_vk(self):
        self._run_file("ecb_vk.txt", 256)

    def test_kat_ecb_vt(self):
        self._run_file("ecb_vt.txt", 256)

    def test_kat_ecb_tbl(self):
        self._run_file("ecb_tbl.txt", 64)

    def test_iterated_chain(self):
        c = Rijndael256(bytes(range(32)))
        x = bytes(32)
        for _ in range(1000):
            x = c.encrypt_block(x)
        self.assertEqual(x, H("5577542b847d3417be4008e5288f7efbcbb6a626a23733898610d30cff4be40a"))
        for _ in range(1000):
            x = c.decrypt_block(x)
        self.assertEqual(x, bytes(32))

    def test_round_trip_and_batch(self):
        rng = random.Random(0x0123456789ABCDEF)
        for _ in range(200):
            key = rng.randbytes(32)
            pt = rng.randbytes(32)
            c = Rijndael256(key)
            ct = c.encrypt_block(pt)
            self.assertNotEqual(ct, pt)
            self.assertEqual(c.decrypt_block(ct), pt)
        c = Rijndael256(rng.randbytes(32))
        for nblocks in (0, 1, 2, 3, 17, 1024, 1025, 2100):
            data = rng.randbytes(32 * nblocks)
            single = b"".join(c.encrypt_block(data[i : i + 32]) for i in range(0, len(data), 32))
            self.assertEqual(c.encrypt_blocks(data), single)

    def test_bad_arguments(self):
        for n in (0, 16, 24, 31, 33, 64):
            with self.assertRaises(NcError):
                Rijndael256(bytes(n))
            with self.assertRaises(NcError):
                rj.rijndael256_init(bytes(n))
        with self.assertRaises(NcError):
            rj.rijndael256_init(None)
        c = Rijndael256(bytes(32))
        for n in (0, 16, 31, 33):
            with self.assertRaises(NcError):
                c.encrypt_block(bytes(n))
            with self.assertRaises(NcError):
                c.decrypt_block(bytes(n))
        with self.assertRaises(NcError):
            c.encrypt_blocks(bytes(33))
        with self.assertRaises(NcError):
            rj.rijndael256_encrypt_block(object(), bytes(32))

    def test_clear(self):
        c = rj.rijndael256_init(bytes(32))
        rj.rijndael256_clear(c)
        with self.assertRaises(NcError):
            c.encrypt_block(bytes(32))
        with self.assertRaises(NcError):
            c.decrypt_block(bytes(32))
        with self.assertRaises(NcError):
            c.encrypt_blocks(bytes(64))


if __name__ == "__main__":
    unittest.main()
