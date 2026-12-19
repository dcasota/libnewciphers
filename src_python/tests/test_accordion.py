"""Tests of newciphers.accordion (counterpart of ../tests/test_accordion.c).

Run from src_python:   python -m unittest tests.test_accordion

1. KAT files in ../tests/kat/accordion/ (read at run time): the 700 google/hctr2 vectors
   for HCTR2-AES-128/192/256 and the self-generated, non-NIST vectors for CHCTR2-AES-128/256
   (27 + 27) and the experimental HCTR2-Rijndael-256 (26). Encrypt and decrypt.
2. Round trip for pseudo-random lengths B..4096 and tweaks of 0..64 bytes.
3. Diffusion: flipping one plaintext or tweak bit changes every ciphertext block.
4. CHCTR2 = HCTR2_K2 o HCTR2_K1 against the package's own HCTR2.
5. Argument checks and the per-mode length caps (HCTR2 2^48 bits, CHCTR2 2^64 bits),
   including the exact boundaries with lowered caps (the C target test_accordion_caps).
"""

import os
import random
import unittest
from collections import namedtuple

from newciphers import accordion as acc
from newciphers.common import NcError

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "accordion")
)

Variant = namedtuple("Variant", "name kat count keylen blk enc dec cap")


def _v(name, count, keylen, blk, cap):
    return Variant(
        name, name + ".txt", count, keylen, blk,
        getattr(acc, "accordion_%s_encrypt" % name),
        getattr(acc, "accordion_%s_decrypt" % name),
        cap,
    )


VARIANTS = [
    _v("hctr2_aes128", 200, 16, 16, acc.HCTR2_MAXBYTES),
    _v("hctr2_aes192", 150, 24, 16, acc.HCTR2_MAXBYTES),
    _v("hctr2_aes256", 350, 32, 16, acc.HCTR2_MAXBYTES),
    _v("chctr2_aes128", 27, 32, 16, acc.CHCTR2_MAXBYTES),
    _v("chctr2_aes256", 27, 64, 16, acc.CHCTR2_MAXBYTES),
    _v("hctr2_r256", 26, 32, 32, acc.HCTR2_R256_MAXBYTES),
]


def read_kat(name):
    """One vector per line: key tweak plaintext ciphertext ('-' = empty)."""
    out = []
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            if line.startswith("#"):
                continue
            fields = line.split()
            if len(fields) != 4:
                continue
            out.append(tuple(b"" if x == "-" else bytes.fromhex(x) for x in fields))
    return out


class FakeLen(bytes):
    """Bytes that claim a huge length: the caps are checked before any data is read
    (the C test passes oversized length arguments with small buffers in the same way)."""

    fake = 0

    def __len__(self):
        return self.fake


def fake(n):
    b = FakeLen(64)
    b.fake = n
    return b


def all_blocks_differ(a, b):
    """Every 16-byte chunk differs; a trailing partial chunk of >= 4 bytes too."""
    for i in range(0, len(a), 16):
        m = min(16, len(a) - i)
        if m >= 4 and a[i : i + m] == b[i : i + m]:
            return False
    return True


class TestAccordionThirdPartyKat(unittest.TestCase):
    """CHCTR2 known answers published by a third party: jedisct1/rust-hctr2 (crate hctr2-rs),
    src/chctr2.rs, test ``test_chctr2_known_answers`` (see the header of the KAT files)."""

    def test_chctr2_hctr2rs(self):
        for name, count in (("chctr2_aes128", 2), ("chctr2_aes256", 1)):
            vectors = read_kat(name + "_hctr2rs.txt")
            self.assertEqual(len(vectors), count)
            enc = getattr(acc, "accordion_%s_encrypt" % name)
            dec = getattr(acc, "accordion_%s_decrypt" % name)
            for key, tweak, pt, ct in vectors:
                self.assertEqual(enc(key, tweak, pt), ct)
                self.assertEqual(dec(key, tweak, ct), pt)


class TestAccordionKat(unittest.TestCase):
    def _run(self, v):
        vectors = read_kat(v.kat)
        self.assertEqual(len(vectors), v.count, v.name)
        for i, (key, tweak, pt, ct) in enumerate(vectors):
            self.assertEqual(len(key), v.keylen)
            self.assertEqual(len(pt), len(ct))
            self.assertEqual(v.enc(key, tweak, pt), ct, "%s #%d encrypt" % (v.name, i))
            self.assertEqual(v.dec(key, tweak, ct), pt, "%s #%d decrypt" % (v.name, i))

    def test_kat_hctr2_aes128(self):
        self._run(VARIANTS[0])

    def test_kat_hctr2_aes192(self):
        self._run(VARIANTS[1])

    def test_kat_hctr2_aes256(self):
        self._run(VARIANTS[2])

    def test_kat_chctr2_aes128(self):
        self._run(VARIANTS[3])

    def test_kat_chctr2_aes256(self):
        self._run(VARIANTS[4])

    def test_kat_hctr2_r256(self):
        self._run(VARIANTS[5])


class TestAccordionProperties(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(acc.HCTR2_BLOCKBYTES, 16)
        self.assertEqual(acc.HCTR2_MINBYTES, 16)
        self.assertEqual(acc.HCTR2_R256_BLOCKBYTES, 32)
        self.assertEqual(acc.HCTR2_R256_MINBYTES, 32)
        self.assertEqual(acc.HCTR2_R256_EXPERIMENTAL, 1)
        self.assertEqual(acc.HCTR2_MAXBYTES, 1 << 45)
        self.assertEqual(acc.CHCTR2_MAXBYTES, 1 << 61)
        self.assertEqual(acc.HCTR2_R256_MAXBYTES, (1 << 64) - 1)
        self.assertEqual(
            (acc.HCTR2_AES128_KEYBYTES, acc.HCTR2_AES192_KEYBYTES, acc.HCTR2_AES256_KEYBYTES,
             acc.CHCTR2_AES128_KEYBYTES, acc.CHCTR2_AES256_KEYBYTES, acc.HCTR2_R256_KEYBYTES),
            (16, 24, 32, 32, 64, 32),
        )

    def test_round_trip_and_diffusion(self):
        for v in VARIANTS:
            rng = random.Random("accordion " + v.name)
            B = v.blk
            fixed = [B, B + 1, 2 * B - 1, 2 * B, 2 * B + 1, 4096]
            for it in range(60):
                length = fixed[it] if it < 6 else rng.randrange(B, 4097)
                key = rng.randbytes(v.keylen)
                tweak = rng.randbytes(rng.randrange(65))
                pt = rng.randbytes(length)
                ct = v.enc(key, tweak, pt)
                self.assertEqual(len(ct), length)
                self.assertEqual(v.dec(key, tweak, ct), pt, "%s round trip" % v.name)
                # flip one plaintext bit: first block, last byte, random position
                for bit in (rng.randrange(8 * B), 8 * (length - 1) + rng.randrange(8),
                            rng.randrange(8 * length)):
                    p2 = bytearray(pt)
                    p2[bit // 8] ^= 1 << (bit % 8)
                    self.assertTrue(all_blocks_differ(ct, v.enc(key, tweak, bytes(p2))),
                                    "%s plaintext diffusion" % v.name)
                if tweak:
                    t2 = bytes([tweak[0] ^ 1]) + tweak[1:]
                    self.assertTrue(all_blocks_differ(ct, v.enc(key, t2, pt)),
                                    "%s tweak diffusion" % v.name)

    def test_input_types(self):
        for v in VARIANTS:
            key = bytes(range(v.keylen))
            pt = bytes(range(70))
            ct = v.enc(key, b"tw", pt)
            self.assertIsInstance(ct, bytes)
            self.assertEqual(v.enc(bytearray(key), bytearray(b"tw"), memoryview(pt)), ct)
            self.assertEqual(v.enc(key, None, pt), v.enc(key, b"", pt))  # NULL tweak, tweaklen 0

    def test_chctr2_is_the_cascade(self):
        rng = random.Random("cascade")
        for _ in range(20):
            length = rng.randrange(16, 1001)
            key = rng.randbytes(64)
            tweak = rng.randbytes(rng.randrange(41))
            pt = rng.randbytes(length)
            a = acc.accordion_chctr2_aes128_encrypt(key[:32], tweak, pt)
            b = acc.accordion_hctr2_aes128_encrypt(key[:16], tweak, pt)
            b = acc.accordion_hctr2_aes128_encrypt(key[16:32], tweak, b)
            self.assertEqual(a, b)
            a = acc.accordion_chctr2_aes256_encrypt(key, tweak, pt)
            b = acc.accordion_hctr2_aes256_encrypt(key[:32], tweak, pt)
            b = acc.accordion_hctr2_aes256_encrypt(key[32:], tweak, b)
            self.assertEqual(a, b)

    def test_bad_arguments(self):
        for v in VARIANTS:
            key = bytes(v.keylen)
            B = v.blk
            for fn in (v.enc, v.dec):
                with self.assertRaises(NcError):
                    fn(key, b"", bytes(B - 1))
                with self.assertRaises(NcError):
                    fn(key, b"", b"")
                with self.assertRaises(NcError):
                    fn(None, b"", bytes(64))
                with self.assertRaises(NcError):
                    fn(key, b"", None)
                with self.assertRaises(NcError):
                    fn(key, "text", bytes(64))
                for bad in (0, 8, v.keylen - 1, v.keylen + 1, 2 * v.keylen + 16):
                    with self.assertRaises(NcError):
                        fn(bytes(bad), b"", bytes(64))
                self.assertEqual(len(fn(key, b"", bytes(B))), B)  # len == B succeeds

    def test_caps(self):
        # caps are checked before any data is touched, so a claimed length suffices
        for v in VARIANTS:
            if v.cap >= (1 << 63):   # HCTR2-R256: bounded by size_t only, nothing to reject
                continue
            key = bytes(v.keylen)
            for fn in (v.enc, v.dec):
                with self.assertRaises(NcError):
                    fn(key, b"", fake(v.cap + 1))
                with self.assertRaises(NcError):
                    fn(key, fake(v.cap + 1), bytes(64))
                with self.assertRaises(NcError):
                    fn(key, b"", fake((1 << 63) - 1))

    def test_lowered_caps_boundaries(self):
        """The C target test_accordion_caps: HCTR2 2^12 bits (512 B), CHCTR2 and
        HCTR2-R256 2^13 bits (1024 B); exact boundaries with real buffers."""
        self.assertEqual(acc.get_caps(), {"hctr2": 1 << 45, "chctr2": 1 << 61,
                                          "hctr2_r256": (1 << 64) - 1})
        acc.set_max_bits_log2(hctr2=12, chctr2=13, hctr2_r256=13)
        try:
            self.assertEqual(acc.get_caps(), {"hctr2": 512, "chctr2": 1024, "hctr2_r256": 1024})
            tw = bytes(i & 255 for i in range(1100))
            pt = bytes((i * 7 + 1) & 255 for i in range(1100))
            # 1024 bytes for CHCTR2 is above the HCTR2 cap: both inner layers must accept it
            for idx, cap in ((0, 512), (2, 512), (3, 1024), (4, 1024), (5, 1024)):
                v = VARIANTS[idx]
                key = bytes((i + 3) & 255 for i in range(v.keylen))
                ct = v.enc(key, tw[:16], pt[:cap])
                self.assertEqual(v.dec(key, tw[:16], ct), pt[:cap], v.name)
                with self.assertRaises(NcError):
                    v.enc(key, tw[:16], pt[: cap + 1])
                with self.assertRaises(NcError):
                    v.dec(key, tw[:16], pt[: cap + 1])
                self.assertEqual(len(v.enc(key, tw[:cap], pt[:64])), 64)
                with self.assertRaises(NcError):
                    v.enc(key, tw[: cap + 1], pt[:64])
        finally:
            acc.set_max_bits_log2()
        self.assertEqual(acc.get_caps()["hctr2"], acc.HCTR2_MAXBYTES)
        self.assertEqual(acc.get_caps()["chctr2"], acc.CHCTR2_MAXBYTES)
        self.assertEqual(acc.get_caps()["hctr2_r256"], acc.HCTR2_R256_MAXBYTES)

    def test_caps_cannot_be_raised(self):
        for kw in ({"hctr2": 49}, {"chctr2": 65}, {"hctr2_r256": 67}, {"hctr2": 7}, {"chctr2": 7},
                   {"hctr2_r256": 7}, {"hctr2": 12.0}):
            with self.assertRaises(NcError):
                acc.set_max_bits_log2(**kw)
        self.assertEqual(acc.get_caps()["hctr2"], acc.HCTR2_MAXBYTES)


if __name__ == "__main__":
    unittest.main()
