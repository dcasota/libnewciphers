"""Tests of newciphers.wgcm (counterpart of ../tests/test_wgcm.c). wGCM is PROVISIONAL:
no NIST vectors exist.

Run from src_python:   python -m unittest tests.test_wgcm

1. ../tests/kat/wgcm/wgcm_model_vectors.txt: 15 AEAD vectors per profile (independent model).
2. ../tests/kat/wgcm/nath_sarkar_hash_vectors.txt: 16 + 16 published Poly-256 / Polyval-256
   hash vectors, against wgcm_hash for the DGGP / AVANZI profiles.
3. Round trip for many lengths, tag sizes and profiles.
4. Tamper: ciphertext, AAD, tag, nonce, profile -> NcError.
5. Parameter checks; IV generators (deterministic layout, random, invocation limit).
"""

import os
import random
import unittest

from newciphers import wgcm
from newciphers.common import NcError, set_randombytes_hook

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "wgcm")
)
PROFILES = {"WGHASH": wgcm.PROFILE_WGHASH, "DGGP": wgcm.PROFILE_DGGP, "AVANZI": wgcm.PROFILE_AVANZI}


def hexdec(s):
    return b"" if s == "-" else bytes.fromhex(s)


def read_fields(name, nfields):
    """Lines of ``nfields`` whitespace-separated fields; '#' starts a comment."""
    out = []
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            fields = line.split("#", 1)[0].split()
            if len(fields) == nfields:
                out.append(fields)
    return out


class TestWgcmKat(unittest.TestCase):
    def test_model_vectors(self):
        per = {0: 0, 1: 0, 2: 0}
        for i, f in enumerate(read_fields("wgcm_model_vectors.txt", 7)):
            self.assertIn(f[0], PROFILES)
            prof = PROFILES[f[0]]
            key, iv, aad, pt, ct, tag = (hexdec(x) for x in f[1:])
            self.assertEqual((len(key), len(iv), len(ct)), (32, 24, len(pt)))
            self.assertIn(len(tag), (16, 24, 32))
            msg = "vector %d (%s)" % (i, f[0])
            self.assertEqual(wgcm.wgcm_encrypt_profile(prof, key, iv, aad, pt, len(tag)), (ct, tag), msg)
            self.assertEqual(wgcm.wgcm_decrypt_profile(prof, key, iv, aad, ct, tag), pt, msg)
            if prof == wgcm.PROFILE_DEFAULT:   # default entry points = WGHASH profile
                self.assertEqual(wgcm.wgcm_encrypt(key, iv, aad, pt, len(tag)), (ct, tag), msg)
                self.assertEqual(wgcm.wgcm_decrypt(key, iv, aad, ct, tag), pt, msg)
            per[prof] += 1
        self.assertEqual(per, {0: 15, 1: 15, 2: 15})

    def test_nath_sarkar_hash_vectors(self):
        per = {0: 0, 1: 0, 2: 0}
        for i, f in enumerate(read_fields("nath_sarkar_hash_vectors.txt", 4)):
            prof = PROFILES[f[0]]
            h, blocks, exp = hexdec(f[1]), hexdec(f[2]), hexdec(f[3])
            self.assertEqual((len(h), len(exp), len(blocks) % 32), (32, 32, 0))
            self.assertEqual(wgcm.wgcm_hash(prof, h, blocks), exp, "hash vector %d (%s)" % (i, f[0]))
            per[prof] += 1
        self.assertEqual(per, {0: 0, 1: 16, 2: 16})


class TestWgcmProperties(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(
            (wgcm.PROVISIONAL, wgcm.KEYBYTES, wgcm.NONCEBYTES, wgcm.BLOCKBYTES, wgcm.MAXTAGBYTES,
             wgcm.FIXEDBYTES, wgcm.INVOCBYTES),
            (1, 32, 24, 32, 32, 12, 12),
        )
        self.assertEqual((wgcm.PROFILE_WGHASH, wgcm.PROFILE_DGGP, wgcm.PROFILE_AVANZI), (0, 1, 2))
        self.assertEqual(wgcm.PROFILE_DEFAULT, wgcm.PROFILE_WGHASH)
        self.assertEqual(wgcm.MAX_PT_BLOCKS, 2**64 - 2)
        self.assertEqual(wgcm.MAX_AAD_BLOCKS, 2**64 - 1)
        self.assertEqual(wgcm.MAX_INVOCATIONS, 2**64 - 1)

    def test_round_trip_and_tamper(self):
        lens = [0, 1, 16, 31, 32, 33, 63, 64, 65, 255, 256, 1000, 1100]
        for prof in (0, 1, 2):
            rng = random.Random(0x243F6A8885A308D3 + prof)
            other = (prof + 1) % 3
            for li, length in enumerate(lens):
                for ti, tl in enumerate((16, 24, 32)):
                    al = (li * 7 + ti) % 100
                    key = rng.randbytes(32)
                    iv = rng.randbytes(24)
                    aad = rng.randbytes(al)
                    pt = rng.randbytes(length)
                    ct, tag = wgcm.wgcm_encrypt_profile(prof, key, iv, aad, pt, tl)
                    self.assertEqual((len(ct), len(tag)), (length, tl))
                    self.assertEqual(wgcm.wgcm_decrypt_profile(prof, key, iv, aad, ct, tag), pt)
                    if length:
                        bad = bytearray(ct)
                        bad[length // 2] ^= 0x10
                        with self.assertRaises(NcError):
                            wgcm.wgcm_decrypt_profile(prof, key, iv, aad, bytes(bad), tag)
                    if al:
                        bad = bytes([aad[0] ^ 1]) + aad[1:]
                        with self.assertRaises(NcError):
                            wgcm.wgcm_decrypt_profile(prof, key, iv, bad, ct, tag)
                    bad = tag[:-1] + bytes([tag[-1] ^ 0x80])
                    with self.assertRaises(NcError):
                        wgcm.wgcm_decrypt_profile(prof, key, iv, aad, ct, bad)
                    bad = iv[:-1] + bytes([iv[-1] ^ 1])
                    with self.assertRaises(NcError):
                        wgcm.wgcm_decrypt_profile(prof, key, bad, aad, ct, tag)
                    if length or al:
                        # a different profile must reject (the hash differs) ...
                        with self.assertRaises(NcError):
                            wgcm.wgcm_decrypt_profile(other, key, iv, aad, ct, tag)
                    else:
                        # ... except for empty A and C: every profile hashes the all-zero
                        # length block to S = 0, so the tags coincide (documented property)
                        self.assertEqual(wgcm.wgcm_decrypt_profile(other, key, iv, aad, ct, tag), b"")

    def test_tag_is_prefix_of_full_tag(self):
        key, iv = bytes(range(32)), bytes(range(24))
        for prof in (0, 1, 2):
            ct32, t32 = wgcm.wgcm_encrypt_profile(prof, key, iv, b"aad", b"plaintext", 32)
            for tl in (16, 24):
                ct, t = wgcm.wgcm_encrypt_profile(prof, key, iv, b"aad", b"plaintext", tl)
                self.assertEqual((ct, t), (ct32, t32[:tl]))

    def test_none_means_empty(self):
        key, iv = bytes(32), bytes(24)
        self.assertEqual(wgcm.wgcm_encrypt(key, iv, None, None, 16), wgcm.wgcm_encrypt(key, iv, b"", b"", 16))
        self.assertEqual(wgcm.wgcm_encrypt(key, iv, b"", b"")[1].__len__(), 32)   # default tag length

    def test_bad_parameters(self):
        key, iv, pt = bytes(32), bytes(24), bytes(32)
        for prof in (0, 1, 2):
            with self.assertRaises(NcError):
                wgcm.wgcm_encrypt_profile(prof, bytes(16), iv, b"", pt, 16)
            with self.assertRaises(NcError):
                wgcm.wgcm_encrypt_profile(prof, key, bytes(12), b"", pt, 16)
            for tl in (0, 12, 20, 31, 33):
                with self.assertRaises(NcError):
                    wgcm.wgcm_encrypt_profile(prof, key, iv, b"", pt, tl)
                with self.assertRaises(NcError):
                    wgcm.wgcm_decrypt_profile(prof, key, iv, b"", pt, bytes(tl))
            with self.assertRaises(NcError):
                wgcm.wgcm_decrypt_profile(prof, key, iv, b"", pt, None)
            with self.assertRaises(NcError):
                wgcm.wgcm_encrypt_profile(prof, None, iv, b"", pt, 16)
            with self.assertRaises(NcError):
                wgcm.wgcm_encrypt_profile(prof, key, iv, "text", pt, 16)
        for prof in (3, -1, 7, None, True):
            with self.assertRaises(NcError):
                wgcm.wgcm_encrypt_profile(prof, key, iv, b"", pt, 16)
            with self.assertRaises(NcError):
                wgcm.wgcm_decrypt_profile(prof, key, iv, b"", pt, bytes(16))
            with self.assertRaises(NcError):
                wgcm.wgcm_hash(prof, bytes(32), bytes(32))
        with self.assertRaises(NcError):
            wgcm.wgcm_hash(0, bytes(31), bytes(32))
        with self.assertRaises(NcError):
            wgcm.wgcm_hash(0, bytes(32), bytes(33))
        for prof in (0, 1, 2):
            self.assertEqual(wgcm.wgcm_hash(prof, bytes(range(32)), b""), bytes(32))
            self.assertEqual(wgcm.wgcm_hash(prof, bytes(range(32)), None), bytes(32))

    def test_ivgen(self):
        fixed = bytes(range(0xA0, 0xAC))
        g = wgcm.wgcm_ivgen_init_deterministic(fixed)
        for i in range(3):   # fixed || 96-bit big-endian invocation counter from 0
            iv = wgcm.wgcm_ivgen_next(g)
            self.assertEqual(len(iv), 24)
            self.assertEqual(iv[:12], fixed)
            self.assertEqual(iv[12:23], bytes(11))
            self.assertEqual(iv[23], i)
        # invocation limit: 2^64 - 1 IVs per generator (key)
        g.count = wgcm.MAX_INVOCATIONS - 1
        iv = wgcm.wgcm_ivgen_next(g)
        self.assertEqual(iv[12:16], bytes(4))
        self.assertEqual(iv[16:], bytes([0xFF] * 7 + [0xFE]))
        with self.assertRaises(NcError):
            wgcm.wgcm_ivgen_next(g)
        with self.assertRaises(NcError):
            g.next()
        # random IV: 192 random bits
        g = wgcm.wgcm_ivgen_init_random()
        a, b = wgcm.wgcm_ivgen_next(g), wgcm.wgcm_ivgen_next(g)
        self.assertEqual((len(a), len(b), g.count), (24, 24, 2))
        self.assertNotEqual(a, b)
        g.count = wgcm.MAX_INVOCATIONS
        with self.assertRaises(NcError):
            wgcm.wgcm_ivgen_next(g)
        # the random generator draws from newciphers.common.randombytes
        g = wgcm.wgcm_ivgen_init_random()
        set_randombytes_hook(lambda n: bytes([0x5A]) * n)
        try:
            self.assertEqual(wgcm.wgcm_ivgen_next(g), bytes([0x5A]) * 24)
        finally:
            set_randombytes_hook(None)
        # bad arguments
        for bad in (None, bytes(11), bytes(13), "x" * 12):
            with self.assertRaises(NcError):
                wgcm.wgcm_ivgen_init_deterministic(bad)
        with self.assertRaises(NcError):
            wgcm.wgcm_ivgen_next(None)

    def test_ivgen_with_encrypt(self):
        key = bytes(range(32))
        g = wgcm.wgcm_ivgen_init_deterministic(bytes(12))
        seen = set()
        for _ in range(4):
            iv = wgcm.wgcm_ivgen_next(g)
            ct, tag = wgcm.wgcm_encrypt(key, iv, b"hdr", b"same message", 24)
            self.assertNotIn(ct, seen)
            seen.add(ct)
            self.assertEqual(wgcm.wgcm_decrypt(key, iv, b"hdr", ct, tag), b"same message")


if __name__ == "__main__":
    unittest.main()
