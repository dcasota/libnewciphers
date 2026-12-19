"""Tests of newciphers.ascon (counterpart of ../tests/test_ascon.c).

Run from src_python:   python -m unittest tests.test_ascon

Known-answer files from ../tests/kat/ascon/ (upstream ascon-c LWC files, read at run time):
all 1089 AEAD128 vectors (encrypt, decrypt, tampered decrypt), all 1089 CXOF128 vectors and
all 1025 Hash256 and 1025 XOF128 vectors, each also through the incremental classes. Plus round trips with
ciphertext / AD / nonce / key tampering and argument checks.
"""

import os
import random
import unittest

from newciphers import ascon
from newciphers.common import NcError

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "ascon")
)


def read_records(name):
    """Records of ``Name = HEX`` lines separated by blank lines."""
    records = []
    rec = {}
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            line = line.strip()
            if not line:
                if rec:
                    records.append(rec)
                    rec = {}
                continue
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            rec[k] = int(v) if k == "Count" else bytes.fromhex(v)
    if rec:
        records.append(rec)
    return records


class TestAsconKat(unittest.TestCase):
    def test_aead128(self):
        records = read_records("LWC_AEAD_KAT_128_128.txt")
        self.assertEqual(len(records), 1089)
        for n, r in enumerate(records):
            key, nonce, pt, ad, ct = r["Key"], r["Nonce"], r["PT"], r["AD"], r["CT"]
            msg = "AEAD vector %d" % r["Count"]
            self.assertEqual(ascon.ascon_aead128_encrypt(pt, ad, nonce, key), ct, msg)
            self.assertEqual(ascon.ascon_aead128_decrypt(ct, ad, nonce, key), pt, msg)
            bad = bytearray(ct)
            bad[(n * 7) % len(ct)] ^= 0x01
            with self.assertRaises(NcError, msg=msg):
                ascon.ascon_aead128_decrypt(bytes(bad), ad, nonce, key)

    def test_hash256(self):
        records = read_records("LWC_HASH_KAT_128_256.txt")
        self.assertEqual(len(records), 1025)
        for r in records:
            self.assertEqual(len(r["MD"]), ascon.HASH256_BYTES)
            self.assertEqual(ascon.ascon_hash256(r["Msg"]), r["MD"], "hash vector %d" % r["Count"])

    def test_xof128(self):
        records = read_records("LWC_XOF_KAT_128_512.txt")
        self.assertEqual(len(records), 1025)
        for n, r in enumerate(records):
            md = r["MD"]
            self.assertEqual(ascon.ascon_xof128(len(md), r["Msg"]), md, "XOF vector %d" % r["Count"])
            sl = n % 63 + 1   # a shorter output must be a prefix
            self.assertEqual(ascon.ascon_xof128(sl, r["Msg"]), md[:sl])

    def test_cxof128(self):
        records = read_records("LWC_CXOF_KAT_128_512.txt")
        self.assertEqual(len(records), 1089)
        for n, r in enumerate(records):
            md = r["MD"]
            self.assertIn("Z", r)
            self.assertEqual(ascon.ascon_cxof128(len(md), r["Msg"], r["Z"]), md,
                             "CXOF vector %d" % r["Count"])
            sl = n % 63 + 1
            self.assertEqual(ascon.ascon_cxof128(sl, r["Msg"], r["Z"]), md[:sl])


STEPS = (1, 3, 7, 8, 9, 16, 61, 4096)


def steps_for(n, mlen):
    """Chunk sizes for vector n: all for short messages and every 16th vector, else two."""
    order = [STEPS[(i + n) % len(STEPS)] for i in range(len(STEPS))]
    return order[:2] if mlen > 64 and n % 16 else order


def chunks(data, st):
    return [data[i : i + st] for i in range(0, len(data), st)]


class TestAsconIncremental(unittest.TestCase):
    def test_hash256(self):
        for n, r in enumerate(read_records("LWC_HASH_KAT_128_256.txt")):
            for st in steps_for(n, len(r["Msg"])):
                h = ascon.AsconHash256()
                for c in chunks(r["Msg"], st):
                    h.update(c)
                copy = h.copy()
                self.assertEqual(h.final(), r["MD"], "hash vector %d step %d" % (r["Count"], st))
                self.assertEqual(copy.final(), r["MD"])
                with self.assertRaises(NcError):
                    h.update(b"x")
                with self.assertRaises(NcError):
                    h.final()

    def _xof(self, name, cxof):
        for n, r in enumerate(read_records(name)):
            md = r["MD"]
            for st in steps_for(n, len(r["Msg"])):
                x = ascon.AsconCxof128(r["Z"]) if cxof else ascon.AsconXof128()
                for c in chunks(r["Msg"], st):
                    x.absorb(c)
                out = b"".join(x.squeeze(len(c)) for c in chunks(md, st))
                self.assertEqual(out, md, "%s vector %d step %d" % (name, r["Count"], st))
                with self.assertRaises(NcError):
                    x.absorb(b"x")

    def test_xof128(self):
        self._xof("LWC_XOF_KAT_128_512.txt", False)

    def test_cxof128(self):
        self._xof("LWC_CXOF_KAT_128_512.txt", True)

    def test_edge_cases(self):
        self.assertEqual(ascon.AsconHash256().final(), ascon.ascon_hash256(b""))
        self.assertEqual(ascon.AsconHash256(b"abc").final(), ascon.ascon_hash256(b"abc"))
        x = ascon.AsconXof128()
        x.absorb(b"")
        self.assertEqual(x.squeeze(0), b"")
        with self.assertRaises(NcError):
            x.absorb(b"a")
        y = x.copy()
        self.assertEqual(x.squeeze(5) + x.squeeze(0) + x.squeeze(59), ascon.ascon_xof128(64, b""))
        self.assertEqual(y.squeeze(64), ascon.ascon_xof128(64, b""))
        with self.assertRaises(NcError):
            ascon.AsconCxof128(bytes(257))
        self.assertEqual(ascon.AsconCxof128(bytes(256)).squeeze(32), ascon.ascon_cxof128(32, b"", bytes(256)))
        self.assertEqual(ascon.AsconCxof128().absorb(b"m").squeeze(32), ascon.ascon_cxof128(32, b"m", b""))
        for bad in (-1, 1.5, None, True):
            with self.assertRaises(NcError):
                ascon.AsconXof128().squeeze(bad)
        with self.assertRaises(NcError):
            ascon.AsconHash256().update("text")


class TestAsconAeadOptions(unittest.TestCase):
    """SP 800-232 Sec. 4.2: truncation and nonce masking, on every AEAD KAT vector."""

    def test_options(self):
        for n, r in enumerate(read_records("LWC_AEAD_KAT_128_128.txt")):
            key, nonce, pt, ad, ct = r["Key"], r["Nonce"], r["PT"], r["AD"], r["CT"]
            self.assertEqual(ascon.ascon_aead128_encrypt_ex(pt, ad, nonce, key), ct)
            self.assertEqual(ascon.ascon_aead128_decrypt_ex(ct, ad, nonce, key), pt)
            taglen = 4 + n % 13
            c = ascon.ascon_aead128_encrypt_ex(pt, ad, nonce, key, taglen)
            self.assertEqual(c, ct[: len(pt) + taglen])
            self.assertEqual(ascon.ascon_aead128_decrypt_ex(c, ad, nonce, key, taglen), pt)
            i = len(pt) + n % taglen
            with self.assertRaises(NcError):
                ascon.ascon_aead128_decrypt_ex(c[:i] + bytes([c[i] ^ 0x10]) + c[i + 1 :], ad, nonce, key, taglen)
            k2 = bytes((0xC3 + 7 * i + n) & 0xFF for i in range(16))
            mn = bytes(a ^ b for a, b in zip(nonce, k2))
            self.assertEqual(ascon.ascon_aead128_encrypt_ex(pt, ad, mn, key + k2), ct)
            self.assertEqual(ascon.ascon_aead128_decrypt_ex(ct, ad, mn, key + k2), pt)
            bad = bytearray(k2)
            bad[n % 16] ^= 1
            with self.assertRaises(NcError):
                ascon.ascon_aead128_decrypt_ex(ct, ad, mn, key + bytes(bad))

    def test_arguments(self):
        k, n = bytes(32), bytes(16)
        for taglen in (0, 3, 17, 32, None, 8.0, True):
            with self.assertRaises(NcError):
                ascon.ascon_aead128_encrypt_ex(b"m", b"", n, k[:16], taglen)
            with self.assertRaises(NcError):
                ascon.ascon_aead128_decrypt_ex(bytes(40), b"", n, k[:16], taglen)
        for klen in (0, 15, 17, 24, 31):
            with self.assertRaises(NcError):
                ascon.ascon_aead128_encrypt_ex(b"m", b"", n, k[:klen])
        with self.assertRaises(NcError):
            ascon.ascon_aead128_decrypt_ex(bytes(7), b"", n, k, 8)
        with self.assertRaises(NcError):          # the plain functions insist on 16 bytes
            ascon.ascon_aead128_encrypt(b"m", b"", n, k)
        c = ascon.ascon_aead128_encrypt_ex(b"", b"", n, k, 4)
        self.assertEqual(len(c), 4)
        self.assertEqual(ascon.ascon_aead128_decrypt_ex(c, b"", n, k, 4), b"")


class TestAsconProperties(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(
            (ascon.AEAD128_KEYBYTES, ascon.AEAD128_NONCEBYTES, ascon.AEAD128_TAGBYTES,
             ascon.HASH256_BYTES, ascon.CXOF128_MAX_CUSTOMBYTES),
            (16, 16, 16, 32, 256),
        )

    def test_round_trip_and_tamper(self):
        rng = random.Random("ascon")
        for it in range(200):
            mlen = it * 37 % 300
            adlen = it * 11 % 64
            k = rng.randbytes(16)
            nonce = rng.randbytes(16)
            m = rng.randbytes(mlen)
            ad = rng.randbytes(adlen)
            c = ascon.ascon_aead128_encrypt(m, ad, nonce, k)
            self.assertEqual(len(c), mlen + 16)
            self.assertEqual(ascon.ascon_aead128_decrypt(c, ad, nonce, k), m)
            bad = bytearray(c)
            bad[it % len(c)] ^= 0x80   # ciphertext or tag
            with self.assertRaises(NcError):
                ascon.ascon_aead128_decrypt(bytes(bad), ad, nonce, k)
            if adlen:
                with self.assertRaises(NcError):
                    ascon.ascon_aead128_decrypt(c, bytes([ad[0] ^ 1]) + ad[1:], nonce, k)
            with self.assertRaises(NcError):
                ascon.ascon_aead128_decrypt(c, ad, nonce[:15] + bytes([nonce[15] ^ 1]), k)
            with self.assertRaises(NcError):
                ascon.ascon_aead128_decrypt(c, ad, nonce, bytes([k[0] ^ 1]) + k[1:])

    def test_aead_arguments(self):
        k, n = bytes(16), bytes(16)
        c = ascon.ascon_aead128_encrypt(b"", b"", n, k)
        self.assertEqual(len(c), 16)
        self.assertEqual(ascon.ascon_aead128_encrypt(None, None, n, k), c)   # NULL with length 0
        self.assertEqual(ascon.ascon_aead128_decrypt(c, None, n, k), b"")
        self.assertEqual(ascon.ascon_aead128_encrypt(bytearray(b"ab"), memoryview(b"cd"), n, k),
                         ascon.ascon_aead128_encrypt(b"ab", b"cd", n, k))
        for bad in (b"", bytes(15), bytes(17), bytes(32)):
            with self.assertRaises(NcError):
                ascon.ascon_aead128_encrypt(b"m", b"", n, bad)
            with self.assertRaises(NcError):
                ascon.ascon_aead128_encrypt(b"m", b"", bad, k)
            with self.assertRaises(NcError):
                ascon.ascon_aead128_decrypt(c, b"", n, bad)
            with self.assertRaises(NcError):
                ascon.ascon_aead128_decrypt(c, b"", bad, k)
        with self.assertRaises(NcError):
            ascon.ascon_aead128_encrypt(b"m", b"", None, k)
        with self.assertRaises(NcError):
            ascon.ascon_aead128_encrypt(b"m", b"", n, None)
        with self.assertRaises(NcError):
            ascon.ascon_aead128_encrypt("text", b"", n, k)
        for short in (0, 1, 15):   # shorter than the tag
            with self.assertRaises(NcError):
                ascon.ascon_aead128_decrypt(bytes(short), b"", n, k)
        with self.assertRaises(NcError):
            ascon.ascon_aead128_decrypt(None, b"", n, k)

    def test_hash_and_xof_arguments(self):
        self.assertEqual(ascon.ascon_hash256(None), ascon.ascon_hash256(b""))
        self.assertEqual(ascon.ascon_xof128(0, b"abc"), b"")
        self.assertEqual(ascon.ascon_cxof128(0, b"abc", b"cs"), b"")
        self.assertEqual(ascon.ascon_cxof128(40, b"abc", None), ascon.ascon_cxof128(40, b"abc", b""))
        long = ascon.ascon_xof128(1000, b"abc")
        self.assertEqual(len(long), 1000)
        for n in (1, 7, 8, 9, 16, 17, 999):
            self.assertEqual(ascon.ascon_xof128(n, b"abc"), long[:n])
        # the three functions are domain-separated
        self.assertNotEqual(ascon.ascon_hash256(b"abc"), ascon.ascon_xof128(32, b"abc"))
        self.assertNotEqual(ascon.ascon_xof128(32, b"abc"), ascon.ascon_cxof128(32, b"abc", b""))
        # customization string: 256 bytes accepted, 257 rejected
        self.assertEqual(len(ascon.ascon_cxof128(32, bytes(1), bytes(256))), 32)
        with self.assertRaises(NcError):
            ascon.ascon_cxof128(32, bytes(1), bytes(257))
        for bad in (-1, 1.5, "8", None, True):
            with self.assertRaises(NcError):
                ascon.ascon_xof128(bad, b"")
            with self.assertRaises(NcError):
                ascon.ascon_cxof128(bad, b"", b"")
        with self.assertRaises(NcError):
            ascon.ascon_hash256("text")
        with self.assertRaises(NcError):
            ascon.ascon_xof128(8, "text")
        with self.assertRaises(NcError):
            ascon.ascon_cxof128(8, b"", "text")


if __name__ == "__main__":
    unittest.main()
