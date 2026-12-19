"""Tests of newciphers.ed25519 (counterpart of ../tests/test_ed25519.c).

Run from src_python:   NEWCIPHERS_BACKEND=pure python -m unittest tests.test_ed25519

Vector files from ../tests/kat/ed25519/ (read at run time; none of the expected values was
produced by libnewciphers):
- rfc8032.txt: RFC 8032 Sec. 7.1, 7.2, 7.3 (all 10 vectors)
- wycheproof_ed25519_test.json: all 210 Wycheproof cases
- wycheproof_acceptable_verdicts.txt: the verdict (libsodium) for its 29 "acceptable" cases
- speccheck.txt: the 12 cases of ed25519-speccheck ("Taming the many EdDSAs")
- edge_oracle.txt: crafted edge inputs with libsodium verdicts
- crosscheck_openssl.txt: key pairs and signatures made by OpenSSL
"""

import json
import os
import unittest

from newciphers import ed25519
from newciphers.common import NcError, set_randombytes_hook

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "ed25519")
)


def h(s):
    return b"" if s == "-" else bytes.fromhex(s)


def kat_lines(name):
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            fields = line.split()
            if fields and not fields[0].startswith("#"):
                yield fields


class TestRfc8032(unittest.TestCase):
    def test_vectors(self):
        n = {"ed25519": 0, "ed25519ctx": 0, "ed25519ph": 0}
        lengths = set()
        for f in kat_lines("rfc8032.txt"):
            alg, sk, pk, msg, ctx, sig = f[0], h(f[1]), h(f[2]), h(f[3]), h(f[4]), h(f[5])
            self.assertEqual(ed25519.ed25519_public_from_private(sk), pk)
            self.assertEqual(ed25519.ed25519_keypair_derand(sk), (pk, sk))
            if alg == "ed25519":
                self.assertEqual(ctx, b"")
                lengths.add(len(msg))
                self.assertEqual(ed25519.ed25519_sign(msg, sk), sig, "mlen %d" % len(msg))
                self.assertTrue(ed25519.ed25519_verify(sig, msg, pk))
                self.assertFalse(ed25519.ed25519_verify_ph(sig, msg, b"", pk))
                self.assertFalse(ed25519.ed25519_verify_ctx(sig, msg, b"a", pk))
                if msg:
                    m2 = bytearray(msg)
                    m2[len(msg) // 2] ^= 0x20
                    self.assertFalse(ed25519.ed25519_verify(sig, bytes(m2), pk))
                    self.assertFalse(ed25519.ed25519_verify(sig, msg[:-1], pk))
            elif alg == "ed25519ctx":
                self.assertEqual(ed25519.ed25519_sign_ctx(msg, ctx, sk), sig)
                self.assertTrue(ed25519.ed25519_verify_ctx(sig, msg, ctx, pk))
                self.assertFalse(ed25519.ed25519_verify(sig, msg, pk))
                self.assertFalse(ed25519.ed25519_verify_ph(sig, msg, ctx, pk))
                c2 = bytes([ctx[0] ^ 1]) + ctx[1:]
                self.assertFalse(ed25519.ed25519_verify_ctx(sig, msg, c2, pk))
                if len(ctx) > 1:
                    self.assertFalse(ed25519.ed25519_verify_ctx(sig, msg, ctx[:-1], pk))
            else:
                self.assertEqual(alg, "ed25519ph")
                self.assertEqual(ed25519.ed25519_sign_ph(msg, ctx, sk), sig)
                self.assertTrue(ed25519.ed25519_verify_ph(sig, msg, ctx, pk))
                self.assertFalse(ed25519.ed25519_verify(sig, msg, pk))
                self.assertFalse(ed25519.ed25519_verify_ph(sig, msg, b"a", pk))
            n[alg] += 1
        self.assertEqual(n, {"ed25519": 5, "ed25519ctx": 4, "ed25519ph": 1})
        # the 1023-byte and the SHA(abc) vector are present
        self.assertTrue({0, 1, 2, 1023, 64} <= lengths)


class TestWycheproof(unittest.TestCase):
    def test_all_cases(self):
        verdict = {}
        for f in kat_lines("wycheproof_acceptable_verdicts.txt"):
            self.assertIn(f[1], ("accept", "reject"))
            verdict[int(f[0])] = f[1] == "accept"
        self.assertEqual((len(verdict), sum(verdict.values())), (29, 21))
        with open(os.path.join(KAT_DIR, "wycheproof_ed25519_test.json"), "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["algorithm"], "EDDSA")
        counts = {"valid": 0, "invalid": 0, "acceptable": 0}
        accepted = 0
        for group in data["testGroups"]:
            self.assertEqual(group["publicKey"]["curve"], "edwards25519")
            pk = bytes.fromhex(group["publicKey"]["pk"])
            for t in group["tests"]:
                msg, sig = bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"])
                counts[t["result"]] += 1
                if t["result"] == "acceptable":
                    want = verdict[t["tcId"]]
                    accepted += want
                else:
                    want = t["result"] == "valid"
                self.assertEqual(ed25519.ed25519_verify(sig, msg, pk), want, "tcId %d" % t["tcId"])
        self.assertEqual(sum(counts.values()), data["numberOfTests"])
        self.assertEqual(len(data["testGroups"]), 111)
        self.assertEqual((counts, accepted), ({"valid": 117, "invalid": 64, "acceptable": 29}, 21))


class TestEdgeCases(unittest.TestCase):
    def run_file(self, name, want_cases, want_accept):
        n = n_acc = 0
        for f in kat_lines(name):
            if f[0] != "verify":
                continue
            pk, msg, sig = h(f[1]), h(f[2]), h(f[3])
            self.assertIn(f[4], ("accept", "reject"))
            accept = f[4] == "accept"
            n += 1
            n_acc += accept
            self.assertEqual(ed25519.ed25519_verify(sig, msg, pk), accept, "%s case %d: %s" % (name, n, " ".join(f)))
        self.assertEqual((n, n_acc), (want_cases, want_accept))

    def test_speccheck(self):
        self.run_file("speccheck.txt", 12, 1)

    def test_edge_oracle(self):
        self.run_file("edge_oracle.txt", 97, 12)


class TestCrosscheck(unittest.TestCase):
    def test_openssl(self):
        n = 0
        for f in kat_lines("crosscheck_openssl.txt"):
            if f[0] != "sign":
                continue
            seed, pk, msg, sig = h(f[1]), h(f[2]), h(f[3]), h(f[4])
            n += 1
            self.assertEqual(ed25519.ed25519_public_from_private(seed), pk, "case %d" % n)
            self.assertEqual(ed25519.ed25519_sign(msg, seed), sig, "case %d" % n)
            self.assertTrue(ed25519.ed25519_verify(sig, msg, pk), "case %d" % n)
        self.assertEqual(n, 212)


class TestRfc8410(unittest.TestCase):
    def test_example_key_pair(self):
        """RFC 8410 Sec. 10: the example key pair (private key of Sec. 10.3, public key of
        Sec. 10.1), typed in from the RFC text. newciphers.keys decodes these keys without any
        arithmetic; that the two belong together is checked here."""
        seed = bytes.fromhex("d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842")
        public = bytes.fromhex("19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1")
        self.assertEqual(ed25519.ed25519_public_from_private(seed), public)
        self.assertTrue(ed25519.ed25519_verify(ed25519.ed25519_sign(public, seed), public, public))


class TestApi(unittest.TestCase):
    MSG = b"libnewciphers Ed25519 API test message"

    def tearDown(self):
        set_randombytes_hook(None)

    def test_constants(self):
        self.assertEqual(
            (ed25519.PUBLICKEYBYTES, ed25519.SECRETKEYBYTES, ed25519.SEEDBYTES, ed25519.BYTES, ed25519.CTX_MAXBYTES),
            (32, 32, 32, 64, 255),
        )

    def test_wrong_lengths_and_types(self):
        good = bytes([7]) * 32
        pk = ed25519.ed25519_public_from_private(good)
        sig = ed25519.ed25519_sign(self.MSG, good)
        for bad in (b"", bytes(31), bytes(33), bytes(64), None, 32, "00" * 32):
            for call in (
                lambda: ed25519.ed25519_public_from_private(bad),
                lambda: ed25519.ed25519_keypair_derand(bad),
                lambda: ed25519.ed25519_sign(self.MSG, bad),
                lambda: ed25519.ed25519_sign_ctx(self.MSG, b"c", bad),
                lambda: ed25519.ed25519_sign_ph(self.MSG, b"", bad),
                lambda: ed25519.ed25519_verify(sig, self.MSG, bad),
                lambda: ed25519.ed25519_verify_ctx(sig, self.MSG, b"c", bad),
                lambda: ed25519.ed25519_verify_ph(sig, self.MSG, b"", bad),
            ):
                with self.assertRaises(NcError):
                    call()
        # a signature of the wrong length is simply invalid
        for n in list(range(0, 64)) + list(range(65, 131)):
            self.assertFalse(ed25519.ed25519_verify((sig + bytes(70))[:n], self.MSG, pk), "siglen %d" % n)
        # bytearray and memoryview are accepted
        self.assertEqual(ed25519.ed25519_sign(bytearray(self.MSG), bytearray(good)), sig)
        self.assertTrue(ed25519.ed25519_verify(memoryview(sig), memoryview(self.MSG), memoryview(pk)))

    def test_deterministic_and_empty_message(self):
        sk = bytes([1]) * 32
        pk = ed25519.ed25519_public_from_private(sk)
        self.assertEqual(ed25519.ed25519_sign(self.MSG, sk), ed25519.ed25519_sign(self.MSG, sk))
        s0 = ed25519.ed25519_sign(b"", sk)
        self.assertTrue(ed25519.ed25519_verify(s0, b"", pk))
        self.assertFalse(ed25519.ed25519_verify(s0, b"x", pk))

    def test_context_rules(self):
        sk = bytes([1]) * 32
        pk = ed25519.ed25519_public_from_private(sk)
        ctx = bytes([0x43]) * 256
        sig = ed25519.ed25519_sign(self.MSG, sk)
        # Ed25519ctx: 1..255 bytes; a bad context is an error for sign and for verify
        for bad in (b"", ctx):
            with self.assertRaises(NcError):
                ed25519.ed25519_sign_ctx(self.MSG, bad, sk)
            with self.assertRaises(NcError):
                ed25519.ed25519_verify_ctx(sig, self.MSG, bad, pk)
        # Ed25519ph: 0..255 bytes
        with self.assertRaises(NcError):
            ed25519.ed25519_sign_ph(self.MSG, ctx, sk)
        with self.assertRaises(NcError):
            ed25519.ed25519_verify_ph(sig, self.MSG, ctx, pk)
        sc = ed25519.ed25519_sign_ctx(self.MSG, ctx[:255], sk)
        self.assertTrue(ed25519.ed25519_verify_ctx(sc, self.MSG, ctx[:255], pk))
        self.assertFalse(ed25519.ed25519_verify_ctx(sc, self.MSG, ctx[:254], pk))
        self.assertFalse(ed25519.ed25519_verify_ph(sc, self.MSG, ctx[:255], pk))
        self.assertFalse(ed25519.ed25519_verify(sc, self.MSG, pk))
        sp = ed25519.ed25519_sign_ph(self.MSG, b"", sk)
        self.assertTrue(ed25519.ed25519_verify_ph(sp, self.MSG, b"", pk))
        self.assertFalse(ed25519.ed25519_verify_ph(sp, self.MSG, b"C", pk))
        self.assertFalse(ed25519.ed25519_verify(sp, self.MSG, pk))
        sp = ed25519.ed25519_sign_ph(self.MSG, ctx[:255], sk)
        self.assertTrue(ed25519.ed25519_verify_ph(sp, self.MSG, ctx[:255], pk))
        sp = ed25519.ed25519_sign_ph(b"", b"C", sk)
        self.assertTrue(ed25519.ed25519_verify_ph(sp, b"", b"C", pk))

    def test_keypair_and_round_trip(self):
        set_randombytes_hook(lambda n: b"\xff" * n)
        pk, sk = ed25519.ed25519_keypair()
        self.assertEqual(sk, b"\xff" * 32, "the private key is the seed as drawn")
        state = [0x243F6A8885A308D3]

        def rng(n):
            out = bytearray()
            for _ in range(n):
                s = state[0]
                s ^= (s << 13) & 0xFFFFFFFFFFFFFFFF
                s ^= s >> 7
                s ^= (s << 17) & 0xFFFFFFFFFFFFFFFF
                state[0] = s
                out.append((s >> 24) & 0xFF)
            return bytes(out)

        set_randombytes_hook(rng)
        for i in range(8):
            m = rng(i * 9)
            pk, sk = ed25519.ed25519_keypair()
            pk2, sk2 = ed25519.ed25519_keypair()
            self.assertNotEqual(sk, sk2)
            self.assertNotEqual(pk, pk2)
            self.assertEqual(ed25519.ed25519_public_from_private(sk), pk)
            self.assertEqual(ed25519.ed25519_keypair_derand(sk), (pk, sk))
            sig = ed25519.ed25519_sign(m, sk)
            self.assertEqual(len(sig), 64)
            self.assertEqual(sig[63] & 0xE0, 0)
            self.assertTrue(ed25519.ed25519_verify(sig, m, pk))
            self.assertFalse(ed25519.ed25519_verify(sig, m, pk2))
            self.assertFalse(ed25519.ed25519_verify(sig, m + b"\x00", pk))
            if m:
                self.assertFalse(ed25519.ed25519_verify(sig, m[:-1], pk))
                self.assertFalse(ed25519.ed25519_verify(sig, m[:-1] + bytes([m[-1] ^ 1]), pk))

    def test_tampering(self):
        sk = bytes(range(32))
        pk = ed25519.ed25519_public_from_private(sk)
        sig = ed25519.ed25519_sign(self.MSG, sk)
        # every bit of the signature, every bit of the public key
        for i in range(512):
            s = bytearray(sig)
            s[i >> 3] ^= 1 << (i & 7)
            self.assertFalse(ed25519.ed25519_verify(bytes(s), self.MSG, pk), "signature bit %d" % i)
        for i in range(256):
            p = bytearray(pk)
            p[i >> 3] ^= 1 << (i & 7)
            self.assertFalse(ed25519.ed25519_verify(sig, self.MSG, bytes(p)), "public key bit %d" % i)
        for i in range(0, 256, 37):
            k = bytearray(sk)
            k[i >> 3] ^= 1 << (i & 7)
            self.assertNotEqual(ed25519.ed25519_public_from_private(bytes(k)), pk)
            s = ed25519.ed25519_sign(self.MSG, bytes(k))
            self.assertNotEqual(s, sig)
            self.assertFalse(ed25519.ed25519_verify(s, self.MSG, pk))

    def test_system_rng(self):
        pk, sk = ed25519.ed25519_keypair()
        pk2, sk2 = ed25519.ed25519_keypair()
        self.assertNotEqual(sk, sk2)
        sig = ed25519.ed25519_sign(self.MSG, sk)
        self.assertTrue(ed25519.ed25519_verify(sig, self.MSG, pk))
        self.assertFalse(ed25519.ed25519_verify(sig, self.MSG, pk2))

    def test_rng_failure(self):
        def failing(n):
            raise NcError("rng failed")

        set_randombytes_hook(failing)
        with self.assertRaises(NcError):
            ed25519.ed25519_keypair()
        # signing and verifying draw no randomness
        sk = bytes([7]) * 32
        pk = ed25519.ed25519_public_from_private(sk)
        self.assertTrue(ed25519.ed25519_verify(ed25519.ed25519_sign(b"m", sk), b"m", pk))
        set_randombytes_hook(lambda n: b"\x00" * (n - 1))  # short output
        with self.assertRaises(NcError):
            ed25519.ed25519_keypair()
        set_randombytes_hook(None)
        ed25519.ed25519_keypair()


if __name__ == "__main__":
    unittest.main()
