"""Tests of newciphers.aead (counterpart of ../tests/test_aead.c).

Run from src_python:   NEWCIPHERS_BACKEND=pure python -m unittest tests.test_aead

Vector files: ../tests/kat/aead/ (sources in its README.md).
1. AES-GCM: NIST CAVP gcmEncryptExtIV / gcmDecrypt (trimmed), the 18 McGrew-Viega test cases,
   Wycheproof aes_gcm_test.
2. ChaCha20-Poly1305: RFC 8439 section 2 and appendix A, Wycheproof chacha20_poly1305_test.
3. AES key wrap: RFC 3394, RFC 5649, NIST CAVP KW/KWP, Wycheproof aes_wrap_test / aes_kwp_test.
4. The Wycheproof .txt files (read by the C and Rust tests) equal the original JSON.
5. Round trips, tampering, parameter checks, nonce generators, RNG failure.

By default every 3rd CAVP GCM vector is run (about 2250 of 6750); NC_FULL_KAT=1 runs all.
"""

import json
import os
import unittest

from newciphers import aead
from newciphers.common import NcError, set_randombytes_hook

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "aead")
)
FULL = os.environ.get("NC_FULL_KAT") == "1"


def records(name):
    """'name = value' records separated by blank lines; '#' and '[' lines are skipped; a line
    without '=' (CAVP 'FAIL') is a field with an empty value."""
    out, cur = [], {}
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            line = line.strip()
            if not line:
                if cur:
                    out.append(cur)
                    cur = {}
                continue
            if line[0] in "#[":
                continue
            k, sep, v = line.partition("=")
            cur[k.strip()] = v.strip() if sep else ""
    if cur:
        out.append(cur)
    return out


def hx(r, k):
    return bytes.fromhex(r[k])


def fill(n, seed):
    x = (0x9E3779B9 * (seed + 1)) & 0xFFFFFFFF
    out = bytearray()
    for _ in range(n):
        x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
        out.append(x >> 24)
    return bytes(out)


class TestAesGcm(unittest.TestCase):
    def check(self, r):
        key, iv, aad, pt, ct, tag = (hx(r, k) for k in ("Key", "IV", "AAD", "PT", "CT", "Tag"))
        self.assertEqual(aead.aead_aes_gcm_encrypt_iv(key, iv, aad, pt, len(tag)), (ct, tag))
        self.assertEqual(aead.aead_aes_gcm_decrypt_iv(key, iv, aad, ct, tag), pt)
        if len(iv) == 12:
            self.assertEqual(aead.aead_aes_gcm_encrypt(key, iv, aad, pt, len(tag)), (ct, tag))
            self.assertEqual(aead.aead_aes_gcm_decrypt(key, iv, aad, ct, tag), pt)
            if len(tag) == 16:
                self.assertEqual(aead.aead_aes_gcm_seal(key, iv, aad, pt), ct + tag)
                self.assertEqual(aead.aead_aes_gcm_open(key, iv, aad, ct + tag), pt)

    def test_cavp_encrypt(self):
        for ks in ("128", "192", "256"):
            recs = records("gcmEncryptExtIV%s.rsp" % ks)
            self.assertEqual(len(recs), 1125)
            for r in recs if FULL else recs[::3]:
                self.check(r)

    def test_cavp_decrypt(self):
        for ks in ("128", "192", "256"):
            recs = records("gcmDecrypt%s.rsp" % ks)
            self.assertEqual(len(recs), 1125)
            nfail = 0
            for r in recs if FULL else recs[::3]:
                key, iv, aad, ct, tag = (hx(r, k) for k in ("Key", "IV", "AAD", "CT", "Tag"))
                if "FAIL" in r:
                    nfail += 1
                    with self.assertRaises(NcError):
                        aead.aead_aes_gcm_decrypt_iv(key, iv, aad, ct, tag)
                else:
                    self.assertEqual(aead.aead_aes_gcm_decrypt_iv(key, iv, aad, ct, tag), hx(r, "PT"))
            self.assertGreater(nfail, 0)

    def test_gcm_spec(self):
        recs = records("gcm_spec_testcases.txt")
        self.assertEqual(len(recs), 18)
        for r in recs:
            self.check(r)

    def test_wycheproof(self):
        recs = records("wycheproof_aes_gcm_test.txt")
        self.assertEqual(len(recs), 316)
        count = {"valid": 0, "invalid": 0}
        for r in recs:
            key, iv, aad, msg, ct, tag = (hx(r, k) for k in ("key", "iv", "aad", "msg", "ct", "tag"))
            count[r["result"]] += 1
            if r["result"] == "valid":
                self.assertEqual(aead.aead_aes_gcm_decrypt_iv(key, iv, aad, ct, tag), msg, r["tcId"])
                self.assertEqual(aead.aead_aes_gcm_encrypt_iv(key, iv, aad, msg), (ct, tag), r["tcId"])
            else:
                with self.assertRaises(NcError, msg=r["tcId"]):
                    aead.aead_aes_gcm_decrypt_iv(key, iv, aad, ct, tag)
        self.assertEqual(count, {"valid": 229, "invalid": 87})


class TestChaCha20Poly1305(unittest.TestCase):
    def test_rfc8439(self):
        recs = records("rfc8439_vectors.txt")
        self.assertEqual(len(recs), 28)
        per = {}
        for r in recs:
            t = r["Type"]
            per[t] = per.get(t, 0) + 1
            key = hx(r, "Key")
            counter = int(r.get("Counter", "0"))
            if t in ("block", "keygen"):
                want = hx(r, "Out")
                self.assertEqual(aead.aead_chacha20_xor(key, hx(r, "Nonce"), counter, bytes(len(want))), want, r["Section"])
            elif t == "encrypt":
                self.assertEqual(aead.aead_chacha20_xor(key, hx(r, "Nonce"), counter, hx(r, "In")), hx(r, "Out"), r["Section"])
            elif t == "poly1305":
                self.assertEqual(aead.aead_poly1305(key, hx(r, "In")), hx(r, "Tag"), r["Section"])
            else:
                nonce, aad, pt, ct, tag = (hx(r, k) for k in ("Nonce", "AAD", "PT", "CT", "Tag"))
                self.assertEqual(aead.aead_chacha20_poly1305_encrypt(key, nonce, aad, pt), (ct, tag))
                self.assertEqual(aead.aead_chacha20_poly1305_decrypt(key, nonce, aad, ct, tag), pt)
                self.assertEqual(aead.aead_chacha20_poly1305_seal(key, nonce, aad, pt), ct + tag)
                self.assertEqual(aead.aead_chacha20_poly1305_open(key, nonce, aad, ct + tag), pt)
        self.assertEqual(per, {"block": 6, "encrypt": 4, "poly1305": 12, "keygen": 4, "aead": 2})

    def test_wycheproof(self):
        recs = records("wycheproof_chacha20_poly1305_test.txt")
        self.assertEqual(len(recs), 325)
        count = {"valid": 0, "invalid": 0}
        for r in recs:
            key, iv, aad, msg, ct, tag = (hx(r, k) for k in ("key", "iv", "aad", "msg", "ct", "tag"))
            count[r["result"]] += 1
            if r["result"] == "valid":
                self.assertEqual(aead.aead_chacha20_poly1305_decrypt(key, iv, aad, ct, tag), msg, r["tcId"])
                self.assertEqual(aead.aead_chacha20_poly1305_encrypt(key, iv, aad, msg), (ct, tag), r["tcId"])
            else:
                with self.assertRaises(NcError, msg=r["tcId"]):
                    aead.aead_chacha20_poly1305_decrypt(key, iv, aad, ct, tag)
                if len(iv) != 12:
                    with self.assertRaises(NcError):
                        aead.aead_chacha20_poly1305_encrypt(key, iv, aad, msg)
        self.assertEqual(count, {"valid": 256, "invalid": 69})


class TestKeyWrap(unittest.TestCase):
    FN = {
        False: (aead.aead_aes_kw_wrap, aead.aead_aes_kw_unwrap),
        True: (aead.aead_aes_kwp_wrap, aead.aead_aes_kwp_unwrap),
    }

    def test_rfc(self):
        recs = records("rfc3394_rfc5649_vectors.txt")
        self.assertEqual(len(recs), 8)
        for r in recs:
            wrap, unwrap = self.FN[r["Alg"] == "KWP"]
            k, p, c = hx(r, "K"), hx(r, "P"), hx(r, "C")
            self.assertEqual(wrap(k, p), c, r["Section"])
            self.assertEqual(unwrap(k, c), p, r["Section"])

    def test_cavp(self):
        for alg, kwp in (("KW", False), ("KWP", True)):
            wrap, unwrap = self.FN[kwp]
            for ks in ("128", "192", "256"):
                recs = records("%s_AE_%s.txt" % (alg, ks))
                self.assertEqual(len(recs), 100)
                for r in recs:
                    k, p, c = hx(r, "K"), hx(r, "P"), hx(r, "C")
                    self.assertEqual(wrap(k, p), c)
                    self.assertEqual(unwrap(k, c), p)
                recs = records("%s_AD_%s.txt" % (alg, ks))
                self.assertEqual(len(recs), 100)
                nfail = 0
                for r in recs:
                    k, c = hx(r, "K"), hx(r, "C")
                    if "FAIL" in r:
                        nfail += 1
                        with self.assertRaises(NcError):
                            unwrap(k, c)
                    else:
                        self.assertEqual(unwrap(k, c), hx(r, "P"))
                self.assertEqual(nfail, 20)

    def test_wycheproof(self):
        for name, kwp, want in (("wycheproof_aes_wrap_test.txt", False, (36, 126, 3)),
                                ("wycheproof_aes_kwp_test.txt", True, (77, 177, 0))):
            wrap, unwrap = self.FN[kwp]
            recs = records(name)
            count = {"valid": 0, "invalid": 0, "acceptable": 0}
            for r in recs:
                k, p, c = hx(r, "key"), hx(r, "msg"), hx(r, "ct")
                count[r["result"]] += 1
                if r["result"] == "valid":
                    self.assertEqual(unwrap(k, c), p, r["tcId"])
                    self.assertEqual(wrap(k, p), c, r["tcId"])
                elif r["result"] == "invalid":
                    with self.assertRaises(NcError, msg=r["tcId"]):
                        unwrap(k, c)
                    try:
                        self.assertNotEqual(wrap(k, p), c)
                    except NcError:
                        pass
                else:                           # either verdict, but never a wrong plaintext
                    try:
                        self.assertEqual(unwrap(k, c), p)
                    except NcError:
                        pass
            self.assertEqual((count["valid"], count["invalid"], count["acceptable"]), want)


class TestWycheproofConversion(unittest.TestCase):
    """The .txt files are a format conversion of the JSON originals: same tests, same values."""

    def test_same_content(self):
        for name in ("aes_gcm_test", "chacha20_poly1305_test", "aes_wrap_test", "aes_kwp_test"):
            with open(os.path.join(KAT_DIR, "wycheproof_%s.json" % name), "r", encoding="utf-8") as f:
                d = json.load(f)
            tests = [t for g in d["testGroups"] for t in g["tests"]]
            recs = records("wycheproof_%s.txt" % name)
            self.assertEqual(len(recs), d["numberOfTests"])
            self.assertEqual(len(recs), len(tests))
            for r, t in zip(recs, tests):
                self.assertEqual(int(r["tcId"]), t["tcId"])
                self.assertEqual(r["result"], t["result"])
                self.assertEqual(r["flags"], ",".join(t["flags"]))
                for k in ("key", "iv", "aad", "msg", "ct", "tag"):
                    self.assertEqual(r.get(k), t.get(k), (name, t["tcId"], k))


class TestRoundTripAndTamper(unittest.TestCase):
    def test_round_trip(self):
        for n in (0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 257):
            pt, nonce, aad = fill(n, n), fill(12, 7 + n), fill(n * 7 % 41, 99 + n)
            for kl in (16, 24, 32):
                key = fill(kl, 3 + kl)
                ct, full = aead.aead_aes_gcm_encrypt(key, nonce, aad, pt)
                for tl in range(12, 17):
                    c2, tag = aead.aead_aes_gcm_encrypt(key, nonce, aad, pt, tl)
                    self.assertEqual((c2, tag), (ct, full[:tl]))
                    self.assertEqual(aead.aead_aes_gcm_decrypt(key, nonce, aad, ct, tag), pt)
                iv = fill(1 + n % 100, 5)
                c, t = aead.aead_aes_gcm_encrypt_iv(key, iv, aad, pt)
                self.assertEqual(aead.aead_aes_gcm_decrypt_iv(key, iv, aad, c, t), pt)
                if n >= 16 and n % 8 == 0:
                    c = aead.aead_aes_kw_wrap(key, pt)
                    self.assertEqual(len(c), n + 8)
                    self.assertEqual(aead.aead_aes_kw_unwrap(key, c), pt)
                if n >= 1:
                    c = aead.aead_aes_kwp_wrap(key, pt)
                    self.assertEqual(len(c), aead.aes_kwp_ctbytes(n))
                    self.assertEqual(aead.aead_aes_kwp_unwrap(key, c), pt)
            key = fill(32, 11 + n)
            ct, tag = aead.aead_chacha20_poly1305_encrypt(key, nonce, aad, pt)
            self.assertEqual(aead.aead_chacha20_poly1305_decrypt(key, nonce, aad, ct, tag), pt)
            self.assertEqual(aead.aead_chacha20_poly1305_open(key, nonce, aad, ct + tag), pt)
        # None = empty
        k, n12 = bytes(32), bytes(12)
        self.assertEqual(aead.aead_aes_gcm_encrypt(k, n12, None, None), aead.aead_aes_gcm_encrypt(k, n12, b"", b""))
        self.assertEqual(aead.aead_chacha20_poly1305_encrypt(k, n12, None, None),
                         aead.aead_chacha20_poly1305_encrypt(k, n12, b"", b""))

    def flips(self, data, step=1):
        for i in range(0, 8 * len(data), step):
            b = bytearray(data)
            b[i // 8] ^= 1 << (i % 8)
            yield bytes(b)

    def test_tamper(self):
        key, nonce, aad, pt = fill(32, 1), fill(12, 2), fill(21, 3), fill(45, 4)
        for kl in (16, 24, 32):
            for tl in (12, 16):
                ct, tag = aead.aead_aes_gcm_encrypt(key[:kl], nonce, aad, pt, tl)
                cases = [(nonce, aad, ct, t) for t in self.flips(tag)]
                cases += [(nonce, aad, c, tag) for c in self.flips(ct, 8)]
                cases += [(nonce, a, ct, tag) for a in self.flips(aad, 8)]
                cases += [(x, aad, ct, tag) for x in self.flips(nonce, 8)]
                cases += [(nonce, aad[:-1], ct, tag), (nonce, aad, ct[:-1], tag),
                          (nonce, aad, ct, tag[:11]), (nonce, aad, ct, tag + bytes(17 - tl))]
                # (a 12..15-byte prefix of a 16-byte tag IS a valid shorter tag: the receiver
                # must fix the tag length, see the README)
                for n_, a_, c_, t_ in cases:
                    with self.assertRaises(NcError):
                        aead.aead_aes_gcm_decrypt(key[:kl], n_, a_, c_, t_)
                self.assertEqual(aead.aead_aes_gcm_decrypt(key[:kl], nonce, aad, ct, tag), pt)
        sealed = aead.aead_chacha20_poly1305_seal(key, nonce, aad, pt)
        for s in self.flips(sealed):
            with self.assertRaises(NcError):
                aead.aead_chacha20_poly1305_open(key, nonce, aad, s)
        for a in self.flips(aad, 8):
            with self.assertRaises(NcError):
                aead.aead_chacha20_poly1305_open(key, nonce, a, sealed)
        for kl in (16, 24, 32):
            c = aead.aead_aes_kw_wrap(key[:kl], pt[:40])
            for x in self.flips(c, 5):
                with self.assertRaises(NcError):
                    aead.aead_aes_kw_unwrap(key[:kl], x)
            with self.assertRaises(NcError):
                aead.aead_aes_kwp_unwrap(key[:kl], c)
            for n in (1, 9, 17):
                c = aead.aead_aes_kwp_wrap(key[:kl], pt[:n])
                for x in self.flips(c, 3):
                    with self.assertRaises(NcError):
                        aead.aead_aes_kwp_unwrap(key[:kl], x)

    def test_parameters(self):
        k, n12, buf = bytes(32), bytes(12), bytes(64)
        bad = [
            lambda: aead.aead_aes_gcm_encrypt_iv(k, b"", b"", buf),
            lambda: aead.aead_aes_gcm_open(k, n12, b"", buf[:15]),
            lambda: aead.aead_chacha20_poly1305_open(k, n12, b"", buf[:15]),
            lambda: aead.aead_chacha20_xor(k, n12, 0xFFFFFFFF, bytes(65)),
            lambda: aead.aead_chacha20_xor(k, n12, -1, buf),
            lambda: aead.aead_chacha20_xor(k, n12, 1 << 32, buf),
            lambda: aead.aead_aes_gcm_encrypt(k, n12, b"", "text"),
            lambda: aead.aead_aes_gcm_encrypt(k, n12, b"", buf, 16.0),
            lambda: aead.aead_aes_kwp_wrap(k, b""),
            lambda: aead.aead_poly1305(k[:31], buf),
            lambda: aead.aead_noncegen_init_deterministic(bytes(5)),
            lambda: aead.aead_noncegen_init_deterministic(None),
            lambda: aead.aead_noncegen_next(None),
        ]
        for kl in (0, 1, 15, 17, 23, 25, 31, 33, 64):
            kk = bytes(kl)
            bad += [
                lambda kk=kk: aead.aead_aes_gcm_encrypt(kk, n12, b"", buf),
                lambda kk=kk: aead.aead_aes_gcm_decrypt(kk, n12, b"", buf, bytes(16)),
                lambda kk=kk: aead.aead_aes_kw_wrap(kk, buf[:16]),
                lambda kk=kk: aead.aead_aes_kw_unwrap(kk, buf[:24]),
                lambda kk=kk: aead.aead_aes_kwp_wrap(kk, buf[:16]),
                lambda kk=kk: aead.aead_aes_kwp_unwrap(kk, buf[:24]),
                lambda kk=kk: aead.aead_chacha20_poly1305_encrypt(kk, n12, b"", buf),
                lambda kk=kk: aead.aead_chacha20_xor(kk, n12, 0, buf),
            ]
        for tl in (0, 1, 4, 8, 11, 17, 32):
            bad += [
                lambda tl=tl: aead.aead_aes_gcm_encrypt(k, n12, b"", buf, tl),
                lambda tl=tl: aead.aead_aes_gcm_decrypt(k, n12, b"", buf, bytes(tl)),
                lambda tl=tl: aead.aead_chacha20_poly1305_decrypt(k, n12, b"", buf, bytes(tl)),
            ]
        for nl in (0, 8, 11, 13, 16, 24):
            nn = bytes(nl)
            bad += [
                lambda nn=nn: aead.aead_aes_gcm_encrypt(k, nn, b"", buf),
                lambda nn=nn: aead.aead_aes_gcm_decrypt(k, nn, b"", buf, bytes(16)),
                lambda nn=nn: aead.aead_aes_gcm_seal(k, nn, b"", buf),
                lambda nn=nn: aead.aead_chacha20_poly1305_encrypt(k, nn, b"", buf),
                lambda nn=nn: aead.aead_chacha20_xor(k, nn, 0, buf),
            ]
        bad += [lambda n=n: aead.aead_aes_kw_wrap(k, bytes(n)) for n in (0, 8, 17, 20)]
        bad += [lambda n=n: aead.aead_aes_kw_unwrap(k, bytes(n)) for n in (0, 8, 16, 25)]
        bad += [lambda n=n: aead.aead_aes_kwp_unwrap(k, bytes(n)) for n in (0, 8, 17)]
        for f in bad:
            with self.assertRaises(NcError):
                f()
        self.assertEqual(len(aead.aead_chacha20_xor(k, n12, 0xFFFFFFFF, bytes(64))), 64)
        # limits (constants as in nc_aead.h)
        self.assertEqual(aead.AES_GCM_MAX_PT_BYTES, 2**36 - 32)
        self.assertEqual(aead.CHACHA20_POLY1305_MAX_PT_BYTES, (2**32 - 1) * 64)


class TestNonceGenerator(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_deterministic(self):
        fixed = bytes.fromhex("deadbeef")
        g = aead.aead_noncegen_init_deterministic(fixed)
        for i in range(300):
            self.assertEqual(aead.aead_noncegen_next(g), fixed + i.to_bytes(8, "big"))
        g.count = aead.NONCE_MAX_DETERMINISTIC - 1
        self.assertEqual(g.next(), fixed + bytes.fromhex("fffffffffffffffe"))
        for _ in range(2):
            with self.assertRaises(NcError):
                g.next()
        self.assertEqual(g.count, aead.NONCE_MAX_DETERMINISTIC)

    def test_random(self):
        g = aead.aead_noncegen_init_random()
        a, b = g.next(), g.next()
        self.assertEqual((len(a), len(b), g.count), (12, 12, 2))
        self.assertNotEqual(a, b)
        g.count = aead.NONCE_MAX_RANDOM - 1
        g.next()
        with self.assertRaises(NcError):
            g.next()
        self.assertEqual(g.count, aead.NONCE_MAX_RANDOM)
        self.assertNotEqual(aead.aead_random_nonce(), aead.aead_random_nonce())

    def test_rng_hook_and_failure(self):
        set_randombytes_hook(lambda n: bytes([0x5A]) * n)
        g = aead.aead_noncegen_init_random()
        self.assertEqual(g.next(), b"\x5a" * 12)
        self.assertEqual(aead.aead_random_nonce(), b"\x5a" * 12)

        def failing(n):
            raise NcError("rng broken")

        set_randombytes_hook(failing)
        with self.assertRaises(NcError):
            g.next()
        self.assertEqual(g.count, 1)            # a failed draw is not counted
        with self.assertRaises(NcError):
            aead.aead_random_nonce()
        set_randombytes_hook(lambda n: b"short")
        with self.assertRaises(NcError):
            g.next()
        self.assertEqual(g.count, 1)


if __name__ == "__main__":
    unittest.main()
