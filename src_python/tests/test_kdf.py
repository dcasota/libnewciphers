"""Tests of newciphers.kdf (counterpart of ../tests/test_kdf.c).

Run from src_python:   python -m unittest tests.test_kdf

Vector files from ../tests/kat/kdf/ (read at run time): RFC 4231 (HMAC-SHA-2), NIST CAVP
HMAC.rsp, RFC 5869 appendix A (the SHA-256 cases), Project Wycheproof HMAC (nine hashes) and
HKDF (three hashes) files with their valid and invalid cases. Plus incremental against
one-shot, tampering, limits, zero lengths, a comparison with the standard ``hmac`` module, and
argument checks.
"""

import hmac as std_hmac
import json
import os
import unittest

from newciphers import hash as nh
from newciphers import kdf
from newciphers.common import NcError

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "kdf")
)

IDS = [nh.SHA224, nh.SHA256, nh.SHA384, nh.SHA512, nh.SHA512_256,
       nh.SHA3_224, nh.SHA3_256, nh.SHA3_384, nh.SHA3_512]
STD_NAMES = {nh.SHA224: "sha224", nh.SHA256: "sha256", nh.SHA384: "sha384", nh.SHA512: "sha512",
             nh.SHA3_224: "sha3_224", nh.SHA3_256: "sha3_256", nh.SHA3_384: "sha3_384",
             nh.SHA3_512: "sha3_512"}


def fields(name):
    out = []
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("["):
                s = s.strip("[]")
            if "=" not in s:
                continue
            k, v = s.split("=", 1)
            out.append((k.strip(), v.strip()))
    return out


def wycheproof(name):
    with open(os.path.join(KAT_DIR, name), "r", encoding="utf-8") as f:
        return json.load(f)


def taglen_ok(id, tl):
    d = nh.hash_digest_len(id)
    return min(d // 2, 16) <= tl <= d


def hmac_inc(id, key, msg, step):
    h = kdf.Hmac(id, key)
    off = 0
    while off < len(msg):
        n = 1 + (off * 7 + step) % 67
        h.update(msg[off:off + n])
        off += n
    return h.final()


class HmacVectors(unittest.TestCase):
    def check_valid(self, id, key, msg, tag, n, what):
        tl = len(tag)
        self.assertTrue(0 < tl <= nh.hash_digest_len(id), what)
        self.assertEqual(kdf.kdf_hmac(id, key, msg)[:tl], tag, what)
        self.assertEqual(hmac_inc(id, key, msg, n)[:tl], tag, what)
        if taglen_ok(id, tl):
            self.assertIs(kdf.kdf_hmac_verify(id, tag, key, msg), True, what)
            h = kdf.Hmac(id, key)
            h.update(msg)
            self.assertIs(h.final_verify(tag), True, what)
            bad = bytearray(tag)
            bad[n % tl] ^= 1 << (n % 8)
            self.assertIs(kdf.kdf_hmac_verify(id, bytes(bad), key, msg), False, what)
        else:
            with self.assertRaises(NcError):
                kdf.kdf_hmac_verify(id, tag, key, msg)

    def run_rsp(self, name, expect):
        by_l = {28: nh.SHA224, 32: nh.SHA256, 48: nh.SHA384, 64: nh.SHA512}
        id = None
        klen = tlen = n = 0
        key = msg = b""
        for k, v in fields(name):
            if k == "L":
                id = by_l[int(v)]
            elif k == "Klen":
                klen = int(v)
            elif k == "Tlen":
                tlen = int(v)
            elif k == "Key":
                key = bytes.fromhex(v)
            elif k == "Msg":
                msg = bytes.fromhex(v)
            elif k == "Mac":
                n += 1
                mac = bytes.fromhex(v)
                self.assertEqual((len(key), len(mac)), (klen, tlen))
                self.check_valid(id, key, msg, mac, n, "%s vector %d" % (name, n))
        self.assertEqual(n, expect, name)

    def test_rfc4231(self):
        self.run_rsp("rfc4231.rsp", 28)

    def test_cavp(self):
        self.run_rsp("HMAC.rsp", 1275)

    def test_wycheproof(self):
        files = [("hmac_sha224_test.json", nh.SHA224, "HMACSHA224", (66, 106)),
                 ("hmac_sha256_test.json", nh.SHA256, "HMACSHA256", (66, 108)),
                 ("hmac_sha384_test.json", nh.SHA384, "HMACSHA384", (66, 108)),
                 ("hmac_sha512_test.json", nh.SHA512, "HMACSHA512", (66, 108)),
                 ("hmac_sha512_256_test.json", nh.SHA512_256, "HMACSHA512/256", (66, 109)),
                 ("hmac_sha3_224_test.json", nh.SHA3_224, "HMACSHA3-224", (66, 106)),
                 ("hmac_sha3_256_test.json", nh.SHA3_256, "HMACSHA3-256", (66, 108)),
                 ("hmac_sha3_384_test.json", nh.SHA3_384, "HMACSHA3-384", (66, 108)),
                 ("hmac_sha3_512_test.json", nh.SHA3_512, "HMACSHA3-512", (66, 108))]
        for name, id, alg, counts in files:
            d = wycheproof(name)
            self.assertEqual(d["algorithm"], alg)
            n = valid = invalid = 0
            for g in d["testGroups"]:
                for t in g["tests"]:
                    n += 1
                    what = "%s tcId %d" % (name, t["tcId"])
                    key, msg, tag = (bytes.fromhex(t[k]) for k in ("key", "msg", "tag"))
                    if t["result"] == "valid":
                        valid += 1
                        self.assertEqual(len(tag) * 8, g["tagSize"], what)
                        self.assertTrue(taglen_ok(id, len(tag)), what)
                        self.check_valid(id, key, msg, tag, n, what)
                    else:
                        self.assertEqual(t["result"], "invalid", what)
                        invalid += 1
                        try:
                            ok = kdf.kdf_hmac_verify(id, tag, key, msg)
                        except NcError:
                            ok = False
                        self.assertIs(ok, False, what)
            self.assertEqual(n, d["numberOfTests"], name)
            self.assertEqual((valid, invalid), counts, name)


class HkdfVectors(unittest.TestCase):
    def test_rfc5869(self):
        ikm = salt = info = prk = b""
        ell = n = 0
        for k, v in fields("rfc5869.rsp"):
            if k == "Hash":
                self.assertEqual(v, "SHA-256")
            elif k == "IKM":
                ikm = bytes.fromhex(v)
            elif k == "salt":
                salt = bytes.fromhex(v)
            elif k == "info":
                info = bytes.fromhex(v)
            elif k == "L":
                ell = int(v)
            elif k == "PRK":
                prk = bytes.fromhex(v)
            elif k == "OKM":
                n += 1
                okm = bytes.fromhex(v)
                self.assertEqual(len(okm), ell)
                self.assertEqual(kdf.kdf_hkdf_extract(nh.SHA256, salt, ikm), prk, "case %d" % n)
                self.assertEqual(kdf.kdf_hkdf_expand(nh.SHA256, ell, prk, info), okm, "case %d" % n)
                self.assertEqual(kdf.kdf_hkdf(nh.SHA256, ell, salt, ikm, info), okm, "case %d" % n)
        self.assertEqual(n, 3)

    def test_wycheproof(self):
        files = [("hkdf_sha256_test.json", nh.SHA256, "HKDF-SHA-256", (83, 3)),
                 ("hkdf_sha384_test.json", nh.SHA384, "HKDF-SHA-384", (80, 3)),
                 ("hkdf_sha512_test.json", nh.SHA512, "HKDF-SHA-512", (80, 3))]
        for name, id, alg, counts in files:
            d = wycheproof(name)
            self.assertEqual(d["algorithm"], alg)
            n = valid = invalid = 0
            for g in d["testGroups"]:
                for t in g["tests"]:
                    n += 1
                    what = "%s tcId %d" % (name, t["tcId"])
                    ikm, salt, info, okm = (bytes.fromhex(t[k]) for k in ("ikm", "salt", "info", "okm"))
                    if t["result"] == "valid":
                        valid += 1
                        self.assertEqual(len(okm), t["size"], what)
                        self.assertEqual(kdf.kdf_hkdf(id, t["size"], salt, ikm, info), okm, what)
                        prk = kdf.kdf_hkdf_extract(id, salt, ikm)
                        self.assertEqual(kdf.kdf_hkdf_expand(id, t["size"], prk, info), okm, what)
                    else:
                        self.assertEqual(t["result"], "invalid", what)
                        invalid += 1
                        with self.assertRaises(NcError):
                            kdf.kdf_hkdf(id, t["size"], salt, ikm, info)
            self.assertEqual(n, d["numberOfTests"], name)
            self.assertEqual((valid, invalid), counts, name)


class Properties(unittest.TestCase):
    key = bytes((i * 29 + 1) & 0xFF for i in range(600))
    msg = bytes((i * 13 + 7) & 0xFF for i in range(600))

    def test_hmac(self):
        key, msg = self.key, self.msg
        for id in IDS:
            L, B = nh.hash_digest_len(id), nh.hash_block_len(id)
            for kl in (0, 1, B - 2, B - 1, B, B + 1, 2 * B - 1, 2 * B, 2 * B + 1):
                for ml in (0, 1, B - 2, B - 1, B, B + 1, 2 * B, 2 * B + 2):
                    t = kdf.kdf_hmac(id, key[:kl], msg[:ml])
                    self.assertEqual(len(t), L)
                    for s in (1, 32, 63):
                        self.assertEqual(hmac_inc(id, key[:kl], msg[:ml], s), t)
                    self.assertIs(kdf.kdf_hmac_verify(id, t, key[:kl], msg[:ml]), True)
                    if id in STD_NAMES:  # independent implementation in the standard library
                        self.assertEqual(std_hmac.new(key[:kl], msg[:ml], STD_NAMES[id]).digest(), t)
            # long key == H(key); short key == zero-padded key; empty key == None == zero block
            self.assertEqual(kdf.kdf_hmac(id, key[:B + 5], msg[:77]),
                             kdf.kdf_hmac(id, nh.hash_digest(id, key[:B + 5]), msg[:77]))
            self.assertEqual(kdf.kdf_hmac(id, key[:20], msg[:77]),
                             kdf.kdf_hmac(id, key[:20] + bytes(B - 20), msg[:77]))
            self.assertEqual(kdf.kdf_hmac(id, b"", msg[:10]), kdf.kdf_hmac(id, bytes(B), msg[:10]))
            self.assertEqual(kdf.kdf_hmac(id, None, msg[:10]), kdf.kdf_hmac(id, b"", msg[:10]))
            self.assertEqual(kdf.kdf_hmac(id, key[:20], None), kdf.kdf_hmac(id, key[:20], b""))

            # tamper: every bit of the tag, every byte of key and message
            k, m = key[:40], msg[:150]
            t = kdf.kdf_hmac(id, k, m)
            for i in range(8 * L):
                bad = bytearray(t)
                bad[i // 8] ^= 1 << (i % 8)
                self.assertIs(kdf.kdf_hmac_verify(id, bytes(bad), k, m), False)
            for i in range(len(k)):
                k2 = bytearray(k)
                k2[i] ^= 0x80
                self.assertIs(kdf.kdf_hmac_verify(id, t, bytes(k2), m), False)
            for i in range(len(m)):
                m2 = bytearray(m)
                m2[i] ^= 0x01
                self.assertIs(kdf.kdf_hmac_verify(id, t, k, bytes(m2)), False)
            self.assertIs(kdf.kdf_hmac_verify(id, t, k[:39], m), False)
            self.assertIs(kdf.kdf_hmac_verify(id, t, k, m[:149]), False)
            # every tag length
            long = t + b"\x00\x00"
            for i in range(L + 3):
                h = kdf.Hmac(id, k)
                h.update(m)
                if taglen_ok(id, i):
                    self.assertIs(kdf.kdf_hmac_verify(id, long[:i], k, m), True)
                    self.assertIs(h.final_verify(long[:i]), True)
                    bad = bytearray(t[:i])
                    bad[i - 1] ^= 0x40
                    self.assertIs(kdf.kdf_hmac_verify(id, bytes(bad), k, m), False)
                else:
                    with self.assertRaises(NcError):
                        kdf.kdf_hmac_verify(id, long[:i], k, m)
                    with self.assertRaises(NcError):
                        h.final_verify(long[:i])
                with self.assertRaises(NcError):  # the object is finished either way
                    h.update(b"x")
            # copy, use after final, clear
            c = kdf.Hmac(id, k)
            self.assertEqual(c.id, id)
            c.update(m[:50])
            d = c.copy()
            c.update(m[50:])
            self.assertEqual(c.final(), t)
            self.assertEqual(d.final(), kdf.kdf_hmac(id, k, m[:50]))
            for call in (lambda: c.update(b"x"), c.final, lambda: c.final_verify(t), c.copy):
                with self.assertRaises(NcError):
                    call()
            e = kdf.Hmac(id, k)
            e.clear()
            with self.assertRaises(NcError):
                e.final()

    def test_hkdf(self):
        key = bytes((i * 5 + 3) & 0xFF for i in range(300))
        salt = bytes((i * 3 + 1) & 0xFF for i in range(300))
        info = bytes((i + 9) & 0xFF for i in range(300))
        for id in IDS:
            L = nh.hash_digest_len(id)
            mx = kdf.HKDF_MAX_BLOCKS * L
            prk = kdf.kdf_hkdf_extract(id, salt[:20], key[:50])
            self.assertEqual(prk, kdf.kdf_hmac(id, salt[:20], key[:50]))
            self.assertEqual(kdf.kdf_hkdf_extract(id, b"", key[:50]), kdf.kdf_hkdf_extract(id, bytes(L), key[:50]))
            self.assertEqual(kdf.kdf_hkdf_extract(id, None, key[:50]), kdf.kdf_hkdf_extract(id, b"", key[:50]))
            self.assertEqual(kdf.kdf_hkdf_extract(id, salt[:20], b""), kdf.kdf_hmac(id, salt[:20], b""))
            # T1 = HMAC(PRK, info | 1), T2 = HMAC(PRK, T1 | info | 2)
            t1 = kdf.kdf_hmac(id, prk, info[:10] + b"\x01")
            t2 = kdf.kdf_hmac(id, prk, t1 + info[:10] + b"\x02")
            self.assertEqual(kdf.kdf_hkdf_expand(id, 2 * L, prk, info[:10]), t1 + t2)
            self.assertEqual(kdf.kdf_hkdf_expand(id, 100, prk, None), kdf.kdf_hkdf_expand(id, 100, prk, b""))
            full = kdf.kdf_hkdf_expand(id, mx, prk, info[:30])
            self.assertEqual(len(full), mx)
            for n in range(3 * L + 2):
                self.assertEqual(kdf.kdf_hkdf_expand(id, n, prk, info[:30]), full[:n])
            self.assertEqual(kdf.kdf_hkdf_expand(id, mx - 1, prk, info[:30]), full[:mx - 1])
            for bad in (mx + 1, 1 << 64, -1, None, 1.0, True):
                with self.assertRaises(NcError):
                    kdf.kdf_hkdf_expand(id, bad, prk, info[:30])
                with self.assertRaises(NcError):
                    kdf.kdf_hkdf(id, bad, salt[:20], key[:50], info[:30])
            self.assertEqual(kdf.kdf_hkdf_expand(id, 0, prk, info), b"")
            self.assertEqual(kdf.kdf_hkdf(id, 0, salt, key, info), b"")
            with self.assertRaises(NcError):
                kdf.kdf_hkdf_expand(id, 10, prk[:L - 1], info)
            self.assertEqual(len(kdf.kdf_hkdf_expand(id, 10, key[:L + 9], info)), 10)
            o1 = kdf.kdf_hkdf(id, 200, salt[:20], key[:50], info[:30])
            self.assertEqual(o1, kdf.kdf_hkdf_expand(id, 200, prk, info[:30]))
            self.assertNotEqual(o1, kdf.kdf_hkdf(id, 200, salt[:20], key[:50], info[:29]))
            self.assertNotEqual(o1, kdf.kdf_hkdf(id, 200, salt[:19], key[:50], info[:30]))
            self.assertNotEqual(o1, kdf.kdf_hkdf(id, 200, salt[:20], key[:49], info[:30]))
            self.assertEqual(len(kdf.kdf_hkdf(id, 16, None, None, None)), 16)

    def test_sha512_256_fallback(self):
        """HMAC-SHA-512/256 over the pure fallback equals the hashlib path (Wycheproof file)."""
        from newciphers.hash import core as nh_core
        saved = nh_core.HASHLIB_SHA512_256
        nh_core.HASHLIB_SHA512_256 = False
        try:
            d = wycheproof("hmac_sha512_256_test.json")
            n = 0
            for g in d["testGroups"]:
                for t in g["tests"][:8]:
                    if t["result"] != "valid":
                        continue
                    n += 1
                    tag = bytes.fromhex(t["tag"])
                    self.assertEqual(
                        kdf.kdf_hmac(nh.SHA512_256, bytes.fromhex(t["key"]), bytes.fromhex(t["msg"]))[:len(tag)], tag)
            self.assertGreater(n, 10)
        finally:
            nh_core.HASHLIB_SHA512_256 = saved

    def test_bad_arguments(self):
        for bad in (0, 12, -1, None, "sha256", True, nh.SHAKE128, nh.SHAKE256):
            for call in (lambda: kdf.kdf_hmac(bad, b"k", b"m"),
                         lambda: kdf.kdf_hmac_verify(bad, bytes(32), b"k", b"m"),
                         lambda: kdf.Hmac(bad, b"k"),
                         lambda: kdf.kdf_hkdf_extract(bad, b"s", b"k"),
                         lambda: kdf.kdf_hkdf_expand(bad, 16, bytes(64), b"i"),
                         lambda: kdf.kdf_hkdf(bad, 16, b"s", b"k", b"i")):
                with self.assertRaises(NcError):
                    call()
        for bad in ("text", 5, [1]):
            for call in (lambda: kdf.kdf_hmac(nh.SHA256, bad, b"m"),
                         lambda: kdf.kdf_hmac(nh.SHA256, b"k", bad),
                         lambda: kdf.kdf_hmac_verify(nh.SHA256, bad, b"k", b"m"),
                         lambda: kdf.kdf_hmac_verify(nh.SHA256, bytes(32), bad, b"m"),
                         lambda: kdf.kdf_hmac_verify(nh.SHA256, bytes(32), b"k", bad),
                         lambda: kdf.Hmac(nh.SHA256, b"k").update(bad),
                         lambda: kdf.Hmac(nh.SHA256, b"k").final_verify(bad),
                         lambda: kdf.kdf_hkdf_extract(nh.SHA256, bad, b"k"),
                         lambda: kdf.kdf_hkdf_extract(nh.SHA256, b"s", bad),
                         lambda: kdf.kdf_hkdf_expand(nh.SHA256, 16, bad, b"i"),
                         lambda: kdf.kdf_hkdf_expand(nh.SHA256, 16, bytes(32), bad),
                         lambda: kdf.kdf_hkdf(nh.SHA256, 16, bad, b"k", b"i"),
                         lambda: kdf.kdf_hkdf(nh.SHA256, 16, b"s", bad, b"i"),
                         lambda: kdf.kdf_hkdf(nh.SHA256, 16, b"s", b"k", bad)):
                with self.assertRaises(NcError):
                    call()
        self.assertEqual((kdf.HMAC_MAX_BYTES, kdf.HKDF_MAX_BLOCKS), (64, 255))
        # a plain int identifier and bytearray inputs work
        self.assertEqual(kdf.kdf_hmac(2, bytearray(b"k"), memoryview(b"m")), kdf.kdf_hmac(nh.SHA256, b"k", b"m"))


if __name__ == "__main__":
    unittest.main()
