"""Tests of newciphers.hash (counterpart of ../tests/test_hash.c).

Run from src_python:   python -m unittest tests.test_hash

Vector files from ../tests/kat/hash/ (NIST CAVP byte-oriented response files, read at run
time): ShortMsg, LongMsg and Monte Carlo for the nine hash functions; ShortMsg, LongMsg,
VariableOut and Monte Carlo for SHAKE128/256; one million 'a'. Plus incremental against
one-shot around the block boundaries, the pure SHA-512/256 fallback, and argument checks.
"""

import hashlib
import os
import unittest

from newciphers import hash as nh
from newciphers.common import NcError
from newciphers.hash import core as nh_core
from newciphers.hash.sha512t import Sha512_256Pure

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "hash")
)

HASHES = [
    ("SHA224", nh.SHA224, nh.hash_sha224, 28, 64),
    ("SHA256", nh.SHA256, nh.hash_sha256, 32, 64),
    ("SHA384", nh.SHA384, nh.hash_sha384, 48, 128),
    ("SHA512", nh.SHA512, nh.hash_sha512, 64, 128),
    ("SHA512_256", nh.SHA512_256, nh.hash_sha512_256, 32, 128),
    ("SHA3_224", nh.SHA3_224, nh.hash_sha3_224, 28, 144),
    ("SHA3_256", nh.SHA3_256, nh.hash_sha3_256, 32, 136),
    ("SHA3_384", nh.SHA3_384, nh.hash_sha3_384, 48, 104),
    ("SHA3_512", nh.SHA3_512, nh.hash_sha3_512, 64, 72),
]
XOFS = [
    ("SHAKE128", nh.SHAKE128, nh.hash_shake128, 168),
    ("SHAKE256", nh.SHAKE256, nh.hash_shake256, 136),
]
SHORT = [65, 65, 129, 129, 129, 145, 137, 105, 73]
LONG = [17, 17, 33, 33, 33, 26, 26, 26, 26]


def fields(name):
    """"Name = value" lines of a CAVP file; "[Name = value]" headers come back the same way."""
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


def inc_hash(id, m, step):
    h = nh.Hash(id)
    off = 0
    while off < len(m):
        n = (1 + (off * 7 + 3) % 61) if step == 0 else step
        h.update(m[off:off + n])
        off += n
    return h.final()


def inc_xof(id, outlen, m, step):
    h = nh.Hash(id)
    off = 0
    while off < len(m):
        n = 1 + (off * 5 + step) % 97
        h.update(m[off:off + n])
        off += n
    out = b""
    while len(out) < outlen:
        n = min(1 + (len(out) * 3 + step) % 41, outlen - len(out))
        out += h.squeeze(n)
    return out


class CavpHash(unittest.TestCase):
    def run_msg_file(self, name, id, fn, dlen, expect):
        msg, lenbits, n = b"", 0, 0
        for k, v in fields(name):
            if k == "Len":
                lenbits = int(v)
            elif k == "Msg":
                msg = bytes.fromhex(v) if lenbits else b""  # CAVP writes "00" for the empty message
                self.assertEqual(len(msg) * 8, lenbits)
            elif k == "MD":
                n += 1
                md = bytes.fromhex(v)
                self.assertEqual(len(md), dlen)
                self.assertEqual(fn(msg), md, "%s vector %d" % (name, n))
                self.assertEqual(nh.hash_digest(id, msg), md, "%s vector %d by id" % (name, n))
                self.assertEqual(inc_hash(id, msg, 0), md, "%s vector %d incremental" % (name, n))
                self.assertEqual(inc_hash(id, msg, 1 + n % 200), md, "%s vector %d incremental" % (name, n))
        self.assertEqual(n, expect, name)

    def test_short_and_long_messages(self):
        for i, (name, id, fn, dlen, _) in enumerate(HASHES):
            self.run_msg_file(name + "ShortMsg.rsp", id, fn, dlen, SHORT[i])
            self.run_msg_file(name + "LongMsg.rsp", id, fn, dlen, LONG[i])

    def test_monte_carlo(self):
        """SHAVS section 6.4 (SHA-2) and SHA3VS section 6.2.3 (SHA-3)."""
        for i, (name, id, fn, dlen, _) in enumerate(HASHES):
            seed, n = None, 0
            for k, v in fields(name + "Monte.rsp"):
                if k == "Seed":
                    seed = bytes.fromhex(v)
                    self.assertEqual(len(seed), dlen)
                elif k == "MD":
                    self.assertIsNotNone(seed)
                    if i >= 5:
                        for _ in range(1000):
                            seed = fn(seed)
                    else:
                        md = [seed, seed, seed]
                        for _ in range(1000):
                            md = [md[1], md[2], fn(md[0] + md[1] + md[2])]
                        seed = md[2]
                    self.assertEqual(seed, bytes.fromhex(v), "%s checkpoint %d" % (name, n))
                    n += 1
            self.assertEqual(n, 100, name)

    def test_million_a(self):
        big = b"a" * 1000000
        by_name = {h[0]: h for h in HASHES}
        alg, n = None, 0
        for k, v in fields("million_a.rsp"):
            if k == "Alg":
                alg = v
            elif k == "MD":
                _, id, fn, dlen, _ = by_name[alg]
                want = bytes.fromhex(v)
                self.assertEqual(len(want), dlen)
                self.assertEqual(fn(big), want, alg)
                self.assertEqual(inc_hash(id, big, 1000), want, alg)
                self.assertEqual(inc_hash(id, big, 0), want, alg)
                n += 1
        self.assertEqual(n, 8)


class CavpShake(unittest.TestCase):
    def run_file(self, name, id, fn, expect):
        msg, lenbits, outbits, have_len, n = b"", 0, 0, False, 0
        for k, v in fields(name):
            if k == "Outputlen":
                outbits = int(v)
            elif k == "Input Length":
                lenbits = int(v)
            elif k == "Len":
                lenbits, have_len = int(v), True
            elif k == "Msg":
                msg = b"" if (have_len and lenbits == 0) else bytes.fromhex(v)
                self.assertEqual(len(msg) * 8, lenbits)
            elif k == "Output":
                n += 1
                want = bytes.fromhex(v)
                self.assertEqual(len(want) * 8, outbits)
                self.assertEqual(fn(len(want), msg), want, "%s vector %d" % (name, n))
                self.assertEqual(nh.hash_xof(id, len(want), msg), want, "%s vector %d by id" % (name, n))
                self.assertEqual(inc_xof(id, len(want), msg, n), want, "%s vector %d incremental" % (name, n))
        self.assertEqual(n, expect, name)

    def test_files(self):
        self.run_file("SHAKE128ShortMsg.rsp", nh.SHAKE128, nh.hash_shake128, 337)
        self.run_file("SHAKE128LongMsg.rsp", nh.SHAKE128, nh.hash_shake128, 26)
        self.run_file("SHAKE128VariableOut.rsp", nh.SHAKE128, nh.hash_shake128, 1126)
        self.run_file("SHAKE256ShortMsg.rsp", nh.SHAKE256, nh.hash_shake256, 273)
        self.run_file("SHAKE256LongMsg.rsp", nh.SHAKE256, nh.hash_shake256, 26)
        self.run_file("SHAKE256VariableOut.rsp", nh.SHAKE256, nh.hash_shake256, 1246)

    def test_monte_carlo(self):
        """SHA3VS section 6.3.3: next message = leftmost 128 bits of the output (zero-padded),
        next output length from the rightmost 16 bits."""
        for name, _, fn, _ in XOFS:
            minb = maxb = outlen = wantlen = 0
            m, n = None, 0
            for k, v in fields(name + "Monte.rsp"):
                if k == "Minimum Output Length (bits)":
                    minb = int(v) // 8
                elif k == "Maximum Output Length (bits)":
                    maxb = int(v) // 8
                elif k == "Msg":
                    m = bytes.fromhex(v)
                    self.assertEqual(len(m), 16)
                    self.assertTrue(0 < minb <= maxb)
                    outlen = maxb
                elif k == "Outputlen":
                    wantlen = int(v) // 8
                elif k == "Output":
                    self.assertIsNotNone(m)
                    rng = maxb - minb + 1
                    out = b""
                    for _ in range(1000):
                        out = fn(outlen, m)
                        m = out[:16].ljust(16, b"\x00")
                        outlen = minb + int.from_bytes(out[-2:], "big") % rng
                    self.assertEqual(len(out), wantlen, "%s checkpoint %d" % (name, n))
                    self.assertEqual(out, bytes.fromhex(v), "%s checkpoint %d" % (name, n))
                    n += 1
            self.assertEqual(n, 100, name)


class Incremental(unittest.TestCase):
    STEPS = (1, 2, 3, 7, 8, 9, 63, 64, 65, 71, 72, 73, 103, 104, 105, 127, 128, 129, 135, 136, 137,
             143, 144, 145, 167, 168, 169, 257)

    def test_block_boundaries(self):
        big = bytes((i * 131 + (i >> 8) * 7 + 5) & 0xFF for i in range(600))
        for name, id, fn, _, blk in HASHES:
            for n in range(4):
                for ln in range(max(n * blk - 3, 0), n * blk + 4):
                    a = fn(big[:ln])
                    for s in self.STEPS:
                        self.assertEqual(inc_hash(id, big[:ln], s), a, "%s len %d step %d" % (name, ln, s))
        for name, id, fn, blk in XOFS:
            for n in range(4):
                for ln in range(max(n * blk - 2, 0), n * blk + 3):
                    a = fn(700, big[:ln])
                    for s in range(8):
                        self.assertEqual(inc_xof(id, 700, big[:ln], s), a, "%s len %d step %d" % (name, ln, s))
                    self.assertEqual(fn(blk + 1, big[:ln]), a[:blk + 1])

    def test_copy(self):
        buf = bytes((i + 1) & 0xFF for i in range(300))
        for name, id, fn, _, _ in HASHES:
            c = nh.Hash(id)
            c.update(buf[:150])
            d = c.copy()
            c.update(buf[150:])
            self.assertEqual(c.final(), fn(buf), name)
            d.update(buf[:7])
            self.assertEqual(d.final(), fn(buf[:150] + buf[:7]), name)
        c = nh.Hash(nh.SHAKE128)
        c.update(buf[:200])
        x = c.squeeze(10)
        d = c.copy()
        x += c.squeeze(90)
        self.assertEqual(d.squeeze(90), x[10:])
        self.assertEqual(x, nh.hash_shake128(100, buf[:200]))


class Sha512t(unittest.TestCase):
    """The pure SHA-512/256 fallback, also forced through the public API."""

    def test_pure_against_cavp(self):
        n = 0
        lenbits, msg = 0, b""
        for name in ("SHA512_256ShortMsg.rsp", "SHA512_256LongMsg.rsp"):
            for k, v in fields(name):
                if k == "Len":
                    lenbits = int(v)
                elif k == "Msg":
                    msg = bytes.fromhex(v) if lenbits else b""
                elif k == "MD":
                    n += 1
                    h = Sha512_256Pure()
                    h.update(msg[:len(msg) // 3])
                    c = h.copy()
                    h.update(msg[len(msg) // 3:])
                    self.assertEqual(h.digest(), bytes.fromhex(v), "%s vector %d" % (name, n))
                    self.assertEqual(h.hexdigest(), v.lower())
                    c.update(msg[len(msg) // 3:])
                    self.assertEqual(c.digest(), bytes.fromhex(v))
                    self.assertEqual(Sha512_256Pure(msg).digest(), bytes.fromhex(v))
        self.assertEqual(n, 129 + 33)

    @unittest.skipUnless(nh.HASHLIB_SHA512_256, "hashlib has no sha512_256 on this build")
    def test_pure_against_hashlib(self):
        for ln in list(range(0, 300)) + [1000, 4097]:
            m = bytes((i * 7 + ln) & 0xFF for i in range(ln))
            self.assertEqual(Sha512_256Pure(m).digest(), hashlib.new("sha512_256", m).digest(), ln)

    def test_fallback_through_api(self):
        saved = nh_core.HASHLIB_SHA512_256
        nh_core.HASHLIB_SHA512_256 = False
        try:
            lenbits, msg, n = 0, b"", 0
            for k, v in fields("SHA512_256ShortMsg.rsp"):
                if k == "Len":
                    lenbits = int(v)
                elif k == "Msg":
                    msg = bytes.fromhex(v) if lenbits else b""
                elif k == "MD":
                    n += 1
                    self.assertEqual(nh.hash_sha512_256(msg), bytes.fromhex(v))
                    self.assertEqual(inc_hash(nh.SHA512_256, msg, 0), bytes.fromhex(v))
            self.assertEqual(n, 129)
        finally:
            nh_core.HASHLIB_SHA512_256 = saved


class Api(unittest.TestCase):
    def test_lookups(self):
        for i, (name, id, _, dlen, blk) in enumerate(HASHES):
            self.assertEqual(int(id), i + 1)
            self.assertEqual(nh.hash_digest_len(id), dlen)
            self.assertEqual(nh.hash_block_len(id), blk)
            self.assertEqual(nh.hash_digest_len(i + 1), dlen)  # a plain int works too
            self.assertEqual(getattr(nh, name + "_BYTES"), dlen)
            self.assertEqual(getattr(nh, name + "_BLOCKBYTES"), blk)
            self.assertLessEqual(dlen, nh.MAX_BYTES)
            self.assertLessEqual(blk, nh.MAX_BLOCKBYTES)
        self.assertEqual((nh.hash_digest_len(nh.SHAKE128), nh.hash_block_len(nh.SHAKE128)), (0, 168))
        self.assertEqual((nh.hash_digest_len(nh.SHAKE256), nh.hash_block_len(nh.SHAKE256)), (0, 136))
        self.assertEqual((int(nh.SHAKE128), int(nh.SHAKE256)), (10, 11))
        self.assertEqual((nh.SHAKE128_BLOCKBYTES, nh.SHAKE256_BLOCKBYTES), (168, 136))
        for bad in (0, 12, -1, None, "sha256", 2.0, True):
            self.assertEqual(nh.hash_digest_len(bad), 0)
            self.assertEqual(nh.hash_block_len(bad), 0)

    def test_bad_arguments(self):
        for bad in (0, 12, -1, None, "sha256", True):
            with self.assertRaises(NcError):
                nh.hash_digest(bad, b"x")
            with self.assertRaises(NcError):
                nh.hash_xof(bad, 10, b"x")
            with self.assertRaises(NcError):
                nh.Hash(bad)
        with self.assertRaises(NcError):
            nh.hash_digest(nh.SHAKE128, b"x")
        with self.assertRaises(NcError):
            nh.hash_xof(nh.SHA256, 32, b"x")
        for bad in ("text", 5, 1.5, [1, 2]):
            with self.assertRaises(NcError):
                nh.hash_sha256(bad)
            with self.assertRaises(NcError):
                nh.hash_shake128(10, bad)
            with self.assertRaises(NcError):
                nh.Hash(nh.SHA256).update(bad)
        for bad in (-1, None, "3", 1.0, True):
            with self.assertRaises(NcError):
                nh.hash_shake256(bad, b"x")
            with self.assertRaises(NcError):
                nh.Hash(nh.SHAKE256).squeeze(bad)
        # None is the empty input, bytearray / memoryview are accepted, zero output is empty
        self.assertEqual(nh.hash_sha256(None), nh.hash_sha256(b""))
        self.assertEqual(nh.hash_sha256(bytearray(b"abc")), nh.hash_sha256(b"abc"))
        self.assertEqual(nh.hash_sha256(memoryview(b"abc")), nh.hash_sha256(b"abc"))
        self.assertEqual(nh.hash_shake128(0, b"abc"), b"")
        self.assertEqual(nh.hash_shake128(5, None), nh.hash_shake128(5, b""))

    def test_state_machine(self):
        buf = bytes(range(1, 101))
        h = nh.Hash(nh.SHA256)
        self.assertEqual(h.id, nh.SHA256)
        h.update(None)
        with self.assertRaises(NcError):
            h.squeeze(1)
        h.update(buf)
        self.assertEqual(h.final(), nh.hash_sha256(buf))
        for call in (lambda: h.update(b"x"), h.final, lambda: h.squeeze(1), h.copy):
            with self.assertRaises(NcError):
                call()
        s = nh.Hash(nh.SHAKE256)
        with self.assertRaises(NcError):
            s.final()
        s.update(buf[:50])
        self.assertEqual(s.squeeze(0), b"")
        with self.assertRaises(NcError):
            s.update(b"x")
        out = s.squeeze(30) + s.squeeze(70)
        self.assertEqual(out, nh.hash_shake256(100, buf[:50]))
        s.clear()
        for call in (lambda: s.update(b"x"), lambda: s.squeeze(1), s.copy):
            with self.assertRaises(NcError):
                call()


if __name__ == "__main__":
    unittest.main()
