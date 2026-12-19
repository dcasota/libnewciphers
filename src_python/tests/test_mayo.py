"""MAYO: known-answer vectors of ../tests/kat/mayo (as tests/test_mayo.c reads them),
round trip, tamper rejection, wrong lengths."""

import os
import time
import unittest

from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook
from newciphers.mayo import mayo_1, mayo_2, mayo_3, mayo_5

KAT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "mayo")
FULL = os.environ.get("NC_FULL_KAT") == "1"
DEFAULT_N = 3     # the KAT files of the repository hold 3 vectors per set; all are run

SETS = [
    (mayo_1, "PQCsignKAT_24_MAYO_1.rsp", 1456, 24, 464),
    (mayo_2, "PQCsignKAT_24_MAYO_2.rsp", 2928, 24, 239),
    (mayo_3, "PQCsignKAT_32_MAYO_3.rsp", 2986, 32, 681),
    (mayo_5, "PQCsignKAT_40_MAYO_5.rsp", 5554, 40, 964),
]


def read_rsp(path):
    """Parse a NIST .rsp file into a list of dicts (hex fields decoded)."""
    out, cur = [], None
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or " = " not in line:
                continue
            key, val = line.split(" = ", 1)
            if key == "count":
                cur = {"count": int(val)}
                out.append(cur)
            elif cur is not None:
                cur[key] = int(val) if key in ("mlen", "smlen") else bytes.fromhex(val)
    return out


class TestMayo(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_sizes(self):
        for ps, _, pkb, skb, sigb in SETS:
            self.assertEqual((ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.BYTES), (pkb, skb, sigb), ps.name)

    def _kat(self, ps, fname):
        vectors = read_rsp(os.path.join(KAT_DIR, fname))
        self.assertTrue(vectors)
        if not FULL:
            vectors = vectors[:DEFAULT_N]
        t0 = time.perf_counter()
        for vec in vectors:
            set_randombytes_hook(NistCtrDrbg(vec["seed"]).random_bytes)
            msg = vec["msg"]
            self.assertEqual(len(msg), vec["mlen"])
            pk, sk = ps.keypair()
            sig = ps.sign(msg, sk)
            set_randombytes_hook(None)
            self.assertEqual(pk, vec["pk"], "%s count %d pk" % (ps.name, vec["count"]))
            self.assertEqual(sk, vec["sk"], "%s count %d sk" % (ps.name, vec["count"]))
            self.assertEqual(sig + msg, vec["sm"], "%s count %d sm" % (ps.name, vec["count"]))
            self.assertTrue(ps.verify(sig, msg, pk))
        print("\n%s KAT: %d vectors ok, %.1f s" % (ps.name, len(vectors), time.perf_counter() - t0))

    def _kat_full(self, ps, name, fname):
        """All 100 official vectors: SHA-256 of the regenerated .rsp text against the digest of
        upstream's file (../tests/kat/mayo/SHA256SUMS)."""
        import hashlib
        want = None
        with open(os.path.join(KAT_DIR, "SHA256SUMS"), "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2 and parts[1] == fname:
                    want = parts[0]
        self.assertIsNotNone(want)
        drbg = NistCtrDrbg(bytes(range(48)))
        reqs = [(drbg.random_bytes(48), drbg.random_bytes(33 * (i + 1))) for i in range(100)]
        h = hashlib.sha256()
        h.update(("# %s\n\n" % name).encode())
        for i, (seed, msg) in enumerate(reqs):
            set_randombytes_hook(NistCtrDrbg(seed).random_bytes)
            pk, sk = ps.keypair()
            sig = ps.sign(msg, sk)
            set_randombytes_hook(None)
            self.assertTrue(ps.verify(sig, msg, pk))
            sm = sig + msg
            h.update(("count = %d\nseed = %s\nmlen = %d\nmsg = %s\npk = %s\nsk = %s\nsmlen = %d\nsm = %s\n\n"
                      % (i, seed.hex().upper(), len(msg), msg.hex().upper(), pk.hex().upper(), sk.hex().upper(),
                         len(sm), sm.hex().upper())).encode())
        self.assertEqual(h.hexdigest(), want, "%s: SHA-256 of the regenerated .rsp" % name)

    def test_kat_full_mayo_1_100_vectors(self):
        self._kat_full(mayo_1, "MAYO-1", "PQCsignKAT_24_MAYO_1.rsp")

    def test_kat_full_mayo_2_100_vectors(self):
        self._kat_full(mayo_2, "MAYO-2", "PQCsignKAT_24_MAYO_2.rsp")

    @unittest.skipUnless(FULL, "the 100-vector KAT of MAYO-3 runs with NC_FULL_KAT=1")
    def test_kat_full_mayo_3_100_vectors(self):
        self._kat_full(mayo_3, "MAYO-3", "PQCsignKAT_32_MAYO_3.rsp")

    @unittest.skipUnless(FULL, "the 100-vector KAT of MAYO-5 runs with NC_FULL_KAT=1")
    def test_kat_full_mayo_5_100_vectors(self):
        self._kat_full(mayo_5, "MAYO-5", "PQCsignKAT_40_MAYO_5.rsp")

    def test_kat_mayo_1(self):
        self._kat(*SETS[0][:2])

    def test_kat_mayo_2(self):
        self._kat(*SETS[1][:2])

    def test_kat_mayo_3(self):
        self._kat(*SETS[2][:2])

    def test_kat_mayo_5(self):
        self._kat(*SETS[3][:2])

    def test_roundtrip_and_tamper(self):
        for ps, *_ in SETS:
            with self.subTest(ps=ps.name):
                pk, sk = ps.keypair()
                self.assertEqual(len(pk), ps.PUBLICKEYBYTES)
                self.assertEqual(len(sk), ps.SECRETKEYBYTES)
                msg = os.urandom(39)
                sig = ps.sign(msg, sk)
                self.assertEqual(len(sig), ps.BYTES)
                self.assertTrue(ps.verify(sig, msg, pk))
                bad_msg = bytes([msg[0] ^ 1]) + msg[1:]
                self.assertFalse(ps.verify(sig, bad_msg, pk))
                bad = bytearray(sig)
                bad[len(sig) // 2] ^= 0x10
                self.assertFalse(ps.verify(bytes(bad), msg, pk))
                bad = bytearray(sig)
                bad[-1] ^= 0x01            # salt
                self.assertFalse(ps.verify(bytes(bad), msg, pk))
                # wrong signature length is a rejection (as in the C library)
                self.assertFalse(ps.verify(sig[:-1], msg, pk))
                self.assertFalse(ps.verify(sig + b"\x00", msg, pk))

    def test_empty_message(self):
        pk, sk = mayo_2.keypair()
        sig = mayo_2.sign(b"", sk)
        self.assertTrue(mayo_2.verify(sig, b"", pk))
        self.assertFalse(mayo_2.verify(sig, b"\x00", pk))

    def test_wrong_lengths(self):
        for ps, *_ in SETS:
            with self.subTest(ps=ps.name):
                with self.assertRaises(NcError):
                    ps.sign(b"m", bytes(ps.SECRETKEYBYTES - 1))
                with self.assertRaises(NcError):
                    ps.sign(b"m", bytes(ps.SECRETKEYBYTES + 1))
                with self.assertRaises(NcError):
                    ps.verify(bytes(ps.BYTES), b"m", bytes(ps.PUBLICKEYBYTES - 1))
                with self.assertRaises(NcError):
                    ps.verify(bytes(ps.BYTES), b"m", bytes(ps.PUBLICKEYBYTES + 1))


if __name__ == "__main__":
    unittest.main()
