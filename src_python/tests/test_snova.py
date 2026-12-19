"""SNOVA: known-answer vectors of ../tests/kat/snova (as tests/test_snova.c reads them),
round trip, tamper rejection, wrong lengths.

Default run: the first three official vectors of each of the nine sets, field by field
(``PQCsignKAT_<name>_first3.rsp``).  ``NC_FULL_KAT=1``: all 100 vectors of every set; the
complete ``.rsp`` text is regenerated and its SHAKE256 digest (24 bytes) is compared with the
official value in ``../tests/kat/snova/KATs`` (upstream ``dist/KATs``).
"""

import hashlib

import os
import time
import unittest

from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook
from newciphers import snova
from newciphers.snova import PARAMETER_SETS

KAT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "snova")
FULL = os.environ.get("NC_FULL_KAT") == "1"
DEFAULT_N = 3     # the KAT files of the repository hold 3 vectors per set; all are run

# C suffix -> (pk bytes, sk bytes, signature bytes) from nc_snova.h
SETS = {
    "i_k": (376, 96, 528), "i_b": (656, 96, 388), "i_s": (1016, 96, 272),
    "iii_k": (912, 96, 688), "iii_b": (1416, 96, 532), "iii_s": (2032, 96, 456),
    "v_k": (1216, 96, 896), "v_b": (1891, 96, 691), "v_s": (2716, 96, 591),
}


def official_digest(name):
    """tests/kat/snova/KATs: lines '<name>.rsp  <48 hex digits>'."""
    with open(os.path.join(KAT_DIR, "KATs"), "r") as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2 and parts[0] == name + ".rsp":
                return parts[1]
    raise KeyError(name)


def hx(b):
    return b.hex().upper() if b else "00"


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


class TestSnova(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_sizes_and_names(self):
        self.assertEqual(set(SETS), set(PARAMETER_SETS))
        for suffix, sizes in SETS.items():
            ps = PARAMETER_SETS[suffix]
            self.assertEqual((ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.BYTES), sizes, suffix)
            self.assertIs(getattr(snova, "snova_" + suffix), ps)
            self.assertIs(getattr(snova, suffix), ps)

    def _kat(self, suffix):
        ps = PARAMETER_SETS[suffix]
        vectors = read_rsp(os.path.join(KAT_DIR, "PQCsignKAT_%s_first3.rsp" % ps.name))
        self.assertTrue(vectors)
        if not FULL:
            vectors = vectors[:DEFAULT_N]
        t0 = time.perf_counter()
        for vec in vectors:
            msg = vec["msg"]
            self.assertEqual(len(msg), vec["mlen"])
            self.assertEqual(vec["smlen"], len(msg) + ps.BYTES)
            set_randombytes_hook(NistCtrDrbg(vec["seed"]).random_bytes)
            pk, sk = ps.keypair()
            sig = ps.sign(msg, sk)
            set_randombytes_hook(None)
            self.assertEqual(pk, vec["pk"], "%s count %d pk" % (ps.name, vec["count"]))
            self.assertEqual(sk, vec["sk"], "%s count %d sk" % (ps.name, vec["count"]))
            self.assertEqual(sig + msg, vec["sm"], "%s count %d sm" % (ps.name, vec["count"]))
            self.assertTrue(ps.verify(sig, msg, pk))
        print("\n%s KAT: %d vectors ok, %.1f s" % (ps.name, len(vectors), time.perf_counter() - t0))

    def _kat_full(self, suffix):
        """All 100 official vectors through the digest of the regenerated .rsp text."""
        ps = PARAMETER_SETS[suffix]
        drbg = NistCtrDrbg(bytes(range(48)))
        reqs = [(drbg.random_bytes(48), drbg.random_bytes(33 * (i + 1))) for i in range(100)]
        h = hashlib.shake_256()
        h.update(("# %s\n\n" % ps.name).encode())
        t0 = time.perf_counter()
        for i, (seed, msg) in enumerate(reqs):
            set_randombytes_hook(NistCtrDrbg(seed).random_bytes)
            pk, sk = ps.keypair()
            sig = ps.sign(msg, sk)
            set_randombytes_hook(None)
            self.assertTrue(ps.verify(sig, msg, pk))
            sm = sig + msg
            h.update(("count = %d\nseed = %s\nmlen = %d\nmsg = %s\npk = %s\nsk = %s\nsmlen = %d\nsm = %s\n\n"
                      % (i, hx(seed), len(msg), hx(msg), hx(pk), hx(sk), len(sm), hx(sm))).encode())
        self.assertEqual(h.hexdigest(24), official_digest(ps.name), "%s: SHAKE256 of the regenerated .rsp" % ps.name)
        print("\n%s full KAT: 100 vectors, rsp digest ok, %.1f s" % (ps.name, time.perf_counter() - t0))

    def test_roundtrip_and_tamper(self):
        for suffix, ps in PARAMETER_SETS.items():
            with self.subTest(ps=suffix):
                for it in range(3 if ps.name.startswith("SNOVA_I_") else 2):
                    pk, sk = ps.keypair()
                    self.assertEqual(len(pk), ps.PUBLICKEYBYTES)
                    self.assertEqual(len(sk), ps.SECRETKEYBYTES)
                    msg = bytes((i * 7 + it) & 0xFF for i in range(it * 37 % 128))   # it = 0: empty
                    sig = ps.sign(msg, sk)
                    self.assertEqual(len(sig), ps.BYTES)
                    self.assertTrue(ps.verify(sig, msg, pk))
                    bad_msg = (bytes([msg[0] ^ 1]) + msg[1:]) if msg else b"\x00"
                    self.assertFalse(ps.verify(sig, bad_msg, pk))
                    for pos in ((it * 13) % ps.BYTES, ps.BYTES // 2, ps.BYTES - 1):   # s and salt
                        bad = bytearray(sig)
                        bad[pos] ^= 0x10
                        self.assertFalse(ps.verify(bytes(bad), msg, pk))
                    # a wrong signature length is a rejection (as in the C library)
                    self.assertFalse(ps.verify(sig[:-1], msg, pk))
                    self.assertFalse(ps.verify(sig + b"\x00", msg, pk))
                    bad_pk = bytearray(pk)
                    bad_pk[20] ^= 0x01
                    self.assertFalse(ps.verify(sig, msg, bytes(bad_pk)))

    def test_wrong_lengths(self):
        for suffix, ps in PARAMETER_SETS.items():
            with self.subTest(ps=suffix):
                with self.assertRaises(NcError):
                    ps.sign(b"m", bytes(ps.SECRETKEYBYTES - 1))
                with self.assertRaises(NcError):
                    ps.sign(b"m", bytes(ps.SECRETKEYBYTES + 1))
                with self.assertRaises(NcError):
                    ps.verify(bytes(ps.BYTES), b"m", bytes(ps.PUBLICKEYBYTES - 1))
                with self.assertRaises(NcError):
                    ps.verify(bytes(ps.BYTES), b"m", bytes(ps.PUBLICKEYBYTES + 1))


def _make(suffix, full):
    def test(self):
        if full:
            self._kat_full(suffix)
        else:
            self._kat(suffix)
    return test


for _suffix in SETS:            # test_kat_i_k ... test_kat_v_s, test_kat_full_i_k ...
    setattr(TestSnova, "test_kat_" + _suffix, _make(_suffix, False))
    if FULL:
        setattr(TestSnova, "test_kat_full_" + _suffix, _make(_suffix, True))


if __name__ == "__main__":
    unittest.main()
