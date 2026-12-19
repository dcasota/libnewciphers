"""Tests of newciphers.hqc (counterpart of ../tests/test_hqc.c).

Run from src_python:   python -m unittest tests.test_hqc

1. KAT, as the C test does it: the NIST AES-256 CTR_DRBG is seeded with the bytes 00..2F
   and yields 100 seeds of 48 bytes; for each seed the DRBG is re-seeded and keypair,
   encaps, decaps are run.
   - The 5 vectors per parameter set in ../tests/kat/hqc/PQCkemKAT_32_hqc-<n>.rsp (trimmed
     copies of the upstream files, read at run time) are compared field by field.
   - All 100 vectors per set are compared through the SHA-256 of the regenerated .rsp text
     with the SHA-256 of the complete upstream file kats/ref/hqc-<n>/PQCkemKAT_32.rsp
     (HQC v5.1.1). These three digests are the ones recorded in ../tests/test_hqc.c; the
     complete upstream files are not part of this repository.
   The port is fast enough (well under a second per vector) that all 100 vectors run by
   default; NC_FULL_KAT is not needed.
2. Round trips, implicit rejection for tampered ciphertexts and wrong keys, argument checks.
"""

import hashlib
import os
import re
import unittest

from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook
from newciphers.hqc import hqc_1, hqc_3, hqc_5

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "hqc")
)

# (parameter set, trimmed KAT file, sizes from nc_hqc.h, SHA-256 of the full upstream .rsp)
SETS = [
    (hqc_1, "PQCkemKAT_32_hqc-1.rsp", (2241, 32, 4433, 32),
     "c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e"),
    (hqc_3, "PQCkemKAT_32_hqc-3.rsp", (4514, 32, 8978, 32),
     "7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff"),
    (hqc_5, "PQCkemKAT_32_hqc-5.rsp", (7237, 32, 14421, 32),
     "e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb"),
]
NVECTORS = 100


def read_rsp(name):
    """Parse a NIST .rsp file into {count: {field: bytes}}."""
    records = {}
    cur = None
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            m = re.match(r"^(\w+) = (\w*)\s*$", line)
            if not m:
                continue
            key, val = m.groups()
            if key == "count":
                cur = records.setdefault(int(val), {})
            elif cur is not None:
                cur[key] = bytes.fromhex(val)
    return records


class TestHqcKat(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def _run(self, idx):
        params, rsp_name, _, full_sha256 = SETS[idx]
        expected = read_rsp(rsp_name)
        self.assertEqual(sorted(expected), [0, 1, 2, 3, 4], "the trimmed file holds 5 vectors")

        master = NistCtrDrbg(bytes(range(48)))
        seeds = [master.random_bytes(48) for _ in range(NVECTORS)]

        h = hashlib.sha256()
        h.update(("# %s\n\n" % params.name).encode("ascii"))
        compared = 0
        for i, seed in enumerate(seeds):
            set_randombytes_hook(NistCtrDrbg(seed).random_bytes)
            pk, sk = params.keypair()
            ct, ss = params.encaps(pk)
            set_randombytes_hook(None)
            self.assertEqual(params.decaps(ct, sk), ss, "%s KAT %d decaps" % (params.name, i))
            h.update(("count = %d\n" % i).encode("ascii"))
            for label, value in (("seed", seed), ("pk", pk), ("sk", sk), ("ct", ct), ("ss", ss)):
                h.update(("%s = %s\n" % (label, value.hex().upper())).encode("ascii"))
            h.update(b"\n")
            if i in expected:
                exp = expected[i]
                self.assertEqual(seed, exp["seed"], "%s KAT %d seed" % (params.name, i))
                self.assertEqual(pk, exp["pk"], "%s KAT %d pk" % (params.name, i))
                self.assertEqual(sk, exp["sk"], "%s KAT %d sk" % (params.name, i))
                self.assertEqual(ct, exp["ct"], "%s KAT %d ct" % (params.name, i))
                self.assertEqual(ss, exp["ss"], "%s KAT %d ss" % (params.name, i))
                # decapsulating the file's ciphertext with the file's key gives the file's ss
                self.assertEqual(params.decaps(exp["ct"], exp["sk"]), exp["ss"])
                compared += 1
        self.assertEqual(compared, 5)
        self.assertEqual(h.hexdigest(), full_sha256,
                         "%s: SHA-256 of the regenerated 100-vector rsp != upstream" % params.name)

    def test_kat_hqc_1(self):
        self._run(0)

    def test_kat_hqc_3(self):
        self._run(1)

    def test_kat_hqc_5(self):
        self._run(2)


class TestHqcProperties(unittest.TestCase):
    def test_sizes(self):
        for params, _, sizes, _ in SETS:
            self.assertEqual(
                (params.PUBLICKEYBYTES, params.SECRETKEYBYTES, params.CIPHERTEXTBYTES, params.BYTES),
                sizes, params.name)

    def test_round_trip_and_implicit_rejection(self):
        for params, _, sizes, _ in SETS:
            for i in range(5):
                pk, sk = params.keypair()
                ct, ss = params.encaps(pk)
                self.assertEqual((len(pk), len(sk), len(ct), len(ss)), sizes)
                self.assertEqual(params.decaps(ct, sk), ss, "%s round trip" % params.name)
                # tampered ciphertext -> implicit rejection: a different, deterministic secret
                bad = bytearray(ct)
                bad[(i * 997) % len(ct)] ^= 0x04
                bad = bytes(bad)
                ss_bad = params.decaps(bad, sk)
                self.assertEqual(len(ss_bad), 32)
                self.assertNotEqual(ss_bad, ss, "%s tampered ciphertext gave the same ss" % params.name)
                self.assertEqual(params.decaps(bad, sk), ss_bad)
                # wrong secret key
                sk2 = bytearray(sk)
                sk2[i % len(sk)] ^= 0x01
                self.assertNotEqual(params.decaps(ct, bytes(sk2)), ss,
                                    "%s wrong sk gave the same ss" % params.name)

    def test_tamper_every_part(self):
        for params, _, _, _ in SETS:
            pk, sk = params.keypair()
            ct, ss = params.encaps(pk)
            nb = (params.n + 7) // 8
            positions = [0, nb - 1, nb, len(ct) - 17, len(ct) - 16, len(ct) - 1]  # u, v, salt
            for pos in positions:
                bad = bytearray(ct)
                bad[pos] ^= 0x80
                self.assertNotEqual(params.decaps(bytes(bad), sk), ss, "%s byte %d" % (params.name, pos))
            # bits of u beyond position n - 1 (unused bits of its last byte) are compared too
            self.assertNotEqual(params.n % 8, 0)
            bad = bytearray(ct)
            bad[nb - 1] ^= 0x80
            self.assertNotEqual(params.decaps(bytes(bad), sk), ss)

    def test_rng_failure(self):
        """A failing RNG makes keypair and encaps raise; nothing is returned."""
        from newciphers.common import set_randombytes_hook

        for params, _, _, _ in SETS:
            pk, sk = params.keypair()
            for good_calls in (0, 1):
                state = {"left": good_calls}

                def hook(n, state=state):
                    if state["left"] == 0:
                        raise NcError("no entropy")
                    state["left"] -= 1
                    return bytes([0x42]) * n

                set_randombytes_hook(hook)
                try:
                    if good_calls == 0:
                        with self.assertRaises(NcError):
                            params.keypair()
                    with self.assertRaises(NcError):
                        params.encaps(pk)   # fails on the message (0) or on the salt (1)
                finally:
                    set_randombytes_hook(None)
            # a short read is an error as well
            set_randombytes_hook(lambda n: bytes(max(n - 1, 0)))
            try:
                with self.assertRaises(NcError):
                    params.keypair()
                with self.assertRaises(NcError):
                    params.encaps(pk)
            finally:
                set_randombytes_hook(None)

    def test_no_deep_recursion(self):
        """All operations work far below the default recursion limit of 1000."""
        import inspect
        import sys
        old = sys.getrecursionlimit()
        sys.setrecursionlimit(len(inspect.stack()) + 60)
        try:
            pk, sk = hqc_5.keypair()
            ct, ss = hqc_5.encaps(pk)
            self.assertEqual(hqc_5.decaps(ct, sk), ss)
        finally:
            sys.setrecursionlimit(old)

    def test_two_encapsulations_differ(self):
        pk, sk = hqc_1.keypair()
        ct1, ss1 = hqc_1.encaps(pk)
        ct2, ss2 = hqc_1.encaps(pk)
        self.assertNotEqual(ct1, ct2)
        self.assertNotEqual(ss1, ss2)
        self.assertEqual(hqc_1.decaps(ct1, sk), ss1)
        self.assertEqual(hqc_1.decaps(ct2, sk), ss2)

    def test_input_types(self):
        pk, sk = hqc_1.keypair()
        ct, ss = hqc_1.encaps(bytearray(pk))
        self.assertEqual(hqc_1.decaps(memoryview(ct), bytearray(sk)), ss)

    def test_wrong_lengths(self):
        for params, _, _, _ in SETS:
            pk, sk = params.keypair()
            ct, _ = params.encaps(pk)
            for bad in (b"", pk[:-1], pk + b"\x00"):
                with self.assertRaises(NcError):
                    params.encaps(bad)
            for bad in (b"", ct[:-1], ct + b"\x00"):
                with self.assertRaises(NcError):
                    params.decaps(bad, sk)
            for bad in (b"", sk[:-1], sk + b"\x00"):
                with self.assertRaises(NcError):
                    params.decaps(ct, bad)
            with self.assertRaises(NcError):
                params.encaps(None)
            with self.assertRaises(NcError):
                params.decaps(ct, "x" * 32)
        # keys and ciphertexts of another parameter set have the wrong length
        pk1, sk1 = hqc_1.keypair()
        ct1, _ = hqc_1.encaps(pk1)
        with self.assertRaises(NcError):
            hqc_3.encaps(pk1)
        with self.assertRaises(NcError):
            hqc_5.decaps(ct1, sk1)


if __name__ == "__main__":
    unittest.main()
