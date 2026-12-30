"""Tests of newciphers.frodokem (counterpart of ../tests/test_frodokem.c).

Run from src_python:   python -m unittest tests.test_frodokem

1. KAT, as the C test does it: the NIST AES-256 CTR_DRBG is seeded with the bytes 00..2F
   and yields 100 seeds of 48 bytes; for each seed the DRBG is re-seeded and keypair,
   encaps, decaps are run.
   - The 2 vectors per parameter set in ../tests/kat/frodokem/PQCkemKAT_<sk>[_shake].rsp
     (trimmed copies of the upstream files, read at run time) are compared field by field.
   - All 100 vectors per set are compared through the SHA-256 of the regenerated .rsp text
     with the SHA-256 of the complete upstream file FrodoKEM/KAT/PQCkemKAT_<sk>[_shake].rsp
     of PQCrypto-LWEKE v1.1 (the digests recorded in ../tests/test_frodokem.c; the complete
     upstream files are not part of this repository).
   With the pure backend all 600 vectors take about 10 minutes, so by default only the 2
   vectors of the trimmed files run there; NC_FULL_KAT=1 runs all 100 and the digest check
   in every backend. The native backends always run all 100.
2. Round trips, implicit rejection (the shared secret of a rejected ciphertext is F(ct || s)),
   RNG failure, argument checks.
"""

import hashlib
import os
import re
import unittest

from newciphers import backend
from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook
from newciphers.frodokem import (
    PARAMETER_SETS,
    frodokem_640_aes,
    frodokem_640_shake,
    frodokem_976_aes,
    frodokem_976_shake,
    frodokem_1344_aes,
    frodokem_1344_shake,
)

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "frodokem")
)
FULL_KAT = os.environ.get("NC_FULL_KAT") == "1"

# (parameter set, trimmed KAT file, sizes from nc_frodokem.h, SHA-256 of the full upstream .rsp)
SETS = [
    (frodokem_640_aes, "PQCkemKAT_19888.rsp", (9616, 19888, 9752, 16),
     "ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4"),
    (frodokem_640_shake, "PQCkemKAT_19888_shake.rsp", (9616, 19888, 9752, 16),
     "712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d"),
    (frodokem_976_aes, "PQCkemKAT_31296.rsp", (15632, 31296, 15792, 24),
     "d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd"),
    (frodokem_976_shake, "PQCkemKAT_31296_shake.rsp", (15632, 31296, 15792, 24),
     "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0"),
    (frodokem_1344_aes, "PQCkemKAT_43088.rsp", (21520, 43088, 21696, 32),
     "1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34"),
    (frodokem_1344_shake, "PQCkemKAT_43088_shake.rsp", (21520, 43088, 21696, 32),
     "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd"),
]
NVECTORS = 100
NFIELD = 2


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


def shake_f(params, data):
    """F of the parameter set: SHAKE128 for FrodoKEM-640, SHAKE256 otherwise."""
    h = hashlib.shake_128 if params.PUBLICKEYBYTES == 9616 else hashlib.shake_256
    return h(data).digest(params.BYTES)


class TestFrodoKemKat(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def _run(self, idx):
        params, rsp_name, _, full_sha256 = SETS[idx]
        expected = read_rsp(rsp_name)
        self.assertEqual(sorted(expected), list(range(NFIELD)), "the trimmed file holds %d vectors" % NFIELD)
        full = FULL_KAT or backend.current() != "pure"
        nvec = NVECTORS if full else NFIELD

        master = NistCtrDrbg(bytes(range(48)))
        seeds = [master.random_bytes(48) for _ in range(NVECTORS)]

        h = hashlib.sha256()
        h.update(("# %s\n\n" % params.name).encode("ascii"))
        compared = 0
        for i, seed in enumerate(seeds[:nvec]):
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
                compared += 1
        self.assertEqual(compared, NFIELD)
        if full:
            self.assertEqual(h.hexdigest(), full_sha256,
                             "%s: SHA-256 of the regenerated 100-vector rsp != upstream" % params.name)

    def test_kat_640_aes(self):
        self._run(0)

    def test_kat_640_shake(self):
        self._run(1)

    def test_kat_976_aes(self):
        self._run(2)

    def test_kat_976_shake(self):
        self._run(3)

    def test_kat_1344_aes(self):
        self._run(4)

    def test_kat_1344_shake(self):
        self._run(5)


class TestFrodoKemProperties(unittest.TestCase):
    def test_sizes(self):
        for params, _, sizes, _ in SETS:
            self.assertEqual(
                (params.PUBLICKEYBYTES, params.SECRETKEYBYTES, params.CIPHERTEXTBYTES, params.BYTES),
                sizes, params.name)

    def test_parameter_set_table(self):
        self.assertEqual(sorted(PARAMETER_SETS),
                         ["1344_aes", "1344_shake", "640_aes", "640_shake", "976_aes", "976_shake"])
        for params, _, _, _ in SETS:
            self.assertIn(params, PARAMETER_SETS.values())

    def test_round_trip_and_implicit_rejection(self):
        for i, (params, _, sizes, _) in enumerate(SETS):
            pk, sk = params.keypair()
            ct, ss = params.encaps(pk)
            self.assertEqual((len(pk), len(sk), len(ct), len(ss)), sizes)
            self.assertEqual(sk[params.BYTES : params.BYTES + len(pk)], pk, "%s: sk holds pk" % params.name)
            self.assertEqual(params.decaps(ct, sk), ss, "%s round trip" % params.name)
            s = sk[: params.BYTES]
            # tampered c1 and modified salt: the secret is F(ct' || s)
            for pos in ((i * 997 + 13) % len(ct), len(ct) - 1):
                bad = bytearray(ct)
                bad[pos] ^= 0x04
                bad = bytes(bad)
                ss_bad = params.decaps(bad, sk)
                self.assertNotEqual(ss_bad, ss, "%s byte %d" % (params.name, pos))
                self.assertEqual(ss_bad, shake_f(params, bad + s), "%s byte %d: not F(ct || s)" % (params.name, pos))
            # wrong secret matrix S
            sk2 = bytearray(sk)
            sk2[params.BYTES + len(pk) + i] ^= 0x01
            self.assertNotEqual(params.decaps(ct, bytes(sk2)), ss, "%s wrong sk" % params.name)

    def test_rng_failure(self):
        """A failing RNG makes keypair and encaps raise; each draws exactly once."""
        params = frodokem_640_shake
        pk, sk = params.keypair()

        def failing(n):
            raise NcError("no entropy")

        set_randombytes_hook(failing)
        try:
            with self.assertRaises(NcError):
                params.keypair()
            with self.assertRaises(NcError):
                params.encaps(pk)
        finally:
            set_randombytes_hook(None)
        state = {"left": 1}

        def once(n):
            if state["left"] == 0:
                raise NcError("second call")
            state["left"] -= 1
            return bytes([0x42]) * n

        set_randombytes_hook(once)
        try:
            pk2, sk2 = params.keypair()
            state["left"] = 1
            ct, ss = params.encaps(pk2)
        finally:
            set_randombytes_hook(None)
        self.assertEqual(params.decaps(ct, sk2), ss)

    def test_argument_errors(self):
        params = frodokem_640_aes
        pk, sk = params.keypair()
        ct, _ = params.encaps(pk)
        for bad in (pk[:-1], pk + b"\x00", "x" * len(pk), None):
            with self.assertRaises((NcError, TypeError)):
                params.encaps(bad)
        with self.assertRaises((NcError, TypeError)):
            params.decaps(ct[:-1], sk)
        with self.assertRaises((NcError, TypeError)):
            params.decaps(ct, sk[:-1])
        self.assertEqual(len(params.decaps(bytearray(ct), memoryview(sk))), params.BYTES)


if __name__ == "__main__":
    unittest.main()
