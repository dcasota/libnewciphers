"""UOV: full known-answer test (as tests/test_uov.c does it), round trip, tamper rejection,
wrong lengths.

The reference of the C test is not a list of vectors but the SHA-256 of the complete
``PQCsignKAT_*.rsp`` text (100 vectors), listed in ``../tests/kat/uov/SHA256SUMS``.  The text is
regenerated here with the NIST CTR_DRBG and hashed, so a match proves all 100 public keys,
secret keys and signatures bit-exact.

Level 1 (``ip``, ``is``): all 100 vectors are always run (about one minute per set).
Levels 3 and 5 (``iii``, ``v``) are 5 to 15 times slower in pure Python.  By default their first
vectors are checked bit-exactly against ``../tests/kat/uov/nc_uov_first_vectors.h`` (SHA-256 of
pk, sk and sm of the first three official vectors per set; the C test checks that table in the
same run that reproduces the official whole-file digest).  ``NC_FULL_KAT=1`` runs all 100
vectors of these sets too and compares the whole-file digest.
"""

import hashlib
import os
import re
import time
import unittest

from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook
from newciphers import uov
from newciphers.uov import PARAMETER_SETS

KAT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "uov")
NVEC = 100

# C suffix -> (name of the KAT in SHA256SUMS, pk bytes, sk bytes, signature bytes) -- sizes from nc_uov.h
SETS = {
    "ip": ("KAT/Ip", 321300, 278087, 135),
    "ip_pkc": ("KAT/Ip-pkc", 46591, 278087, 135),
    "ip_pkc_skc": ("KAT/Ip-pkc-skc", 46591, 32, 135),
    "is": ("KAT/Is", 412160, 348704, 96),
    "is_pkc": ("KAT/Is-pkc", 66576, 348704, 96),
    "is_pkc_skc": ("KAT/Is-pkc-skc", 66576, 32, 96),
    "iii": ("KAT/III", 1347912, 1167440, 209),
    "iii_pkc": ("KAT/III-pkc", 189232, 1167440, 209),
    "iii_pkc_skc": ("KAT/III-pkc-skc", 189232, 32, 209),
    "v": ("KAT/V", 3232320, 2801024, 275),
    "v_pkc": ("KAT/V-pkc", 446992, 2801024, 275),
    "v_pkc_skc": ("KAT/V-pkc-skc", 446992, 32, 275),
}
FULL = os.environ.get("NC_FULL_KAT") == "1"
# number of first vectors checked by default for the slow sets (all sets: at most 3 are stored)
FIRST_DEFAULT = {"iii": 3, "iii_pkc": 3, "iii_pkc_skc": 3, "v": 3, "v_pkc": 3, "v_pkc_skc": 3}


def read_first_vectors():
    """nc_uov_first_vectors.h: FV("set", count, "sha256(pk)", "sha256(sk)", "sha256(sm)")."""
    with open(os.path.join(KAT_DIR, "nc_uov_first_vectors.h"), "r") as f:
        text = f.read()
    out = {}
    for m in re.finditer(r'FV\("(\w+)",\s*(\d+),\s*"([0-9a-f]{64})",\s*"([0-9a-f]{64})",\s*"([0-9a-f]{64})"\)', text):
        out[(m.group(1), int(m.group(2)))] = (m.group(3), m.group(4), m.group(5))
    return out


def read_sha256sums():
    """SHA256SUMS lines are '<hex> <level> <variant> KAT/<name>'."""
    out = {}
    with open(os.path.join(KAT_DIR, "SHA256SUMS"), "r") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2:
                out[parts[-1]] = parts[0]
    return out


def hx(b):
    return b.hex().upper() if b else "00"


class TestUov(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_sizes_and_names(self):
        for suffix, (_, pkb, skb, sigb) in SETS.items():
            ps = PARAMETER_SETS[suffix]
            self.assertEqual((ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.BYTES), (pkb, skb, sigb), suffix)
            self.assertIs(getattr(uov, "uov_" + suffix), ps)
            self.assertIs(getattr(uov, suffix), ps)
        self.assertIs(uov.is_, uov.uov_is)

    def _kat(self, suffix):
        ps = PARAMETER_SETS[suffix]
        want = read_sha256sums()[SETS[suffix][0]]
        first = read_first_vectors()
        nvec = NVEC if (FULL or suffix not in FIRST_DEFAULT) else FIRST_DEFAULT[suffix]
        checked_first = 0
        # the .req pass of NIST's PQCgenKAT_sign
        drbg = NistCtrDrbg(bytes(range(48)))
        seeds, msgs = [], []
        for i in range(NVEC):
            seeds.append(drbg.random_bytes(48))
            msgs.append(drbg.random_bytes(33 * (i + 1)))
        h = hashlib.sha256()
        h.update(("# %s\n\n" % ps.ALGNAME).encode())
        t0 = time.perf_counter()
        for i in range(nvec):
            msg = msgs[i]
            set_randombytes_hook(NistCtrDrbg(seeds[i]).random_bytes)
            pk, sk = ps.keypair()
            sig = ps.sign(msg, sk)
            set_randombytes_hook(None)
            sm = msg + sig
            h.update(("count = %d\nseed = %s\nmlen = %d\nmsg = %s\npk = %s\nsk = %s\nsmlen = %d\nsm = %s\n\n"
                      % (i, hx(seeds[i]), len(msg), hx(msg), hx(pk), hx(sk), len(sm), hx(sm))).encode())
            self.assertTrue(ps.verify(sig, msg, pk), "%s count %d verify" % (suffix, i))
            if (suffix, i) in first:
                got = tuple(hashlib.sha256(x).hexdigest() for x in (pk, sk, sm))
                self.assertEqual(got, first[(suffix, i)], "%s count %d: pk / sk / sm digests" % (suffix, i))
                checked_first += 1
        self.assertEqual(checked_first, min(nvec, 3), "%s: first-vector table incomplete" % suffix)
        if nvec == NVEC:
            self.assertEqual(h.hexdigest(), want, "%s: SHA-256 of the regenerated .rsp" % suffix)
            print("\nuov %s KAT: %d/%d vectors, rsp sha256 ok, %.1f s" % (suffix, NVEC, NVEC, time.perf_counter() - t0))
        else:
            print("\nuov %s KAT: first %d of %d vectors bit-exact (pk, sk, sm digests), %.1f s; "
                  "NC_FULL_KAT=1 runs all" % (suffix, nvec, NVEC, time.perf_counter() - t0))

    def test_kat_ip(self):
        self._kat("ip")

    def test_kat_ip_pkc(self):
        self._kat("ip_pkc")

    def test_kat_ip_pkc_skc(self):
        self._kat("ip_pkc_skc")

    def test_kat_is(self):
        self._kat("is")

    def test_kat_is_pkc(self):
        self._kat("is_pkc")

    def test_kat_is_pkc_skc(self):
        self._kat("is_pkc_skc")

    def test_kat_iii(self):
        self._kat("iii")

    def test_kat_iii_pkc(self):
        self._kat("iii_pkc")

    def test_kat_iii_pkc_skc(self):
        self._kat("iii_pkc_skc")

    def test_kat_v(self):
        self._kat("v")

    def test_kat_v_pkc(self):
        self._kat("v_pkc")

    def test_kat_v_pkc_skc(self):
        self._kat("v_pkc_skc")

    def test_roundtrip_and_tamper(self):
        for suffix, ps in PARAMETER_SETS.items():
            with self.subTest(ps=suffix):
                for it in range(1 if suffix in FIRST_DEFAULT else 2):
                    pk, sk = ps.keypair()
                    self.assertEqual(len(pk), ps.PUBLICKEYBYTES)
                    self.assertEqual(len(sk), ps.SECRETKEYBYTES)
                    msg = os.urandom(64)[: (it * 13) % 64]      # it = 0: the empty message
                    sig = ps.sign(msg, sk)
                    self.assertEqual(len(sig), ps.BYTES)
                    self.assertTrue(ps.verify(sig, msg, pk))
                    bad_msg = (bytes([msg[0] ^ 1]) + msg[1:]) if msg else b"\x01"
                    self.assertFalse(ps.verify(sig, bad_msg, pk))
                    for pos in (it % ps.BYTES, ps.BYTES // 2, ps.BYTES - 1):   # w and salt
                        bad = bytearray(sig)
                        bad[pos] ^= 0x10
                        self.assertFalse(ps.verify(bytes(bad), msg, pk))
                    # a wrong signature length is a rejection (as in the C library)
                    self.assertFalse(ps.verify(sig[:-1], msg, pk))
                    self.assertFalse(ps.verify(sig + b"\x00", msg, pk))

    def test_variants_agree(self):
        """classic / pkc / pkc_skc are three encodings of the same key pair and signature."""
        for fam in ("ip", "is", "iii"):
            seed = os.urandom(48)
            res = []
            for suffix in (fam, fam + "_pkc", fam + "_pkc_skc"):
                ps = PARAMETER_SETS[suffix]
                set_randombytes_hook(NistCtrDrbg(seed).random_bytes)
                pk, sk = ps.keypair()
                sig = ps.sign(b"same message", sk)
                set_randombytes_hook(None)
                res.append((pk, sk, sig))
            self.assertEqual(res[0][2], res[1][2])
            self.assertEqual(res[1][2], res[2][2])
            self.assertEqual(res[0][1], res[1][1])          # same expanded secret key
            self.assertEqual(res[1][0], res[2][0])          # same compressed public key
            self.assertEqual(res[0][1][:32], res[2][1])     # sk seed
            self.assertTrue(PARAMETER_SETS[fam + "_pkc"].verify(res[0][2], b"same message", res[2][0]))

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


if __name__ == "__main__":
    unittest.main()
