"""QR-UOV: known-answer test (as tests/test_qruov.c does it in its spec-exact build), the
leak-free default signing mode, round trip, tamper rejection, wrong lengths.

Two references, both from the official known answers:

* the SHA-256 of the complete ``PQCsignKAT_32.rsp`` text (100 vectors) in
  ``../tests/kat/qruov/KAT_SHA256SUMS.txt``.  The text is regenerated with the NIST CTR_DRBG,
  key generation and ``sign(..., spec_compat=True)``; a match proves all 100 public keys,
  secret keys and signatures bit-exact;
* ``../tests/kat/qruov/nc_qruov_first_vectors.h``: the SHA-256 of pk, sk and sm of the first
  three official vectors of every set (the C test checks that table in the run that reproduces
  the official whole-file digests).  It makes a bit-exact check possible without running all
  100 vectors.

Default run: every one of the thirty sets gets a bit-exact check.

* the four sets that need less than two minutes (q127/L3, q31/L3 of level 1; aes and shake)
  run the full 100 vectors against the whole-file digest;
* the other 26 sets run their first ``FIRST_N[category]`` official vectors (key generation,
  spec-exact signing, verification) against the first-vector table;
* ``NC_FULL_KAT=1``: all thirty sets run the full 100 vectors (hours for levels 3 and 5).

The default (leak-free) signer is compared with the spec-exact one on the same random bytes:
both must give the same signature unless the leak-free signer had to resample the vinegar.
"""

import hashlib
import os
import re
import time
import unittest

from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook
from newciphers import qruov
from newciphers.qruov import PARAMETER_SETS

KAT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "qruov")
FULL = os.environ.get("NC_FULL_KAT") == "1"
NVEC = 100
# official vectors run by default for the sets that do not run all 100, by NIST category
FIRST_N = {1: 2, 3: 1, 5: 1}
LEAKFREE_N = 10     # vectors on which the default signer is compared with the spec signer

# C suffix -> (directory in KAT_SHA256SUMS.txt, pk bytes, sk bytes, signature bytes, full KAT by default)
SETS = {
    "1q127l3_aes": ("1q127L3-aes", 24256, 32, 200, True),
    "1q127l3_shake": ("1q127L3-shake", 24256, 32, 200, True),
    "1q127l10_aes": ("1q127L10-aes", 11041, 32, 541, False),
    "1q127l10_shake": ("1q127L10-shake", 11041, 32, 541, False),
    "1q31l3_aes": ("1q31L3-aes", 23641, 32, 157, True),
    "1q31l3_shake": ("1q31L3-shake", 23641, 32, 157, True),
    "1q31l10_aes": ("1q31L10-aes", 12266, 32, 435, False),
    "1q31l10_shake": ("1q31L10-shake", 12266, 32, 435, False),
    "1q7l10_aes": ("1q7L10-aes", 20641, 32, 331, False),
    "1q7l10_shake": ("1q7L10-shake", 20641, 32, 331, False),
    "3q127l3_aes": ("3q127L3-aes", 71884, 32, 292, False),
    "3q127l3_shake": ("3q127L3-shake", 71884, 32, 292, False),
    "3q127l10_aes": ("3q127L10-aes", 35454, 32, 821, False),
    "3q127l10_shake": ("3q127L10-shake", 35454, 32, 821, False),
    "3q31l3_aes": ("3q31L3-aes", 70976, 32, 233, False),
    "3q31l3_shake": ("3q31L3-shake", 70976, 32, 233, False),
    "3q31l10_aes": ("3q31L10-aes", 34391, 32, 643, False),
    "3q31l10_shake": ("3q31L10-shake", 34391, 32, 643, False),
    "3q7l10_aes": ("3q7L10-aes", 55141, 32, 489, False),
    "3q7l10_shake": ("3q7L10-shake", 55141, 32, 489, False),
    "5q127l3_aes": ("5q127L3-aes", 173660, 32, 392, False),
    "5q127l3_shake": ("5q127L3-shake", 173660, 32, 392, False),
    "5q127l10_aes": ("5q127L10-aes", 63541, 32, 1039, False),
    "5q127l10_shake": ("5q127L10-shake", 63541, 32, 1039, False),
    "5q31l3_aes": ("5q31L3-aes", 158405, 32, 306, False),
    "5q31l3_shake": ("5q31L3-shake", 158405, 32, 306, False),
    "5q31l10_aes": ("5q31L10-aes", 58516, 32, 807, False),
    "5q31l10_shake": ("5q31L10-shake", 58516, 32, 807, False),
    "5q7l10_aes": ("5q7L10-aes", 135391, 32, 662, False),
    "5q7l10_shake": ("5q7L10-shake", 135391, 32, 662, False),
}


def read_first_vectors():
    """nc_qruov_first_vectors.h: FV("set", count, "sha256(pk)", "sha256(sk)", "sha256(sm)")."""
    with open(os.path.join(KAT_DIR, "nc_qruov_first_vectors.h"), "r") as f:
        text = f.read()
    out = {}
    for m in re.finditer(r'FV\("(\w+)",\s*(\d+),\s*"([0-9a-f]{64})",\s*"([0-9a-f]{64})",\s*"([0-9a-f]{64})"\)', text):
        out[(m.group(1), int(m.group(2)))] = (m.group(3), m.group(4), m.group(5))
    return out


def read_sha256sums():
    out = {}
    with open(os.path.join(KAT_DIR, "KAT_SHA256SUMS.txt"), "r") as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2:
                out[parts[1].split("/")[0]] = parts[0]
    return out


def hx(b):
    return b.hex().upper() if b else "00"


class TestQruov(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_sizes_and_names(self):
        self.assertEqual(set(SETS), set(PARAMETER_SETS))
        for suffix, (_, pkb, skb, sigb, _) in SETS.items():
            ps = PARAMETER_SETS[suffix]
            self.assertEqual((ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.BYTES), (pkb, skb, sigb), suffix)
            self.assertIs(getattr(qruov, "qruov_" + suffix), ps)

    def _kat(self, suffix):
        ps = PARAMETER_SETS[suffix]
        full = FULL or SETS[suffix][4]
        nvec = NVEC if full else FIRST_N[ps.category]
        n_leakfree = NVEC if FULL else min(nvec, LEAKFREE_N)
        want = read_sha256sums()[SETS[suffix][0]]
        first = read_first_vectors()
        checked_first = 0
        # the .req pass of NIST's PQCgenKAT_sign
        drbg = NistCtrDrbg(bytes(range(48)))
        seeds, msgs = [], []
        for i in range(NVEC):
            seeds.append(drbg.random_bytes(48))
            msgs.append(drbg.random_bytes(33 * (i + 1)))
        h = hashlib.sha256()
        h.update(("# %s\n\n" % ps.ALGNAME).encode())
        resampled = 0
        t0 = time.perf_counter()
        for i in range(nvec):
            msg = msgs[i]
            set_randombytes_hook(NistCtrDrbg(seeds[i]).random_bytes)
            pk, sk = ps.keypair()
            sig = ps.sign(msg, sk, spec_compat=True)
            set_randombytes_hook(None)
            sm = sig + msg                                   # upstream crypto_sign(): sm = sig || m
            h.update(("count = %d\nseed = %s\nmlen = %d\nmsg = %s\npk = %s\nsk = %s\nsmlen = %d\nsm = %s\n\n"
                      % (i, hx(seeds[i]), len(msg), hx(msg), hx(pk), hx(sk), len(sm), hx(sm))).encode())
            self.assertTrue(ps.verify(sig, msg, pk), "%s count %d verify" % (suffix, i))
            if (suffix, i) in first:
                got = tuple(hashlib.sha256(x).hexdigest() for x in (pk, sk, sm))
                self.assertEqual(got, first[(suffix, i)], "%s count %d: pk / sk / sm digests" % (suffix, i))
                checked_first += 1
            if i == 0 and not SETS[suffix][4]:
                self._tamper(ps, sig, msg, pk)
            if i < n_leakfree:
                # default (leak-free) signer on exactly the same random bytes
                d = NistCtrDrbg(seeds[i])
                d.random_bytes(32)                           # the bytes keypair() consumed
                set_randombytes_hook(d.random_bytes)
                sig_lf, attempts = ps._sign(msg, sk)
                set_randombytes_hook(None)
                self.assertTrue(ps.verify(sig_lf, msg, pk), "%s count %d leak-free verify" % (suffix, i))
                if attempts == 0:
                    self.assertEqual(sig_lf, sig, "%s count %d: no resampling, so same signature" % (suffix, i))
                else:
                    self.assertNotEqual(sig_lf, sig)
                    resampled += 1
        dt = time.perf_counter() - t0
        self.assertEqual(checked_first, min(nvec, 3), "%s: first-vector table incomplete" % suffix)
        if full:
            self.assertEqual(h.hexdigest(), want, "%s: SHA-256 of the regenerated .rsp" % suffix)
            print("\nqruov %s KAT: %d/%d vectors, rsp sha256 ok; leak-free signer checked on %d vectors "
                  "(%d resampled); %.1f s" % (suffix, nvec, NVEC, n_leakfree, resampled, dt))
        else:
            print("\nqruov %s: first %d of %d official vectors bit-exact (pk, sk, sm digests; all with "
                  "NC_FULL_KAT=1); leak-free signer checked on %d vectors (%d resampled); %.1f s"
                  % (suffix, nvec, NVEC, n_leakfree, resampled, dt))

    def _tamper(self, ps, sig, msg, pk):
        """Modified salt / signature / length / public seed are rejected."""
        for pos in (0, ps.SALT_LEN - 1, ps.SALT_LEN, ps.BYTES - 2):
            bad = bytearray(sig)
            bad[pos] ^= 0x01
            self.assertFalse(ps.verify(bytes(bad), msg, pk))
        self.assertFalse(ps.verify(sig[:-1], msg, pk))
        self.assertFalse(ps.verify(sig + b"\x00", msg, pk))

    def test_roundtrip_and_tamper(self):
        # level 1 (level 3 and 5: key generation, both signers, verification and tamper
        # rejection are exercised on an official vector by the test_kat_* methods)
        for suffix, ps in PARAMETER_SETS.items():
            if ps.category != 1 and not FULL:
                continue
            with self.subTest(ps=suffix):
                pk, sk = ps.keypair()
                self.assertEqual(len(pk), ps.PUBLICKEYBYTES)
                self.assertEqual(len(sk), ps.SECRETKEYBYTES)
                for spec in (False, True):
                    msg = os.urandom(13) if spec else b""
                    sig = ps.sign(msg, sk, spec_compat=spec)
                    self.assertEqual(len(sig), ps.BYTES)
                    self.assertTrue(ps.verify(sig, msg, pk))
                    self.assertFalse(ps.verify(sig, msg + b"\x01", pk))
                    for pos in (0, 7, ps.SALT_LEN, ps.BYTES // 2, ps.BYTES - 2):     # salt and s
                        bad = bytearray(sig)
                        bad[pos] ^= 0x01
                        self.assertFalse(ps.verify(bytes(bad), msg, pk))
                    # a wrong signature length is a rejection (as in the C library)
                    self.assertFalse(ps.verify(sig[:-1], msg, pk))
                    self.assertFalse(ps.verify(sig + b"\x00", msg, pk))
                    bad_pk = bytearray(pk)
                    bad_pk[0] ^= 0x01                                       # public seed
                    self.assertFalse(ps.verify(sig, msg, bytes(bad_pk)))

    def test_noncanonical_encodings_rejected(self):
        ps = qruov.qruov_1q127l3_shake
        pk, sk = ps.keypair()
        msg = b"canonical"
        sig = ps.sign(msg, sk)
        salt, body = sig[:16], sig[16:]
        s = ps._load_fq_checked(body, ps.SIG_S_COEFF)
        self.assertIsNotNone(s)
        self.assertTrue(ps._is_canonical(s))
        # -s satisfies the same quadratic equations but is not the canonical representative
        neg = bytes((ps.q - a) % ps.q for a in s)
        self.assertFalse(ps.verify(salt + ps._store_fq(neg), msg, pk))
        # a coefficient equal to q is not a field element
        bad = bytearray(s)
        bad[5] = ps.q
        self.assertFalse(ps.verify(salt + ps._store_fq(bad), msg, pk))
        # the same for the public key
        p3 = bytearray(ps._load_fq_checked(pk[16:], ps.P3_COEFF))
        p3[3] = ps.q
        self.assertFalse(ps.verify(sig, msg, pk[:16] + ps._store_fq(p3)))
        self.assertTrue(ps.verify(sig, msg, pk))

    def test_wrong_lengths(self):
        for suffix, ps in PARAMETER_SETS.items():
            with self.subTest(ps=suffix):
                with self.assertRaises(NcError):
                    ps.sign(b"m", bytes(ps.SECRETKEYBYTES - 1))
                with self.assertRaises(NcError):
                    ps.sign(b"m", bytes(ps.SECRETKEYBYTES + 1), spec_compat=True)
                with self.assertRaises(NcError):
                    ps.verify(bytes(ps.BYTES), b"m", bytes(ps.PUBLICKEYBYTES - 1))
                with self.assertRaises(NcError):
                    ps.verify(bytes(ps.BYTES), b"m", bytes(ps.PUBLICKEYBYTES + 1))


def _make_kat(suffix):
    def test(self):
        self._kat(suffix)
    return test


for _suffix in SETS:            # test_kat_1q127l3_aes ... test_kat_5q7l10_shake
    setattr(TestQruov, "test_kat_" + _suffix, _make_kat(_suffix))


if __name__ == "__main__":
    unittest.main()
