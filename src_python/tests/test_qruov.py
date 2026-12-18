"""QR-UOV: known-answer test (as tests/test_qruov.c does it in its spec-exact build), the
leak-free default signing mode, round trip, tamper rejection, wrong lengths.

Reference of the KAT: the SHA-256 of the complete ``PQCsignKAT_32.rsp`` text (100 vectors) in
``../tests/kat/qruov/KAT_SHA256SUMS.txt``.  The text is regenerated with the NIST CTR_DRBG,
key generation and ``sign(..., spec_compat=True)``; a match proves all 100 public keys, secret
keys and signatures bit-exact.  A prefix of the vectors cannot be compared with a hash of the
whole file, so a set is either run in full or not KAT-checked at all:

* default: the four sets that need less than two minutes (q127/L3, q31/L3; aes and shake) run
  the full 100 vectors; the six slow L = 10 sets (2.5 to 7 minutes each) only run a
  self-consistency check on their first ``SLOW_N`` vectors (key generation, both signing
  modes, verification) - this is not a comparison with the C library;
* ``NC_FULL_KAT=1``: all ten sets run the full 100 vectors.

The default (leak-free) signer is compared with the spec-exact one on the same random bytes:
both must give the same signature unless the leak-free signer had to resample the vinegar
(first ``LEAKFREE_N`` vectors by default, all 100 with ``NC_FULL_KAT=1``).  The C test of the
default build has no KAT for signatures either (``test_qruov --no-kat``).
"""

import hashlib
import os
import time
import unittest

from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook
from newciphers import qruov
from newciphers.qruov import PARAMETER_SETS

KAT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "qruov")
FULL = os.environ.get("NC_FULL_KAT") == "1"
NVEC = 100
SLOW_N = 2          # vectors of the slow sets in the default run (self-consistency only)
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
}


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
        nvec = NVEC if full else SLOW_N
        n_leakfree = NVEC if FULL else min(nvec, LEAKFREE_N)
        want = read_sha256sums()[SETS[suffix][0]]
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
        if full:
            self.assertEqual(h.hexdigest(), want, "%s: SHA-256 of the regenerated .rsp" % suffix)
            print("\nqruov %s KAT: %d/%d vectors, rsp sha256 ok; leak-free signer checked on %d vectors "
                  "(%d resampled); %.1f s" % (suffix, nvec, NVEC, n_leakfree, resampled, dt))
        else:
            print("\nqruov %s: first %d vectors, self-consistency only (full KAT needs NC_FULL_KAT=1); "
                  "leak-free signer checked on %d vectors (%d resampled); %.1f s"
                  % (suffix, nvec, n_leakfree, resampled, dt))

    def test_kat_1q127l3_aes(self):
        self._kat("1q127l3_aes")

    def test_kat_1q127l3_shake(self):
        self._kat("1q127l3_shake")

    def test_kat_1q127l10_aes(self):
        self._kat("1q127l10_aes")

    def test_kat_1q127l10_shake(self):
        self._kat("1q127l10_shake")

    def test_kat_1q31l3_aes(self):
        self._kat("1q31l3_aes")

    def test_kat_1q31l3_shake(self):
        self._kat("1q31l3_shake")

    def test_kat_1q31l10_aes(self):
        self._kat("1q31l10_aes")

    def test_kat_1q31l10_shake(self):
        self._kat("1q31l10_shake")

    def test_kat_1q7l10_aes(self):
        self._kat("1q7l10_aes")

    def test_kat_1q7l10_shake(self):
        self._kat("1q7l10_shake")

    def test_roundtrip_and_tamper(self):
        for suffix, ps in PARAMETER_SETS.items():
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
                    for pos in (0, 7, 16, ps.BYTES // 2, ps.BYTES - 2):     # salt and s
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


if __name__ == "__main__":
    unittest.main()
