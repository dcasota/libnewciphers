"""Tests of newciphers.x25519 (counterpart of ../tests/test_x25519.c).

Run from src_python:   NEWCIPHERS_BACKEND=pure python -m unittest tests.test_x25519

Vector files from ../tests/kat/x25519/ (read at run time):
- rfc7748.txt: RFC 7748 Sec. 5.2 (two vectors; iterated test with 1 and 1,000 iterations -
  the 1,000,000-iteration value is not run in pure Python, it would take about an hour;
  C and Rust run it with NC_FULL_KAT=1) and Sec. 6.1 (Alice / Bob)
- wycheproof_x25519_test.json: all 518 Wycheproof cases, with the flags
- crosscheck_selfgenerated.txt: self-generated agreement data for C / Rust / Python (this port
  produced it, so here it is a regression check only)
"""

import json
import os
import unittest

from newciphers import x25519
from newciphers.common import NcError, set_randombytes_hook

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "x25519")
)
ZERO = bytes(32)
P = (1 << 255) - 19
h = bytes.fromhex


def kat_lines(name):
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            fields = line.split()
            if fields and not fields[0].startswith("#"):
                yield fields


class TestRfc7748(unittest.TestCase):
    def test_vectors(self):
        n_sm = n_it = n_skipped = n_dh = 0
        k = u = b"\x09" + bytes(31)
        done = 0
        for f in kat_lines("rfc7748.txt"):
            if f[0] == "scalarmult":
                sk, su, want = h(f[1]), h(f[2]), h(f[3])
                self.assertEqual(x25519.x25519_scalarmult(sk, su), want)
                self.assertEqual(x25519.x25519_shared_secret(sk, su), want)
                self.assertEqual(x25519.x25519_shared_secret_raw(sk, su), want)
                n_sm += 1
            elif f[0] == "iterate":
                count = int(f[1])
                self.assertGreaterEqual(count, done)
                if count > 1000:
                    n_skipped += 1
                    continue
                while done < count:
                    k, u = x25519.x25519_scalarmult(k, u), k
                    done += 1
                self.assertEqual(k, h(f[2]), "%d iterations" % count)
                n_it += 1
            elif f[0] == "dh":
                a, pa, b, pb, kk = (h(v) for v in f[1:6])
                self.assertEqual(x25519.x25519_public_from_private(a), pa)
                self.assertEqual(x25519.x25519_public_from_private(b), pb)
                self.assertEqual(x25519.x25519_shared_secret(a, pb), kk)
                self.assertEqual(x25519.x25519_shared_secret(b, pa), kk)
                self.assertEqual(x25519.x25519_shared_secret_raw(a, pb), kk)
                self.assertEqual(x25519.x25519_shared_secret_raw(b, pa), kk)
                n_dh += 1
        self.assertEqual((n_sm, n_it, n_skipped, n_dh), (2, 2, 1, 1))


class TestWycheproof(unittest.TestCase):
    def test_all_cases(self):
        with open(os.path.join(KAT_DIR, "wycheproof_x25519_test.json"), "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["algorithm"], "XDH")
        total = 0
        counts = {}
        for group in data["testGroups"]:
            self.assertEqual(group["curve"], "curve25519")
            for t in group["tests"]:
                total += 1
                msg = "tcId %d" % t["tcId"]
                pk, sk, want = h(t["public"]), h(t["private"]), h(t["shared"])
                flags = t["flags"]
                for fl in flags:
                    counts[fl] = counts.get(fl, 0) + 1
                # every case has a defined result (RFC 7748 defines the output for every
                # input); the flag says whether it is the all-zero value
                self.assertIn(t["result"], ("valid", "acceptable"), msg)
                zero = want == ZERO
                self.assertEqual(zero, "ZeroSharedSecret" in flags, msg)
                self.assertEqual(x25519.x25519_shared_secret_raw(sk, pk), want, msg)
                self.assertEqual(x25519.x25519_scalarmult(sk, pk), want, msg)
                self.assertEqual(x25519.x25519_check_nonzero(want), not zero, msg)
                if zero:
                    with self.assertRaises(NcError, msg=msg):
                        x25519.x25519_shared_secret(sk, pk)
                else:
                    self.assertEqual(x25519.x25519_shared_secret(sk, pk), want, msg)
        self.assertEqual(total, data["numberOfTests"])
        self.assertEqual(total, 518)
        self.assertEqual(
            (counts["ZeroSharedSecret"], counts["LowOrderPublic"], counts["NonCanonicalPublic"], counts["Twist"]),
            (31, 31, 19, 221),
        )


class TestCrosscheck(unittest.TestCase):
    def test_selfgenerated(self):
        n = nzero = 0
        for f in kat_lines("crosscheck_selfgenerated.txt"):
            if f[0] != "xc":
                continue
            k, u, want = h(f[2]), h(f[3]), h(f[4])
            n += 1
            self.assertEqual(x25519.x25519_scalarmult(k, u), want, "case %d" % n)
            if want == ZERO:
                nzero += 1
                with self.assertRaises(NcError):
                    x25519.x25519_shared_secret(k, u)
            else:
                self.assertEqual(x25519.x25519_shared_secret(k, u), want)
        self.assertEqual((n, nzero), (924, 32))


class TestApi(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_constants(self):
        self.assertEqual(
            (x25519.PUBLICKEYBYTES, x25519.SECRETKEYBYTES, x25519.BYTES, x25519.SCALARBYTES), (32, 32, 32, 32)
        )

    def test_wrong_lengths_and_types(self):
        good = bytes([7]) * 32
        for bad in (b"", bytes(31), bytes(33), bytes(64), None, 32, "00" * 32):
            for call in (
                lambda: x25519.x25519_public_from_private(bad),
                lambda: x25519.x25519_shared_secret(bad, good),
                lambda: x25519.x25519_shared_secret(good, bad),
                lambda: x25519.x25519_shared_secret_raw(bad, good),
                lambda: x25519.x25519_shared_secret_raw(good, bad),
                lambda: x25519.x25519_scalarmult(bad, good),
                lambda: x25519.x25519_scalarmult(good, bad),
                lambda: x25519.x25519_check_nonzero(bad),
            ):
                with self.assertRaises(NcError):
                    call()
        # bytearray and memoryview are accepted
        self.assertEqual(
            x25519.x25519_public_from_private(bytearray(good)), x25519.x25519_public_from_private(memoryview(good))
        )

    def test_check_nonzero(self):
        self.assertFalse(x25519.x25519_check_nonzero(ZERO))
        for i in range(256):
            self.assertTrue(x25519.x25519_check_nonzero((1 << i).to_bytes(32, "little")))
        self.assertTrue(x25519.x25519_check_nonzero(b"\xff" * 32))

    def test_keypair_and_round_trip(self):
        set_randombytes_hook(lambda n: b"\xff" * n)
        pk, sk = x25519.x25519_keypair()
        self.assertEqual(sk, b"\xff" * 32, "the private key is stored unclamped")
        state = [0x243F6A8885A308D3]

        def rng(n):
            out = bytearray()
            for _ in range(n):
                s = state[0]
                s ^= (s << 13) & 0xFFFFFFFFFFFFFFFF
                s ^= s >> 7
                s ^= (s << 17) & 0xFFFFFFFFFFFFFFFF
                state[0] = s
                out.append((s >> 24) & 0xFF)
            return bytes(out)

        set_randombytes_hook(rng)
        for i in range(16):
            pk, sk = x25519.x25519_keypair()
            pk2, sk2 = x25519.x25519_keypair()
            self.assertNotEqual(sk, sk2)
            self.assertEqual(x25519.x25519_public_from_private(sk), pk)
            self.assertEqual(x25519.x25519_scalarmult(sk, b"\x09" + bytes(31)), pk)
            s1 = x25519.x25519_shared_secret(sk, pk2)
            self.assertEqual(x25519.x25519_shared_secret(sk2, pk), s1)
            self.assertEqual(x25519.x25519_shared_secret_raw(sk, pk2), s1)
            self.assertNotEqual(s1, ZERO)
            skc = bytearray(sk)
            skc[(i * 5) % 32] ^= 0x10
            self.assertNotEqual(x25519.x25519_shared_secret(bytes(skc), pk2), s1)
            pkc = bytearray(pk2)
            pkc[(i * 7) % 31] ^= 0x04
            self.assertNotEqual(x25519.x25519_shared_secret_raw(sk, bytes(pkc)), s1)
            # clamped scalar bits and bit 255 of u are ignored (RFC 7748 Sec. 5)
            skc = bytearray(sk)
            skc[0] ^= 0x07
            skc[31] ^= 0x80
            self.assertEqual(x25519.x25519_shared_secret(bytes(skc), pk2), s1)
            skc[31] ^= 0x40
            self.assertEqual(x25519.x25519_shared_secret(bytes(skc), pk2), s1)
            pkc = bytearray(pk2)
            pkc[31] ^= 0x80
            self.assertEqual(x25519.x25519_shared_secret(sk, bytes(pkc)), s1)

    def test_system_rng(self):
        pk, sk = x25519.x25519_keypair()
        pk2, sk2 = x25519.x25519_keypair()
        self.assertNotEqual(sk, sk2)
        self.assertEqual(x25519.x25519_shared_secret(sk, pk2), x25519.x25519_shared_secret(sk2, pk))

    def test_rng_failure(self):
        def failing(n):
            raise NcError("rng failed")

        set_randombytes_hook(failing)
        with self.assertRaises(NcError):
            x25519.x25519_keypair()
        set_randombytes_hook(lambda n: b"\x00" * (n - 1))  # short output
        with self.assertRaises(NcError):
            x25519.x25519_keypair()

    def test_non_canonical_and_low_order(self):
        k = bytes([0x42]) * 32
        for i in range(19):
            want = x25519.x25519_scalarmult(k, i.to_bytes(32, "little"))
            self.assertEqual(x25519.x25519_scalarmult(k, (P + i).to_bytes(32, "little")), want)
            self.assertEqual(x25519.x25519_scalarmult(k, (P + i + (1 << 255)).to_bytes(32, "little")), want)
            self.assertEqual(want[31] & 0x80, 0)
        for u in (0, 1, P - 1, P, P + 1):
            ub = u.to_bytes(32, "little")
            with self.assertRaises(NcError):
                x25519.x25519_shared_secret(k, ub)
            self.assertEqual(x25519.x25519_shared_secret_raw(k, ub), ZERO)
            self.assertEqual(x25519.x25519_scalarmult(k, ub), ZERO)


if __name__ == "__main__":
    unittest.main()
