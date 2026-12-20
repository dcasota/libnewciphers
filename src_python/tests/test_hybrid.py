"""Tests of newciphers.hybrid (counterpart of ../tests/test_hybrid.c).

Run from src_python:   NEWCIPHERS_BACKEND=pure python -m unittest tests.test_hybrid

Vector files from ../tests/kat/hybrid/ (read at run time):
- xwing_draft11.txt: the three test vectors of draft-connolly-cfrg-xwing-kem-11, Appendix C
- openssl_interop.txt: 36 interoperability samples for the TLS groups of RFC 10024, created
  with OpenSSL 3.5.8 and 3.5.9 (the RFC has no test vectors). This port produced the
  "our side" values of that file (tools/gen_openssl_interop.py), the expected secrets are
  OpenSSL's.
"""

import hashlib
import os
import unittest

from newciphers import hybrid
from newciphers.common import NcError, set_randombytes_hook
from newciphers.ecdh import p256, p384
from newciphers.mlkem import mlkem_768, mlkem_1024
from newciphers.x25519 import (
    x25519_public_from_private,
    x25519_scalarmult,
    x25519_shared_secret,
)

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "hybrid")
)
h = bytes.fromhex
xwing = hybrid.xwing
GROUPS = [hybrid.x25519mlkem768, hybrid.secp256r1mlkem768, hybrid.secp384r1mlkem1024]
ALL = [xwing] + GROUPS

X25519_LOW = [
    h("0000000000000000000000000000000000000000000000000000000000000000"),
    h("0100000000000000000000000000000000000000000000000000000000000000"),
    h("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    h("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    h("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    h("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    h("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
]


class _X:
    PUBLICKEYBYTES = SECRETKEYBYTES = BYTES = 32
    public_from_private = staticmethod(x25519_public_from_private)
    shared_secret = staticmethod(x25519_shared_secret)


# (group, ecdh component, ML-KEM component, ECDH part first, is X25519)
PARTS = {
    "X25519MLKEM768": (_X, mlkem_768, False, True),
    "SecP256r1MLKEM768": (p256, mlkem_768, True, False),
    "SecP384r1MLKEM1024": (p384, mlkem_1024, True, False),
}


def records(name, last):
    out, cur = [], {}
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            if line.startswith("#") or " = " not in line:
                continue
            k, v = line.rstrip("\n").split(" = ", 1)
            cur[k] = v.strip()
            if k == last:
                out.append(cur)
                cur = {}
    return out


def det(seed, n):
    """Deterministic bytes for tests (SHAKE128 of a label)."""
    return hashlib.shake_128(b"newciphers hybrid test %d" % seed).digest(n)


def coins(g, seed, keypair):
    n, at = (g.KEYPAIR_SEEDBYTES, 64) if keypair else (g.ENCAPS_SEEDBYTES, 32)
    c = bytearray(det(seed, n))
    if g is not xwing and not PARTS[g.name][3]:
        c[at] &= 0x7F  # ECDH scalar certainly below the group order
    return bytes(c)


def flip(data, pos, bit=0):
    b = bytearray(data)
    b[pos] ^= 1 << bit
    return bytes(b)


def put(data, pos, value):
    return data[:pos] + value + data[pos + len(value):]


class LoggingRng:
    def __init__(self, fail_at=None):
        self.draws = []
        self.fail_at = fail_at
        self.n = 0

    def __call__(self, n):
        i = self.n
        self.n += 1
        if i == self.fail_at:
            raise NcError("test: random number generator failed")
        out = det(1000 + i + 17 * len(self.draws), n)
        self.draws.append(out)
        return out


class TestConstants(unittest.TestCase):
    def test_sizes_and_code_points(self):
        self.assertEqual(
            (xwing.PUBLICKEYBYTES, xwing.SECRETKEYBYTES, xwing.CIPHERTEXTBYTES, xwing.BYTES), (1216, 32, 1120, 32)
        )
        self.assertEqual((xwing.HPKE_KEM_ID, xwing.TLS_GROUP), (25722, 25722))
        self.assertEqual(hybrid.XWING_LABEL, b"\\.//^\\")
        a, b, c = GROUPS
        self.assertEqual((a.GROUP, b.GROUP, c.GROUP), (4588, 4587, 4589))
        self.assertEqual((a.CLIENTSHAREBYTES, a.SERVERSHAREBYTES, a.BYTES, a.SECRETKEYBYTES), (1216, 1120, 64, 2432))
        self.assertEqual((b.CLIENTSHAREBYTES, b.SERVERSHAREBYTES, b.BYTES, b.SECRETKEYBYTES), (1249, 1153, 64, 2432))
        self.assertEqual((c.CLIENTSHAREBYTES, c.SERVERSHAREBYTES, c.BYTES, c.SECRETKEYBYTES), (1665, 1665, 80, 3216))
        self.assertEqual((a.KEYPAIR_SEEDBYTES, b.KEYPAIR_SEEDBYTES, c.KEYPAIR_SEEDBYTES), (96, 96, 112))
        self.assertEqual((a.ENCAPS_SEEDBYTES, b.ENCAPS_SEEDBYTES, c.ENCAPS_SEEDBYTES), (64, 64, 80))
        self.assertEqual(sorted(hybrid.PARAMETER_SETS), sorted(
            ["xwing", "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"]))


class TestVectors(unittest.TestCase):
    def test_xwing_draft11(self):
        recs = records("xwing_draft11.txt", "ss")
        self.assertEqual(len(recs), 3)
        for r in recs:
            pk, sk = xwing.keypair_derand(h(r["seed"]))
            self.assertEqual(pk, h(r["pk"]))
            self.assertEqual(sk, h(r["sk"]))
            ct, ss = xwing.encaps_derand(pk, h(r["eseed"]))
            self.assertEqual(ct, h(r["ct"]))
            self.assertEqual(ss, h(r["ss"]))
            self.assertEqual(xwing.decaps(h(r["ct"]), h(r["sk"])), h(r["ss"]))

    def test_openssl_interop(self):
        recs = records("openssl_interop.txt", "ss")
        self.assertEqual(len(recs), 36)
        count = {}
        for r in recs:
            g = next(x for x in GROUPS if x.name == r["group"])
            self.assertTrue(r["openssl"].startswith("OpenSSL 3.5."))
            if r["kind"] == "openssl_encaps":
                share, sk = g.keypair_derand(h(r["keypair_coins"]))
                self.assertEqual(share, h(r["client_share"]))
                self.assertEqual(g.decaps(h(r["server_share"]), sk), h(r["ss"]))
            else:
                self.assertEqual(r["kind"], "openssl_decaps")
                share, ss = g.encaps_derand(h(r["client_share"]), h(r["encaps_coins"]))
                self.assertEqual(share, h(r["server_share"]))
                self.assertEqual(ss, h(r["ss"]))
            count[(g.name, r["kind"])] = count.get((g.name, r["kind"]), 0) + 1
        self.assertEqual(len(count), 6)
        self.assertTrue(all(v == 6 for v in count.values()))


class TestConstruction(unittest.TestCase):
    def test_xwing_from_components(self):
        for i in range(2):
            seed, eseed = det(10 + i, 32), det(20 + i, 64)
            pk, sk = xwing.keypair_derand(seed)
            self.assertEqual(sk, seed)
            exp = hashlib.shake_256(seed).digest(96)
            pk_m, sk_m = mlkem_768.keypair_derand(exp[:64])
            pk_x = x25519_public_from_private(exp[64:])
            self.assertEqual(pk, pk_m + pk_x)
            ct, ss = xwing.encaps_derand(pk, eseed)
            ct_m, ss_m = mlkem_768.encaps_derand(pk_m, eseed[:32])
            ct_x = x25519_public_from_private(eseed[32:])
            ss_x = x25519_scalarmult(eseed[32:], pk_x)
            self.assertEqual(ct, ct_m + ct_x)
            self.assertEqual(ss, hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + b"\\.//^\\").digest())
            self.assertEqual(xwing.decaps(ct, sk), ss)
            self.assertEqual(mlkem_768.decaps(ct_m, sk_m), ss_m)
            self.assertEqual(x25519_scalarmult(exp[64:], ct_x), ss_x)

    def test_xwing_derive_keypair(self):
        ikm = b"input keying material of any length\x00"
        self.assertEqual(xwing.derive_keypair(ikm), xwing.keypair_derand(hashlib.shake_256(ikm).digest(32)))
        # ikm has at least 32 bytes: a hardening of this library, the draft states no length
        for n in (0, 1, 31):
            for short in (ikm[:n], bytearray(ikm[:n])):
                with self.assertRaises(NcError, msg=n):
                    xwing.derive_keypair(short)
        for n in (32, 33):
            self.assertEqual(xwing.derive_keypair(ikm[:n])[1], hashlib.shake_256(ikm[:n]).digest(32))
        with self.assertRaises(NcError):
            xwing.derive_keypair("text")

    def test_tls_groups_from_components(self):
        for g in GROUPS:
            ec, kem, ec_first, _ = PARTS[g.name]

            def join(a, b):
                return a + b if ec_first else b + a

            self.assertEqual(g.PUBLICKEYBYTES, ec.PUBLICKEYBYTES + kem.PUBLICKEYBYTES)
            self.assertEqual(g.CIPHERTEXTBYTES, ec.PUBLICKEYBYTES + kem.CIPHERTEXTBYTES)
            kc, ecn = coins(g, 30, True), coins(g, 40, False)
            share, sk = g.keypair_derand(kc)
            ek, dk = kem.keypair_derand(kc[:64])
            client_pk = ec.public_from_private(kc[64:])
            self.assertEqual(share, join(client_pk, ek), g.name)
            self.assertEqual(sk, join(kc[64:], dk), g.name)
            ct, ss = g.encaps_derand(share, ecn)
            kct, kss = kem.encaps_derand(ek, ecn[:32])
            server_pk = ec.public_from_private(ecn[32:])
            self.assertEqual(ct, join(server_pk, kct), g.name)
            self.assertEqual(ss, join(ec.shared_secret(ecn[32:], client_pk), kss), g.name)
            self.assertEqual(g.decaps(ct, sk), ss, g.name)
            self.assertEqual(ss, join(ec.shared_secret(kc[64:], server_pk), kem.decaps(kct, dk)), g.name)


class TestRandomised(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_draws_and_agreement_with_derand(self):
        for g in ALL:
            tls = g is not xwing
            p_curve = tls and not PARTS[g.name][3]
            ec_sk = PARTS[g.name][0].SECRETKEYBYTES if tls else None

            def fix(c, at):
                if not p_curve:
                    return c
                d = (int.from_bytes(c[at:], "big") + 1).to_bytes(len(c) - at, "big")  # d = c + 1
                return c[:at] + d

            rng = LoggingRng()
            set_randombytes_hook(rng)
            pk, sk = g.keypair()
            self.assertEqual([len(d) for d in rng.draws], [64, ec_sk] if tls else [32], g.name)
            self.assertEqual(g.keypair_derand(fix(b"".join(rng.draws), 64)), (pk, sk), g.name)
            rng = LoggingRng()
            set_randombytes_hook(rng)
            ct, ss = g.encaps(pk)
            self.assertEqual([len(d) for d in rng.draws], [32, ec_sk] if tls else [64], g.name)
            self.assertEqual(g.encaps_derand(pk, fix(b"".join(rng.draws), 32)), (ct, ss), g.name)
            self.assertEqual(g.decaps(ct, sk), ss, g.name)
            self.assertEqual((len(pk), len(sk), len(ct), len(ss)),
                             (g.PUBLICKEYBYTES, g.SECRETKEYBYTES, g.CIPHERTEXTBYTES, g.BYTES))
            # RNG failure on every draw
            for d in range(2 if tls else 1):
                set_randombytes_hook(LoggingRng(fail_at=d))
                with self.assertRaises(NcError):
                    g.keypair()
                set_randombytes_hook(LoggingRng(fail_at=d))
                with self.assertRaises(NcError):
                    g.encaps(pk)
            # a hook that returns the wrong amount
            set_randombytes_hook(lambda n: b"\x01" * (n - 1))
            with self.assertRaises(NcError):
                g.keypair()
            with self.assertRaises(NcError):
                g.encaps(pk)
            set_randombytes_hook(None)

    def test_system_rng_round_trip(self):
        for g in ALL:
            pk, sk = g.keypair()
            ct, ss = g.encaps(pk)
            self.assertEqual(g.decaps(ct, sk), ss, g.name)


class TestInputs(unittest.TestCase):
    def test_wrong_lengths_and_types(self):
        for g in ALL:
            kc, ec = coins(g, 1, True), coins(g, 2, False)
            pk, sk = g.keypair_derand(kc)
            ct, _ = g.encaps_derand(pk, ec)
            for bad in (lambda v: v[:-1], lambda v: v + b"\x00", lambda v: b"", lambda v: None, lambda v: v.hex()):
                for call in (
                    lambda: g.keypair_derand(bad(kc)),
                    lambda: g.encaps(bad(pk)),
                    lambda: g.encaps_derand(bad(pk), ec),
                    lambda: g.encaps_derand(pk, bad(ec)),
                    lambda: g.decaps(bad(ct), sk),
                    lambda: g.decaps(ct, bad(sk)),
                ):
                    with self.assertRaises(NcError):
                        call()
            # bytearray and memoryview are accepted
            self.assertEqual(g.decaps(bytearray(ct), memoryview(sk)), g.decaps(ct, sk))

    def test_xwing_tamper(self):
        eseed = det(5, 64)
        pk, sk = xwing.keypair_derand(det(6, 32))
        ct, ss = xwing.encaps_derand(pk, eseed)
        s_m = xwing.decaps(flip(ct, 100), sk)  # ML-KEM half: implicit rejection
        s_x = xwing.decaps(flip(ct, 1088 + 5), sk)  # X25519 half
        self.assertEqual(len({ss, s_m, s_x}), 3)
        for i in range(0, 1120, 157):
            self.assertNotEqual(xwing.decaps(flip(ct, i, i & 7), sk), ss)
        self.assertNotEqual(xwing.decaps(ct, flip(sk, 0)), ss)
        self.assertNotEqual(xwing.encaps_derand(flip(pk, 1184 + 3), eseed)[1], ss)
        self.assertNotEqual(xwing.encaps_derand(flip(pk, 1183), eseed)[1], ss)  # rho: still valid
        bad = put(pk, 0, bytes([0xFF, pk[1] | 0x0F]))  # coefficient >= q: FIPS 203 Sec. 7.2
        with self.assertRaises(NcError):
            xwing.encaps_derand(bad, eseed)
        rng = LoggingRng()
        set_randombytes_hook(rng)
        try:
            with self.assertRaises(NcError):
                xwing.encaps(bad)
            self.assertEqual(rng.draws, [])
        finally:
            set_randombytes_hook(None)
        # low-order X25519 values are NOT rejected by X-Wing (the draft has no all-zero check)
        for low in X25519_LOW:
            xwing.encaps_derand(put(pk, 1184, low), eseed)
            self.assertNotEqual(xwing.decaps(put(ct, 1088, low), sk), ss)

    def test_tls_tamper(self):
        for g in GROUPS:
            ec, kem, ec_first, is_x = PARTS[g.name]
            n = g.name

            def off(ec_len, kem_len):
                return (0, ec_len) if ec_first else (kem_len, 0)

            eo_pk, ko_pk = off(ec.PUBLICKEYBYTES, kem.PUBLICKEYBYTES)
            eo_sk, ko_sk = off(ec.SECRETKEYBYTES, kem.SECRETKEYBYTES)
            eo_ct, ko_ct = off(ec.PUBLICKEYBYTES, kem.CIPHERTEXTBYTES)
            eo_ss, ko_ss = off(ec.BYTES, 32)
            kc, ecn = coins(g, 11, True), coins(g, 12, False)
            share, sk = g.keypair_derand(kc)
            ct, ss = g.encaps_derand(share, ecn)

            def kem_part(s):
                return s[ko_ss:ko_ss + 32]

            def ec_part(s):
                return s[eo_ss:eo_ss + ec.BYTES]

            # server share, ML-KEM half: implicit rejection, no error
            for i in (0, kem.CIPHERTEXTBYTES // 2, kem.CIPHERTEXTBYTES - 1):
                s = g.decaps(flip(ct, ko_ct + i, i & 7), sk)
                self.assertNotEqual(kem_part(s), kem_part(ss), n)
                self.assertEqual(ec_part(s), ec_part(ss), n)
            # ECDH half
            if is_x:
                s = g.decaps(flip(ct, eo_ct + 7), sk)
                self.assertNotEqual(ec_part(s), ec_part(ss))
                self.assertEqual(kem_part(s), kem_part(ss))
                for low in X25519_LOW:
                    with self.assertRaises(NcError):
                        g.decaps(put(ct, eo_ct, low), sk)
                    with self.assertRaises(NcError):
                        g.encaps_derand(put(share, eo_pk, low), ecn)
                    with self.assertRaises(NcError):
                        g.encaps(put(share, eo_pk, low))
            else:
                for pos in (0, 1, 40, ec.PUBLICKEYBYTES - 1):
                    with self.assertRaises(NcError):
                        g.decaps(flip(ct, eo_ct + pos), sk)
                    with self.assertRaises(NcError):
                        g.encaps_derand(flip(share, eo_pk + pos), ecn)
                with self.assertRaises(NcError):
                    g.decaps(put(ct, eo_ct, b"\x02"), sk)
                with self.assertRaises(NcError):
                    g.decaps(put(ct, eo_ct, bytes(ec.PUBLICKEYBYTES)), sk)
                s = g.decaps(put(ct, eo_ct, share[eo_pk:eo_pk + ec.PUBLICKEYBYTES]), sk)  # another valid point
                self.assertNotEqual(ec_part(s), ec_part(ss))
                self.assertEqual(kem_part(s), kem_part(ss))
            # client share, ML-KEM half
            bad = put(share, ko_pk, bytes([0xFF, share[ko_pk + 1] | 0x0F]))
            with self.assertRaises(NcError):
                g.encaps_derand(bad, ecn)
            rng = LoggingRng()
            set_randombytes_hook(rng)
            try:
                with self.assertRaises(NcError):
                    g.encaps(bad)
                self.assertEqual(rng.draws, [], n)
            finally:
                set_randombytes_hook(None)
            other = g.encaps_derand(flip(share, ko_pk + kem.PUBLICKEYBYTES - 1), ecn)[1]
            self.assertNotEqual(kem_part(other), kem_part(ss))
            # damaged private state
            with self.assertRaises(NcError):
                g.decaps(ct, flip(sk, ko_sk + kem.SECRETKEYBYTES - 65))  # embedded ek: hash check
            self.assertNotEqual(kem_part(g.decaps(ct, flip(sk, ko_sk + 10))), kem_part(ss))
            if not is_x:
                for fill in (b"\x00", b"\xff"):
                    scalar = fill * ec.SECRETKEYBYTES
                    with self.assertRaises(NcError):
                        g.decaps(ct, put(sk, eo_sk, scalar))
                    with self.assertRaises(NcError):
                        g.keypair_derand(put(kc, 64, scalar))
                    with self.assertRaises(NcError):
                        g.encaps_derand(share, put(ecn, 32, scalar))


if __name__ == "__main__":
    unittest.main()
