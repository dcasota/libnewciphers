"""Tests of newciphers.slhdsa (SLH-DSA, FIPS 205); the counterpart of ../tests/test_slhdsa.c.

Run from src_python:   python -m unittest tests.test_slhdsa

1. NIST ACVP vectors, read at run time from ../tests/kat/slhdsa/:
     slhdsa_keygen.txt  48 vectors (4 per parameter set): seeds -> pk, sk
     slhdsa_siggen.txt  60 vectors: pure / pre-hash / internal, deterministic and hedged. The
                        file stores the expected signature as length + SHA-256 digest; the
                        digest of the produced signature is compared and the signature is
                        also verified.
     slhdsa_sigver.txt  38 vectors: valid ones and every ACVP failure reason
   All vectors run by default: no parameter set needs more than about 2 minutes for its
   share, so the "first N vectors" rule of PORTING.md does not have to cut anything
   (N = all). One test method per parameter set, so the time per set is visible with -v.
2. Round trips for all 12 sets. The "s" sets (5 to 15 s per signature in pure Python) run a
   reduced round trip by default and the complete one with NC_FULL_KAT=1.
"""

import hashlib
import os
import unittest

from newciphers.common import NcError, set_randombytes_hook
from newciphers.slhdsa import PARAMETER_SETS, Prehash

KAT_DIR = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "slhdsa"))
FULL = os.environ.get("NC_FULL_KAT") == "1"

BY_NAME = {ps.name: ps for ps in PARAMETER_SETS.values()}
# n, signature bytes (include/nc_slhdsa.h)
SIZES = {
    "128s": (16, 7856), "128f": (16, 17088), "192s": (24, 16224),
    "192f": (24, 35664), "256s": (32, 29792), "256f": (32, 49856),
}
PREHASH = {
    "SHA2-224": Prehash.SHA2_224, "SHA2-256": Prehash.SHA2_256, "SHA2-384": Prehash.SHA2_384,
    "SHA2-512": Prehash.SHA2_512, "SHA2-512/224": Prehash.SHA2_512_224,
    "SHA2-512/256": Prehash.SHA2_512_256, "SHA3-224": Prehash.SHA3_224,
    "SHA3-256": Prehash.SHA3_256, "SHA3-384": Prehash.SHA3_384, "SHA3-512": Prehash.SHA3_512,
    "SHAKE-128": Prehash.SHAKE_128, "SHAKE-256": Prehash.SHAKE_256,
}
HEX_FIELDS = ("skseed", "skprf", "pkseed", "sk", "pk", "addrnd", "msg", "ctx", "sig", "sigsha256")
_CACHE = {}


def read_records(name):
    """Parse "key = value" records terminated by an "end" line (an empty value is allowed)."""
    if name in _CACHE:
        return _CACHE[name]
    records = []
    cur = {}
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            if line == "end":
                if not cur:
                    raise ValueError("empty record in %s" % name)
                records.append(cur)
                cur = {}
                continue
            key, sep, value = line.partition(" =")
            if not sep or key in cur:
                raise ValueError("malformed line in %s: %r" % (name, line[:40]))
            value = value.strip()
            cur[key] = bytes.fromhex(value) if key in HEX_FIELDS else value
    if cur:
        raise ValueError("unterminated record in %s" % name)
    _CACHE[name] = records
    return records


def flip(data, pos, mask=0x01):
    out = bytearray(data)
    out[pos] ^= mask
    return bytes(out)


class FixedRng:
    """Delivers the ACVP additionalRandomness; any other request size is an error."""

    def __init__(self, value):
        self.value = value
        self.calls = 0

    def __call__(self, n):
        if n != len(self.value):
            raise NcError("unexpected RNG request of %d bytes" % n)
        self.calls += 1
        return self.value


def failing_rng(n):
    raise NcError("rng failure")


class SlhDsaCase(unittest.TestCase):
    """Per parameter set tests; the concrete classes are generated below."""

    ps = None
    small = False

    def tearDown(self):
        set_randombytes_hook(None)

    def test_sizes(self):
        ps = self.ps
        n, sigbytes = SIZES[ps.name[-4:]]
        self.assertEqual((ps.N, ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.BYTES),
                         (n, 2 * n, 4 * n, sigbytes))

    # ---- ACVP ----

    def test_acvp_keygen(self):
        ps = self.ps
        done = 0
        for v in read_records("slhdsa_keygen.txt"):
            if v["ps"] != ps.name:
                continue
            pk, sk = ps.keypair_internal(v["skseed"], v["skprf"], v["pkseed"])
            self.assertEqual(pk, v["pk"], "keyGen tc %s" % v["tc"])
            self.assertEqual(sk, v["sk"], "keyGen tc %s" % v["tc"])
            done += 1
        self.assertEqual(done, 4)

    def test_acvp_siggen(self):
        ps = self.ps
        n = ps.N
        done = 0
        for v in read_records("slhdsa_siggen.txt"):
            if v["ps"] != ps.name:
                continue
            where = "sigGen tc %s (%s det=%s)" % (v["tc"], v["if"], v["det"])
            self.assertIn(v["det"], ("0", "1"), where)
            self.assertIn(v["if"], ("pure", "prehash", "internal"), where)
            det = v["det"] == "1"
            iface = v["if"]
            sk, msg = v["sk"], v["msg"]
            self.assertEqual(int(v["siglen"]), ps.BYTES, where)
            self.assertEqual(len(v["sigsha256"]), 32, where)
            if not det:
                self.assertEqual(len(v["addrnd"]), n, where)
                # hedged external signing draws opt_rand from randombytes()
                rng = FixedRng(v["addrnd"])
                set_randombytes_hook(rng)
            if iface == "pure":
                ctx = v["ctx"]
                sig = (ps.sign_ctx_deterministic(msg, ctx, sk) if det
                       else ps.sign_ctx(msg, ctx, sk))
            elif iface == "prehash":
                ctx = v["ctx"]
                ph = PREHASH[v["ph"]]
                sig = (ps.hash_sign_deterministic(msg, ctx, ph, sk) if det
                       else ps.hash_sign(msg, ctx, ph, sk))
            else:
                sig = ps.sign_internal(msg, sk, None if det else v["addrnd"])
            set_randombytes_hook(None)
            if not det and iface != "internal":
                self.assertEqual(rng.calls, 1, where)
            self.assertEqual(len(sig), ps.BYTES, where)
            self.assertEqual(hashlib.sha256(sig).digest(), v["sigsha256"], where)
            # the produced signature must verify with the public key at the end of sk
            pk = sk[2 * n:]
            if iface == "pure":
                ok = ps.verify_ctx(sig, msg, ctx, pk)
            elif iface == "prehash":
                ok = ps.hash_verify(sig, msg, ctx, ph, pk)
            else:
                ok = ps.verify_internal(sig, msg, pk)
            self.assertTrue(ok, where + ": own signature rejected")
            done += 1
        self.assertGreater(done, 0)

    def test_acvp_sigver(self):
        ps = self.ps
        done = 0
        for v in read_records("slhdsa_sigver.txt"):
            if v["ps"] != ps.name:
                continue
            where = "sigVer tc %s (%s)" % (v["tc"], v["if"])
            self.assertIn(v["pass"], ("0", "1"), where)
            self.assertIn(v["if"], ("pure", "prehash", "internal"), where)
            sig, msg, pk = v["sig"], v["msg"], v["pk"]
            if v["if"] == "pure":
                got = ps.verify_ctx(sig, msg, v["ctx"], pk)
            elif v["if"] == "prehash":
                got = ps.hash_verify(sig, msg, v["ctx"], PREHASH[v["ph"]], pk)
            else:
                got = ps.verify_internal(sig, msg, pk)
            self.assertIs(got, v["pass"] == "1", where)
            done += 1
        self.assertGreater(done, 0)

    # ---- round trip ----

    def test_roundtrip(self):
        ps = self.ps
        n = ps.N
        msg = bytes((11 * i + 5) & 0xFF for i in range(100))
        ctx = bytes((13 * i + 1) & 0xFF for i in range(255))

        # keypair() draws SK.seed || SK.prf || PK.seed in one request of 3n bytes
        seeds = bytes((3 * i + 7) & 0xFF for i in range(3 * n))
        rng = FixedRng(seeds)
        set_randombytes_hook(rng)
        pk, sk = ps.keypair()
        set_randombytes_hook(None)
        self.assertEqual(rng.calls, 1)
        self.assertEqual((pk, sk), ps.keypair_internal(seeds[:n], seeds[n:2 * n], seeds[2 * n:]))
        self.assertEqual(sk[:3 * n], seeds)
        self.assertEqual(pk, sk[2 * n:], "sk = SK.seed || SK.prf || PK.seed || PK.root")

        # pure, empty context (hedged)
        sig = ps.sign(msg, sk)
        self.assertEqual(len(sig), ps.BYTES)
        self.assertTrue(ps.verify(sig, msg, pk))
        self.assertTrue(ps.verify_ctx(sig, msg, b"", pk))
        self.assertFalse(ps.verify(sig, flip(msg, 3), pk))
        self.assertFalse(ps.verify(flip(sig, ps.BYTES // 2, 0x10), msg, pk))
        self.assertFalse(ps.verify(flip(sig, 0), msg, pk))                 # randomizer R
        self.assertFalse(ps.verify(flip(sig, n + 1), msg, pk))             # SIG_FORS
        self.assertFalse(ps.verify(flip(sig, ps.BYTES - 1), msg, pk))      # SIG_HT
        self.assertFalse(ps.verify(sig[:-1], msg, pk))
        self.assertFalse(ps.verify(sig + b"\x00", msg, pk))
        self.assertFalse(ps.verify(sig, msg, flip(pk, 2 * n - 1, 0x80)))   # PK.root
        self.assertFalse(ps.verify(sig, msg, flip(pk, 0)))                 # PK.seed
        self.assertFalse(ps.verify_internal(sig, msg, pk))                 # domain separation
        self.assertFalse(ps.verify_ctx(sig, msg, b"x", pk))

        if not self.small or FULL:
            # empty message
            sig = ps.sign(b"", sk)
            self.assertTrue(ps.verify(sig, b"", pk))
            # context strings
            sig = ps.sign_ctx(msg, ctx, sk)
            self.assertTrue(ps.verify_ctx(sig, msg, ctx, pk))
            self.assertFalse(ps.verify_ctx(sig, msg, ctx[:254], pk))
            self.assertFalse(ps.verify(sig, msg, pk))
            self.assertFalse(ps.verify_ctx(sig, msg, flip(ctx, 7, 2), pk))
            # deterministic: reproducible; hedged: differs
            sig = ps.sign_ctx_deterministic(msg, ctx[:10], sk)
            self.assertEqual(sig, ps.sign_ctx_deterministic(msg, ctx[:10], sk))
            self.assertTrue(ps.verify_ctx(sig, msg, ctx[:10], pk))
            sig2 = ps.sign_ctx(msg, ctx[:10], sk)
            self.assertNotEqual(sig, sig2)
            self.assertTrue(ps.verify_ctx(sig2, msg, ctx[:10], pk))
            # the deterministic variant is the internal one with opt_rand = PK.seed
            mprime = bytes([0, 10]) + ctx[:10] + msg
            self.assertEqual(sig, ps.sign_internal(mprime, sk, sk[2 * n:3 * n]))
            # pre-hash
            sig = ps.hash_sign(msg, ctx[:5], Prehash.SHA2_512, sk)
            self.assertTrue(ps.hash_verify(sig, msg, ctx[:5], Prehash.SHA2_512, pk))
            self.assertFalse(ps.hash_verify(sig, msg, ctx[:5], Prehash.SHA3_512, pk))
            self.assertFalse(ps.verify_ctx(sig, msg, ctx[:5], pk))
            sig = ps.hash_sign_deterministic(msg, b"", Prehash.SHAKE_128, sk)
            self.assertTrue(ps.hash_verify(sig, msg, b"", Prehash.SHAKE_128, pk))
            # internal interface with explicit randomness
            sig = ps.sign_internal(msg, sk, ctx[:n])
            self.assertTrue(ps.verify_internal(sig, msg, pk))
            self.assertFalse(ps.verify(sig, msg, pk))

    def test_argument_checks(self):
        ps = self.ps
        n = ps.N
        msg = b"message"
        pk, sk = bytes(2 * n), bytes(4 * n)   # lengths are checked before any hashing
        sig = bytes(ps.BYTES)
        with self.assertRaises(NcError):
            ps.sign_ctx(msg, bytes(256), sk)
        with self.assertRaises(NcError):
            ps.verify_ctx(sig, msg, bytes(256), pk)
        for bad_ph in (0, 99, "SHA1", None, True):
            with self.assertRaises(NcError):
                ps.hash_sign(msg, b"", bad_ph, sk)
            with self.assertRaises(NcError):
                ps.hash_verify(sig, msg, b"", bad_ph, pk)
        for bad in (sk[:-1], sk + b"\x00", pk):
            with self.assertRaises(NcError):
                ps.sign(msg, bad)
            with self.assertRaises(NcError):
                ps.sign_internal(msg, bad)
            with self.assertRaises(NcError):
                ps.hash_sign(msg, b"", Prehash.SHA2_256, bad)
        for bad in (pk[:-1], pk + b"\x00", sk):
            with self.assertRaises(NcError):
                ps.verify(sig, msg, bad)
            with self.assertRaises(NcError):
                ps.verify_internal(sig, msg, bad)
        with self.assertRaises(NcError):
            ps.sign_internal(msg, sk, bytes(n - 1))
        with self.assertRaises(NcError):
            ps.keypair_internal(bytes(n), bytes(n), bytes(n + 1))
        with self.assertRaises(NcError):
            ps.sign("text", sk)
        # a failing RNG is reported
        set_randombytes_hook(failing_rng)
        with self.assertRaises(NcError):
            ps.keypair()
        with self.assertRaises(NcError):
            ps.sign(msg, sk)
        with self.assertRaises(NcError):
            ps.hash_sign(msg, b"", Prehash.SHA2_256, sk)
        set_randombytes_hook(None)


def _make_cases():
    for key, ps in PARAMETER_SETS.items():
        name = "Test_" + key
        globals()[name] = type(name, (SlhDsaCase,), {"ps": ps, "small": key.endswith("s")})


_make_cases()
del SlhDsaCase   # the base class itself has no parameter set


class TestVectorFiles(unittest.TestCase):
    """The per-set tests above filter by parameter set; make sure nothing is left over."""

    def test_counts(self):
        expected = {"slhdsa_keygen.txt": 48, "slhdsa_siggen.txt": 60, "slhdsa_sigver.txt": 38}
        for name, count in expected.items():
            records = read_records(name)
            self.assertEqual(len(records), count, name)
            for v in records:
                self.assertIn(v["ps"], BY_NAME, name)
        valid = sum(1 for v in read_records("slhdsa_sigver.txt") if v["pass"] == "1")
        self.assertEqual(valid, 16)


if __name__ == "__main__":
    unittest.main()
