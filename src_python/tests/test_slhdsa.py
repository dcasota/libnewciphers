"""Tests of newciphers.slhdsa (SLH-DSA, FIPS 205); the counterpart of ../tests/test_slhdsa.c.

Run from src_python:   python -m unittest tests.test_slhdsa

1. NIST ACVP vectors, read at run time from ../tests/kat/slhdsa/:
     slhdsa_keygen.txt  48 vectors (4 per parameter set): seeds -> pk, sk
     slhdsa_siggen.txt  60 vectors: pure / pre-hash / internal, deterministic and hedged. The
                        file stores the expected signature as length + SHA-256 digest; the
                        digest of the produced signature is compared and the signature is
                        also verified.
     slhdsa_sigver.txt  38 vectors: valid ones and every ACVP failure reason
     slhdsa_siggen_ext.txt  57 more sigGen vectors: all 12 pre-hash functions (128f sets, run
                        by default), hedged / internal / pre-hash signing for the "s" sets
                        (31 vectors, 5 to 15 s each in pure Python: only with NC_FULL_KAT=1),
                        and pre-hash vectors strong enough for the 192f / 256f sets
     slhdsa_sigver_ext.txt  7 more sigVer vectors (pre-hash SHA2-224, SHA3-224, SHA3-384)
   A pre-hash vector whose pre-hash function is weaker than its parameter set (fewer than 8n
   bits of collision strength, FIPS 205 section 10.2) is an expected refusal: hash_sign and
   hash_verify must raise NcError; the number of refusals per set and file is asserted.
   All vectors of the first three files and of slhdsa_sigver_ext.txt run by default, so every
   parameter set has bit-exact keyGen, sigGen and sigVer checks in the default run. One test
   method per parameter set, so the time per set is visible with -v.
2. Round trips for all 12 sets. The "s" sets (5 to 15 s per signature in pure Python) run a
   reduced round trip by default and the complete one with NC_FULL_KAT=1.
2b. The pre-hash strength policy for every set and every pre-hash function.
3. SHA-512/224 and SHA-512/256 (pre-hash functions): the pure-Python fallback against
   FIPS 180-4 values and against hashlib, and HashSLH-DSA with hashlib's versions disabled.
"""

import hashlib
import os
import unittest

from newciphers.common import NcError, set_randombytes_hook
from newciphers.slhdsa import PARAMETER_SETS, Prehash, sha512t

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
# digest length in bytes (SHAKE128 / SHAKE256 with the 256 / 512 output bits of FIPS 205 Alg. 23),
# last OID byte, PH
PH_INFO = {
    Prehash.SHA2_224: (28, 0x04, lambda m: hashlib.sha224(m).digest()),
    Prehash.SHA2_256: (32, 0x01, lambda m: hashlib.sha256(m).digest()),
    Prehash.SHA2_384: (48, 0x02, lambda m: hashlib.sha384(m).digest()),
    Prehash.SHA2_512: (64, 0x03, lambda m: hashlib.sha512(m).digest()),
    Prehash.SHA2_512_224: (28, 0x05, sha512t.sha512_224),
    Prehash.SHA2_512_256: (32, 0x06, sha512t.sha512_256),
    Prehash.SHA3_224: (28, 0x07, lambda m: hashlib.sha3_224(m).digest()),
    Prehash.SHA3_256: (32, 0x08, lambda m: hashlib.sha3_256(m).digest()),
    Prehash.SHA3_384: (48, 0x09, lambda m: hashlib.sha3_384(m).digest()),
    Prehash.SHA3_512: (64, 0x0A, lambda m: hashlib.sha3_512(m).digest()),
    Prehash.SHAKE_128: (32, 0x0B, lambda m: hashlib.shake_128(m).digest(32)),
    Prehash.SHAKE_256: (64, 0x0C, lambda m: hashlib.shake_256(m).digest(64)),
}


def ph_allowed(ph, n):
    """The test's own statement of the rule: digest at least 2n bytes (FIPS 205 section 10.2,
    footnote 18). The library states it as collision strength >= 8n bits; for these 12 functions
    the two are the same."""
    return PH_INFO[ph][0] >= 2 * n


class CountingRng:
    """randombytes hook that counts the requests and fails them."""

    def __init__(self):
        self.calls = 0

    def __call__(self, n):
        self.calls += 1
        raise NcError("RNG not expected here")


ACVP_NAME = {ph: name for name, ph in PREHASH.items()}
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
        # (vectors, of them refused: pre-hash weaker than the set)
        expected = {"192f": (8, 1), "256f": (8, 1)}.get(self.ps.name[-4:])
        got = self._siggen("slhdsa_siggen.txt")
        self.assertGreater(got[0], 0)
        if expected is not None:
            self.assertEqual(got, expected)
        else:
            self.assertEqual(got[1], 0)

    def test_acvp_siggen_ext(self):
        if self.small and not FULL:
            self.skipTest("additional 's'-set sigGen vectors run with NC_FULL_KAT=1")
        expected = {
            "SLH-DSA-SHA2-128f": (11, 3), "SLH-DSA-SHAKE-128f": (11, 3),
            "SLH-DSA-SHA2-192f": (1, 0), "SLH-DSA-SHAKE-192f": (1, 0),
            "SLH-DSA-SHA2-256f": (1, 0), "SLH-DSA-SHAKE-256f": (1, 0),
            "SLH-DSA-SHA2-128s": (2, 0), "SLH-DSA-SHAKE-128s": (3, 1),
            "SLH-DSA-SHA2-192s": (7, 2), "SLH-DSA-SHAKE-192s": (6, 1),
            "SLH-DSA-SHA2-256s": (6, 1), "SLH-DSA-SHAKE-256s": (7, 2),
        }[self.ps.name]
        self.assertEqual(self._siggen("slhdsa_siggen_ext.txt"), expected)

    def _siggen(self, fname):
        """Returns (vectors run, of them refused because the pre-hash is too weak)."""
        ps = self.ps
        n = ps.N
        done = refused = 0
        for v in read_records(fname):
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
            if iface == "prehash" and not ph_allowed(PREHASH[v["ph"]], n):
                # pre-hash weaker than the set: refused before any randomness is drawn
                rng = CountingRng()
                set_randombytes_hook(rng)
                try:
                    with self.assertRaises(NcError, msg=where):
                        if det:
                            ps.hash_sign_deterministic(msg, v["ctx"], PREHASH[v["ph"]], sk)
                        else:
                            ps.hash_sign(msg, v["ctx"], PREHASH[v["ph"]], sk)
                finally:
                    set_randombytes_hook(None)
                self.assertEqual(rng.calls, 0, where)
                done += 1
                refused += 1
                continue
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
        return done, refused

    def test_acvp_sigver(self):
        # SHAKE-128s: one valid HashSLH-DSA vector with SHA2-512/224 is refused
        got = self._sigver("slhdsa_sigver.txt")
        self.assertGreater(got[0], 0)
        self.assertEqual(got[1], 1 if self.ps.name == "SLH-DSA-SHAKE-128s" else 0)

    def test_acvp_sigver_ext(self):
        expected = {"SLH-DSA-SHA2-128s": (3, 2), "SLH-DSA-SHAKE-128s": (4, 3)}.get(self.ps.name, (0, 0))
        self.assertEqual(self._sigver("slhdsa_sigver_ext.txt"), expected)

    def _sigver(self, fname):
        """Returns (vectors run, of them refused because the pre-hash is too weak)."""
        ps = self.ps
        done = refused = 0
        for v in read_records(fname):
            if v["ps"] != ps.name:
                continue
            where = "sigVer tc %s (%s)" % (v["tc"], v["if"])
            self.assertIn(v["pass"], ("0", "1"), where)
            self.assertIn(v["if"], ("pure", "prehash", "internal"), where)
            sig, msg, pk = v["sig"], v["msg"], v["pk"]
            if v["if"] == "prehash" and not ph_allowed(PREHASH[v["ph"]], ps.N):
                # refused whatever the expected result: NcError, as for an unknown pre-hash
                with self.assertRaises(NcError, msg=where):
                    ps.hash_verify(sig, msg, v["ctx"], PREHASH[v["ph"]], pk)
                done += 1
                refused += 1
                continue
            if v["if"] == "pure":
                got = ps.verify_ctx(sig, msg, v["ctx"], pk)
            elif v["if"] == "prehash":
                got = ps.hash_verify(sig, msg, v["ctx"], PREHASH[v["ph"]], pk)
            else:
                got = ps.verify_internal(sig, msg, pk)
            self.assertIs(got, v["pass"] == "1", where)
            done += 1
        return done, refused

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
            sig = ps.hash_sign_deterministic(msg, b"", Prehash.SHAKE_256, sk)
            self.assertTrue(ps.hash_verify(sig, msg, b"", Prehash.SHAKE_256, pk))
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
            ps.hash_sign(msg, b"", Prehash.SHA2_512, sk)
        set_randombytes_hook(None)

    # ---- pre-hash strength policy ----

    def test_prehash_policy(self):
        """Every pre-hash function on this set. Refused (digest shorter than 2n bytes):
        hash_sign and hash_sign_deterministic raise NcError without asking the RNG, hash_verify
        raises NcError - on the "f" sets for a signature that FIPS 205 Alg. 25 without the policy
        accepts (sign_internal over M' = 1 || |ctx| || ctx || OID || PH(m), built here). Accepted
        ("f" sets): hash_sign_deterministic, hash_verify, and verify_internal over the M' built
        here. On the "s" sets the accepted combinations are left to the ACVP sigGen vectors (the
        rule depends on n only), and a dummy key does: a refusal comes before any use of it."""
        ps = self.ps
        n = ps.N
        msg = bytes((7 * i + 3) & 0xFF for i in range(50))
        ctx = bytes(0xC0 + i for i in range(7))
        if self.small:
            pk, sk = bytes([0x5C]) * (2 * n), bytes([0x5C]) * (4 * n)
        else:
            seeds = bytes((11 * i + 5) & 0xFF for i in range(96))
            pk, sk = ps.keypair_internal(seeds[:n], seeds[32:32 + n], seeds[64:64 + n])
        accepted = refused = 0
        for ph, (_, oid_last, fn) in PH_INFO.items():
            where = "%s %s" % (ps.name, ph.name)
            mprime = (bytes([1, len(ctx)]) + ctx + bytes.fromhex("06096086480165030402")
                      + bytes([oid_last]) + fn(msg))
            if ph_allowed(ph, n):
                if self.small:
                    continue
                sig = ps.hash_sign_deterministic(msg, ctx, ph, sk)
                self.assertTrue(ps.hash_verify(sig, msg, ctx, ph, pk), where)
                self.assertTrue(ps.verify_internal(sig, mprime, pk), where + ": M'")
                accepted += 1
                continue
            rng = CountingRng()
            set_randombytes_hook(rng)
            try:
                with self.assertRaises(NcError, msg=where):
                    ps.hash_sign(msg, ctx, ph, sk)
                with self.assertRaises(NcError, msg=where):
                    ps.hash_sign_deterministic(msg, ctx, ph, sk)
            finally:
                set_randombytes_hook(None)
            self.assertEqual(rng.calls, 0, where)
            if self.small:
                sig = bytes([0x5A]) * ps.BYTES
            else:
                sig = ps.sign_internal(mprime, sk)
                self.assertTrue(ps.verify_internal(sig, mprime, pk), where + ": M'")
            with self.assertRaises(NcError, msg=where):
                ps.hash_verify(sig, msg, ctx, ph, pk)
            with self.assertRaises(NcError, msg=where):   # by its ACVP name as well
                ps.hash_verify(sig, msg, ctx, ACVP_NAME[ph], pk)
            refused += 1
        want = {16: (9, 3), 24: (5, 7), 32: (3, 9)}[n]
        self.assertEqual((accepted, refused), (0, want[1]) if self.small else want)


def _make_cases():
    for key, ps in PARAMETER_SETS.items():
        name = "Test_" + key
        globals()[name] = type(name, (SlhDsaCase,), {"ps": ps, "small": key.endswith("s")})


_make_cases()
del SlhDsaCase   # the base class itself has no parameter set


class TestVectorFiles(unittest.TestCase):
    """The per-set tests above filter by parameter set; make sure nothing is left over."""

    def test_counts(self):
        expected = {"slhdsa_keygen.txt": 48, "slhdsa_siggen.txt": 60, "slhdsa_sigver.txt": 38,
                    "slhdsa_siggen_ext.txt": 57, "slhdsa_sigver_ext.txt": 7}
        for name, count in expected.items():
            records = read_records(name)
            self.assertEqual(len(records), count, name)
            for v in records:
                self.assertIn(v["ps"], BY_NAME, name)
        valid = sum(1 for v in read_records("slhdsa_sigver.txt") if v["pass"] == "1")
        self.assertEqual(valid, 16)

    def test_default_run_covers_every_prehash_function(self):
        # sigGen vectors of the "f" sets run without NC_FULL_KAT: every pre-hash function that
        # is accepted on some set is signed, the three 224-bit ones (refused on every set) occur
        # as refusals
        signed, refused = set(), set()
        for name in ("slhdsa_siggen.txt", "slhdsa_siggen_ext.txt"):
            for v in read_records(name):
                if v["if"] == "prehash" and v["ps"].endswith("f"):
                    n = SIZES[v["ps"][-4:]][0]
                    (signed if ph_allowed(PREHASH[v["ph"]], n) else refused).add(v["ph"])
        usable = {k for k, ph in PREHASH.items() if ph_allowed(ph, 16)}
        self.assertEqual(len(usable), 9)
        self.assertEqual(signed, usable)
        self.assertEqual(signed | refused, set(PREHASH))


class TestSha512t(unittest.TestCase):
    """SHA-512/224 and SHA-512/256 must not depend on the OpenSSL build behind hashlib."""

    # FIPS 180-4 example values (NIST CSRC "SHA512_224.pdf" / "SHA512_256.pdf")
    ABC = b"abc"
    LONG = (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
            b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")
    KNOWN = {
        (224, ABC): "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
        (224, LONG): "23fec5bb94d60b23308192640b0c453335d664734fe40e7268674af9",
        (256, ABC): "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
        (256, LONG): "3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a",
    }

    def test_known_answers(self):
        for (t, msg), want in self.KNOWN.items():
            self.assertEqual(sha512t.sha512_t_pure(msg, t).hex(), want, t)
        self.assertEqual(sha512t.sha512_224(self.ABC).hex(), self.KNOWN[(224, self.ABC)])
        self.assertEqual(sha512t.sha512_256(self.ABC).hex(), self.KNOWN[(256, self.ABC)])
        with self.assertRaises(ValueError):
            sha512t.sha512_t_pure(b"", 384)

    def test_block_boundaries(self):
        # every padding case around the 128-byte block size; the SHA-512 core is checked
        # against hashlib.sha512 (always present), SHA-512/t against hashlib when it has them
        for length in list(range(0, 260)) + [1000, 4097]:
            msg = bytes((7 * i + length) & 0xFF for i in range(length))
            self.assertEqual(sha512t._sha512_iv(sha512t._IV512, msg), hashlib.sha512(msg).digest())
            if sha512t.HAVE_HASHLIB_SHA512_224:
                self.assertEqual(sha512t.sha512_t_pure(msg, 224),
                                 hashlib.new("sha512_224", msg).digest(), length)
            if sha512t.HAVE_HASHLIB_SHA512_256:
                self.assertEqual(sha512t.sha512_t_pure(msg, 256),
                                 hashlib.new("sha512_256", msg).digest(), length)

    def test_prehash_without_hashlib_support(self):
        # Simulate a Python whose hashlib lacks SHA-512/224 and SHA-512/256: the ACVP
        # HashSLH-DSA vectors with these pre-hash functions must still be reproduced.
        saved = (sha512t.HAVE_HASHLIB_SHA512_224, sha512t.HAVE_HASHLIB_SHA512_256)
        sha512t.HAVE_HASHLIB_SHA512_224 = sha512t.HAVE_HASHLIB_SHA512_256 = False
        try:
            # (SHA2-512/224 is refused as a pre-hash on every set - 112 bits of collision
            # strength - so only its known answers above remain; SHA2-512/256 only on 128 sets.)
            done = set()
            for name in ("slhdsa_siggen.txt", "slhdsa_siggen_ext.txt"):
                for v in read_records(name):
                    if (v["if"] != "prehash" or v["ph"] not in ("SHA2-512/224", "SHA2-512/256")
                            or not v["ps"].endswith("f")
                            or not ph_allowed(PREHASH[v["ph"]], SIZES[v["ps"][-4:]][0])):
                        continue
                    ps = BY_NAME[v["ps"]]
                    ph = PREHASH[v["ph"]]
                    if v["det"] == "1":
                        sig = ps.hash_sign_deterministic(v["msg"], v["ctx"], ph, v["sk"])
                    else:
                        set_randombytes_hook(FixedRng(v["addrnd"]))
                        sig = ps.hash_sign(v["msg"], v["ctx"], ph, v["sk"])
                        set_randombytes_hook(None)
                    self.assertEqual(hashlib.sha256(sig).digest(), v["sigsha256"], v["tc"])
                    self.assertTrue(ps.hash_verify(sig, v["msg"], v["ctx"], ph, v["sk"][2 * ps.N:]))
                    done.add(v["ph"])
            self.assertEqual(done, {"SHA2-512/256"})
        finally:
            set_randombytes_hook(None)
            sha512t.HAVE_HASHLIB_SHA512_224, sha512t.HAVE_HASHLIB_SHA512_256 = saved


if __name__ == "__main__":
    unittest.main()
