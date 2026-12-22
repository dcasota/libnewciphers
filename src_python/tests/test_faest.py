"""Tests of newciphers.faest (FAEST round 3, specification v3.0), all 12 parameter sets.

Run from src_python:   python -m unittest tests.test_faest

Known answers
-------------
``../tests/kat/faest/PQCsignKAT_faest_<ps>.rsp`` holds the first ``KAT_N`` (= 5) records of the
official round-3 known-answer files (FAEST_round3.zip from csrc.nist.gov).  The SHA-256 of each
stored file is compared with the reference digest in the C test ``../tests/test_faest.c``
(``KAT_N`` and the digests are read from there at run time, nothing is copied here).

For every record the test seeds the NIST AES-256 CTR_DRBG with the record's seed, generates
the key pair and the signature, and compares public key, secret key and signed message field
by field with the file.  The seeds and messages of the file are checked against the master
DRBG of the NIST KAT generator as well.

Pure Python is slow, so the default run uses the first 2 records of every parameter set;
``NC_FULL_KAT=1`` uses all records of the files.
"""

import hashlib
import os
import random
import re
import struct
import unittest

from newciphers import faest
from newciphers.common import NcError, NistCtrDrbg, aes, set_randombytes_hook
from newciphers.faest import _aes, _field, _gen_tables, _params

_HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(_HERE, "..", ".."))
KAT_DIR = os.path.join(REPO, "tests", "kat", "faest")
C_TEST = os.path.join(REPO, "tests", "test_faest.c")
C_HEADER = os.path.join(REPO, "include", "nc_faest.h")
UPSTREAM = os.path.join(REPO, "src", "faest", "upstream")

FULL_KAT = os.environ.get("NC_FULL_KAT") == "1"
DEFAULT_RSP_RECORDS = 2

NAMES = ("128s", "128f", "192s", "192f", "256s", "256f",
         "em_128s", "em_128f", "em_192s", "em_192f", "em_256s", "em_256f")


def read_c_test_digests():
    """Return (KAT_N, {parameter set: sha256 hex of the first KAT_N official records})."""
    with open(C_TEST, "r", encoding="utf-8") as f:
        text = f.read()
    kat_n = int(re.search(r"#define KAT_N (\d+)", text).group(1))
    digests = dict(re.findall(r'PS\((\w+), \w+, \d+, "([0-9a-f]{64})",\s*"[0-9a-f]{64}"\)', text))
    return kat_n, digests


def read_rsp(path):
    records = []
    with open(path, "r", encoding="ascii") as f:
        for line in f:
            m = re.match(r"^(\w+) = (.*)$", line.strip())
            if not m:
                continue
            if m.group(1) == "count":
                records.append({})
            if records:
                records[-1][m.group(1)] = m.group(2)
    return records


def kat_record(ps, seed, msg):
    """What the NIST KAT generator does for one record: returns (pk, sk, sm)."""
    drbg = NistCtrDrbg(seed)
    set_randombytes_hook(drbg.random_bytes)
    try:
        pk, sk = ps.keypair()
        sig = ps.sign(msg, sk)
    finally:
        set_randombytes_hook(None)
    return pk, sk, msg + sig  # crypto_sign layout: sm = m || sig


def master_inputs(n):
    """Seeds and messages of the first ``n`` records, as the NIST KAT generator draws them."""
    master = NistCtrDrbg(bytes(range(48)))
    inputs = []
    for i in range(n):
        seed = master.random_bytes(48)
        inputs.append((seed, master.random_bytes(33 * (i + 1))))
    return inputs


class TestFaestKat(unittest.TestCase):
    """Bit-exactness against the official round-3 known answers, field by field."""

    @classmethod
    def setUpClass(cls):
        cls.kat_n, cls.digests = read_c_test_digests()

    def _kat(self, name):
        ps = faest.PARAMETER_SETS["faest_" + name]
        self.assertIn(name, self.digests)
        rsp = os.path.join(KAT_DIR, "PQCsignKAT_faest_%s.rsp" % name)
        self.assertTrue(os.path.exists(rsp), "missing known-answer file " + rsp)
        with open(rsp, "rb") as f:
            raw = f.read()
        # the stored file is the first KAT_N records of the official file
        self.assertEqual(hashlib.sha256(raw).hexdigest(), self.digests[name],
                         "faest_%s: the stored KAT file was altered" % name)
        records = read_rsp(rsp)
        self.assertEqual(len(records), self.kat_n)
        self.assertEqual(raw.split(b"\n", 1)[0], b"# faest_" + name.encode("ascii"))
        for i, (rec, (seed, msg)) in enumerate(zip(records, master_inputs(self.kat_n))):
            self.assertEqual(rec["count"], str(i))
            self.assertEqual(rec["seed"], seed.hex().upper())
            self.assertEqual(rec["mlen"], str(len(msg)))
            self.assertEqual(rec["msg"], msg.hex().upper())
            self.assertEqual(int(rec["smlen"]), len(msg) + ps.BYTES)

        if not FULL_KAT:
            records = records[:DEFAULT_RSP_RECORDS]
        for rec in records:
            where = "faest_%s, count = %s" % (name, rec["count"])
            msg = bytes.fromhex(rec["msg"])
            pk, sk, sm = kat_record(ps, bytes.fromhex(rec["seed"]), msg)
            self.assertEqual(pk.hex().upper(), rec["pk"], where)
            self.assertEqual(sk.hex().upper(), rec["sk"], where)
            self.assertTrue(sm.hex().upper() == rec["sm"], where + ": the signature differs")
            self.assertTrue(ps.verify(sm[len(msg):], msg, pk), where)
            self.assertTrue(ps.validate_keypair(pk, sk), where)

    def test_all_parameter_sets_have_a_digest(self):
        self.assertEqual(sorted(self.digests), sorted(NAMES))
        self.assertEqual(sorted(faest.PARAMETER_SETS), sorted("faest_" + n for n in NAMES))


class TestFaestRoundTrip(unittest.TestCase):
    """Fresh keys from the system RNG: round trip and rejection of anything modified."""

    def _roundtrip(self, name, mlen):
        ps = faest.PARAMETER_SETS["faest_" + name]
        msg = os.urandom(mlen)
        pk, sk = ps.keypair()
        self.assertEqual(len(pk), ps.PUBLICKEYBYTES)
        self.assertEqual(len(sk), ps.SECRETKEYBYTES)
        self.assertNotEqual(sk[len(sk) - ps._p.lb] & 3, 3)  # the key-generation rejection rule
        sig = ps.sign(msg, sk)
        self.assertEqual(len(sig), ps.BYTES)
        self.assertTrue(ps.verify(sig, msg, pk))

        # modified message
        bad_msg = bytes([msg[0] ^ 1]) + msg[1:] if msg else b"\x00"
        self.assertFalse(ps.verify(sig, bad_msg, pk))
        # modified signature (same position as the C test)
        bad = bytearray(sig)
        bad[len(sig) // 2] ^= 0x10
        self.assertFalse(ps.verify(bytes(bad), msg, pk))
        # modified counter (last four bytes)
        bad = bytearray(sig)
        bad[-1] ^= 0x80
        self.assertFalse(ps.verify(bytes(bad), msg, pk))
        # a grinding bit of chall_3 set (rejected before any work)
        bad = bytearray(sig)
        bad[len(sig) - 4 - 16 - 1] |= 0x80
        self.assertFalse(ps.verify(bytes(bad), msg, pk))
        # wrong public key
        bad_pk = pk[:-1] + bytes([pk[-1] ^ 1])
        self.assertFalse(ps.verify(sig, msg, bad_pk))
        # wrong lengths
        self.assertFalse(ps.verify(sig[:-1], msg, pk))
        self.assertFalse(ps.verify(sig + b"\x00", msg, pk))
        self.assertFalse(ps.verify(b"", msg, pk))
        with self.assertRaises(NcError):
            ps.verify(sig, msg, pk[:-1])
        with self.assertRaises(NcError):
            ps.verify(sig, msg, pk + b"\x00")
        with self.assertRaises(NcError):
            ps.sign(msg, sk[:-1])
        with self.assertRaises(NcError):
            ps.sign(msg, sk + b"\x00")
        with self.assertRaises(NcError):
            ps.sign("not bytes", sk)


def _add_per_parameter_set_tests():
    for idx, name in enumerate(NAMES):
        def kat(self, name=name):
            self._kat(name)

        def roundtrip(self, name=name, mlen=(0, 21, 42, 300)[idx % 4]):
            self._roundtrip(name, mlen)

        setattr(TestFaestKat, "test_kat_" + name, kat)
        setattr(TestFaestRoundTrip, "test_roundtrip_" + name, roundtrip)


_add_per_parameter_set_tests()


class TestFaestApi(unittest.TestCase):
    def test_sizes_match_c_header(self):
        with open(C_HEADER, "r", encoding="utf-8") as f:
            text = f.read()
        found = {}
        for uc, kind, value in re.findall(r"#define NC_FAEST_(\w+?)_(PUBLICKEYBYTES|SECRETKEYBYTES|BYTES) (\d+)", text):
            found.setdefault(uc.lower(), {})[kind] = int(value)
        self.assertEqual(sorted(found), sorted(NAMES))
        for name, sizes in found.items():
            ps = faest.PARAMETER_SETS["faest_" + name]
            self.assertIs(getattr(faest, "faest_" + name), ps)
            self.assertEqual(ps.PUBLICKEYBYTES, sizes["PUBLICKEYBYTES"])
            self.assertEqual(ps.SECRETKEYBYTES, sizes["SECRETKEYBYTES"])
            self.assertEqual(ps.BYTES, sizes["BYTES"])

    def test_rng_failure_raises(self):
        def broken(n):
            raise NcError("no entropy")

        def short(n):
            return bytes(max(n - 1, 0))

        ps = faest.faest_128f
        pk, sk = ps.keypair()
        for hook in (broken, short):
            set_randombytes_hook(hook)
            try:
                with self.assertRaises(NcError):
                    ps.keypair()
                with self.assertRaises(NcError):
                    ps.sign(b"message", sk)
            finally:
                set_randombytes_hook(None)

    def test_validate_keypair(self):
        for ps in (faest.faest_128f, faest.faest_192f, faest.faest_em_128f, faest.faest_em_256f):
            p = ps._p
            pk, sk = ps.keypair()
            self.assertTrue(ps.validate_keypair(pk, sk))
            self.assertFalse(ps.validate_keypair(pk[:-1] + bytes([pk[-1] ^ 1]), sk))
            self.assertFalse(ps.validate_keypair(pk, sk[:-1] + bytes([sk[-1] ^ 0x40])))
            # both low bits of the first OWF key byte set: breaks the key-generation rule
            bad = bytearray(sk)
            bad[p.owf_in] |= 3
            self.assertFalse(ps.validate_keypair(pk, bytes(bad)))
            # ... and signing refuses it (as the C library does since faest-ref 3.1.0)
            with self.assertRaises(NcError):
                ps.sign(b"msg", bytes(bad))
            with self.assertRaises(NcError):
                ps.sign_with_randomness(b"msg", bytes(bad), b"\x07" * 16)
            self.assertFalse(ps.validate_keypair(pk[:-1], sk))
            self.assertFalse(ps.validate_keypair(pk, sk + b"\x00"))
            with self.assertRaises(NcError):
                ps.validate_keypair("pk", sk)

    def test_no_deep_recursion(self):
        """Signing and verifying work far below the default recursion limit of 1000."""
        import sys
        ps = faest.faest_em_128f
        pk, sk = ps.keypair()
        old = sys.getrecursionlimit()
        depth = len(__import__("inspect").stack())
        sys.setrecursionlimit(depth + 60)
        try:
            sig = ps.sign(b"abc", sk)
            self.assertTrue(ps.verify(sig, b"abc", pk))
        finally:
            sys.setrecursionlimit(old)

    def test_keygen_redraws_rejected_keys(self):
        # keys whose two lowest bits are both 1 are drawn again (FAEST key generation)
        for ps in (faest.faest_128f, faest.faest_192s, faest.faest_em_256f):
            p = ps._p
            good = bytes([0x01]) + bytes(range(1, p.lb))
            draws = [bytes([0x03]) * p.lb, bytes([0xFF]) + bytes(p.lb - 1), good, bytes(range(100, 100 + p.owf_in))]
            asked = []

            def hook(n, draws=draws, asked=asked):
                asked.append(n)
                return draws[len(asked) - 1]

            set_randombytes_hook(hook)
            try:
                pk, sk = ps.keypair()
            finally:
                set_randombytes_hook(None)
            self.assertEqual(asked, [p.lb, p.lb, p.lb, p.owf_in])
            self.assertEqual(sk, draws[3] + good)
            self.assertEqual(pk[:p.owf_in], draws[3])

    def test_sign_with_randomness_is_deterministic(self):
        ps = faest.faest_em_128f
        pk, sk = ps.keypair()
        rho = bytes(range(16))
        a = ps.sign_with_randomness(b"abc", sk, rho)
        self.assertEqual(a, ps.sign_with_randomness(b"abc", sk, rho))
        self.assertNotEqual(a, ps.sign_with_randomness(b"abc", sk, bytes(16)))
        self.assertTrue(ps.verify(a, b"abc", pk))
        # sign() draws exactly lambda/8 bytes of randomness and uses them as rho
        asked = []

        def hook(n):
            asked.append(n)
            return rho[:n]

        set_randombytes_hook(hook)
        try:
            self.assertEqual(ps.sign(b"abc", sk), a)
        finally:
            set_randombytes_hook(None)
        self.assertEqual(asked, [16])


class TestFaestBuildingBlocks(unittest.TestCase):
    def test_tables_match_upstream_headers(self):
        """The embedded tables are the ones of the C library (re-parsed from its headers)."""
        for ts in _gen_tables.TABLE_SETS:
            parsed = _gen_tables.parse_table_header(os.path.join(UPSTREAM, "tables_%s.h" % ts))
            mine = _params.load_tables(ts)
            for tname, rows in parsed.items():
                want = [sum(w << (64 * i) for i, w in enumerate(r)) for r in rows]
                self.assertEqual(mine[tname], want, "%s/%s" % (ts, tname))
        consts = _gen_tables.parse_field_constants(UPSTREAM)
        for lam, F in _field.PROOF_FIELDS.items():
            self.assertEqual(tuple(consts[lam][0]), F.alpha)
            self.assertEqual(tuple(consts[lam][1]), F.c)

    def test_parameters_match_upstream(self):
        with open(os.path.join(UPSTREAM, "parameters.h"), "r", encoding="ascii") as f:
            defs = dict(re.findall(r"#define FAEST_(\w+) (\d+)", f.read()))
        keys = (("lam", "LAMBDA"), ("tau", "TAU"), ("w_grind", "W_GRIND"), ("t_open", "T_OPEN"), ("ell", "ELL"),
                ("nst", "Nst"), ("ske", "Ske"), ("rounds", "R"), ("lke", "Lke"), ("lenc", "Lenc"),
                ("sig_size", "SIG_SIZE"), ("owf_in", "OWF_INPUT_SIZE"), ("owf_out", "OWF_OUTPUT_SIZE"),
                ("n_mult", "N_MULT"), ("pk_size", "PK_SIZE"), ("sk_size", "SK_SIZE"))
        for name, p in _params.PARAMS.items():
            for attr, cname in keys:
                self.assertEqual(getattr(p, attr), int(defs["%s_%s" % (name.upper(), cname)]), (name, cname))

    @staticmethod
    def _slow_mul(a, b, bits, taps):
        r = 0
        for i in range(b.bit_length()):
            if (b >> i) & 1:
                r ^= a << i
        for i in range(r.bit_length() - 1, bits - 1, -1):
            if (r >> i) & 1:
                r ^= (1 << i) ^ (1 << (i - bits))
                for t in taps:
                    r ^= 1 << (i - bits + t)
        return r

    def test_field_arithmetic(self):
        rnd = random.Random(1)
        for F in (_field.GF128, _field.GF192, _field.GF256):
            ones = F.mask
            cases = [(rnd.getrandbits(F.bits), rnd.getrandbits(F.bits)) for _ in range(40)]
            cases += [(ones, ones), (ones, 1), (0, ones), (ones, ones - 1), (1 << (F.bits - 1), 1 << (F.bits - 1))]
            for a, b in cases:
                want = self._slow_mul(a, b, F.bits, F.taps)
                self.assertEqual(F.mul(a, b), want)
                self.assertEqual(F.fixed(b)(a), want)
                self.assertEqual(F.sq(a), self._slow_mul(a, a, F.bits, F.taps))
                t = b & ((1 << 64) - 1)
                self.assertEqual(F.fixed(t, 64)(a), self._slow_mul(a, t, F.bits, F.taps))
            # alpha generates GF(2^8) inside the field: alpha^i are the stored constants,
            # alpha satisfies the AES polynomial x^8 + x^4 + x^3 + x + 1
            x = F.alpha[0]
            for i in range(1, 7):
                x = F.mul(x, F.alpha[0])
                self.assertEqual(x, F.alpha[i])
            a8 = F.mul(x, F.alpha[0])
            self.assertEqual(a8, F.alpha[3] ^ F.alpha[2] ^ F.alpha[0] ^ 1)
            xs = [rnd.getrandbits(F.bits) for _ in range(8)]
            want = xs[0]
            for i in range(1, 8):
                want ^= self._slow_mul(xs[i], F.alpha[i - 1], F.bits, F.taps)
            self.assertEqual(F.byte_combine(xs), want)
            # squaring on bit commitments agrees with squaring in the field
            sq = F.sq_bit(xs)
            lifted = [F.bc_bits[1 << i] for i in range(8)]
            want = 0
            for i in range(8):
                want ^= F.mul(xs[i], F.sq(lifted[i]))
            self.assertEqual(F.byte_combine(sq), want)
        for F, n in ((_field.GF384, 128), (_field.GF576, 192), (_field.GF768, 256)):
            for a, b in [(rnd.getrandbits(F.bits), rnd.getrandbits(n)) for _ in range(10)] + [(F.mask, (1 << n) - 1)]:
                self.assertEqual(F.mul_wide(a, b, n), self._slow_mul(a, b, F.bits, F.taps))

    def test_prg_matches_single_block_aes(self):
        rnd = random.Random(2)
        for kb in (16, 24, 32):
            n, nblocks = 700, 3  # more lanes than one batch
            keys = rnd.randbytes(n * kb)
            iv = b"\xfe\xff\xff\xff" + rnd.randbytes(8) + b"\xf0\xff\xff\xff"  # both counters wrap
            tweaks = [rnd.getrandbits(32) for _ in range(n)]
            out = _aes.prg_lanes(keys, kb, iv, tweaks, nblocks)
            iv0, iv1, iv2, iv3 = struct.unpack("<4I", iv)
            for i in range(n):
                c = aes.AES(keys[i * kb:(i + 1) * kb])
                want = b"".join(
                    c.encrypt_block(struct.pack("<4I", (iv0 + b) & 0xFFFFFFFF, iv1, iv2, (iv3 + tweaks[i]) & 0xFFFFFFFF))
                    for b in range(nblocks))
                self.assertEqual(out[i * 16 * nblocks:(i + 1) * 16 * nblocks], want)
            self.assertEqual(_aes.prg(keys[:kb], iv, tweaks[0], 21), out[:21])
            # the byte-oriented cipher agrees with AES for 128-bit blocks
            key, block = keys[:kb], rnd.randbytes(16)
            self.assertEqual(_aes.Rijndael(key, kb // 4, 4, kb // 4 + 6).encrypt(block),
                             aes.AES(key).encrypt_block(block))


if __name__ == "__main__":
    unittest.main()
