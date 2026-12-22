"""Tests of newciphers.mlkem (ML-KEM, FIPS 203); the counterpart of ../tests/test_mlkem.c.

Run from src_python:   python -m unittest tests.test_mlkem

1. NIST ACVP vectors, read at run time from ../tests/kat/mlkem/acvp_mlkem.txt (all 240):
     keygen   KeyGen_internal(d, z) -> ek, dk
     encaps   Encaps_internal(ek, m) -> c, K
     decaps   Decaps(dk, c) -> K, including implicit rejection for modified ciphertexts
     dkcheck  FIPS 203 7.3 hash check (decaps must reject an invalid dk)
     ekcheck  FIPS 203 7.2 modulus check (encaps must reject an invalid ek)
2. Project Wycheproof, read at run time from ../tests/kat/mlkem/wycheproof_*.txt (12 files,
   1725 tests, see ../tests/kat/mlkem/README.md): key generation from the seed, encapsulation
   with a given m, decapsulation, and the invalid cases (encapsulation keys that fail the
   modulus check, decapsulation keys that fail the hash check, keys, seeds and ciphertexts of
   a wrong length, modified ciphertexts). Every test of every file is run: the number of
   tests run must equal numberOfTests of the file.
3. Random round trips, tampered ciphertext / keys, wrong lengths, RNG hook behaviour.

The whole file runs in a few seconds, so no vector is left out (NC_FULL_KAT changes nothing).
"""

import os
import re
import unittest

from newciphers.common import NcError, set_randombytes_hook
from newciphers.mlkem import mlkem_512, mlkem_768, mlkem_1024

KAT_DIR = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "mlkem"))
KAT_FILE = os.path.join(KAT_DIR, "acvp_mlkem.txt")

SETS = {"512": mlkem_512, "768": mlkem_768, "1024": mlkem_1024}
SIZES = {"512": (800, 1632, 768), "768": (1184, 2400, 1088), "1024": (1568, 3168, 1568)}
CATEGORIES = ("keygen", "encaps", "decaps_valid", "decaps_modified", "dkcheck", "ekcheck")

H = bytes.fromhex


def flip(data, pos, mask):
    out = bytearray(data)
    out[pos] ^= mask
    return bytes(out)


class TestSizes(unittest.TestCase):
    def test_sizes(self):
        for tag, ps in SETS.items():
            pk, sk, ct = SIZES[tag]
            self.assertEqual(
                (ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.CIPHERTEXTBYTES, ps.BYTES),
                (pk, sk, ct, 32))


class TestAcvp(unittest.TestCase):
    def test_acvp_vectors(self):
        counts = {tag: dict.fromkeys(CATEGORIES, 0) for tag in SETS}
        total = 0
        with open(KAT_FILE, "r", encoding="ascii") as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                tok = line.split(" ")
                kind, tag, tc = tok[0], tok[1], tok[2]
                self.assertIn(tag, SETS, "line %d" % lineno)
                ps = SETS[tag]
                where = "%s %s tc %s" % (ps.name, kind, tc)
                if kind == "keygen":
                    self.assertEqual(len(tok), 7, where)
                    d, z, ek, dk = (H(t) for t in tok[3:])
                    pk, sk = ps.keypair_derand(d + z)
                    self.assertEqual(pk, ek, where + ": ek mismatch")
                    self.assertEqual(sk, dk, where + ": dk mismatch")
                    counts[tag]["keygen"] += 1
                elif kind == "encaps":
                    self.assertEqual(len(tok), 7, where)
                    ek, m, c, k = (H(t) for t in tok[3:])
                    ct, ss = ps.encaps_derand(ek, m)
                    self.assertEqual(ct, c, where + ": c mismatch")
                    self.assertEqual(ss, k, where + ": K mismatch")
                    counts[tag]["encaps"] += 1
                elif kind == "decaps":
                    self.assertEqual(len(tok), 7, where)
                    self.assertIn(tok[3], ("0", "1"), where)
                    dk, c, k = (H(t) for t in tok[4:])
                    # valid and modified ciphertexts both succeed; a modified one yields
                    # the implicit-rejection key given in the vector
                    self.assertEqual(ps.decaps(c, dk), k, where + ": K mismatch")
                    counts[tag]["decaps_valid" if tok[3] == "1" else "decaps_modified"] += 1
                elif kind == "dkcheck":
                    self.assertEqual(len(tok), 5, where)
                    self.assertIn(tok[3], ("0", "1"), where)
                    dk = H(tok[4])
                    ct = b"\x5a" * ps.CIPHERTEXTBYTES
                    if tok[3] == "1":
                        self.assertTrue(ps.check_sk(dk), where)
                        self.assertEqual(len(ps.decaps(ct, dk)), 32, where)
                    else:
                        self.assertFalse(ps.check_sk(dk), where)
                        with self.assertRaises(NcError, msg=where):
                            ps.decaps(ct, dk)
                    counts[tag]["dkcheck"] += 1
                elif kind == "ekcheck":
                    self.assertEqual(len(tok), 5, where)
                    self.assertIn(tok[3], ("0", "1"), where)
                    ek = H(tok[4])
                    m = b"\x33" * 32
                    if tok[3] == "1":
                        self.assertTrue(ps.check_pk(ek), where)
                        ct, ss = ps.encaps_derand(ek, m)
                        self.assertEqual((len(ct), len(ss)), (ps.CIPHERTEXTBYTES, 32), where)
                    else:
                        self.assertFalse(ps.check_pk(ek), where)
                        with self.assertRaises(NcError, msg=where):
                            ps.encaps_derand(ek, m)
                    counts[tag]["ekcheck"] += 1
                else:
                    self.fail("line %d: unknown record %r" % (lineno, kind))
                total += 1
        for tag in SETS:
            for cat in CATEGORIES:
                self.assertGreater(counts[tag][cat], 0, "%s: no %s vectors" % (tag, cat))
        self.assertEqual(total, 240, "expected 240 ACVP vectors")


# ---------------------------------------------------------------------------------------------
# Project Wycheproof (tests/kat/mlkem/wycheproof_*.txt)
# ---------------------------------------------------------------------------------------------

WYCHEPROOF_SETS = {"ML-KEM-512": mlkem_512, "ML-KEM-768": mlkem_768, "ML-KEM-1024": mlkem_1024}
# file name part -> number of tests in the file, for ML-KEM-512 / 768 / 1024
WYCHEPROOF_FILES = {
    "keygen_seed": (100, 100, 100),
    "encaps": (261, 265, 269),
    "": (200, 201, 202),
    "semi_expanded_decaps": (9, 9, 9),
}
# every flag that occurs in the twelve files; a flag that is not listed here stops the test
WYCHEPROOF_FLAGS = ("ModulusOverflow", "Strcmp", "MalleableCiphertext", "IncorrectCiphertextLength",
                    "IncorrectDecapsulationKeyLength", "InvalidDecapsulationKey")
WYCHEPROOF_TEST_HEX = ("seed", "ek", "dk", "m", "c", "K")
WYCHEPROOF_COMMON = {"tcId", "comment", "flags", "result"}


def read_wycheproof(path, group_hex, test_hex):
    """Record file written by tools/wycheproof/convert_mlkem_mldsa.py ->
    (file header, [(group, [test, ...]), ...]). Hex fields are decoded; a key that has no
    line is absent from the dict (an empty value is b""). Anything unexpected is an error."""
    head, groups = {}, []
    group = test = None
    with open(path, "r", encoding="utf-8", newline="\n") as f:
        for lineno, line in enumerate(f, 1):
            line = line.rstrip("\n")
            where = "%s line %d" % (os.path.basename(path), lineno)
            if line == "" or line.startswith("#"):
                continue
            if line == "end":
                if test is None:
                    raise ValueError(where + ": 'end' outside a test")
                group[1].append(test)
                test = None
                continue
            key, sep, value = line.partition(" = ")
            if not sep:
                raise ValueError(where + ": not a 'key = value' line")
            if key == "group":
                if test is not None or int(value) != len(groups) + 1:
                    raise ValueError(where + ": unexpected group line")
                group = ({}, [])
                groups.append(group)
            elif key == "tcId":
                if group is None or test is not None:
                    raise ValueError(where + ": unexpected tcId line")
                test = {"tcId": int(value)}
            elif test is not None:
                if key in test:
                    raise ValueError(where + ": repeated key")
                if key == "flags":
                    test[key] = tuple(value.split(",")) if value else ()
                elif key in ("comment", "result"):
                    test[key] = value
                elif key in test_hex:
                    test[key] = bytes.fromhex(value)
                else:
                    raise ValueError(where + ": unknown test key %r" % key)
            elif group is not None:
                if key in group[0]:
                    raise ValueError(where + ": repeated key")
                if key in group_hex:
                    group[0][key] = bytes.fromhex(value)
                elif key == "tests":
                    group[0][key] = int(value)
                elif key in ("type", "source", "parameterSet"):
                    group[0][key] = value
                else:
                    raise ValueError(where + ": unknown group key %r" % key)
            elif key == "note":
                head.setdefault("notes", []).append(value)
            elif key in ("numberOfTests", "groups"):
                head[key] = int(value)
            elif key in ("algorithm", "schema"):
                head[key] = value
            else:
                raise ValueError(where + ": unknown file key %r" % key)
    if test is not None:
        raise ValueError("%s: the last test has no 'end'" % path)
    if head.get("groups") != len(groups):
        raise ValueError("%s: 'groups' does not match the number of groups" % path)
    for g, tests in groups:
        if g.get("tests") != len(tests) or not tests:
            raise ValueError("%s: 'tests' of a group does not match its tests" % path)
    return head, groups


# The C error codes of include/nc_mlkem.h; the native backend puts them into NcError.code.
NC_MLKEM_ERR_INVALID_PK = -4
NC_MLKEM_ERR_INVALID_SK = -5
_LENGTH_ERROR = re.compile(r"must be \d+ bytes, got \d+")


class TestWycheproof(unittest.TestCase):
    """Every test of the twelve Wycheproof files. Nothing is excluded in Python: keys, seeds
    and ciphertexts of a wrong length are passed to the functions, which must raise NcError
    for exactly the reason the test names (as the C and Rust tests compare the error code)."""

    def _raises(self, reason, where, fn, *args):
        """fn(*args) must raise NcError for `reason`: "length" (a wrong input length, refused
        before any computation in both backends), "pk" (FIPS 203 7.2 modulus check) or "sk"
        (FIPS 203 7.3 hash check). The native backend reports the C code in NcError.code, the
        pure-Python one only a message; any other failure, also a crash, fails the test."""
        with self.assertRaises(NcError, msg=where) as cm:
            fn(*args)
        err = cm.exception
        code = getattr(err, "code", None)
        text = str(err)
        if reason == "length":
            ok = code is None and _LENGTH_ERROR.search(text) is not None
        elif reason == "pk":
            ok = (code == NC_MLKEM_ERR_INVALID_PK if code is not None
                  else "invalid public key (modulus check failed)" in text)
        elif reason == "sk":
            ok = (code == NC_MLKEM_ERR_INVALID_SK if code is not None
                  else "invalid secret key (hash check failed)" in text)
        else:
            raise AssertionError("unknown reason %r" % reason)
        self.assertTrue(ok, "%s: refused for another reason than %s: %r (code %r)"
                        % (where, reason, text, code))

    def _file(self, part, tag, kind, run):
        index = ("512", "768", "1024").index(tag)
        name = "wycheproof_mlkem_%s_%stest.txt" % (tag, part + "_" if part else "")
        head, groups = read_wycheproof(os.path.join(KAT_DIR, name), (), WYCHEPROOF_TEST_HEX)
        self.assertEqual(head["algorithm"], "ML-KEM", name)
        self.assertEqual(head["numberOfTests"], WYCHEPROOF_FILES[part][index], name)
        executed = 0
        seen = set()
        counts = {}
        for g, tests in groups:
            self.assertEqual(g["type"], kind, name)
            self.assertEqual(g["parameterSet"], "ML-KEM-" + tag, name)
            ps = WYCHEPROOF_SETS[g["parameterSet"]]
            for t in tests:
                where = "%s tcId %d" % (name, t["tcId"])
                self.assertNotIn(t["tcId"], seen, where)
                seen.add(t["tcId"])
                self.assertIn(t["result"], ("valid", "invalid"), where)
                for flag in t["flags"]:
                    self.assertIn(flag, WYCHEPROOF_FLAGS, where + ": unknown flag")
                what = run(ps, t, where)
                counts[what] = counts.get(what, 0) + 1
                executed += 1
        # every test of the file was run: none is skipped or excluded
        self.assertEqual(executed, head["numberOfTests"], name)
        return counts

    # --- mlkem_*_keygen_seed_test: ML-KEM.KeyGen_internal(d, z) ---
    def _keygen(self, ps, t, where):
        self.assertEqual(t["result"], "valid", where)
        self.assertEqual(set(t) - WYCHEPROOF_COMMON, {"seed", "ek", "dk"}, where)
        pk, sk = ps.keypair_derand(t["seed"])
        self.assertEqual(pk, t["ek"], where + ": ek mismatch")
        self.assertEqual(sk, t["dk"], where + ": dk mismatch")
        self.assertTrue(ps.check_pk(pk) and ps.check_sk(sk), where)
        return "valid"

    # --- mlkem_*_encaps_test: ML-KEM.Encaps_internal(ek, m) and the checks on ek ---
    def _encaps(self, ps, t, where):
        self.assertEqual(set(t) - WYCHEPROOF_COMMON, {"ek", "m", "c", "K"}, where)
        self.assertEqual(len(t["m"]), 32, where)
        if t["result"] == "valid":
            self.assertTrue(ps.check_pk(t["ek"]), where)
            ct, ss = ps.encaps_derand(t["ek"], t["m"])
            self.assertEqual(ct, t["c"], where + ": c mismatch")
            self.assertEqual(ss, t["K"], where + ": K mismatch")
            return "valid"
        self.assertEqual((t["c"], t["K"]), (b"", b""), where)
        if len(t["ek"]) != ps.PUBLICKEYBYTES:
            # encapsulation key of a wrong length: the FIPS 203 7.2 type check
            self._raises("length", where, ps.check_pk, t["ek"])
            self._raises("length", where, ps.encaps_derand, t["ek"], t["m"])
            self._raises("length", where, ps.encaps, t["ek"])
            return "invalid: ek length"
        # a coefficient is not reduced: the FIPS 203 7.2 modulus check
        self.assertFalse(ps.check_pk(t["ek"]), where)
        self._raises("pk", where, ps.encaps_derand, t["ek"], t["m"])
        self._raises("pk", where, ps.encaps, t["ek"])
        return "invalid: ek modulus check"

    # --- mlkem_*_test: key generation from the seed, then ML-KEM.Decaps ---
    def _decaps(self, ps, t, where):
        self.assertLessEqual({"seed", "c", "K"}, set(t), where)
        if t["result"] == "valid":
            pk, sk = ps.keypair_derand(t["seed"])
            self.assertEqual(pk, t["ek"], where + ": ek mismatch")
            # also for a modified ciphertext: the expected K is then the implicit-rejection key
            self.assertEqual(ps.decaps(t["c"], sk), t["K"], where + ": K mismatch")
            return "valid"
        self.assertEqual(t["K"], b"", where)
        if len(t["seed"]) != 64:
            self.assertEqual(len(t["c"]), ps.CIPHERTEXTBYTES, where)
            self._raises("length", where, ps.keypair_derand, t["seed"])
            return "invalid: seed length"
        self.assertNotEqual(len(t["c"]), ps.CIPHERTEXTBYTES, where + ": invalid for an unknown reason")
        pk, sk = ps.keypair_derand(t["seed"])
        self.assertEqual(pk, t["ek"], where + ": ek mismatch")
        self._raises("length", where, ps.decaps, t["c"], sk)
        return "invalid: c length"

    # --- mlkem_*_semi_expanded_decaps_test: ML-KEM.Decaps with a given dk and its checks ---
    def _semi_expanded(self, ps, t, where):
        self.assertLessEqual({"dk", "c", "ek"}, set(t), where)
        self.assertEqual(len(t["ek"]), ps.PUBLICKEYBYTES, where)
        if t["result"] == "valid":
            dk = t["dk"]
            self.assertTrue(ps.check_sk(dk), where)
            self.assertEqual(dk[len(dk) - 64 - len(t["ek"]):len(dk) - 64], t["ek"], where)
            self.assertEqual(ps.decaps(t["c"], dk), t["K"], where + ": K mismatch")
            return "valid"
        self.assertNotIn("K", t, where)
        if len(t["dk"]) != ps.SECRETKEYBYTES:
            self.assertIn("IncorrectDecapsulationKeyLength", t["flags"], where)
            self._raises("length", where, ps.check_sk, t["dk"])
            self._raises("length", where, ps.decaps, t["c"], t["dk"])
            return "invalid: dk length"
        if len(t["c"]) != ps.CIPHERTEXTBYTES:
            self.assertIn("IncorrectCiphertextLength", t["flags"], where)
            self.assertTrue(ps.check_sk(t["dk"]), where)
            self._raises("length", where, ps.decaps, t["c"], t["dk"])
            return "invalid: c length"
        # the hash of the encapsulation key does not match: the FIPS 203 7.3 hash check
        self.assertIn("InvalidDecapsulationKey", t["flags"], where)
        self.assertFalse(ps.check_sk(t["dk"]), where)
        self._raises("sk", where, ps.decaps, t["c"], t["dk"])
        return "invalid: dk hash check"

    def test_keygen_seed(self):
        for tag in SETS:
            self.assertEqual(self._file("keygen_seed", tag, "MLKEMKeyGen", self._keygen),
                             {"valid": 100})

    def test_encaps(self):
        for tag, bad in (("512", 108), ("768", 112), ("1024", 116)):
            self.assertEqual(self._file("encaps", tag, "MLKEMEncapsTest", self._encaps),
                             {"valid": 133, "invalid: ek modulus check": bad, "invalid: ek length": 20})

    def test_decaps(self):
        for tag, good in (("512", 160), ("768", 161), ("1024", 162)):
            self.assertEqual(self._file("", tag, "MLKEMTest", self._decaps),
                             {"valid": good, "invalid: seed length": 20, "invalid: c length": 20})

    def test_semi_expanded_decaps(self):
        for tag in SETS:
            self.assertEqual(
                self._file("semi_expanded_decaps", tag, "MLKEMDecapsValidationTest", self._semi_expanded),
                {"valid": 3, "invalid: dk length": 2, "invalid: c length": 2, "invalid: dk hash check": 2})


class TestRoundTrip(unittest.TestCase):
    ITERS = 5

    def tearDown(self):
        set_randombytes_hook(None)

    def _roundtrip(self, ps):
        pklen, sklen, ctlen = ps.PUBLICKEYBYTES, ps.SECRETKEYBYTES, ps.CIPHERTEXTBYTES
        for i in range(self.ITERS):
            pk, sk = ps.keypair()
            self.assertEqual((len(pk), len(sk)), (pklen, sklen))
            self.assertTrue(ps.check_pk(pk) and ps.check_sk(sk))
            self.assertEqual(sk[sklen - 64 - pklen:sklen - 64], pk, "dk does not embed ek")
            ct, ss = ps.encaps(pk)
            self.assertEqual((len(ct), len(ss)), (ctlen, 32))
            self.assertEqual(ps.decaps(ct, sk), ss)

            # tampered ciphertext -> implicit rejection: no error, different key
            bad = ps.decaps(flip(ct, (i * 997) % ctlen, 0x04), sk)
            self.assertEqual(len(bad), 32)
            self.assertNotEqual(bad, ss)
            # tampered dk_PKE (the hash check still passes) -> different key
            self.assertNotEqual(ps.decaps(ct, flip(sk, i % 64, 0x01)), ss)
            # tampered ek copy / H(ek) inside dk -> hash check fails
            for bad_sk in (flip(sk, sklen - 64 - pklen + i, 0x10), flip(sk, sklen - 64 + i, 0x80)):
                self.assertFalse(ps.check_sk(bad_sk))
                with self.assertRaises(NcError):
                    ps.decaps(ct, bad_sk)
            # tampered z: a valid ciphertext still decapsulates (z is only used on rejection)
            self.assertEqual(ps.decaps(ct, flip(sk, sklen - 1, 0x01)), ss)

            # ek with a coefficient >= q (0xFFF) -> modulus check fails
            bad_pk = bytearray(pk)
            bad_pk[3 * i] = 0xFF
            bad_pk[3 * i + 1] |= 0x0F
            bad_pk = bytes(bad_pk)
            self.assertFalse(ps.check_pk(bad_pk))
            with self.assertRaises(NcError):
                ps.encaps(bad_pk)
            # coefficient q - 1 = 0xD00 is still valid
            ok_pk = bytearray(pk)
            ok_pk[0] = 0x00
            ok_pk[1] = (ok_pk[1] & 0xF0) | 0x0D
            self.assertTrue(ps.check_pk(bytes(ok_pk)))

        # the randomized functions consume exactly d || z and m from randombytes()
        fixed = bytes((3 * i + 1) & 0xFF for i in range(64))
        requests = []

        def fixed_rng(n):
            requests.append(n)
            return fixed[:n]

        set_randombytes_hook(fixed_rng)
        pk, sk = ps.keypair()
        ct, ss = ps.encaps(pk)
        set_randombytes_hook(None)
        self.assertEqual(requests, [64, 32])
        self.assertEqual(ps.keypair_derand(fixed), (pk, sk))
        self.assertEqual(ps.encaps_derand(pk, fixed[:32]), (ct, ss))

        # a failing RNG is reported
        def failing_rng(n):
            raise NcError("rng failure")

        set_randombytes_hook(failing_rng)
        with self.assertRaises(NcError):
            ps.keypair()
        with self.assertRaises(NcError):
            ps.encaps(pk)
        set_randombytes_hook(None)

        # wrong lengths
        for bad_len in (pk[:-1], pk + b"\x00", b""):
            with self.assertRaises(NcError):
                ps.encaps(bad_len)
            with self.assertRaises(NcError):
                ps.encaps_derand(bad_len, fixed[:32])
            with self.assertRaises(NcError):
                ps.check_pk(bad_len)
        for bad_len in (sk[:-1], sk + b"\x00"):
            with self.assertRaises(NcError):
                ps.decaps(ct, bad_len)
            with self.assertRaises(NcError):
                ps.check_sk(bad_len)
        for bad_len in (ct[:-1], ct + b"\x00"):
            with self.assertRaises(NcError):
                ps.decaps(bad_len, sk)
        with self.assertRaises(NcError):
            ps.keypair_derand(fixed[:63])
        with self.assertRaises(NcError):
            ps.encaps_derand(pk, fixed[:31])
        with self.assertRaises(NcError):
            ps.encaps("not bytes")

    def test_mlkem_512(self):
        self._roundtrip(mlkem_512)

    def test_mlkem_768(self):
        self._roundtrip(mlkem_768)

    def test_mlkem_1024(self):
        self._roundtrip(mlkem_1024)

    def test_parameter_sets_do_not_interoperate(self):
        pk, _ = mlkem_512.keypair()
        with self.assertRaises(NcError):
            mlkem_768.encaps(pk)


if __name__ == "__main__":
    unittest.main()
