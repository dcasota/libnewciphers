"""Tests of newciphers.lms (LMS / HSS verification, RFC 8554, SP 800-208); the counterpart of
../tests/test_lms.c.

Run from src_python:   python -m unittest tests.test_lms

Vector files, read at run time from ../tests/kat/lms/ (README.md there):
    rfc8554_testcases.txt                      RFC 8554 Appendix F, 2 HSS signatures (L = 2)
    draft_fluhrer_lms_more_parm_sets_19.txt    4 HSS signatures (L = 1): SHA-256/192,
                                               SHAKE256/192, SHAKE256/256, SHA-256/192 h = 20
    acvp_lms_sigver.txt, acvp_lms_sigver_sp800208.txt   NIST ACVP sigVer, 16 tests
    acvp_lms_siggen.txt, acvp_lms_siggen_sp800208.txt   NIST ACVP sigGen, 62 signatures that
                                               must verify under the public key of their group
All vectors run in the default run, through both functions (an LMS signature also as an HSS
signature with L = 1, the LMS signatures inside the HSS signatures also on their own).
Negative tests by construction: truncations, extensions, typecodes, q = 2^h, HSS levels and
Nspk, flipped bits, wrong argument types. Pure Python is slow, so the bit flips are fewer than
in C.
"""

import os
import unittest

from newciphers.common import NcError
from newciphers.lms import (BYTES, HSS_BYTES, HSS_MAX_LEVELS, HSS_PUBKEY_MAXBYTES, LMOTS_TYPES,
                            LMS_TYPES, PUBKEY_MAXBYTES, lms_hss_verify, lms_verify)

KAT_DIR = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "lms"))


def records(name):
    """The record format of tests/kat/lms/tools/convert_lms.py: file fields, then groups
    ("group = n" and its fields), each with tests from "tcId = n" to "end"."""
    fields, groups, group, test = {}, [], None, None
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii", newline="\n") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            if line == "end":
                if test is None:
                    raise ValueError("%s line %d: 'end' outside a test" % (name, n))
                group[1].append(test)
                test = None
                continue
            key, sep, value = line.partition(" = ")
            if not sep:
                raise ValueError("%s line %d: not 'key = value'" % (name, n))
            if key == "group":
                group = ({}, [])
                groups.append(group)
                continue
            if key == "tcId":
                test = {}
            (test if test is not None else group[0] if group is not None else fields)[key] = value
    if test is not None:
        raise ValueError("%s: last test has no 'end'" % name)
    return fields, groups


def u32(b, off=0):
    return int.from_bytes(b[off:off + 4], "big")


def ots_p(t):
    return LMOTS_TYPES[t][3]


def sig_len(sig, off=0):
    """Length of the LMS signature at sig[off] (independent of the module's parser: from the
    tables only)."""
    ot = LMOTS_TYPES[u32(sig, off + 4)]
    at = off + 8 + ot[1] * (ot[3] + 1)
    lt = LMS_TYPES[u32(sig, at)]
    return at + 4 + lt[2] * lt[1] - off


def lms_type_offset(sig):
    ot = LMOTS_TYPES[u32(sig, 4)]
    return 8 + ot[1] * (ot[3] + 1)


class Tables(unittest.TestCase):
    def test_parameters(self):
        # p and ls from n and w by RFC 8554 Appendix B
        for t, (fam, n, w, p, ls) in LMOTS_TYPES.items():
            u = (8 * n + w - 1) // w
            v = (((((1 << w) - 1) * u).bit_length()) + w - 1) // w
            self.assertEqual((p, ls), (u + v, 16 - v * w), t)
            self.assertEqual(fam, (t - 1) // 4)
        self.assertEqual(sorted(LMOTS_TYPES), list(range(1, 17)))
        self.assertEqual(sorted(LMS_TYPES), list(range(5, 25)))
        for t, (fam, m, h) in LMS_TYPES.items():
            self.assertEqual((fam, m, h), ((t - 5) // 5, 24 if (t - 5) // 5 % 2 else 32, 5 * ((t - 5) % 5 + 1)))
        self.assertEqual(BYTES, 9324)
        self.assertEqual(PUBKEY_MAXBYTES, 56)
        self.assertEqual(HSS_PUBKEY_MAXBYTES, 60)
        self.assertEqual(HSS_MAX_LEVELS, 8)
        self.assertEqual(HSS_BYTES, 4 + 7 * (BYTES + PUBKEY_MAXBYTES) + BYTES)


def lms_negatives(tc, sig, msg, pk):
    """Derived invalid inputs of one valid LMS signature; every one must give False."""
    at = lms_type_offset(sig)
    lt, ot, q = u32(pk), u32(pk, 4), u32(sig)
    h = LMS_TYPES[lt][2]
    cases = []
    for n in sorted({0, 1, 4, 7, 8, 11, 12, at, at + 3, at + 4, len(sig) - 1}):
        cases.append(("cut to %d" % n, sig[:n], msg, pk))
    for n in (0, 4, 8, 24, len(pk) - 1):
        cases.append(("key cut to %d" % n, sig, msg, pk[:n]))
    cases.append(("byte after the signature", sig + b"\0", msg, pk))
    cases.append(("byte after the key", sig, msg, pk + b"\0"))
    for v in (0, 1, 4, 5, 9, 12, 16, 17, 24, 25, 0xFFFFFFFF):
        b = v.to_bytes(4, "big")
        if v != ot:
            cases.append(("sig LM-OTS type %d" % v, sig[:4] + b + sig[8:], msg, pk))
            cases.append(("key LM-OTS type %d" % v, sig, msg, pk[:4] + b + pk[8:]))
        if v != lt:
            cases.append(("sig LMS type %d" % v, sig[:at] + b + sig[at + 4:], msg, pk))
            cases.append(("key LMS type %d" % v, sig, msg, b + pk[4:]))
    # an LM-OTS type of the same n and w but another hash function, in both
    for t, (fam, n, w, p, ls) in LMOTS_TYPES.items():
        if t != ot and n == LMOTS_TYPES[ot][1] and w == LMOTS_TYPES[ot][2]:
            b = t.to_bytes(4, "big")
            cases.append(("LM-OTS type %d in both" % t, sig[:4] + b + sig[8:], msg, pk[:4] + b + pk[8:]))
    for v in (1 << h, (1 << h) + q, q ^ 1):
        cases.append(("q = %d" % v, v.to_bytes(4, "big") + sig[4:], msg, pk))
    for i in (8, 12, at - 1, at + 4, len(sig) - 1):
        cases.append(("bit flipped at %d" % i, sig[:i] + bytes((sig[i] ^ 1,)) + sig[i + 1:], msg, pk))
    cases.append(("bit flipped in T", sig, msg, pk[:-1] + bytes((pk[-1] ^ 1,))))
    cases.append(("bit flipped in I", sig, msg, pk[:8] + bytes((pk[8] ^ 1,)) + pk[9:]))
    if msg:
        cases.append(("message changed", sig, msg[:-1] + bytes((msg[-1] ^ 1,)), pk))
    return cases


class Vectors(unittest.TestCase):
    def ietf(self, name, count):
        fields, groups = records(name)
        self.assertEqual(int(fields["numberOfTests"]), count)
        run = 0
        for _, tests in groups:
            for t in tests:
                tc = "%s tcId %s" % (name, t["tcId"])
                pk, msg, sig = (bytes.fromhex(t[k]) for k in ("pk", "msg", "sig"))
                self.assertTrue(lms_hss_verify(sig, msg, pk), tc)
                self.assertTrue(lms_hss_verify(bytearray(sig), memoryview(msg), pk), tc)
                levels = u32(pk)
                self.assertEqual(u32(sig), levels - 1, tc)
                # HSS checks
                bad = [sig[:-1], sig + b"\0", (levels).to_bytes(4, "big") + sig[4:], sig[:5] + bytes((sig[5] ^ 1,)) + sig[6:]]
                for s in bad:
                    self.assertFalse(lms_hss_verify(s, msg, pk), tc)
                for v in (0, levels + 1, 9, 0xFFFFFFFF):
                    self.assertFalse(lms_hss_verify(sig, msg, v.to_bytes(4, "big") + pk[4:]), "%s: levels %d" % (tc, v))
                self.assertFalse(lms_hss_verify(sig, msg, pk + b"\0"), tc)
                self.assertFalse(lms_hss_verify(sig, msg, pk[:-1]), tc)
                # the LMS signatures inside
                key, off = pk[4:], 4
                for level in range(levels):
                    n = sig_len(sig, off)
                    lsig = sig[off:off + n]
                    off += n
                    if level + 1 < levels:
                        pub = sig[off:off + 24 + LMS_TYPES[u32(sig, off)][1]]
                        off += len(pub)
                        sub = (lsig, pub, key)
                        key = pub
                    else:
                        sub = (lsig, msg, key)
                    self.assertTrue(lms_verify(*sub), "%s level %d" % (tc, level))
                    for what, s, m, k in lms_negatives(tc, *sub):
                        self.assertFalse(lms_verify(s, m, k), "%s level %d: %s" % (tc, level, what))
                self.assertEqual(off, len(sig), tc)
                run += 1
        self.assertEqual(run, count)

    def test_rfc8554(self):
        self.ietf("rfc8554_testcases.txt", 2)

    def test_draft_more_parm_sets(self):
        self.ietf("draft_fluhrer_lms_more_parm_sets_19.txt", 4)

    def acvp(self, name, sigver, count):
        fields, groups = records(name)
        self.assertEqual(int(fields["numberOfTests"]), count)
        run = valid = 0
        for g, tests in groups:
            pk = bytes.fromhex(g["publicKey"])
            for t in tests:
                tc = "%s tcId %s (%s)" % (name, t["tcId"], t.get("reason", "sigGen"))
                sig, msg = bytes.fromhex(t["signature"]), bytes.fromhex(t["message"])
                want = t["testPassed"] == "true" if sigver else True
                self.assertEqual(lms_verify(sig, msg, pk), want, tc)
                self.assertEqual(lms_hss_verify(b"\0\0\0\0" + sig, msg, b"\0\0\0\1" + pk), want, tc)
                if want and valid == 0:
                    for what, s, m, k in lms_negatives(tc, sig, msg, pk):
                        self.assertFalse(lms_verify(s, m, k), "%s: %s" % (tc, what))
                valid += want
                run += 1
        self.assertEqual(run, count)
        return valid

    def test_acvp(self):
        valid = self.acvp("acvp_lms_sigver.txt", True, 8)
        valid += self.acvp("acvp_lms_sigver_sp800208.txt", True, 8)
        self.assertEqual(valid, 4)
        self.assertEqual(self.acvp("acvp_lms_siggen.txt", False, 20), 20)
        self.assertEqual(self.acvp("acvp_lms_siggen_sp800208.txt", False, 42), 42)


class Arguments(unittest.TestCase):
    def test_types(self):
        for f in (lms_verify, lms_hss_verify):
            for args in (("x", b"", b""), (b"", None, b""), (b"", b"", 7)):
                with self.assertRaises(NcError):
                    f(*args)

    def test_garbage(self):
        for f in (lms_verify, lms_hss_verify):
            for n in (0, 3, 4, 8, 56, 60, 100):
                self.assertFalse(f(bytes(n), b"", bytes(n)))
                self.assertFalse(f(b"\xff" * n, b"m", b"\xff" * n))


if __name__ == "__main__":
    unittest.main()
