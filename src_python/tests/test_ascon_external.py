"""newciphers.ascon against the external conformance suites in ../tests/kat/ascon/ (README.md
there); counterpart of external_suites in ../tests/test_ascon.c and of
src_rust/nc_ascon/tests/external.rs.

Run from src_python:   NEWCIPHERS_BACKEND=pure python -m unittest tests.test_ascon_external

- wycheproof_ascon_sp800_232_aead128_test.txt (Project Wycheproof, converted by
  tools/wycheproof/convert_hpke_ascon.py): all 252 tests (valid: encrypt gives ct || tag and
  decrypt gives msg; invalid: decrypt must fail).
- acvp_ascon_{aead128,hash256,xof128,cxof128}.txt (NIST ACVP sample vector sets, converted by
  tools/acvp/convert_xwing_ascon.py): every test whose bit lengths are all multiples of 8 runs
  (AEAD128 through the _ex functions, the nonce-masking groups with the 32-byte key
  K || secondKey and the tag truncated to tagLen). The others are counted as not applicable:
  ACVP gives their lengths in bits, and this interface takes byte strings. run + not applicable
  must equal the number of tests of the file.
"""

import os
import unittest

from newciphers import ascon
from newciphers.common import NcError

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "ascon")
)
h = bytes.fromhex


def records(name):
    """(file fields, [(group fields, test fields)]) of a record file; fields are lists of
    (key, value) in file order. Stops at the first malformed line."""
    path = os.path.join(KAT_DIR, name)
    with open(path, "r", encoding="utf-8", newline="\n") as f:
        text = f.read()
    file, tests, group, test = [], [], None, None
    for n, line in enumerate(text.split("\n"), 1):
        if not line or line.startswith("#"):
            continue
        if line == "end":
            if test is None:
                raise ValueError("%s line %d: 'end' outside a test" % (name, n))
            tests.append((group, test))
            test = None
            continue
        k, sep, v = line.partition(" =")
        if not sep or (v and not v.startswith(" ")):
            raise ValueError("%s line %d: not 'key = value'" % (name, n))
        kv = (k, v[1:])
        if k == "group":
            if test is not None:
                raise ValueError("%s line %d: group inside a test" % (name, n))
            group = [kv]
        elif k == "tcId":
            if test is not None or group is None:
                raise ValueError("%s line %d: unexpected tcId" % (name, n))
            test = [kv]
        elif test is not None:
            test.append(kv)
        elif group is not None:
            group.append(kv)
        else:
            file.append(kv)
    if test is not None:
        raise ValueError("%s: last test has no 'end'" % name)
    return dict(file), tests


class TestAsconExternal(unittest.TestCase):
    def test_wycheproof_aead128(self):
        name = "wycheproof_ascon_sp800_232_aead128_test.txt"
        file, tests = records(name)
        self.assertEqual(file["numberOfTests"], "252")
        for _, test in tests:
            t = dict(test)
            ident = "%s tcId %s" % (name, t["tcId"])
            k, iv, aad, msg = h(t["key"]), h(t["iv"]), h(t["aad"]), h(t["msg"])
            c = h(t["ct"]) + h(t["tag"])
            if t["result"] == "valid":
                self.assertEqual(ascon.ascon_aead128_decrypt(c, aad, iv, k), msg, ident + ": decrypt")
                self.assertEqual(ascon.ascon_aead128_encrypt(msg, aad, iv, k), c, ident + ": encrypt")
            else:
                self.assertEqual(t["result"], "invalid", ident)
                with self.assertRaises(NcError, msg=ident + ": invalid ciphertext accepted"):
                    ascon.ascon_aead128_decrypt(c, aad, iv, k)
        self.assertEqual(len(tests), 252)

    def acvp_file(self, name, kind, expected):
        """kind: aead, hash, xof, cxof. Returns (run, not applicable)."""
        file, tests = records(name)
        self.assertEqual(int(file["numberOfTests"]), expected, name)
        run = na = 0
        for group, test in tests:
            g, t = dict(group), dict(test)
            ident = "%s tcId %s" % (name, t["tcId"])
            if "bits" in t:
                # lengths in bits that are not whole bytes: not applicable to a byte interface
                self.assertEqual(t["bits"], "not byte-aligned", ident)
                na += 1
                continue
            if kind == "aead":
                key = h(t["key"]) + (h(t["secondKey"]) if g["supportsNonceMasking"] == "true" else b"")
                nonce, ad, pt = h(t["nonce"]), h(t["ad"]), h(t["pt"])
                taglen = int(t["tagLen"]) // 8
                c = h(t["ct"]) + h(t["tag"])
                self.assertEqual(len(h(t["tag"])), taglen, ident + ": tagLen")
                if g["direction"] == "encrypt" or t.get("testPassed") == "true":
                    self.assertEqual(ascon.ascon_aead128_encrypt_ex(pt, ad, nonce, key, taglen), c, ident + ": encrypt")
                    self.assertEqual(ascon.ascon_aead128_decrypt_ex(c, ad, nonce, key, taglen), pt, ident + ": decrypt")
                else:
                    self.assertEqual(t.get("testPassed"), "false", ident)
                    with self.assertRaises(NcError, msg=ident + ": invalid ciphertext accepted"):
                        ascon.ascon_aead128_decrypt_ex(c, ad, nonce, key, taglen)
            else:
                msg, md = h(t["msg"]), h(t["md"])
                self.assertEqual(int(t["len"]), 8 * len(msg), ident + ": len")
                if kind == "hash":
                    got = ascon.ascon_hash256(msg)
                else:
                    self.assertEqual(int(t["outLen"]), 8 * len(md), ident + ": outLen")
                    if kind == "xof":
                        got = ascon.ascon_xof128(len(md), msg)
                    else:
                        cs = h(t["cs"])
                        self.assertEqual(int(t["csLen"]), 8 * len(cs), ident + ": csLen")
                        got = ascon.ascon_cxof128(len(md), msg, cs)
                self.assertEqual(got, md, ident + ": digest")
            run += 1
        self.assertEqual(run + na, expected, name + ": run + not applicable")
        return run, na

    def test_acvp_aead128(self):
        self.assertEqual(self.acvp_file("acvp_ascon_aead128.txt", "aead", 240), (1, 239))

    def test_acvp_hash256(self):
        self.assertEqual(self.acvp_file("acvp_ascon_hash256.txt", "hash", 60), (12, 48))

    def test_acvp_xof128(self):
        self.assertEqual(self.acvp_file("acvp_ascon_xof128.txt", "xof", 60), (3, 57))

    def test_acvp_cxof128(self):
        self.assertEqual(self.acvp_file("acvp_ascon_cxof128.txt", "cxof", 60), (1, 59))


if __name__ == "__main__":
    unittest.main()
