"""newciphers.hpke against the twelve HPKE files of Project Wycheproof (counterpart of
test_wycheproof in ../tests/test_hpke.c and of src_rust/nc_hpke/tests/wycheproof.rs).

Run from src_python:   NEWCIPHERS_BACKEND=pure python -m unittest tests.test_hpke_wycheproof

Files: ../tests/kat/hpke/wycheproof_hpke_*.txt, converted by
tools/wycheproof/convert_hpke_ascon.py (sources and SHA-256 in tests/kat/hpke/README.md).
Every test of every file runs; none is not applicable.

- encap: SetupBaseS with the given ikmE must reproduce enc and ct (valid) or fail (invalid);
  skEm, where given, must be DeriveKeyPair(ikmE).
- decrypt: SetupBaseR + Open must return pt (valid) or fail (invalid); valid tests with ikmE
  are also encapsulated again; acceptable: either, but an Open that succeeds returns pt.
- sequence: one SetupBaseR, then every listed Open in order with its own result; the number of
  successful Opens must equal the listed sequence number.
"""

import os
import unittest

from newciphers import hpke
from newciphers.hpke import HpkeError, HpkeSuite

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "hpke")
)
h = bytes.fromhex
RESULTS = ("valid", "invalid", "acceptable")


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


def encap(su, pkR, info, ikmE, aad, pt):
    """(enc, ct) of SetupBaseS with ikmE and Seal, or None if one of them fails."""
    try:
        enc, ctx = hpke.hpke_setup_sender_derand(su, hpke.MODE_BASE, pkR, info, b"", b"", None, ikmE)
        return enc, ctx.seal(aad, pt)
    except HpkeError:
        return None


def open_base(su, enc, skR, info, aad, ct):
    try:
        ctx = hpke.hpke_setup_receiver(su, hpke.MODE_BASE, enc, skR, info)
        return ctx.open(aad, ct)
    except HpkeError:
        return None


class TestWycheproofHpke(unittest.TestCase):
    def run_test(self, group, test, name, kind):
        g, t = dict(group), dict(test)
        ident = "%s tcId %s" % (name, t["tcId"])
        su = HpkeSuite(int(g["kemId"]), int(g["kdfId"]), int(g["aeadId"]))
        self.assertTrue(hpke.hpke_suite_is_supported(su), ident)
        res = t["result"]
        self.assertIn(res, RESULTS, ident)
        x = {k: h(t[k]) for k in ("skRm", "pkRm", "ikmE", "skEm", "info", "aad", "enc", "ct", "pt") if k in t}
        info, aad, enc, ct, pt = (x.get(k, b"") for k in ("info", "aad", "enc", "ct", "pt"))
        if "ikmE" in x and "skEm" in x:
            _, sk = hpke.hpke_derive_key_pair(su.kem, x["ikmE"])
            self.assertEqual(sk, x["skEm"], ident + ": skEm is not DeriveKeyPair(ikmE)")
        pkR = x.get("pkRm", b"")
        if kind == "encap":
            self.assertIn("ikmE", x, ident + ": encap test without ikmE")
            got = encap(su, pkR, info, x["ikmE"], aad, pt)
            if res == "valid":
                self.assertEqual(got, (enc, ct), ident + ": valid encapsulation")
            elif res == "invalid":
                self.assertIsNone(got, ident + ": invalid encapsulation key accepted")
            elif got is not None and enc:
                self.assertEqual(got, (enc, ct), ident + ": acceptable encapsulation differs")
            if res == "valid" and "skRm" in x:
                self.assertEqual(hpke.hpke_open(su, enc, x["skRm"], info, aad, ct), pt, ident + ": open with skRm")
        elif kind == "decrypt":
            skR = x.get("skRm", b"")
            got = open_base(su, enc, skR, info, aad, ct)
            if res == "valid":
                self.assertEqual(got, pt, ident + ": valid ciphertext")
            elif res == "invalid":
                self.assertIsNone(got, ident + ": invalid ciphertext opened")
            elif got is not None:
                self.assertEqual(got, pt, ident + ": acceptable ciphertext opened to a different pt")
            if res == "valid":
                self.assertEqual(hpke.hpke_public_from_private(su.kem, skR), pkR, ident + ": pkRm is not pk(skRm)")
                if "ikmE" in x:
                    self.assertEqual(encap(su, pkR, info, x["ikmE"], aad, pt), (enc, ct),
                                     ident + ": ikmE does not reproduce enc and ct")
        else:
            self.assertEqual(res, "valid", ident + ": sequence case that is not valid")
            ctx = hpke.hpke_setup_receiver(su, hpke.MODE_BASE, enc, x.get("skRm", b""), info)
            if "ikmE" in x:
                genc, _ = hpke.hpke_setup_sender_derand(su, hpke.MODE_BASE, pkR, info, b"", b"", None, x["ikmE"])
                self.assertEqual(genc, enc, ident + ": ikmE does not give enc")
            opened = n = 0
            for i, (k, v) in enumerate(test):
                if k != "decryption":
                    continue
                keys = [kk for kk, _ in test[i + 1:i + 5]]
                self.assertEqual(keys, ["dresult", "daad", "dct", "dpt"], ident + ": malformed decryption")
                dres, daad, dct, dpt = test[i + 1][1], h(test[i + 2][1]), h(test[i + 3][1]), h(test[i + 4][1])
                self.assertIn(dres, RESULTS, ident)
                self.assertEqual(int(v), opened, ident + ": decryption at sequence number %s after %d opens" % (v, opened))
                self.assertEqual(ctx.seq, opened, ident + ": context sequence number")
                try:
                    got = ctx.open(daad, dct)
                    opened += 1
                except HpkeError:
                    got = None
                if dres == "valid":
                    self.assertEqual(got, dpt, ident + ": valid message %s not opened" % v)
                elif dres == "invalid":
                    self.assertIsNone(got, ident + ": invalid message %s opened" % v)
                elif got is not None:
                    self.assertEqual(got, dpt, ident + ": acceptable message %s differs" % v)
                n += 1
            self.assertGreater(n, 0, ident + ": no decryptions")

    def run_file(self, name, kind, expected):
        file, tests = records(name)
        self.assertEqual(int(file["numberOfTests"]), expected, name)
        for group, test in tests:
            self.run_test(group, test, name, kind)
        self.assertEqual(len(tests), expected, name + ": tests run")

    def test_x25519(self):
        self.run_file("wycheproof_hpke_x25519_encap_test.txt", "encap", 19)
        self.run_file("wycheproof_hpke_x25519_decrypt_test.txt", "decrypt", 83)
        self.run_file("wycheproof_hpke_x25519_sequence_test.txt", "sequence", 14)

    def test_mlkem512(self):
        self.run_file("wycheproof_hpke_mlkem512_encap_test.txt", "encap", 14)
        self.run_file("wycheproof_hpke_mlkem512_decrypt_test.txt", "decrypt", 43)
        self.run_file("wycheproof_hpke_mlkem512_sequence_test.txt", "sequence", 7)

    def test_mlkem768(self):
        self.run_file("wycheproof_hpke_mlkem768_encap_test.txt", "encap", 18)
        self.run_file("wycheproof_hpke_mlkem768_decrypt_test.txt", "decrypt", 88)
        self.run_file("wycheproof_hpke_mlkem768_sequence_test.txt", "sequence", 7)

    def test_mlkem1024(self):
        self.run_file("wycheproof_hpke_mlkem1024_encap_test.txt", "encap", 22)
        self.run_file("wycheproof_hpke_mlkem1024_decrypt_test.txt", "decrypt", 45)
        self.run_file("wycheproof_hpke_mlkem1024_sequence_test.txt", "sequence", 7)


if __name__ == "__main__":
    unittest.main()
