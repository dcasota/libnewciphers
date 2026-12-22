"""newciphers.hybrid against the NIST ACVP X-Wing keyGen vector set
../tests/kat/hybrid/acvp_xwing_keygen.txt (converted by tools/acvp/convert_xwing_ascon.py;
README.md there); counterpart of test_xwing_acvp in ../tests/test_hybrid.c and of
src_rust/nc_hybrid/tests/acvp.rs: all 25 tests, keypair_derand(seed) gives pk and sk = dk.
The encapDecap set of the same ACVP commit is not used: its data contradict FIPS 203 and the
draft (README.md).

Run from src_python:   NEWCIPHERS_BACKEND=pure python -m unittest tests.test_hybrid_acvp
"""

import os
import unittest

from newciphers import hybrid

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "hybrid")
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


class TestXwingAcvp(unittest.TestCase):
    def test_acvp_xwing_keygen(self):
        name = "acvp_xwing_keygen.txt"
        file, tests = records(name)
        self.assertEqual(file["numberOfTests"], "25")
        for group, test in tests:
            t = dict(test)
            ident = "%s tcId %s" % (name, t["tcId"])
            self.assertEqual(dict(group)["testType"], "AFT", ident)
            pk, sk = hybrid.xwing.keypair_derand(h(t["seed"]))
            self.assertEqual(pk, h(t["pk"]), ident + ": pk")
            self.assertEqual(sk, h(t["dk"]), ident + ": dk")
        self.assertEqual(len(tests), 25)


if __name__ == "__main__":
    unittest.main()
