#!/usr/bin/env python3
"""Build the files of tests/kat/ecdh/ from the published originals. Format conversion only:
no value is computed, every hex string is copied from its source.

    python -I convert_vectors.py <dir with the originals> <output dir>

Originals (see tests/kat/ecdh/README.md for URLs, versions and SHA-256):
    KAS_ECC_CDH_PrimitiveTest.txt   from NIST CAVP ecccdhtestvectors.zip
    KeyPair.rsp, PKV.rsp            from NIST CAVP 186-4ecdsatestvectors.zip
    rfc5903.txt                     RFC 5903 (text form)
    ecdh_secp{256,384,521}r1_ecpoint_test.json   Project Wycheproof, testvectors_v1/

Rules:
  * NIST files: the sections [P-256], [P-384], [P-521] are copied line by line; all other
    sections (P-192, P-224, the binary curves) are dropped. Comment lines of the header are kept.
  * RFC 5903: the values i, gix, giy, r, grx, gry, girx, giry of Sections 8.1 - 8.3 are copied
    with the blanks between the 32-bit groups removed.
  * Wycheproof: one record per test with tcId, comment, flags, public, private, shared, result
    copied verbatim from the JSON (hex strings unchanged, "public" may be empty or of another
    length; "private" is an integer in hex and may be shorter than the field or carry a leading
    00 byte - the test programs convert it to the fixed length).
"""

import json
import os
import re
import sys

CURVES = {"P-256": "secp256r1", "P-384": "secp384r1", "P-521": "secp521r1"}


def inside(base, *parts):
    """Path of base/parts... with links and '..' resolved; stops if it is not inside base.
    Every file this script reads or writes is named through this function, so that no name
    (from the command line, a directory listing or a vector file) can lead out of the two
    directories given on the command line."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        raise SystemExit("refusing to use %r: it is outside %r" % (path, base))
    return path


def nist(srcdir, dstdir, name, note):
    src, dst = inside(srcdir, name), inside(dstdir, name)
    out = ["# " + note, "# Trimmed to the sections [P-256], [P-384], [P-521]; lines copied unchanged.", ""]
    keep = False
    with open(src, "r", encoding="ascii") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line.startswith("#"):
                out.append(line)
                continue
            m = re.match(r"^\[([PKB]-\d+)\]$", line)
            if m:
                keep = m.group(1) in CURVES
            if keep:
                out.append(line)
    with open(dst, "w", encoding="ascii", newline="\n") as f:
        f.write("\n".join(out).rstrip("\n") + "\n")


def rfc5903(srcdir, dstdir):
    src, dst = inside(srcdir, "rfc5903.txt"), inside(dstdir, "rfc5903_sec8.txt")
    with open(src, "r", encoding="ascii") as f:
        text = f.read().splitlines()
    sections = {"8.1.": "P-256", "8.2.": "P-384", "8.3.": "P-521"}
    out = ["# RFC 5903 (June 2010), Section 8 'Test Vectors': 8.1 256-bit, 8.2 384-bit, 8.3 521-bit",
           "# random ECP group. Values copied from the RFC text, blanks between groups removed.",
           "# i, r: private keys; (gix, giy), (grx, gry): public keys; girx: shared secret.", ""]
    cur = None
    i = 0
    while i < len(text):
        line = text[i]
        head = line.split(" ")[0]
        if head in sections and "Random ECP Group" in line:
            cur = sections[head]
            out.append("[%s]" % cur)
            out.append("")
        elif head == "9.":
            cur = None
        m = re.match(r"^(i|gix|giy|r|grx|gry|girx|giry):$", line)
        if cur and m:
            val = ""
            i += 1
            while i < len(text) and re.match(r"^ [0-9A-F ]+$", text[i]):
                val += text[i].replace(" ", "")
                i += 1
            out.append("%s = %s" % (m.group(1), val))
            if m.group(1) == "giry":
                out.append("")
            continue
        i += 1
    with open(dst, "w", encoding="ascii", newline="\n") as f:
        f.write("\n".join(out).rstrip("\n") + "\n")


def wycheproof(srcdir, dstdir):
    dst = inside(dstdir, "wycheproof_ecdh_ecpoint.txt")
    out = ["# Project Wycheproof, testvectors_v1/ecdh_secp{256,384,521}r1_ecpoint_test.json",
           "# (schema ecdh_ecpoint_test_schema_v1.json), converted to text: every test of every group,",
           "# fields copied verbatim. result: valid | invalid | acceptable (the only 'acceptable'",
           "# tests use a compressed public key, which this library rejects).", ""]
    for sect, name in CURVES.items():
        with open(inside(srcdir, "ecdh_%s_ecpoint_test.json" % name), "r", encoding="utf-8") as f:
            data = json.load(f)
        tests = [t for g in data["testGroups"] for t in g["tests"]]
        assert all(g["curve"] == name and g["encoding"] == "ecpoint" for g in data["testGroups"])
        assert len(tests) == data["numberOfTests"]
        out.append("[%s]" % sect)
        out.append("# numberOfTests = %d" % len(tests))
        out.append("")
        for t in tests:
            out.append("tcId = %d" % t["tcId"])
            out.append("comment = %s" % t["comment"].encode("ascii").decode("ascii"))
            out.append("flags = %s" % ",".join(t["flags"]))
            out.append("public = %s" % t["public"])
            out.append("private = %s" % t["private"])
            out.append("shared = %s" % t["shared"])
            out.append("result = %s" % t["result"])
            out.append("")
    with open(dst, "w", encoding="ascii", newline="\n") as f:
        f.write("\n".join(out).rstrip("\n") + "\n")


def main():
    src, dst = sys.argv[1], sys.argv[2]
    nist(src, dst, "KAS_ECC_CDH_PrimitiveTest.txt", "NIST CAVP ecccdhtestvectors.zip, KAS_ECC_CDH_PrimitiveTest.txt")
    nist(src, dst, "KeyPair.rsp", "NIST CAVP 186-4ecdsatestvectors.zip, KeyPair.rsp")
    nist(src, dst, "PKV.rsp", "NIST CAVP 186-4ecdsatestvectors.zip, PKV.rsp")
    rfc5903(src, dst)
    wycheproof(src, dst)


if __name__ == "__main__":
    main()
