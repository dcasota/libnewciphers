#!/usr/bin/env python3
"""Extract the Ed25519, Ed25519ctx and Ed25519ph test vectors of RFC 8032 into
tests/kat/ed25519/rfc8032.txt.

Usage:  python -I extract_rfc_vectors.py <dir with rfc8032.txt> <tests/kat/ed25519>

rfc8032.txt is the file served by https://www.rfc-editor.org/rfc/rfc8032.txt . Nothing is
computed: the hex digits of each vector (sections 7.1, 7.2 and 7.3) are joined across the line
and page breaks of the RFC text, and the stated message length is checked.

Output line format (one vector per line, fields separated by one blank, "-" = empty string):
    <algorithm> <secret key> <public key> <message> <context> <signature> # <name in the RFC>
"""
import os
import re
import sys

HEX = re.compile(r"^[0-9a-f]+$")
PAGE_NOISE = re.compile(r"^(Josefsson & Liusvaara|RFC 8032 )")


def inside(base, *parts):
    """Path of base/parts... with links and '..' resolved; stops if it is not inside base."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        raise SystemExit("refusing to use %r: it is outside %r" % (path, base))
    return path


def main():
    src, dst = sys.argv[1], sys.argv[2]
    with open(inside(src, "rfc8032.txt"), "r", encoding="utf-8-sig") as f:
        lines = [ln.rstrip("\r\n") for ln in f.read().split("\n")]
    start = lines.index("7.1.  Test Vectors for Ed25519")
    end = lines.index("7.4.  Test Vectors for Ed448")
    vectors, cur, field = [], None, None
    for ln in lines[start:end]:
        s = ln.strip()
        if not s or PAGE_NOISE.match(s) or s == "\x0c":
            continue
        if s.startswith("-----"):
            name = s.strip("-").strip()
            if cur is not None:
                vectors.append(cur)
            cur = {"name": name, "ALGORITHM": "", "SECRET KEY": "", "PUBLIC KEY": "", "MESSAGE": "",
                   "CONTEXT": "", "SIGNATURE": "", "len": None} if name else None
            field = None
            continue
        if cur is None:
            continue
        m = re.match(r"^(ALGORITHM|SECRET KEY|PUBLIC KEY|CONTEXT|SIGNATURE):$", s)
        if m:
            field = m.group(1)
            continue
        m = re.match(r"^MESSAGE \(length (\d+) bytes?\):$", s)
        if m:
            field = "MESSAGE"
            cur["len"] = int(m.group(1))
            continue
        if field == "ALGORITHM":
            cur[field] += s
        elif field is not None and HEX.match(s):
            cur[field] += s
        else:
            raise SystemExit("unexpected line in vector %r: %r" % (cur["name"], s))
    if cur is not None:
        vectors.append(cur)

    out = ["# Test vectors of RFC 8032 (January 2017), sections 7.1 (Ed25519), 7.2 (Ed25519ctx) and",
           "# 7.3 (Ed25519ph), extracted by src/ed25519/tools/extract_rfc_vectors.py from",
           "# https://www.rfc-editor.org/rfc/rfc8032.txt . Nothing is computed.",
           "#",
           "# <algorithm> <secret key> <public key> <message> <context> <signature> # <name in the RFC>",
           "# hexadecimal; \"-\" is the empty string"]
    for v in vectors:
        alg = v["ALGORITHM"].lower()
        if alg not in ("ed25519", "ed25519ctx", "ed25519ph"):
            raise SystemExit("unexpected algorithm %r" % alg)
        if len(v["SECRET KEY"]) != 64 or len(v["PUBLIC KEY"]) != 64 or len(v["SIGNATURE"]) != 128:
            raise SystemExit("bad field length in %r" % v["name"])
        if v["len"] is None or len(v["MESSAGE"]) != 2 * v["len"]:
            raise SystemExit("message length of %r does not match" % v["name"])
        out.append("%s %s %s %s %s %s # %s" % (alg, v["SECRET KEY"], v["PUBLIC KEY"], v["MESSAGE"] or "-",
                                               v["CONTEXT"] or "-", v["SIGNATURE"], v["name"]))
    with open(inside(dst, "rfc8032.txt"), "w", encoding="ascii", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print("%d vectors" % len(vectors))


if __name__ == "__main__":
    main()
