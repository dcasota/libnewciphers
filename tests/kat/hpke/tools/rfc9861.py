#!/usr/bin/env python3
"""Extract the TurboSHAKE test vectors with D = 0x1F from the text of RFC 9861 (section 5).

    python -I rfc9861.py <rfc9861.txt> <outdir>

Writes rfc9861_turboshake.txt. Only vectors with the domain-separation byte 1F are taken (the
one HPKE uses); layout change only. ptn(n) is the RFC's pattern 00 01 .. FA repeated to n bytes.
"""
import os
import re
import sys

HEADER = """\
# TurboSHAKE128 / TurboSHAKE256 test vectors of RFC 9861 (October 2025), section 5, with
# D = 0x1F. Source: https://www.rfc-editor.org/rfc/rfc9861.txt. Extracted by tools/rfc9861.py
# (layout only). kdf = HPKE KDF identifier (18 = TurboSHAKE128, 19 = TurboSHAKE256);
# msglen = length of the message ptn(msglen) = bytes 00 01 .. FA repeated (0 = empty message;
# the RFC writes the empty message as `00`^0); outlen = output length; tail = the LAST 32 bytes
# of the output if outlen > 64, otherwise the whole output.

"""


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


def own_dir_file(path):
    """A file named on the command line: its directory is the base, and the file must really
    be in it (a link that leads elsewhere is refused)."""
    return inside(os.path.dirname(os.path.abspath(path)), os.path.basename(path))


def main():
    with open(own_dir_file(sys.argv[1]), encoding="utf-8") as f:
        text = f.read().replace("\r", "").replace("\f", "")
    pat = re.compile(
        r"TurboSHAKE(128|256)\(M=(`00`\^0|ptn\((\d+)\*\*(\d+) bytes\)), D=`1F`, (\d+)\)"
        r"(, last 32 bytes)?:\s*`([0-9A-F\s]+)`")
    n = 0
    with open(inside(sys.argv[2], "rfc9861_turboshake.txt"), "w", newline="\n") as out:
        out.write(HEADER)
        for m in pat.finditer(text):
            msglen = 0 if m.group(3) is None else int(m.group(3)) ** int(m.group(4))
            tail = "".join(m.group(7).split()).lower()
            outlen = int(m.group(5))
            assert len(tail) == 2 * (32 if m.group(6) else outlen)
            out.write("count = %d\nkdf = %d\nmsglen = %d\noutlen = %d\ntail = %s\n\n"
                      % (n, 18 if m.group(1) == "128" else 19, msglen, outlen, tail))
            n += 1
    print("rfc9861_turboshake.txt: %d vectors" % n)


if __name__ == "__main__":
    main()
