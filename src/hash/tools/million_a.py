"""Extract the 'one million a' digests from the saved page sha_testvectors.html.

usage: python -I million_a.py <saved html file> <output file>
"""
import os
import re
import sys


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


with open(own_dir_file(sys.argv[1]), encoding="utf-8", errors="replace") as f:
    h = f.read()
a = h.index("one million (1,000,000) repetitions")
b = h.index("</table>", a)
rows = re.findall(r"<tr><td>([^<]+)</td><td><code>([0-9a-f ]+)</code></td></tr>", h[a:b])
names = {"SHA-224": "SHA224", "SHA-256": "SHA256", "SHA-384": "SHA384", "SHA-512": "SHA512",
         "SHA-3-224": "SHA3_224", "SHA-3-256": "SHA3_256", "SHA-3-384": "SHA3_384", "SHA-3-512": "SHA3_512"}
out = ["#  Digest of one million repetitions of the byte 0x61 ('a').",
       "#  SHA-2 values: the long-message example of FIPS 180 (the NIST example-values documents);",
       "#  SHA-3 values: Keccak team known-answer tests. Both taken from the table at",
       "#  https://www.di-mgt.com.au/sha_testvectors.html (fetched 2026-12-19) by a script;",
       "#  no value was typed by hand. That table has no entry for SHA-512/256 or SHAKE.",
       ""]
n = 0
for k, v in rows:
    if k in names:
        out += ["Alg = " + names[k], "MD = " + v.replace(" ", ""), ""]
        n += 1
assert n == 8
with open(own_dir_file(sys.argv[2]), "w", newline="\n") as f:
    f.write("\n".join(out))
