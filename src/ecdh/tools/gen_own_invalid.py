#!/usr/bin/env python3
"""Write tests/kat/ecdh/own_public_keys.txt: SELF-MADE public keys for the validation tests.

    python -I gen_own_invalid.py <output file>

These are NOT vectors of a standard. Each record is a 0x04 || X || Y encoding built with Python
integers (this script uses no code of the library), together with the verdict that follows from
the definition of a valid key (SP 800-56A Rev. 3 Sec. 5.6.2.3.3): "invalid" if a coordinate is
>= p or the point does not satisfy y^2 = x^3 - 3x + b, "valid" otherwise. The script checks the
verdict of every record against the curve equation before writing it. Deterministic (fixed seed).

Kinds of records:
  wrong-b      a point of y^2 = x^3 - 3x + b' with b' != b: the input of an invalid-curve attack
  twist        x for which x^3 - 3x + b is a non-residue (a point of the quadratic twist), with
               y = 0, y = 1, y = sqrt(-(x^3 - 3x + b)) and a random y
  unreduced    a valid point with p added to a coordinate (where the sum fits into the encoding)
  range        x = p, y = p, (0, 0), all-ones coordinates, (p-1, p-1)
  small-x      valid points with a small x-coordinate, and their negatives (verdict: valid)
  random-valid random valid points (verdict: valid)
"""

import os
import random
import sys

CURVES = [
    ("P-256", 32,
     0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
     0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B),
    ("P-384", 48,
     (1 << 384) - (1 << 128) - (1 << 96) + (1 << 32) - 1,
     0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF),
    ("P-521", 66,
     (1 << 521) - 1,
     0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00),
]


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


def sqrt_mod(a, p):  # p = 3 mod 4 for all three primes
    r = pow(a, (p + 1) // 4, p)
    return r if r * r % p == a % p else None


def main():
    rnd = random.Random(0x5EC1)
    out = ["# SELF-MADE public keys for the validation tests of nc_ecdh - NOT vectors of a standard.",
           "# Written by src/ecdh/tools/gen_own_invalid.py with Python integers (no library code);",
           "# the verdict follows from the curve equation and the range of the coordinates.", ""]
    for name, L, p, b in CURVES:
        assert p % 4 == 3
        recs = []

        def rhs(x):
            return (x * x * x - 3 * x + b) % p

        def add(kind, x, y):
            if x >> (8 * L) or y >> (8 * L):
                return
            valid = x < p and y < p and (y * y - rhs(x)) % p == 0
            recs.append((kind, x, y, valid))

        for _ in range(20):
            x, y = rnd.randrange(p), rnd.randrange(p)
            assert (y * y - rhs(x)) % p != 0
            add("wrong-b", x, y)
        n = 0
        while n < 8:
            x = rnd.randrange(p)
            if sqrt_mod(rhs(x), p) is not None:
                continue
            for y in (0, 1, sqrt_mod(-rhs(x) % p, p), rnd.randrange(p)):
                add("twist", x, y)
            n += 1
        small = []
        for x in range(0, 200):
            y = sqrt_mod(rhs(x), p)
            if y is not None and len(small) < 6:
                small.append((x, y))
        for x, y in small:
            add("small-x", x, y)
            add("small-x", x, p - y)
            add("unreduced", x + p, y)
            add("unreduced", x, y + p)
            add("unreduced", x + p, y + p)
        for _ in range(4):
            while True:
                x = rnd.randrange(p)
                y = sqrt_mod(rhs(x), p)
                if y is not None:
                    break
            add("random-valid", x, y)
            add("unreduced", x + p, y)
            add("unreduced", x, y + p)
        top = (1 << (8 * L)) - 1
        for x, y in ((p, small[0][1]), (small[0][0], p), (0, 0), (top, top), (p - 1, p - 1), (p, p), (p, 0), (0, p)):
            add("range", x, y)
        kinds = {}
        out.append("[%s]" % name)
        out.append("")
        for kind, x, y, valid in recs:
            # the verdict by kind must agree with the verdict by definition
            assert valid == (kind in ("small-x", "random-valid")), (name, kind)
            kinds[kind] = kinds.get(kind, 0) + 1
            out.append("kind = %s" % kind)
            out.append("public = 04%s%s" % (x.to_bytes(L, "big").hex(), y.to_bytes(L, "big").hex()))
            out.append("result = %s" % ("valid" if valid else "invalid"))
            out.append("")
        sys.stderr.write("%s %s\n" % (name, kinds))
    with open(own_dir_file(sys.argv[1]), "w", encoding="ascii", newline="\n") as f:
        f.write("\n".join(out).rstrip("\n") + "\n")


if __name__ == "__main__":
    main()
