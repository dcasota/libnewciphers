#!/usr/bin/env python3
"""Generate tests/kat/x25519/crosscheck_selfgenerated.txt.

SELF-GENERATED CROSS-CHECK DATA, NOT STANDARD VECTORS. The file makes the three
implementations of libnewciphers (C, Rust, pure Python) compute the same inputs: the pure
Python port (newciphers.x25519, a direct transcription of the RFC 7748 formulas on Python
integers) produces the outputs from a fixed seed, the C and Rust tests must reproduce them.
Agreement shows that the three agree with each other; correctness against the standard is
shown by rfc7748.txt and the Wycheproof file.

With --verify the generator additionally compares every output with an independent
implementation (the "cryptography" package, i.e. OpenSSL), if it is installed.

Usage (from the repository root):
    python src/x25519/tools/gen_crosscheck.py [--verify] [--check]
--check: do not write; fail if the existing file differs from what would be generated.
"""

import os
import random
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "src_python"))
os.environ.setdefault("NEWCIPHERS_BACKEND", "pure")

from newciphers.x25519.core import _ladder  # noqa: E402  (the pure code, whatever the backend)

SEED = "libnewciphers x25519 crosscheck v1"
OUT = os.path.join(ROOT, "tests", "kat", "x25519", "crosscheck_selfgenerated.txt")
P = (1 << 255) - 19


def le(n):
    return (n % (1 << 256)).to_bytes(32, "little")


def cases():
    rng = random.Random(SEED)
    rb = lambda: bytes(rng.getrandbits(8) for _ in range(32))  # noqa: E731
    out = []
    # 1. random scalar, random u (bit 255 random: must be ignored)
    for _ in range(600):
        out.append(("random", rb(), rb()))
    # 2. random scalar, special u: small values, values around p (non-canonical when >= p),
    #    around 2^255 (bit 255 set), limb boundaries of the 51-bit and 25.5-bit representations
    special = [0, 1, 2, 9, 19, 20, P - 2, P - 1, P, P + 1, P + 2, P + 18, (1 << 255) - 1,
               1 << 255, (1 << 255) + 1, (1 << 255) + 9, (1 << 256) - 1, (1 << 256) - 19,
               (1 << 256) - 20, P + (1 << 255)]
    for bits in (25, 26, 51, 102, 153, 204, 230, 254):
        special += [(1 << bits) - 1, 1 << bits, (1 << bits) + 1]
    special += [((1 << 255) - 1) ^ ((1 << bits) - 1) for bits in (51, 102, 153, 204)]
    for u in special:
        for _ in range(3):
            out.append(("special-u", rb(), le(u)))
    # 3. special scalars (clamping: low 3 bits, bits 254 and 255), random u
    for k in (bytes(32), b"\xff" * 32, b"\x07" + bytes(31), bytes(31) + b"\x80",
              bytes(31) + b"\x40", b"\xf8" + b"\xff" * 30 + b"\x7f", b"\x01" + bytes(31),
              b"\x08" + bytes(31), b"\xaa" * 32, b"\x55" * 32):
        for _ in range(4):
            out.append(("special-k", k, rb()))
    # 4. scalars that differ only in the bits removed by clamping: same output as the base
    for _ in range(20):
        k = bytearray(rb())
        u = rb()
        out.append(("clamp", bytes(k), u))
        k[0] ^= rng.randrange(1, 8)
        k[31] ^= 0x80
        out.append(("clamp", bytes(k), u))
    # 5. random scalar, u with random bits only in one limb-sized window (sparse values)
    for _ in range(100):
        lo = rng.randrange(0, 250)
        u = rng.getrandbits(rng.randrange(1, 60)) << lo
        out.append(("sparse-u", rb(), le(u % (1 << 256))))
    return out


def main():
    verify = "--verify" in sys.argv
    check = "--check" in sys.argv
    ref = None
    if verify:
        from cryptography.hazmat.primitives.asymmetric.x25519 import (  # type: ignore
            X25519PrivateKey, X25519PublicKey)

        def ref(k, u):
            try:
                return X25519PrivateKey.from_private_bytes(k).exchange(
                    X25519PublicKey.from_public_bytes(u))
            except ValueError:  # OpenSSL refuses the all-zero result
                return bytes(32)
    lines = [
        "# SELF-GENERATED CROSS-CHECK DATA - NOT STANDARD TEST VECTORS.",
        "# Produced by src/x25519/tools/gen_crosscheck.py from the pure-Python port of",
        "# libnewciphers (newciphers.x25519), seed \"%s\"." % SEED,
        "# Purpose: the C, Rust and Python implementations must agree on these inputs.",
        "# Standard vectors are in rfc7748.txt and wycheproof_x25519_test.json.",
        "#",
        "# xc <class> <scalar> <u-coordinate> <X25519(scalar, u)>",
    ]
    n_zero = 0
    for cls, k, u in cases():
        r = _ladder(k, u)
        if ref is not None and ref(k, u) != r:
            sys.exit("MISMATCH against the independent implementation: %s %s %s" % (cls, k.hex(), u.hex()))
        n_zero += r == bytes(32)
        lines.append("xc %s %s %s %s" % (cls, k.hex(), u.hex(), r.hex()))
    text = "\n".join(lines) + "\n"
    n = len(lines) - 7
    if check:
        with open(OUT, "r", encoding="ascii", newline="") as f:
            if f.read() != text:
                sys.exit("crosscheck file differs from the generator output")
        print("crosscheck file is up to date (%d cases)" % n)
        return
    with open(OUT, "w", encoding="ascii", newline="\n") as f:
        f.write(text)
    print("wrote %d cases (%d with all-zero output)%s" % (
        n, n_zero, ", all verified against 'cryptography'" if verify else ""))


if __name__ == "__main__":
    main()
