#!/usr/bin/env python3
"""Generate the oracle-based vector files of tests/kat/ed25519/:

  wycheproof_acceptable_verdicts.txt  the verdict for every "acceptable" Wycheproof case
  speccheck.txt                       the 12 cases of ed25519-speccheck with their verdict
  edge_oracle.txt                     crafted edge-case inputs with their verdict
  crosscheck_openssl.txt              key pairs and signatures made by OpenSSL

NONE OF THE EXPECTED VALUES COMES FROM libnewciphers. The verdicts are those of libsodium
(crypto_sign_verify_detached through the PyNaCl package), whose default rule set is the one
nc_ed25519 documents; the verdict of OpenSSL (through the "cryptography" package), which
checks the same cofactorless equation but does not reject small-order points, is recorded next
to it. Public keys and signatures of crosscheck_openssl.txt are computed by OpenSSL and
compared with libsodium. The crafted inputs of edge_oracle.txt are built with the plain
integer arithmetic below (the formulas of RFC 8032 Sec. 5.1 and 6); it produces INPUTS only.
For every crafted input the script also states the verdict the documented rules imply and
stops if libsodium disagrees.

Usage (from the repository root; needs the packages "pynacl" and "cryptography"):
    python src/ed25519/tools/gen_oracle_vectors.py <dir with cases.json> [--check]
<dir with cases.json>: a directory holding cases.json of
https://github.com/novifinancial/ed25519-speccheck (commit 65519336fda78a3d016e947df6d82848aca0c9da).
--check: do not write; fail if an existing file differs from what would be generated.
"""
import hashlib
import json
import os
import random
import sys

import nacl
import nacl.bindings
import nacl.exceptions
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl import backend as ossl_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519 as c_ed
import cryptography

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
KAT = os.path.join(ROOT, "tests", "kat", "ed25519")
SEED = "libnewciphers ed25519 oracle vectors v1"

P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRTM1 = pow(2, (P - 1) // 4, P)
IDENT = (0, 1)


def inside(base, *parts):
    """Path of base/parts... with links and '..' resolved; stops if it is not inside base."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        raise SystemExit("refusing to use %r: it is outside %r" % (path, base))
    return path


# ---- plain affine arithmetic on edwards25519 (inputs of the crafted cases only) ----

def add(p, q):
    (x1, y1), (x2, y2) = p, q
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, P - 2, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P)


def mul(k, p):
    r = IDENT
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def enc(p):
    return (p[1] | ((p[0] & 1) << 255)).to_bytes(32, "little")


def recover_x(y, sign):
    """x for y (already reduced) per RFC 8032 Sec. 5.1.3, or None."""
    u, v = (y * y - 1) % P, (D * y * y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    if v * x * x % P == u:
        pass
    elif v * x * x % P == P - u:
        x = x * SQRTM1 % P
    else:
        return None
    if x & 1 != sign:
        x = P - x if x else x
    return x


BY = 4 * pow(5, P - 2, P) % P
B = (recover_x(BY, 0), BY)


def sha512_int(*parts):
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


# ---- the two oracles ----

def sodium_verify(pk, msg, sig):
    if len(sig) != 64 or len(pk) != 32:
        return False
    try:
        nacl.bindings.crypto_sign_open(sig + msg, pk)
        return True
    except nacl.exceptions.BadSignatureError:
        return False


def openssl_verify(pk, msg, sig):
    try:
        key = c_ed.Ed25519PublicKey.from_public_bytes(pk)
    except Exception:  # noqa: BLE001 - any refusal of the key is a rejection
        return False
    try:
        key.verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def word(ok):
    return "accept" if ok else "reject"


def hx(b):
    return b.hex() if b else "-"


# ---- 1. Wycheproof "acceptable" cases ----

def wycheproof_lines():
    with open(inside(KAT, "wycheproof_ed25519_test.json"), "r", encoding="utf-8") as f:
        data = json.load(f)
    out = ["# Verdict of nc_ed25519 for the Wycheproof cases whose result is \"acceptable\" (the file",
           "# leaves the decision to the implementation). The verdict is the one of libsodium, whose",
           "# rules nc_ed25519 documents; the OpenSSL verdict is shown for comparison.",
           "# Generated by src/ed25519/tools/gen_oracle_vectors.py (versions: see README.md).",
           "#",
           "# <tcId> <verdict: accept|reject> <flag> <openssl: accept|reject>"]
    n = 0
    for g in data["testGroups"]:
        pk = bytes.fromhex(g["publicKey"]["pk"])
        for t in g["tests"]:
            msg, sig = bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"])
            s, o = sodium_verify(pk, msg, sig), openssl_verify(pk, msg, sig)
            if t["result"] == "valid":
                assert s and o, t["tcId"]
            elif t["result"] == "invalid":
                assert not s and not o, t["tcId"]
            else:
                assert t["result"] == "acceptable" and len(t["flags"]) == 1
                flag = t["flags"][0]
                if flag == "SmallOrderPublicKey":
                    assert not s, t["tcId"]  # rule 4
                else:
                    assert flag == "MixedOrderPublicKey"
                    assert s == o, t["tcId"]  # the cofactorless equation decides
                out.append("%d %s %s %s" % (t["tcId"], word(s), flag, word(o)))
                n += 1
    assert n == 29
    return out


# ---- 2. ed25519-speccheck ----

# Row "LibSodium" of the results table in the README of ed25519-speccheck (V = accepted).
SPECCHECK_LIBSODIUM = "XXXVXXXXXXXX"
SPECCHECK_OPENSSL_3_0 = "VVVVXXXXXXXV"  # row "OpenSSL-3.0", shown for comparison
SPECCHECK_NOTE = [
    "S = 0, small-order A, small-order R",
    "small-order A, mixed-order R",
    "mixed-order A, small-order R",
    "mixed-order A and R, cofactorless and cofactored equation hold",
    "mixed-order A and R, only the cofactored equation holds",
    "mixed-order A, only the cofactored equation holds (and only if 8h is not reduced first)",
    "S > L",
    "S >> L (does not fit 253 bits)",
    "non-canonical small-order R, reduced before hashing",
    "non-canonical small-order R, not reduced before hashing",
    "non-canonical small-order A, reduced before hashing",
    "non-canonical small-order A, not reduced before hashing",
]


def speccheck_lines(srcdir):
    with open(inside(srcdir, "cases.json"), "r", encoding="utf-8") as f:
        cases = json.load(f)
    assert len(cases) == 12
    out = ["# The 12 test vectors of https://github.com/novifinancial/ed25519-speccheck (cases.json,",
           "# commit 65519336fda78a3d016e947df6d82848aca0c9da; Chalkias, Garillot, Nikolaenko: \"Taming",
           "# the many EdDSAs\", https://eprint.iacr.org/2020/1244). Fields copied unchanged. The verdict",
           "# is the row \"LibSodium\" of the results table in that repository's README; it was",
           "# reproduced with libsodium when this file was generated (gen_oracle_vectors.py).",
           "#",
           "# verify <public key> <message> <signature> <verdict: accept|reject> <openssl> # <index>: <condition>"]
    for i, c in enumerate(cases):
        pk, msg, sig = (bytes.fromhex(c[k]) for k in ("pub_key", "message", "signature"))
        want = SPECCHECK_LIBSODIUM[i] == "V"
        assert sodium_verify(pk, msg, sig) == want, i
        o = openssl_verify(pk, msg, sig)
        # OpenSSL 3.0 row of the table; later OpenSSL versions gave the same verdicts here
        assert o == (SPECCHECK_OPENSSL_3_0[i] == "V"), i
        out.append("verify %s %s %s %s %s # %d: %s" % (hx(pk), hx(msg), hx(sig), word(want), word(o), i,
                                                    SPECCHECK_NOTE[i]))
    return out


# ---- 3. crafted edge cases ----

def edge_lines():
    rng = random.Random(SEED + " edge")
    rb = lambda n: bytes(rng.getrandbits(8) for _ in range(n))  # noqa: E731
    out = ["# Crafted edge-case inputs for Ed25519 verification. SELF-GENERATED INPUTS, ORACLE VERDICTS:",
           "# the inputs are built by src/ed25519/tools/gen_oracle_vectors.py (fixed seed); the verdict",
           "# is the one libsodium gives (crypto_sign_verify_detached), which is also the verdict the",
           "# rules documented in include/nc_ed25519.h imply; the OpenSSL verdict is shown for comparison",
           "# (OpenSSL checks the same cofactorless equation but accepts small-order and some",
           "# non-canonical points).",
           "#",
           "# verify <public key> <message> <signature> <verdict: accept|reject> <openssl> # <what>"]

    def emit(pk, msg, sig, expect, what):
        s, o = sodium_verify(pk, msg, sig), openssl_verify(pk, msg, sig)
        if s != expect:
            raise SystemExit("libsodium disagrees with the documented rules: %s" % what)
        out.append("verify %s %s %s %s %s # %s" % (hx(pk), hx(msg), hx(sig), word(s), word(o), what))

    # the torsion subgroup: [L]Q for a point Q outside the prime-order subgroup
    y = 2
    while True:
        x = recover_x(y, 0)
        if x is not None:
            t8 = mul(L, (x, y))
            if mul(4, t8) != IDENT:
                break
        y += 1
    torsion = [mul(i, t8) for i in range(8)]
    assert mul(8, t8) == IDENT and len(set(torsion)) == 8

    def honest(seed, msg):
        a, prefix = expand(seed)
        pk = enc(mul(a, B))
        r = sha512_int(prefix, msg) % L
        rb_ = enc(mul(r, B))
        k = sha512_int(rb_, pk, msg) % L
        return pk, rb_ + ((r + k * a) % L).to_bytes(32, "little")

    # (a) an honest signature and simple manipulations of it
    seed, msg = rb(32), rb(40)
    pk, sig = honest(seed, msg)
    emit(pk, msg, sig, True, "honest signature")
    emit(pk, b"", honest(seed, b"")[1], True, "honest signature, empty message")
    s_int = int.from_bytes(sig[32:], "little")
    emit(pk, msg, sig[:32] + (s_int + L).to_bytes(32, "little"), False, "S + L (non-canonical S, same residue)")
    if s_int + 2 * L < 1 << 256:
        emit(pk, msg, sig[:32] + (s_int + 2 * L).to_bytes(32, "little"), False, "S + 2L")
    emit(pk, msg, sig[:32] + L.to_bytes(32, "little"), False, "S = L")
    emit(pk, msg, sig[:32] + (L - 1).to_bytes(32, "little"), False, "S = L - 1 (canonical, wrong)")
    emit(pk, msg, sig[:32] + bytes(32), False, "S = 0 (wrong)")
    emit(pk, msg, sig[:31] + bytes([sig[31] ^ 0x80]) + sig[32:], False, "sign bit of R flipped")
    emit(pk[:31] + bytes([pk[31] ^ 0x80]), msg, sig, False, "sign bit of A flipped (the point -A)")

    # (b) R = neutral element, honest A: S = k*a satisfies the cofactorless equation
    for i in range(3):
        seed, msg = rb(32), rb(10 + i)
        a, _ = expand(seed)
        pk = enc(mul(a, B))
        for renc, what in ((enc(IDENT), "canonical"), ((P + 1).to_bytes(32, "little"), "non-canonical y = p + 1"),
                           (enc(IDENT)[:31] + b"\x80", "x = 0 with sign bit 1")):
            k = sha512_int(renc, pk, msg) % L
            emit(pk, msg, renc + (k * a % L).to_bytes(32, "little"), False,
                 "R = neutral element (%s), S = k*a: cofactorless equation holds, small-order R" % what)

    # (c) R = [r]B + T with a torsion point T != 0, honest A: only the cofactored equation holds
    for i in range(1, 8):
        seed, msg = rb(32), rb(16)
        a, prefix = expand(seed)
        pk = enc(mul(a, B))
        r = sha512_int(prefix, msg) % L
        renc = enc(add(mul(r, B), torsion[i]))
        k = sha512_int(renc, pk, msg) % L
        emit(pk, msg, renc + ((r + k * a) % L).to_bytes(32, "little"), False,
             "mixed-order R = [r]B + T%d, honest A: only the cofactored equation holds" % i)

    # (d) mixed-order A = [a]B + T: the cofactorless equation holds iff [k]T = 0
    for i in range(1, 8):
        seed = rb(32)
        a, prefix = expand(seed)
        pk = enc(add(mul(a, B), torsion[i]))
        found = {True: None, False: None}
        ctr = 0
        while found[True] is None or found[False] is None:
            msg = b"mixed-order A %d %d" % (i, ctr)
            ctr += 1
            r = sha512_int(prefix, msg) % L
            renc = enc(mul(r, B))
            k = sha512_int(renc, pk, msg) % L
            holds = mul(k, torsion[i]) == IDENT
            if found[holds] is None:
                found[holds] = (msg, renc + ((r + k * a) % L).to_bytes(32, "little"))
        emit(pk, found[True][0], found[True][1], True,
             "mixed-order A = [a]B + T%d, [k]T = 0: cofactorless equation holds" % i)
        emit(pk, found[False][0], found[False][1], False,
             "mixed-order A = [a]B + T%d, [k]T != 0: only the cofactored equation holds" % i)

    # (e) mixed-order A and R whose torsion parts cancel: R = [r]B - [k]T
    for i in (1, 2, 4):
        seed = rb(32)
        a, prefix = expand(seed)
        pk = enc(add(mul(a, B), torsion[i]))
        ctr = 0
        while True:
            msg = b"cancelling torsion %d %d" % (i, ctr)
            ctr += 1
            r = sha512_int(prefix, msg) % L
            j = rng.randrange(1, 8)
            renc = enc(add(mul(r, B), torsion[j]))
            k = sha512_int(renc, pk, msg) % L
            if add(torsion[j], mul(k, torsion[i])) == IDENT:
                break
        emit(pk, msg, renc + ((r + k * a) % L).to_bytes(32, "little"), True,
             "mixed-order A and R, torsion parts cancel: cofactorless equation holds")

    # (f) small-order A in every encoding (canonical and not), with the signature
    #     R = neutral element, S = 0, and with R = A', S = 0
    seen = set()
    for t in torsion:
        encs = [enc(t)]
        if t[0] == 0:                      # x = 0: the sign bit may be set ("negative zero")
            encs.append((t[1] | (1 << 255)).to_bytes(32, "little"))
        if t[1] + P < 1 << 255:            # y < 19: the value y + p fits 255 bits
            encs.append(((t[1] + P) | ((t[0] & 1) << 255)).to_bytes(32, "little"))
            if t[0] == 0:
                encs.append(((t[1] + P) | (1 << 255)).to_bytes(32, "little"))
        for e in encs:
            if e in seen:
                continue
            seen.add(e)
            emit(e, b"small-order A", enc(IDENT) + bytes(32), False,
                 "small-order A (encoding %s), R = neutral element, S = 0" % e.hex()[:8])
            emit(e, b"small-order A", e + bytes(32), False,
                 "small-order A (encoding %s), R = A, S = 0" % e.hex()[:8])

    # (g) A that does not decode: non-canonical y of a point that is not of small order, and
    #     y without a point. The signature is an honest one of another key (nothing can verify).
    seed, msg = rb(32), rb(20)
    _, sig = honest(seed, msg)
    n_nc = 0
    for yy in range(19):
        for sign in (0, 1):
            x = recover_x(yy, sign)
            if x is None or mul(8, (x, yy)) == IDENT or (x == 0 and sign == 1):
                continue
            e = ((yy + P) | (sign << 255)).to_bytes(32, "little")
            emit(e, msg, sig, False, "A: non-canonical encoding y = p + %d of a point that is not of small order" % yy)
            n_nc += 1
    assert n_nc > 0
    n_off = 0
    yy = 2
    while n_off < 4:
        if recover_x(yy, 0) is None:
            emit(yy.to_bytes(32, "little"), msg, sig, False, "A: y = %d is not the y-coordinate of a point" % yy)
            n_off += 1
        yy += 1
    emit(b"\xff" * 32, msg, sig, False, "A: 32 bytes 0xff")

    # (h) R that does not decode, with S recomputed for that R (honest A)
    seed, msg = rb(32), rb(24)
    a, prefix = expand(seed)
    pk = enc(mul(a, B))
    r = sha512_int(prefix, msg) % L
    yy, n_off = 2, 0
    while n_off < 2:
        if recover_x(yy, 0) is None:
            renc = yy.to_bytes(32, "little")
            k = sha512_int(renc, pk, msg) % L
            emit(pk, msg, renc + ((r + k * a) % L).to_bytes(32, "little"), False,
                 "R: y = %d is not the y-coordinate of a point" % yy)
            n_off += 1
        yy += 1
    return out


# ---- 4. key pairs and signatures made by OpenSSL ----

def crosscheck_lines():
    rng = random.Random(SEED + " crosscheck")
    rb = lambda n: bytes(rng.getrandbits(8) for _ in range(n))  # noqa: E731
    out = ["# Ed25519 key pairs and signatures computed by OpenSSL (Python package \"cryptography\") and",
           "# compared with libsodium (PyNaCl) by src/ed25519/tools/gen_oracle_vectors.py: random seeds",
           "# (fixed generator seed), message lengths 0..200 and some longer ones. NOT standard vectors,",
           "# but not self-generated either: no value comes from libnewciphers.",
           "#",
           "# sign <seed> <public key> <message> <signature>"]
    lengths = list(range(0, 201)) + [255, 256, 257, 511, 512, 513, 1000, 1023, 1024, 1025, 2000]
    seeds = [bytes(32), b"\xff" * 32] + [rb(32) for _ in range(len(lengths) - 2)]
    for seed, n in zip(seeds, lengths):
        msg = rb(n)
        key = c_ed.Ed25519PrivateKey.from_private_bytes(seed)
        pk = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        sig = key.sign(msg)
        spk, ssk = nacl.bindings.crypto_sign_seed_keypair(seed)
        assert spk == pk and nacl.bindings.crypto_sign(msg, ssk)[:64] == sig
        assert sodium_verify(pk, msg, sig)
        out.append("sign %s %s %s %s" % (seed.hex(), pk.hex(), hx(msg), sig.hex()))
    return out


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    check = "--check" in sys.argv[1:]
    if len(args) != 1:
        raise SystemExit(__doc__)
    files = {
        "wycheproof_acceptable_verdicts.txt": wycheproof_lines(),
        "speccheck.txt": speccheck_lines(args[0]),
        "edge_oracle.txt": edge_lines(),
        "crosscheck_openssl.txt": crosscheck_lines(),
    }
    # PyNaCl does not expose the version string of the libsodium it bundles
    print("oracles: PyNaCl %s (bundled libsodium), cryptography %s (%s)" % (
        nacl.__version__, cryptography.__version__, ossl_backend.openssl_version_text()))
    bad = 0
    for name, lines in files.items():
        text = "\n".join(lines) + "\n"
        path = inside(KAT, name)
        n = sum(1 for ln in lines if not ln.startswith("#"))
        if check:
            with open(path, "r", encoding="ascii", newline="") as f:
                same = f.read() == text
            print("%s: %d lines, %s" % (name, n, "unchanged" if same else "DIFFERS"))
            bad += not same
        else:
            with open(path, "w", encoding="ascii", newline="\n") as f:
                f.write(text)
            print("%s: %d lines" % (name, n))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
