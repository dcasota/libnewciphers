#!/usr/bin/env python3
"""Extract the example keys of RFC 9935, RFC 9881, RFC 9909 and RFC 8410 into tests/kat/keys/.

Usage:  python -I extract_rfc_vectors.py <dir with rfc9935.txt rfc9881.txt rfc9909.txt rfc8410.txt> <tests/kat/keys>

The RFC text files are the ones served by https://www.rfc-editor.org/rfc/rfcNNNN.txt . Every PEM
block is copied verbatim (only the indentation of the RFC text is removed); the blocks are
identified by their position in the document (0 = first "-----BEGIN" block). Nothing is
computed, with one exception that is labelled as such: RFC 8410 has no stand-alone X25519 key,
only a certificate (section 10.2); its SubjectPublicKeyInfo (44 octets at offset 115 of the
certificate, as the RFC's own dump shows) is cut out and written as a PEM block.

Writes the files and the manifest rfc.txt (format: see tests/kat/keys/README.md).
"""
import base64
import os
import re
import sys

M512, M768, M1024 = "mlkem_512", "mlkem_768", "mlkem_1024"
D44, D65, D87 = "mldsa_44", "mldsa_65", "mldsa_87"

# (document, block index) -> (file, kind, alg, form, expect, paired public key file, note)
PLAN = []


def std_examples(doc, algs, note):
    i = 0
    for alg in algs:
        for form in ("seed", "expanded", "both"):
            PLAN.append((doc, i, "%s/%s_%s.pem" % (doc, alg, form), "priv", alg, form, "ok",
                         "%s/%s_pub.pem" % (doc, alg), "%s appendix C.1" % note))
            i += 1
    for alg in algs:
        PLAN.append((doc, i, "%s/%s_pub.pem" % (doc, alg), "pub", alg, "-", "ok", "-", "%s appendix C.2" % note))
        i += 1
    return i + 3  # three certificates (appendix C.3) are skipped


n = std_examples("rfc9935", (M512, M768, M1024), "RFC 9935")
for j, (form, why) in enumerate((("both", "seed and expandedKey inconsistent"),
                                 ("expanded", "mutated s_0, valid H(ek): only a pairwise test fails"),
                                 ("expanded", "mutated H(ek)"),
                                 ("both", "seed and expandedKey differ only in z"))):
    PLAN.append(("rfc9935", n + j, "rfc9935/bad_mlkem_512_%d.pem" % (j + 1), "priv", M512, form, "mismatch",
                 "-", "RFC 9935 appendix C.4.1 example %d: %s" % (j + 1, why)))

n = std_examples("rfc9881", (D44, D65, D87), "RFC 9881")
for j, (form, why) in enumerate((("both", "seed and expandedKey inconsistent"),
                                 ("expanded", "tr does not match the public key"),
                                 ("expanded", "t0 does not match s1, s2"))):
    PLAN.append(("rfc9881", n + j, "rfc9881/bad_mldsa_44_%d.pem" % (j + 1), "priv", D44, form, "mismatch",
                 "-", "RFC 9881 appendix C.4 example %d: %s" % (j + 1, why)))

PLAN += [
    ("rfc9909", 0, "rfc9909/slhdsa_sha2_128s_pub.pem", "pub", "slhdsa_sha2_128s", "-", "ok", "-", "RFC 9909 appendix C.1"),
    ("rfc9909", 1, "rfc9909/slhdsa_sha2_128s_priv.pem", "priv", "slhdsa_sha2_128s", "raw", "ok",
     "rfc9909/slhdsa_sha2_128s_pub.pem", "RFC 9909 appendix C.2"),
    # RFC 8410: the Ed25519 examples (private key D4EE..5842, public key 19BF..66E1; section 10.3
    # says the second private-key example is "the same Ed25519 private key encoded with an
    # attribute and the public key")
    ("rfc8410", 3, "rfc8410/ed25519_pub.pem", "pub", "ed25519", "-", "ok", "-", "RFC 8410 section 10.1 (Ed25519)"),
    ("rfc8410", 5, "rfc8410/ed25519_priv.pem", "priv", "ed25519", "raw", "ok", "rfc8410/ed25519_pub.pem",
     "RFC 8410 section 10.3 (Ed25519, v1)"),
    ("rfc8410", 6, "rfc8410/ed25519_priv_attr_pub.pem", "priv", "ed25519", "raw", "attrs", "rfc8410/ed25519_pub.pem",
     "RFC 8410 section 10.3 (Ed25519, v2 with attributes and publicKey)"),
    ("rfc8410", 7, "rfc8410/invalid_ber_indefinite.pem", "priv", "-", "-", "format", "-",
     "RFC 8410 appendix A: BER with indefinite lengths (valid BER, not DER; this library reads DER only)"),
    ("rfc8410", 8, "rfc8410/invalid_x25519_explicit_pub.pem", "priv", "-", "-", "format", "-",
     "RFC 8410 appendix A: X25519 key of the 'incorrect keys' list; publicKey is tagged 0xA1 (EXPLICIT) instead of 0x81"),
    ("rfc8410", 9, "rfc8410/invalid_ed25519_short_1.pem", "priv", "-", "-", "format", "-",
     "RFC 8410 appendix A: wrong public key length (first octet removed), publicKey tagged 0xA1"),
    ("rfc8410", 10, "rfc8410/invalid_ed25519_short_2.pem", "priv", "-", "-", "format", "-",
     "RFC 8410 appendix A: wrong public key length (last octet removed), publicKey tagged 0xA1"),
]


def inside(base, *parts):
    """Path of base/parts... with links and '..' resolved; stops if it is not inside base.
    Every file this script reads or writes is named through this function, so that no name
    (from the command line, a directory listing or a vector file) can lead out of the
    directories given on the command line."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        raise SystemExit("refusing to use %r: it is outside %r" % (path, base))
    return path


def blocks(srcdir, name):
    out, cur = [], None
    with open(inside(srcdir, os.path.basename(name)), "r", encoding="utf-8-sig") as f:
        text = f.read()
    for line in text.split("\n"):
        s = line.strip()
        if s.startswith("-----BEGIN "):
            cur = [s]
        elif cur is not None:
            cur.append(s)
            if s.startswith("-----END "):
                out.append(cur)
                cur = None
    return out


def main():
    src, dst = sys.argv[1], sys.argv[2]
    docs = {}
    manifest = ["# file kind alg form expect pair # source",
                "# extracted by src/keys/tools/extract_rfc_vectors.py from https://www.rfc-editor.org/rfc/rfcNNNN.txt"]
    for doc, idx, name, kind, alg, form, expect, pair, note in PLAN:
        if doc not in docs:
            docs[doc] = blocks(src, doc + ".txt")
        b = docs[doc][idx]
        want = "PUBLIC KEY" if kind == "pub" else "PRIVATE KEY"
        if b[0] != "-----BEGIN %s-----" % want:
            sys.exit("%s block %d is %s" % (doc, idx, b[0]))
        if not re.fullmatch(r"-----END %s------?" % want, b[-1]):
            sys.exit("%s block %d ends with %s" % (doc, idx, b[-1]))
        path = inside(dst, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="ascii", newline="\n") as f:
            f.write("\n".join(b) + "\n")
        manifest.append("%s %s %s %s %s %s # %s" % (name, kind, alg, form, expect, pair, note))

    # the one derived file: SubjectPublicKeyInfo of the X25519 certificate in RFC 8410 section 10.2
    cert = docs["rfc8410"][4]
    assert cert[0] == "-----BEGIN CERTIFICATE-----"
    der = base64.b64decode("".join(cert[1:-1]), validate=True)
    spki = der[115:115 + 44]
    assert spki[:2] == b"\x30\x2a" and len(der) == 304
    b64 = base64.b64encode(spki).decode()
    name = "rfc8410/x25519_pub_from_cert.pem"
    with open(inside(dst, name), "w", encoding="ascii", newline="\n") as f:
        f.write("-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % b64)
    manifest.append("%s pub x25519 - ok - # RFC 8410 section 10.2: SubjectPublicKeyInfo cut out of the "
                    "X25519 certificate (offset 115, 44 octets), re-armoured as PEM" % name)
    with open(inside(dst, "rfc.txt"), "w", encoding="ascii", newline="\n") as f:
        f.write("\n".join(manifest) + "\n")
    print("%d files" % (len(PLAN) + 1))


if __name__ == "__main__":
    main()
