#!/usr/bin/env python3
"""Generate the algorithm table of nc_keys for C, Rust and Python from the public headers.

Usage (from anywhere):  python src/keys/tools/gen_algs.py

Reads   include/nc_<scheme>.h   (the *_PUBLICKEYBYTES / *_SECRETKEYBYTES macros)
Writes  include/nc_keys.h                      (only the block between the GENERATED markers)
        src/keys/nc_keys_alg_table.inc         (C table and compile-time size checks)
        src_rust/nc_keys/src/alg_table.rs      (Rust table)
        src_python/newciphers/keys/_alg_table.py (Python table)

Identifier stability: an identifier is  family * 0x100 + index , index counted from 1 in the
order in which the parameter sets appear in the header. Identifiers are part of the stored
formats of later layers (wrapped keys), so they must never change. The script therefore
refuses to run when an identifier that exists in the current Python table would get another
name; new parameter sets must be appended in the header order or the family list below must be
extended by hand.

Object identifiers: ONLY the ones the IETF has standardised (RFC 9935, RFC 9881, RFC 9909,
RFC 8410). Nothing else gets an OID here.
"""
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))

KEM, SIG, DH = "KEM", "SIG", "DH"

# (family id, scheme, kind). Families 0x01..0x0f: algorithms with an IETF encoding.
# 0x05..0x0f are reserved for further standardised algorithms and for the hybrid KEMs.
FAMILIES = [
    (0x01, "mlkem", KEM),
    (0x02, "mldsa", SIG),
    (0x03, "slhdsa", SIG),
    # 0x04: X25519 (no header needed, fixed sizes; added below)
    (0x10, "hqc", KEM),
    (0x11, "faest", SIG),
    (0x12, "mayo", SIG),
    (0x13, "uov", SIG),
    (0x14, "qruov", SIG),
    (0x15, "snova", SIG),
    (0x16, "mqom", SIG),
    (0x17, "sdith", SIG),
    (0x18, "sqisign", SIG),
]

NIST = "2.16.840.1.101.3.4"
# RFC 9935 section 3: id-alg-ml-kem-512/768/1024 = kems(4) 1/2/3
MLKEM_OID = {"512": NIST + ".4.1", "768": NIST + ".4.2", "1024": NIST + ".4.3"}
# RFC 9881 section 2: id-ml-dsa-44/65/87 = sigAlgs(3) 17/18/19
MLDSA_OID = {"44": NIST + ".3.17", "65": NIST + ".3.18", "87": NIST + ".3.19"}
# RFC 9909 section 3: id-slh-dsa-* = sigAlgs(3) 20..31 (pure SLH-DSA)
SLHDSA_OID = {
    "sha2_128s": 20, "sha2_128f": 21, "sha2_192s": 22, "sha2_192f": 23,
    "sha2_256s": 24, "sha2_256f": 25, "shake_128s": 26, "shake_128f": 27,
    "shake_192s": 28, "shake_192f": 29, "shake_256s": 30, "shake_256f": 31,
}
# RFC 8410 section 3: id-X25519 = 1.3.101.110
X25519_OID = "1.3.101.110"

# private-key formats inside PKCS#8
FMT_NONE, FMT_CHOICE, FMT_RAW, FMT_CURVE = "NONE", "SEED_CHOICE", "RAW", "CURVE"


def oid_der(dotted):
    parts = [int(x) for x in dotted.split(".")]
    out = []
    first = parts[0] * 40 + parts[1]
    for v in [first] + parts[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        out += reversed(enc)
    return bytes(out)


def read_header(scheme):
    path = os.path.join(ROOT, "include", "nc_%s.h" % scheme)
    text = open(path, encoding="utf-8").read()
    up = scheme.upper()
    pks = re.findall(r"#define\s+NC_%s_(\w+?)_PUBLICKEYBYTES\s+(\d+)" % up, text)
    sks = dict(re.findall(r"#define\s+NC_%s_(\w+?)_SECRETKEYBYTES\s+(\d+)" % up, text))
    rows = []
    for ps, pk in pks:
        if ps not in sks:
            sys.exit("no SECRETKEYBYTES for %s %s" % (scheme, ps))
        rows.append((ps, int(pk), int(sks[ps])))
    if not rows:
        sys.exit("no parameter sets found in " + path)
    return rows


def build():
    algs = []
    for fam, scheme, kind in FAMILIES:
        for idx, (ps, pk, sk) in enumerate(read_header(scheme), 1):
            low = ps.lower()
            a = {
                "id": fam * 0x100 + idx, "enum": "%s_%s" % (scheme.upper(), ps),
                "name": "%s_%s" % (scheme, low), "std": None, "kind": kind, "pk": pk, "sk": sk,
                "seed": 0, "fmt": FMT_NONE, "oid": None, "macro": "NC_%s_%s" % (scheme.upper(), ps),
            }
            if scheme == "mlkem":
                a.update(std="ML-KEM-" + ps, seed=64, fmt=FMT_CHOICE, oid=MLKEM_OID[ps])
            elif scheme == "mldsa":
                a.update(std="ML-DSA-" + ps, seed=32, fmt=FMT_CHOICE, oid=MLDSA_OID[ps])
            elif scheme == "slhdsa":
                h, s = low.split("_")
                a.update(std="SLH-DSA-%s-%s" % (h.upper(), s), fmt=FMT_RAW,
                         oid="%s.3.%d" % (NIST, SLHDSA_OID[low]))
            algs.append(a)
    algs.append({"id": 0x0401, "enum": "X25519", "name": "x25519", "std": "X25519", "kind": DH,
                 "pk": 32, "sk": 32, "seed": 0, "fmt": FMT_CURVE, "oid": X25519_OID, "macro": None})
    algs.sort(key=lambda a: a["id"])
    return algs


def check_stability(algs):
    path = os.path.join(ROOT, "src_python", "newciphers", "keys", "_alg_table.py")
    if not os.path.exists(path):
        return
    old = dict((int(i, 16), n) for i, n in
               re.findall(r"^\s*\((0x[0-9a-f]{4}), \"(\w+)\"", open(path, encoding="utf-8").read(), re.M))
    new = dict((a["id"], a["name"]) for a in algs)
    for i, n in old.items():
        if new.get(i) != n:
            sys.exit("identifier 0x%04x was %s and would become %s: identifiers must be stable"
                     % (i, n, new.get(i)))


def cbytes(b):
    return ", ".join("0x%02x" % x for x in b)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def gen_header_block(algs):
    lines = ["typedef enum nc_keys_alg {", "    NC_KEYS_ALG_NONE = 0,"]
    for a in algs:
        lines.append("    NC_KEYS_ALG_%s = 0x%04x,%s" % (a["enum"], a["id"],
                     "  /* %s */" % a["std"] if a["std"] else ""))
    lines[-1] = lines[-1].replace(",", "", 1)
    lines.append("} nc_keys_alg;")
    lines.append("#define NC_KEYS_ALG_COUNT %d /* number of algorithms in the table */" % len(algs))
    return "\n".join(lines) + "\n"


def gen_c(algs):
    o = ["/* GENERATED by src/keys/tools/gen_algs.py from include/nc_*.h - do not edit. */", ""]
    for a in algs:
        if a["oid"]:
            o.append("static const uint8_t OID_%s[] = {%s}; /* %s */" % (a["enum"], cbytes(oid_der(a["oid"])), a["oid"]))
    o.append("")
    o.append("static const nc_keys_alg_info NC_KEYS_ALGS[NC_KEYS_ALG_COUNT] = {")
    for a in algs:
        oid = ("OID_%s, sizeof OID_%s, \"%s\"" % (a["enum"], a["enum"], a["oid"])) if a["oid"] else "NULL, 0, NULL"
        o.append("    {NC_KEYS_ALG_%s, \"%s\", %s, NC_KEYS_KIND_%s, NC_KEYS_SKFMT_%s, %s, %d, %d, %d}," % (
            a["enum"], a["name"], ("\"%s\"" % a["std"]) if a["std"] else "NULL", a["kind"], a["fmt"], oid,
            a["pk"], a["sk"], a["seed"]))
    o.append("};")
    o.append("")
    o.append("/* The table must agree with the scheme headers (headers only: no link dependency). */")
    o.append("#ifdef NC_KEYS_ALG_SIZE_CHECKS")
    for a in algs:
        if a["macro"]:
            o.append("_Static_assert(%s_PUBLICKEYBYTES == %d && %s_SECRETKEYBYTES == %d, \"%s\");" % (
                a["macro"], a["pk"], a["macro"], a["sk"], a["name"]))
    o.append("#endif")
    return "\n".join(o) + "\n"


def gen_rust(algs):
    o = ["// GENERATED by src/keys/tools/gen_algs.py from include/nc_*.h - do not edit.", "",
         "use crate::alg::{AlgInfo, Kind, SkFormat};", "",
         "/// Stable algorithm identifiers (the same numbers as `nc_keys_alg` in the C library).",
         "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]", "#[repr(u16)]", "#[allow(missing_docs)]",
         "pub enum Alg {"]
    def camel(a):
        return "".join(p.capitalize() for p in a["name"].split("_"))
    for a in algs:
        o.append("    %s = 0x%04x," % (camel(a), a["id"]))
    o.append("}")
    o.append("")
    o.append("/// Every algorithm, ordered by identifier.")
    o.append("pub static ALGS: [AlgInfo; %d] = [" % len(algs))
    for a in algs:
        oid = "Some(&[%s])" % cbytes(oid_der(a["oid"])) if a["oid"] else "None"
        fmt = {"NONE": "None", "SEED_CHOICE": "SeedChoice", "RAW": "Raw", "CURVE": "Curve"}[a["fmt"]]
        kind = {"KEM": "Kem", "SIG": "Sig", "DH": "Dh"}[a["kind"]]
        # One field per line: the layout rustfmt gives these struct literals, so that
        # `cargo fmt --check` in CI passes on the generated file without an exclusion.
        o.append("    AlgInfo {")
        for field, value in (("alg", "Alg::" + camel(a)), ("name", "\"%s\"" % a["name"]),
                             ("std_name", ("Some(\"%s\")" % a["std"]) if a["std"] else "None"),
                             ("kind", "Kind::" + kind), ("sk_format", "SkFormat::" + fmt), ("oid", oid),
                             ("oid_text", ("Some(\"%s\")" % a["oid"]) if a["oid"] else "None"),
                             ("pk_len", "%d" % a["pk"]), ("sk_len", "%d" % a["sk"]),
                             ("seed_len", "%d" % a["seed"])):
            o.append("        %s: %s," % (field, value))
        o.append("    },")
    o.append("];")
    return "\n".join(o) + "\n"


def gen_py(algs):
    o = ['"""GENERATED by src/keys/tools/gen_algs.py from include/nc_*.h - do not edit."""', "",
         "# (id, name, standard name, kind, private-key format, OID text, OID DER content, pk, sk, seed)",
         "ALG_TABLE = ("]
    for a in algs:
        o.append("    (0x%04x, \"%s\", %s, \"%s\", \"%s\", %s, %s, %d, %d, %d)," % (
            a["id"], a["name"], ("\"%s\"" % a["std"]) if a["std"] else "None", a["kind"], a["fmt"],
            ("\"%s\"" % a["oid"]) if a["oid"] else "None",
            ("bytes.fromhex(\"%s\")" % oid_der(a["oid"]).hex()) if a["oid"] else "None",
            a["pk"], a["sk"], a["seed"]))
    o.append(")")
    return "\n".join(o) + "\n"


def main():
    algs = build()
    check_stability(algs)
    hpath = os.path.join(ROOT, "include", "nc_keys.h")
    h = open(hpath, encoding="utf-8").read()
    b, e = "/* BEGIN GENERATED ALGORITHM IDENTIFIERS (src/keys/tools/gen_algs.py) */\n", "/* END GENERATED ALGORITHM IDENTIFIERS */"
    i, j = h.index(b) + len(b), h.index(e)
    write(hpath, h[:i] + gen_header_block(algs) + h[j:])
    write(os.path.join(ROOT, "src", "keys", "nc_keys_alg_table.inc"), gen_c(algs))
    write(os.path.join(ROOT, "src_rust", "nc_keys", "src", "alg_table.rs"), gen_rust(algs))
    write(os.path.join(ROOT, "src_python", "newciphers", "keys", "_alg_table.py"), gen_py(algs))
    print("%d algorithms, %d with a standard OID" % (len(algs), sum(1 for a in algs if a["oid"])))


if __name__ == "__main__":
    main()
