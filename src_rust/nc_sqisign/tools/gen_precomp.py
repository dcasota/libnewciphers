#!/usr/bin/env python3
"""Convert the precomputed C tables of SQIsign (src/sqisign/upstream/src/precomp/ref/<variant>)
into Rust source files (src/precomp/<variant>.rs).

Usage (from the crate directory):  python tools/gen_precomp.py

The C files are preprocessed for the 64-bit radix, non-saturated ("ref") field representation,
exactly the configuration the C library is built with.  Every C constant is emitted as a flat
`[u64; N]` array holding the numbers of its initializer in order of appearance (an `ibz_t` is
`bitlen` followed by IBZ_NLIMBS limbs, an `fp_t` is NWORDS_FIELD limbs in the internal Montgomery
representation of the C code, `true`/`false` are 1/0).  The Rust code rebuilds the typed values
from these arrays (see `lvlx/precomp.rs`).  All `#define`d integers become `pub const NAME: usize`,
string defines become `&str`.  The modarith parameters of the field code (Nlimbs, Radix, Nbits,
Nbytes) are taken from gf/ref/<variant>/fp_<variant>_64.inc.

It also writes the level-specific field files src/gf/fp_<variant>.rs (see gen_fp_level).
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.dirname(HERE)
UP = os.path.join(CRATE, "..", "..", "src", "sqisign", "upstream", "src")
VARIANTS = ["p324_3", "p500_27", "p664_17"]


def preprocess(text):
    """Minimal C preprocessor: RADIX == 64, no SQISIGN_GF_IMPL_SAT* macros defined."""
    out = []
    stack = []  # entries: [parent_active, taken, active]

    def active():
        return all(s[2] for s in stack)

    def evaluate(cond):
        cond = cond.strip()
        if cond == "0":
            return False
        m = re.fullmatch(r"RADIX\s*==\s*(\d+)", cond)
        if m:
            return int(m.group(1)) == 64
        m = re.fullmatch(r"defined\((\w+)\)", cond)
        if m:
            if m.group(1).startswith("SQISIGN_GF_IMPL_SAT"):
                return False
            raise ValueError("unknown macro in condition: " + cond)
        raise ValueError("unknown condition: " + cond)

    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#if ") and not s.startswith("#ifndef"):
            v = evaluate(s[4:])
            stack.append([active(), v, v])
        elif s.startswith("#ifndef") or s.startswith("#ifdef"):
            stack.append([active(), True, True])  # include guards
        elif s.startswith("#elif"):
            top = stack[-1]
            if top[1]:
                top[2] = False
            else:
                v = evaluate(s[5:])
                top[1] = v
                top[2] = v
        elif s.startswith("#else"):
            top = stack[-1]
            top[2] = not top[1]
            top[1] = True
        elif s.startswith("#endif"):
            stack.pop()
        elif active():
            out.append(line)
    assert not stack
    return "\n".join(out)


def read(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def parse_defines(text, consts):
    for line in text.splitlines():
        m = re.match(r"\s*#define\s+(\w+)\s+(.+?)\s*$", line)
        if not m:
            continue
        name, val = m.group(1), m.group(2)
        if re.fullmatch(r"\d+", val):
            consts.append((name, int(val)))
        elif re.fullmatch(r'"[0-9a-fA-F]*"', val):
            consts.append((name, val))


def parse_tables(text, tables):
    # strip preprocessor lines and comments
    text = re.sub(r"//[^\n]*", "", text)
    text = "\n".join(l for l in text.splitlines() if not l.strip().startswith("#"))
    for m in re.finditer(r"const\s+(\w+)\s+(\w+)\s*((?:\[\d*\])*)\s*=\s*(.*?);", text, re.S):
        ctype, name, dims, init = m.groups()
        init = re.sub(r"\.(bitlen|limbs)\s*=", " ", init)
        toks = re.findall(r"[A-Za-z_0-9]+", init)
        vals = []
        for t in toks:
            if t == "true":
                vals.append(1)
            elif t == "false":
                vals.append(0)
            elif re.fullmatch(r"0[xX][0-9a-fA-F]+", t):
                vals.append(int(t, 16))
            elif re.fullmatch(r"\d+", t):
                vals.append(int(t))
            else:
                raise ValueError("unexpected token %r in %s" % (t, name))
        tables.append((ctype + dims, name, vals))


def gen(variant):
    consts, tables = [], []
    pdir = os.path.join(UP, "precomp", "ref", variant)
    for h in sorted(os.listdir(os.path.join(pdir, "include"))):
        parse_defines(preprocess(read(os.path.join(pdir, "include", h))), consts)
    for c in sorted(os.listdir(pdir)):
        if c.endswith(".c"):
            parse_tables(preprocess(read(os.path.join(pdir, c))), tables)
    inc = read(os.path.join(UP, "gf", "ref", variant, "fp_%s_64.inc" % variant))
    for key in ("Nlimbs", "Radix", "Nbits", "Nbytes"):
        m = re.search(r"#define\s+%s\s+(\d+)" % key, inc)
        consts.append(("FP_" + key.upper(), int(m.group(1))))
    m = re.search(r"^//\s*(0x[0-9a-fA-F]+)\s*$", inc, re.M)
    consts.append(("FP_P_HEX", '"%s"' % m.group(1)[2:]))

    seen = set()
    lines = [
        "// Generated by tools/gen_precomp.py from src/sqisign/upstream/src/precomp/ref/%s. Do not edit." % variant,
        "#![allow(dead_code, non_upper_case_globals, missing_docs)]",
        "#![cfg_attr(rustfmt, rustfmt_skip)]",
        "",
        'pub const VARIANT: &str = "%s";' % variant,
    ]
    for name, val in consts:
        if name in seen or name.endswith("_H"):
            continue
        seen.add(name)
        if isinstance(val, int):
            lines.append("pub const %s: usize = %d;" % (name, val))
        else:
            lines.append("pub const %s: &str = %s;" % (name, val))
    lines.append("")
    for ctype, name, vals in tables:
        lines.append("/// C: `const %s %s`" % (ctype, name))
        lines.append("pub static %s: [u64; %d] = [" % (name, len(vals)))
        for i in range(0, len(vals), 6):
            lines.append("    " + " ".join("0x%x," % v for v in vals[i : i + 6]))
        lines.append("];")
    out = os.path.join(CRATE, "src", "precomp", variant + ".rs")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("wrote", out, "(%d consts, %d tables)" % (len(seen), len(tables)))


def gen_fp_level(variant):
    """Level-specific field code (src/gf/fp_<variant>.rs): the constants of the modarith-generated
    fp_<variant>_64.inc (top limb of p + 1, R^2 mod p, the Montgomery forms of 1, 1/2 and 1/3) and a
    transliteration of its addition chain `modpro` (x -> x^((p-3)/4)).  The generic modarith routines
    themselves are in src/lvlx/gf/mod.rs."""
    inc = read(os.path.join(UP, "gf", "ref", variant, "fp_%s_64.inc" % variant))
    n = int(re.search(r"#define Nlimbs (\d+)", inc).group(1))

    def arr(pat):
        m = re.search(pat + r"\s*=\s*\{(.*?)\};", inc, re.S)
        vals = re.findall(r"0x[0-9a-fA-F]+", m.group(1))
        assert len(vals) == n, (pat, len(vals))
        return ", ".join(x.lower() for x in vals)

    ptop = re.search(r"spint p%d = (0x[0-9a-f]+)u;" % (n - 1), inc).group(1)
    body = re.search(r"static void modpro\(const spint \*w, spint \*z\) \{(.*?)\n\}", inc, re.S).group(1)
    out = []
    for line in body.strip().splitlines():
        line = line.strip()
        if re.match(r"spint \w+\[\d+\];", line):
            continue
        m = re.match(r"(\w+)\((.*)\);", line)
        f, a = m.group(1), [x.strip() for x in m.group(2).split(",")]
        if f == "modcpy":
            out.append("    let mut %s: L = *w;" % a[1] if a[0] == "w" else "    %s = %s;" % (a[1], a[0]))
        elif f == "modsqr":
            out.append("    %s = modsqr(&%s);" % (a[1], a[0]))
        elif f == "modmul":
            out.append("    %s = modmul(&%s, &%s);" % (a[2], a[0], a[1]))
        elif f == "modnsqr":
            out.append("    modnsqr(&mut %s, %s);" % (a[0], a[1]))
        else:
            raise ValueError("unexpected statement in modpro: " + line)
    # locals first assigned by "x = y;" need a declaration
    decl, lines = set(), []
    for l in out:
        m = re.match(r"    (\w+) = ", l)
        if m and m.group(1) not in decl and m.group(1) != "z":
            l = l.replace("    %s = " % m.group(1), "    let mut %s: L = " % m.group(1), 1)
        m2 = re.match(r"    (?:let mut )?(\w+)", l)
        if m2:
            decl.add(m2.group(1))
        lines.append(l)
    txt = "\n".join(lines).replace("let mut x: L = *w;", "let x: L = *w;")
    rs = """// Level-specific field code for %s, generated by tools/gen_precomp.py from
// src/sqisign/upstream/src/gf/ref/%s/fp_%s_64.inc (constants and the addition chain `modpro`).
// Do not edit. The generic modarith routines live in `lvlx/gf`.
#![cfg_attr(rustfmt, rustfmt_skip)]
#![allow(clippy::all)]

use super::imp::gf::modarith::{modmul, modnsqr, modsqr};

type L = [u64; %d];

/// Top limb of p + 1 (all lower limbs of p + 1 are zero).
pub(crate) const P_TOP: u64 = %s;
/// R^2 mod p (C: constant `c` in `nres`).
pub(crate) const NRES_C: L = [%s];
/// Montgomery representation of 1 (C: `ONE`).
pub(crate) const ONE: L = [%s];
/// Montgomery representation of 2^-1 (C: `TWO_INV`).
pub(crate) const TWO_INV: L = [%s];
/// Montgomery representation of 3^-1 (C: `THREE_INV`).
pub(crate) const THREE_INV: L = [%s];

/// Progenitor: z = w^((p-3)/4) (C: `modpro`).
pub(crate) fn modpro(w: &L, z: &mut L) {
%s
}
""" % (variant, variant, variant, n, ptop, arr(r"const spint c\[\d+\]"), arr(r"const fp_t ONE"),
       arr(r"static const fp_t TWO_INV"), arr(r"static const fp_t THREE_INV"), txt)
    rs = (rs.replace("    z = ", "    *z = ").replace("modnsqr(&mut z,", "modnsqr(z,").replace("&z)", "&*z)")
          .replace("&z,", "&*z,").replace("= z;", "= *z;"))
    out_path = os.path.join(CRATE, "src", "gf", "fp_%s.rs" % variant)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(rs)
    print("wrote", out_path)


if __name__ == "__main__":
    for v in VARIANTS:
        gen(v)
        gen_fp_level(v)
