"""Convert the precomputed C tables of SQIsign (src/sqisign/upstream/src/precomp/ref/<variant>)
into Python modules newciphers/sqisign/precomp/lvl{1,3,5}.py.

Run from anywhere:   python -m newciphers.sqisign.gen_precomp     (from src_python)
or                   python gen_precomp.py

Nothing is typed by hand: the script runs a tiny C preprocessor over the upstream files
(selecting the RADIX == 64, non-saturated "ref" field representation the library builds),
parses the brace initialisers and writes plain Python literals.

Conventions of the output
  * GF(p) elements: canonical integers in [0, p) (the C tables hold Montgomery residues in an
    unsaturated radix; they are converted here).  GF(p^2) elements: tuples (re, im).
  * ibz_t constants: tuples (value, bitlen) -- the C big integers carry a bit-length bound that
    influences how many PRNG bytes later sampling consumes, so it is kept.
  * structs/arrays: nested lists in declaration order.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
UPSTREAM = os.path.normpath(os.path.join(HERE, "..", "..", "..", "src", "sqisign", "upstream", "src"))

LEVELS = {1: "p324_3", 3: "p500_27", 5: "p664_17"}


def preprocess(text, defines):
    """Minimal preprocessor: #if/#elif/#else/#endif with `RADIX == n`, `defined(X)`, `0`."""
    out = []
    stack = []  # entries: [parent_active, any_taken, active]

    def ev(expr):
        expr = expr.strip()
        expr = re.sub(r"defined\s*\(\s*(\w+)\s*\)", lambda m: "1" if m.group(1) in defines else "0", expr)
        expr = re.sub(r"[A-Za-z_]\w*", lambda m: str(defines.get(m.group(0), 0)), expr)
        expr = expr.replace("&&", " and ").replace("||", " or ")
        return bool(eval(expr, {"__builtins__": {}}, {}))

    active = True
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#"):
            d = s[1:].strip()
            if d.startswith("ifndef"):
                stack.append([active, None, None])
                name = d[6:].strip()
                taken = active and name not in defines
                stack[-1][1] = taken
                active = taken
            elif d.startswith("ifdef"):
                stack.append([active, None, None])
                name = d[5:].strip()
                taken = active and name in defines
                stack[-1][1] = taken
                active = taken
            elif d.startswith("if"):
                stack.append([active, None, None])
                taken = active and ev(d[2:])
                stack[-1][1] = taken
                active = taken
            elif d.startswith("elif"):
                parent, any_taken, _ = stack[-1]
                if parent and not any_taken and ev(d[4:]):
                    stack[-1][1] = True
                    active = True
                else:
                    active = False
            elif d.startswith("else"):
                parent, any_taken, _ = stack[-1]
                active = parent and not any_taken
                stack[-1][1] = True
            elif d.startswith("endif"):
                active = stack.pop()[0]
            elif d.startswith("define") and active:
                m = re.match(r"define\s+(\w+)\s+(.*)$", d)
                if m:
                    out.append(("define", m.group(1), m.group(2).strip()))
            continue
        if active:
            out.append(("text", line))
    return out


def read_defines(path, defines):
    res = {}
    with open(path, encoding="utf-8-sig") as f:
        for item in preprocess(f.read(), defines):
            if item[0] == "define":
                name, val = item[1], item[2]
                val = re.sub(r"/\*.*?\*/|//.*$", "", val).strip()
                if re.fullmatch(r"-?\d+", val):
                    res[name] = int(val)
                elif re.fullmatch(r"0x[0-9a-fA-F]+", val):
                    res[name] = int(val, 16)
                elif re.fullmatch(r'"[0-9a-fA-F]+"', val):
                    res[name] = int(val[1:-1], 16)
    return res


TOKEN = re.compile(r"\s*(\{|\}|,|;|=|\.\w+|0x[0-9a-fA-F]+|\d+|\w+)")


def parse_initialisers(path, defines):
    """Returns {name: nested value}.  ibz_t initialisers become ('ibz', bitlen, [limbs])."""
    with open(path, encoding="utf-8-sig") as f:
        items = preprocess(f.read(), defines)
    text = "\n".join(i[1] for i in items if i[0] == "text")
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//.*", "", text)
    res = {}
    for m in re.finditer(r"const\s+\w+\s+(\w+)\s*(\[\d*\])?\s*=", text):
        name = m.group(1)
        pos = m.end()
        toks = []
        while True:
            t = TOKEN.match(text, pos)
            if not t:
                raise ValueError("cannot tokenise %s near %r" % (path, text[pos:pos + 40]))
            pos = t.end()
            if t.group(1) == ";":
                break
            toks.append(t.group(1))
        idx = 0

        def value():
            nonlocal idx
            t = toks[idx]
            if t == "{":
                idx += 1
                elems = []
                fields = {}
                while toks[idx] != "}":
                    if toks[idx].startswith("."):
                        fname = toks[idx][1:]
                        assert toks[idx + 1] == "="
                        idx += 2
                        fields[fname] = value()
                    else:
                        elems.append(value())
                    if toks[idx] == ",":
                        idx += 1
                idx += 1
                if fields:
                    assert set(fields) == {"bitlen", "limbs"} and not elems, fields
                    return ("ibz", fields["bitlen"], fields["limbs"])
                return elems
            idx += 1
            if t == "true":
                return True
            if t == "false":
                return False
            return int(t, 0)

        res[name] = value()
        assert idx == len(toks), (name, idx, len(toks))
    return res


def field_shape(variant):
    """(number of limbs, bits per limb) of the unsaturated 64-bit field representation."""
    inc = os.path.join(UPSTREAM, "gf", "ref", variant, "fp_%s_64.inc" % variant)
    with open(inc, encoding="utf-8-sig") as f:
        s = f.read()
    m = re.search(r"a\[(\d+)\] = \(\(a\[\d+\] << n\)\) \| \(a\[\d+\] >> \((\d+)u - n\)\);", s)
    return int(m.group(1)) + 1, int(m.group(2))


def convert(level):
    variant = LEVELS[level]
    pdir = os.path.join(UPSTREAM, "precomp", "ref", variant)
    defines = {"RADIX": 64}
    consts = {}
    for h in ("ec_params.h", "encoded_sizes.h", "fp_constants.h", "quaternion_constants.h", "torsion_constants.h"):
        consts.update(read_defines(os.path.join(pdir, "include", h), defines))
    nlimbs, w = field_shape(variant)
    assert nlimbs == consts["NWORDS_FIELD"]
    p = consts["QUAT_P_HEX"]
    R = 1 << (w * nlimbs)
    Rinv = pow(R, -1, p)

    def conv(x, in_field_file):
        if isinstance(x, tuple) and x[0] == "ibz":
            _, bitlen, limbs = x
            n = (bitlen + 63) // 64
            v = sum(l << (64 * i) for i, l in enumerate(limbs[:n]))
            v &= (1 << bitlen) - 1  # value is bitlen bits in two's complement
            if v >> (bitlen - 1):
                v -= 1 << bitlen
            # the remaining limbs must be the sign extension
            ext = (1 << 64) - 1 if v < 0 else 0
            assert all(l == ext for l in limbs[n:]), "non-canonical ibz constant"
            return (v, bitlen)
        if isinstance(x, list):
            if in_field_file and len(x) == nlimbs and all(isinstance(e, int) and not isinstance(e, bool) for e in x):
                v = sum(l << (w * i) for i, l in enumerate(x))
                return v * Rinv % p
            return [conv(e, in_field_file) for e in x]
        return x

    data = {}
    for cfile, is_field in (("ec_params.c", False), ("e0_basis.c", True), ("torsion_constants.c", False),
                            ("quaternion_data.c", False), ("endomorphism_action.c", True)):
        for name, val in parse_initialisers(os.path.join(pdir, cfile), defines).items():
            data[name] = conv(val, is_field)

    # fp2 elements are [re, im] lists of ints -> tuples
    def fp2ify(x):
        if isinstance(x, list):
            if len(x) == 2 and all(isinstance(e, int) and not isinstance(e, bool) for e in x):
                return tuple(x)
            return [fp2ify(e) for e in x]
        return x

    for k in ("BASIS_E0_PX", "BASIS_E0_QX"):
        data[k] = fp2ify(data[k])
    cwe = data["CURVE_WITH_ENDOMORPHISMS"]
    cwe[0] = fp2ify(cwe[0])  # curve
    cwe[1] = fp2ify(cwe[1])  # basis_even
    assert p == (data["p_cofactor_for_2f"][0] << consts["TORSION_EVEN_POWER"]) - 1
    assert data["QUATALG_PINFTY"][0][0] == p

    out = os.path.join(HERE, "precomp", "lvl%d.py" % level)
    with open(out, "w", encoding="ascii", newline="\n") as f:
        f.write('"""SQIsign level %d (%s): precomputed constants.\n\n' % (level, variant))
        f.write("GENERATED by newciphers/sqisign/gen_precomp.py from src/sqisign/upstream/src/precomp/ref/%s -- do not edit.\n" % variant)
        f.write('"""\n\n')
        f.write("VARIANT = %r\n" % variant)
        f.write("P = %#x\n" % p)
        for k in sorted(consts):
            if k in ("NWORDS_FIELD",):
                continue
            v = consts[k]
            f.write("%s = %s\n" % (k, ("%#x" % v) if v > 1 << 32 else v))
        f.write("\n")
        for k in sorted(data):
            f.write("%s = %s\n\n" % (k, pyrepr(data[k])))
    return out


def pyrepr(x):
    if isinstance(x, bool):
        return repr(x)
    if isinstance(x, int):
        return ("%#x" % x) if abs(x) > 1 << 32 and x > 0 else repr(x)
    if isinstance(x, tuple):
        return "(" + ", ".join(pyrepr(e) for e in x) + ("," if len(x) == 1 else "") + ")"
    return "[" + ", ".join(pyrepr(e) for e in x) + "]"


def main():
    for level in LEVELS:
        print("wrote", convert(level))


if __name__ == "__main__":
    main()
