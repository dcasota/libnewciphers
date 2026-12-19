#!/usr/bin/env python3
"""Derive the native binding of the Python package from ``include/nc_<scheme>.h``.

Writes two files that belong together (they carry the same API hash):

* ``--py-out``  ``newciphers/_native/_spec.py``: for every public C function the role of each
  parameter (input, output, length, ...) and where each buffer length comes from;
* ``--c-out``   ``nc_native_exports.c``: compiled into the shared library. It holds a table
  name -> function pointer, a table of the integer macros and structure sizes as the compiler
  sees them, and one typed function-pointer assignment per function, so that the C compiler
  rejects the build if this script misread a prototype.

Only the standard library and a C preprocessor (``cc -E``) are needed. The script stops with an
error, and writes nothing, when it meets a declaration it does not fully understand.

    python gen_bindings.py --check           # are the generated files up to date?
"""

import argparse
import hashlib
import os
import pprint
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rules  # noqa: E402

GENERATOR_VERSION = 1
SCHEMES = ("mlkem", "mldsa", "slhdsa", "hqc", "faest", "mayo", "uov", "qruov", "snova", "mqom",
           "sdith", "sqisign", "ascon", "rijndael256", "wgcm", "accordion")


class GenError(Exception):
    pass


# --------------------------------------------------------------------------- reading headers
def find_cc(cc):
    for cand in ([cc] if cc else []) + [os.environ.get("CC"), "gcc", "cc", "clang"]:
        if cand and shutil.which(cand):
            return shutil.which(cand)
    raise GenError("no C compiler found (set CC or pass --cc); it is needed for 'cc -E'")


def preprocess(cc, include_dir, header):
    # The header is named on stdin and the include directory is the working directory, so no
    # path (possibly with non-ASCII characters) appears on the compiler's command line.
    r = subprocess.run([cc, "-E", "-P", "-I", ".", "-x", "c", "-"], input='#include "%s"\n' % header,
                       capture_output=True, text=True, cwd=include_dir)
    if r.returncode != 0:
        raise GenError("preprocessing %s failed:\n%s" % (header, r.stderr))
    return r.stdout


def strip_comments(text):
    return re.sub(r"/\*.*?\*/", " ", text, flags=re.S)


def header_macros(path):
    """Object-like NC_* macros with a body, in file order (include guards have no body)."""
    with open(path, encoding="utf-8") as f:
        text = strip_comments(f.read()).replace("\\\n", " ")
    names = []
    for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+(NC_[A-Za-z0-9_]+)(\(?)(.*)$", text, flags=re.M):
        name, paren, body = m.group(1), m.group(2), m.group(3).strip()
        if paren or not body or name in rules.SKIP_MACROS or name in names:
            continue
        names.append(name)
    return names


_ARRAY_EXPR = re.compile(r"^[0-9+\-*/() ]+$")


def const_int(expr):
    expr = expr.strip()
    if not _ARRAY_EXPR.match(expr):
        raise GenError("array size is not a plain integer expression: %r" % expr)
    return int(eval(expr.replace("/", "//"), {"__builtins__": {}}, {}))  # digits and operators only


def parse_header(scheme, text):
    """Return (functions, structs, enums) declared with an nc_ name in the preprocessed text."""
    text = re.sub(r"\s+", " ", text)
    structs, enums = {}, {}

    def take_typedef(m):
        kind, body, name = m.group(1), m.group(2), m.group(3)
        if not name.startswith("nc_"):
            return " "
        if kind == "enum":
            value, items = -1, []
            for item in filter(None, (x.strip() for x in body.split(","))):
                if "=" in item:
                    ident, v = (x.strip() for x in item.split("=", 1))
                    value = const_int(v)
                else:
                    ident, value = item, value + 1
                items.append((ident, value))
            enums[name] = items
        else:
            fields = []
            for decl in filter(None, (x.strip() for x in body.split(";"))):
                fm = re.match(r"^(uint8_t|uint16_t|uint32_t|uint64_t|int|unsigned|size_t) (\w+)(?:\[(.+)\])?$", decl)
                if not fm:
                    raise GenError("%s: unsupported field %r in struct %s" % (scheme, decl, name))
                fields.append((fm.group(2), fm.group(1), const_int(fm.group(3)) if fm.group(3) else 0))
            structs[name] = fields
        return " "

    text = re.sub(r"typedef (struct|enum)(?: \w+)? ?\{(.*?)\} ?(\w+) ?;", take_typedef, text)
    text = re.sub(r"typedef [^;{}]*;", " ", text)  # remaining typedefs (function pointers, system types)

    functions = []
    seen = set()
    text = re.sub(r"\s+", " ", text.replace("__extension__", " "))
    for m in re.finditer(r"(?:^|(?<=[;}])) ?([A-Za-z_][\w \*]*?) ?\b(nc_\w+) ?\(([^()]*)\) ?;", text):
        ret, name, params = m.group(1).strip(), m.group(2), m.group(3).strip()
        if name in seen:
            continue
        seen.add(name)
        if ret not in ("int", "void"):
            raise GenError("%s: unsupported return type %r of %s" % (scheme, ret, name))
        plist = []
        if params and params != "void":
            for p in params.split(","):
                pm = re.match(r"^(const )?(\w+) ?(\*?) ?(\w+)(?: ?\[ ?(\d+) ?\])?$", p.strip())
                if not pm:
                    raise GenError("%s: cannot parse parameter %r of %s" % (scheme, p.strip(), name))
                plist.append({"const": bool(pm.group(1)), "type": pm.group(2), "ptr": bool(pm.group(3)),
                              "name": pm.group(4), "array": int(pm.group(5)) if pm.group(5) else None})
        functions.append({"name": name, "ret": ret, "params": plist})
    # nothing with an nc_ name and a parameter list may be left unparsed
    mentioned = set(re.findall(r"\b(nc_\w+) ?\(", text))
    missing = mentioned - seen
    if missing:
        raise GenError("%s: declarations not understood: %s" % (scheme, ", ".join(sorted(missing))))
    return functions, structs, enums


# ------------------------------------------------------------------------- classification
def ctype_of(p):
    """The parameter's C type as it appears in a function-pointer type."""
    if p["array"] is not None or p["ptr"]:
        return "%s%s *" % ("const " if p["const"] else "", p["type"])
    return p["type"]


def resolve(expr, prefix, macros, where):
    if isinstance(expr, int):
        return expr
    if isinstance(expr, str):
        if expr.startswith("@"):
            if prefix is None:
                raise GenError("%s: '%s' used outside a parameter set" % (where, expr))
            expr = prefix + "_" + expr[1:]
        if expr not in macros:
            raise GenError("%s: macro %s is not defined in the headers" % (where, expr))
        return expr
    if isinstance(expr, tuple):
        if expr[0] in ("len", "arg"):
            return expr
        if expr[0] in ("add", "sub"):
            return (expr[0], resolve(expr[1], prefix, macros, where), resolve(expr[2], prefix, macros, where))
    raise GenError("%s: bad size expression %r" % (where, expr))


def classify(scheme, fn, ps_prefixes, macros, structs, enums):
    name = fn["name"]
    head = "nc_%s_" % scheme
    if not name.startswith(head):
        raise GenError("%s does not start with %s" % (name, head))
    rest = name[len(head):]
    # longest parameter-set prefix
    ps, prefix = None, None
    for cand in sorted(ps_prefixes, key=len, reverse=True):
        low = cand[len("NC_%s_" % scheme.upper()):].lower()
        if rest.startswith(low + "_"):
            ps, prefix = low, cand
            break
    method = rest[len(ps) + 1:] if ps else rest

    prules = {}
    for r_scheme, r_re, r_map in rules.RULES:
        if r_scheme == scheme and re.fullmatch(r_re, rest):
            for k, v in r_map.items():
                prules.setdefault(k, v)
    params = fn["params"]
    by_name = {p["name"]: p for p in params}
    unused = set(prules) - set(by_name)
    if unused:
        raise GenError("%s: rule for unknown parameter(s) %s" % (name, ", ".join(sorted(unused))))

    def is_buf(p):
        return p["type"] == "uint8_t" and (p["ptr"] or p["array"] is not None)

    out = []
    for p in params:
        pn, where = p["name"], "%s(%s)" % (name, p["name"])
        rule = prules.get(pn)
        if is_buf(p):
            lenp = by_name.get(pn + "len")
            if p["const"]:  # ---- input buffer
                if rule is not None:
                    if rule[0] not in ("fix", "opt"):
                        raise GenError("%s: an input buffer needs a 'fix' or 'opt' rule" % where)
                    out.append(("in", pn, resolve(rule[1], prefix, macros, where), rule[0] == "opt"))
                elif p["array"] is not None:
                    out.append(("in", pn, p["array"], False))
                elif lenp is not None and lenp["type"] == "size_t" and not lenp["ptr"]:
                    out.append(("in", pn, None, False))
                elif any(r[0] in ("lenof", "count") and r[1] == pn for r in prules.values()):
                    out.append(("in", pn, None, False))
                elif ps and pn in rules.PS_SIZES:
                    out.append(("in", pn, resolve(rules.PS_SIZES[pn], prefix, macros, where), False))
                else:
                    raise GenError("%s: no length rule for this input buffer; add one to rules.py" % where)
            else:           # ---- output buffer
                lenptr = lenp["name"] if (lenp is not None and lenp["type"] == "size_t" and lenp["ptr"]) else None
                if rule is not None:
                    if rule[0] != "cap":
                        raise GenError("%s: an output buffer needs a 'cap' rule" % where)
                    cap = resolve(rule[1], prefix, macros, where)
                elif p["array"] is not None:
                    cap = p["array"]
                elif lenp is not None and lenp["type"] == "size_t" and not lenp["ptr"]:
                    cap = ("arg", lenp["name"])
                elif ps and pn in rules.PS_SIZES:
                    cap = resolve(rules.PS_SIZES[pn], prefix, macros, where)
                else:
                    raise GenError("%s: no capacity rule for this output buffer; add one to rules.py" % where)
                out.append(("out", pn, cap, lenptr))
        elif p["type"] == "size_t" and p["ptr"]:
            target = by_name.get(pn[:-3]) if pn.endswith("len") else None
            if target is None or not is_buf(target) or target["const"]:
                raise GenError("%s: size_t* that is not the length of an output buffer" % where)
            out.append(("outlen", pn, target["name"]))
        elif p["type"] == "size_t":
            target = by_name.get(pn[:-3]) if pn.endswith("len") else None
            if rule is not None and rule[0] == "lenof":
                out.append(("len", pn, rule[1]))
            elif rule is not None and rule[0] == "count":
                out.append(("count", pn, rule[1], resolve(rule[2], prefix, macros, where)))
            elif rule is not None and rule[0] == "max":
                out.append(("size", pn, resolve(rule[1], prefix, macros, where)))
            elif rule is not None:
                raise GenError("%s: bad rule %r for a size_t" % (where, rule))
            elif target is not None and is_buf(target) and target["const"]:
                out.append(("len", pn, target["name"]))
            elif target is not None and is_buf(target):
                out.append(("size", pn, None))
            else:
                raise GenError("%s: size_t with unknown meaning; add a rule to rules.py" % where)
        elif not p["ptr"] and (p["type"] == "int" or p["type"] in enums):
            if rule is not None:
                raise GenError("%s: no rule is defined for integer parameters" % where)
            out.append(("int", pn))
        elif p["ptr"] and p["type"] in structs:
            out.append(("struct", pn, p["type"], p["const"]))
        else:
            raise GenError("%s: unsupported parameter type %r" % (where, ctype_of(p)))

    # cross-checks: every expression refers to an existing input of the right kind
    kinds = {e[1]: e[0] for e in out}

    def check_expr(e, where):
        if isinstance(e, tuple):
            if e[0] == "len" and kinds.get(e[1]) != "in":
                raise GenError("%s: ('len', %r) does not name an input buffer" % (where, e[1]))
            if e[0] == "arg" and kinds.get(e[1]) != "size":
                raise GenError("%s: ('arg', %r) does not name a size_t input" % (where, e[1]))
            if e[0] in ("add", "sub"):
                check_expr(e[1], where)
                check_expr(e[2], where)

    for e in out:
        if e[0] == "out":
            check_expr(e[2], name)
        if e[0] in ("len", "count") and kinds.get(e[2]) != "in":
            raise GenError("%s: %s is the length of %r, which is not an input buffer" % (name, e[1], e[2]))
    for e in out:  # every variable-length input must have its length passed
        if e[0] == "in" and e[2] is None and not any(x[0] in ("len", "count") and x[2] == e[1] for x in out):
            raise GenError("%s: input %s has neither a fixed length nor a length parameter" % (name, e[1]))

    policy = "void"
    if fn["ret"] == "int":
        policy = next(pol for pat, pol in rules.RESULT_POLICY if re.fullmatch(pat, method))
    elif any(e[0] == "outlen" for e in out):
        raise GenError("%s: void function with a returned length" % name)
    return {"scheme": scheme, "ps": ps, "method": method, "ret": fn["ret"], "policy": policy,
            "params": tuple(out), "ctypes": tuple(ctype_of(p) for p in params)}


# ------------------------------------------------------------------------------- driver
def collect(cc, include_dir):
    functions, structs, enums, macros, common = {}, {}, {}, [], {}
    for scheme in ("common",) + SCHEMES:
        header = "nc_%s.h" % scheme
        path = os.path.join(include_dir, header)
        if not os.path.isfile(path):
            raise GenError("missing header %s" % path)
        fns, sts, ens = parse_header(scheme, preprocess(cc, include_dir, header))
        hm = header_macros(path)
        macros += [m for m in hm if m not in macros]
        if scheme == "common":
            common = {f["name"]: f for f in fns}
            if set(common) != set(rules.COMMON_FUNCTIONS):
                raise GenError("nc_common.h functions changed: %s (update rules.COMMON_FUNCTIONS and "
                               "newciphers/_native/_lib.py)" % ", ".join(sorted(common)))
            continue
        for k, v in sts.items():
            structs[k] = v
        for k, v in ens.items():
            enums[k] = v
        ps_prefixes = [m[:-len("_PUBLICKEYBYTES")] for m in hm if m.endswith("_PUBLICKEYBYTES")]
        for f in fns:
            if f["name"] in common:
                continue
            if f["name"] in functions:
                raise GenError("%s declared twice" % f["name"])
            functions[f["name"]] = classify(scheme, f, ps_prefixes, set(macros), structs, enums)
        if not any(v["scheme"] == scheme for v in functions.values()):
            raise GenError("no functions found in %s" % header)
    return functions, structs, enums, macros


def api_hash(functions, structs, enums, macros):
    blob = repr((GENERATOR_VERSION, sorted(functions.items()), sorted(structs.items()),
                 sorted(enums.items()), sorted(macros))).encode()
    return hashlib.sha256(blob).hexdigest()


def render_py(functions, structs, enums, macros, digest):
    out = ['"""GENERATED by src_python/native/gen_bindings.py from include/nc_*.h. Do not edit.',
           "",
           "Parameter entries (C order):",
           '    ("in", name, size | None, nullable)     input buffer; size None = any length',
           '    ("len", name, of)                       size_t = len(of)',
           '    ("count", name, of, unit)               size_t = len(of) / unit',
           '    ("out", name, capacity, lenptr | None)  output buffer',
           '    ("outlen", name, of)                    size_t* receiving the length written to "of"',
           '    ("int", name)                           C int or enum',
           '    ("size", name, max | None)              size_t chosen by the caller',
           '    ("struct", name, type, const)           pointer to a C structure',
           "Sizes are numbers, names of integer macros (looked up in the loaded library) or small",
           'expressions ("len" | "arg" | "add" | "sub", ...).',
           '"""',
           "",
           "GENERATOR_VERSION = %d" % GENERATOR_VERSION,
           'API_HASH = "%s"' % digest,
           "",
           "SCHEMES = %s" % pprint.pformat(SCHEMES, width=110, compact=True),
           "",
           "MACROS = %s" % pprint.pformat(tuple(macros), width=110, compact=True),
           "",
           "ENUMS = %s" % pprint.pformat(enums, width=110, compact=True),
           "",
           "STRUCTS = %s" % pprint.pformat(structs, width=110, compact=True),
           "",
           "# name: (scheme, parameter set | None, method, policy, parameters)",
           "FUNCTIONS = {"]
    for name in sorted(functions):
        f = functions[name]
        out.append("    %r: (%r, %r, %r, %r, %s)," % (
            name, f["scheme"], f["ps"], f["method"], f["policy"],
            pprint.pformat(f["params"], width=10 ** 6, compact=True)))
    out.append("}")
    return "\n".join(out) + "\n"


def render_c(functions, structs, enums, macros, digest):
    L = ["/* GENERATED by src_python/native/gen_bindings.py from include/nc_*.h. Do not edit.",
         " * Export table of the shared library behind the Python package 'newciphers'. */",
         "#include <stddef.h>", "#include <stdint.h>", '#include "nc_common.h"']
    L += ['#include "nc_%s.h"' % s for s in SCHEMES]
    L += ["",
          "#if defined(_WIN32) || defined(__CYGWIN__)",
          "#define NCN_API __declspec(dllexport)",
          "#else",
          '#define NCN_API __attribute__((visibility("default")))',
          "#endif",
          "",
          "typedef void (*ncn_fn)(void);",
          "typedef struct { const char *name; ncn_fn fn; } ncn_function;",
          "typedef struct { const char *name; uint64_t value; int negative; } ncn_constant;",
          "",
          "/* Compile-time check of the generator: each assignment is rejected by the compiler",
          " * (-Werror=incompatible-pointer-types) unless the parsed prototype is the declared one. */",
          "#if defined(__GNUC__)",
          "__attribute__((unused))",
          "#endif",
          "static void ncn_typecheck(void) {"]
    allf = [("nc_randombytes", "int", ("uint8_t *", "size_t")),
            ("nc_randombytes_set_hook", "void", ("nc_randombytes_fn",)),
            ("nc_memzero", "void", ("void *", "size_t"))]
    allf += [(n, functions[n]["ret"], functions[n]["ctypes"]) for n in sorted(functions)]
    for i, (name, ret, ctypes) in enumerate(allf):
        L.append("    %s (*p%d)(%s) = %s; (void)p%d;" % (ret, i, ", ".join(ctypes) or "void", name, i))
    L += ["}", "", "static const ncn_function ncn_functions[] = {"]
    for name, _, _ in allf:
        L.append('    {"%s", (ncn_fn)%s},' % (name, name))
    L += ["};", "",
          "/* The comparison with 0 is always false for unsigned macros; that is intended. */",
          "#if defined(__GNUC__)",
          '#pragma GCC diagnostic ignored "-Wtype-limits"',
          "#endif",
          "#define NCN_C(x) {#x, (uint64_t)(x), (x) < 0}",
          "static const ncn_constant ncn_constants[] = {"]
    for m in macros:
        L += ["#ifdef %s" % m, "    NCN_C(%s)," % m, "#endif"]
    for ename in sorted(enums):
        for ident, _ in enums[ename]:
            L.append("    NCN_C(%s)," % ident)
    for sname in sorted(structs):
        L.append('    {"sizeof:%s", (uint64_t)sizeof(%s), 0},' % (sname, sname))
        for fname, _, _ in structs[sname]:
            L.append('    {"offsetof:%s.%s", (uint64_t)offsetof(%s, %s), 0},' % (sname, fname, sname, fname))
    L += ['    {"sizeof:size_t", (uint64_t)sizeof(size_t), 0},',
          '    {"sizeof:int", (uint64_t)sizeof(int), 0},',
          '    {"sizeof:pointer", (uint64_t)sizeof(void *), 0},',
          "};", "",
          "NCN_API const ncn_function *nc_native_functions(size_t *count) {",
          "    *count = sizeof ncn_functions / sizeof ncn_functions[0];",
          "    return ncn_functions;", "}", "",
          "NCN_API const ncn_constant *nc_native_constants(size_t *count) {",
          "    *count = sizeof ncn_constants / sizeof ncn_constants[0];",
          "    return ncn_constants;", "}", "",
          "NCN_API const char *nc_native_api_hash(void) {",
          '    return "%s";' % digest, "}", ""]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    repo = os.path.normpath(os.path.join(HERE, "..", ".."))
    ap.add_argument("--include-dir", default=os.path.join(repo, "include"))
    ap.add_argument("--py-out", default=os.path.join(HERE, "..", "newciphers", "_native", "_spec.py"))
    ap.add_argument("--c-out", default=None, help="where to write nc_native_exports.c")
    ap.add_argument("--cc", default=None, help="C compiler used as preprocessor (default: $CC, gcc, cc, clang)")
    ap.add_argument("--check", action="store_true", help="write nothing; exit 1 if --py-out is out of date")
    ap.add_argument("--list", action="store_true", help="print the bound functions")
    a = ap.parse_args(argv)
    try:
        functions, structs, enums, macros = collect(find_cc(a.cc), a.include_dir)
        digest = api_hash(functions, structs, enums, macros)
        py = render_py(functions, structs, enums, macros, digest)
        c = render_c(functions, structs, enums, macros, digest)
    except GenError as e:
        print("gen_bindings: error: %s" % e, file=sys.stderr)
        return 2
    if a.list:
        for n in sorted(functions):
            print(n)
    if a.check:
        try:
            with open(a.py_out, encoding="utf-8") as f:
                current = f.read()
        except OSError:
            current = None
        if current != py:
            print("gen_bindings: %s is out of date; run gen_bindings.py and rebuild the library" % a.py_out,
                  file=sys.stderr)
            return 1
        print("gen_bindings: up to date (%d functions, API hash %s)" % (len(functions), digest[:16]))
        return 0
    for path, text in ((a.py_out, py), (a.c_out, c)):
        if path is None:
            continue
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        try:
            with open(path, encoding="utf-8", newline="") as f:
                if f.read() == text:
                    continue
        except OSError:
            pass
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print("gen_bindings: %d functions, %d macros, API hash %s" % (len(functions), len(macros), digest[:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
