#!/usr/bin/env python3
"""Derive the native binding of the Python package from ``include/nc_<scheme>.h``.

Writes two files that belong together (they carry the same API hash):

* ``--py-out``  ``newciphers/_native/_spec.py``: for every public C function the role of each
  parameter (input, output, length, ...) and where each buffer length comes from;
* ``--c-out``   ``nc_native_exports.c``: compiled into the shared library. It holds a table
  name -> function pointer, a table of the integer macros and structure sizes as the compiler
  sees them, and one typed function-pointer assignment per function, so that the C compiler
  rejects the build if this script misread a prototype.

and, from the same parse, ``--exports-out`` ``src/common/nc_exports.txt``: every public function
of the C library (those of nc_common.h included) with the CMake target that defines it. The
shared library of the C package (CMakeLists.txt, NC_BUILD_SHARED) exports exactly these names,
and tools/release/check_exports.py compares the export table of a built library with it.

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

# Part of the API hash. Raise it whenever the generated files change for a reason the parsed
# scheme headers do not show. 3: nc_cpu_features() joined the nc_common.h functions of the export
# table, which newciphers/_native/_lib.py binds by hand; a library without it must not load.
GENERATOR_VERSION = 3
SCHEMES = ("mlkem", "mldsa", "slhdsa", "lms", "hqc", "frodokem", "mceliece", "faest", "mayo", "uov", "qruov", "snova", "mqom",
           "sdith", "sqisign", "ascon", "rijndael256", "wgcm", "accordion",
           "hash", "kdf", "aead", "x25519", "ecdh", "hybrid", "hpke", "keys")

# C types the binding understands. Anything else stops the generator.
PRIMITIVES = ("uint8_t", "uint16_t", "uint32_t", "uint64_t", "int", "unsigned", "size_t")
UINTS = ("uint8_t", "uint16_t", "uint32_t", "uint64_t", "unsigned")


class GenError(Exception):
    pass


# --------------------------------------------------------------------------- reading headers
def inside(base, *parts):
    """Path of base/parts... with links and '..' resolved; GenError if it is not inside base."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        raise GenError("refusing to use %r: it is outside %r" % (path, base))
    return path


def own_dir_file(path):
    """A file named on the command line: its directory is the base, and the file must really
    be in it (a link that leads elsewhere is refused)."""
    return inside(os.path.dirname(os.path.abspath(path)), os.path.basename(path))


def find_cc(cc):
    """The compiler driver as an absolute path of an existing executable file. It is only ever
    started directly with a fixed argument list (no shell), see preprocess()."""
    for cand in ([cc] if cc else []) + [os.environ.get("CC"), "gcc", "cc", "clang"]:
        if cand and shutil.which(cand):
            exe = os.path.abspath(shutil.which(cand))
            if os.path.isfile(exe) and os.access(exe, os.X_OK):
                return exe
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


_INT_TOKEN = re.compile(r"0[xX][0-9a-fA-F]+|[0-9]+|[-+*/()]")


def const_int(expr):
    """Value of a plain integer expression: decimal and hexadecimal numbers, + - * / and
    parentheses. Evaluated here, token by token (no eval); anything else is an error."""
    text = expr.strip()
    tokens, pos = [], 0
    while pos < len(text):
        if text[pos] == " ":
            pos += 1
            continue
        m = _INT_TOKEN.match(text, pos)
        if not m or len(tokens) > 64:
            raise GenError("not a plain integer expression: %r" % expr)
        tokens.append(m.group(0))
        pos = m.end()
    it = [0]

    def peek():
        return tokens[it[0]] if it[0] < len(tokens) else None

    def take():
        it[0] += 1
        return tokens[it[0] - 1]

    def atom():
        t = peek()
        if t is None:
            raise GenError("not a plain integer expression: %r" % expr)
        take()
        if t == "(":
            v = total()
            if peek() != ")":
                raise GenError("unbalanced parentheses in %r" % expr)
            take()
            return v
        if t == "-":
            return -atom()
        if t == "+":
            return atom()
        if t in "*/)":
            raise GenError("not a plain integer expression: %r" % expr)
        return int(t, 0)

    def product():
        v = atom()
        while peek() in ("*", "/"):
            if take() == "*":
                v *= atom()
            else:
                d = atom()
                if d == 0:
                    raise GenError("division by zero in %r" % expr)
                v //= d
        return v

    def total():
        v = product()
        while peek() in ("+", "-"):
            v = v + product() if take() == "+" else v - product()
        return v

    value = total()
    if peek() is not None:
        raise GenError("not a plain integer expression: %r" % expr)
    return value


def parse_header(scheme, text):
    """Return (functions, structs, enums) declared with an nc_ name in the preprocessed text."""
    # "cc -E" keeps #pragma lines of the system headers (clang with the MinGW headers ends
    # <stdint.h> with "#pragma pack(pop)"). They are lines of their own and no declarations;
    # left in, one would sit between the last ';' and the first nc_ prototype and hide it.
    text = re.sub(r"(?m)^[ \t]*#[ \t]*pragma\b[^\n]*$", " ", text)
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
            # A field is (name, type, array length or 0, pointer role or None). The type is a
            # primitive, an enum or structure declared earlier, or "ptr" for a pointer to bytes
            # or text; what a pointer field means is stated in rules.STRUCT_POINTERS.
            fields = []
            roles = dict(rules.STRUCT_POINTERS.get(name, {}))
            for decl in filter(None, (x.strip() for x in body.split(";"))):
                dm = re.match(r"^(const )?(\w+) (.+)$", decl)
                if not dm:
                    raise GenError("%s: unsupported field %r in struct %s" % (scheme, decl, name))
                ftype = dm.group(2)
                for item in (x.strip() for x in dm.group(3).split(",")):
                    fm = re.match(r"^(\*?) ?(\w+)(?: ?\[(.+)\])?$", item)
                    if not fm:
                        raise GenError("%s: unsupported field %r in struct %s" % (scheme, decl, name))
                    fname, arr = fm.group(2), const_int(fm.group(3)) if fm.group(3) else 0
                    if fm.group(1):
                        if not dm.group(1) or ftype not in ("uint8_t", "char") or arr:
                            raise GenError("%s: unsupported pointer field %r in struct %s" % (scheme, decl, name))
                        if fname not in roles:
                            raise GenError("%s: pointer field %s.%s has no entry in rules.STRUCT_POINTERS"
                                           % (scheme, name, fname))
                        fields.append((fname, "ptr", 0, roles.pop(fname)))
                    elif dm.group(1):
                        raise GenError("%s: const field %r in struct %s" % (scheme, decl, name))
                    elif ftype in PRIMITIVES or ftype in enums or (ftype in structs and not arr):
                        fields.append((fname, ftype, arr, None))
                    else:
                        raise GenError("%s: unsupported field %r in struct %s" % (scheme, decl, name))
            if roles:
                raise GenError("%s: rules.STRUCT_POINTERS names unknown field(s) of %s: %s"
                               % (scheme, name, ", ".join(sorted(roles))))
            names = [f[0] for f in fields]
            for fname, _, _, role in fields:
                if role is not None and role[0] in ("buf", "static"):
                    lf = [f for f in fields if f[0] == role[1]]
                    if not lf or lf[0][1] != "size_t" or lf[0][2]:
                        raise GenError("%s: %s.%s: length field %r is not a size_t field" % (scheme, name, fname, role[1]))
            if len(set(names)) != len(names):
                raise GenError("%s: duplicate field in struct %s" % (scheme, name))
            structs[name] = tuple(fields)
        return " "

    # The body must not contain braces: with ".*?" a system typedef that this pattern does not
    # end (two declarators, "typedef struct tagLC_ID {...} LC_ID, *LPLC_ID;" in the MinGW
    # headers) would run on to the closing brace of the next nc_ struct and swallow it.
    text = re.sub(r"typedef (struct|enum)(?: \w+)? ?\{([^{}]*)\} ?(\w+) ?;", take_typedef, text)
    text = re.sub(r"typedef [^;{}]*;", " ", text)  # remaining typedefs (function pointers, system types)

    functions = []
    seen = set()
    text = re.sub(r"\s+", " ", text.replace("__extension__", " "))
    for m in re.finditer(r"(?:^|(?<=[;}])) ?([A-Za-z_][\w \*]*?) ?\b(nc_\w+) ?\(([^()]*)\) ?;", text):
        ret, name, params = m.group(1).strip(), m.group(2), m.group(3).strip()
        if name in seen:
            continue
        seen.add(name)
        rm = re.match(r"^(const )?(\w+) ?(\*?)$", ret)
        if not rm:
            raise GenError("%s: unsupported return type %r of %s" % (scheme, ret, name))
        ret = "%s%s%s" % (rm.group(1) or "", rm.group(2), " *" if rm.group(3) else "")
        plist = []
        if params and params != "void":
            for p in params.split(","):
                pm = re.match(r"^(const )?(\w+) ?(\*{0,2}) ?(\w+)(?: ?\[ ?([^\]]+?) ?\])?$", p.strip())
                if not pm:
                    raise GenError("%s: cannot parse parameter %r of %s" % (scheme, p.strip(), name))
                if pm.group(5) and pm.group(3):
                    raise GenError("%s: array of pointers in parameter %r of %s" % (scheme, p.strip(), name))
                plist.append({"const": bool(pm.group(1)), "type": pm.group(2), "ptr": len(pm.group(3)),
                              "name": pm.group(4), "array": const_int(pm.group(5)) if pm.group(5) else None})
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
    stars = "*" * (p["ptr"] + (1 if p["array"] is not None else 0))
    return "%s%s%s" % ("const " if p["const"] else "", p["type"], " " + stars if stars else "")


_BINARY = ("add", "sub", "sub0", "mul", "div")


def resolve(expr, prefix, macros, where):
    if isinstance(expr, bool):
        raise GenError("%s: bad size expression %r" % (where, expr))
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
    if isinstance(expr, tuple) and expr:
        if expr[0] in ("len", "arg") and len(expr) == 2:
            return expr
        if expr[0] in _BINARY and len(expr) == 3:
            return (expr[0], resolve(expr[1], prefix, macros, where), resolve(expr[2], prefix, macros, where))
        if expr[0] == "lookup" and len(expr) in (3, 4):
            return expr     # checked against the looked-up function once every header is read
    raise GenError("%s: bad size expression %r" % (where, expr))


def lookups_in(expr):
    if isinstance(expr, tuple):
        if expr[0] == "lookup":
            yield expr
        elif expr[0] in _BINARY:
            yield from lookups_in(expr[1])
            yield from lookups_in(expr[2])


def return_policy(scheme, rest, method, fn, structs, enums):
    """How the return value is reported (see rules.RESULT_POLICY)."""
    ret, name = fn["ret"], fn["name"]
    special = [pol for r_scheme, r_re, pol in rules.RESULT_VALUES if r_scheme == scheme and re.fullmatch(r_re, rest)]
    if len(special) > 1:
        raise GenError("%s: more than one entry of rules.RESULT_VALUES matches" % name)
    if ret == "void":
        policy = "void"
    elif ret == "int":
        policy = special[0] if special else next(pol for pat, pol in rules.RESULT_POLICY if re.fullmatch(pat, method))
        special = []
    elif ret == "size_t":
        policy = "size"
    elif ret in enums:
        policy = "value"
    elif ret.startswith("const ") and ret.endswith(" *") and ret[6:-2] in structs:
        policy = "static:" + ret[6:-2]
    else:
        raise GenError("%s: unsupported return type %r of %s" % (scheme, ret, name))
    if special:
        raise GenError("%s: rules.RESULT_VALUES applies to functions returning int only" % name)
    return policy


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
        if low and rest.startswith(low + "_"):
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
    if len(by_name) != len(params):
        raise GenError("%s: two parameters have the same name" % name)
    unused = set(prules) - set(by_name)
    if unused:
        raise GenError("%s: rule for unknown parameter(s) %s" % (name, ", ".join(sorted(unused))))
    def is_buf(p):
        """One level of pointer (or an array) to bytes or characters."""
        return p["type"] in ("uint8_t", "char") and (p["ptr"] == 1 or p["array"] is not None) and p["ptr"] < 2

    def is_scalar(p):
        return not p["ptr"] and p["array"] is None

    def size_param(pn, pointer):
        q = by_name.get(pn)
        if q is not None and q["type"] == "size_t" and q["array"] is None and q["ptr"] == (1 if pointer else 0):
            return q
        return None

    # Roles that one parameter gives to another: the length of a pointer result, the write
    # position of an output buffer, the length of a pinned input.
    ptr_len, cursors = {}, {}
    for p in params:
        r = prules.get(p["name"])
        if p["ptr"] == 2:
            ln = r[1] if (r is not None and r[0] == "outptr") else p["name"] + "len"
            if size_param(ln, True) is None:
                raise GenError("%s(%s): the length of this pointer result is not a size_t*" % (name, p["name"]))
            ptr_len[ln] = p["name"]
        if r is not None and r[0] == "cursor":
            cursors[r[1]] = p["name"]

    out = []
    for p in params:
        pn, where = p["name"], "%s(%s)" % (name, p["name"])
        rule = prules.get(pn)
        if p["ptr"] == 2:           # ---- pointer result: const uint8_t **x with size_t *xlen
            if not (p["const"] and p["type"] == "uint8_t" and p["array"] is None):
                raise GenError("%s: unsupported parameter type %r" % (where, ctype_of(p)))
            if rule is not None and rule[0] != "outptr":
                raise GenError("%s: a pointer result takes an 'outptr' rule only" % where)
            ln = [k for k, v in ptr_len.items() if v == pn][0]
            out.append(("outptr", pn, ln))
        elif is_buf(p) and rule is not None and rule[0] == "val":
            if p["const"] or p["type"] != "uint8_t" or p["array"] is not None:
                raise GenError("%s: 'val' is for a uint8_t* that receives one value" % where)
            out.append(("outval", pn, "uint8_t"))
        elif is_buf(p):
            lenp = by_name.get(pn + "len")
            if p["const"]:  # ---- input buffer
                plain_len = size_param(pn + "len", False) is not None
                named_len = any(r[0] in ("lenof", "count") and len(r) > 1 and r[1] == pn for r in prules.values())
                if rule is not None and rule[0] == "pin":
                    target = by_name.get(rule[1])
                    if target is None or target["type"] not in structs or target["ptr"] != 1 or target["const"]:
                        raise GenError("%s: 'pin' must name a non-const structure parameter" % where)
                    role = [f[3] for f in structs[target["type"]] if f[0] == rule[2]]
                    if not role or role[0] is None or role[0][0] != "buf":
                        raise GenError("%s: 'pin' must name a pointer field with a length" % where)
                    if not (plain_len or named_len):
                        raise GenError("%s: a pinned input needs its length parameter" % where)
                    out.append(("pin", pn, rule[1], rule[2]))
                elif rule is not None and rule[0] == "nullable":
                    if not (plain_len or named_len):
                        raise GenError("%s: 'nullable' is for an input with a length parameter" % where)
                    out.append(("in", pn, None, True))
                elif rule is not None:
                    if rule[0] not in ("fix", "opt"):
                        raise GenError("%s: an input buffer needs a 'fix', 'opt' or 'nullable' rule" % where)
                    out.append(("in", pn, resolve(rule[1], prefix, macros, where), rule[0] == "opt"))
                elif p["array"] is not None:
                    out.append(("in", pn, p["array"], False))
                elif plain_len or named_len:
                    out.append(("in", pn, None, False))
                elif p["type"] == "char":
                    out.append(("cstr", pn))    # NUL-terminated text: a label, a name
                elif ps and pn in rules.PS_SIZES:
                    out.append(("in", pn, resolve(rules.PS_SIZES[pn], prefix, macros, where), False))
                else:
                    raise GenError("%s: no length rule for this input buffer; add one to rules.py" % where)
            else:           # ---- output buffer
                lenptr = lenp["name"] if size_param(pn + "len", True) is not None else None
                if pn in cursors:
                    if lenptr is not None:
                        raise GenError("%s: an output with a write position cannot have a length result" % where)
                    lenptr = cursors[pn]
                capp = size_param(pn + "cap", False)
                if rule is not None:
                    if rule[0] != "cap":
                        raise GenError("%s: an output buffer needs a 'cap' rule" % where)
                    cap = resolve(rule[1], prefix, macros, where)
                elif p["array"] is not None:
                    cap = p["array"]
                elif capp is not None:
                    cap = ("arg", capp["name"])     # the C function is told the real capacity
                elif size_param(pn + "len", False) is not None:
                    cap = ("arg", lenp["name"])
                elif ps and pn in rules.PS_SIZES:
                    cap = resolve(rules.PS_SIZES[pn], prefix, macros, where)
                else:
                    raise GenError("%s: no capacity rule for this output buffer; add one to rules.py" % where)
                out.append(("out", pn, cap, lenptr))
        elif p["type"] == "size_t" and p["ptr"] == 1 and p["array"] is None:
            target = by_name.get(pn[:-3]) if pn.endswith("len") else None
            if rule is not None and rule[0] == "cursor":
                target = by_name.get(rule[1])
                if target is None or not is_buf(target) or target["const"]:
                    raise GenError("%s: 'cursor' must name an output buffer" % where)
                out.append(("cursor", pn, target["name"]))
            elif rule is not None:
                raise GenError("%s: bad rule %r for a size_t*" % (where, rule))
            elif pn in ptr_len:
                out.append(("outptrlen", pn, ptr_len[pn]))
            elif target is not None and is_buf(target) and not target["const"]:
                out.append(("outlen", pn, target["name"]))
            else:
                raise GenError("%s: size_t* that is not the length of an output" % where)
        elif p["type"] == "size_t" and is_scalar(p):
            target = by_name.get(pn[:-3]) if pn.endswith("len") or pn.endswith("cap") else None
            if rule is not None and rule[0] == "lenof":
                out.append(("len", pn, rule[1]))
            elif rule is not None and rule[0] == "count":
                out.append(("count", pn, rule[1], resolve(rule[2], prefix, macros, where)))
            elif rule is not None and rule[0] == "max":
                out.append(("size", pn, resolve(rule[1], prefix, macros, where)))
            elif rule is not None and rule[0] == "num":
                out.append(("size", pn, None))
            elif rule is not None:
                raise GenError("%s: bad rule %r for a size_t" % (where, rule))
            elif pn.endswith("len") and target is not None and is_buf(target) and target["const"]:
                out.append(("len", pn, target["name"]))
            elif target is not None and is_buf(target) and not target["const"]:
                out.append(("size", pn, None))
            else:
                raise GenError("%s: size_t with unknown meaning; add a rule to rules.py" % where)
        elif is_scalar(p) and (p["type"] == "int" or p["type"] in enums):
            if rule is not None:
                raise GenError("%s: no rule is defined for integer parameters" % where)
            out.append(("int", pn))
        elif is_scalar(p) and p["type"] in UINTS:
            if rule is not None:
                raise GenError("%s: no rule is defined for integer parameters" % where)
            out.append(("uint", pn, p["type"]))
        elif p["ptr"] == 1 and p["array"] is None and p["type"] in structs:
            if rule is not None:
                raise GenError("%s: no rule is defined for structure parameters" % where)
            out.append(("struct", pn, p["type"], p["const"]))
        elif p["ptr"] == 1 and p["array"] is None and not p["const"] \
                and (p["type"] in ("int",) + UINTS or p["type"] in enums):
            if rule is not None:
                raise GenError("%s: no rule is defined for value results" % where)
            out.append(("outval", pn, "int" if p["type"] in enums else p["type"]))
        else:
            raise GenError("%s: unsupported parameter type %r" % (where, ctype_of(p)))

    # cross-checks: every expression refers to an existing input of the right kind
    kinds = {e[1]: e[0] for e in out}

    def check_expr(e, where):
        if isinstance(e, tuple):
            if e[0] == "len" and kinds.get(e[1]) not in ("in", "pin"):
                raise GenError("%s: ('len', %r) does not name an input buffer" % (where, e[1]))
            if e[0] == "arg" and kinds.get(e[1]) != "size":
                raise GenError("%s: ('arg', %r) does not name a size_t input" % (where, e[1]))
            if e[0] in _BINARY:
                check_expr(e[1], where)
                check_expr(e[2], where)

    for e in out:
        if e[0] == "out":
            check_expr(e[2], name)
        if e[0] in ("in",) and not isinstance(e[2], (int, str, type(None))):
            raise GenError("%s: the size of input %s must be a number or a macro" % (name, e[1]))
        if e[0] in ("len", "count") and kinds.get(e[2]) not in ("in", "pin"):
            raise GenError("%s: %s is the length of %r, which is not an input buffer" % (name, e[1], e[2]))
    for e in out:  # every variable-length input must have its length passed, exactly once
        carried = sum(1 for x in out if x[0] in ("len", "count") and x[2] == e[1])
        if (e[0] == "pin" or (e[0] == "in" and e[2] is None)) and carried != 1:
            raise GenError("%s: input %s has neither a fixed length nor exactly one length parameter" % (name, e[1]))
    for e in out:  # every output has at most one place that reports its length
        if e[0] == "out" and sum(1 for x in out if x[0] in ("outlen", "cursor") and x[2] == e[1]) > 1:
            raise GenError("%s: output %s has more than one length result" % (name, e[1]))

    policy = return_policy(scheme, rest, method, fn, structs, enums)
    results = [e for e in out if e[0] in ("out", "outval", "outptr")]
    if policy == "void" and any(e[0] in ("outlen", "outptr", "outval", "cursor") for e in out):
        raise GenError("%s: void function with a returned length or value" % name)
    if policy not in ("raise", "void") and results:
        raise GenError("%s: a function that returns a value cannot have outputs as well" % name)
    return {"scheme": scheme, "ps": ps, "method": method, "ret": fn["ret"], "policy": policy,
            "params": tuple(out), "ctypes": tuple(ctype_of(p) for p in params)}


def check_lookups(functions, structs, enums):
    """A capacity may be the result of another C function of the interface, called with one
    integer argument: ("lookup", function, argument[, field]). Checks that the function is a
    pure size lookup and that the argument exists; runs when every header has been read."""
    def int_field(stype, path, where):
        for part in path.split("."):
            if stype not in structs:
                raise GenError("%s: %r is not a field path of a structure" % (where, path))
            match = [f for f in structs[stype] if f[0] == part]
            if not match or match[0][2]:
                raise GenError("%s: no scalar field %r in %s" % (where, part, stype))
            stype = match[0][1]
        if stype not in PRIMITIVES and stype not in enums:
            raise GenError("%s: field %r is not an integer" % (where, path))

    for name, f in functions.items():
        kinds = {e[1]: e for e in f["params"]}
        for e in f["params"]:
            if e[0] != "out":
                continue
            for look in lookups_in(e[2]):
                where = "%s(%s)" % (name, e[1])
                target = functions.get(look[1])
                if target is None:
                    raise GenError("%s: lookup function %s is not part of the interface" % (where, look[1]))
                tparams = target["params"]
                if len(tparams) != 1 or tparams[0][0] not in ("int", "uint"):
                    raise GenError("%s: %s is not a function of one integer" % (where, look[1]))
                if len(look) == 3:
                    if target["policy"] != "size":
                        raise GenError("%s: %s does not return a size" % (where, look[1]))
                else:
                    if not target["policy"].startswith("static:"):
                        raise GenError("%s: %s does not return a table row" % (where, look[1]))
                    row = [x for x in structs[target["policy"][7:]] if x[0] == look[3]]
                    if not row or row[0][1] != "size_t" or row[0][2]:
                        raise GenError("%s: %r is not a size_t field of the row" % (where, look[3]))
                arg = look[2]
                if isinstance(arg, str):
                    if kinds.get(arg, ("",))[0] not in ("int", "uint"):
                        raise GenError("%s: lookup argument %r is not an integer input" % (where, arg))
                elif isinstance(arg, tuple) and len(arg) == 3 and arg[0] == "field":
                    if kinds.get(arg[1], ("",))[0] != "struct":
                        raise GenError("%s: lookup argument %r does not name a structure" % (where, arg))
                    int_field(kinds[arg[1]][2], arg[2], where)
                else:
                    raise GenError("%s: bad lookup argument %r" % (where, arg))


# ------------------------------------------------------------------------------- driver
def collect(cc, include_dir):
    functions, structs, enums, macros, common = {}, {}, {}, [], {}
    raw, foreign = {}, {}
    for scheme in ("common",) + SCHEMES:
        header = "nc_%s.h" % scheme
        path = inside(include_dir, header)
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
        # A header may include another one of the list (nc_kdf.h reads nc_hash.h): the same
        # declarations then appear again and must be the same.
        for table, new in ((structs, sts), (enums, ens)):
            for k, v in new.items():
                if k in table and table[k] != v:
                    raise GenError("%s is declared differently in %s" % (k, header))
                table[k] = v
        ps_prefixes = [m[:-len("_PUBLICKEYBYTES")] for m in hm if m.endswith("_PUBLICKEYBYTES")]
        for f in fns:
            if f["name"] in common:
                continue
            owner = max((s for s in SCHEMES if f["name"].startswith("nc_%s_" % s)), key=len, default=None)
            if owner is None:
                raise GenError("%s (in %s) belongs to no scheme" % (f["name"], header))
            if owner != scheme:
                foreign.setdefault(f["name"], (header, f))
                continue
            if f["name"] in functions:
                raise GenError("%s declared twice" % f["name"])
            raw[f["name"]] = f
            functions[f["name"]] = classify(scheme, f, ps_prefixes, set(macros), structs, enums)
        if not any(v["scheme"] == scheme for v in functions.values()):
            raise GenError("no functions found in %s" % header)
    for name, (header, f) in foreign.items():   # seen through an #include: must be the same prototype
        if name not in raw or raw[name] != f:
            raise GenError("%s is declared in %s but not, or differently, in the header of its scheme" % (name, header))
    check_lookups(functions, structs, enums)
    collect.raw = raw   # the prototypes as parsed, for render_dit()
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
           '    ("cstr", name)                          NUL-terminated text (const char * without a length)',
           '    ("pin", name, struct, field)            input buffer that the structure keeps a pointer to',
           '    ("len", name, of)                       size_t = len(of)',
           '    ("count", name, of, unit)               size_t = len(of) / unit',
           '    ("out", name, capacity, lenptr | None)  output buffer',
           '    ("outlen", name, of)                    size_t* receiving the length written to "of"',
           '    ("cursor", name, of)                    size_t* write position in "of": 0 before, length after',
           '    ("outval", name, ctype)                 pointer to one integer that the function sets',
           '    ("outptr", name, lenptr)                const uint8_t** set to a place inside an input buffer',
           '    ("outptrlen", name, of)                 size_t* receiving the length of pointer result "of"',
           '    ("int", name)                           C int or enum',
           '    ("uint", name, ctype)                   unsigned C integer',
           '    ("size", name, max | None)              size_t chosen by the caller',
           '    ("struct", name, type, const)           pointer to a C structure',
           "Sizes are numbers, names of integer macros (looked up in the loaded library) or small",
           'expressions: ("len", input), ("arg", size), ("add" | "sub" | "sub0" | "mul" | "div", a, b),',
           '("lookup", function, argument[, field]) = result of a size function of the library itself.',
           "",
           "Policies (how the C return value is reported): raise, bool, void as before; flag = int that",
           "is a yes/no answer; size = size_t; value = enum; static:<struct> = pointer to a constant",
           "table row or NULL.",
           "",
           "Structure fields: (name, type, array length or 0, role). Pointer fields have the type",
           '"ptr" and a role: ("buf", length field), ("fix", size), ("cstr",), ("static", length field).',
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


def export_target(name, scheme):
    """The CMake target that defines the public function name of scheme ("common" included)."""
    for regex, target in rules.EXPORT_TARGETS:
        if re.fullmatch(regex, name):
            return re.sub(regex, target, name)
    return "nc_%s" % scheme


def render_exports(functions, digest):
    out = ["# GENERATED by src_python/native/gen_bindings.py from include/nc_*.h. Do not edit.",
           "#",
           "# The public functions of libnewciphers, one per line: <name> <CMake target that defines it>.",
           "# CMakeLists.txt (NC_BUILD_SHARED) makes them the complete export list of the shared library;",
           "# tools/release/check_exports.py compares the export table of a built library with this file.",
           "# Same parse as the Python binding: API hash %s" % digest]
    names = [(n, "common") for n in rules.COMMON_FUNCTIONS]
    names += [(n, functions[n]["scheme"]) for n in functions]
    for name, scheme in sorted(names):
        out.append("%s %s" % (name, export_target(name, scheme)))
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ Arm DIT entry wrappers
# On AArch64 every public function of a scheme header runs with PSTATE.DIT set (src/common/
# nc_dit.h). The library does not edit its functions for that: the build renames each public
# function inside the library (nc_x becomes nc_x_nodit, by the force-included nc_dit_rename.h)
# and compiles one generated wrapper per function under the public name, which sets DIT, calls
# the renamed function and restores the caller's DIT on return. Both files are written here from
# the same parse as the export list, so a function that is declared in a public header cannot
# be left out. The four functions of nc_common.h are not wrapped: rules.DIT_NOT_WRAPPED says why.
DIT_SUFFIX = "_nodit"


def dit_decl(p):
    text = "%s%s %s%s" % ("const " if p["const"] else "", p["type"], "*" * p["ptr"], p["name"])
    if p["array"] is not None:
        text += "[%d]" % p["array"]
    return text


def render_dit(functions, raw, digest):
    if set(rules.DIT_NOT_WRAPPED) != set(rules.COMMON_FUNCTIONS):
        raise GenError("rules.DIT_NOT_WRAPPED must name exactly the functions of nc_common.h")
    head = ["/* GENERATED by src_python/native/gen_bindings.py from include/nc_*.h. Do not edit.",
            " * Same parse as src/common/nc_exports.txt: API hash %s" % digest,
            " * %d public functions; see src/common/nc_dit.h. */" % len(functions)]
    ren = head + ["#ifndef NC_DIT_RENAME_H", "#define NC_DIT_RENAME_H",
                  "/* Force-included into the C sources of the scheme libraries of an AArch64 build with",
                  " * NC_ARM_DIT. Not seen by the wrappers (NC_DIT_WRAPPER_TU), by nc_common, by the shared",
                  " * library's own sources, or by any program that uses the library. */",
                  "#if !defined(NC_DIT_WRAPPER_TU)", "#define NC_DIT_RENAME_ACTIVE 1"]
    for name in sorted(functions):
        ren.append("#define %s %s%s" % (name, name, DIT_SUFFIX))
    ren += ["#endif", "#endif"]
    # One group per library and parameter set: an object file of its own, so that a program
    # linked statically against one parameter set does not pull in the others through the
    # wrappers (a wrapper refers to its function, and a linker takes whole archive members).
    by_group = {}
    for name in sorted(functions):
        target = export_target(name, functions[name]["scheme"])
        for regex, other in rules.DIT_TARGETS:
            if re.fullmatch(regex, name):
                target = other
        ps = functions[name]["ps"]
        macro = "NC_DIT_GROUP_%s__%s" % (target, re.sub(r"\W", "_", ps) if ps else "all")
        by_group.setdefault((target, macro), []).append(name)
    wr = head + ["/* One section per library and parameter set (\"group\"). CMakeLists.txt reads the lines",
                 " * that start with \"group:\" and compiles this file once per group, with the macro of the",
                 " * group and NC_DIT_WRAPPER_TU, into the library named there. With NC_DIT_SELFTEST the call",
                 " * of the library function is replaced by a probe (tests/test_dit.c): the test executable",
                 " * then holds every wrapper and none of the library. */",
                 "#include \"nc_dit.h\""]
    for target, macro in sorted(by_group):
        wr.append("")
        wr.append("/*")
        wr.append("group: %s %s" % (target, macro))
        wr.append("*/")
        wr.append("#if defined(%s) || defined(NC_DIT_SELFTEST) || defined(NC_DIT_LINKCHECK)" % macro)
        for header in sorted({"nc_%s.h" % functions[n]["scheme"] for n in by_group[(target, macro)]}):
            wr.append("#include \"%s\"" % header)
        for name in by_group[(target, macro)]:
            f = raw[name]
            ret = f["ret"]
            if not re.fullmatch(r"(const )?\w+( \*)?", ret):
                raise GenError("%s: return type %r cannot be wrapped" % (name, ret))
            params = ", ".join(dit_decl(q) for q in f["params"]) or "void"
            args = ", ".join(q["name"] for q in f["params"])
            wr.append("%s %s%s(%s);" % (ret, name, DIT_SUFFIX, params))
            wr.append("#if !defined(NC_DIT_LINKCHECK)")
            wr.append("%s %s(%s)" % (ret, name, params))
            if ret == "void":
                wr.append("{ NC_DIT_WRAP_VOID(%s, %s%s, (%s)); }" % (name, name, DIT_SUFFIX, args))
            else:
                wr.append("{ NC_DIT_WRAP(%s, %s, %s%s, (%s)); }" % (ret, name, name, DIT_SUFFIX, args))
            wr.append("#endif")
        wr.append("#endif")
    wr.append("")
    wr.append("#if defined(NC_DIT_SELFTEST)")
    wr.append("/* For tests/test_dit.c: the name of every wrapped function and a function that calls its")
    wr.append(" * wrapper with null arguments (the probe stands in for the library function, so the")
    wr.append(" * arguments are never used) and stores what the wrapper returned. */")
    wr.append("uintptr_t nc_dit_selftest_returned;")
    for name in sorted(functions):
        f = raw[name]
        zeros = ", ".join("0" if (q["ptr"] or q["array"] is not None) else "(%s)0" % q["type"] for q in f["params"])
        if f["ret"] == "void":
            wr.append("static void nc_dit_call_%s(void) { %s(%s); nc_dit_selftest_returned = 0; }" % (name, name, zeros))
        else:
            wr.append("static void nc_dit_call_%s(void) { nc_dit_selftest_returned = (uintptr_t)%s(%s); }"
                      % (name, name, zeros))
    wr.append("const struct nc_dit_selftest_entry { const char *name; void (*call)(void); int returns_value; }")
    wr.append("nc_dit_selftest_table[] = {")
    for name in sorted(functions):
        wr.append("    { \"%s\", nc_dit_call_%s, %d }," % (name, name, 0 if raw[name]["ret"] == "void" else 1))
    wr.append("};")
    wr.append("const unsigned nc_dit_selftest_count = %du;" % len(functions))
    wr.append("#endif")
    wr.append("")
    wr.append("#if defined(NC_DIT_LINKCHECK)")
    wr.append("/* For tests/test_dit.c, linked against the libraries of an NC_ARM_DIT build: every public")
    wr.append(" * function and the library function behind it. The program links only if each library")
    wr.append(" * defines both, that is, if no public function was left without its wrapper. */")
    wr.append("typedef void (*nc_dit_fn)(void);")
    wr.append("const struct nc_dit_link_entry { const char *name; nc_dit_fn wrapper, function; } nc_dit_link_table[] = {")
    for name in sorted(functions):
        wr.append("    { \"%s\", (nc_dit_fn)%s, (nc_dit_fn)%s%s }," % (name, name, name, DIT_SUFFIX))
    wr.append("};")
    wr.append("const unsigned nc_dit_link_count = %du;" % len(functions))
    wr.append("#endif")
    return "\n".join(ren) + "\n", "\n".join(wr) + "\n"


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
            ("nc_memzero", "void", ("void *", "size_t")),
            ("nc_cpu_features", "size_t", ("char *", "size_t"))]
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
        L.append('    {"sizeof:%s", (uint64_t)sizeof(%s), 0},' % (ename, ename))
    for sname in sorted(structs):
        L.append('    {"sizeof:%s", (uint64_t)sizeof(%s), 0},' % (sname, sname))
        for fname, _, _, _ in structs[sname]:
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
    ap.add_argument("--exports-out", default=os.path.join(repo, "src", "common", "nc_exports.txt"),
                    help="where to write the export list of the shared C library")
    ap.add_argument("--dit-rename-out", default=os.path.join(repo, "src", "common", "nc_dit_rename.h"),
                    help="where to write the header that renames the public functions inside the library (Arm DIT)")
    ap.add_argument("--dit-wrappers-out", default=os.path.join(repo, "src", "common", "nc_dit_wrappers.c"),
                    help="where to write the Arm DIT entry wrappers of the public functions")
    ap.add_argument("--cc", default=None, help="C compiler used as preprocessor (default: $CC, gcc, cc, clang)")
    ap.add_argument("--check", action="store_true",
                    help="write nothing; exit 1 if --py-out, --exports-out or the two Arm DIT files are out of date")
    ap.add_argument("--list", action="store_true", help="print the bound functions")
    a = ap.parse_args(argv)
    try:
        py_out = own_dir_file(a.py_out)
        c_out = own_dir_file(a.c_out) if a.c_out is not None else None
        exports_out = own_dir_file(a.exports_out)
        dit_rename_out = own_dir_file(a.dit_rename_out)
        dit_wrappers_out = own_dir_file(a.dit_wrappers_out)
        functions, structs, enums, macros = collect(find_cc(a.cc), a.include_dir)
        digest = api_hash(functions, structs, enums, macros)
        py = render_py(functions, structs, enums, macros, digest)
        c = render_c(functions, structs, enums, macros, digest)
        exports = render_exports(functions, digest)
        dit_rename, dit_wrappers = render_dit(functions, collect.raw, digest)
    except GenError as e:
        print("gen_bindings: error: %s" % e, file=sys.stderr)
        return 2
    if a.list:
        for n in sorted(functions):
            print(n)
    if a.check:
        stale = []
        for path, text in ((py_out, py), (exports_out, exports), (dit_rename_out, dit_rename),
                           (dit_wrappers_out, dit_wrappers)):
            try:
                with open(path, encoding="utf-8", newline="") as f:
                    current = f.read()
            except OSError:
                current = None
            if current != text:
                stale.append(path)
        for path in stale:
            print("gen_bindings: %s is out of date; run gen_bindings.py and rebuild the library" % path,
                  file=sys.stderr)
        if stale:
            return 1
        print("gen_bindings: up to date (%d functions, %d exports of the C library, API hash %s)"
              % (len(functions), len(functions) + len(rules.COMMON_FUNCTIONS), digest[:16]))
        return 0
    for path, text in ((py_out, py), (c_out, c), (exports_out, exports), (dit_rename_out, dit_rename),
                       (dit_wrappers_out, dit_wrappers)):
        if path is None:
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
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
