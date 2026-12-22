#!/usr/bin/env python3
"""Emit, build and run the misuse harnesses of one module in C, Rust and Python; compare.

    python -I .claude/skills/api-misuse-and-parity/scripts/misuse_harness.py emit    --module M --out DIR [--root R]
    python -I .claude/skills/api-misuse-and-parity/scripts/misuse_harness.py run     --out DIR [--lang ...] [--root R]
    python -I .claude/skills/api-misuse-and-parity/scripts/misuse_harness.py compare --out DIR

DIR holds cases.txt from misuse_cases.py. Nothing is written into the checkout: every harness,
build directory and result lives in DIR.

emit     DIR/c/      CMakeLists.txt (add_subdirectory of the checkout, EXCLUDE_FROM_ALL, so that
                     only the libraries of the module are built), harness.c from templates/ and
                     dispatch.inc generated from the parameter roles of _spec.py
         DIR/rust/   a Cargo package outside the workspace with a path dependency on the crate,
                     src/main.rs from templates/harness.rs and src/dispatch.rs generated from the
                     Rust signatures that api_surface.py read
         DIR/python/ harness.py from templates/ and map.json (C function -> Python name and
                     parameter order); runs with the pure backend and, when the shared library
                     is given, with the native backend
         DIR/adapters.json   per language, the functions that have no generated adapter (their
                     cases are "na:no-adapter", never silently dropped)
run      builds (cmake -G Ninja, cargo, at most --jobs parallel jobs) and runs each harness;
         DIR/results-<lang>.txt. A harness that dies is restarted after the case it died in,
         which is recorded as crash.
compare  DIR/report.md and DIR/report.json: every case whose verdict contradicts its stated
         expectation, every difference between the languages, every output not cleared on
         error, every out-of-bounds write and crash, every value a validator refuses and another
         function accepts. A baseline that fails anywhere is a harness error, reported first.

Python 3.8 or newer, standard library only; the C side needs cmake, ninja and a C compiler,
the Rust side cargo.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.dirname(HERE)
TEMPLATES = os.path.join(SKILL_DIR, "templates")
sys.path.insert(0, HERE)
import api_surface  # noqa: E402

LANGS = ("c", "rust", "python-pure", "python-native")


class HarnessError(Exception):
    pass


# ============================================================================ case table
def read_cases(path):
    cases, cur = [], {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                if cur:
                    cases.append(cur)
                cur = {}
                continue
            if line.startswith("#"):
                continue
            k, _, v = line.partition(" = ")
            cur.setdefault("_kv", []).append((k.strip(), v.strip()))
            cur[k.strip()] = v.strip()
    if cur:
        cases.append(cur)
    for c in cases:
        c["id"] = int(c["case"])
        c["calls"] = [c["call.%d" % n] for n in range(int(c["steps"]))]
    return cases


def functions_of(cases):
    return sorted({f for c in cases for f in c["calls"]})


# ===================================================================================== C
def c_size(expr, var):
    """C expression of a _spec size expression."""
    if isinstance(expr, int):
        return "((size_t)%d)" % expr
    if isinstance(expr, str):
        return "((size_t)(%s))" % expr
    op = expr[0]
    if op == "len":
        return "b_%s.n" % expr[1]
    if op == "arg":
        return "v_%s" % expr[1]
    if op in ("add", "sub", "mul", "div"):
        sym = {"add": "+", "sub": "-", "mul": "*", "div": "/"}[op]
        return "(%s %s %s)" % (c_size(expr[1], var), sym, c_size(expr[2], var))
    if op == "sub0":
        a, b = c_size(expr[1], var), c_size(expr[2], var)
        return "(%s >= %s ? %s - %s : 0)" % (a, b, a, b)
    if op == "field":
        return "(s_%s ? (size_t)s_%s->%s : 0)" % (expr[1], expr[1], expr[2])
    if op == "lookup":
        arg = expr[2]
        a = c_size(arg, var) if isinstance(arg, (list, tuple)) else var.get(arg, "v_%s" % arg)
        call = "%s(%s)" % (expr[1], a)
        return "((size_t)%s->%s)" % (call, expr[3]) if len(expr) > 3 else "((size_t)%s)" % call
    raise HarnessError("size expression %r not understood" % (expr,))


def emit_c_function(f, structs):
    name, params, policy = f["c"], f["params"], f["policy"]
    lines = ["static int call_%s(const struct kase *k, int s, struct res *r) {" % name]
    var, args, ins, post, decl = {}, [], [], [], []
    for p in params:
        role, pn = p[0], p[1]
        if role in ("in", "cstr", "pin"):
            decl.append("    struct buf b_%s = get_buf(k, s, \"%s\", r);" % (pn, pn))
            ins.append(pn)
            if role == "in" and p[2] is not None:
                # a fixed-size input without a length: C cannot be given another length
                decl.append("    if (!b_%s.null && b_%s.n != %s) set_na(r, \"fixed-size-in-c\");"
                            % (pn, pn, c_size(p[2], var)))
            if role == "cstr":
                decl.append("    if (!b_%s.null) { uint8_t *t = (uint8_t *)xalloc(b_%s.n + 1); memcpy(t, b_%s.p, b_%s.n);"
                            " t[b_%s.n] = 0; b_%s.p = t; }" % ((pn,) * 6))
            args.append((pn, "(b_%s.null ? NULL : b_%s.p)" % (pn, pn)))
        elif role in ("int", "uint"):
            ctype = "int" if role == "int" else p[2]
            decl.append("    %s v_%s = (%s)get_int(k, s, \"%s\", r);" % (ctype, pn, ctype, pn))
            var[pn] = "v_%s" % pn
            args.append((pn, "v_%s" % pn))
        elif role == "size":
            decl.append("    size_t v_%s = (size_t)get_int(k, s, \"%s\", r);" % (pn, pn))
            var[pn] = "v_%s" % pn
            args.append((pn, "v_%s" % pn))
        elif role == "struct":
            stype, const = p[2], p[3]
            decl.append("    int fresh_%s;" % pn)
            decl.append("    %s *s_%s = (%s *)get_struct(k, s, \"%s\", sizeof(%s), &fresh_%s);"
                        % (stype, pn, stype, pn, stype, pn))
            if const:
                for fld in structs.get(stype, ()):
                    fname, ftype, arr = fld[0], fld[1], fld[2]
                    if ftype in ("uint8_t", "uint16_t", "uint32_t", "uint64_t", "int", "unsigned", "size_t") \
                            and not arr:
                        decl.append("    if (fresh_%s && s_%s) s_%s->%s = (%s)get_field(k, s, \"%s\", \"%s\", r);"
                                    % (pn, pn, pn, fname, ftype, pn, fname))
            else:
                post.append("    if (fresh_%s && s_%s) put_handle(s, \"%s\", s_%s);" % (pn, pn, pn, pn))
            var[pn] = "s_%s" % pn
            args.append((pn, "s_%s" % pn))
        elif role in ("len",):
            args.append((pn, "b_%s.n" % p[2]))
        elif role == "count":
            args.append((pn, "(b_%s.n / %s)" % (p[2], c_size(p[3], var))))
        elif role in ("out", "outlen", "outval"):
            args.append((pn, None))
        else:
            return None     # cursor, outptr, outptrlen: no generated adapter
    # outputs after the inputs: capacities may depend on input lengths and lookups
    lens = {p[3]: p[1] for p in params if p[0] == "out" and p[3]}
    outs = []
    insv = ", ".join("&b_%s" % n for n in ins) or "NULL"
    insn = ", ".join("\"%s\"" % n for n in ins) or "NULL"
    decl.append("    struct buf *ins[] = {%s};" % insv)
    decl.append("    const char *inn[] = {%s};" % insn)
    decl.append("    (void)ins; (void)inn;")
    for p in params:
        role, pn = p[0], p[1]
        if role == "out":
            cap = c_size(p[2], var)
            lp = p[3]
            if lp:
                # static: report_outputs() reads the length after call_<function>() returned
                decl.append("    static size_t l_%s;" % lp)
            decl.append("    size_t cap_%s = %s;" % (pn, cap))
            if lp:
                decl.append("    l_%s = cap_%s;" % (lp, pn))
            decl.append("    const char *nv_%s = find(k, s, \"%s\");" % (pn, pn))
            decl.append("    uint8_t *o_%s = (nv_%s && strncmp(nv_%s, \"null:\", 5) == 0) ? NULL : "
                        "out_alloc(k, r, \"%s\", cap_%s, %s, ins, inn, %d);"
                        % (pn, pn, pn, pn, pn, "&l_%s" % lp if lp else "NULL", len(ins)))
            outs.append(pn)
        elif role == "outval":
            ctype = p[2]
            decl.append("    %s *o_%s = (%s *)out_alloc(k, r, \"%s\", sizeof(%s), NULL, ins, inn, %d);"
                        % (ctype, pn, ctype, pn, ctype, len(ins)))
    final = []
    for pn, expr in args:
        role = next(p[0] for p in params if p[1] == pn)
        if role == "out":
            final.append("o_%s" % pn)
        elif role == "outlen":
            final.append("&l_%s" % pn)
        elif role == "outval":
            final.append("o_%s" % pn)
        else:
            final.append(expr)
    lines += decl
    lines.append("    if (r->na) return 1;")
    call = "%s(%s)" % (name, ", ".join(final))
    if policy in ("raise", "bool"):
        lines.append("    { int rc = %s;" % call)
        lines.append("      if (rc == 0) snprintf(r->verdict, sizeof r->verdict, \"ok\");")
        lines.append("      else snprintf(r->verdict, sizeof r->verdict, \"err:%d\", rc); }")
    elif policy in ("flag", "value"):
        lines.append("    { long long v = (long long)%s;" % call)
        lines.append("      snprintf(r->verdict, sizeof r->verdict, \"value:%lld\", v); }")
    elif policy == "size":
        lines.append("    { unsigned long long v = (unsigned long long)%s;" % call)
        lines.append("      snprintf(r->verdict, sizeof r->verdict, \"value:%llu\", v); }")
    elif policy == "void":
        lines.append("    %s;" % call)
        lines.append("    snprintf(r->verdict, sizeof r->verdict, \"ok\");")
    elif policy.startswith("static:"):
        lines.append("    { const void *v = (const void *)%s;" % call)
        lines.append("      snprintf(r->verdict, sizeof r->verdict, \"value:%s\", v ? \"set\" : \"null\"); }")
    else:
        return None
    lines += post
    lines.append("    return 1;")
    lines.append("}")
    return "\n".join(lines)


def emit_c(out, root, module, functions, surface, spec):
    d = os.path.join(out, "c")
    os.makedirs(d, exist_ok=True)
    shutil.copyfile(os.path.join(TEMPLATES, "harness.c"), os.path.join(d, "harness.c"))
    by = {f["c"]: f for f in surface["functions"]}
    headers = sorted({"nc_%s.h" % by[f]["scheme"] for f in functions})
    targets = sorted({by[f]["target"] for f in functions})
    body, missing = [], []
    for name in functions:
        code = emit_c_function(by[name], spec["STRUCTS"])
        if code is None:
            missing.append(name)
        else:
            body.append(code)
    disp = ["static int dispatch(const char *fn, const struct kase *k, int s, struct res *r) {"]
    for name in functions:
        if name not in missing:
            disp.append("    if (strcmp(fn, \"%s\") == 0) return call_%s(k, s, r);" % (name, name))
    disp.append("    return 0;")
    disp.append("}")
    with open(os.path.join(d, "dispatch.inc"), "w", encoding="utf-8", newline="\n") as f:
        f.write("/* GENERATED by misuse_harness.py emit for %s. */\n" % module)
        for h in headers:
            f.write("#include \"%s\"\n" % h)
        f.write("\n" + "\n\n".join(body) + "\n\n" + "\n".join(disp) + "\n")
    cm = ["cmake_minimum_required(VERSION 3.16)", "project(nc_misuse_%s C)" % module,
          "set(NC_BUILD_TESTS OFF CACHE BOOL \"\" FORCE)",
          "add_subdirectory(\"%s\" nc EXCLUDE_FROM_ALL)" % root.replace("\\", "/"),
          "add_executable(misuse_c harness.c)",
          "target_link_libraries(misuse_c PRIVATE %s)" % " ".join(targets), ""]
    with open(os.path.join(d, "CMakeLists.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(cm))
    return missing


# ================================================================================== Rust
INT_TYPES = ("u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32", "i64", "isize")

# Rust types that are not bytes or integers: how the harness builds them from case values.
# {p} is the C parameter, {s} the step. A template yields Option<value>; None is "type-refused".
RUST_TYPES = {
    "nc_hpke": {
        "&Suite": ("struct", "nc_hpke::Suite::new(u16::try_from(k.int({s}, \"{p}.kem\")?).ok()?, "
                             "u16::try_from(k.int({s}, \"{p}.kdf\")?).ok()?, "
                             "u16::try_from(k.int({s}, \"{p}.aead\")?).ok()?)", True),
        "Role": ("int", "match k.int({s}, \"{p}\")? {{ 1 => Some(nc_hpke::Role::Sender), "
                        "2 => Some(nc_hpke::Role::Receiver), _ => None }}?", False),
        "Option<&mut KatTrace>": ("null", "None", False),
    },
    "nc_mldsa": {
        "Prehash": ("int", "prehash_of(k.int({s}, \"{p}\")?)?", False),
    },
}
RUST_ERRORS = {"HpkeError": "format!(\"err:{}\", e.code())", "NcError": "format!(\"err:{:?}\", e)"}
RUST_HANDLES = {"nc_hpke": {"Context": "nc_hpke::Context"}}
RUST_EXTRA = {"nc_mldsa": """
fn prehash_of(v: i128) -> Option<nc_mldsa::Prehash> {
    use nc_mldsa::Prehash::*;
    Some(match v {
        1 => Sha2_224, 2 => Sha2_256, 3 => Sha2_384, 4 => Sha2_512, 5 => Sha2_512_224, 6 => Sha2_512_256,
        7 => Sha3_224, 8 => Sha3_256, 9 => Sha3_384, 10 => Sha3_512, 11 => Shake128, 12 => Shake256,
        _ => return None,
    })
}
"""}

PARAM_ALIASES = {"in": ("input", "data"), "m": ("msg", "message"), "hashalg": ("alg",)}


def snake(name):
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()


def match_params(c_inputs, others):
    """Map C input names onto the names of another language: same name, snake_case of a
    camelCase C name, the aliases above, then the rest in order. Returns {other: c} and the
    names of `others` left without a C input."""
    mapping, left_c = {}, list(c_inputs)
    for o in others:
        cands = [c for c in left_c if o == c or o == snake(c) or o in PARAM_ALIASES.get(c, ())]
        if cands:
            mapping[o] = cands[0]
            left_c.remove(cands[0])
    rest = [o for o in others if o not in mapping]
    for o, c in zip(rest, list(left_c)):
        mapping[o] = c
        left_c.remove(c)
    return mapping, [o for o in others if o not in mapping]


def split_top(s, sep=","):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == sep and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def rust_return(sig, crate_src):
    m = re.search(r"\)\s*->\s*(.+)$", sig)
    if not m:
        return "()"
    t = m.group(1).strip()
    am = re.match(r"^Res<(.+)>$", t)
    if am:
        alias = re.search(r"type Res<T> = Result<T, (\w+)>;", crate_src)
        if not alias:
            raise HarnessError("Res<> without a type alias")
        t = "Result<%s, %s>" % (am.group(1), alias.group(1))
    return t


def emit_rust_function(f, crate, crate_src):
    """One match arm, or None when a type has no adapter."""
    name, sig = f["c"], f.get("rust_sig")
    path = f.get("rust")
    if not path or not sig:
        return None
    types = RUST_TYPES.get(crate, {})
    handles = RUST_HANDLES.get(crate, {})
    rparams = f.get("rust_params") or []
    ret = rust_return(sig, crate_src)
    rm = re.match(r"^Result<(.+),\s*(\w+)>$", ret)
    ok_t, err_t = (rm.group(1), rm.group(2)) if rm else (ret, None)
    parts = split_top(ok_t[1:-1]) if ok_t.startswith("(") and ok_t.endswith(")") and ok_t != "()" else [ok_t]
    # a non-const C structure is an output when the Rust function returns a handle type and
    # takes no parameter of that name (setup functions return the context)
    rn_all = {n for n, _ in rparams}
    returns_handle = any(t.strip() in handles for t in parts)
    c_struct_out = {p[1] for p in f["params"] if p[0] == "struct" and not p[3] and returns_handle
                    and p[1] not in rn_all and snake(p[1]) not in rn_all}
    c_inputs = [p[1] for p in f["params"] if p[0] in ("in", "cstr", "pin", "int", "uint", "size")
                or (p[0] == "struct" and (p[3] or p[1] not in c_struct_out))]
    has_self = rparams and rparams[0][0] == "self"
    rnames = [n for n, _ in rparams if n != "self"]
    self_c = None
    if has_self:
        structs = [p[1] for p in f["params"] if p[0] == "struct"]
        if not structs:
            return None
        self_c = structs[0]
        c_inputs = [c for c in c_inputs if c != self_c]
    mapping, left = match_params(c_inputs, rnames)
    if left:
        return None
    lines, call_args = [], []
    for rn, rt in rparams:
        if rn == "self":
            continue
        c = mapping[rn]
        rt = rt.strip()
        v = "a_%s" % rn
        if rt in types:
            kind, tmpl, borrow = types[rt]
            expr = tmpl.format(s="s", p=c)
            lines.append("            let %s = match (|| -> Option<_> { Some(%s) })() { Some(x) => x, "
                         "None => return Verdict::na(\"type-refused\") };" % (v, expr))
            call_args.append("&%s" % v if borrow else v)
        elif rt in INT_TYPES:
            lines.append("            let %s: %s = match k.int(s, \"%s\").map(%s::try_from) { Some(Ok(x)) => x, "
                         "_ => return Verdict::na(\"type-refused\") };" % (v, rt, c, rt))
            call_args.append(v)
        elif rt == "bool":
            lines.append("            let %s = match k.int(s, \"%s\") { Some(x) => x != 0, None => return Verdict::na(\"missing\") };"
                         % (v, c))
            call_args.append(v)
        elif rt in ("&[u8]", "&str"):
            lines.append("            let %s = match k.bytes(s, \"%s\") { Arg::Bytes(b) => b, _ => return Verdict::na(\"null\") };"
                         % (v, c))
            call_args.append("&%s" % v if rt == "&[u8]" else "&String::from_utf8_lossy(&%s)" % v)
        elif rt == "Option<&[u8]>":
            lines.append("            let %s = match k.bytes(s, \"%s\") { Arg::Bytes(b) => Some(b), Arg::Null(0) => None, "
                         "_ => return Verdict::na(\"null\") };" % (v, c))
            call_args.append("%s.as_deref()" % v)
        elif re.fullmatch(r"&\[u8;\s*(\d+)\]", rt):
            n = re.fullmatch(r"&\[u8;\s*(\d+)\]", rt).group(1)
            lines.append("            let %s: [u8; %s] = match k.bytes(s, \"%s\") { Arg::Bytes(b) => match b.as_slice().try_into() "
                         "{ Ok(x) => x, Err(_) => return Verdict::na(\"type-refused\") }, _ => return Verdict::na(\"null\") };"
                         % (v, n, c))
            call_args.append("&%s" % v)
        else:
            return None
    byte_outs = [p[1] for p in f["params"] if p[0] in ("out", "outval")]
    struct_outs = [p[1] for p in f["params"] if p[0] == "struct" and not p[3] and p[1] in c_struct_out]
    rec = []
    names = []
    for i, t in enumerate(parts):
        t = t.strip()
        if t == "()":
            continue
        if t in ("Vec<u8>",) or re.fullmatch(r"\[u8;\s*\d+\]", t):
            if not byte_outs:
                return None
            rec.append("                r.out(\"%s\", &v%d);" % (byte_outs.pop(0), i))
        elif t in handles:
            if not struct_outs:
                return None
            rec.append("                r.handle(s, \"%s\", Box::new(v%d));" % (struct_outs.pop(0), i))
        elif t == "bool":
            rec.append("                if !v%d { return Verdict::err(\"err:false\".to_string()); }" % i)
        elif t in INT_TYPES:
            rec.append("                r.value = Some(v%d as i128);" % i)
        else:
            return None
        names.append("v%d" % i)
    if len(parts) > 1:
        pat = "(%s)" % ", ".join(names)
    else:
        pat = names[0] if names else "_"
    if has_self:
        hty = None
        for tname, full in handles.items():
            if path.split("::")[-2] == tname:
                hty = full
        if path.split("::")[-2] == "Suite":
            lines.append("            let a_self = match (|| -> Option<_> { Some(%s) })() { Some(x) => x, "
                         "None => return Verdict::na(\"type-refused\") };" % types["&Suite"][1].format(s="s", p=self_c))
            target = "a_self"
        elif hty:
            lines.append("            let a_self = match k.handle_ref(s, \"%s\") { Some((st, n)) => (st, n), "
                         "None => return Verdict::na(\"no-handle\") };" % self_c)
            lines.append("            let mut slot = handles.remove(&a_self);")
            lines.append("            let obj = match slot.as_mut().and_then(|b| b.downcast_mut::<%s>()) { Some(o) => o, "
                         "None => return Verdict::na(\"no-handle\") };" % hty)
            target = "obj"
        else:
            return None
        callee = "%s.%s(%s)" % (target, path.split("::")[-1], ", ".join(call_args))
    else:
        callee = "%s(%s)" % (path, ", ".join(call_args))
    body = ["#[allow(unused_variables, unused_mut, unused_braces, clippy::all)]",
            "fn call_%s(k: &Kase, s: usize, handles: &mut Handles) -> Verdict {" % name,
            "    let mut r = Verdict::default();", "    {"] + lines
    body.append("            let res = %s;" % callee)
    if has_self and target == "obj":
        body.append("            if let Some(b) = slot { handles.insert(a_self, b); }")
    if err_t:
        conv = RUST_ERRORS.get(err_t)
        if conv is None:
            return None
        body.append("            match res {")
        body.append("            Ok(%s) => {" % pat)
        body += rec
        body.append("                r.verdict = \"ok\".to_string(); r")
        body.append("            }")
        body.append("            Err(e) => Verdict::err(%s),"
                    % conv.replace("e.code()", "e.code()"))
        body.append("            }")
    else:
        if ok_t == "bool" and f["policy"] == "flag":
            body.append("            r.verdict = format!(\"value:{}\", res as i32); r")
        elif ok_t == "bool":
            body.append("            if res { r.verdict = \"ok\".to_string(); r } else { Verdict::err(\"err:false\".to_string()) }")
        elif ok_t in INT_TYPES:
            body.append("            r.verdict = format!(\"value:{}\", res); r")
        elif ok_t == "()":
            body.append("            let _ = res; r.verdict = \"ok\".to_string(); r")
        else:
            body.append("            let %s = res;" % pat)
            body += rec
            body.append("            r.verdict = \"ok\".to_string(); r")
    body.append("    }")
    body.append("}")
    return "\n".join(body)


def emit_rust(out, root, module, functions, surface):
    d = os.path.join(out, "rust")
    os.makedirs(os.path.join(d, "src"), exist_ok=True)
    crate = "nc_" + module
    with open(os.path.join(root, "src_rust", crate, "src", "lib.rs"), encoding="utf-8") as f:
        crate_src = f.read()
    shutil.copyfile(os.path.join(TEMPLATES, "harness.rs"), os.path.join(d, "src", "main.rs"))
    by = {f["c"]: f for f in surface["functions"]}
    arms, missing = [], []
    for name in functions:
        arm = emit_rust_function(by[name], crate, crate_src)
        if arm is None:
            missing.append(name)
        else:
            arms.append((name, arm))
    with open(os.path.join(d, "src", "dispatch.rs"), "w", encoding="utf-8", newline="\n") as f:
        f.write("// GENERATED by misuse_harness.py emit for %s.\n" % module)
        f.write("\n\n".join(a for _, a in arms) + "\n\n")
        f.write("fn dispatch(fname: &str, k: &Kase, s: usize, handles: &mut Handles) -> Option<Verdict> {\n")
        f.write("    Some(match fname {\n")
        for n, _ in arms:
            f.write("        \"%s\" => call_%s(k, s, handles),\n" % (n, n))
        f.write("        _ => return None,\n    })\n}\n")
        f.write(RUST_EXTRA.get(crate, ""))
    cargo = ["[package]", "name = \"nc_misuse_%s\"" % module, "version = \"0.0.0\"", "edition = \"2021\"",
             "publish = false", "", "[dependencies]",
             "%s = { path = \"%s\" }" % (crate, os.path.join(root, "src_rust", crate).replace("\\", "/")), "",
             "# outside the repository's workspace", "[workspace]", "",
             "# codegen-units = 1: see src_rust/Cargo.toml (MinGW and non-ASCII paths)",
             "[profile.release]", "codegen-units = 1", "", "[profile.dev]", "codegen-units = 1", ""]
    with open(os.path.join(d, "Cargo.toml"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(cargo))
    return missing


# ================================================================================ Python
def emit_python(out, root, module, functions, surface):
    d = os.path.join(out, "python")
    os.makedirs(d, exist_ok=True)
    shutil.copyfile(os.path.join(TEMPLATES, "harness.py"), os.path.join(d, "harness.py"))
    by = {f["c"]: f for f in surface["functions"]}
    table, missing = {}, []
    for name in functions:
        f = by[name]
        cands = [q for q, sig in f["python_sig"].items() if sig is not None and not sig.startswith("(self")]
        if not cands:
            missing.append(name)
            continue
        q = sorted(cands, key=lambda x: (x.count("."), x))[0]
        table[name] = {"python": q, "scheme": f["scheme"], "params": f["params"], "policy": f["policy"],
                       "method": f["method"]}
    with open(os.path.join(d, "map.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"module": module, "root": root, "functions": table}, fh, indent=1, sort_keys=True)
    return missing


def cmd_emit(args):
    root = os.path.realpath(args.root) if args.root else api_surface.repo_root()
    cases = read_cases(os.path.join(args.out, "cases.txt"))
    surface = api_surface.build(root, api_surface.load_name_map(api_surface.DEFAULT_NAME_MAP), [args.module])
    spec = api_surface.read_spec(root)
    functions = functions_of(cases)
    known = {f["c"] for f in surface["functions"]}
    unknown = [f for f in functions if f not in known]
    if unknown:
        raise HarnessError("cases name functions this checkout does not have: %s" % ", ".join(unknown))
    report = {"module": args.module, "root": root, "functions": functions,
              "no_adapter": {"c": emit_c(args.out, root, args.module, functions, surface, spec),
                             "rust": emit_rust(args.out, root, args.module, functions, surface),
                             "python": emit_python(args.out, root, args.module, functions, surface)}}
    with open(os.path.join(args.out, "adapters.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(report, f, indent=1, sort_keys=True)
    for lang, miss in report["no_adapter"].items():
        print("%-7s %d of %d functions adapted%s" % (lang, len(functions) - len(miss), len(functions),
                                                     (": no adapter for " + ", ".join(miss)) if miss else ""))
    return 0


# =================================================================================== run
def run_with_restart(cmd, cases_path, result_path, env=None, cwd=None, timeout=3600):
    """Run a harness; after a crash restart it after the case it died in."""
    ids = [c["id"] for c in read_cases(cases_path)]
    done, start = {}, 0
    with open(result_path, "w", encoding="utf-8", newline="\n") as out:
        while start is not None:
            p = subprocess.run(cmd + [cases_path, str(start)], capture_output=True, text=True, env=env, cwd=cwd,
                               timeout=timeout, errors="replace")
            last_begin, ended = None, False
            for line in p.stdout.splitlines():
                if line.startswith("begin "):
                    last_begin = int(line.split()[1])
                elif line.startswith("case="):
                    cid = int(line.split()[0][5:])
                    done[cid] = True
                    out.write(line + "\n")
                elif line == "end":
                    ended = True
            if ended and p.returncode == 0:
                break
            if last_begin is None or last_begin in done:
                raise HarnessError("%s stopped (exit %s) outside a case:\n%s" % (cmd[0], p.returncode, p.stderr[-2000:]))
            out.write("case=%d steps=crash:exit%s\n" % (last_begin, p.returncode))
            done[last_begin] = True
            later = [i for i in ids if i > last_begin]
            start = later[0] if later else None
    return len(done)


def cmd_run(args):
    root = os.path.realpath(args.root) if args.root else api_surface.repo_root()
    langs = args.lang.split(",") if args.lang else ["c", "rust", "python-pure"]
    cases = os.path.join(os.path.realpath(args.out), "cases.txt")
    jobs = str(args.jobs)
    for lang in langs:
        if lang == "c":
            d = os.path.join(args.out, "c")
            b = os.path.join(d, "build")
            cfg = ["cmake", "-S", d, "-B", b, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release"]
            if args.cc:
                cfg.append("-DCMAKE_C_COMPILER=" + args.cc)
            _check(subprocess.run(cfg, capture_output=True, text=True, errors="replace"), "cmake configure")
            _check(subprocess.run(["cmake", "--build", b, "--target", "misuse_c", "-j", jobs], capture_output=True,
                                  text=True, errors="replace"), "cmake build")
            exe = os.path.join(b, "misuse_c.exe" if os.name == "nt" else "misuse_c")
            n = run_with_restart([exe], cases, os.path.join(args.out, "results-c.txt"))
        elif lang == "rust":
            d = os.path.join(args.out, "rust")
            env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(d, "target"))
            _check(subprocess.run(["cargo", "build", "--release", "-j", jobs, "--manifest-path",
                                   os.path.join(d, "Cargo.toml")], capture_output=True, text=True, env=env,
                                  errors="replace"), "cargo build")
            exe = os.path.join(d, "target", "release", "nc_misuse_%s%s" % (_module(args.out), ".exe" if os.name == "nt" else ""))
            n = run_with_restart([exe], cases, os.path.join(args.out, "results-rust.txt"))
        elif lang in ("python-pure", "python-native"):
            env = dict(os.environ, NEWCIPHERS_BACKEND="pure" if lang == "python-pure" else "native")
            if lang == "python-native":
                if not args.native_lib:
                    raise HarnessError("python-native needs --native-lib (the newciphers_native library of this checkout)")
                env["NEWCIPHERS_NATIVE_LIB"] = os.path.realpath(args.native_lib)
            h = os.path.join(args.out, "python", "harness.py")
            n = run_with_restart([sys.executable, "-I", h, os.path.join(args.out, "python", "map.json")], cases,
                                 os.path.join(args.out, "results-%s.txt" % lang), env=env)
        else:
            raise HarnessError("unknown language %s (one of %s)" % (lang, ", ".join(LANGS)))
        print("%-13s %d cases run" % (lang, n))
    return 0


def _module(out):
    with open(os.path.join(out, "adapters.json"), encoding="utf-8") as f:
        return json.load(f)["module"]


def _check(p, what):
    if p.returncode != 0:
        raise HarnessError("%s failed (exit %d):\n%s\n%s" % (what, p.returncode, p.stdout[-4000:], p.stderr[-4000:]))


# =============================================================================== compare
def read_results(path):
    out = {}
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        for line in f:
            fields = line.split()
            if not fields or not fields[0].startswith("case="):
                continue
            cid = int(fields[0][5:])
            r = {"steps": [], "out": {}, "state": {}}
            for fl in fields[1:]:
                k, _, v = fl.partition("=")
                if k == "steps":
                    r["steps"] = v.split(",")
                elif k.startswith("out."):
                    r["out"][k[4:]] = v
                elif k.startswith("state."):
                    r["state"].setdefault(k[6:], v)
                    if v == "overflow":
                        r["state"][k[6:]] = "overflow"
            r["verdict"] = r["steps"][-1] if r["steps"] else "missing"
            out[cid] = r
    return out


def vclass(v):
    """ok / err / value:<n> / na / crash"""
    if v.startswith("err:"):
        return "err"
    if v.startswith("na:"):
        return "na"
    if v.startswith("crash"):
        return "crash"
    return v


def cmd_compare(args):
    out = args.out
    cases = read_cases(os.path.join(out, "cases.txt"))
    with open(os.path.join(out, "cases-summary.json"), encoding="utf-8") as f:
        summary = json.load(f)
    res = {}
    for lang in LANGS:
        r = read_results(os.path.join(out, "results-%s.txt" % lang))
        if r is not None:
            res[lang] = r
    if not res:
        raise HarnessError("no results-<lang>.txt in %s" % out)
    exact = summary.get("error_codes") == "exact"
    randomized = summary.get("randomized") or "(?!)"
    validators = summary.get("validators") or []
    zero_rule = summary.get("zero_on_error")
    findings, harness = [], []
    baseline_out = {}

    def add(kind, severity, c, langs, detail):
        findings.append({"kind": kind, "severity": severity, "case": c["id"], "function": c["calls"][-1],
                         "rule": c["rule"], "target": c.get("target"), "variant": c.get("variant"),
                         "languages": sorted(langs), "expect": c["expect"], "why": c.get("why"), "detail": detail})

    for c in cases:
        fn = c["calls"][-1]
        verdicts = {lang: r[c["id"]] for lang, r in res.items() if c["id"] in r}
        for lang in res:
            if c["id"] not in res[lang]:
                harness.append("case %d: no result from %s" % (c["id"], lang))
        if c["rule"] == "baseline":
            for lang, r in verdicts.items():
                # na:null / na:type-refused cannot occur in a baseline; any na here is an adapter gap
                if vclass(r["verdict"]) in ("err", "crash", "na"):
                    harness.append("case %d (%s %s): the baseline gives %s in %s"
                                   % (c["id"], fn, c.get("variant"), r["verdict"], lang))
                baseline_out[(fn, c.get("variant"), lang)] = r["out"]
        for lang, r in verdicts.items():
            v = vclass(r["verdict"])
            if v == "crash":
                add("crash", "vulnerability", c, [lang], r["verdict"])
            for name, st in r["state"].items():
                if st == "overflow":
                    add("out-of-bounds-write", "vulnerability", c, [lang], "output %s: guard bytes changed" % name)
                elif v == "err" and st == "dirty":
                    add("output-not-cleared", "misuse resistance", c, [lang],
                        "output %s partly written after %s" % (name, r["verdict"]))
                elif v == "err" and st == "untouched" and zero_rule \
                        and name not in (c.get("sized") or "").split(","):
                    # (an output sized by the input that is NULL with a length is not wiped on
                    # purpose: that length is the caller's error and may exceed the buffer)
                    add("output-not-cleared", "misuse resistance", c, [lang],
                        "output %s not zeroed after %s, but %s" % (name, r["verdict"], zero_rule["why"]))
            for step, sv in enumerate(r["steps"][:-1]):
                if vclass(sv) in ("err", "na") and not c["rule"].startswith(("state", "reuse")):
                    harness.append("case %d: setup step %d gives %s in %s" % (c["id"], step, sv, lang))
            if c["expect"] == "reject" and v not in ("err", "na", "crash") and not v.startswith("value:"):
                kind = "empty-secret-accepted" if c["rule"] in ("empty", "null-empty") and "rule (c)" in (c.get("why") or "") \
                    else "state-accepted" if c["rule"].startswith(("state", "reuse", "auth", "psk")) \
                    else "modified-input-accepted" if c["rule"].startswith("flip") \
                    else "limit-not-enforced"
                add(kind, "conformance" if kind == "limit-not-enforced" else "misuse resistance", c, [lang],
                    "%s accepted" % c.get("target", "input"))
            if c["expect"] == "accept" and v == "err" and c["rule"] != "baseline":
                add("valid-input-refused", "interoperability", c, [lang], r["verdict"])
            if c["expect"] == "same" and v == "ok":
                base = baseline_out.get((fn, c.get("variant"), lang))
                if base is not None and r["out"].get(c["target"]) != base.get(c["target"]):
                    add("alias-output-differs", "correctness", c, [lang], "in-place output differs from the baseline")
        # parity between the languages
        comparable = {lang: r for lang, r in verdicts.items() if vclass(r["verdict"]) not in ("na",)}
        classes = {lang: vclass(r["verdict"]) for lang, r in comparable.items()}
        if len(set(classes.values())) > 1:
            add("verdict-differs", "correctness", c, list(classes),
                ", ".join("%s %s" % (lang, comparable[lang]["verdict"]) for lang in sorted(comparable)))
        elif exact and set(classes.values()) == {"err"}:
            codes = {lang: r["verdict"] for lang, r in comparable.items()}
            if len(set(codes.values())) > 1:
                add("error-code-differs", "interoperability", c, list(codes),
                    ", ".join("%s %s" % kv for kv in sorted(codes.items())))
        elif set(classes.values()) == {"ok"} and not re.fullmatch(randomized, fn) \
                and not any(re.fullmatch(randomized, x) for x in c["calls"]):
            outs = {lang: json.dumps(r["out"], sort_keys=True) for lang, r in comparable.items()}
            if len(set(outs.values())) > 1:
                add("output-differs", "correctness", c, list(outs), "outputs differ for an accepted input")
    # validators: a value one validator refuses and another function accepts (per language)
    by_tag = {}
    for c in cases:
        if c.get("vtag"):
            by_tag.setdefault(c["vtag"], []).append(c)
    for tag, cs in by_tag.items():
        for lang, r in res.items():
            refused = [c for c in cs if c["id"] in r and vclass(r[c["id"]]["verdict"]) == "err"
                       and any(re.fullmatch(v, c["calls"][-1]) for v in validators)]
            accepted = [c for c in cs if c["id"] in r and vclass(r[c["id"]]["verdict"]) == "ok"]
            if refused and accepted:
                for c in accepted:
                    add("validation-inconsistent", "misuse resistance", c, [lang],
                        "%s refuses this %s value (case %d), %s accepts it"
                        % (refused[0]["calls"][-1], c.get("target"), refused[0]["id"], c["calls"][-1]))
    doc, kept = [], []
    for x in findings:
        d = next((d for d in summary.get("documented", []) if d["kind"] == x["kind"]
                  and re.fullmatch(d["function"], x["function"]) and d["rule"] == x["rule"]
                  and d["target"] == x["target"]), None)
        if d is None:
            kept.append(x)
        else:
            doc.append(dict(x, documented=d["why"]))
    findings = kept
    report = {"module": summary["module"], "cases": len(cases), "languages": sorted(res),
              "harness_errors": harness, "findings": findings, "documented": doc,
              "not_stated_in_tree": summary.get("not_stated_in_tree", [])}
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(report, f, indent=1, sort_keys=True)
    with open(os.path.join(out, "report.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write(render_report(report))
    print("%d cases, languages %s: %d harness errors, %d findings in %d groups"
          % (len(cases), ", ".join(sorted(res)), len(harness), len(findings), len(group(findings))))
    return 1 if harness else 0


def group(findings):
    g = {}
    for x in findings:
        key = (x["kind"], x["function"], x["rule"], x["target"], tuple(x["languages"]))
        g.setdefault(key, []).append(x)
    return g


def render_report(rep):
    w = ["# Misuse and parity run: %s" % rep["module"], "",
         "%d cases; languages: %s." % (rep["cases"], ", ".join(rep["languages"])), ""]
    if rep["harness_errors"]:
        w += ["## Harness errors (fix these first; findings below are not reliable)", ""]
        w += ["- %s" % h for h in rep["harness_errors"][:200]]
        if len(rep["harness_errors"]) > 200:
            w.append("- ... %d more" % (len(rep["harness_errors"]) - 200))
        w.append("")
    w += ["## Findings (grouped: kind, function, rule, parameter, languages)", "",
          "| Kind | Severity | Function | Rule | Parameter | Languages | Cases | Expected | Example |",
          "|---|---|---|---|---|---|---|---|---|"]
    for (kind, fn, rule, target, langs), xs in sorted(group(rep["findings"]).items()):
        ids = [x["case"] for x in xs]
        w.append("| %s | %s | `%s` | %s | %s | %s | %s | %s (%s) | %s |" % (
            kind, xs[0]["severity"], fn, rule, target or "", ", ".join(langs),
            ", ".join(str(i) for i in ids[:8]) + (" ... (%d)" % len(ids) if len(ids) > 8 else ""),
            xs[0]["expect"], xs[0]["why"] or "", xs[0]["detail"].replace("|", "/")))
    w.append("")
    if rep.get("documented"):
        w += ["## Documented behaviour (matched a recipe DOCUMENTED entry; not findings)", ""]
        for (kind, fn, rule, target, langs), xs in sorted(group(rep["documented"]).items()):
            w.append("- %s `%s` %s %s (%s): %d cases; %s" % (kind, fn, rule, target or "", ", ".join(langs),
                                                            len(xs), xs[0]["documented"]))
        w.append("")
    if rep["not_stated_in_tree"]:
        w += ["## Recipe sentences this tree does not contain (their rules were not applied)", ""]
        w += ["- %s" % x for x in rep["not_stated_in_tree"]]
        w.append("")
    return "\n".join(w)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("emit")
    e.add_argument("--module", required=True)
    e.add_argument("--out", required=True)
    e.add_argument("--root")
    r = sub.add_parser("run")
    r.add_argument("--out", required=True)
    r.add_argument("--root")
    r.add_argument("--lang", help="comma-separated: %s (default c,rust,python-pure)" % ", ".join(LANGS))
    r.add_argument("--jobs", type=int, default=2)
    r.add_argument("--cc", help="C compiler for cmake")
    r.add_argument("--native-lib", help="shared library for python-native")
    c = sub.add_parser("compare")
    c.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    try:
        return {"emit": cmd_emit, "run": cmd_run, "compare": cmd_compare}[args.cmd](args)
    except (HarnessError, api_surface.SurfaceError, subprocess.TimeoutExpired) as ex:
        print("misuse_harness: error: %s" % ex, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
