#!/usr/bin/env python3
"""Shared-state mutation audit of a C integration layer (OpenSSL provider) by reading.

    python -I .claude/skills/integration-hardening/scripts/shared_state.py [options]

Finds writes to reference-counted objects that can happen after the object has a second
holder. Nothing is compiled or run; the input is the C sources of one directory.

How it decides, step by step (every step is deterministic and printed with file:line):

  1. Reference-counted types: every struct with an int field named in REFCOUNT_FIELDS
     (`refcnt`, `references`, `refcount`, `ref_count`). Its other fields are the audited
     fields.
  2. Functions: every function definition of the .c files (comments, strings and
     preprocessor lines are blanked first; a function generated inside a #define is not seen,
     see 4). Per function the variables of an audited type (parameters, locals, `X *v = ...`)
     and the calls it makes, with their arguments.
  3. Writes: `v->f = ...`, `v->f op= ...`, `++`/`--`, `&v->f` passed to a call, `v->f` as the
     first argument of memcpy/memset/memmove/*free*/*cleanse*, and `h->k->f` written through a
     holder field `k` (see 5). A function that calls a function that writes `f` of its
     parameter writes `f` of the argument it passes (transitively).
  4. Entry points: every function named in an OSSL_DISPATCH initialiser,
     `(void (*)(void))name`. In a macro, `name_##id` is mapped to the function `name` when it
     exists (the generated wrapper only forwards).
  5. Sharing: an "up-ref" function is one that atomically increments the reference count
     (`CRYPTO_atomic_add(&x->refcnt, 1, ...)`, `CRYPTO_UP_REF`, `__atomic_*add*`, `++x->refcnt`).
     A function that calls it and then assigns the same variable to `h->k` makes `k` a holder
     field: every `h->k->f` (or a local assigned from `h->k`) is a read on a shared reference.
  6. Exclusions, each one printed in the "excluded" list:
       fresh      the object was created in the same function by a constructor (a function
                  that allocates the type and sets the reference count) before the write or
                  before the call that leads to it;
       last-ref   the write follows a top-level `if (...) return/goto` whose condition reads
                  the reference count (the destructor after the final decrement).
  7. Guards: a top-level `if (C) <statement or block that ends in return or goto>` placed
     before the write, where C reads fields of the same object (directly or through a static
     predicate function that reads them). For each write the result is
       unguarded   no such guard: any holder can be affected;
       partial     guards exist, none reads the written field: needs a judgement;
       guarded     a guard reads the written field.
     Only unguarded and partial writes reachable from an entry point on a non-fresh object are
     reported. "A guard reads the field" is a heuristic: it does not prove that the guard
     refuses the write; the skill makes the reader confirm every partial row.
  8. Stated invariants: comments inside the reported functions and the struct definition that
     use words such as immutable, never, only once, read-only, invariant, must not. They are
     listed for comparison with the code (comment-versus-code contradictions).

Judgements: reference/audit-judgements.json holds rows the owner has decided are not
findings, keyed by function, field and the SHA-256 of the function's normalised body. A
change of the function makes the judgement stale and the row is reported again.

Modes:
  (default)       Markdown report on standard output (or --output)
  --format json   the same data as JSON
  --check         exit status 1 if an unjudged or stale row exists

Options: --src DIR (default integrations/openssl-provider/src), --judgements FILE,
--root DIR (repository root for the relative paths; default: the current directory).
"""

import argparse
import hashlib
import json
import os
import re
import sys

REFCOUNT_FIELDS = ("refcnt", "references", "refcount", "ref_count")
FREE_LIKE = re.compile(r"(?:^|_)(?:free|clear_free|cleanse|memcpy|memmove|memset|clear)$|^(?:free|memcpy|memmove|memset)$")
INVARIANT_WORDS = re.compile(
    r"immutab|never|only once|written once|read-only|readonly|invariant|must not|is constant|const after",
    re.IGNORECASE)
KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "do", "else", "case", "goto",
            "defined", "_Alignof", "alignof", "__attribute__"}

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_JUDGEMENTS = os.path.join(os.path.dirname(HERE), "reference", "audit-judgements.json")


# ---------------------------------------------------------------- lexing ----------------------

def blank(text):
    """Return (code, comments, macros): code with comments, string and char literals and
    preprocessor lines replaced by spaces (newlines kept), the comments as (line, text), and
    the preprocessor directives as (line, text) with continuations joined."""
    out = []
    comments = []
    macros = []
    i, n, line = 0, len(text), 1
    at_line_start = True
    while i < n:
        c = text[i]
        if at_line_start and c in " \t":
            out.append(c)
            i += 1
            continue
        if at_line_start and c == "#":
            start_line = line
            j = i
            buf = []
            while j < n:
                if text[j] == "\\" and j + 1 < n and text[j + 1] == "\n":
                    buf.append(" ")
                    out.append("  ")
                    out[-1] = " \n"
                    j += 2
                    line += 1
                    continue
                if text[j] == "\n":
                    break
                if text.startswith("/*", j):
                    k = text.find("*/", j + 2)
                    k = n if k < 0 else k + 2
                    seg = text[j:k]
                    comments.append((line, seg))
                    line += seg.count("\n")
                    out.append("".join("\n" if ch == "\n" else " " for ch in seg))
                    j = k
                    continue
                buf.append(text[j])
                out.append(" ")
                j += 1
            macros.append((start_line, "".join(buf)))
            i = j
            continue
        at_line_start = False
        if text.startswith("/*", i):
            k = text.find("*/", i + 2)
            k = n if k < 0 else k + 2
            seg = text[i:k]
            comments.append((line, seg))
            line += seg.count("\n")
            out.append("".join("\n" if ch == "\n" else " " for ch in seg))
            i = k
            continue
        if text.startswith("//", i):
            k = text.find("\n", i)
            k = n if k < 0 else k
            comments.append((line, text[i:k]))
            out.append(" " * (k - i))
            i = k
            continue
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\":
                    j += 1
                if j < n and text[j] == "\n":
                    break
                j += 1
            out.append(c + " " * max(0, j - i - 1) + (c if j < n else ""))
            i = j + 1
            continue
        if c == "\n":
            line += 1
            at_line_start = True
        out.append(c)
        i += 1
    return "".join(out), comments, macros


def line_of(code, pos):
    return code.count("\n", 0, pos) + 1


def match_paren(code, pos, open_ch="(", close_ch=")"):
    depth = 0
    for j in range(pos, len(code)):
        if code[j] == open_ch:
            depth += 1
        elif code[j] == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return -1


def split_args(s):
    args, depth, cur = [], 0, []
    for ch in s:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail or args:
        args.append(tail)
    return args


# ---------------------------------------------------------------- model -----------------------

class Func:
    def __init__(self, name, path, code, start, body_open, body_close, params_text, ret_text):
        self.name = name
        self.path = path
        self.code = code            # the whole blanked file
        self.start = start
        self.open = body_open
        self.close = body_close
        self.params_text = params_text
        self.ret_text = ret_text
        self.params = []            # (name, type) in order
        self.vars = {}              # name -> type for audited types
        self.writes = []            # (field, var, pos, how)
        self.calls = []             # (callee, args, pos)
        self.guards = []            # (pos_end, fields, var, kind)
        self.fresh = {}             # var -> pos of constructor assignment
        self.reads_shared = []      # (field, pos, expr)

    @property
    def body(self):
        return self.code[self.open + 1:self.close]

    def line(self, pos):
        return line_of(self.code, pos)

    def body_hash(self, raw):
        txt = re.sub(r"\s+", " ", raw[self.start:self.close + 1]).strip()
        return hashlib.sha256(txt.encode("utf-8")).hexdigest()


def find_structs(code, path):
    """typedef struct name { ... } T;  and  struct name { ... };"""
    res = []
    for m in re.finditer(r"\b(typedef\s+)?struct\s*(\w*)\s*\{", code):
        o = m.end() - 1
        c = match_paren(code, o, "{", "}")
        if c < 0:
            continue
        body = code[o + 1:c]
        tail = code[c + 1:c + 200]
        tname = None
        if m.group(1):
            t = re.match(r"\s*(\w+)\s*;", tail)
            if t:
                tname = t.group(1)
        fields = []
        for decl in body.split(";"):
            d = decl.strip()
            if not d:
                continue
            fm = re.search(r"(\w+)\s*(\[[^\]]*\])?\s*$", d)
            if fm:
                fields.append((fm.group(1), d, line_of(code, o + 1 + body.find(decl))))
        res.append({"tag": m.group(2) or None, "typedef": tname, "fields": fields,
                    "path": path, "line": line_of(code, m.start()), "end": c})
    return res


FUNC_HEAD = re.compile(r"([A-Za-z_][\w\s\*]*?)\b([A-Za-z_]\w*)\s*\(")


def find_functions(code, path):
    funcs = []
    depth = 0
    last_stmt_end = 0
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch == "{":
            if depth == 0:
                head = code[last_stmt_end:i]
                hs = head.rstrip()
                if hs.endswith(")") and "=" not in head:
                    # find the parameter list: the last balanced (...) of the head
                    close = len(hs) - 1
                    d = 0
                    k = close
                    while k >= 0:
                        if hs[k] == ")":
                            d += 1
                        elif hs[k] == "(":
                            d -= 1
                            if d == 0:
                                break
                        k -= 1
                    before = hs[:k]
                    nm = re.search(r"([A-Za-z_]\w*)\s*$", before)
                    if nm and nm.group(1) not in KEYWORDS:
                        body_close = match_paren(code, i, "{", "}")
                        if body_close > 0:
                            f = Func(nm.group(1), path, code, last_stmt_end + (len(head) - len(head.lstrip())),
                                     i, body_close, hs[k + 1:close], before[:nm.start()].strip())
                            funcs.append(f)
                            i = body_close + 1
                            last_stmt_end = i
                            continue
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                last_stmt_end = i + 1
        elif ch == ";" and depth == 0:
            last_stmt_end = i + 1
        i += 1
    return funcs


def type_of_decl(decl, type_names):
    for t in type_names:
        if re.search(r"(?:\bstruct\s+)?\b%s\b\s*\*" % re.escape(t), decl):
            return t
    return None


# ---------------------------------------------------------------- analysis --------------------

def analyse(src_dir, root, judgements_path):
    files = sorted(f for f in os.listdir(src_dir) if f.endswith((".c", ".h")))
    raw = {}
    blanked = {}
    comments = {}
    macros = {}
    for f in files:
        p = os.path.join(src_dir, f)
        with open(p, encoding="utf-8", errors="replace") as fh:
            raw[f] = fh.read()
        blanked[f], comments[f], macros[f] = blank(raw[f])

    rel = lambda f: os.path.relpath(os.path.join(src_dir, f), root).replace(os.sep, "/")

    # 1. reference-counted types
    types = {}
    for f in files:
        for s in find_structs(blanked[f], f):
            names = [x[0] for x in s["fields"]]
            rc = [x for x in names if x in REFCOUNT_FIELDS]
            if not rc:
                continue
            tnames = [t for t in (s["typedef"], s["tag"]) if t]
            info = {"names": tnames, "refcount": rc[0],
                    "fields": [x for x in s["fields"] if x[0] != rc[0]],
                    "where": "%s:%d" % (rel(f), s["line"]), "file": f, "line": s["line"],
                    "end_line": line_of(blanked[f], s["end"])}
            types[tnames[0]] = info
    type_names = [n for t in types.values() for n in t["names"]]
    if not types:
        return {"error": "no reference-counted struct found in %s" % rel(".")}

    def type_key(t):
        for k, v in types.items():
            if t in v["names"]:
                return k
        return None

    # 2. functions
    funcs = {}
    for f in files:
        if not f.endswith(".c"):
            continue
        for fn in find_functions(blanked[f], f):
            funcs.setdefault(fn.name, fn)

    # variables of audited types
    for fn in funcs.values():
        for p in split_args(fn.params_text):
            t = type_of_decl(p, type_names)
            nm = re.search(r"(\w+)\s*(\[[^\]]*\])?\s*$", p)
            pname = nm.group(1) if nm else ""
            fn.params.append((pname, type_key(t) if t else None))
            if t:
                fn.vars[pname] = type_key(t)
        for m in re.finditer(r"(?:\bstruct\s+)?\b(%s)\b\s*\*\s*(?:const\s+)?(\w+)" %
                             "|".join(map(re.escape, type_names)), fn.body):
            fn.vars.setdefault(m.group(2), type_key(m.group(1)))
        for m in re.finditer(r"\b(%s)\b\s*\*\s*(\w+)\s*,\s*\*\s*(\w+)" %
                             "|".join(map(re.escape, type_names)), fn.body):
            fn.vars.setdefault(m.group(2), type_key(m.group(1)))
            fn.vars.setdefault(m.group(3), type_key(m.group(1)))

    # calls
    for fn in funcs.values():
        b0 = fn.open + 1
        for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", fn.body):
            name = m.group(1)
            if name in KEYWORDS:
                continue
            o = b0 + m.end() - 1
            c = match_paren(fn.code, o)
            if c < 0:
                continue
            fn.calls.append((name, split_args(fn.code[o + 1:c]), b0 + m.start()))

    # 5a. up-ref functions and constructors
    up_ref = set()
    ctors = set()
    for fn in funcs.values():
        for k, t in types.items():
            rc = re.escape(t["refcount"])
            body = fn.body
            if (re.search(r"CRYPTO_atomic_add\s*\(\s*&\s*\w+->%s\s*,\s*1\s*," % rc, body)
                    or re.search(r"CRYPTO_UP_REF\s*\(\s*&\s*\w+->%s" % rc, body)
                    or re.search(r"__atomic_(?:add_fetch|fetch_add)\s*\(\s*&\s*\w+->%s" % rc, body)
                    or re.search(r"\+\+\s*\w+->%s\b|\w+->%s\s*\+\+|\w+->%s\s*\+=\s*1\b" % (rc, rc, rc), body)):
                up_ref.add(fn.name)
            if (type_of_decl(fn.ret_text + " *", t["names"]) or any(n in fn.ret_text for n in t["names"])) \
                    and re.search(r"\w+->%s\s*=\s*1\s*;" % rc, body) \
                    and re.search(r"alloc\s*\(", body):
                ctors.add(fn.name)

    # fresh objects: v = ctor(...) or v = *alloc(sizeof(*v))
    for fn in funcs.values():
        b0 = fn.open + 1
        for m in re.finditer(r"\b(\w+)\s*=\s*(\w+)\s*\(", fn.body):
            v, callee = m.group(1), m.group(2)
            if v in fn.vars and (callee in ctors or re.search(r"alloc$", callee)):
                fn.fresh.setdefault(v, b0 + m.start())

    # holder fields: a function that calls an up-ref function on v and assigns v to h->k
    holders = {}
    for fn in funcs.values():
        for callee, args, pos in fn.calls:
            if callee in up_ref and args:
                v = args[0].strip()
                for m in re.finditer(r"\b(\w+)->(\w+)\s*=\s*%s\s*;" % re.escape(v), fn.body):
                    holders.setdefault(m.group(2), []).append(
                        "%s:%d (%s)" % (rel(fn.path), fn.line(fn.open + 1 + m.start()), fn.name))

    all_fields = {k: [x[0] for x in t["fields"]] for k, t in types.items()}

    # 3. direct writes
    for fn in funcs.values():
        b0 = fn.open + 1
        body = fn.body
        for v, tk in list(fn.vars.items()):
            for fld in all_fields[tk]:
                acc = r"\b%s\s*->\s*%s\b" % (re.escape(v), re.escape(fld))
                for m in re.finditer(acc + r"(?:\s*\[[^\]]*\])?\s*(=(?!=)|[-+*/&|^]=|<<=|>>=|\+\+|--)", body):
                    fn.writes.append((fld, v, b0 + m.start(), "assignment"))
                for m in re.finditer(r"(\+\+|--)\s*" + acc, body):
                    fn.writes.append((fld, v, b0 + m.start(), "increment"))
                for m in re.finditer(r"(?<![&\w)\]])&(?!&)\s*" + acc, body):
                    fn.writes.append((fld, v, b0 + m.start(), "address taken"))
        for callee, args, pos in fn.calls:
            if not args:
                continue
            if FREE_LIKE.search(callee):
                a0 = args[0]
                for v, tk in fn.vars.items():
                    for fld in all_fields[tk]:
                        if re.fullmatch(r"\(?\s*(?:\([^)]*\)\s*)?%s\s*->\s*%s\s*\)?" % (re.escape(v), re.escape(fld)), a0):
                            fn.writes.append((fld, v, pos, "%s()" % callee))
        # writes through a holder field: h->k->f = ...
        for k in holders:
            for tk, flds in all_fields.items():
                for fld in flds:
                    acc = r"\b\w+\s*->\s*%s\s*->\s*%s\b" % (re.escape(k), re.escape(fld))
                    for m in re.finditer(acc + r"\s*(=(?!=)|[-+*/&|^]=)", body):
                        fn.writes.append((fld, "->%s" % k, b0 + m.start(), "assignment through holder"))
    # dedupe writes
    for fn in funcs.values():
        seen = set()
        uniq = []
        for w in sorted(fn.writes, key=lambda x: x[2]):
            key = (w[0], w[1], w[2])
            if key not in seen:
                seen.add(key)
                uniq.append(w)
        fn.writes = uniq

    # predicates: static functions returning int that read fields of their parameter
    def fields_read(expr, var, tk):
        got = set()
        for fld in all_fields[tk] + [types[tk]["refcount"]]:
            if re.search(r"\b%s\s*->\s*%s\b" % (re.escape(var), re.escape(fld)), expr):
                got.add(fld)
        return got

    predicates = {}
    for fn in funcs.values():
        if len(fn.params) >= 1 and fn.params[0][1] and not fn.writes:
            m = re.fullmatch(r"\s*return\s+(.*);\s*", fn.body, re.S)
            if m:
                fr = fields_read(m.group(1), fn.params[0][0], fn.params[0][1])
                if fr:
                    predicates[fn.name] = fr

    # 7. guards at the top level of a function body
    def top_level_ifs(fn):
        """(cond_text, end_pos_of_statement, exits) for each top-level if of the body."""
        code = fn.code
        res = []
        i = fn.open + 1
        depth = 0
        while i < fn.close:
            ch = code[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            elif depth == 0 and code.startswith("if", i) and not re.match(r"\w", code[i - 1]) \
                    and re.match(r"if\s*\(", code[i:]):
                o = code.index("(", i)
                c = match_paren(code, o)
                cond = code[o + 1:c]
                j = c + 1
                while code[j].isspace():
                    j += 1
                if code[j] == "{":
                    e = match_paren(code, j, "{", "}")
                    stmt = code[j + 1:e]
                    last = [s.strip() for s in stmt.split(";") if s.strip()]
                    exits = bool(last) and re.match(r"(return|goto)\b", last[-1].split("\n")[-1].strip() or last[-1]) is not None
                    if not exits and last:
                        exits = re.search(r"(^|[\s;{}])(return|goto)\b[^;]*$", stmt.strip().rstrip(";").rsplit(";", 1)[-1]) is not None
                    end = e
                else:
                    e = code.index(";", j)
                    stmt = code[j:e]
                    exits = re.match(r"\s*(return|goto)\b", stmt) is not None
                    end = e
                # an "else" makes it not a plain guard
                k = end + 1
                while k < fn.close and code[k].isspace():
                    k += 1
                if code.startswith("else", k):
                    exits = False
                res.append((cond, end, exits, i))
                i = end + 1
                continue
            i += 1
        return res

    for fn in funcs.values():
        for cond, end, exits, start in top_level_ifs(fn):
            if not exits:
                continue
            for v, tk in fn.vars.items():
                fr = fields_read(cond, v, tk)
                for pm in re.finditer(r"\b(\w+)\s*\(\s*%s\s*\)" % re.escape(v), cond):
                    fr |= predicates.get(pm.group(1), set())
                if fr:
                    kind = "last-ref" if types[tk]["refcount"] in fr else "field"
                    fn.guards.append((end, fr, v, kind, start))

    # transitive writes: f writes param p's field fld at pos (via call)
    # summary[fn] = set of (param_index, field)
    def direct_param_writes(fn):
        out = []
        pidx = {p[0]: i for i, p in enumerate(fn.params) if p[1]}
        for fld, v, pos, how in fn.writes:
            if v in pidx:
                out.append((pidx[v], fld, pos, how, None))
        return out

    summary = {name: direct_param_writes(fn) for name, fn in funcs.items()}
    changed = True
    while changed:
        changed = False
        for fn in funcs.values():
            pidx = {p[0]: i for i, p in enumerate(fn.params) if p[1]}
            have = {(x[0], x[1], x[2]) for x in summary[fn.name]}
            for callee, args, pos in fn.calls:
                if callee not in summary or callee == fn.name:
                    continue
                for (ci, fld, cpos, how, via) in summary[callee]:
                    if ci < len(args):
                        a = args[ci].strip()
                        if a in pidx and (pidx[a], fld, pos) not in have:
                            summary[fn.name].append((pidx[a], fld, pos, "via %s()" % callee, callee))
                            have.add((pidx[a], fld, pos))
                            changed = True

    # every write site, direct or via a call, per function: (field, var, pos, how, callee)
    def write_sites(fn):
        sites = [(fld, v, pos, how, None) for fld, v, pos, how in fn.writes]
        for callee, args, pos in fn.calls:
            if callee not in summary or callee == fn.name:
                continue
            for (ci, fld, cpos, how, via) in summary[callee]:
                if ci < len(args):
                    a = args[ci].strip()
                    if a in fn.vars or is_holder_expr(a) or a in [p[0] for p in fn.params]:
                        sites.append((fld, a, pos, "via %s()" % callee, callee))
        return sites

    def is_holder_expr(a):
        m = re.fullmatch(r"\w+\s*->\s*(\w+)", a)
        return bool(m) and m.group(1) in holders

    def classify(fn, fld, v, pos):
        gs = [g for g in fn.guards if g[0] < pos and g[2] == v]
        if any(g[3] == "last-ref" for g in gs):
            return "last-ref", gs
        if v in fn.fresh and fn.fresh[v] < pos:
            # fresh only until the function publishes it (up-ref, or stored in a holder field)
            between = fn.code[fn.fresh[v]:pos]
            published = any(c in up_ref and a and a[0].strip() == v and fn.fresh[v] < cp < pos
                            for c, a, cp in fn.calls) or \
                re.search(r"->\s*\w+\s*=\s*%s\s*;" % re.escape(v), between)
            if not published:
                return "fresh", gs
        if not gs:
            return "unguarded", gs
        if any(fld in g[1] for g in gs):
            return "guarded", gs
        return "partial", gs

    # 4. entry points from OSSL_DISPATCH initialisers (in code and in macros)
    entries = {}
    for f in files:
        texts = [(blanked[f], 0)] + [(m[1], m[0]) for m in macros[f]]
        for txt, base in texts:
            for m in re.finditer(r"\{\s*(OSSL_FUNC_\w+)\s*,\s*\(\s*void\s*\(\s*\*\s*\)\s*\(\s*void\s*\)\s*\)\s*(\w+(?:\s*##\s*\w+)?)\s*\}", txt):
                tok = re.sub(r"\s+", "", m.group(2))
                name = tok
                if "##" in tok:
                    name = tok.split("##")[0].rstrip("_")
                if name in funcs:
                    ln = base if base else line_of(txt, m.start())
                    entries.setdefault(name, []).append((m.group(1), "%s:%d" % (rel(f), ln)))

    # walk from entries; a path stops at a fresh object
    rows = []
    excluded = []

    def walk(fname, var, path, depth, seen):
        fn = funcs[fname]
        for fld, v, pos, how, callee in write_sites(fn):
            if v != var:
                continue
            cls, gs = classify(fn, fld, v, pos)
            step = "%s() %s:%d" % (fname, rel(fn.path), fn.line(pos))
            if callee is None:
                if cls in ("fresh", "last-ref"):
                    excluded.append((path + [step], fld, cls))
                    continue
                rows.append((path + [step], fld, cls, gs, fname, how, pos))
            else:
                if cls in ("fresh", "last-ref"):
                    excluded.append((path + [step + " -> " + callee + "()"], fld, cls))
                    continue
                if cls == "guarded":
                    continue
                if depth > 8 or callee in seen:
                    continue
                cfn = funcs[callee]
                # the parameter of the callee that receives var
                for callee2, args, cpos in fn.calls:
                    if callee2 == callee and cpos == pos:
                        for i, a in enumerate(args):
                            if a.strip() == var and i < len(cfn.params) and cfn.params[i][1]:
                                inner_rows_before = len(rows)
                                walk(callee, cfn.params[i][0], path + [step + " (call, %s)" % ("no guard" if cls == "unguarded" else "guard reads other fields")], depth + 1, seen | {callee})
                                # an outer guard decides for the inner writes
                                for r in range(inner_rows_before, len(rows)):
                                    p_, fl_, c_, g_, f_, h_, ps_ = rows[r]
                                    if cls == "partial" and c_ == "unguarded":
                                        rows[r] = (p_, fl_, "partial", gs, f_, h_, ps_)

    for e, where in sorted(entries.items()):
        fn = funcs[e]
        head = ["%s [%s, %s]" % (e, where[0][0], where[0][1])]
        # every object of an audited type the entry point handles: its parameters, locals
        # (converted from a void * parameter, fresh, or loaded) and holder fields h->k
        targets = list(fn.vars)
        for callee, args, pos in fn.calls:
            for a in args:
                a = a.strip()
                if is_holder_expr(a) and a not in targets:
                    targets.append(a)
        # a void * parameter handed on unchanged to a parameter of an audited type
        for pname, tk in fn.params:
            if tk is None and pname and pname not in targets:
                for callee, args, pos in fn.calls:
                    if callee in funcs and pname in [x.strip() for x in args]:
                        i = [x.strip() for x in args].index(pname)
                        cp = funcs[callee].params
                        if i < len(cp) and cp[i][1]:
                            targets.append(pname)
                            break
        for v in targets:
            walk(e, v, head, 0, {e})

    # readers on shared references
    readers = {}
    for fn in funcs.values():
        b0 = fn.open + 1
        aliases = set()
        for k in holders:
            for m in re.finditer(r"\b(\w+)\s*=\s*\w+\s*->\s*%s\s*;" % re.escape(k), fn.body):
                aliases.add(m.group(1))
        for tk, flds in all_fields.items():
            for fld in flds:
                pats = [r"\b\w+\s*->\s*%s\s*->\s*%s\b" % (re.escape(k), re.escape(fld)) for k in holders]
                pats += [r"\b%s\s*->\s*%s\b" % (re.escape(a), re.escape(fld)) for a in aliases]
                for pat in pats:
                    for m in re.finditer(pat, fn.body):
                        readers.setdefault(fld, []).append("%s() %s:%d" % (fn.name, rel(fn.path), fn.line(b0 + m.start())))
    for fld in readers:
        readers[fld] = sorted(set(readers[fld]), key=lambda s: (s.split()[1].rsplit(":", 1)[0], int(s.rsplit(":", 1)[1])))

    # judgements
    judg = []
    if judgements_path and os.path.exists(judgements_path):
        with open(judgements_path, encoding="utf-8") as fh:
            judg = json.load(fh).get("judgements", [])

    findings = []
    seen_rows = set()
    for path, fld, cls, gs, fname, how, pos in rows:
        if cls == "guarded":
            continue
        fn = funcs[fname]
        key = (tuple(path), fld)
        if key in seen_rows:
            continue
        seen_rows.add(key)
        h = fn.body_hash(raw[fn.path])
        status = "open"
        reason = ""
        for j in judg:
            if j.get("function") == fname and j.get("field") == fld:
                if j.get("body_sha256") == h:
                    status = "judged: " + j.get("status", "")
                    reason = j.get("reason", "")
                else:
                    status = "stale judgement"
                    reason = "the function changed since the judgement (%s)" % j.get("status", "")
        guard_txt = ["%s:%d reads %s" % (rel(fn.path), fn.line(g[4]), ",".join(sorted(g[1]))) for g in gs]
        findings.append({
            "class": cls, "field": fld, "chain": path, "write": "%s:%d" % (rel(fn.path), fn.line(pos)),
            "how": how, "function": fname, "body_sha256": h, "guards_before": guard_txt,
            "readers_on_shared_reference": readers.get(fld, []), "status": status, "reason": reason})

    # 8. stated invariants: comments in functions that write and in the struct definitions
    inv = []
    writer_fns = {f["function"] for f in findings}
    for f in files:
        for ln, txt in comments[f]:
            if not INVARIANT_WORDS.search(txt):
                continue
            where = None
            for fn in funcs.values():
                if fn.path == f and fn.line(fn.start) <= ln <= fn.line(fn.close) and \
                        (fn.name in writer_fns or any(fn.name == c for c in summary if summary[c])):
                    where = fn.name
            for t in types.values():
                if t["file"] == f and t["line"] - 15 <= ln <= t["end_line"]:
                    where = where or "struct " + t["names"][0]
            if where:
                inv.append({"where": "%s:%d" % (rel(f), ln), "context": where,
                            "text": re.sub(r"\s+", " ", txt.strip("/* \n"))[:400]})

    return {
        "source_dir": rel("."),
        "types": [{"type": k, "refcount": t["refcount"], "fields": [x[0] for x in t["fields"]], "where": t["where"]}
                  for k, t in types.items()],
        "up_ref_functions": sorted(up_ref), "constructors": sorted(ctors),
        "holder_fields": holders, "entry_points": len(entries),
        "findings": findings,
        "excluded": sorted({(" -> ".join(p), fl, c) for p, fl, c in excluded}),
        "stated_invariants": inv,
    }


def to_markdown(res):
    out = []
    w = out.append
    w("# Shared-state mutation audit: %s" % res["source_dir"])
    w("")
    w("Generated by `.claude/skills/integration-hardening/scripts/shared_state.py` (reading only;")
    w("how it decides is in the docstring of the script).")
    w("")
    w("## Reference-counted types")
    w("")
    w("| Type | Reference count | Audited fields | Defined at |")
    w("|---|---|---|---|")
    for t in res["types"]:
        w("| `%s` | `%s` | %s | %s |" % (t["type"], t["refcount"], ", ".join("`%s`" % f for f in t["fields"]), t["where"]))
    w("")
    w("- Up-ref functions: %s" % (", ".join("`%s`" % x for x in res["up_ref_functions"]) or "none"))
    w("- Constructors: %s" % (", ".join("`%s`" % x for x in res["constructors"]) or "none"))
    w("- Holder fields (a reference taken with up-ref is stored there): %s" % (
        "; ".join("`%s` at %s" % (k, ", ".join(v)) for k, v in res["holder_fields"].items()) or "none"))
    w("- Entry points (functions named in an OSSL_DISPATCH table): %d" % res["entry_points"])
    w("")
    w("## Writes after publication")
    w("")
    if not res["findings"]:
        w("None: every write reachable from an entry point is on a fresh object, after the last")
        w("reference, or behind a guard that reads the written field.")
    else:
        w("| # | Status | Class | Field | Write | Chain from the entry point | Guards before the write |")
        w("|---|---|---|---|---|---|---|")
        for i, f in enumerate(res["findings"], 1):
            status = f["status"] + ((": " + f["reason"]) if f["reason"] else "")
            w("| %d | %s | %s | `%s` | %s (%s) | %s | %s |" % (
                i, status, f["class"], f["field"], f["write"], f["how"],
                " -> ".join(f["chain"]), "; ".join(f["guards_before"]) or "none"))
        w("")
        w("Readers of the written fields on a shared reference (a holder field or a local loaded from it):")
        w("")
        done = set()
        for f in res["findings"]:
            if f["field"] in done:
                continue
            done.add(f["field"])
            w("- `%s`: %s" % (f["field"], "; ".join(f["readers_on_shared_reference"]) or "none found"))
    w("")
    w("## Stated invariants (compare with the rows above)")
    w("")
    if not res["stated_invariants"]:
        w("None found.")
    for s_ in res["stated_invariants"]:
        w("- %s (%s): %s" % (s_["where"], s_["context"], s_["text"]))
    w("")
    w("## Excluded write sites")
    w("")
    counts = {}
    for chain, fld, reason in res["excluded"]:
        entry = chain.split(" ", 1)[0]
        counts.setdefault((entry, reason), set()).add(fld)
    if not counts:
        w("None.")
    for (entry, reason), flds in sorted(counts.items()):
        w("- `%s`: %s (%s)" % (entry, reason, ", ".join("`%s`" % x for x in sorted(flds))))
    w("")
    w("fresh: the object was created in the same function and not yet published; last-ref: the")
    w("write follows a guard on the reference count (destructor). `--format json` lists every site.")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--src", default="integrations/openssl-provider/src")
    ap.add_argument("--root", default=".")
    ap.add_argument("--judgements", default=DEFAULT_JUDGEMENTS)
    ap.add_argument("--format", choices=("md", "json"), default="md")
    ap.add_argument("--output")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if not os.path.isdir(a.src):
        print("shared_state.py: no directory %s" % a.src, file=sys.stderr)
        return 2
    res = analyse(a.src, a.root, a.judgements)
    if "error" in res:
        print("shared_state.py: " + res["error"], file=sys.stderr)
        return 2
    text = json.dumps(res, indent=2) if a.format == "json" else to_markdown(res)
    if a.output:
        with open(a.output, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    else:
        sys.stdout.write(text + "\n")
    if a.check:
        bad = [f for f in res["findings"] if not f["status"].startswith("judged")]
        for f in bad:
            print("%s %s %s %s" % (f["status"], f["class"], f["field"], " -> ".join(f["chain"])), file=sys.stderr)
        if bad:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
