#!/usr/bin/env python3
"""Public API of libnewciphers in C, Rust and Python, mapped onto each other.

    python -I .claude/skills/api-misuse-and-parity/scripts/api_surface.py [options]

Sources, none of them parsed a second time where a parse already exists:

  C       src/common/nc_exports.txt (every exported function and its CMake target) and
          src_python/newciphers/_native/_spec.py (the parameter roles of every scheme function).
          Both are written by src_python/native/gen_bindings.py from one parse of include/nc_*.h;
          `gen_bindings.py --check` (CI) proves they are current. The four nc_common.h functions
          are bound by hand in _native/_lib.py and have no _spec entry; their parameters are
          taken from reference/name-map.json. The header line of each function is located by
          searching for "<name>(" in include/nc_<scheme>.h (a citation, not a parse).
  Python  the wiring of the native backend (newciphers.backend.wire_all(), run with the pure
          backend, no library needed): for every C function the public Python names that the
          native backend routes to it, every pure-only operation (reference_only) and every C
          function without a Python counterpart (native_only). The Python signature is read with
          inspect from the pure function.
  Rust    src_rust/nc_<scheme>/src: a small lexer (comments, strings and character literals
          removed) and a brace walk that collects every `pub fn` reachable from the crate root
          (through `pub mod`, `pub use` of a private module, and `macro_rules!` templates that
          declare `pub mod $name`, expanded with the module names of their invocations), with
          its full signature. Methods of inherent `impl` blocks are `Type::method`.

Alignment (reference/name-map.json holds every exception, each with a reason):

  nc_<scheme>[_<ps>]_<method>  ->  Rust  <module>::<method> in crate nc_<scheme>, where <module> is
                                         <scheme>_<ps>, <scheme><ps> or <ps> when the C function has
                                         a parameter set, else the crate root;
                                         or the explicit entry of name-map.json "rust".
                                   Python  as the native backend wires it.

Modes:
  (default)        Markdown report to standard output or --output
  --format json    the same data as JSON (with the C parameter roles and the signatures)
  --module NAME    limit to one scheme (repeatable)
  --check          exit status 1 when a C function has no Rust or Python counterpart and no
                   name-map entry explains it, when a public Rust or Python function has no C
                   counterpart and no entry explains it, when a name-map entry names something
                   that does not exist, or when nc_exports.txt and _spec.py disagree

Python 3.8 or newer, standard library only. Run from anywhere inside the checkout.
"""

import argparse
import ast
import contextlib
import io
import json
import os
import re
import subprocess
import sys

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_NAME_MAP = os.path.join(SKILL_DIR, "reference", "name-map.json")


class SurfaceError(Exception):
    pass


def repo_root():
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        out = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=here,
                             capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        out = ""
    if out and os.path.isfile(os.path.join(out, SPEC_PATH)):
        return os.path.realpath(out)
    # the skill lives in <root>/.claude/skills/<name>/scripts
    root = os.path.realpath(os.path.join(here, "..", "..", "..", ".."))
    if not os.path.isfile(os.path.join(root, SPEC_PATH)):
        raise SurfaceError("cannot find the repository root (%s)" % SPEC_PATH)
    return root


SPEC_PATH = os.path.join("src_python", "newciphers", "_native", "_spec.py")


def rel(root, path):
    return os.path.relpath(path, root).replace(os.sep, "/")


# =================================================================================== C
def read_exports(root, spec=None, common=()):
    """{name: CMake target}. A tree from before nc_exports.txt (the commits before 2026-12-21:
    validation against old fixes) has none: then the scheme functions of _spec.py with the
    target nc_<scheme>, and the hand-bound nc_common functions, are used; build() notes it."""
    path = os.path.join(root, "src", "common", "nc_exports.txt")
    if not os.path.isfile(path) and spec is not None:
        out = {name: "nc_" + v[0] for name, v in spec["FUNCTIONS"].items()}
        out.update({name: "nc_common" for name in common})
        return out
    out = {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 2 or not parts[0].startswith("nc_"):
                raise SurfaceError("%s:%d: expected '<name> <target>'" % (rel(root, path), n))
            if parts[0] in out:
                raise SurfaceError("%s:%d: %s listed twice" % (rel(root, path), n, parts[0]))
            out[parts[0]] = parts[1]
    return out


def read_spec(root):
    """The literal assignments of the generated _spec.py, read with ast (nothing is executed)."""
    path = os.path.join(root, "src_python", "newciphers", "_native", "_spec.py")
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read(), path)
    spec = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            spec[node.targets[0].id] = ast.literal_eval(node.value)
    for key in ("FUNCTIONS", "STRUCTS", "ENUMS", "MACROS", "SCHEMES", "API_HASH"):
        if key not in spec:
            raise SurfaceError("%s has no %s" % (rel(root, path), key))
    return spec


def header_lines(root, names_by_header):
    """file:line of the first line of each prototype ("<name>(" outside comments)."""
    where = {}
    for header, names in names_by_header.items():
        path = os.path.join(root, "include", header)
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as f:
            text = f.read()
        # blank the comments but keep the line structure
        text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
        text = re.sub(r"//[^\n]*", "", text)
        for name, method in names:
            m = re.search(r"\b%s\s*\(" % re.escape(name), text)
            if not m and method:
                # declared by a macro per parameter set: nc_<scheme>_##ps##_<method>(
                m = re.search(r"##\s*_?%s\s*\(" % re.escape(method), text)
            if m:
                where[name] = "include/%s:%d" % (header, text.count("\n", 0, m.start()) + 1)
    return where


# ================================================================================ Rust
_RS_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<lc>//[^\n]*)
  | (?P<bc>/\*)
  | (?P<raw>b?r(?P<hashes>\#*)")
  | (?P<str>b?"(?:\\.|[^"\\])*")
  | (?P<chr>b?'(?:\\.|[^'\\\n])')
  | (?P<life>'[A-Za-z_]\w*)
  | (?P<ident>[A-Za-z_]\w*!?)
  | (?P<num>[0-9][\w.]*)
  | (?P<punct>::|->|=>|[^\s\w])
""", re.X | re.S)


def rust_tokens(text):
    """(kind, value, line) of a Rust source, without comments; literals become placeholders."""
    pos, line, out = 0, 1, []
    while pos < len(text):
        m = _RS_TOKEN.match(text, pos)
        if not m:
            raise SurfaceError("cannot read Rust at line %d" % line)
        kind = m.lastgroup if m.lastgroup != "hashes" else "raw"
        if m.group("bc"):
            depth, i = 1, m.end()
            while depth and i < len(text):
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            line += text.count("\n", pos, i)
            pos = i
            continue
        if m.group("raw"):
            end = text.find('"' + m.group("hashes"), m.end())
            if end < 0:
                raise SurfaceError("unterminated raw string at line %d" % line)
            end += 1 + len(m.group("hashes"))
            out.append(("lit", text[pos:end], line))
            line += text.count("\n", pos, end)
            pos = end
            continue
        val = m.group(0)
        if kind in ("str", "chr"):
            out.append(("lit", val, line))
        elif kind == "ident":
            out.append(("ident", val, line))
        elif kind in ("num", "life"):
            out.append((kind, val, line))
        elif kind == "punct":
            out.append(("p", val, line))
        line += val.count("\n")
        pos = m.end()
    return out


def _match_close(toks, i, open_, close):
    """Index after the bracket that closes toks[i] (which is open_)."""
    depth = 0
    for j in range(i, len(toks)):
        v = toks[j][1] if toks[j][0] == "p" else None
        if v == open_:
            depth += 1
        elif v == close:
            depth -= 1
            if depth == 0:
                return j + 1
    raise SurfaceError("unbalanced %s at line %d" % (open_, toks[i][2]))


def _join(toks):
    s = ""
    prev = None
    for kind, val, _ in toks:
        word = kind in ("ident", "num", "life", "lit")
        if s and (word and prev in ("ident", "num", "life", "lit")):
            s += " "
        elif s and val in ("->", "=", "=>") or (s and s[-1:] in (",", ">") and word) or prev == "->":
            s += " "
        s += val
        prev = kind
    s = s.replace("->", " -> ").replace("  ", " ").replace(":", ": ").replace(":  :", "::")
    s = re.sub(r": : ", "::", s)
    s = re.sub(r"\s+", " ", s).replace(" ,", ",")
    return s.strip()


_CLOSE = {"{": "}", "(": ")", "[": "]"}


def _literal(text):
    """Value of a plain Rust string literal token."""
    m = re.fullmatch(r'b?"((?:\\.|[^"\\])*)"', text) or re.fullmatch(r'b?r#*"(.*?)"#*', text, re.S)
    return m.group(1) if m else text


def _drop_repetitions(toks):
    """A macro matcher or transcriber without its $( ... ) sep? op groups. The only repetitions
    in the crates are $(#[$doc])* for doc attributes, which the lexer has already removed from
    the invocations (doc comments are comments)."""
    out, n = [], 0
    while n < len(toks):
        if toks[n][1] == "$" and n + 1 < len(toks) and toks[n + 1][1] == "(":
            n = _match_close(toks, n + 1, "(", ")")
            if n < len(toks) and toks[n][1] not in ("*", "+", "?"):
                n += 1                                  # separator
            if n < len(toks) and toks[n][1] in ("*", "+", "?"):
                n += 1
            continue
        out.append(toks[n])
        n += 1
    return out


def _child_base(path):
    """Directory in which `mod x;` of this file looks for x.rs or x/mod.rs."""
    d, b = os.path.split(path)
    return d if b in ("lib.rs", "mod.rs") else os.path.join(d, os.path.splitext(b)[0])


class RustCrate:
    """Public functions of one crate, reachable from src/lib.rs.

    Every module is walked (a private one too, because `pub use` can re-export from it); a
    function is public when it is `pub` and every module on its path is `pub`, or when a `pub
    use` of a public module names it. `#[cfg(test)]` items are skipped."""

    def __init__(self, root, crate):
        self.root = root
        self.crate = crate
        self.src = os.path.join(root, "src_rust", crate, "src")
        self.all = {}           # path -> {"sig", "where", "params", "public"}
        self.functions = {}     # public path -> info (after resolve())
        self.unresolved = []    # what the walk could not follow (reported, never ignored)
        self.macros = {}        # name -> (body tokens, file)
        self.uses = []          # (modpath, use-tree text, file:line) of every `pub use` in a public module
        self.private_mods = set()

    def scan(self):
        lib = os.path.join(self.src, "lib.rs")
        if not os.path.isfile(lib):
            raise SurfaceError("%s has no src/lib.rs" % self.crate)
        self._walk_file(lib, [], True)
        self._resolve()
        return self

    def _where(self, path, line):
        return "%s:%d" % (rel(self.root, path), line)

    def _walk_file(self, path, modpath, public):
        with open(path, encoding="utf-8") as f:
            toks = rust_tokens(f.read())
        self._collect_macros(toks, path)
        self._walk(toks, 0, len(toks), modpath, public, path, _child_base(path), None, {})

    def _collect_macros(self, toks, path):
        for i in range(len(toks) - 2):
            if toks[i][1] == "macro_rules!" and toks[i + 1][0] == "ident" and toks[i + 2][1] in _CLOSE:
                end = _match_close(toks, i + 2, toks[i + 2][1], _CLOSE[toks[i + 2][1]])
                self.macros[toks[i + 1][1]] = (toks[i + 3:end - 1], path)

    @staticmethod
    def _attrs(toks, i, end):
        """Skip attributes. Returns (index, is #[cfg(test)] or #[doc(hidden)], value of
        #[path = "..."] or None). A #[doc(hidden)] item is declared "not part of the API"."""
        cfg_test, mod_path = False, None
        while True:
            if i + 1 < end and toks[i][1] == "#" and toks[i + 1][1] == "[":
                close = _match_close(toks, i + 1, "[", "]")
                inner = [t[1] for t in toks[i + 2:close - 1]]
                if inner[:1] == ["cfg"] and "test" in inner and "not" not in inner:
                    cfg_test = True
                if inner == ["doc", "(", "hidden", ")"]:
                    cfg_test = "hidden"
                if len(inner) == 3 and inner[0] == "path" and inner[1] == "=":
                    mod_path = _literal(inner[2])
                i = close
            elif i + 2 < end and toks[i][1] == "#" and toks[i + 1][1] == "!" and toks[i + 2][1] == "[":
                i = _match_close(toks, i + 2, "[", "]")     # inner attribute (#![forbid(...)])
            else:
                return i, cfg_test, mod_path

    def _walk(self, toks, i, end, modpath, public, path, base, impl_type, subst):
        while i < end:
            i, cfg_test, mod_path = self._attrs(toks, i, end)
            if i >= end:
                break
            vis = False
            if toks[i][1] == "pub":
                i += 1
                if i < end and toks[i][1] == "(":      # pub(crate), pub(super), pub(in ..): not API
                    i = _match_close(toks, i, "(", ")")
                else:
                    vis = True
            while i < end and toks[i][1] in ("const", "unsafe", "async", "default") and i + 1 < end \
                    and toks[i + 1][1] in ("fn", "unsafe", "async", "extern", "const"):
                i += 1
            if i < end and toks[i][1] == "extern" and i + 1 < end and toks[i + 1][0] == "lit":
                i += 2
            if i >= end:
                break
            kind, val, line = toks[i]
            if cfg_test is True:
                i = self._skip_item(toks, i, end)
                continue
            if cfg_test == "hidden":
                vis = False             # walked (pub use may name it), never public by itself
            if val == "mod" and i + 2 < end:
                name = self._name(toks[i + 1], subst)
                if toks[i + 2][1] == ";":
                    cands = [os.path.join(os.path.dirname(path), mod_path)] if mod_path else \
                        [os.path.join(base, name + ".rs"), os.path.join(base, name, "mod.rs")]
                    f = next((c for c in cands if os.path.isfile(c)), None)
                    if f is None:
                        self.unresolved.append("%s: file of `mod %s;` not found" % (self._where(path, line), name))
                    else:
                        if not (vis and public):
                            self.private_mods.add("::".join(modpath + [name]))
                        self._walk_file(f, modpath + [name], vis and public)
                    i += 3
                    continue
                if toks[i + 2][1] == "{":
                    close = _match_close(toks, i + 2, "{", "}")
                    if not (vis and public):
                        self.private_mods.add("::".join(modpath + [name]))
                    self._walk(toks, i + 3, close - 1, modpath + [name], vis and public, path,
                               os.path.join(base, name), None, subst)
                    i = close
                    continue
            if val == "use":
                j = i
                while j < end and toks[j][1] != ";":
                    j += 1
                if vis:
                    self.uses.append((modpath, "".join(t[1] if t[1] != "as" else " as " for t in toks[i + 1:j]),
                                      self._where(path, line), public))
                i = j + 1
                continue
            if val == "fn" and i + 1 < end:
                name = self._name(toks[i + 1], subst)
                j = i + 2
                while j < end and toks[j][1] not in ("{", ";"):
                    # [u8; 64] holds a ';' that does not end the signature
                    j = _match_close(toks, j, toks[j][1], _CLOSE[toks[j][1]]) if toks[j][1] in ("(", "[") else j + 1
                sig = toks[i:j]
                full = "::".join(modpath + ([impl_type] if impl_type else []) + [name])
                self.all.setdefault(full, {"sig": _join(sig), "where": self._where(path, line),
                                           "params": self._params(sig), "vis": vis, "public": vis and public})
                i = _match_close(toks, j, "{", "}") if j < end and toks[j][1] == "{" else j + 1
                continue
            if val == "impl":
                j = i + 1
                angle = 0
                while j < end and not (toks[j][1] == "{" and angle == 0):
                    if toks[j][1] == "<":
                        angle += 1
                    elif toks[j][1] == ">":
                        angle -= 1
                    j += 1
                header = toks[i + 1:j]
                close = _match_close(toks, j, "{", "}")
                if "for" not in [t[1] for t in header]:    # trait impls add no inherent API
                    k = 0
                    if header and header[0][1] == "<":        # impl<T> Type<T>
                        angle = 0
                        while k < len(header):
                            angle += {"<": 1, ">": -1}.get(header[k][1], 0)
                            k += 1
                            if angle == 0:
                                break
                    tname = next((self._name(t, subst) for t in header[k:] if t[0] == "ident"), None)
                    if tname:
                        self._walk(toks, j + 1, close - 1, modpath, public, path, base, tname, subst)
                i = close
                continue
            if val == "include!" and i + 3 < end and toks[i + 1][1] == "(" and toks[i + 2][0] == "lit":
                f = os.path.join(os.path.dirname(path), _literal(toks[i + 2][1]))
                if not os.path.isfile(f):
                    self.unresolved.append("%s: include! file not found" % self._where(path, line))
                else:
                    with open(f, encoding="utf-8") as fh:
                        inc = rust_tokens(fh.read())
                    self._collect_macros(inc, f)
                    self._walk(inc, 0, len(inc), modpath, public, f, base, impl_type, subst)
                i = self._skip_item(toks, i, end)
                continue
            if val == "macro_rules!" and i + 2 < end and toks[i + 2][1] in _CLOSE:
                i = _match_close(toks, i + 2, toks[i + 2][1], _CLOSE[toks[i + 2][1]])
                continue
            if kind == "ident" and val.endswith("!") and val[:-1] in self.macros and i + 1 < end \
                    and toks[i + 1][1] in _CLOSE and impl_type is None:
                k = _match_close(toks, i + 1, toks[i + 1][1], _CLOSE[toks[i + 1][1]])
                self._expand(val[:-1], toks[i + 2:k - 1], modpath, public, path, base, line)
                i = k
                continue
            i = self._skip_item(toks, i, end)

    @staticmethod
    def _skip_item(toks, i, end):
        """Index after one item: up to ';' at this level, or after a block not followed by ';'."""
        while i < end:
            v = toks[i][1] if toks[i][0] == "p" else None
            if v == ";":
                return i + 1
            if v in _CLOSE:
                j = _match_close(toks, i, v, _CLOSE[v])
                if v == "{":
                    return j + 1 if j < end and toks[j][1] == ";" else j
                i = j
                continue
            i += 1
        return i

    @staticmethod
    def _name(tok, subst):
        return subst.get(tok[1][1:], tok[1]) if tok[1].startswith("$") else tok[1]

    @staticmethod
    def _params(sig):
        """[(name, type)] of the parameters of a signature; self as ("self", "&self")."""
        i = next((k for k, t in enumerate(sig) if t[1] == "("), None)
        if i is None:
            return []
        inner = sig[i + 1:_match_close(sig, i, "(", ")") - 1]
        parts, cur, depth = [], [], 0
        for t in inner:
            if t[1] in ("<", "(", "["):
                depth += 1
            elif t[1] in (">", ")", "]"):
                depth -= 1
            if t[1] == "," and depth == 0:
                parts.append(cur)
                cur = []
            else:
                cur.append(t)
        if cur:
            parts.append(cur)
        out = []
        for p in parts:
            words = [t[1] for t in p]
            if ":" in words:
                k = words.index(":")
                out.append((words[k - 1], _join(p[k + 1:])))
            elif "self" in words:
                out.append(("self", _join(p)))
        return out

    def _expand(self, macro, args, modpath, public, path, base, line):
        """One invocation of a macro_rules! whose first rule declares items (pub mod $name ...)."""
        body, mpath = self.macros[macro]
        where = self._where(path, line)
        if not body or body[0][1] not in _CLOSE:
            self.unresolved.append("%s: %s! has an unexpected form" % (where, macro))
            return
        m_end = _match_close(body, 0, body[0][1], _CLOSE[body[0][1]])
        matcher = body[1:m_end - 1]
        k = m_end
        if k < len(body) and body[k][1] == "=>":
            k += 1
        elif k + 1 < len(body) and body[k][1] == "=" and body[k + 1][1] == ">":
            k += 2
        if k >= len(body) or body[k][1] not in _CLOSE:
            self.unresolved.append("%s: %s! has an unexpected form" % (where, macro))
            return
        t_end = _match_close(body, k, body[k][1], _CLOSE[body[k][1]])
        if t_end < len(body) and any(t[1] == "=>" for t in body[t_end:]):
            self.unresolved.append("%s: %s! has more than one rule; only the first is expanded" % (where, macro))
        transcriber = _drop_repetitions(body[k + 1:t_end - 1])
        matcher = _drop_repetitions(matcher)
        metas = [matcher[n + 1][1] for n in range(len(matcher) - 2)
                 if matcher[n][1] == "$" and matcher[n + 1][0] == "ident" and matcher[n + 2][1] == ":"]
        while len(args) > 1 and args[0][1] == "#" and args[1][1] == "[":     # attributes: the $(#[..])* group
            args = args[_match_close(args, 1, "[", "]"):]
        argv, cur, depth = [], [], 0
        for t in args:
            if t[1] in _CLOSE:
                depth += 1
            elif t[1] in _CLOSE.values():
                depth -= 1
            if t[1] == "," and depth == 0:
                argv.append(cur)
                cur = []
            else:
                cur.append(t)
        if cur:
            argv.append(cur)
        subst = {n: a[0][1] for n, a in zip(metas, argv) if len(a) == 1 and a[0][0] == "ident"}
        tt, n = [], 0
        while n < len(transcriber):
            t = transcriber[n]
            if t[1] == "$" and n + 1 < len(transcriber) and transcriber[n + 1][0] == "ident":
                name = transcriber[n + 1][1]
                tt.append(("ident", subst.get(name, "$" + name), t[2]))
                n += 2
                continue
            tt.append(t)
            n += 1
        for n in range(1, len(tt)):
            if tt[n][1].startswith("$") and tt[n - 1][1] in ("mod", "fn"):
                self.unresolved.append("%s: %s!: name %s is not an identifier argument" % (where, macro, tt[n][1]))
        self._walk(tt, 0, len(tt), modpath, public, mpath, base, None, {})

    @staticmethod
    def _use_tree(text, prefix=""):
        """a::{b, c::d as e, f::*} -> [("a::b", None), ("a::c::d", "e"), ("a::f::*", None)]."""
        text = text.strip()
        if not text:
            return []
        if "{" in text:
            k = text.index("{")
            head, body = text[:k], text[k + 1:text.rindex("}")]
            parts, depth, cur = [], 0, ""
            for ch in body:
                depth += {"{": 1, "}": -1}.get(ch, 0)
                if ch == "," and depth == 0:
                    parts.append(cur)
                    cur = ""
                else:
                    cur += ch
            parts.append(cur)
            out = []
            for p in parts:
                out += RustCrate._use_tree(p, prefix + head)
            return out
        alias = None
        if " as " in text:
            text, alias = (x.strip() for x in text.split(" as ", 1))
        return [(prefix + text, alias)]

    def _resolve(self):
        self.functions = {p: i for p, i in self.all.items() if i["public"]}
        changed = True
        while changed:
            changed = False
            for modpath, text, where, public in self.uses:
                if not public:
                    continue
                for target, alias in self._use_tree(text):
                    parts = [p for p in target.split("::") if p]
                    if not parts:
                        continue
                    if parts[0] == "crate":
                        parts = parts[1:]
                    elif parts[0] == "self":
                        parts = modpath + parts[1:]
                    elif parts[0] == "super":
                        parts = modpath[:-1] + parts[1:]
                    elif "::".join(modpath + parts[:1]) in self.private_mods or \
                            any(p.startswith("::".join(modpath + parts[:1]) + "::") for p in self.all):
                        parts = modpath + parts
                    else:
                        continue        # another crate (nc_common::...): its own surface
                    if parts[-1] == "*":
                        src = "::".join(parts[:-1])
                        dst = modpath
                        for p, info in self.all.items():
                            if p.startswith(src + "::") and info["vis"]:
                                tail = p[len(src) + 2:]
                                if tail.count("::") <= 1:          # f, or Type::method
                                    changed |= self._add("::".join(dst + [tail]), info, p)
                    else:
                        src = "::".join(parts)
                        name = alias or parts[-1]
                        for p, info in self.all.items():
                            if (p == src or p.startswith(src + "::")) and info["vis"]:
                                tail = p[len(src):]
                                changed |= self._add("::".join(modpath + [name]) + tail, info, p)

    def _add(self, path, info, origin):
        if path in self.functions:
            return False
        self.functions[path] = dict(info, reexport_of=origin)
        return True


def scan_crate(root, crate):
    return RustCrate(root, crate).scan()


# ============================================================================== Python
def python_wiring(root):
    """newciphers.backend.wire_all() with the pure backend, plus pure signatures."""
    sys.path.insert(0, os.path.join(root, "src_python"))
    os.environ["NEWCIPHERS_BACKEND"] = "pure"
    import inspect
    with contextlib.redirect_stdout(io.StringIO()):
        from newciphers import backend  # noqa: E402 (the package of this checkout)
        wired = backend.wire_all()
    import importlib
    sigs = {}

    from newciphers._native import _schemes     # the lookup of the native wiring, not a copy

    def signature_of(scheme, qual):
        obj = python_object(importlib.import_module("newciphers." + scheme), scheme, qual, _schemes)
        if obj is None:
            return None
        fn = getattr(obj, "__wrapped__", obj)
        try:
            return str(inspect.signature(fn))
        except (TypeError, ValueError):
            return None

    for scheme, rep in wired.items():
        for qual in list(rep["native"]) + list(rep["reference_only"]):
            sigs[(scheme, qual)] = signature_of(scheme, qual)
    return wired, sigs


def python_object(module, scheme, qual, schemes_mod):
    """The object a wiring name designates: scheme.function, scheme.<ps>.method or Class.method.
    A parameter set is found as the native wiring finds it (_schemes._find_parameter_set)."""
    parts = qual.split(".")
    if parts[0] == scheme and len(parts) == 3:
        obj = schemes_mod._find_parameter_set(module, scheme, parts[1])
        return getattr(obj, parts[2], None) if obj is not None else None
    if parts[0] == scheme:
        parts = parts[1:]
    obj = module
    for p in parts:
        obj = getattr(obj, p, None)
        if obj is None:
            return None
    return obj


# ============================================================================ alignment
def load_name_map(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    for key in ("rust", "rust_absent", "rust_only", "python_absent", "python_only", "common"):
        data.setdefault(key, {})
    return data


def rust_candidates(scheme, ps, method):
    if ps is None:
        # module-level function, with or without the scheme prefix, or <sub>::<rest> for a
        # C name nc_<scheme>_<sub>_<rest> (nc_keys_pem_decode -> pem::decode)
        cands = [method, "%s_%s" % (scheme, method)]
        parts = method.split("_")
        cands += ["%s::%s" % ("_".join(parts[:k]), "_".join(parts[k:])) for k in range(1, len(parts))]
        return cands
    mods = ["%s_%s" % (scheme, ps), "%s%s" % (scheme, ps), ps]
    return ["%s::%s" % (m, method) for m in mods]


def build(root, name_map, modules=None):
    spec = read_spec(root)
    exports = read_exports(root, spec, name_map["common"])
    funcs = spec["FUNCTIONS"]
    problems = []
    notes = []
    if not os.path.isfile(os.path.join(root, "src", "common", "nc_exports.txt")):
        notes.append("src/common/nc_exports.txt is not in this tree: the C functions are those of "
                     "_spec.py, the CMake target of each is nc_<scheme>")

    extra = sorted(set(exports) - set(funcs) - set(name_map["common"]))
    if extra:
        problems.append(("exports", "in nc_exports.txt, not in _spec.py and not in name-map 'common': "
                         + ", ".join(extra)))
    missing = sorted(set(funcs) - set(exports))
    if missing:
        problems.append(("exports", "in _spec.py, not in nc_exports.txt: " + ", ".join(missing)))
    for name in name_map["common"]:
        if name not in exports:
            problems.append(("name-map", "common: %s is not exported" % name))

    # C entries
    entries = {}
    for name in sorted(exports):
        if name in funcs:
            scheme, ps, method, policy, params = funcs[name]
            entries[name] = {"c": name, "scheme": scheme, "ps": ps, "method": method, "policy": policy,
                             "params": [list(p) for p in params], "target": exports[name]}
        elif name in name_map["common"]:
            info = name_map["common"][name]
            entries[name] = {"c": name, "scheme": "common", "ps": None, "method": name[3:], "policy": info.get("policy"),
                             "params": info.get("params", []), "target": exports[name]}
    by_header = {}
    for name, e in entries.items():
        by_header.setdefault("nc_%s.h" % e["scheme"], []).append((name, e["method"] if e["ps"] else None))
    where = header_lines(root, by_header)
    for name, e in entries.items():
        e["header"] = where.get(name)

    schemes = sorted({e["scheme"] for e in entries.values()})
    if modules:
        unknown = sorted(set(modules) - set(schemes))
        if unknown:
            raise SurfaceError("unknown module(s): %s (known: %s)" % (", ".join(unknown), ", ".join(schemes)))
        schemes = sorted(modules)
        entries = {k: v for k, v in entries.items() if v["scheme"] in schemes}

    # Rust
    crates, rust_unresolved = {}, []
    for scheme in schemes:
        crate = "nc_" + scheme
        if not os.path.isdir(os.path.join(root, "src_rust", crate)):
            continue
        c = scan_crate(root, crate)
        crates[scheme] = c
        rust_unresolved += ["%s: %s" % (crate, u) for u in c.unresolved]
    for u in rust_unresolved:
        problems.append(("rust-scan", u))

    used_rust = {s: set() for s in crates}
    for name, e in entries.items():
        scheme = e["scheme"]
        explicit = name_map["rust"].get(name)
        e["rust"], e["rust_sig"], e["rust_where"] = None, None, None
        crate_scheme = scheme
        if explicit is not None:
            path = explicit["path"]
            crate_scheme = explicit.get("crate", "nc_" + scheme)[3:]
            if crate_scheme not in crates and crate_scheme in [s for s in schemes] + ["common"]:
                pass
            if crate_scheme not in crates:
                crates[crate_scheme] = scan_crate(root, "nc_" + crate_scheme)
                used_rust.setdefault(crate_scheme, set())
            c = crates[crate_scheme]
            if path not in c.functions:
                problems.append(("name-map", "rust: %s -> nc_%s::%s does not exist" % (name, crate_scheme, path)))
                continue
            cands = [path]
        elif scheme in crates:
            c = crates[scheme]
            cands = [p for p in rust_candidates(scheme, e["ps"], e["method"]) if p in c.functions]
        else:
            cands = []
        if cands:
            c = crates[crate_scheme]
            p = cands[0]
            e["rust"] = "nc_%s::%s" % (crate_scheme, p)
            e["rust_sig"] = c.functions[p]["sig"]
            e["rust_where"] = c.functions[p]["where"]
            e["rust_params"] = c.functions[p]["params"]
            used_rust.setdefault(crate_scheme, set()).add(c.functions[p].get("reexport_of", p))
        elif name in name_map["rust_absent"]:
            e["rust_absent"] = name_map["rust_absent"][name]
        else:
            problems.append(("no-rust", "%s (%s) has no Rust counterpart%s"
                             % (name, e.get("header") or "?", "" if scheme in crates else
                                "; there is no crate nc_" + scheme)))
    for name in name_map["rust_absent"]:
        if name not in exports:
            problems.append(("name-map", "rust_absent: %s is not exported" % name))
        elif name in entries and entries[name].get("rust"):
            problems.append(("name-map", "rust_absent: %s has a Rust counterpart %s" % (name, entries[name]["rust"])))

    rust_only = []
    for scheme, c in sorted(crates.items()):
        if modules and scheme not in schemes:
            continue
        # one entry per function: a function reachable under several paths (pub mod and pub use)
        # is listed under its shortest path, with the others as aliases
        groups = {}
        for p, info in c.functions.items():
            groups.setdefault(info.get("reexport_of", p), []).append(p)
        for origin in sorted(groups):
            if origin in used_rust.get(scheme, ()):
                continue
            paths = sorted(groups[origin], key=lambda q: (q.count("::"), q))
            p = paths[0]
            full = "nc_%s::%s" % (scheme, p)
            reason = None
            for pat, why in name_map["rust_only"].items():
                if re.fullmatch(pat, full):
                    reason = why
                    break
            rust_only.append({"rust": full, "sig": c.functions[p]["sig"], "where": c.functions[p]["where"],
                              "aliases": ["nc_%s::%s" % (scheme, q) for q in paths[1:]], "reason": reason})
            if reason is None:
                problems.append(("rust-only", "%s (%s) has no C counterpart" % (full, c.functions[p]["where"])))

    # Python
    wired, sigs = python_wiring(root)
    py_of = {}
    for scheme, rep in wired.items():
        for qual, cnames in rep["native"].items():
            # one Python operation may call two C functions ("nc_x_len / nc_x_encode")
            for cname in re.split(r"[\s/]+", cnames.strip()):
                py_of.setdefault(cname, []).append(qual)
    python_only = []
    for name, e in entries.items():
        e["python"] = sorted(py_of.get(name, []))
        e["python_sig"] = {q: sigs.get((e["scheme"], q)) for q in e["python"]}
        if not e["python"]:
            if name in name_map["python_absent"]:
                e["python_absent"] = name_map["python_absent"][name]
            else:
                problems.append(("no-python", "%s has no Python counterpart in the native wiring" % name))
    for scheme in schemes:
        rep = wired.get(scheme)
        if rep is None:
            continue
        for qual in rep["reference_only"]:
            reason = name_map["python_only"].get("%s:%s" % (scheme, qual))
            python_only.append({"python": qual, "scheme": scheme, "sig": sigs.get((scheme, qual)), "reason": reason})
            if reason is None:
                problems.append(("python-only", "%s.%s is pure-only (no C counterpart)" % (scheme, qual)))
        for qual in rep["native_only"]:
            c_names = [n for n, e in entries.items() if qual in e["python"]]
            whole = re.match(r"^%s_(\w+) \(whole parameter set\)$" % re.escape(scheme), qual)
            if whole:
                # a parameter set without a pure port: the C functions behind its operations
                c_names = [n for n, e in entries.items()
                           if any(q.startswith("%s.%s." % (scheme, whole.group(1))) for q in e["python"])]
            if not any(n in name_map["python_absent"] for n in c_names):
                problems.append(("no-python", "%s: %s is native-only (no pure-Python counterpart)" % (scheme, qual)))

    return {"api_hash": spec["API_HASH"], "exports": len(exports), "schemes": schemes,
            "functions": [entries[k] for k in sorted(entries)], "rust_only": rust_only,
            "python_only": python_only, "problems": problems, "notes": notes}


# =============================================================================== output
def render_markdown(data):
    out = []
    w = out.append
    w("# Public API of libnewciphers: C, Rust, Python")
    w("")
    w("Generated by `.claude/skills/api-misuse-and-parity/scripts/api_surface.py`. C: %d exported functions "
      "(src/common/nc_exports.txt), parameter roles from `_spec.py` (API hash `%s`)."
      % (data["exports"], data["api_hash"][:16]))
    w("")
    fs = data["functions"]
    w("| Module | C functions | with Rust | with Python | Rust absent (by name-map) | Python absent (by name-map) |")
    w("|---|---|---|---|---|---|")
    for s in data["schemes"]:
        sf = [f for f in fs if f["scheme"] == s]
        w("| %s | %d | %d | %d | %d | %d |" % (s, len(sf), sum(1 for f in sf if f.get("rust")),
                                               sum(1 for f in sf if f.get("python")),
                                               sum(1 for f in sf if f.get("rust_absent")),
                                               sum(1 for f in sf if f.get("python_absent"))))
    w("")
    for s in data["schemes"]:
        sf = [f for f in fs if f["scheme"] == s]
        w("## %s" % s)
        w("")
        w("| C | header | Rust | Python |")
        w("|---|---|---|---|")
        for f in sf:
            rust = "`%s`" % f["rust"] if f.get("rust") else ("absent: %s" % f["rust_absent"] if f.get("rust_absent")
                                                            else "**none**")
            py = ", ".join("`%s`" % q for q in f["python"]) if f["python"] else \
                ("absent: %s" % f["python_absent"] if f.get("python_absent") else "**none**")
            w("| `%s` | %s | %s | %s |" % (f["c"], f.get("header") or "", rust, py))
        ro = [r for r in data["rust_only"] if r["rust"].startswith("nc_%s::" % s)]
        if ro:
            w("")
            w("Rust functions without a C counterpart:")
            w("")
            for r in ro:
                w("- `%s` (%s): %s" % (r["rust"], r["where"], r["reason"] or "**not explained**"))
        po = [r for r in data["python_only"] if r["scheme"] == s]
        if po:
            w("")
            w("Python operations without a C counterpart:")
            w("")
            for r in po:
                w("- `%s`: %s" % (r["python"], r["reason"] or "**not explained**"))
        w("")
    if data["problems"]:
        w("## Problems")
        w("")
        for kind, msg in data["problems"]:
            w("- `%s` %s" % (kind, msg))
        w("")
    return "\n".join(out).rstrip() + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--module", action="append", help="limit to one scheme (repeatable)")
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown")
    ap.add_argument("--output", help="write here instead of standard output")
    ap.add_argument("--name-map", default=DEFAULT_NAME_MAP)
    ap.add_argument("--check", action="store_true", help="exit status 1 on any unexplained difference")
    ap.add_argument("--root", help="checkout to read (default: the one this skill is in)")
    args = ap.parse_args(argv)
    try:
        root = os.path.realpath(args.root) if args.root else repo_root()
        data = build(root, load_name_map(args.name_map), args.module)
    except SurfaceError as e:
        print("api_surface: error: %s" % e, file=sys.stderr)
        return 2
    if args.check:
        for kind, msg in data["problems"]:
            print("%-12s %s" % (kind, msg))
        n = len(data["functions"])
        if data["problems"]:
            print("%d problem(s)" % len(data["problems"]))
            return 1
        print("api surface: %d C functions in %d modules aligned with Rust and Python; %d Rust-only and "
              "%d Python-only names explained" % (n, len(data["schemes"]), len(data["rust_only"]),
                                                  len(data["python_only"])))
        return 0
    text = json.dumps(data, indent=1, sort_keys=True) + "\n" if args.format == "json" else render_markdown(data)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
