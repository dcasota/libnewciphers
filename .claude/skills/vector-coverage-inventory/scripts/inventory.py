#!/usr/bin/env python3
"""Test-vector coverage inventory of libnewciphers.

    python -I .claude/skills/vector-coverage-inventory/scripts/inventory.py [options]

For every algorithm and each of C, Rust and Python: which vector files are in the repository,
which source each one comes from (NIST ACVP, NIST CAVP, Wycheproof, RFC, upstream KAT, ...),
which of them a test really reads, and which external suites of the catalogue exist and are
not in the repository.

"Reads" is decided by tracing references in the test sources, never by file names alone:

  * Comments and docstrings are removed first (C and Rust by a small lexer, Python by `ast`).
  * Every remaining string literal is a candidate path, joined as the language joins it
    (adjacent C literals, C stringification `#name` between literals, Rust `concat!`, Python
    `+`, `os.path.join(...)` and `Path / ...` chains). Format fields (printf `%s`, Rust and
    Python `{}`, f-string fields, non-literal operands) are placeholders.
  * A candidate with placeholders is "composed" when filling every placeholder with a string
    literal of the same source (for a C stringification: an identifier of the source) gives the
    file name; otherwise it is a "pattern", accepted only when the file name has at least three
    fixed characters besides its extension. Both are marked in the output.
  * A candidate counts only if it resolves, relative to a directory the test really uses, to a
    file in a configured vector directory. Those directories are: the directory of the source
    file; for C the WORKING_DIRECTORY of every `add_test` whose executable is built from the
    source (read from the CMakeLists.txt files); for Rust the crate root (`CARGO_MANIFEST_DIR`);
    and every directory a literal of the same source names explicitly (a literal with a `/`,
    or a path chain or format string whose last component is a placeholder). A helper module
    (a test-tree source without tests, such as `tests/common/mod.rs`) passes the directories it
    names to the sources of its directory.
  * Manifest files named in the configuration (for example `tests/kat/keys/rfc.txt`) pass
    their use on to the files they list.

The result depends only on the files of the tree and on the two files in `reference/`
(configuration and catalogue). Nothing is fetched; `catalogue.py --refresh` updates the
catalogue separately.

Modes:
  (default)        write the Markdown inventory to standard output, or to --output
  --format json    the same data, with file and line of every reference, as JSON
  --check          exit status 1 if a vector file is not read by any test, a file has no
                   source classification, a declared expectation does not hold, or the file
                   given by --against differs from what would be generated now

Python 3.8 or newer, standard library only.
"""

import argparse
import ast
import json
import os
import posixpath
import re
import subprocess
import sys

LANGS = ("c", "rust", "python")
LANG_TITLE = {"c": "C", "rust": "Rust", "python": "Python"}
SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CONFIG = os.path.join(SKILL_DIR, "reference", "config.json")
DEFAULT_CATALOGUE = os.path.join(SKILL_DIR, "reference", "catalogue.json")
GENERATE_CMD = ("python -I .claude/skills/vector-coverage-inventory/scripts/inventory.py "
                "--output docs/VECTOR_COVERAGE.md")
PH = "\x00"  # placeholder inside a candidate path: any text
PHI = "\x01"  # placeholder for a C stringification: one identifier of the source
PATHLIKE = re.compile(r"^[A-Za-z0-9_.+/\-\x00\x01]+$")  # what a file name of the tree can be made of


class ConfigError(Exception):
    pass


# --------------------------------------------------------------------------------------------
# File list and glob matching

def git_files(root, pathspecs):
    """Tracked and untracked-but-not-ignored files below the given paths, as POSIX paths."""
    cmd = ["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard",
           "--"] + list(pathspecs)
    try:
        out = subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        raise ConfigError("git ls-files failed: %s" % e)
    names = set()
    for raw in out.split(b"\0"):
        if not raw:
            continue
        name = raw.decode("utf-8", "surrogateescape")
        if os.path.isfile(os.path.join(root, name)):  # a deleted, still-tracked file is no input
            names.add(name)
    return sorted(names)


def glob_to_regex(pattern):
    """`**` = any number of path components, `*` and `?` stay within one component."""
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:[^/]*/)*")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


class GlobSet:
    def __init__(self, patterns):
        self.patterns = list(patterns)
        self.regexes = [glob_to_regex(p) for p in self.patterns]

    def match(self, path):
        for p, r in zip(self.patterns, self.regexes):
            if r.match(path):
                return p
        return None


def norm(path):
    """Normalise a repository-relative POSIX path; None if it leaves the repository."""
    p = posixpath.normpath(path.replace("\\", "/"))
    if p == ".":
        return ""
    if p.startswith("../") or p == ".." or p.startswith("/"):
        return None
    return p


# --------------------------------------------------------------------------------------------
# Lexers: string literals outside comments

def _blank(s):
    return "".join(ch if ch == "\n" else " " for ch in s)


def lex_c_like(text, rust):
    """String literals of a C or Rust source, comments skipped.

    Returns (literals, code, identifiers): literals is a list of (line, value); code is the text
    with comments and the contents of strings and character literals replaced by spaces (same
    length, so positions stay valid); identifiers are the identifiers of the code (used to fill
    a C stringification `#name`).

    Joined as the compiler joins them: adjacent C string literals ("a" "b"), and C literals
    around a stringification ("PQCsignKAT_" #ps ".rsp" gives "PQCsignKAT_<id>.rsp", where
    <id> may be any identifier of the source); the arguments of a Rust `concat!(...)`, where an
    argument that is not a literal becomes a placeholder."""
    toks = []  # (start, end, line, value)
    code = []
    i, n, line = 0, len(text), 1
    ident = re.compile(r"[A-Za-z0-9_]")
    rust_raw = re.compile(r'b?r(#*)"')
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            code.append(c)
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            code.append(_blank(text[i:j]))
            i = j
            continue
        if text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if rust and text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            seg = text[i:j]
            line += seg.count("\n")
            code.append(_blank(seg))
            i = j
            continue
        if rust and c in "br" and (i == 0 or not ident.match(text[i - 1])):
            m = rust_raw.match(text, i)
            if m:
                end_tok = '"' + m.group(1)
                j = text.find(end_tok, m.end())
                j = n if j < 0 else j
                value = text[m.end():j]
                end = min(n, j + len(end_tok))
                toks.append((i, end, line, value))
                seg = text[i:end]
                line += seg.count("\n")
                code.append(_blank(seg))
                i = end
                continue
        if c == '"':
            j, buf, start_line = i + 1, [], line
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    nxt = text[j + 1]
                    if nxt != "\n":
                        buf.append({"n": "\n", "t": "\t", "0": "\0"}.get(nxt, nxt))
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            end = min(n, j + 1)
            seg = text[i:end]
            line += seg.count("\n")
            toks.append((i, end, start_line, "".join(buf)))
            code.append(_blank(seg))
            i = end
            continue
        if c == "'":
            if rust and not (i + 1 < n and text[i + 1] == "\\") and \
                    not (i + 2 < n and text[i + 2] == "'"):
                code.append(c)  # lifetime or label
                i += 1
                continue
            j = i + 1
            while j < n and text[j] != "'" and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            end = min(n, j + 1)
            code.append(_blank(text[i:end]))
            i = end
            continue
        code.append(c)
        i += 1
    code = "".join(code)
    idents = sorted(set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", code)))
    lits = []
    if not rust:
        k = 0
        while k < len(toks):
            s, e, ln, v = toks[k]
            parts = [v]
            while k + 1 < len(toks):
                gap = code[e:toks[k + 1][0]]
                if gap.strip() == "":
                    parts.append(toks[k + 1][3])
                elif "\n" not in gap and re.match(r"^\s*#\s*[A-Za-z_]\w*\s*$", gap) and \
                        not re.match(r"^\s*#\s*(include|define|if|ifdef|ifndef|elif|else|endif|"
                                     r"undef|error|warning|pragma|line)\b", gap):
                    parts.append(PHI)
                    parts.append(toks[k + 1][3])
                else:
                    break
                k += 1
                e = toks[k][1]
            lits.append((ln, "".join(parts)))
            k += 1
    else:
        lits = [(ln, v) for _, _, ln, v in toks]
        for m in re.finditer(r"\bconcat!\s*\(", code):
            depth, j, args, cur = 1, m.end(), [], m.end()
            while j < len(code) and depth:
                ch = code[j]
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth -= 1
                    if depth == 0:
                        args.append((cur, j))
                elif ch == "," and depth == 1:
                    args.append((cur, j))
                    cur = j + 1
                j += 1
            parts = []
            for a, b in args:
                inside = [t for t in toks if a <= t[0] < b]
                if len(inside) == 1 and inside[0][1] <= b and \
                        (code[a:inside[0][0]] + code[inside[0][1]:b]).strip() == "":
                    parts.append(inside[0][3])
                elif code[a:b].strip() or inside:
                    parts.append(PH)
            if any(p != PH for p in parts):
                lits.append((text.count("\n", 0, m.start()) + 1, "".join(parts)))
    return lits, code, idents


def _docstring_ids(tree):
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                ids.add(id(body[0].value))
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            ids.add(id(node.value))  # a bare string statement is documentation, not a value
    return ids


def _py_str(node, skip):
    """Value of a string constant or f-string, with PH for fields; None otherwise."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value.replace(PH, ""))
            else:
                parts.append(PH)
        return "".join(parts)
    return None


def _div_chain(node):
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _div_chain(node.left) + [node.right]
    return [node]


def _add_chain(node):
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _add_chain(node.left) + [node.right]
    return [node]


def lex_python(text, path):
    """String literals of a Python source without docstrings, plus joined path chains."""
    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError as e:
        raise ConfigError("%s: cannot parse: %s" % (path, e))
    skip = _docstring_ids(tree)
    lits = []
    inner = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                inner.add(id(v))
    for node in ast.walk(tree):
        if id(node) in inner:
            continue
        s = _py_str(node, skip)
        if s is not None:
            lits.append((node.lineno, s))
        seq = None
        if isinstance(node, ast.Call):
            seq = list(node.args)
        elif isinstance(node, (ast.Tuple, ast.List)):
            seq = list(node.elts)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            seq = _div_chain(node)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts = [_py_str(x, skip) for x in _add_chain(node)]
            if any(x is not None for x in parts) and len(parts) > 1:
                lits.append((node.lineno, "".join(x if x is not None else PH for x in parts)))
        if seq and len(seq) > 1:
            parts = []
            for a in seq:
                v = _py_str(a, skip)
                if v is None:
                    v = PH
                elif "%" in v or "{" in v:
                    v = convert_placeholders(v, "python")
                parts.append(v)
            if any(p != PH for p in parts):
                lits.append((node.lineno, "/".join(parts)))
    return lits, text, []


PRINTF = re.compile(r"%(?:\([A-Za-z_]\w*\))?[-+ #0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?"
                    r"(?:hh|h|ll|l|z|j|t|L)?[diouxXsScfeEgG]|%%")
BRACES = re.compile(r"\{\{|\}\}|\{[^{}]*\}")


def convert_placeholders(s, lang):
    if lang in ("c", "python"):
        s = PRINTF.sub(lambda m: "%" if m.group(0) == "%%" else PH, s)
    if lang in ("rust", "python"):
        s = BRACES.sub(lambda m: {"{{": "{", "}}": "}"}.get(m.group(0), PH), s)
    return s


# --------------------------------------------------------------------------------------------
# CMake: which working directories and arguments a C test source runs with

CMAKE_CMD = re.compile(r"\b(add_executable|add_test)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)",
                       re.IGNORECASE | re.S)


def cmake_bindings(root, files):
    """Map C source path -> list of (working_dir, [args]) for the tests built from it."""
    exe_sources = {}
    tests = []
    for f in files:
        with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
            text = re.sub(r"#[^\n]*", "", fh.read())
        cdir = posixpath.dirname(f)

        def subst(tok):
            tok = tok.replace("${NC_ROOT_DIR}", "").replace("${CMAKE_SOURCE_DIR}", "")
            tok = tok.replace("${CMAKE_CURRENT_SOURCE_DIR}", "/" + cdir)
            return tok

        for m in CMAKE_CMD.finditer(text):
            words = m.group(2).split()
            if not words:
                continue
            if m.group(1).lower() == "add_executable":
                exe = words[0]
                for w in words[1:]:
                    w = subst(w)
                    if w.endswith((".c", ".cc", ".cpp")):
                        p = norm(w.lstrip("/")) if w.startswith("/") else norm(posixpath.join(cdir, w))
                        if p:
                            exe_sources.setdefault(exe, set()).add(p)
            else:
                if "COMMAND" not in words:
                    continue
                k = words.index("COMMAND")
                cmd = words[k + 1:]
                wd = cdir
                args = []
                stop = {"WORKING_DIRECTORY", "CONFIGURATIONS", "COMMAND_EXPAND_LISTS"}
                j = 1
                while j < len(cmd) and cmd[j] not in stop:
                    args.append(subst(cmd[j]).strip('"'))
                    j += 1
                if "WORKING_DIRECTORY" in words:
                    w = subst(words[words.index("WORKING_DIRECTORY") + 1]).strip('"')
                    wd = norm(w.lstrip("/")) if w.startswith("/") else norm(posixpath.join(cdir, w))
                if cmd:
                    tests.append((cmd[0], wd, args))
    out = {}
    for exe, wd, args in tests:
        exe_re = re.compile("^" + re.sub(r"\\\$\\\{[^}]*\\\}", ".*", re.escape(exe)) + "$")
        for name, srcs in exe_sources.items():
            name_re = re.compile("^" + re.sub(r"\\\$\\\{[^}]*\\\}", ".*", re.escape(name)) + "$")
            if exe_re.match(name) or name_re.match(exe):
                for s in srcs:
                    out.setdefault(s, set()).add((wd if wd is not None else "", tuple(args)))
    return {k: sorted(v) for k, v in out.items()}


# --------------------------------------------------------------------------------------------
# Tracing

class Inventory:
    def __init__(self, root, config, catalogue):
        self.root = root
        self.cfg = config
        self.cat = catalogue
        self.problems = []  # (kind, text) for --check

    # ---- configuration -----------------------------------------------------------------
    def load(self):
        cfg = self.cfg
        for key in ("vector_dirs", "test_sources", "cmake_lists", "ignore", "classification",
                    "manifests", "expectations"):
            if key not in cfg:
                raise ConfigError("configuration has no '%s'" % key)
        tops = set()
        for d in cfg["vector_dirs"]:
            tops.add(d["glob"].split("/")[0])
        for lang in LANGS:
            for g in cfg["test_sources"][lang]["include"]:
                tops.add(g.split("/")[0])
        for g in cfg["cmake_lists"]:
            tops.add(g.split("/")[0])
        tops = sorted(t for t in tops if "*" not in t)
        self.files = git_files(self.root, tops)
        self.fileset = set(self.files)
        cm = GlobSet(cfg["cmake_lists"])
        self.cmake_files = [f for f in self.files if cm.match(f)]
        self.ignore = GlobSet([e["glob"] for e in cfg["ignore"]])
        self.ignore_reason = {e["glob"]: e["reason"] for e in cfg["ignore"]}

        # vector directories and the algorithm of each file
        self.vec_roots = []  # (dir, algorithm or None = first component below dir)
        all_dirs = set()
        for f in self.files:
            d = posixpath.dirname(f)
            while d and d not in all_dirs:
                all_dirs.add(d)
                d = posixpath.dirname(d)
        all_dirs = sorted(all_dirs)
        for d in cfg["vector_dirs"]:
            rx = glob_to_regex(d["glob"])
            for dd in all_dirs:
                if rx.match(dd):
                    alg = d.get("algorithm")
                    if alg is None and "algorithm_from_crate" in d:
                        crate = dd.split("/")[d["algorithm_from_crate"]]
                        alg = crate[3:] if crate.startswith("nc_") else crate
                    self.vec_roots.append((dd, alg))
        if not self.vec_roots:
            raise ConfigError("no vector directory matches the configuration")
        self.vectors = {}  # path -> algorithm
        self.ignored = {}  # path -> reason
        for f in self.files:
            for dd, alg in self.vec_roots:
                if f.startswith(dd + "/"):
                    a = alg if alg is not None else f[len(dd) + 1:].split("/")[0]
                    if alg is None and "/" not in f[len(dd) + 1:]:
                        continue  # a file directly in tests/kat belongs to no algorithm
                    g = self.ignore.match(f)
                    if g:
                        self.ignored[f] = self.ignore_reason[g]
                    else:
                        self.vectors[f] = a
                    break
        for f in sorted(self.vectors):
            if not PATHLIKE.match(f):
                self.problems.append(("config", "%s: the path has characters no reference "
                                      "can be traced through (allowed: A-Z a-z 0-9 _ . + - /)"
                                      % f))
        self.vec_dirs = set()
        for f in self.vectors:
            d = posixpath.dirname(f)
            while d:
                self.vec_dirs.add(d)
                d = posixpath.dirname(d)

        # classification
        self.classes = {}
        cls = [(glob_to_regex(c["glob"]), c) for c in cfg["classification"]]
        for f in self.vectors:
            for rx, c in cls:
                if rx.match(f):
                    self.classes[f] = c
                    break
            else:
                self.problems.append(("unclassified", "%s: no entry of 'classification' matches"
                                      % f))

        # test sources: "include" globs always count; "include_with_marker" globs (library
        # code with in-file unit tests) only when the file contains the test marker. A file of
        # "include" without the marker is a helper module: the directories it names are
        # shared with the other sources of its directory (see trace()).
        self.sources = {}
        self.helpers = set()
        for lang in LANGS:
            spec = cfg["test_sources"][lang]
            inc = GlobSet(spec["include"])
            incm = GlobSet(spec.get("include_with_marker", []))
            exc = GlobSet(spec.get("exclude", []))
            marker = re.compile(spec["test_marker"])
            for f in self.files:
                if f in self.vectors or f in self.ignored or exc.match(f):
                    continue
                a, b = inc.match(f), incm.match(f)
                if not a and not b:
                    continue
                with open(os.path.join(self.root, f), encoding="utf-8", errors="replace") as fh:
                    has = bool(marker.search(fh.read()))
                if a or has:
                    self.sources[f] = lang
                    if not has:
                        self.helpers.add(f)

    # ---- references --------------------------------------------------------------------
    def crate_root(self, f):
        d = posixpath.dirname(f)
        while d:
            if posixpath.join(d, "Cargo.toml") in self.fileset:
                return d
            d = posixpath.dirname(d)
        return None

    def resolve(self, base, cand, alphabet):
        """Resolve a candidate (may contain PH) against a base directory.

        Returns (hits, dirs): hits maps a vector file to how it was matched ("literal";
        "composed" = every placeholder is filled by a string literal of the same source;
        "pattern" = placeholders match anything, accepted only when the fixed text of the
        file name, without its extension, has at least three characters); dirs are vector
        directories the candidate names explicitly."""
        cand = cand.replace("\\", "/")
        while cand[:1] in (PH, PHI) and cand[1:2] == "/":
            cand = cand[2:]
        cand = cand.lstrip("/")
        if not cand or len(cand) > 400 or not PATHLIKE.match(cand):
            return {}, set()
        if PH not in cand and PHI not in cand:
            p = norm(posixpath.join(base, cand))
            if p is None:
                return {}, set()
            if p in self.vectors:
                return {p: "literal"}, set()
            if p in self.vec_dirs and "/" in cand.rstrip("/"):
                return {}, {p}
            return {}, set()
        head, _, last = cand.rpartition("/")
        bare = last.replace(PH, "").replace(PHI, "")
        if bare == "":
            # "<dir>/{}": the directory is used, the file name is computed
            if not head or PH in head or PHI in head:
                return {}, set()
            p = norm(posixpath.join(base, head))
            if p is not None and p in self.vec_dirs:
                return {}, {p}
            return {}, set()
        pat = norm_pattern(base, cand)
        if not pat:
            return {}, set()
        pieces = re.split("([%s%s])" % (PH, PHI), pat)
        loose = re.compile("^" + "".join("[^/]*" if x in (PH, PHI) else re.escape(x)
                                         for x in pieces) + "$")
        near = [f for f in self.vectors if loose.match(f)]
        hits = {}
        words, idents = alphabet
        fill = {PH: words, PHI: idents}
        if near and all(fill[x] for x in pieces if x in fill):
            rx = re.compile("^" + "".join("(?:%s)" % fill[x] if x in fill else re.escape(x)
                                          for x in pieces) + "$")
            for f in near:
                if rx.match(f):
                    hits[f] = "composed"
        fixed = re.sub(r"\.[A-Za-z0-9]+$", "", bare)
        if len(fixed) >= 3:
            for f in near:
                if f not in hits:
                    hits[f] = "pattern"
        return hits, set()

    def trace(self):
        bind = cmake_bindings(self.root, self.cmake_files)
        self.refs = {}  # vector path -> lang -> list of ref dicts
        self.reduced = {}  # source -> list of reasons
        self.ambiguous = []
        state = {}
        for src, lang in sorted(self.sources.items()):
            with open(os.path.join(self.root, src), encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            if lang == "python":
                lits, code, idents = lex_python(text, src)
            else:
                lits, code, idents = lex_c_like(text, rust=(lang == "rust"))
            cands = [(line, convert_placeholders(value, lang)) for line, value in lits]
            words = sorted({v for _, v in lits if v and PH not in v and "/" not in v
                            and len(v) <= 64 and PATHLIKE.match(v)},
                           key=lambda x: (-len(x), x))
            alphabet = ("|".join(re.escape(x) for x in words),
                        "|".join(re.escape(x) for x in sorted(idents, key=lambda x: (-len(x), x))))
            bases = {posixpath.dirname(src), ""}
            if lang == "c":
                for wd, args in bind.get(src, []):
                    bases.add(wd)
                    for x in args:
                        cands.append((0, x))
            if lang == "rust":
                cr = self.crate_root(src)
                if cr:
                    bases.add(cr)
            implicit = set(bases)
            reasons = []
            env = self.cfg.get("full_run_switches", [])
            for _, v in lits:
                if v in env:
                    reasons.append("reads %s" % v)
            if lang == "rust" and re.search(r"#\s*\[\s*ignore\b", code):
                reasons.append("has #[ignore] tests")
            if reasons:
                self.reduced[src] = sorted(set(reasons))
            bases = self._close(cands, bases, alphabet)
            state[src] = (lang, cands, alphabet, bases, bases - implicit)
        # a helper module shares the directories it names with the sources of its directory
        # tree (Rust: tests/common/mod.rs and the tests/*.rs that use it)
        for h in sorted(self.helpers):
            lang, _, _, _, named = state[h]
            hdir = posixpath.dirname(h)
            group = posixpath.dirname(hdir) if lang == "rust" and \
                posixpath.basename(h) == "mod.rs" else hdir
            for src, st in state.items():
                if st[0] == lang and src != h and (posixpath.dirname(src) == group
                                                   or src.startswith(group + "/")):
                    b = self._close(st[1], st[3] | named, st[2])
                    state[src] = (st[0], st[1], st[2], b, st[4])
        for src in sorted(state):
            lang, cands, alphabet, bases, _ = state[src]
            for line, cand in cands:
                per = []
                for b in sorted(bases):
                    hits = self.resolve(b, cand, alphabet)[0]
                    if hits:
                        per.append((b, hits))
                if not per:
                    continue
                rank = {"literal": 0, "composed": 1, "pattern": 2}
                merged = {}
                for _, hits in per:
                    for f, k in hits.items():
                        if f not in merged or rank[k] < rank[merged[f]]:
                            merged[f] = k
                if len({frozenset(h) for _, h in per}) > 1:
                    self.ambiguous.append((src, line, cand.replace(PH, "{}"), sorted(merged)))
                for f, k in sorted(merged.items()):
                    self.refs.setdefault(f, {}).setdefault(lang, []).append(
                        {"source": src, "line": line, "kind": k})

        # manifests pass their use on
        for m in self.cfg["manifests"]:
            mf = m["file"]
            if mf not in self.vectors:
                self.problems.append(("config", "manifest %s is not a vector file" % mf))
                continue
            listed = set()
            with open(os.path.join(self.root, mf), encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    ln = ln.split("#", 1)[0]
                    for tok in ln.split():
                        p = norm(posixpath.join(posixpath.dirname(mf), tok))
                        if p and p in self.vectors and p != mf:
                            listed.add(p)
            if not listed:
                self.problems.append(("config", "manifest %s lists no vector file" % mf))
            for lang, rs in sorted(self.refs.get(mf, {}).items()):
                for f in sorted(listed):
                    self.refs.setdefault(f, {}).setdefault(lang, []).append(
                        {"source": mf, "line": 0, "kind": "manifest",
                         "via": sorted({r["source"] for r in rs})})
        self.ambiguous.sort()

    def _close(self, cands, bases, alphabet):
        """Add the directories the candidates name, relative to known ones, until none is new."""
        bases = set(bases)
        for _ in range(16):
            new = set()
            for _, cand in cands:
                for b in sorted(bases):
                    new |= self.resolve(b, cand, alphabet)[1]
            if new <= bases:
                break
            bases |= new
        return bases

    # ---- external catalogue -------------------------------------------------------------
    def provenance(self):
        """Which catalogue entries each vector file comes from: from the file name
        (wycheproof_<name>.txt|.json, <name>.json), from `testvectors_v1/<name>` (with brace
        expansion) in the first 40 lines of the file, and from an ACVP directory name in the
        first 40 lines of a file whose header mentions ACVP."""
        wp = set(self.cat["wycheproof"]["files"])
        acvp = set(self.cat["acvp"]["directories"])
        self.prov = {}
        for f in self.vectors:
            got = set()
            base = posixpath.basename(f)
            stem = re.sub(r"\.(txt|json)$", "", base)
            for cand in (stem, stem[len("wycheproof_"):] if stem.startswith("wycheproof_") else None):
                if cand and cand + ".json" in wp:
                    got.add("wycheproof:" + cand + ".json")
            try:
                with open(os.path.join(self.root, f), "rb") as fh:
                    head = fh.read(16384).decode("utf-8", "replace").split("\n")[:40]
            except OSError:
                head = []
            text = "\n".join(head)
            for m in re.finditer(r"testvectors_v1/([A-Za-z0-9_{},.\-]+\.json)", text):
                for name in brace_expand(m.group(1)):
                    if name in wp:
                        got.add("wycheproof:" + name)
            if re.search(r"\bACVP\b", text):
                # an ACVP directory name in a header that says it is ACVP data
                for m in re.finditer(r"(?<![A-Za-z0-9.\-])([A-Za-z0-9][A-Za-z0-9.\-]*)(?=/|\s|$)",
                                     text):
                    if m.group(1) in acvp:
                        got.add("acvp:" + m.group(1))
            if got:
                self.prov[f] = sorted(got)

    def external(self):
        amap = self.cfg.get("external_suites", {})
        judged = self.cfg.get("judgements", {})
        present = {}
        for f, ps in self.prov.items():
            for p in ps:
                present.setdefault(p, []).append(f)
        self.ext = {}
        for alg in sorted(set(self.vectors.values()) | set(amap)):
            spec = amap.get(alg, {})
            rows = []
            for suite, names in (("wycheproof", self.cat["wycheproof"]["files"]),
                                 ("acvp", self.cat["acvp"]["directories"])):
                pats = [re.compile(p) for p in spec.get(suite, [])]
                for name in names:
                    if not any(p.search(name) for p in pats):
                        continue
                    key = suite + ":" + name
                    files = sorted(present.get(key, []))
                    if files:
                        used = all(self.used_by(f) for f in files)
                        status = "in repository, read" if used else "in repository, not read"
                        reason = ", ".join(files)
                    elif key in judged:
                        status = judged[key]["status"]
                        reason = judged[key]["reason"]
                    else:
                        status = "available, not in repository"
                        reason = "not judged yet"
                    rows.append({"suite": suite, "name": name, "status": status,
                                 "detail": reason})
            for key in judged:
                if not key.split(":", 1)[0] in ("wycheproof", "acvp"):
                    self.problems.append(("config", "judgement %s: unknown suite" % key))
            if rows:
                self.ext[alg] = rows
            in_map, in_none = alg in amap, alg in self.cfg.get("external_suites_none", {})
            if in_map == in_none:
                self.problems.append(("config", "algorithm %s must be in exactly one of "
                                      "external_suites and external_suites_none" % alg))
        known = set("wycheproof:" + n for n in self.cat["wycheproof"]["files"]) | \
            set("acvp:" + n for n in self.cat["acvp"]["directories"])
        for key in sorted(judged):
            if key not in known:
                self.problems.append(("config", "judgement %s names no catalogue entry" % key))

    # ---- checks ------------------------------------------------------------------------
    def used_by(self, f):
        return sorted(self.refs.get(f, {}))

    def expected(self, f):
        """Languages the expectations require for a vector file."""
        langs = set()
        for e in self.cfg["expectations"]:
            if glob_to_regex(e["glob"]).match(f) and \
                    not any(glob_to_regex(x).match(f) for x in e.get("except", [])):
                langs |= set(e["languages"])
        return langs

    def check(self):
        for f in sorted(self.vectors):
            if not self.refs.get(f):
                self.problems.append(("unused", "%s: no test reads this file" % f))
        for e in self.cfg["expectations"]:
            rx = glob_to_regex(e["glob"])
            matched = [f for f in sorted(self.vectors) if rx.match(f)]
            if not matched:
                self.problems.append(("expectation", "%s: matches no vector file (%s)"
                                      % (e["glob"], e["reason"])))
            for f in matched:
                if any(glob_to_regex(x).match(f) for x in e.get("except", [])):
                    continue
                for lang in e["languages"]:
                    if lang not in self.refs.get(f, {}):
                        self.problems.append(("expectation", "%s: not read by the %s tests "
                                              "(expected: %s)" % (f, LANG_TITLE[lang],
                                                                  e["reason"])))


def norm_pattern(base, cand):
    """norm() of a candidate with placeholders (they never contain a path separator)."""
    m0, m1 = "PLACEHOLDERANYX9", "PLACEHOLDERIDX9"
    p = norm(posixpath.join(base, cand.replace(PH, m0).replace(PHI, m1)))
    return (p or "").replace(m0, PH).replace(m1, PHI)


def brace_expand(s):
    m = re.search(r"\{([^{}]*)\}", s)
    if not m:
        return [s]
    out = []
    for alt in m.group(1).split(","):
        out.extend(brace_expand(s[:m.start()] + alt + s[m.end():]))
    return out


# --------------------------------------------------------------------------------------------
# Output

def short_src(path):
    """A test source or manifest path without the prefix its column already implies."""
    for pre in ("src_python/tests/", "src_rust/", "tests/kat/", "tests/"):
        if path.startswith(pre):
            return path[len(pre):]
    return path


def md_escape(s):
    return s.replace("|", "\\|")


def render_md(inv):
    cat = inv.cat
    out = []
    w = out.append
    w("# Test-vector coverage inventory")
    w("")
    w("<!-- GENERATED FILE: do not edit by hand. -->")
    w("Generated file, do not edit. Regenerate from the repository root with")
    w("")
    w("    " + GENERATE_CMD)
    w("")
    w("and check that it is current with `--check --against docs/VECTOR_COVERAGE.md`. Generator, "
      "configuration and catalogue: `.claude/skills/vector-coverage-inventory/` (skill "
      "`vector-coverage-inventory`; when to run it: `docs/CONVENTIONS.md`, section "
      "\"Test-vector coverage inventory\").")
    w("")
    w("A file counts as read by a language when a test source of that language references it: "
      "a string literal outside comments that resolves, relative to a directory the test uses "
      "(source directory, CMake `WORKING_DIRECTORY`, Rust crate root, or a directory the source "
      "names), to the file. No mark = the literal is the file name; *composed* = the name is "
      "built at run time from literals of the same source (a format string whose fields are "
      "filled with literals, a Rust `concat!`, a C stringification); *pattern* = a field is "
      "filled at run time with a value that is not a literal of the source, so the format string "
      "is matched as a pattern; *manifest* = the file is listed in a manifest that a test "
      "reads. The inventory says which files are read, not which code paths they reach, and "
      "not how many records of a file a test runs.")
    w("")
    w("External catalogue: Project Wycheproof `testvectors_v1/` at commit `%s` (%d files), NIST "
      "ACVP-Server `gen-val/json-files/` at commit `%s` (%d directories), both read on %s."
      % (cat["wycheproof"]["commit"], len(cat["wycheproof"]["files"]), cat["acvp"]["commit"],
         len(cat["acvp"]["directories"]), cat["retrieved"]))
    w("")

    # check result
    w("## Check result")
    w("")
    probs = [p for p in inv.problems if p[0] != "stale"]
    if not probs:
        w("No problem: every vector file is read by a test and every expectation holds.")
    else:
        kinds = {"unused": "Vector files that no test reads",
                 "expectation": "Declared expectations that do not hold",
                 "unclassified": "Vector files without a source classification",
                 "config": "Configuration problems"}
        for k in ("unused", "expectation", "unclassified", "config"):
            items = [t for kk, t in probs if kk == k]
            if items:
                w("%s (%d):" % (kinds[k], len(items)))
                w("")
                for t in items:
                    w("- `%s`%s" % (t.split(": ", 1)[0], (": " + t.split(": ", 1)[1])
                                    if ": " in t else ""))
                w("")
    if inv.ambiguous:
        w("")
        w("References that resolve in more than one directory (all matches are counted):")
        w("")
        for src, line, cand, fs in inv.ambiguous:
            w("- `%s` line %d, `%s`: %s" % (src, line, cand, ", ".join("`%s`" % f for f in fs)))
    w("")

    # summary per algorithm, source and language
    algs = sorted(set(inv.vectors.values()))
    w("## Coverage by algorithm, source and language")
    w("")
    w("Read / present vector files per source category. *Reduced default run*: a test source "
      "of that language reads a switch for the full run (%s) or has `#[ignore]` tests, so its "
      "default run covers fewer records than the files hold."
      % ", ".join("`%s`" % s for s in inv.cfg.get("full_run_switches", [])))
    w("")
    w("| Algorithm | Source | Files | C | Rust | Python |")
    w("|---|---|---|---|---|---|")
    for alg in algs:
        files = sorted(f for f, a in inv.vectors.items() if a == alg)
        bycat = {}
        for f in files:
            bycat.setdefault(inv.classes.get(f, {}).get("source", "unclassified"), []).append(f)
        for c in sorted(bycat):
            fs = bycat[c]
            cells = []
            for lang in LANGS:
                k = sum(1 for f in fs if lang in inv.refs.get(f, {}))
                cells.append("%d/%d" % (k, len(fs)) if k else "-")
            w("| %s | %s | %d | %s |" % (alg, md_escape(c), len(fs), " | ".join(cells)))
    w("")
    red = {}
    for src, reasons in inv.reduced.items():
        algs_of = sorted({inv.vectors[f] for f, r in inv.refs.items()
                          for rr in r.get(inv.sources[src], []) if rr["source"] == src})
        red.setdefault(inv.sources[src], []).append((src, reasons, algs_of))
    if red:
        w("Reduced default runs:")
        w("")
        w("| Language | Test source | Why | Algorithms of the files it reads |")
        w("|---|---|---|---|")
        for lang in LANGS:
            for src, reasons, algs_of in sorted(red.get(lang, [])):
                w("| %s | `%s` | %s | %s |" % (LANG_TITLE[lang], src, "; ".join(reasons),
                                               ", ".join(algs_of) or "-"))
        w("")

    # external suites
    w("## External suites of the catalogue")
    w("")
    w("Per algorithm, the catalogue entries that `external_suites` in the configuration maps "
      "to it, and whether they are in the repository. *available, not in repository* with "
      "*not judged yet* is an open finding for the skill: decide whether the suite applies "
      "(parameter sets, API shape, licence) and either add it or record the judgement.")
    w("")
    w("| Algorithm | Suite | Entry | Status | Files / reason |")
    w("|---|---|---|---|---|")
    for alg in sorted(inv.ext):
        for r in inv.ext[alg]:
            w("| %s | %s | `%s` | %s | %s |" % (alg, "Wycheproof" if r["suite"] == "wycheproof"
                                                else "ACVP", r["name"], r["status"],
                                                md_escape(r["detail"])))
    w("")
    none = inv.cfg.get("external_suites_none", {})
    if none:
        w("Algorithms without a catalogue mapping:")
        w("")
        w("| Algorithm | Why |")
        w("|---|---|")
        for alg in sorted(none):
            if alg in algs:
                w("| %s | %s |" % (alg, md_escape(none[alg])))
        w("")

    # per-file detail
    w("## Files")
    w("")
    w("Per vector file: source category and the test sources that read it, per language "
      "(paths without `tests/`, `src_rust/`, `src_python/tests/`; a manifest without "
      "`tests/kat/`). **no** = a language the expectations require does not read the file; "
      "- = not expected (reason in `expectations` of the configuration). Ignored files (not "
      "test vectors) are listed at the end.")
    for alg in algs:
        w("")
        w("### %s" % alg)
        w("")
        w("| File | Source | C | Rust | Python |")
        w("|---|---|---|---|---|")
        for f in sorted(x for x, a in inv.vectors.items() if a == alg):
            cells = []
            for lang in LANGS:
                rs = inv.refs.get(f, {}).get(lang, [])
                rank = {"literal": 0, "composed": 1, "pattern": 2, "manifest": 3}
                names = {}
                for r in rs:
                    n = short_src(r["source"])
                    if n not in names or rank[r["kind"]] < rank[names[n]]:
                        names[n] = r["kind"]
                cells.append(", ".join(
                    "`%s`%s" % (n, "" if k == "literal" else " (%s)" % k)
                    for n, k in sorted(names.items()))
                    or ("**no**" if lang in inv.expected(f) else "-"))
            w("| `%s` | %s | %s |" % (f, md_escape(inv.classes.get(f, {}).get("source", "unclassified")),
                                     " | ".join(cells)))
    w("")
    w("### Ignored files")
    w("")
    w("| File | Why it is not a test vector |")
    w("|---|---|")
    for f in sorted(inv.ignored):
        w("| `%s` | %s |" % (f, md_escape(inv.ignored[f])))
    w("")
    return "\n".join(out)


def render_json(inv):
    data = {
        "catalogue": {"wycheproof_commit": inv.cat["wycheproof"]["commit"],
                      "acvp_commit": inv.cat["acvp"]["commit"],
                      "retrieved": inv.cat["retrieved"]},
        "vectors": {f: {"algorithm": a,
                        "source": inv.classes.get(f, {}).get("source", "unclassified"),
                        "provenance": inv.prov.get(f, []),
                        "read_by": inv.refs.get(f, {})}
                    for f, a in sorted(inv.vectors.items())},
        "ignored": dict(sorted(inv.ignored.items())),
        "reduced_default_runs": dict(sorted(inv.reduced.items())),
        "external": inv.ext,
        "ambiguous": [{"source": s, "line": l, "literal": c, "files": f}
                      for s, l, c, f in inv.ambiguous],
        "problems": [{"kind": k, "text": t} for k, t in inv.problems],
    }
    return json.dumps(data, indent=1, sort_keys=True)


# --------------------------------------------------------------------------------------------

def find_root(start):
    try:
        out = subprocess.run(["git", "-C", start, "rev-parse", "--show-toplevel"], check=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
    except (OSError, subprocess.CalledProcessError):
        raise ConfigError("not inside a git checkout; give --root")
    return out.decode("utf-8", "surrogateescape").strip()


def load_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as e:
        raise ConfigError("%s: %s" % (path, e))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", help="repository root (default: the git checkout of the "
                                   "current directory)")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--catalogue", default=DEFAULT_CATALOGUE)
    ap.add_argument("--format", choices=("md", "json"), default="md")
    ap.add_argument("--output", help="write the result to this file instead of standard output")
    ap.add_argument("--alg", action="append", help="show only this algorithm (repeatable; "
                                                   "--check still checks everything)")
    ap.add_argument("--check", action="store_true", help="exit 1 on any problem (see above)")
    ap.add_argument("--against", help="with --check: also fail if this file differs from the "
                                      "Markdown that would be generated now")
    a = ap.parse_args(argv)
    try:
        root = os.path.abspath(a.root) if a.root else find_root(os.getcwd())
        inv = Inventory(root, load_json(a.config), load_json(a.catalogue))
        inv.load()
        inv.trace()
        inv.provenance()
        inv.check()
        inv.external()
    except ConfigError as e:
        print("inventory: %s" % e, file=sys.stderr)
        return 2
    md = render_md(inv)
    if a.check and a.against:
        try:
            with open(os.path.join(root, a.against), encoding="utf-8", newline="") as fh:
                current = fh.read()
        except OSError as e:
            current = None
            inv.problems.append(("stale", "%s: cannot read: %s" % (a.against, e)))
        if current is not None and current != md:
            inv.problems.append(("stale", "%s is not current; regenerate it with: %s"
                                 % (a.against, GENERATE_CMD)))
    if a.alg:
        keep = set(a.alg)
        inv.vectors = {f: x for f, x in inv.vectors.items() if x in keep}
        inv.ext = {x: r for x, r in inv.ext.items() if x in keep}
    text = render_md(inv) if a.format == "md" else render_json(inv)
    if a.output:
        with open(os.path.join(root, a.output) if not os.path.isabs(a.output) else a.output,
                  "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    elif not a.check:
        sys.stdout.write(text)
    if a.check:
        for k, t in inv.problems:
            print("%s: %s" % (k, t))
        n = len(inv.problems)
        print("vector-coverage check: %s (%d vector files, %d test sources)"
              % ("ok" if n == 0 else "%d problem(s)" % n, len(inv.vectors), len(inv.sources)))
        return 1 if n else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
