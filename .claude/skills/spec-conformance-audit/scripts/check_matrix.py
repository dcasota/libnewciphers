#!/usr/bin/env python3
"""Check the conformance matrices docs/conformance/<module>.md.

    python -I check_matrix.py [--root DIR] [--spec ID=PATH ...] [--relocate]
                              [--update-anchors] [MATRIX.md ...]

Without file arguments every docs/conformance/*.md except README.md is checked. The format is
reference/matrix-template.md; the rules are those of SKILL.md:

  * the marker comment names a module of reference/spec-map.json and one of its
    specifications, with the SHA-256 recorded there;
  * the requirements table has exactly the stable columns; every ID is unique, has the form
    <spec id>-<section>-<letters> and agrees with the Section column;
  * every language cell starts with a status (enforced, holds, not enforced, deviates,
    caller, n/a) and cites at least one `path:line` (code, test or doc);
  * a verdict is one of: conformant, deviation recorded, caller documented, n/a,
    finding: <classes> (F<n>, ...); "conformant" needs, in every language, the status
    enforced or holds, a code reference, and a test reference or a "note no test: <why>";
    "deviation recorded" needs a doc reference in every cell that deviates; every F<n> a row
    names has a "### F<n>" section and every such section is named by a row or listed as
    outside the table;
  * every `path:line` or `path:line-line` in backticks whose first path component exists in
    the repository root points at an existing file and existing lines, and the text of those
    lines still has the fingerprint stored in the anchors comment at the end of the file.
    Code that moved or changed therefore fails the check until a person has looked again.

With --spec ID=PATH (the specification text, fetched by fetch_spec.py) the matrix is also
compared with extract_requirements.py: every candidate of the in-scope sections must be a row
of the requirements table or of the table of candidates that are not requirements, nothing
else may be there, and the Requirement column must quote the candidate text exactly.

--relocate moves a reference whose fingerprint no longer matches to the only place in the same
file where both the cited text and its surroundings (CONTEXT lines before and after) are now
(lines inserted or removed above it). The surroundings matter: when a check line is changed,
an identical line elsewhere (the same check for another case) must not take its place. A
reference whose text changed, whose surroundings changed, or whose text is not unique is
reported and left alone. --update-anchors rewrites the fingerprints of all references; run it
only after every row that cites a changed place was read again.

Exit status: 0 all checks hold, 1 a check failed, 2 the configuration is broken.
Python 3.8 or newer, standard library only.
"""

import argparse
import glob
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC_MAP = os.path.join(SKILL_DIR, "reference", "spec-map.json")

REQ_HEADER = ["ID", "Section", "Level", "Party", "Requirement", "Limit", "C", "Rust", "Python",
              "Verdict"]
OOS_HEADER = ["ID", "Section", "Kind", "Reason"]
LANG_COLS = ("C", "Rust", "Python")
STATUSES = ("not enforced", "enforced", "holds", "deviates", "caller", "n/a")
LEVELS = ("MUST NOT", "MUST", "REQUIRED", "SHALL NOT", "SHALL", "SHOULD NOT", "SHOULD",
          "NOT RECOMMENDED", "RECOMMENDED", "MAY", "OPTIONAL", "-")
FINDING_CLASSES = ("conformance", "misuse resistance", "interoperability", "coverage", "parity",
                   "documentation")
PARTIES = ("implementation", "sender", "recipient", "caller", "application")
MARKER_RE = re.compile(r"<!--\s*conformance-matrix\s+v1\s+(.*?)-->", re.S)
ANCHORS_RE = re.compile(r"<!--\s*anchors\s+v1\n(.*?)-->\n?", re.S)
REF_RE = re.compile(r"`([A-Za-z0-9_.][A-Za-z0-9_./-]*):(\d+)(?:-(\d+))?`")
ID_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9.-]*?)-((?:\d+|[A-Z])(?:\.\d+)*)-([a-z]+)$")
FID_RE = re.compile(r"\bF(\d+)\b")


class ConfigError(Exception):
    pass


def find_root(start):
    try:
        out = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=start,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
        return out.stdout.decode().strip()
    except (OSError, subprocess.CalledProcessError):
        raise ConfigError("not inside a git checkout; give --root")


def load_extractor():
    path = os.path.join(SKILL_DIR, "scripts", "extract_requirements.py")
    spec = importlib.util.spec_from_file_location("extract_requirements", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def split_row(line):
    """Cells of a Markdown table row; '\\|' is a literal bar."""
    body = line.strip()
    if not (body.startswith("|") and body.endswith("|")):
        return None
    cells, cur, i = [], "", 1
    while i < len(body) - 1:
        ch = body[i]
        if ch == "\\" and body[i + 1] == "|":
            cur += "|"
            i += 2
            continue
        if ch == "|":
            cells.append(cur.strip())
            cur = ""
        else:
            cur += ch
        i += 1
    cells.append(cur.strip())
    return cells


def tables(lines):
    """(header cells, [(line number, cells)]) for every table of the document."""
    out = []
    i = 0
    while i < len(lines):
        head = split_row(lines[i])
        if head and i + 1 < len(lines) and re.match(r"^\s*\|(\s*:?-{3,}:?\s*\|)+\s*$", lines[i + 1]):
            rows = []
            j = i + 2
            while j < len(lines) and split_row(lines[j]) is not None:
                rows.append((j + 1, split_row(lines[j])))
                j += 1
            out.append((head, rows))
            i = j
        else:
            i += 1
    return out


def parse_cell(text):
    parts = [p.strip() for p in text.split(";")]
    status = parts[0]
    refs = {"code": [], "test": [], "doc": []}
    notes = []
    order = ["code", "test", "doc"]
    for i, p in enumerate(parts[1:], 1):
        m = re.match(r"^(code|test|doc|note)\s+(.*)$", p, re.S)
        if not m:
            return status, refs, notes, "part %r is not 'code', 'test', 'doc' or 'note'" % p
        if m.group(1) == "note":
            # the note is the last part and may itself contain semicolons
            notes.append("; ".join(parts[i:])[len("note "):])
            break
        if m.group(1) not in order:
            return status, refs, notes, "parts must come in the order code, test, doc, note"
        order = order[order.index(m.group(1)) + 1:]
        found = REF_RE.findall(m.group(2))
        rest = REF_RE.sub("", m.group(2)).replace(",", " ").strip()
        if not found or rest:
            return status, refs, notes, "%s part must be a list of `path:line` references: %r" % (
                m.group(1), m.group(2))
        refs[m.group(1)].extend(found)
    return status, refs, notes, None


def fingerprint(lines, a, b):
    text = "\n".join(l.rstrip() for l in lines[a - 1:b])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


CONTEXT = 2


def context_fingerprint(lines, a, b):
    """Fingerprint of the cited lines with CONTEXT lines before and after (clipped at the ends)."""
    return fingerprint(lines, max(1, a - CONTEXT), min(len(lines), b + CONTEXT))


class Checker:
    def __init__(self, root, spec_map, specs):
        self.root = root
        self.map = spec_map
        self.specs = specs  # id -> path
        self.problems = []
        self.files = {}
        self.top = set(os.listdir(root))

    def bad(self, where, msg):
        self.problems.append("%s: %s" % (where, msg))

    def file_lines(self, path):
        if path not in self.files:
            full = os.path.join(self.root, path)
            if not os.path.isfile(full):
                self.files[path] = None
            else:
                with open(full, encoding="utf-8", errors="replace", newline="") as fh:
                    self.files[path] = fh.read().replace("\r\n", "\n").split("\n")
        return self.files[path]

    def repo_refs(self, text):
        """References in backticks whose first component is an entry of the repository root."""
        out = []
        for m in REF_RE.finditer(text):
            path = m.group(1)
            if path.split("/")[0] in self.top:
                a = int(m.group(2))
                b = int(m.group(3)) if m.group(3) else a
                out.append((m.group(0), path, a, b))
        return out

    def check(self, doc_path, relocate, update):
        rel = os.path.relpath(doc_path, self.root).replace("\\", "/")
        with open(doc_path, encoding="utf-8", newline="") as fh:
            text = fh.read()
        m = MARKER_RE.search(text)
        if not m:
            self.bad(rel, "no '<!-- conformance-matrix v1 ... -->' marker")
            return text, False
        meta = dict(kv.split("=", 1) for kv in m.group(1).split() if "=" in kv)
        module = self.map["modules"].get(meta.get("module", ""))
        if module is None:
            self.bad(rel, "marker: module %r is not in spec-map.json" % meta.get("module"))
            return text, False
        if module.get("matrix") != rel:
            self.bad(rel, "spec-map.json gives the matrix of module %s as %r" % (
                meta["module"], module.get("matrix")))
        spec = next((s for s in module["specifications"] if s["id"] == meta.get("spec")), None)
        if spec is None:
            self.bad(rel, "marker: specification %r is not listed for module %s" % (
                meta.get("spec"), meta["module"]))
            return text, False
        if not spec.get("sha256") or spec["sha256"] != meta.get("sha256"):
            self.bad(rel, "marker: sha256 %s differs from spec-map.json (%s)" % (
                meta.get("sha256"), spec.get("sha256")))
        sections = [s for s in meta.get("sections", "").split(",") if s]
        if sections != spec.get("sections", []):
            self.bad(rel, "marker: sections %s differ from spec-map.json %s" % (
                sections, spec.get("sections")))

        lines = text.split("\n")
        req, oos = None, None
        for head, rows in tables(lines):
            if head == REQ_HEADER:
                if req is not None:
                    self.bad(rel, "two requirements tables")
                req = rows
            elif head == OOS_HEADER:
                if oos is not None:
                    self.bad(rel, "two tables of candidates that are not requirements")
                oos = rows
            elif head and head[0] == "ID":
                self.bad(rel, "table with columns %s: the requirements table has exactly %s" % (
                    head, REQ_HEADER))
        if req is None:
            self.bad(rel, "no requirements table with the columns %s" % REQ_HEADER)
            return text, False
        oos = oos or []
        findings_named = set()
        ids = {}
        for ln, cells in req:
            where = "%s:%d" % (rel, ln)
            if len(cells) != len(REQ_HEADER):
                self.bad(where, "%d cells, expected %d" % (len(cells), len(REQ_HEADER)))
                continue
            row = dict(zip(REQ_HEADER, cells))
            self.check_id(where, row["ID"], row["Section"], spec["id"], ids, ln)
            if row["Level"] not in LEVELS:
                self.bad(where, "Level %r is not a BCP 14 keyword or '-'" % row["Level"])
            parties = [p.strip() for p in row["Party"].split(",")]
            if not all(p in PARTIES for p in parties):
                self.bad(where, "Party %r: use %s" % (row["Party"], ", ".join(PARTIES)))
            if not row["Requirement"] or not row["Limit"]:
                self.bad(where, "Requirement and Limit must not be empty (Limit '-' if none)")
            cells_parsed = {}
            for lang in LANG_COLS:
                status, refs, notes, err = parse_cell(row[lang])
                if err:
                    self.bad(where, "%s: %s" % (lang, err))
                    continue
                if status not in STATUSES:
                    self.bad(where, "%s: status %r is not one of %s" % (lang, status, STATUSES))
                    continue
                if not any(refs.values()):
                    self.bad(where, "%s: no code, test or doc reference" % lang)
                cells_parsed[lang] = (status, refs, notes)
            if len(cells_parsed) == len(LANG_COLS):
                findings_named |= self.check_verdict(where, row["Verdict"], cells_parsed)
        for ln, cells in oos:
            where = "%s:%d" % (rel, ln)
            if len(cells) != len(OOS_HEADER):
                self.bad(where, "%d cells, expected %d" % (len(cells), len(OOS_HEADER)))
                continue
            row = dict(zip(OOS_HEADER, cells))
            self.check_id(where, row["ID"], row["Section"], spec["id"], ids, ln)
            if not row["Reason"]:
                self.bad(where, "empty Reason")
        # findings sections
        sections_f = set(int(x) for x in re.findall(r"^###\s+F(\d+)\b", text, re.M))
        for f in sorted(findings_named - sections_f):
            self.bad(rel, "verdict names F%d, but there is no '### F%d' section" % (f, f))
        extra = re.search(r"^Findings outside the table:\s*(.*)$", text, re.M)
        outside = set(int(x) for x in FID_RE.findall(extra.group(1))) if extra else set()
        for f in sorted(sections_f - findings_named - outside):
            self.bad(rel, "'### F%d' is named by no row and not in 'Findings outside the table:'" % f)
        # specification comparison
        if spec["id"] in self.specs:
            self.compare_spec(rel, spec, sections, req, oos)
        # anchors
        return self.check_anchors(rel, text, relocate, update)

    def check_id(self, where, ident, section, spec_id, ids, ln):
        m = ID_RE.match(ident)
        if not m or m.group(1) != spec_id:
            self.bad(where, "ID %r is not %s-<section>-<letters>" % (ident, spec_id))
            return
        if m.group(2) != section:
            self.bad(where, "ID %s and Section %r disagree" % (ident, section))
        if ident in ids:
            self.bad(where, "ID %s also in line %d" % (ident, ids[ident]))
        ids[ident] = ln

    def check_verdict(self, where, verdict, cells):
        statuses = {lang: c[0] for lang, c in cells.items()}
        named = set()
        if verdict == "conformant":
            for lang, (status, refs, notes) in cells.items():
                if status not in ("enforced", "holds"):
                    self.bad(where, "conformant, but %s is %r" % (lang, status))
                if not refs["code"]:
                    self.bad(where, "conformant, but %s has no code reference" % lang)
                if not refs["test"] and not any(n.startswith("no test:") for n in notes):
                    self.bad(where, "conformant, but %s has no test reference and no "
                                    "'note no test: <why>'" % lang)
        elif verdict == "deviation recorded":
            if not any(s in ("deviates", "not enforced") for s in statuses.values()):
                self.bad(where, "deviation recorded, but no cell deviates")
            for lang, (status, refs, notes) in cells.items():
                if status in ("deviates", "not enforced") and not refs["doc"]:
                    self.bad(where, "%s deviates without a doc reference to the decision" % lang)
                if status in ("caller", "n/a"):
                    self.bad(where, "deviation recorded, but %s is %r" % (lang, status))
        elif verdict == "caller documented":
            for lang, (status, refs, notes) in cells.items():
                if status != "caller" or not refs["doc"]:
                    self.bad(where, "caller documented needs status caller and a doc reference "
                                    "in %s" % lang)
        elif verdict == "n/a":
            for lang, (status, refs, notes) in cells.items():
                if status != "n/a" or not refs["doc"]:
                    self.bad(where, "n/a needs status n/a and a doc reference in %s" % lang)
        else:
            m = re.match(r"^finding:\s*(.+?)\s*\(([^()]*)\)$", verdict)
            if not m:
                self.bad(where, "verdict %r: conformant, deviation recorded, caller documented, "
                                "n/a, or 'finding: <classes> (F<n>)'" % verdict)
                return named
            classes = [c.strip() for c in m.group(1).split(",")]
            for c in classes:
                if c not in FINDING_CLASSES:
                    self.bad(where, "finding class %r is not one of %s" % (c, FINDING_CLASSES))
            named = set(int(x) for x in FID_RE.findall(m.group(2)))
            if not named:
                self.bad(where, "finding without F<n>")
        return named

    def compare_spec(self, rel, spec, sections, req, oos):
        ex = load_extractor()
        lines, digest = ex.read_lines(self.specs[spec["id"]], spec["sha256"])
        cands = ex.candidates(ex.split_sections(ex.strip_pagination(lines)), sections)
        want = {}
        for c in cands:
            want["%s-%s-%s" % (spec["id"], c["section"], c["index"])] = c
        have = {}
        for ln, cells in req:
            if len(cells) == len(REQ_HEADER):
                have[cells[0]] = ("req", ln, dict(zip(REQ_HEADER, cells)))
        for ln, cells in oos:
            if len(cells) == len(OOS_HEADER):
                have[cells[0]] = ("oos", ln, dict(zip(OOS_HEADER, cells)))
        for ident in want:
            if ident not in have:
                self.bad(rel, "candidate %s (%s) is in neither table" % (
                    ident, want[ident]["text"][:70]))
        for ident, (kind, ln, row) in have.items():
            where = "%s:%d" % (rel, ln)
            if ident not in want:
                self.bad(where, "%s is not a candidate of the specification text" % ident)
                continue
            c = want[ident]
            if kind == "req":
                quote = row["Requirement"].strip().strip('"').strip()
                if " ".join(quote.split()) != " ".join(c["text"].split()):
                    self.bad(where, "Requirement of %s differs from the text: %r" % (ident, c["text"]))
                level = c["level"] or "-"
                if row["Level"] != level:
                    self.bad(where, "Level of %s is %s in the text" % (ident, level))
            else:
                if row["Kind"] != (c["level"] or c["kind"]):
                    self.bad(where, "Kind of %s is %s in the text" % (ident, c["level"] or c["kind"]))

    def check_anchors(self, rel, text, relocate, update):
        m = ANCHORS_RE.search(text)
        stored, around = {}, {}
        if m:
            for line in m.group(1).strip().split("\n"):
                parts = line.split()
                if len(parts) in (2, 3):
                    stored[parts[0]] = parts[1]
                    if len(parts) == 3:
                        around[parts[0]] = parts[2]
                elif line.strip():
                    self.bad(rel, "anchors comment: bad line %r" % line)
        body = text[:m.start()] if m else text
        changed = False
        refs = self.repo_refs(body)
        moves = {}
        for token, path, a, b in refs:
            key = "%s:%d" % (path, a) + ("-%d" % b if b != a else "")
            flines = self.file_lines(path)
            if flines is None:
                self.bad(rel, "%s: no such file" % key)
                continue
            if a < 1 or b < a or b > len(flines):
                self.bad(rel, "%s: the file has %d lines" % (key, len(flines)))
                continue
            fp = fingerprint(flines, a, b)
            if update:
                stored[key] = fp
                around[key] = context_fingerprint(flines, a, b)
                continue
            if key not in stored:
                self.bad(rel, "%s: no fingerprint in the anchors comment (run --update-anchors "
                              "after checking the row)" % key)
                continue
            if stored[key] == fp:
                continue
            if relocate and key not in moves:
                n = b - a + 1
                hits = [s for s in range(1, len(flines) - n + 2)
                        if fingerprint(flines, s, s + n - 1) == stored[key]]
                same = [s for s in hits
                        if around.get(key) == context_fingerprint(flines, s, s + n - 1)]
                if len(same) == 1:
                    s = same[0]
                    new = "%s:%d" % (path, s) + ("-%d" % (s + n - 1) if n > 1 else "")
                    moves[key] = new
                    continue
                if same:
                    why = "found %d times with the same surroundings" % len(same)
                elif hits:
                    why = "the same text is at line %s, but its surroundings differ" % (
                        ", ".join(str(h) for h in hits))
                else:
                    why = "not found elsewhere"
                self.bad(rel, "%s: text changed (%s); read the row again" % (key, why))
                continue
            if key not in moves:
                self.bad(rel, "%s: the cited text changed or moved (run --relocate, then read "
                              "the row again)" % key)
        if moves:
            # One pass over the text: a reference that moved to the old place of another one
            # must not be moved again (611 -> 614 while 614 -> 617).
            def move(m):
                a, b = int(m.group(2)), int(m.group(3) or m.group(2))
                key = "%s:%d" % (m.group(1), a) + ("-%d" % b if b != a else "")
                return "`%s`" % moves[key] if key in moves else m.group(0)
            body = REF_RE.sub(move, body)
            moved = {k: v for k, v in stored.items() if k not in moves}
            moved_around = {k: v for k, v in around.items() if k not in moves}
            for old, new in sorted(moves.items()):
                moved[new] = stored[old]
                moved_around[new] = around[old]
                print("moved %s -> %s" % (old, new))
            stored, around = moved, moved_around
            changed = True
        if update or moves:
            used = set()
            for token, path, a, b in self.repo_refs(body):
                used.add("%s:%d" % (path, a) + ("-%d" % b if b != a else ""))
            block = "<!-- anchors v1\n" + "".join(
                "%s %s%s\n" % (k, stored[k], " " + around[k] if k in around else "")
                for k in sorted(used) if k in stored) + "-->\n"
            new_text = body.rstrip("\n") + "\n\n" + block
            changed = changed or new_text != text
            return new_text, changed
        return text, changed


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="*")
    ap.add_argument("--root", help="repository root (default: the git checkout of the working directory)")
    ap.add_argument("--spec", action="append", default=[], metavar="ID=PATH",
                    help="specification text to compare the matrix with (repeatable)")
    ap.add_argument("--relocate", action="store_true")
    ap.add_argument("--update-anchors", action="store_true")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.root) if a.root else find_root(os.getcwd())
    with open(SPEC_MAP, encoding="utf-8") as fh:
        spec_map = json.load(fh)
    specs = {}
    for s in a.spec:
        if "=" not in s:
            raise ConfigError("--spec %r: expected ID=PATH" % s)
        k, v = s.split("=", 1)
        specs[k] = v
    for name, mod in spec_map["modules"].items():
        for lang in ("c", "rust", "python"):
            for p in mod["code"][lang] + mod["tests"][lang]:
                if not os.path.exists(os.path.join(root, p)):
                    raise ConfigError("spec-map.json: module %s names %s, which does not exist" % (name, p))
        for p in mod.get("decisions", []):
            if not os.path.exists(os.path.join(root, p)):
                raise ConfigError("spec-map.json: module %s names %s, which does not exist" % (name, p))
        if mod.get("matrix") and not os.path.isfile(os.path.join(root, mod["matrix"])):
            raise ConfigError("spec-map.json: matrix %s of module %s does not exist" % (mod["matrix"], name))
    files = a.files or sorted(f for f in glob.glob(os.path.join(root, "docs", "conformance", "*.md"))
                              if os.path.basename(f) != "README.md")
    if not files:
        raise ConfigError("no matrix under docs/conformance")
    ck = Checker(root, spec_map, specs)
    for f in files:
        new_text, changed = ck.check(os.path.abspath(f), a.relocate, a.update_anchors)
        if changed:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(new_text)
            print("rewrote %s" % os.path.relpath(f, root).replace("\\", "/"))
    for p in ck.problems:
        print("problem  " + p)
    n = len(files)
    if ck.problems:
        print("%d problem(s) in %d conformance matri%s" % (len(ck.problems), n, "x" if n == 1 else "ces"))
        return 1
    print("%d conformance matri%s consistent, every cited line unchanged" % (
        n, "x" if n == 1 else "ces"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ConfigError as exc:
        sys.stderr.write("error: %s\n" % exc)
        sys.exit(2)
