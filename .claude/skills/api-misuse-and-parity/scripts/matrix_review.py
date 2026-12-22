#!/usr/bin/env python3
"""Review mode: hold the run-mode results against the conformance matrix of a module.

    python -I .claude/skills/api-misuse-and-parity/scripts/matrix_review.py --module hpke --out DIR
        [--matrix FILE | --matrix-git REF] [--root CHECKOUT] [--format markdown|json]

The matrix is docs/conformance/<module>.md, written by the skill spec-conformance-audit (its
"Requirements" table, stable columns ID | Section | Level | Party | Requirement | Limit | C |
Rust | Python | Verdict). It is read, never written. --matrix-git reads it from a branch
(git show REF:docs/conformance/<module>.md) while that branch is not merged.

The recipe's MATRIX maps row ids to the cases that probe the row's limit. For every row with a
limit and a status other than holds / caller / n/a in some language:

  * a row without a MATRIX entry is "unmapped" (a gap of this skill, or of the recipe);
  * an entry ("untestable", reason) is listed with its reason;
  * otherwise every case of DIR that matches is looked up in results-<lang>.txt: the limit is
    "enforced" in a language when every matching case is refused, "not enforced" when every
    one is accepted, "mixed" otherwise; that is compared with the row's status cell for C,
    Rust and Python (python-pure, else python-native): a difference is a finding.

Exit status: 0 no difference, 1 differences or unmapped rows, 2 error (layout of the matrix
changed, no results), 3 no matrix for the module (review mode not possible yet).
"""

import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import api_surface  # noqa: E402
import misuse_cases  # noqa: E402
import misuse_harness  # noqa: E402

HEADER = ["ID", "Section", "Level", "Party", "Requirement", "Limit", "C", "Rust", "Python", "Verdict"]
STATUSES = ("enforced", "holds", "not enforced", "deviates", "caller", "n/a")
PROBED = ("enforced", "not enforced", "deviates")
LANG_COLUMN = {"c": "C", "rust": "Rust", "python": "Python"}


class ReviewError(Exception):
    pass


def split_row(line):
    """Cells of a Markdown table row; '\\|' is a literal bar inside a cell."""
    body = line.strip()
    if not (body.startswith("|") and body.endswith("|")):
        return None
    cells = re.split(r"(?<!\\)\|", body[1:-1])
    return [c.strip().replace("\\|", "|") for c in cells]


def parse_matrix(text, origin):
    rows, header_seen = [], False
    for n, line in enumerate(text.split("\n"), 1):
        cells = split_row(line)
        if cells is None:
            continue
        if cells and cells[0] == "ID" and len(cells) > 2 and cells[1] == "Section" and cells[2] == "Level":
            if cells != HEADER:
                raise ReviewError("%s:%d: the requirements header is %r, expected %r (the stable columns "
                                  "of the spec-conformance-audit matrix changed)" % (origin, n, cells, HEADER))
            header_seen = True
            continue
        if not header_seen or set("".join(cells)) <= set("-: "):
            continue
        if len(cells) != len(HEADER):
            if cells[0].startswith("RFC") or re.match(r"[A-Z0-9]+-", cells[0]):
                if len(cells) == 4:      # the second table (ID | Section | Kind | Reason)
                    continue
                raise ReviewError("%s:%d: %d cells, expected %d" % (origin, n, len(cells), len(HEADER)))
            continue
        row = dict(zip(HEADER, cells))
        row["line"] = n
        for col in ("C", "Rust", "Python"):
            st = row[col].split(";")[0].strip()
            if st not in STATUSES:
                raise ReviewError("%s:%d: status %r of %s is not one of %s" % (origin, n, st, col, STATUSES))
            row["status_" + col] = st
        rows.append(row)
    if not header_seen:
        raise ReviewError("%s: no requirements table (header %s)" % (origin, " | ".join(HEADER)))
    return rows


def load_matrix(root, module, path=None, git_ref=None):
    """(text, origin) or (None, reason) when the module has no matrix."""
    rel = "docs/conformance/%s.md" % module
    if git_ref:
        try:
            p = subprocess.run(["git", "show", "%s:%s" % (git_ref, rel)], cwd=root, capture_output=True,
                               check=False)
        except OSError as e:
            raise ReviewError("git: %s" % e)
        if p.returncode != 0:
            return None, "%s is not on %s" % (rel, git_ref)
        return p.stdout.decode("utf-8"), "%s:%s" % (git_ref, rel)
    path = path or os.path.join(root, rel)
    if not os.path.isfile(path):
        return None, "%s does not exist in this tree (the skill spec-conformance-audit writes it)" % rel
    with open(path, encoding="utf-8") as f:
        return f.read(), os.path.relpath(path, root).replace(os.sep, "/") if path.startswith(root) else path


def observed(cases, results, lang):
    """'enforced', 'not enforced', 'mixed' or None, and the case ids by outcome. A case agrees
    with the row when it is refused, or, for an entry with holds_if "accepted" (a valid call
    after a refused one), when it is accepted."""
    agree, disagree, other = [], [], []
    for c in cases:
        r = results.get(c["id"])
        if r is None:
            other.append(c["id"])
            continue
        v = misuse_harness.vclass(r["verdict"])
        if v not in ("err", "ok") and not r["verdict"].startswith("value:"):
            other.append(c["id"])      # na (the language cannot express the input), crash
            continue
        refused = v == "err"
        (agree if refused == (c["_holds_if"] == "refused") else disagree).append(c["id"])
    if agree and not disagree:
        state = "enforced"
    elif disagree and not agree:
        state = "not enforced"
    elif agree and disagree:
        state = "mixed"
    else:
        state = None
    return state, {"refused": agree, "accepted": disagree, "other": other}


def review(root, module, out, matrix_text, origin):
    recipe = misuse_cases.load_recipe(module)
    mapping = getattr(recipe, "MATRIX", {})
    rows = parse_matrix(matrix_text, origin)
    cases = misuse_harness.read_cases(os.path.join(out, "cases.txt"))
    res = {}
    for lang in misuse_harness.LANGS:
        r = misuse_harness.read_results(os.path.join(out, "results-%s.txt" % lang))
        if r is not None:
            res[lang] = r
    if not res:
        raise ReviewError("no results-<lang>.txt in %s: run misuse_harness.py run first" % out)
    py = "python-pure" if "python-pure" in res else "python-native" if "python-native" in res else None
    langs = {"C": "c" if "c" in res else None, "Rust": "rust" if "rust" in res else None, "Python": py}

    report = {"matrix": origin, "module": module, "rows": [], "findings": [], "unmapped": [],
              "untestable": [], "stale_mapping": sorted(set(mapping) - {r["ID"] for r in rows})}
    for row in rows:
        st = {col: row["status_" + col] for col in ("C", "Rust", "Python")}
        if row["Limit"] in ("-", "") or not any(s in PROBED for s in st.values()):
            continue
        entry = mapping.get(row["ID"])
        if entry is None:
            report["unmapped"].append({"id": row["ID"], "limit": row["Limit"], "status": st, "line": row["line"]})
            continue
        if isinstance(entry, tuple) and entry and entry[0] == "untestable":
            report["untestable"].append({"id": row["ID"], "limit": row["Limit"], "reason": entry[1]})
            continue
        matched = []
        for e in entry:
            fn_re, target, rules, var_re = e[:4]
            holds_if = e[4] if len(e) > 4 else "refused"
            if holds_if not in ("refused", "accepted"):
                raise ReviewError("recipe MATRIX %s: holds_if %r" % (row["ID"], holds_if))
            for c in cases:
                if not re.fullmatch(fn_re, c["calls"][-1]) or c["rule"] not in rules:
                    continue
                if target is not None and c.get("target") != target:
                    continue
                if var_re is not None and not re.fullmatch(var_re, c.get("variant") or ""):
                    continue
                matched.append(dict(c, _holds_if=holds_if))
        item = {"id": row["ID"], "limit": row["Limit"], "verdict": row["Verdict"], "line": row["line"],
                "cases": len(matched), "languages": {}}
        if not matched:
            report["findings"].append({"id": row["ID"], "kind": "no-case",
                                       "detail": "the recipe maps this row, but no case matches (a limit "
                                                 "not stated in this tree?)"})
        for col, lang in langs.items():
            if lang is None:
                continue
            state, ids = observed(matched, res[lang], lang)
            item["languages"][col] = {"matrix": st[col], "observed": state,
                                      "agree": len(ids["refused"]), "disagree": len(ids["accepted"]),
                                      "not_expressible": len(ids["other"]),
                                      "disagree_cases": ids["accepted"][:8], "agree_cases": ids["refused"][:8]}
            if st[col] in ("enforced", "not enforced") and state is not None and state != st[col]:
                report["findings"].append({
                    "id": row["ID"], "kind": "matrix-differs", "language": col,
                    "detail": "matrix says %s, the run observes %s (cases against the row %s, cases for it %s)"
                              % (st[col], state, ids["accepted"][:8], ids["refused"][:8])})
        report["rows"].append(item)
    return report


def render(report):
    out = ["# Review of %s against %s" % (report["module"], report["matrix"]), ""]
    out.append("| Row | Limit | Cases | C | Rust | Python |")
    out.append("|---|---|---|---|---|---|")
    for r in report["rows"]:
        cells = []
        for col in ("C", "Rust", "Python"):
            x = r["languages"].get(col)
            cells.append("-" if x is None else "%s / %s (%d for, %d against, %d n/a)"
                         % (x["matrix"], x["observed"] or "no case", x["agree"], x["disagree"],
                            x["not_expressible"]))
        out.append("| %s | %s | %d | %s |" % (r["id"], r["limit"].replace("|", "\\|"), r["cases"], " | ".join(cells)))
    out.append("")
    out.append("Cells: status in the matrix / status the run observes (cases that agree with the row being "
               "enforced: refused, or accepted where the case expects acceptance; cases against it; cases "
               "the language cannot express).")
    out.append("")
    out.append("## Findings (%d)" % len(report["findings"]))
    out.append("")
    out += ["- %s %s%s: %s" % (f["id"], f["kind"], (" (%s)" % f["language"]) if "language" in f else "",
                               f["detail"]) for f in report["findings"]] or ["None."]
    out.append("")
    out.append("## Rows without a case (%d unmapped, %d untestable)" % (len(report["unmapped"]),
                                                                       len(report["untestable"])))
    out.append("")
    out += ["- %s (line %d): unmapped; limit %s" % (u["id"], u["line"], u["limit"]) for u in report["unmapped"]]
    out += ["- %s: untestable, %s" % (u["id"], u["reason"]) for u in report["untestable"]]
    if report["stale_mapping"]:
        out.append("")
        out.append("Recipe MATRIX ids that are not rows of the matrix: " + ", ".join(report["stale_mapping"]))
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--module", required=True)
    ap.add_argument("--out", required=True, help="the directory of misuse_cases.py and misuse_harness.py run")
    ap.add_argument("--matrix", help="the matrix file (default: <root>/docs/conformance/<module>.md)")
    ap.add_argument("--matrix-git", help="read the matrix from this git revision instead")
    ap.add_argument("--root", help="checkout (default: the one this skill is in)")
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = ap.parse_args(argv)
    try:
        root = os.path.realpath(args.root) if args.root else api_surface.repo_root()
        text, origin = load_matrix(root, args.module, args.matrix, args.matrix_git)
        if text is None:
            print("matrix_review: no conformance matrix for %s: %s. Review mode needs it; run mode "
                  "(misuse_harness.py) does not." % (args.module, origin), file=sys.stderr)
            return 3
        rep = review(root, args.module, args.out, text, origin)
    except (ReviewError, misuse_harness.HarnessError, misuse_cases.CaseError, api_surface.SurfaceError) as e:
        print("matrix_review: error: %s" % e, file=sys.stderr)
        return 2
    with open(os.path.join(args.out, "review.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(rep, f, indent=1, sort_keys=True)
    text = json.dumps(rep, indent=1, sort_keys=True) + "\n" if args.format == "json" else render(rep)
    with open(os.path.join(args.out, "review.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write(render(rep))
    sys.stdout.write(text)
    return 1 if rep["findings"] or rep["unmapped"] else 0


if __name__ == "__main__":
    sys.exit(main())
