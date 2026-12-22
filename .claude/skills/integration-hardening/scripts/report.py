#!/usr/bin/env python3
"""Summaries of a run of integration-hardening.yml from its downloaded artifacts.

    python -I report.py RESULTS_DIR                  the matrix table (Markdown)
    python -I report.py --headers RESULTS_DIR        interface diff between the versions
    python -I report.py --surface-files RESULTS_DIR  the surface probe files, one per line

RESULTS_DIR holds one directory per artifact (test-<version>-<cc>, sanitize-<version>-<mode>),
each with the result.json that scripts/ossl_matrix.sh wrote. The versions are ordered as
release numbers. A cell without result.json is reported as "no result" (the job did not get
as far as building).
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def cells(root, kind):
    out = []
    for d in sorted(os.listdir(root)):
        m = re.fullmatch(r"%s-([0-9.]+)-(\w+)" % kind, d)
        if not m:
            continue
        p = os.path.join(root, d, "result.json")
        res = None
        if os.path.exists(p):
            with open(p, encoding="utf-8") as fh:
                res = json.load(fh)
        out.append((m.group(1), m.group(2), os.path.join(root, d), res))
    return sorted(out, key=lambda c: (vkey(c[0]), c[1]))


def cell_text(res, test):
    if res is None:
        return "no result"
    if res.get("build") != "pass":
        return "build: " + res.get("build", "?")
    for t in res["tests"]:
        if t["name"] == test:
            s = t["summary"]
            m = re.search(r"(\d+) checks, (\d+) failed, (\d+) skipped", s)
            txt = t["status"]
            if m:
                txt += ", %s checks" % m.group(1)
                if m.group(2) != "0":
                    txt += ", %s failed" % m.group(2)
                if m.group(3) != "0":
                    txt += ", %s skipped parts" % m.group(3)
            r = re.search(r"(\d+) sanitizer reports", s)
            if r:
                txt += ", %s sanitizer reports" % r.group(1)
            if t["status"] != "pass" and t["first_failure"]:
                txt += "; first: `%s`" % t["first_failure"][:160].replace("|", "/")
            return txt
    return "not run"


def table(root):
    lines = ["### OpenSSL provider: version matrix", ""]
    tc = cells(root, "test")
    tests = []
    for _, _, _, res in tc:
        for t in (res or {}).get("tests", []):
            if t["name"] not in tests:
                tests.append(t["name"])
    lines.append("| OpenSSL | compiler | build | " + " | ".join("`%s`" % t for t in tests) + " | surface probe | seconds |")
    lines.append("|---|---|---|" + "---|" * len(tests) + "---|---|")
    for v, cc, _, res in tc:
        r = res or {}
        lines.append("| %s | %s | %s | %s | %s | %s |" % (
            r.get("openssl", v), cc, r.get("build", "no result"),
            " | ".join(cell_text(res, t) for t in tests), r.get("surface", "-"), r.get("seconds", "-")))
    lines += ["", "### OpenSSL provider: sanitizers (clang, OpenSSL built with the same sanitizer)", ""]
    lines.append("| OpenSSL | mode | build | `evp-quick` | `tls` | suppressions | seconds |")
    lines.append("|---|---|---|---|---|---|---|")
    for v, mode, _, res in cells(root, "sanitize"):
        r = res or {}
        lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (
            r.get("openssl", v), mode, r.get("build", "no result"), cell_text(res, "evp-quick"),
            cell_text(res, "tls"), r.get("suppressed", "-") if mode == "tsan" else "-", r.get("seconds", "-")))
    skipped = {}
    for v, cc, d, res in tc:
        p = os.path.join(d, "log", "skipped.txt")
        if cc == "gcc" and os.path.exists(p):
            with open(p, encoding="utf-8", errors="replace") as fh:
                skipped[v] = [x.strip() for x in fh if x.strip()]
    if skipped:
        lines += ["", "<details><summary>Parts the tests skipped, per version (gcc)</summary>", ""]
        for v in sorted(skipped, key=vkey):
            lines.append("- %s: %d distinct: %s" % (v, len(skipped[v]), " / ".join(skipped[v])[:1500]))
        lines += ["", "</details>"]
    return "\n".join(lines)


def gcc_dirs(root):
    return [(v, d) for v, cc, d, _ in cells(root, "test") if cc == "gcc"]


def main():
    args = sys.argv[1:]
    if len(args) == 1:
        print(table(args[0]))
        return 0
    if len(args) == 2 and args[0] == "--surface-files":
        for v, d in gcc_dirs(args[1]):
            p = os.path.join(d, "surface.tsv")
            if os.path.exists(p) and os.path.getsize(p) > 0:
                print(p)
        return 0
    if len(args) == 2 and args[0] == "--headers":
        pairs = ["%s=%s" % (v, os.path.join(d, "include")) for v, d in gcc_dirs(args[1])
                 if os.path.exists(os.path.join(d, "include", "openssl", "core_names.h"))]
        if len(pairs) < 2:
            print("fewer than two versions with headers; no interface diff")
            return 0
        return subprocess.call([sys.executable, "-I", os.path.join(HERE, "surface_diff.py"), "--headers"] + pairs)
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
