#!/usr/bin/env python3
"""Collects the reports of UndefinedBehaviorSanitizer from a ctest log and compares them with
the list of known findings.

    python3 tools/ci/ubsan-report.py --log <build>/Testing/Temporary/LastTest.log \\
            --source-dir <checkout> --known tools/ci/ubsan-known.txt

The tests are built with a recovering UBSan: a report is printed and the test goes on, so one
run shows every finding of the whole suite. This script reads the lines

    <file>:<line>:<column>: runtime error: <message>

groups them by file and kind of message (addresses are replaced by ADDR), and prints a table,
also into the file named by GITHUB_STEP_SUMMARY, if that is set.

A finding is *known* when a line of the known-findings file names its file and a part of its
message. Known findings are shown in every run and do not fail it. Exit status:

    0   no finding, or known findings only
    1   at least one finding that is not known: new undefined behaviour

A line of the known-findings file that no finding matched is listed as stale: if the run was
the complete suite, the defect is gone and the line has to be deleted. With ``--selection``
(the log is from a part of the suite) such lines are not listed.

Known-findings file: one finding per line, ``<path relative to the checkout><TAB><part of the
message>``; empty lines and lines starting with ``#`` are ignored. Standard library only.
"""

import argparse
import os
import re
import sys

REPORT = re.compile(r"^(?P<file>[^\s:][^:]*):(?P<line>\d+):(?P<col>\d+): runtime error: (?P<msg>.*)$")


def load_known(path):
    known = []
    with open(path, encoding="utf-8") as fh:
        for no, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
                sys.exit("ubsan-report.py: %s:%d: expected '<path><TAB><part of the message>'" % (path, no))
            known.append((parts[0].strip(), parts[1].strip()))
    return known


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--log", required=True, help="LastTest.log of ctest")
    ap.add_argument("--source-dir", required=True, help="the checkout the tests were built from")
    ap.add_argument("--known", required=True, help="file with the known findings")
    ap.add_argument("--selection", action="store_true",
                    help="the log is from a part of the suite: do not list unmatched known findings")
    a = ap.parse_args(argv)

    src = os.path.realpath(a.source_dir)
    known = load_known(a.known)
    if not os.path.isfile(a.log):
        sys.exit("ubsan-report.py: %s does not exist: the tests did not run" % a.log)

    findings = {}       # (file, kind) -> [count, set of lines]
    with open(a.log, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            m = REPORT.match(raw.rstrip("\r\n"))
            if not m:
                continue
            path = m.group("file")
            real = os.path.realpath(path)
            if real == src or real.startswith(src + os.sep):
                path = os.path.relpath(real, src).replace(os.sep, "/")
            kind = re.sub(r"0x[0-9a-fA-F]+", "ADDR", m.group("msg"))
            entry = findings.setdefault((path, kind), [0, set()])
            entry[0] += 1
            entry[1].add(int(m.group("line")))

    used = set()
    rows, new = [], 0
    for (path, kind), (count, lines) in sorted(findings.items()):
        hit = next((k for k in known if k[0] == path and k[1] in kind), None)
        if hit:
            used.add(hit)
            status = "known"
        else:
            new += 1
            status = "**NEW**"
        where = ", ".join(str(n) for n in sorted(lines)[:12]) + (", ..." if len(lines) > 12 else "")
        rows.append("| %s | `%s` | %s | %s | %d |" % (status, path, where, kind.replace("|", "/"), count))
    stale = [] if a.selection else [k for k in known if k not in used]

    out = ["### Reports of UndefinedBehaviorSanitizer", ""]
    if not findings:
        out.append("No report of undefined behaviour in the test log.")
    else:
        out += ["%d different findings (file and kind of report), %d of them not known."
                % (len(findings), new), "",
                "| Status | File | Lines | Report | Reports in the log |", "|---|---|---|---|---|"] + rows
    if stale:
        out += ["", "Lines of `%s` that matched nothing in this run (delete them if the defect "
                "is fixed):" % a.known.replace(os.sep, "/"), ""]
        out += ["- `%s`: %s" % k for k in stale]
    out.append("")
    text = "\n".join(out) + "\n"
    sys.stdout.write(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    if new:
        print("::error::UndefinedBehaviorSanitizer reported %d findings that are not in %s"
              % (new, a.known))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
