# One line per ct_check target from the memcheck logs of tools/ct/ct_run.sh, as a Markdown
# table, and a verdict for a run in NORMAL mode (NC_CT_MODE=normal).
#
#   cd <workdir> && python3 tools/ct/ct_results.py [--report-only]
#
# Reads the fixed directory ./ctlogs, like summarize.py: no externally supplied path is opened.
#
# Exit status 0 if every target
#   - has an "ERROR SUMMARY" line (memcheck finished),
#   - ended with "ct_check exit code: 0" (the operations gave the right results),
#   - shows no instruction that Valgrind could not execute, and
#   - has 0 contexts, or is listed in KNOWN below.
# Otherwise 1. With --report-only the table is printed and the status is always 0 (use it for
# the strict mode, where findings are expected on most targets).
#
# Unlike the dudect measurement this is not a statistical test: memcheck either reports a
# branch or an address that depends on secret data or it does not, on every run.
import os
import re
import sys

# Targets with findings that are known and documented (docs/CT_EVIDENCE.md, "Residual
# leakage"): SQIsign's big-integer layers are not constant-time.
KNOWN = {"sqisign_lvl1"}

report_only = sys.argv[1:] == ["--report-only"]
if sys.argv[1:] and not report_only:
    sys.exit("usage: ct_results.py [--report-only]")

d = os.path.join(os.getcwd(), "ctlogs")
rows = []
bad = []
for f in sorted(os.listdir(d)):
    if not f.endswith(".log"):
        continue
    name = f[:-4]
    txt = open(os.path.join(d, f), encoding="utf-8", errors="replace").read()
    m = re.search(r"ERROR SUMMARY: (\d+) errors from (\d+) contexts", txt)
    e = re.search(r"^ct_check exit code: (\d+)$", txt, re.M)
    unhandled = re.search(r"unhandled instruction|Unrecognised instruction|Illegal opcode|Illegal instruction", txt)
    contexts = int(m.group(2)) if m else None
    code = int(e.group(1)) if e else None
    notes = []
    if m is None:
        notes.append("memcheck did not finish")
    if code is None:
        notes.append("no exit code recorded")
    elif code != 0:
        notes.append("ct_check failed")
    if unhandled:
        notes.append("instruction not supported by Valgrind")
    if contexts and name in KNOWN:
        notes.append("known residual")
    elif contexts:
        notes.append("FINDING")
    if any(n != "known residual" for n in notes):
        bad.append(name)
    rows.append((name, "-" if contexts is None else str(contexts), "-" if code is None else str(code), ", ".join(notes)))

print("| Target | Contexts | Exit code | Note |")
print("|---|---|---|---|")
for r in rows:
    print("| `%s` | %s | %s | %s |" % r)
clean = sum(1 for r in rows if r[1] == "0" and r[2] == "0" and not r[3])
print()
print("%d targets; %d with 0 contexts and exit code 0; %d known residual; %d not acceptable%s" % (
    len(rows), clean, sum(1 for r in rows if r[3] == "known residual"), len(bad),
    (": " + ", ".join(bad)) if bad else ""))
if not rows:
    sys.exit("no logs in ./ctlogs")
# For ct_disasm.sh: the targets whose findings are not a documented residual, one per line.
with open(os.path.join(d, "FINDINGS"), "w", encoding="ascii", newline="\n") as out:
    for r in rows:
        if "FINDING" in r[3]:
            out.write(r[0] + "\n")
sys.exit(0 if report_only or not bad else 1)
