# Puts the output of one or more "ct_dudect all <level>" runs side by side as a Markdown table.
#
#   python3 tools/ct/dudect_table.py <label>=<log file> [<label>=<log file> ...]
#
# One row per target: samples, batch (arm64 builds print it), nanoseconds per call (arm64
# builds) or the median in ticks, and max|t| for every log. Below the table: the targets with
# max|t| > 4.5 in at least one log, and the largest max|t| among the others.
#
# The exit status says whether the logs are complete, NOT what the statistics found: 0 if
# every log holds a result line for the same set of targets and no "setup failed", else 2.
# A flagged target does not change the status. The measurement is a statistical test, on a
# shared machine it can be disturbed in both directions, and whether a flag is a finding is
# decided by the analysis described in docs/CT_EVIDENCE.md, section 5, not by a threshold in
# a script.
import re
import sys

LINE = re.compile(
    r"^(?P<name>\S+)\s+n=(?P<n>\d+)\s+(?:batch=(?P<batch>\d+)\s+)?median=(?P<median>\d+)\s+"
    r"(?:ns/op=(?P<nsop>[0-9.]+)\s+)?max\|t\|=\s*(?P<t>[0-9.]+)\s+(?P<verdict>.*)$")

runs = []
ok = True
for arg in sys.argv[1:]:
    label, sep, path = arg.partition("=")
    if not sep:
        sys.exit("usage: dudect_table.py <label>=<log file> ...")
    res, order, header = {}, [], ""
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.rstrip()
        if line.startswith("# time source:"):
            header = line[2:]
        if "setup failed" in line:
            print("%s: %s" % (label, line))
            ok = False
        m = LINE.match(line)
        if m:
            res[m.group("name")] = m
            order.append(m.group("name"))
    runs.append((label, res, order, header))
if not runs:
    sys.exit("usage: dudect_table.py <label>=<log file> ...")

names = runs[0][2]
for label, res, order, header in runs:
    if header:
        print("%s: %s" % (label, header))
    if set(order) != set(names) or not order:
        print("%s: %d targets, the first log has %d" % (label, len(order), len(names)))
        ok = False
print()
print("| Target | " + " | ".join("%s: n, batch, ns/call or median ticks, max\\|t\\|" % r[0] for r in runs) + " |")
print("|---|" + "---|" * len(runs))
flagged, rest = {}, {r[0]: (0.0, "") for r in runs}
for name in names:
    cells = []
    for label, res, order, header in runs:
        m = res.get(name)
        if not m:
            cells.append("-")
            continue
        t = float(m.group("t"))
        size = (m.group("nsop") + " ns") if m.group("nsop") else (m.group("median") + " ticks")
        cells.append("%s, %s, %s, %s%.2f%s" % (m.group("n"), m.group("batch") or "1", size,
                                               "**" if t > 4.5 else "", t, "**" if t > 4.5 else ""))
        if t > 4.5:
            flagged.setdefault(name, []).append("%s %.2f" % (label, t))
        elif t > rest[label][0]:
            rest[label] = (t, name)
    print("| `%s` | %s |" % (name, " | ".join(cells)))
print()
print("%d targets." % len(names))
for name in names:
    if name in flagged:
        print("flagged (max|t| > 4.5): `%s`: %s" % (name, "; ".join(flagged[name])))
for label, (t, name) in rest.items():
    print("%s: largest max|t| among the targets not flagged in it: %.2f (`%s`)" % (label, t, name))
sys.exit(0 if ok else 2)
