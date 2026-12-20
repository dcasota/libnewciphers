# Machine code of the places where memcheck reported a finding, for the analysis of a finding.
#
#   cd <workdir> && python3 tools/ct/ct_disasm.py      (after ct_run.sh and ct_results.py)
#
# Reads the fixed files ./ctlogs/FINDINGS (written by ct_results.py: the targets with findings
# that are not a documented residual), ./ctlogs/<target>.log and ./b/ct_check, and writes into
# ./ctlogs/disasm/
#   sites.txt        one line per reported place: function, address as reported, address in
#                    the file, source file:line, kind, and the targets that reported it
#   sites_code.txt   for every place, the instructions around it (objdump, with source lines)
#   <function>.txt   the whole function, where the reported name is a symbol of the program
#                    (a function that was inlined has no symbol; use sites_code.txt for it)
#
# A finding is a statement about machine code and has to be read there: the same source line
# can be a jump on a secret with one compiler and straight-line code with another
# (docs/CT_EVIDENCE.md, sections 1 and 1a). The address is the instruction memcheck stopped
# at: for "Conditional jump or move" the conditional branch, for "Use of uninitialised value"
# the load or store whose address depends on marked data.
#
# memcheck prints addresses of the running program; ct_check is position independent and is
# loaded at an offset. The offset is derived from the reported places themselves: it is the
# page-aligned value that puts every reported address inside the function it was reported
# for. No path is taken from the command line. Needs nm and objdump (binutils).
import os
import re
import subprocess
import sys

BEFORE, AFTER = 0x90, 0x30       # bytes of code shown before and after a reported address
MAX_FUNCS = 60

d = os.path.join(os.getcwd(), "ctlogs")
exe = os.path.join(os.getcwd(), "b", "ct_check")
if not os.path.isfile(os.path.join(d, "FINDINGS")):
    sys.exit("ct_disasm.py: ctlogs/FINDINGS is missing: run tools/ct/ct_results.py first")
targets = [t for t in open(os.path.join(d, "FINDINGS"), encoding="ascii").read().split() if t]
if not targets:
    print("no findings: nothing to disassemble")
    sys.exit(0)

KINDS = (("Conditional jump or move depends on uninitialised value", "BRANCH"),
         ("Use of uninitialised value of size", "ADDR"),
         ("Syscall param", "SYSCALL"))
AT = re.compile(r" at 0x([0-9A-Fa-f]+): (\S+) \((.*)\)\s*$")
sites = {}                       # (fn, addr, loc, kind) -> [targets]
for t in targets:
    path = os.path.join(d, t + ".log")
    if not os.path.isfile(path):
        continue
    kind = None
    for line in open(path, encoding="utf-8", errors="replace"):
        for text, k in KINDS:
            if text in line:
                kind = k
        m = AT.search(line)
        if kind and m:
            key = (m.group(2), int(m.group(1), 16), m.group(3).replace(" ", "_"), kind)
            if t not in sites.setdefault(key, []):
                sites[key].append(t)
            kind = None
if not sites:
    print("no reported place found in the logs of: " + " ".join(targets))
    sys.exit(0)

def run(args):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False).stdout.decode("utf-8", "replace")

# symbols: name -> [(address, size)]
syms = {}
for line in run(["nm", "-S", "--defined-only", exe]).splitlines():
    p = line.split()
    if len(p) == 4 and p[2] in "tTwW":
        syms.setdefault(p[3], []).append((int(p[0], 16), int(p[1], 16)))

# The load offset: page-aligned, and consistent with every place whose function is a symbol.
PAGE = 0x1000
common = None
for (fn, addr, loc, kind) in sites:
    cand = set()
    for sa, size in syms.get(fn, []):
        lo, hi = addr - (sa + size) + 1, addr - sa
        b = (hi // PAGE) * PAGE
        while b >= lo and b >= 0:
            cand.add(b)
            b -= PAGE
    if cand:
        common = cand if common is None else (common & cand)
bias = min(common) if common else None

out = os.path.join(d, "disasm")
os.makedirs(out, exist_ok=True)
for f in os.listdir(out):
    os.remove(os.path.join(out, f))
with open(os.path.join(out, "sites.txt"), "w", encoding="utf-8", newline="\n") as s, \
     open(os.path.join(out, "sites_code.txt"), "w", encoding="utf-8", newline="\n") as c:
    if bias is None:
        c.write("the load offset could not be derived (no reported function is a symbol); no code windows\n")
    elif len(common) > 1:
        c.write("several load offsets fit (%s); using the smallest\n" % ", ".join(hex(b) for b in sorted(common)))
    for (fn, addr, loc, kind), ts in sorted(sites.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        fa = None if bias is None else addr - bias
        line = "%s 0x%X %s %s %s %s" % (fn, addr, "-" if fa is None else "0x%x" % fa, loc, kind, ",".join(ts))
        s.write(line + "\n")
        print(line)
        if fa is not None:
            c.write("\n===== %s\n" % line)
            c.write(run(["objdump", "-d", "-l", "--no-show-raw-insn",
                         "--start-address=0x%x" % max(0, fa - BEFORE), "--stop-address=0x%x" % (fa + AFTER), exe]))
for fn in sorted({k[0] for k in sites if k[0] in syms})[:MAX_FUNCS]:
    safe = re.sub(r"[^A-Za-z0-9._]", "_", fn)
    with open(os.path.join(out, safe + ".txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(run(["objdump", "-d", "-l", "--no-show-raw-insn", "--disassemble=" + fn, exe]))
print("%d reported places; load offset %s; disassembly in ctlogs/disasm" % (len(sites), "unknown" if bias is None else hex(bias)))
