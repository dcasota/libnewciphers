#!/usr/bin/env python3
"""Checks the result of `cargo-checkct run` against the expected results.

    python3 -I src_rust/ct_binsec/binsec_results.py --log LOG --expected FILE --driver NAME \
        --binary ELF [--target T]

LOG is the standard output of cargo-checkct (its "Summary:" table), FILE the list of
expected results (src_rust/ct_binsec/expected.txt, format described there), NAME the driver
whose results LOG holds (the section "[NAME]" of FILE applies; the workflow analyses one
driver per job), ELF the analysed driver binary (with debug information), T its target
triple (for target-specific lines of FILE: "<entry>@<arch>").

Every entry point must have its expected status; an entry point not in FILE must be SECURE.
For an expected INSECURE entry point the first finding must lie in the expected function:
the address that BINSEC reports is looked up with addr2line (-f -i: the function and the
functions inlined at that address) and one of them must contain the expected name. An
entry point expected "unknown" (target-specific lines only) may also be SECURE. A line may
allow two statuses ("insecure|error"); "error" is what cargo-checkct reports for an
analysis that the memory limit of the workflow ended.

For every finding and for every path BINSEC cut (an instruction it does not interpret) the
script prints the functions at the address and the machine code around it (objdump), and
for an entry point that ran out of time it says so.

Prints one line per entry point, appends a table to $GITHUB_STEP_SUMMARY if that is set,
and exits with 1 if a result is not the expected one (or if the log has no result at all).
Uses only the standard library and addr2line and objdump of binutils.
"""

import argparse
import os
import re
import subprocess
import sys

STATUSES = ("secure", "insecure", "unknown", "error")
ROW = re.compile(r"^  (\S+)\s+(\S+)\s+(\S+)\s+(" + "|".join(STATUSES) + r")\s*$")
DETAIL = re.compile(r"^      (.*\S)\s*$")
ADDR = re.compile(r"0x[0-9a-fA-F]+")
BLOCK = re.compile(r"^Driver (\S+), target (\S+), entrypoint (\S+):$")
CUT = re.compile(r"Cut path \d+ \((.*)\) @ (0x[0-9a-fA-F]+)")


def read_expected(path, driver):
    """The lines of the section "[driver]" of the file."""
    exp = {}
    section = None
    sections = set()
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
                if section in sections:
                    sys.exit(f"{path}:{n}: section [{section}] appears twice")
                sections.add(section)
                continue
            if section is None:
                sys.exit(f"{path}:{n}: expected a section '[<driver>]' before the first entry")
            if section != driver:
                continue
            parts = line.split()
            want = tuple(parts[1].split("|")) if len(parts) >= 2 else ()
            if len(parts) < 3 or not want or any(w not in STATUSES for w in want):
                sys.exit(f"{path}:{n}: expected '<entry> <status>[|<status>] <function|-> [reason]'")
            if parts[0] in exp:
                sys.exit(f"{path}:{n}: {parts[0]} is listed twice in [{section}]")
            exp[parts[0]] = (want, parts[2])
    if driver not in sections:
        sys.exit(f"{path}: no section [{driver}]")
    return exp


def read_log(path):
    """The rows of the summary: (driver, target, entry point, status, details)."""
    rows = []
    in_summary = False
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("Summary:"):
                in_summary = True
                rows = []
                continue
            if not in_summary:
                continue
            m = ROW.match(line)
            if m:
                if m.group(1) == "driver" and m.group(4) == "status":
                    continue
                rows.append([m.group(1), m.group(2), m.group(3), m.group(4), []])
                continue
            m = DETAIL.match(line)
            if m and rows:
                rows[-1][4].append(m.group(1))
    return rows


def read_blocks(path):
    """Per entry point (last path segment, target): the cut paths and whether time ran out."""
    blocks = {}
    key = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            m = BLOCK.match(line)
            if m:
                key = (m.group(3).rsplit("::", 1)[-1], m.group(2))
                blocks[key] = {"cuts": [], "timeout": False}
                continue
            if key is None:
                continue
            m = CUT.search(line)
            if m:
                blocks[key]["cuts"].append((m.group(1), m.group(2)))
            if "timeout has left" in line:
                blocks[key]["timeout"] = True
    return blocks


def disasm(binary, addr, before=40, after=8):
    """The instructions from about `before` bytes before addr to `after` bytes after it."""
    a = int(addr, 16)
    try:
        out = subprocess.run(
            ["objdump", "-d", "-C", "--no-show-raw-insn",
             f"--start-address={max(a - before, 0):#x}", f"--stop-address={a + after:#x}", binary],
            check=True, capture_output=True, text=True,
        ).stdout.splitlines()
    except (OSError, subprocess.CalledProcessError) as e:
        return [f"(objdump failed: {e})"]
    lines = [l for l in out if re.match(r"^\s+[0-9a-f]+:", l)]
    return [("=> " if l.strip().startswith(f"{a:x}:") else "   ") + l.strip() for l in lines]


def frames(binary, addr):
    """Function names at addr, innermost first, with file:line."""
    try:
        out = subprocess.run(
            ["addr2line", "-f", "-i", "-C", "-e", binary, addr],
            check=True, capture_output=True, text=True,
        ).stdout.splitlines()
    except (OSError, subprocess.CalledProcessError) as e:
        return [f"(addr2line failed: {e})"]
    # pairs of lines: function, file:line
    return [f"{out[i]} at {out[i + 1] if i + 1 < len(out) else '?'}" for i in range(0, len(out), 2)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--expected", required=True)
    ap.add_argument("--driver", required=True)
    ap.add_argument("--binary", required=True)
    ap.add_argument("--target", default="")
    a = ap.parse_args()

    expected = read_expected(a.expected, a.driver)
    rows = read_log(a.log)
    blocks = read_blocks(a.log)
    if not rows:
        print(f"no results in {a.log} (did cargo-checkct build the drivers and run BINSEC?)")
        return 1

    bad = 0
    seen = set()
    table = ["| entry point | target | status | expected | first finding |", "|---|---|---|---|---|"]
    for driver, target, entry, status, details in rows:
        if driver != a.driver:
            print(f"FAIL {driver} {target} {entry}: result of another driver than {a.driver}")
            bad += 1
            continue
        name = entry.rsplit("::", 1)[-1]
        seen.add(name)
        arch = target.split("-", 1)[0]
        want, func = expected.get(f"{name}@{arch}", expected.get(name, (("secure",), "-")))
        finding = ""
        code = []
        ok = status in want or ("unknown" in want and status == "secure")
        if status == "insecure":
            m = ADDR.search(" ".join(details))
            if m:
                fr = frames(a.binary, m.group(0))
                finding = f"{' '.join(details)}: " + " <- ".join(fr)
                code = disasm(a.binary, m.group(0))
                if "insecure" in want and func != "-":
                    ok = ok and any(func in f.split(" at ", 1)[0] for f in fr)
            else:
                finding = "(no address in the report) " + " ".join(details)
                ok = False
        elif details:
            finding = " ".join(details)
        blk = blocks.get((name, target), {"cuts": [], "timeout": False})
        for reason, addr in blk["cuts"]:
            finding += (" / " if finding else "") + f"path cut at {addr} ({reason}): " + " <- ".join(frames(a.binary, addr))
            code += disasm(a.binary, addr, before=8, after=4)
        if blk["timeout"] and status == "unknown":
            finding += (" / " if finding else "") + "time limit reached with paths left"
        if status == "error":
            finding += (" / " if finding else "") + "analysis ended early (memory limit or tool error; see the log)"
        verdict = "ok  " if ok else "FAIL"
        if not ok:
            bad += 1
        wants = "|".join(want)
        print(f"{verdict} {driver} {target} {name}: {status} (expected {wants}"
              + (f", first finding in {func}" if "insecure" in want else "") + ")")
        if finding:
            print(f"       {finding}")
        for c in code:
            print(f"         {c}")
        table.append(f"| `{name}` | {target} | {status} | {wants}"
                     + (f" in `{func}`" if "insecure" in want else "")
                     + f" | {finding.replace('|', '/')} |")

    for name in sorted(k for k in expected if "@" not in k):
        if name not in seen:
            print(f"FAIL {name}: listed in {a.expected} but not in the results")
            bad += 1

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"### BINSEC results of {a.driver} against {a.expected} ({a.target or 'target'})\n\n")
            f.write("\n".join(table) + "\n\n")
            f.write(("All results as expected.\n" if bad == 0 else f"{bad} unexpected result(s).\n") + "\n")
    print(f"{len(rows)} entry points, {bad} unexpected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
