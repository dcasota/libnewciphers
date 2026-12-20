#!/usr/bin/env bash
# Machine code of the places where memcheck reported a finding, for the analysis of a finding.
#
#   bash tools/ct/ct_disasm.sh <workdir>        (after ct_run.sh and ct_results.py)
#
# Reads <workdir>/ctlogs/FINDINGS (written by ct_results.py: the targets with findings that
# are not a documented residual) and writes into <workdir>/ctlogs/disasm/
#   sites.txt     one line per reported place: function, address, source file:line, kind,
#                 and the targets that reported it
#   <function>.txt  objdump of that function of b/ct_check, with source line numbers
#
# A finding is a statement about machine code, so it has to be read in the machine code:
# the same source line can be a jump on a secret with one compiler and straight-line code
# with another (docs/CT_EVIDENCE.md, section 1). The address in sites.txt is the instruction
# memcheck stopped at: for "Conditional jump or move" the conditional branch, for "Use of
# uninitialised value" the load or store whose address depends on marked data.
# At most MAX_FUNCS functions are disassembled (default 60).
set -euo pipefail

W="${1:?usage: ct_disasm.sh <workdir>}"
cd "$W"
[ -f ctlogs/FINDINGS ] || { echo "ct_disasm.sh: ctlogs/FINDINGS is missing: run tools/ct/ct_results.py first" >&2; exit 1; }
if [ ! -s ctlogs/FINDINGS ]; then echo "no findings: nothing to disassemble"; exit 0; fi
command -v objdump >/dev/null 2>&1 || { echo "ct_disasm.sh: objdump not found" >&2; exit 1; }

out=ctlogs/disasm
rm -rf "$out" && mkdir -p "$out"
: > "$out/sites.raw"
while IFS= read -r t; do
  [ -f "ctlogs/$t.log" ] || continue
  # The first frame of every context: the "at" line that follows the line naming the kind.
  awk -v t="$t" '
    /Conditional jump or move depends on uninitialised value/ { kind = "BRANCH"; next }
    /Use of uninitialised value of size/                      { kind = "ADDR"; next }
    /Syscall param .* uninitialised/                           { kind = "SYSCALL"; next }
    kind != "" && / at 0x[0-9A-Fa-f]+: / {
      addr = $0; sub(/^.* at /, "", addr); sub(/:.*$/, "", addr)
      fn = $0; sub(/^.* at 0x[0-9A-Fa-f]+: /, "", fn); loc = fn
      sub(/ \(.*$/, "", fn); sub(/^[^(]*\(/, "", loc); sub(/\)$/, "", loc); gsub(/ /, "_", loc)
      print fn, addr, loc, kind, t
      kind = ""
    }' "ctlogs/$t.log" >> "$out/sites.raw"
done < ctlogs/FINDINGS

# One line per place, with the list of targets.
sort -u "$out/sites.raw" | awk '
  { key = $1 " " $2 " " $3 " " $4; if (key in seen) seen[key] = seen[key] "," $5; else { seen[key] = $5; order[++n] = key } }
  END { for (i = 1; i <= n; i++) print order[i], seen[order[i]] }' > "$out/sites.txt"
rm -f "$out/sites.raw"
echo "$(wc -l < "$out/sites.txt") reported places in $(cut -d' ' -f1 "$out/sites.txt" | sort -u | wc -l) functions:"
cat "$out/sites.txt"

cut -d' ' -f1 "$out/sites.txt" | sort -u | head -n "${MAX_FUNCS:-60}" | while IFS= read -r fn; do
  # File name from the symbol: letters, digits, dot, underscore only.
  safe="$(printf '%s' "$fn" | tr -c 'A-Za-z0-9._' '_')"
  objdump -d -l --no-show-raw-insn --disassemble="$fn" b/ct_check > "$out/$safe.txt" 2>&1 || true
done
echo "disassembly in $W/$out"
