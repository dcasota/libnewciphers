#!/bin/bash
# Usage: tools/ct/ct_run.sh <workdir> [target ...]   (no targets = all)
# CT_JOBS = parallel Valgrind processes (default 4; a process can need more than 1 GB for the
#           level 5 multivariate sets and SQIsign: use CT_JOBS=2 or 1 on a small machine).
# CT_KEEP = 1 keeps the logs of earlier runs in <workdir>/ctlogs (for running the targets in
#           several batches); by default the directory is emptied first.
# Runs each target under memcheck; logs in <workdir>/ctlogs, then prints a summary.
# A target whose log has no "ERROR SUMMARY" line did not finish (killed, out of memory): the
# summary prints "no summary" for it and this script exits with code 3.
# A target whose ct_check did not exit with 0 did not run to its end either, although its log
# HAS an "ERROR SUMMARY" line, and that line can say "0 errors from 0 contexts": Valgrind prints
# it also when it stops the program at an instruction it does not know (exit code 132, SIGILL;
# seen with Valgrind 3.20 and clang's "vmovq %xmm, %xmm" in the AVX2 field code of FAEST-192),
# when the target reports that its implementation is not available (exit code 2), or when a
# functional check of the target fails. Such a target is NOT clean; the summary marks it and
# this script exits with code 4.
W="${1:?workdir}"; shift
VG_ROOT="${VG_ROOT:-/tmp/vg}"
if [ -x "$VG_ROOT/usr/bin/valgrind" ]; then VG="$VG_ROOT/usr/bin/valgrind"; export VALGRIND_LIB="$VG_ROOT/usr/libexec/valgrind"; else VG=valgrind; fi
cd "$W" || exit 2
[ "${CT_KEEP:-0}" = 1 ] || rm -rf ctlogs
mkdir -p ctlogs
T="$*"; [ -z "$T" ] && T="$(b/ct_check list)"
# Portable job pool (pure bash >= 4.3; no xargs -I, which busybox/toybox xargs lack)
jobs_max="${CT_JOBS:-4}"
for t in $T; do
  ( "$VG" --tool=memcheck --error-limit=no --num-callers=8 ./b/ct_check "$t" > "ctlogs/$t.log" 2>&1
    echo "ct_check exit code: $?" >> "ctlogs/$t.log" ) &
  while [ "$(jobs -rp | wc -l)" -ge "$jobs_max" ]; do wait -n; done
done
wait
python3 "$W/tools/ct/summarize.py"
grep -L "ERROR SUMMARY" ctlogs/*.log > ctlogs/.unfinished 2>/dev/null
if [ -s ctlogs/.unfinished ]; then echo "NOT FINISHED:"; cat ctlogs/.unfinished; exit 3; fi
grep -L "^ct_check exit code: 0$" ctlogs/*.log > ctlogs/.failed 2>/dev/null
if [ -s ctlogs/.failed ]; then
  echo "DID NOT RUN TO THE END (ct_check exit code is not 0; the ERROR SUMMARY of these logs says nothing):"
  while read -r f; do echo "$f: $(grep '^ct_check exit code' "$f")"; done < ctlogs/.failed
  exit 4
fi
exit 0
