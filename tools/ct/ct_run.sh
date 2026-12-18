#!/bin/bash
# Usage: tools/ct/ct_run.sh <workdir> [target ...]   (no targets = all)
# CT_JOBS = parallel Valgrind processes (default 4; each can need >1 GB for UOV/SQIsign).
# Runs each target under memcheck; logs in <workdir>/ctlogs, then prints a summary.
W="${1:?workdir}"; shift
VG_ROOT="${VG_ROOT:-/tmp/vg}"
if [ -x "$VG_ROOT/usr/bin/valgrind" ]; then VG="$VG_ROOT/usr/bin/valgrind"; export VALGRIND_LIB="$VG_ROOT/usr/libexec/valgrind"; else VG=valgrind; fi
cd "$W" && rm -rf ctlogs && mkdir ctlogs
T="$*"; [ -z "$T" ] && T="$(b/ct_check list)"
# Portable job pool (pure bash >= 4.3; no xargs -I, which busybox/toybox xargs lack)
jobs_max="${CT_JOBS:-4}"
for t in $T; do
  "$VG" --tool=memcheck --error-limit=no --num-callers=8 ./b/ct_check "$t" > "ctlogs/$t.log" 2>&1 &
  while [ "$(jobs -rp | wc -l)" -ge "$jobs_max" ]; do wait -n; done
done
wait
python3 "$W/tools/ct/summarize.py"
