#!/usr/bin/env bash
# Runs the complete Python test suite of src_python, one process per test file, several files
# at a time, and adds up the results.
#
#   NEWCIPHERS_BACKEND=pure bash tools/ci/py-suite.sh <log dir> [<python command>]
#
# It runs what "python -m unittest discover -s tests" runs, file by file
# ("discover -s tests -p <file>"), because the suite of the pure backend takes several times
# longer in one process than a pull request should wait. The backend is chosen by the
# environment (NEWCIPHERS_BACKEND, NEWCIPHERS_NATIVE_LIB), as in the README.
#
# Environment:
#   NC_PY_JOBS       files run at the same time (default: number of processors)
#   NC_PY_NO_SKIP    names of test files, separated by blanks, that must not skip any test
#                    (the native-backend files skip themselves when the library cannot be
#                    loaded; there a skip is not a pass)
#   NC_PY_LEAVE_OUT  names of test files, separated by blanks, that are not run; the table
#                    lists them as left out (the native-backend files in a run without the
#                    shared library, where they would only skip themselves)
#
# A file fails when unittest returns a non-zero exit status, when it ran no test, or when it
# is listed in NC_PY_NO_SKIP and skipped one. Every file writes <log dir>/<file>.log. The table
# of results also goes into the file named by GITHUB_STEP_SUMMARY, if that is set.
set -euo pipefail

logdir="${1:?usage: py-suite.sh <log dir> [<python command>]}"
py="${2:-python}"
here="$(cd "$(dirname "$0")" && pwd)"
jobs="${NC_PY_JOBS:-$(nproc 2>/dev/null || echo 2)}"
no_skip=" ${NC_PY_NO_SKIP:-} "
leave_out=" ${NC_PY_LEAVE_OUT:-} "

mkdir -p "$logdir"
logdir="$(cd "$logdir" && pwd)"
cd "$here/../../src_python"

files=(); left=()
for f in tests/test_*.py; do
  f="$(basename "$f")"
  if [ "${leave_out#* "$f" }" != "$leave_out" ]; then left+=("$f"); else files+=("$f"); fi
done
if [ "${#files[@]}" -eq 0 ]; then
  echo "py-suite.sh: no test files in src_python/tests" >&2; exit 1
fi

run_one() {
  local f="$1" rc=0
  "$py" -m unittest discover -s tests -p "$f" > "$logdir/$f.log" 2>&1 || rc=$?
  echo "$rc" > "$logdir/$f.rc"
}
export -f run_one
export py logdir

start=$(date +%s)
# The "$1" belongs to the inner shell that xargs starts, not to this one.
# shellcheck disable=SC2016
printf '%s\0' "${files[@]}" | xargs -0 -n 1 -P "$jobs" bash -c 'run_one "$1"' _
elapsed=$(( $(date +%s) - start ))

total=0; skipped=0; failed=0
rows=()
for f in "${files[@]}"; do
  log="$logdir/$f.log"
  rc="$(cat "$logdir/$f.rc" 2>/dev/null || echo "?")"
  ran="$(sed -n 's/^Ran \([0-9][0-9]*\) tests\{0,1\} in \([0-9.]*\)s$/\1/p' "$log" | tail -n 1)"
  secs="$(sed -n 's/^Ran \([0-9][0-9]*\) tests\{0,1\} in \([0-9.]*\)s$/\2/p' "$log" | tail -n 1)"
  skip="$(sed -n 's/^OK (.*skipped=\([0-9][0-9]*\).*)$/\1/p' "$log" | tail -n 1)"
  ran="${ran:-0}"; skip="${skip:-0}"; secs="${secs:-?}"
  verdict="passed"
  if [ "$rc" != 0 ]; then
    verdict="FAILED (exit status $rc)"
  elif [ "$ran" -eq 0 ]; then
    verdict="FAILED (no test ran)"
  elif [ "$skip" -gt 0 ] && [ "${no_skip#* "$f" }" != "$no_skip" ]; then
    verdict="FAILED (skipped $skip tests, none may be skipped)"
  fi
  if [ "$verdict" != passed ]; then
    failed=$((failed + 1))
    echo "::group::$f: $verdict"
    tail -n 200 "$log"
    echo "::endgroup::"
  fi
  total=$((total + ran)); skipped=$((skipped + skip))
  rows+=("| \`$f\` | $ran | $skip | $secs | $verdict |")
done

{
  echo "### Python suite, backend \`${NEWCIPHERS_BACKEND:-native}\`, $("$py" --version 2>&1)"
  echo
  echo "$total tests ran in ${#files[@]} files, $skipped of them skipped, $failed files failed;"
  echo "$elapsed s wall-clock with $jobs files at a time."
  echo
  echo "| File | Tests | Skipped | Seconds | Result |"
  echo "|---|---|---|---|---|"
  printf '%s\n' "${rows[@]}"
  for f in ${left[@]+"${left[@]}"}; do echo "| \`$f\` | | | | left out (NC_PY_LEAVE_OUT) |"; done
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"

if [ "$failed" -ne 0 ]; then
  echo "py-suite.sh: $failed of ${#files[@]} test files failed" >&2
  exit 1
fi
