#!/usr/bin/env bash
# One cell of the OpenSSL version matrix of integrations/openssl-provider, or one sanitizer
# run: build the provider and its tests against an installed OpenSSL with one compiler, run
# the tests, and write what happened to <work>/result.json (and, in mode "test", the offered
# surface to <work>/surface.tsv).
#
#   bash ossl_matrix.sh <mode> <openssl prefix> <compiler> <work directory> [<expected version>]
#
#   mode    test   ctest: evp (full), tls, cli, python; then scripts/surface_probe.c
#           tsan   -fsanitize=thread: test_evp in its quick form and test_tls
#           asan   -fsanitize=address,undefined (no recovery, leak detection on): the same two
#   prefix  an OpenSSL installed by tools/ci/build-openssl.sh, or "system"
#   compiler gcc or clang (or a path); for tsan/asan the compiler OpenSSL was built with
#   expected the version CMake must find (default: none checked)
#
# Linux only (the sanitizers do not exist for MinGW). The exit status is 0 only if the build
# and every run test passed. Runs from any directory of the checkout; the repository root is
# found with git. Called by .github/workflows/integration-hardening.yml; runs the same way on
# any Linux machine with cmake, ninja and the compiler.
set -euo pipefail

mode="${1:?usage: ossl_matrix.sh <test|tsan|asan> <openssl prefix|system> <cc> <work> [<version>]}"
prefix="${2:?missing OpenSSL prefix}"
cc="${3:?missing compiler}"
work="${4:?missing work directory}"
expect="${5:-}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(git -C "$here" rev-parse --show-toplevel)"

case "$mode" in test|tsan|asan) ;; *) echo "ossl_matrix.sh: unknown mode $mode" >&2; exit 2 ;; esac
case "$work" in /*) ;; *) echo "ossl_matrix.sh: the work directory must be absolute" >&2; exit 2 ;; esac
mkdir -p "$work"
build="$work/build"
log="$work/log"
mkdir -p "$log"
start=$(date +%s)

# Results are collected as lines "key<TAB>value" and turned into JSON at the end.
res="$work/result.tsv"
: > "$res"
put() { printf '%s\t%s\n' "$1" "$2" >> "$res"; }
put mode "$mode"
put compiler "$("$cc" --version | head -n 1)"
put openssl_prefix "$prefix"

# shellcheck disable=SC2329 # invoked by the EXIT trap below
finish() {
  local rc=$?
  put seconds "$(( $(date +%s) - start ))"
  put exit "$rc"
  python3 -I - "$res" "$work/result.json" <<'PY'
import json, sys
d = {"tests": []}
for line in open(sys.argv[1], encoding="utf-8"):
    k, _, v = line.rstrip("\n").partition("\t")
    if k == "test":
        name, status, summary, first = (v.split("\t") + ["", "", ""])[:4]
        d["tests"].append({"name": name, "status": status, "summary": summary, "first_failure": first})
    else:
        d[k] = v
json.dump(d, open(sys.argv[2], "w"), indent=1)
PY
  exit "$rc"
}
trap finish EXIT

flags=""
case "$mode" in
  tsan) flags="-fsanitize=thread -g -fno-omit-frame-pointer" ;;
  asan) flags="-fsanitize=address,undefined -fno-sanitize-recover=all -g -fno-omit-frame-pointer" ;;
esac

args=(-S "$root/integrations/openssl-provider" -B "$build" -G Ninja -DCMAKE_C_COMPILER="$cc" -DNC_WERROR=ON)
if [ -x /usr/bin/python3 ]; then args+=(-DPython3_EXECUTABLE=/usr/bin/python3); fi
if [ "$prefix" != system ]; then args+=("-DOPENSSL_ROOT_DIR=$prefix"); fi
if [ -n "$flags" ]; then
  # The module is linked with --no-undefined (its CMakeLists.txt). clang links the sanitizer
  # runtime into executables only (statically, the supported way; the shared ThreadSanitizer
  # runtime crashed at start, run 51145941595), so in the module the runtime symbols stay
  # undefined until the test program loads it. "-z undefs" at the very end of the link line
  # (CMAKE_C_STANDARD_LIBRARIES) lifts --no-undefined for these builds only; the matrix builds
  # of mode "test" keep the check.
  args+=(-DCMAKE_BUILD_TYPE=RelWithDebInfo "-DCMAKE_C_FLAGS=$flags" "-DCMAKE_MODULE_LINKER_FLAGS=$flags"
         "-DCMAKE_EXE_LINKER_FLAGS=$flags" "-DCMAKE_C_STANDARD_LIBRARIES=-Wl,-z,undefs")
fi
if ! cmake "${args[@]}" > "$log/configure.log" 2>&1; then
  tail -n 40 "$log/configure.log"; put build "configure failed"; exit 1
fi
found="$(sed -n 's/^-- ncprovider: OpenSSL \([^ ]*\) .*/\1/p' "$log/configure.log" | tail -n 1)"
put openssl "$found"
echo "ossl_matrix.sh: provider for OpenSSL $found with $("$cc" --version | head -n 1), mode $mode"
if [ -z "$found" ]; then put build "CMake reported no OpenSSL version"; exit 1; fi
if [ -n "$expect" ] && [ "$found" != "$expect" ]; then
  put build "CMake found OpenSSL $found, expected $expect"; echo "ossl_matrix.sh: CMake found OpenSSL $found, expected $expect" >&2; exit 1
fi
if ! cmake --build "$build" > "$log/build.log" 2>&1; then
  grep -m 5 -E 'error|warning' "$log/build.log" || tail -n 40 "$log/build.log"
  put build "failed: $(grep -m 1 -E 'error|warning' "$log/build.log" | cut -c 1-300 || true)"; exit 1
fi
put build "pass"
put warnings "$(grep -c 'warning:' "$log/build.log" || true)"

failed=0
# record <name> <exit status> <log file>
record() {
  local name="$1" st="$2" file="$3" summary first status
  summary="$(grep -a -E '^test_[a-z_]+: [0-9]+ checks' "$file" | tail -n 1 || true)"
  # a sanitizer report first (its SUMMARY line names the access), otherwise the first failed check
  first="$(grep -a -m 1 -E '^SUMMARY: (Address|Thread|Leak|UndefinedBehavior)Sanitizer|runtime error:' "$file" | cut -c 1-300 || true)"
  if [ -z "$first" ]; then first="$(grep -a -m 1 -E '^FAIL ' "$file" | cut -c 1-300 || true)"; fi
  reports="$(grep -a -c -E '^WARNING: ThreadSanitizer|^==[0-9]+==ERROR: (Address|Leak)Sanitizer|runtime error:' "$file" || true)"
  if [ "$st" -eq 0 ] && [ -z "$(grep -a -m 1 -E 'WARNING: ThreadSanitizer|ERROR: (Address|Leak)Sanitizer|runtime error:' "$file" || true)" ]; then
    status=pass
  else
    status=fail; failed=1
  fi
  if [ "${reports:-0}" -gt 0 ]; then summary="${summary:+$summary; }$reports sanitizer reports"; fi
  put test "$name	$status	$summary	$first"
  echo "ossl_matrix.sh: $name: $status${summary:+ ($summary)}${first:+; first: $first}"
}

if [ "$mode" = test ]; then
  st=0
  ctest --test-dir "$build" --output-on-failure --no-tests=error > "$log/ctest.log" 2>&1 || st=$?
  tail -n 15 "$log/ctest.log"
  last="$build/Testing/Temporary/LastTest.log"
  # one record per registered test, from the sections of LastTest.log
  python3 -I - "$last" "$log" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
for m in re.finditer(r'\n\d+/\d+ Test: (\S+)\n(.*?)\nTest (Passed|Failed)', text, re.S):
    open("%s/test-%s.log" % (sys.argv[2], m.group(1)), "w", encoding="utf-8").write(m.group(2) + "\nTest " + m.group(3) + "\n")
PY
  for f in "$log"/test-*.log; do
    [ -f "$f" ] || continue
    n="$(basename "$f" .log)"; n="${n#test-}"
    if grep -q '^Test Passed' "$f"; then record "$n" 0 "$f"; else record "$n" 1 "$f"; fi
  done
  if ! compgen -G "$log/test-*.log" > /dev/null; then
    record ctest "$st" "$log/ctest.log"
  fi
  grep -a -h '^SKIP:' "$log"/test-*.log 2>/dev/null | sort -u | cut -c 1-300 > "$log/skipped.txt" || true
  put skipped "$(wc -l < "$log/skipped.txt") distinct SKIP lines"
  if [ "$st" -ne 0 ]; then failed=1; fi

  # the offered surface (scripts/surface_probe.c, compared by scripts/surface_diff.py)
  inc=(); lib=()
  if [ "$prefix" != system ]; then inc=(-I "$prefix/include"); lib=(-L "$prefix/lib" "-Wl,-rpath,$prefix/lib"); fi
  if "$cc" -std=c11 -Wall -Wextra -Werror "${inc[@]}" "$here/surface_probe.c" "${lib[@]}" -lcrypto \
        -o "$work/surface_probe" > "$log/probe-build.log" 2>&1 \
     && "$work/surface_probe" "$build" > "$work/surface.tsv" 2> "$log/probe.log"; then
    put surface "$(wc -l < "$work/surface.tsv") lines"
  else
    cat "$log/probe-build.log" "$log/probe.log" >&2 || true
    put surface "failed"; failed=1
  fi
else
  sup="$here/../reference/tsan-suppressions.txt"
  export TSAN_OPTIONS="halt_on_error=0 exitcode=66 second_deadlock_stack=1 history_size=4 print_suppressions=1 suppressions=$sup"
  export ASAN_OPTIONS="detect_leaks=1 abort_on_error=0 strict_string_checks=1 detect_stack_use_after_return=1"
  export UBSAN_OPTIONS="print_stacktrace=1 halt_on_error=1"
  st=0; "$build/tests/test_evp" "$build" quick > "$log/evp.log" 2>&1 || st=$?
  record evp-quick "$st" "$log/evp.log"
  st=0; "$build/tests/test_tls" "$build" > "$log/tls.log" 2>&1 || st=$?
  record tls "$st" "$log/tls.log"
  if [ "$mode" = tsan ]; then
    put suppressions "$(grep -c -v -E '^[[:space:]]*(#|$)' "$sup" || true) active lines in reference/tsan-suppressions.txt"
    matched="$(grep -a -h 'ThreadSanitizer: Matched' "$log/evp.log" "$log/tls.log" | tr '\n' ' ' || true)"
    put suppressed "${matched:-no report matched a suppression}"
  fi
fi

exit "$failed"
