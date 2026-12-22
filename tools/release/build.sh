#!/usr/bin/env bash
# Builds, tests (where the target can be executed) and packages the release binaries of
# libnewciphers for one or more platforms, with zig as the C toolchain on every platform.
#
#   bash tools/release/build.sh <platform>... | all           build, test, package, check
#
# Building and testing only (nothing is packaged, no build record is written):
#   bash tools/release/build.sh build-test <platform>         configure, build, run the C tests;
#                                                             with NC_TEST_FILTER a part of them
#
# Re-running a check on the build tree a platform already has (nothing is rebuilt):
#   bash tools/release/build.sh test <platform>               complete C suite; one log per test in
#                                                             $NC_WORK/<platform>/c/release-tests
#   bash tools/release/build.sh test-python <platform>        Python native-backend suites
#   bash tools/release/build.sh export-tests <platform> <dir> test bundle for another machine
#                                                             (run_tests.py --bundle, see README.md)
#   bash tools/release/build.sh ct <platform> <workdir> [target...]   Valgrind constant-time check
#   bash tools/release/build.sh check <platform>              static checks of the archives
#
# Helpers:
#   bash tools/release/build.sh checksums [<dist dir>]        write SHA256SUMS.txt
#   bash tools/release/build.sh cc-wrapper <platform> <dir>   write <dir>/zig-cc (one-file compiler)
#
# Platforms: linux-x86_64 linux-arm64 windows-x86_64 windows-arm64 macos-x86_64 macos-arm64
#
# Result in $NC_DIST, per platform:
#   libnewciphers-<version>-<platform>.tar.gz / .zip    C libraries, headers, CMake package, licences
#   newciphers_native-<version>-<platform>.zip          Python native library and its licences
#   libnewciphers-<version>-<platform>.buildinfo.txt    compiler, target, and which tests RAN
# and SHA256SUMS.txt over everything in $NC_DIST.
#
# Environment (all optional):
#   NC_ZIG         zig executable (default: zig on PATH). Must be the pinned version, see below.
#   NC_SRC         source tree to build (default: the checkout this script is in)
#   NC_WORK        directory for build trees (default: <checkout>/build-release)
#   NC_DIST        directory for the archives (default: $NC_WORK/dist)
#   NC_JOBS        parallel compile jobs (default 4)
#   NC_TESTS       auto (default): run the tests if the platform is this machine or NC_EMULATOR is
#                  set, otherwise build only | run: the tests must run, fail if they cannot |
#                  skip: never run them
#   NC_EMULATOR    user-mode emulator for the target, as a CMake list, e.g.
#                  "qemu-aarch64-static;-L;/opt/sysroot-arm64" (see README.md, linux-arm64)
#   NC_TEST_JOBS   tests run in parallel (default 2)
#   NC_TEST_TIMEOUT_SCALE  factor on the per-test time limits of the CMake files (default: 1
#                  natively, 30 under an emulator); raise it on a slow or busy machine
#   NC_TEST_RESUME 1 = do not repeat tests that already passed on this build tree
#   NC_TEST_FILTER run only these tests (recorded as an incomplete run): shell-style patterns
#                  for test names, separated by commas, a leading "!" excludes; e.g.
#                  'ml*,hqc' or '!faest' (run_tests.py --filter; not a regular expression)
#   NC_TESTS_LATER 1 = build and package now, run the C tests afterwards with "build.sh test"
#   NC_REQUIRE_TOOLS 1 = fail if llvm-nm/llvm-readobj/llvm-objdump are missing (check_dist.py)
#   NC_REQUIRE_DISASM_AUDIT  ON (default) = the configuration fails if the ctest hash_hw_disasm
#                  (tools/ct/disasm_audit.py: machine-code audit of the hardware SHA-256
#                  compression) cannot be registered for lack of Python 3 or llvm-objdump / objdump;
#                  OFF = it is left out with a note
#   NC_REQUIRE_EXPORT_CHECK 1 = fail if no tool can list the exports of the shared C library
#                  (llvm-readobj/objdump for Windows, nm/llvm-nm for Linux and macOS), which
#                  check_dist.py compares with src/common/nc_exports.txt
#   NC_PYTHON      Python 3.11+ (default: python3, then python)
#   NC_CLEAN       1 = delete the build trees of a platform once its archives are written
#   NC_ALLOW_OTHER_ZIG  1 = accept a zig version other than the pinned one (never for a release)
#
# Prerequisites and everything else: tools/release/README.md.
set -euo pipefail

NC_ZIG_VERSION_PINNED="0.17.1"
ALL_PLATFORMS="linux-x86_64 linux-arm64 windows-x86_64 windows-arm64 macos-x86_64 macos-arm64"

die() { echo "build.sh: $*" >&2; exit 1; }
say() { echo; echo "=== $*"; }

# Path in the form native tools understand (Git Bash on Windows: C:/..., elsewhere unchanged).
npath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
SRC="${NC_SRC:-$REPO}"
WORK="${NC_WORK:-$REPO/build-release}"
DIST="${NC_DIST:-$WORK/dist}"
JOBS="${NC_JOBS:-4}"
TESTS="${NC_TESTS:-auto}"
TEST_JOBS="${NC_TEST_JOBS:-2}"
EMULATOR="${NC_EMULATOR:-}"
PY="${NC_PYTHON:-}"
if [ -z "$PY" ]; then
  if command -v python3 >/dev/null 2>&1; then PY=python3; else PY=python; fi
fi

# Deletes a directory of this script's own work area, and nothing else.
remove_tree() {
  local d="$1"
  [ -n "$WORK" ] && [ "$WORK" != "/" ] || die "refusing to delete: NC_WORK is empty or /"
  case "$d" in
    "$WORK"/?*/?*) ;;
    *) die "refusing to delete '$d': not a platform directory below $WORK" ;;
  esac
  if [ -e "$d" ]; then rm -rf -- "$d"; fi
}

# The CPU architecture of a Windows machine. The environment variables PROCESSOR_ARCHITECTURE
# and PROCESSOR_ARCHITEW6432 describe the PROCESS: Git Bash on an arm64 machine is an emulated
# x86_64 program and sees AMD64 in both (seen on the windows-11-arm runner of GitHub). The
# registry value is the machine's; RUNNER_ARCH is what a GitHub runner says about itself.
win_machine_arch() {
  local a
  a="$(MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' reg.exe query \
        'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' \
        /v PROCESSOR_ARCHITECTURE 2>/dev/null | tr -d '\r' | awk '/PROCESSOR_ARCHITECTURE/ {print $NF}')" || a=""
  echo "${a:-${RUNNER_ARCH:-${PROCESSOR_ARCHITEW6432:-${PROCESSOR_ARCHITECTURE:-}}}}"
}

host_platform() {
  local os arch
  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    MINGW*|MSYS*|CYGWIN*) os=windows ;;
    *) os=unknown ;;
  esac
  arch="$(uname -m)"
  if [ "$os" = windows ]; then
    # uname -m describes the (possibly emulated) shell, not the machine.
    case "$(win_machine_arch)" in
      ARM64|arm64|aarch64) arch=arm64 ;;
      AMD64|amd64|X64|x64|x86_64) arch=x86_64 ;;
    esac
  fi
  case "$arch" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=arm64 ;;
  esac
  echo "$os-$arch"
}

zig_target() {
  case "$1" in
    linux-x86_64) echo x86_64-linux-gnu.2.28 ;;
    linux-arm64) echo aarch64-linux-gnu.2.28 ;;
    windows-x86_64) echo x86_64-windows-gnu ;;
    windows-arm64) echo aarch64-windows-gnu ;;
    macos-x86_64) echo x86_64-macos.11.0 ;;
    macos-arm64) echo aarch64-macos.11.0 ;;
    *) die "unknown platform '$1' (known: $ALL_PLATFORMS)" ;;
  esac
}

cmake_system() {
  case "$1" in linux-*) echo Linux ;; windows-*) echo Windows ;; macos-*) echo Darwin ;; esac
}

find_zig() {
  ZIG="${NC_ZIG:-$(command -v zig || true)}"
  [ -n "$ZIG" ] || die "zig not found: set NC_ZIG or put zig $NC_ZIG_VERSION_PINNED on PATH (tools/release/README.md)"
  ZIG="$(npath "$ZIG")"
  ZIG_VERSION="$("$ZIG" version)" || die "cannot run $ZIG"
  if [ "$ZIG_VERSION" != "$NC_ZIG_VERSION_PINNED" ] && [ "${NC_ALLOW_OTHER_ZIG:-0}" != 1 ]; then
    die "zig is $ZIG_VERSION, the release toolchain is pinned to $NC_ZIG_VERSION_PINNED (NC_ALLOW_OTHER_ZIG=1 to try anyway)"
  fi
}

# One-file "zig cc" for a platform: gen_bindings.py and tools/ct/ct_build.sh want a single command.
write_cc_wrapper() {  # <platform> <dir>
  local wtarget dir; wtarget="$(zig_target "$1")"; dir="$2"
  # zig-toolchain.cmake gives no platform a compiler definition, so none is needed here either.
  mkdir -p "$dir"
  # Written under another name and renamed: a build that is using the wrapper never sees half of it.
  printf '#!/bin/sh\nexec "%s" cc -target %s "$@"\n' "$ZIG" "$wtarget" > "$dir/zig-cc.new"
  chmod +x "$dir/zig-cc.new"
  mv -f "$dir/zig-cc.new" "$dir/zig-cc"
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
      printf '@echo off\r\n"%s" cc -target %s %%*\r\nexit /b %%ERRORLEVEL%%\r\n' "$ZIG" "$wtarget" > "$dir/zig-cc.cmd"
      echo "$(npath "$dir")/zig-cc.cmd" ;;
    *) echo "$dir/zig-cc" ;;
  esac
}

read_version() {
  VER="$(sed -n 's/^project(libnewciphers VERSION \([0-9.]*\).*/\1/p' "$SRC/CMakeLists.txt")"
  [ -n "$VER" ] || die "cannot read the version from $SRC/CMakeLists.txt"
  local pyver
  pyver="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$SRC/src_python/newciphers/__init__.py")"
  [ "$pyver" = "$VER" ] || die "CMakeLists.txt says $VER but src_python/newciphers/__init__.py says $pyver"
}

write_checksums() {  # <dir>
  "$PY" - "$1" <<'PYEOF'
import hashlib, os, sys
d = sys.argv[1]
names = sorted(n for n in os.listdir(d) if os.path.isfile(os.path.join(d, n)) and n != "SHA256SUMS.txt")
with open(os.path.join(d, "SHA256SUMS.txt"), "w", encoding="ascii", newline="\n") as out:
    for n in names:
        h = hashlib.sha256()
        with open(os.path.join(d, n), "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        out.write("%s  %s\n" % (h.hexdigest(), n))
print("SHA256SUMS.txt: %d files" % len(names))
PYEOF
}

# Sets p target system host b pyb tc lib can_run how for platform $1.
platform_vars() {
  p="$1"
  target="$(zig_target "$p")"
  system="$(cmake_system "$p")"
  host="$(host_platform)"
  b="$WORK/$p/c"; pyb="$WORK/$p/py"
  tc="$(npath "$HERE/zig-toolchain.cmake")"
  case "$system" in Windows) lib=newciphers_native.dll ;; Darwin) lib=newciphers_native.dylib ;; *) lib=newciphers_native.so ;; esac
  # Can the binaries of this platform be executed here?
  can_run=0; how="not run: $p binaries cannot be executed on the build machine ($host)"
  if [ "$TESTS" = skip ]; then
    how="not run: NC_TESTS=skip"
  elif [ "$host" = "$p" ]; then
    can_run=1; how="natively on $host"
  elif [ -n "$EMULATOR" ]; then
    can_run=2; how="under user-mode emulation (${EMULATOR%%;*}) on $host; timing behaviour is not observable this way"
  elif [ "$TESTS" = run ]; then
    die "NC_TESTS=run, but $p binaries cannot be executed on $host and NC_EMULATOR is not set"
  fi
}

# The complete C test suite of the build tree of $p, with one log per test; resumable.
stage_test_c() {
  local scale="${NC_TEST_TIMEOUT_SCALE:-1}" n
  if [ "$can_run" = 0 ]; then
    say "$p: C tests NOT RUN ($how)"
    echo "$how" > "$WORK/$p/status-c.txt"
    return 0
  fi
  if [ "$can_run" = 2 ]; then scale="${NC_TEST_TIMEOUT_SCALE:-30}"; fi
  say "$p: C tests ($how)"
  # run_tests.py takes the test list from the build tree (ctest --show-only=json-v1), so new
  # tests are included automatically. It is used instead of plain ctest because ctest cannot
  # scale per-test time limits for an emulator and cannot resume an interrupted run.
  echo "FAILED or interrupted, $how; see $b/release-tests" > "$WORK/$p/status-c.txt"
  "$PY" "$(npath "$HERE/run_tests.py")" --build-dir "$(npath "$b")" --jobs "$TEST_JOBS" \
      --timeout-scale "$scale" ${NC_TEST_RESUME:+--resume} ${NC_TEST_FILTER:+--filter "$NC_TEST_FILTER"}
  n="$("$PY" "$(npath "$HERE/run_tests.py")" --build-dir "$(npath "$b")" --list | wc -l | tr -d ' ')"
  if [ -n "${NC_TEST_FILTER:-}" ]; then
    echo "only the tests matching '${NC_TEST_FILTER}' passed, NOT the complete suite of $n tests; $how" > "$WORK/$p/status-c.txt"
  else
    echo "complete C test suite passed ($n tests), $how" > "$WORK/$p/status-c.txt"
  fi
}

# The Python native-backend suites against the library built for $p (only on $p itself).
stage_test_python() {
  if [ "$TESTS" = skip ]; then
    echo "not run: NC_TESTS=skip" > "$WORK/$p/status-python.txt"; return 0
  fi
  if [ "$can_run" != 1 ]; then
    say "$p: Python native tests NOT RUN (the Python of this machine, $host, cannot load a $p library)"
    echo "not run: the Python of the build machine ($host) cannot load a $p library" > "$WORK/$p/status-python.txt"
    return 0
  fi
  [ -f "$pyb/$lib" ] || die "$pyb/$lib does not exist: build the platform first"
  say "$p: Python native tests"
  echo "FAILED or interrupted, natively on $host" > "$WORK/$p/status-python.txt"
  # Both suites skip themselves, with exit code 0, when the library cannot be loaded (for
  # example when it was built from other headers than the package). A skip is not a pass here.
  local suite log
  for suite in tests.test_native_backend tests.test_native_cross; do
    log="$WORK/$p/python-$suite.log"
    (cd "$SRC/src_python" &&
      if [ "$suite" = tests.test_native_cross ]; then export NEWCIPHERS_BACKEND=native+reference; fi &&
      NEWCIPHERS_NATIVE_LIB="$(npath "$pyb/$lib")" "$PY" -m unittest "$suite") > "$log" 2>&1 ||
      { tail -n 30 "$log"; die "$suite failed, see $log"; }
    tail -n 4 "$log"
    if grep -Eq 'skipped|^Ran 0 tests' "$log"; then
      die "$suite skipped tests (see $log): the library was not tested"
    fi
  done
  echo "tests.test_native_backend and tests.test_native_cross passed, natively on $host" > "$WORK/$p/status-python.txt"
}

write_buildinfo() {
  local info="$DIST/libnewciphers-$VER-$p.buildinfo.txt" c="not run" y="not run"
  mkdir -p "$DIST"
  if [ -f "$WORK/$p/status-c.txt" ]; then c="$(cat "$WORK/$p/status-c.txt")"; fi
  if [ -f "$WORK/$p/status-python.txt" ]; then y="$(cat "$WORK/$p/status-python.txt")"; fi
  {
    echo "libnewciphers $VER, platform $p"
    echo "compiler: zig $ZIG_VERSION ($("$ZIG" cc --version | head -n 1)), target $target"
    echo "options: -DCMAKE_BUILD_TYPE=Release -DNC_BUILD_SHARED=ON (defaults otherwise)"
    echo "built on: $host"
    echo "C tests: $c"
    echo "Python native tests: $y"
  } > "$info"
  cat "$info"
}

run_check_dist() {
  "$PY" "$(npath "$HERE/check_dist.py")" --dist "$(npath "$DIST")" --version "$VER" --platform "$p" \
      --work "$(npath "$WORK/$p/check")" ${NC_REQUIRE_TOOLS:+--require-tools} \
      ${NC_REQUIRE_EXPORT_CHECK:+--require-export-check}
}

# Configures and builds the C tree of the platform that platform_vars has set (a fresh tree).
configure_and_build() {
  say "$p: configure (zig $ZIG_VERSION, target $target)"
  remove_tree "$b"
  local cfg=(-S "$(npath "$SRC")" -B "$(npath "$b")" -G Ninja
    "-DCMAKE_TOOLCHAIN_FILE=$tc" "-DNC_RELEASE_PLATFORM=$p" "-DNC_ZIG=$ZIG"
    -DCMAKE_BUILD_TYPE=Release -DNC_BUILD_SHARED=ON "-DNC_PACKAGE_SUFFIX=$p"
    "-DNC_HASH_REQUIRE_DISASM_AUDIT=${NC_REQUIRE_DISASM_AUDIT:-ON}")
  if [ -n "$EMULATOR" ]; then cfg+=("-DCMAKE_CROSSCOMPILING_EMULATOR=$EMULATOR"); fi
  cmake "${cfg[@]}"

  say "$p: build"
  cmake --build "$(npath "$b")" --parallel "$JOBS"
}

# "build-test": the tree of build_platform and its C tests, and nothing else. No archive, no
# build record, no checksums: what this run finds is NOT part of what a release states.
build_and_test_only() {
  local p target system host b pyb tc lib can_run how
  platform_vars "$1"
  [ "$can_run" != 0 ] || die "$how"
  mkdir -p "$WORK/$p"
  configure_and_build
  stage_test_c
  say "$p: $(cat "$WORK/$p/status-c.txt")"
}

build_platform() {
  local ext wrapper d p target system host b pyb tc lib can_run how
  platform_vars "$1"
  mkdir -p "$WORK/$p" "$DIST"
  echo "not run" > "$WORK/$p/status-c.txt"
  echo "not run" > "$WORK/$p/status-python.txt"

  configure_and_build

  if [ "${NC_TESTS_LATER:-0}" = 1 ]; then
    say "$p: C tests postponed (NC_TESTS_LATER=1): run 'build.sh test $p' afterwards"
    echo "not run yet (postponed with NC_TESTS_LATER=1)" > "$WORK/$p/status-c.txt"
  else
    stage_test_c
  fi

  say "$p: package the C libraries (cpack)"
  (cd "$b" && cpack)
  for ext in tar.gz zip; do
    [ -f "$b/libnewciphers-$VER-$p.$ext" ] || die "cpack did not write libnewciphers-$VER-$p.$ext"
    mv -f "$b/libnewciphers-$VER-$p.$ext" "$DIST/"
  done

  say "$p: Python native library"
  wrapper="$(write_cc_wrapper "$p" "$WORK/$p/bin")"
  remove_tree "$pyb"
  "$PY" "$(npath "$SRC/src_python/native/build.py")" --source-dir "$(npath "$SRC")" \
      --build-dir "$(npath "$pyb")" --jobs "$JOBS" --no-spec --cc "$wrapper" \
      --toolchain "$tc" "--cmake-arg=-DNC_RELEASE_PLATFORM=$p" "--cmake-arg=-DNC_ZIG=$ZIG" \
      --target-system "$system"
  [ -f "$pyb/$lib" ] || die "$pyb/$lib was not built"
  stage_test_python

  say "$p: package the Python native library"
  d="newciphers_native-$VER-$p"
  remove_tree "$WORK/$p/stage"
  mkdir -p "$WORK/$p/stage/$d"
  cp "$pyb/$lib" "$WORK/$p/stage/$d/"
  cp -R "$pyb/licenses" "$WORK/$p/stage/$d/licenses"
  if [ -f "$DIST/$d.zip" ]; then rm -f -- "$DIST/$d.zip"; fi
  (cd "$WORK/$p/stage" && cmake -E tar cf "$(npath "$DIST/$d.zip")" --format=zip "$d")

  say "$p: check the archives"
  run_check_dist

  say "$p: build record"
  write_buildinfo
  if [ "${NC_CLEAN:-0}" = 1 ]; then
    remove_tree "$b"; remove_tree "$pyb"; remove_tree "$WORK/$p/stage"; remove_tree "$WORK/$p/check"
  fi
}

# Valgrind constant-time check (tools/ct) of the library as the release compiler builds it.
stage_ct() {  # <platform> <workdir> [target...]
  local p target system host b pyb tc lib can_run how w wrapper
  platform_vars "$1"; w="$2"; shift 2
  case "$p" in linux-*) ;; *) die "the Valgrind check exists for the Linux platforms only" ;; esac
  [ "$host" = "$p" ] || die "the Valgrind check of $p must run on $p (this is $host)"
  wrapper="$(write_cc_wrapper "$p" "$WORK/$p/bin")"
  say "$p: constant-time build with $wrapper (NC_CT_MODE=${NC_CT_MODE:-normal})"
  CC="$wrapper" bash "$SRC/tools/ct/ct_build.sh" "$w"
  say "$p: Valgrind (CT_JOBS=${CT_JOBS:-4})"
  bash "$SRC/tools/ct/ct_run.sh" "$w" "$@"
}

[ $# -ge 1 ] || { sed -n '2,59p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }

case "$1" in
  checksums)
    write_checksums "$(npath "${2:-$DIST}")"
    exit 0 ;;
  cc-wrapper)
    [ $# -eq 3 ] || die "usage: build.sh cc-wrapper <platform> <dir>"
    find_zig
    write_cc_wrapper "$2" "$3"
    exit 0 ;;
  build-test)
    [ $# -eq 2 ] || die "usage: build.sh build-test <platform>"
    case "$TESTS" in auto|run|skip) ;; *) die "NC_TESTS must be auto, run or skip" ;; esac
    command -v cmake >/dev/null 2>&1 || die "cmake not found"
    command -v ninja >/dev/null 2>&1 || die "ninja not found"
    find_zig; read_version
    build_and_test_only "$2"
    exit 0 ;;
  test|test-python|export-tests|ct|check)
    cmd="$1"; [ $# -ge 2 ] || die "usage: build.sh $cmd <platform> ..."
    case "$TESTS" in auto|run|skip) ;; *) die "NC_TESTS must be auto, run or skip" ;; esac
    find_zig; read_version
    platform_vars "$2"
    case "$cmd" in
      test)
        [ -f "$b/CMakeCache.txt" ] || die "$b is not a build tree: run 'build.sh $p' first"
        [ "$can_run" != 0 ] || die "$how"
        stage_test_c; write_buildinfo; write_checksums "$(npath "$DIST")" ;;
      test-python)
        [ "$can_run" = 1 ] || die "the Python of this machine ($host) cannot load a $p library"
        stage_test_python; write_buildinfo; write_checksums "$(npath "$DIST")" ;;
      export-tests)
        [ $# -eq 3 ] || die "usage: build.sh export-tests <platform> <dir>"
        [ -f "$b/CMakeCache.txt" ] || die "$b is not a build tree: run 'build.sh $p' first"
        extra=()
        if [ -f "$b/ct_dudect" ] || [ -f "$b/ct_dudect.exe" ]; then extra=(--extra ct_dudect); fi
        "$PY" "$(npath "$HERE/run_tests.py")" --build-dir "$(npath "$b")" --export "$(npath "$3")" ${extra[@]+"${extra[@]}"}
        cp "$HERE/run_tests.py" "$3/run_tests.py"
        if [ -f "$pyb/$lib" ]; then cp "$pyb/$lib" "$3/$lib"; fi ;;
      ct)
        [ $# -ge 3 ] || die "usage: build.sh ct <platform> <workdir> [target...]"
        shift; stage_ct "$@" ;;
      check)
        run_check_dist ;;
    esac
    exit 0 ;;
esac

case "$TESTS" in auto|run|skip) ;; *) die "NC_TESTS must be auto, run or skip" ;; esac
command -v cmake >/dev/null 2>&1 || die "cmake not found"
command -v ninja >/dev/null 2>&1 || die "ninja not found"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' || die "$PY is not Python 3.11 or newer"
find_zig
read_version

platforms=()
for a in "$@"; do
  if [ "$a" = all ]; then
    # shellcheck disable=SC2206
    platforms+=($ALL_PLATFORMS)
  else
    zig_target "$a" >/dev/null
    platforms+=("$a")
  fi
done
if [ -n "$EMULATOR" ] && [ "${#platforms[@]}" -ne 1 ]; then
  die "NC_EMULATOR describes one target: build that platform in a call of its own"
fi

for q in "${platforms[@]}"; do
  build_platform "$q"
done
write_checksums "$(npath "$DIST")"
say "done: ${platforms[*]} -> $DIST"
