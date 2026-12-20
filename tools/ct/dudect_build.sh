#!/usr/bin/env bash
# Builds ct_dudect (tests/ct/dudect.c) for one release platform with the release compiler and
# the release options, and nothing else: no tests, no archives.
#
#   bash tools/ct/dudect_build.sh <platform> <build dir>
#
# <platform>: linux-x86_64 linux-arm64 windows-x86_64 windows-arm64 macos-x86_64 macos-arm64
# Needs: the pinned zig (NC_ZIG or zig on PATH, see tools/release/README.md), CMake, Ninja.
# Prints the path of the executable on the last line.
#
# The libraries the program is linked against are compiled exactly as
# tools/release/build.sh compiles them for a release (same toolchain file, same CMake options;
# keep the two in step), so the timing measured is that of the object code of the release
# archives. "build.sh <platform>" builds the same program as part of the complete tree; this
# script exists because a timing run needs neither the test suite nor the packaging.
set -euo pipefail

p="${1:?usage: dudect_build.sh <platform> <build dir>}"
b="${2:?usage: dudect_build.sh <platform> <build dir>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"

# Path in the form native tools understand (Git Bash on Windows: C:/..., elsewhere unchanged).
npath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

ZIG="${NC_ZIG:-$(command -v zig || true)}"
[ -n "$ZIG" ] || { echo "dudect_build.sh: zig not found: set NC_ZIG (tools/release/fetch-zig.sh)" >&2; exit 1; }
ZIG="$(npath "$ZIG")"
# The same pin as the release script, read from it so that there is one place to change.
pinned="$(sed -n 's/^NC_ZIG_VERSION_PINNED="\(.*\)"$/\1/p' "$SRC/tools/release/build.sh")"
[ -n "$pinned" ] || { echo "dudect_build.sh: cannot read NC_ZIG_VERSION_PINNED from tools/release/build.sh" >&2; exit 1; }
have="$("$ZIG" version)"
if [ "$have" != "$pinned" ] && [ "${NC_ALLOW_OTHER_ZIG:-0}" != 1 ]; then
  echo "dudect_build.sh: zig is $have, the release toolchain is pinned to $pinned (NC_ALLOW_OTHER_ZIG=1 to try anyway)" >&2
  exit 1
fi

mkdir -p "$b"
cmake -S "$(npath "$SRC")" -B "$(npath "$b")" -G Ninja \
  "-DCMAKE_TOOLCHAIN_FILE=$(npath "$SRC/tools/release/zig-toolchain.cmake")" \
  "-DNC_RELEASE_PLATFORM=$p" "-DNC_ZIG=$ZIG" \
  -DCMAKE_BUILD_TYPE=Release -DNC_BUILD_SHARED=ON "-DNC_PACKAGE_SUFFIX=$p" >&2
cmake --build "$(npath "$b")" --parallel "${NC_JOBS:-4}" --target ct_dudect >&2

exe="$b/ct_dudect"
case "$p" in windows-*) exe="$exe.exe" ;; esac
[ -f "$exe" ] || { echo "dudect_build.sh: $exe was not built" >&2; exit 1; }
echo "compiler: zig $("$ZIG" version) ($("$ZIG" cc --version | head -n 1)), platform $p" >&2
echo "$exe"
