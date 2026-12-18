#!/bin/bash
# Usage (inside WSL/Linux): tools/ct/ct_build.sh <workdir>
# Mode: NC_CT_MODE=normal|strict|audit (see include/nc_ct.h).
# Compiler: set CC (e.g. CC=gcc-13) to test a specific compiler version.
# Copies the library to <workdir>, builds it with NC_CT_TESTING=ON (-O2 -g) and the ct_check tool.
# Valgrind: system install, or an unpacked .deb under $VG_ROOT (default /tmp/vg).
set -e
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
W="${1:?workdir}"
VG_ROOT="${VG_ROOT:-/tmp/vg}"
VGINC="$VG_ROOT/usr/include"; [ -f "$VGINC/valgrind/memcheck.h" ] || VGINC=/usr/include
rm -rf "$W" && mkdir -p "$W"
(cd "$SRC" && tar --exclude='./build-*' --exclude='./b' -cf - .) | (cd "$W" && tar xf -)
cd "$W"
cmake -S . -B b -G "Unix Makefiles" -DCMAKE_C_COMPILER="${CC:-cc}" -DNC_CT_MODE="${NC_CT_MODE:-normal}" -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_FLAGS_RELWITHDEBINFO="-O2 -g" \
      -DNC_CT_TESTING=ON -DNC_VALGRIND_INCLUDE="$VGINC" > cmake.log 2>&1
make -C b -j"${CT_JOBS:-4}" > make.log 2>&1 || { grep -E "error" make.log | head -30; exit 1; }
echo "built with $(${CC:-cc} --version | head -1): $W/b/ct_check ($(b/ct_check list | wc -l) targets)"
