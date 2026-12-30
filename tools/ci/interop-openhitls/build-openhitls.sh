#!/usr/bin/env bash
# Builds openHiTLS at one pinned commit into a prefix of its own, for the interoperability job
# .github/workflows/interop-openhitls.yml (docs/CI.md, "openHiTLS interoperability"). Runs in CI
# only. Does nothing if the prefix already holds that build (the workflow caches the prefix).
#
#   bash tools/ci/interop-openhitls/build-openhitls.sh <commit> <tree> <prefix>
#
# <commit>: the full commit id on the GitHub mirror https://github.com/openHiTLS/openHiTLS;
# <tree>: the id of that commit's tree. The commit is fetched by its id alone (no branch, no
# tag, depth 1, no submodules: the pinned commit has none), and the fetched commit and its
# tree must be exactly these: a mirror that served other content for the same id fails here.
#
# Configuration: openHiTLS' default ("full") feature profile, shared and static libraries, plus
# the command-line tool (-DHITLS_BUILD_EXE=ON, "Build the executable command line tool" in
# docs/en/4_User Guide/1_Build and Installation Guide.md at that commit), release build.
# Installed: bin/hitls, lib/libhitls_*.{so,a}, include/hitls/. Nothing of it is copied into
# this repository.
set -euo pipefail

commit="${1:?usage: build-openhitls.sh <commit> <tree> <prefix>}"
tree="${2:?usage: build-openhitls.sh <commit> <tree> <prefix>}"
prefix="${3:?usage: build-openhitls.sh <commit> <tree> <prefix>}"
repo=https://github.com/openHiTLS/openHiTLS.git

for id in "$commit" "$tree"; do
  if ! [[ "$id" =~ ^[0-9a-f]{40}$ ]]; then
    echo "build-openhitls.sh: not a full object id: $id" >&2; exit 1
  fi
done
case "$prefix" in
  /*) ;;
  *) echo "build-openhitls.sh: the prefix must be an absolute path" >&2; exit 1 ;;
esac

want="$commit $tree"
stamp="$prefix/.nc-ci-build"
if [ -x "$prefix/bin/hitls" ] && [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$want" ]; then
  echo "build-openhitls.sh: $prefix already holds openHiTLS $commit"
  exit 0
fi

rm -rf "$prefix"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
src="$work/src"
# No hooks, no file or ext transports, no submodules, no credential prompt.
g() {
  GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 git -c core.hooksPath=/dev/null \
    -c protocol.file.allow=never -c protocol.ext.allow=never -c submodule.recurse=false "$@"
}
g init -q "$src"
g -C "$src" remote add origin "$repo"
g -C "$src" fetch -q --depth 1 --no-tags origin "$commit"
got="$(g -C "$src" rev-parse 'FETCH_HEAD^{commit}')"
got_tree="$(g -C "$src" rev-parse 'FETCH_HEAD^{tree}')"
echo "build-openhitls.sh: fetched commit $got, tree $got_tree"
if [ "$got" != "$commit" ]; then
  echo "build-openhitls.sh: the mirror returned commit $got for $commit" >&2; exit 1
fi
if [ "$got_tree" != "$tree" ]; then
  echo "build-openhitls.sh: tree $got_tree, the pin says $tree" >&2; exit 1
fi
g -C "$src" -c advice.detachedHead=false checkout -q "$commit"
g -C "$src" log -1 --format='build-openhitls.sh: %H %cs %s'
if [ -s "$src/.gitmodules" ]; then
  echo "build-openhitls.sh: the commit has submodules; this script does not fetch them" >&2; exit 1
fi

jobs="$(nproc 2>/dev/null || echo 2)"
cmake -S "$src" -B "$work/build" -DCMAKE_BUILD_TYPE=Release -DHITLS_BUILD_EXE=ON \
    -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib > "$work/configure.log" 2>&1 ||
    { tail -n 60 "$work/configure.log"; echo "build-openhitls.sh: configure failed" >&2; exit 1; }
grep -E '^\-\- \[(HiTLS|APPS)\]' "$work/configure.log" | head -n 40 || true
cmake --build "$work/build" -j "$jobs" > "$work/build.log" 2>&1 ||
    { tail -n 80 "$work/build.log"; echo "build-openhitls.sh: build failed" >&2; exit 1; }
cmake --install "$work/build" > "$work/install.log" 2>&1 ||
    { tail -n 40 "$work/install.log"; echo "build-openhitls.sh: install failed" >&2; exit 1; }
# The feature switches the build was made with, for the log of the job.
cp "$work/build/config/hitls_build_config.h" "$prefix/hitls_build_config.h" 2>/dev/null || true
echo "$want" > "$stamp"
ls -l "$prefix/bin" "$prefix/lib"
