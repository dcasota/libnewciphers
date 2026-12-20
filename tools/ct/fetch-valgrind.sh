#!/usr/bin/env bash
# Downloads the pinned Valgrind release, checks its SHA-256, builds it and installs it under
# <root>, in the layout tools/ct/ct_build.sh and ct_run.sh look for when VG_ROOT=<root>:
#
#   <root>/usr/bin/valgrind  <root>/usr/libexec/valgrind/  <root>/usr/include/valgrind/memcheck.h
#
#   bash tools/ct/fetch-valgrind.sh <root>
#   VG_ROOT=<root> bash tools/ct/ct_build.sh <workdir> && VG_ROOT=<root> bash tools/ct/ct_run.sh <workdir>
#
# Prints the path of the valgrind executable on the last line. Linux only (x86_64, arm64).
#
# Why a pinned build and not the package of the distribution: the constant-time evidence is
# only comparable between machines if the same checker runs on all of them, and on arm64 the
# set of instructions memcheck can execute grew release by release (docs/CT_EVIDENCE.md,
# section 1a). Ubuntu 24.04 ships 3.22.0.
#
# The pin. 3.28.1, released 2026-12-12. The SHA-256 below was computed on 2026-12-20 from
# https://sourceware.org/pub/valgrind/valgrind-3.28.1.tar.bz2 after checking that file against
#   - the MD5 and SHA-1 on https://valgrind.org/downloads/current.html
#     (1572f5d06b467d994657c8b57dbc0653, 3013241f96beb9ac59525c5ce7792c8d2131f0a4), and
#   - the detached signature valgrind-3.28.1.tar.bz2.asc, made with the key
#     28FF 4B30 A88D 5523 A7E2 CBA2 0376 A15C 6FFC 11CD (the release key published at
#     https://www.klomp.org/mark/gnupg-pub.txt).
# The pin is the trust anchor from then on: a changed download fails here. This script does
# not check the signature again.
# Changing the version means: new values here, and the Valgrind runs of
# docs/CT_EVIDENCE.md again on both Linux platforms.
#
# Needs: curl, tar with bzip2 support, a C compiler, make, sha256sum. At run time memcheck
# needs the symbols of the dynamic loader (Debian/Ubuntu: package libc6-dbg); this script
# checks that with a trivial program and fails if memcheck cannot start.
set -euo pipefail

VG_VERSION="3.28.1"
VG_SHA256="7e3b7a78a2a98bb66152568307c6ada34fa792f5a284d4b684b8dabae508edcb"

root="${1:?usage: fetch-valgrind.sh <root>}"
jobs="${VG_JOBS:-4}"

case "$(uname -s)" in
  Linux) ;;
  *) echo "fetch-valgrind.sh: Linux only (this is $(uname -s))" >&2; exit 1 ;;
esac
case "$root" in /*) ;; *) root="$(pwd)/$root" ;; esac

name="valgrind-$VG_VERSION"
url="https://sourceware.org/pub/valgrind/$name.tar.bz2"
exe="$root/usr/bin/valgrind"

# The version an installation reports, without trusting its location: VALGRIND_LIB points the
# launcher at the tools installed next to it.
reported() { VALGRIND_LIB="$root/usr/libexec/valgrind" "$exe" --version 2>/dev/null || true; }

if [ "$(reported)" != "$name" ]; then
  build="$(mktemp -d "${TMPDIR:-/tmp}/nc-valgrind.XXXXXX")"
  trap 'rm -rf "$build"' EXIT
  curl -fsSL --retry 3 --max-time 900 -o "$build/$name.tar.bz2" "$url"
  got="$(sha256sum < "$build/$name.tar.bz2" | cut -d' ' -f1)"
  if [ "$got" != "$VG_SHA256" ]; then
    echo "fetch-valgrind.sh: SHA-256 of $name.tar.bz2 is $got, expected $VG_SHA256" >&2
    exit 1
  fi
  tar -xjf "$build/$name.tar.bz2" -C "$build"
  rm -rf "$root"
  mkdir -p "$root"
  # --prefix=/usr with DESTDIR gives the layout of an unpacked distribution package, which is
  # what the two scripts expect; VALGRIND_LIB (set by ct_run.sh) makes it work from <root>.
  # --enable-only64bit: no 32-bit tools, which would need a 32-bit C library on x86_64.
  (cd "$build/$name" &&
    ./configure --prefix=/usr --enable-only64bit > "$build/configure.log" 2>&1 &&
    make -j"$jobs" > "$build/make.log" 2>&1 &&
    make install DESTDIR="$root" > "$build/install.log" 2>&1) || {
      echo "fetch-valgrind.sh: building $name failed" >&2
      tail -n 40 "$build/configure.log" "$build/make.log" "$build/install.log" 2>/dev/null >&2 || true
      exit 1
    }
fi

[ "$(reported)" = "$name" ] || { echo "fetch-valgrind.sh: $exe does not report $name" >&2; exit 1; }
[ -f "$root/usr/include/valgrind/memcheck.h" ] || { echo "fetch-valgrind.sh: memcheck.h is missing under $root" >&2; exit 1; }
# memcheck must be able to start a program on this machine (it cannot without the symbols of
# the dynamic loader).
if ! VALGRIND_LIB="$root/usr/libexec/valgrind" "$exe" --tool=memcheck --error-exitcode=9 -q /bin/true; then
  echo "fetch-valgrind.sh: memcheck cannot run /bin/true here (Debian/Ubuntu: install libc6-dbg)" >&2
  exit 1
fi
echo "$name, source sha256 $VG_SHA256, installed under $root" >&2
echo "$exe"
