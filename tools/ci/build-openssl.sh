#!/usr/bin/env bash
# Builds one OpenSSL release from its source archive into a prefix of its own, for the tests
# of integrations/openssl-provider. Does nothing if the prefix already holds that build (the
# workflow caches the prefix).
#
#   bash tools/ci/build-openssl.sh <version, e.g. 3.5.10> <sha256 of the archive> <prefix>
#
# The archive is the one of the release on GitHub,
# https://github.com/openssl/openssl/releases/download/openssl-<version>/openssl-<version>.tar.gz
# (the download links of https://www.openssl-library.org/source/ lead there); its SHA-256 is
# published next to it (<archive>.sha256).
#
# The build is OpenSSL's default configuration as a shared library. Two things differ from a
# plain "./Configure && make install": the test programs of OpenSSL are not built (no-tests),
# and bin/openssl finds its own libcrypto without LD_LIBRARY_PATH (rpath). Only the software
# is installed (install_sw, install_ssldirs), no manual pages.
# The prefix is compiled into the libraries (OPENSSLDIR, MODULESDIR): a cached build must be
# restored to the same absolute path.
set -euo pipefail

ver="${1:?usage: build-openssl.sh <version> <sha256> <prefix>}"
sum="${2:?usage: build-openssl.sh <version> <sha256> <prefix>}"
prefix="${3:?usage: build-openssl.sh <version> <sha256> <prefix>}"
here="$(cd "$(dirname "$0")" && pwd)"

if ! [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "build-openssl.sh: not a release version: $ver" >&2; exit 1
fi
case "$prefix" in
  /*) ;;
  *) echo "build-openssl.sh: the prefix must be an absolute path" >&2; exit 1 ;;
esac

stamp="$prefix/.nc-ci-build"
if [ -x "$prefix/bin/openssl" ] && [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$ver $sum" ]; then
  echo "build-openssl.sh: $prefix already holds OpenSSL $ver"
else
  rm -rf "$prefix"
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  name="openssl-$ver"
  bash "$here/fetch.sh" "https://github.com/openssl/openssl/releases/download/$name/$name.tar.gz" \
       "$sum" "$work/$name.tar.gz"
  tar -xzf "$work/$name.tar.gz" -C "$work"
  cd "$work/$name"
  jobs="$(nproc 2>/dev/null || echo 2)"
  ./Configure --prefix="$prefix" --openssldir="$prefix/ssl" --libdir=lib no-tests \
      "-Wl,-rpath,$prefix/lib" > "$work/configure.log" 2>&1 ||
      { tail -n 40 "$work/configure.log"; echo "build-openssl.sh: Configure failed" >&2; exit 1; }
  make -j"$jobs" > "$work/build.log" 2>&1 ||
      { tail -n 60 "$work/build.log"; echo "build-openssl.sh: make failed" >&2; exit 1; }
  make install_sw install_ssldirs > "$work/install.log" 2>&1 ||
      { tail -n 40 "$work/install.log"; echo "build-openssl.sh: make install failed" >&2; exit 1; }
  echo "$ver $sum" > "$stamp"
  cd /
fi

got="$("$prefix/bin/openssl" version)"
echo "build-openssl.sh: $got"
case "$got" in
  "OpenSSL $ver "*) ;;
  *) echo "build-openssl.sh: $prefix/bin/openssl is not OpenSSL $ver" >&2; exit 1 ;;
esac
