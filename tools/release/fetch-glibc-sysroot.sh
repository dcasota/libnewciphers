#!/usr/bin/env bash
# Downloads the run-time files of glibc 2.28 (dynamic loader, libc.so.6, libm.so.6, ...) for
# running the Linux release binaries against the OLDEST C library they claim to support:
#
#   bash tools/release/fetch-glibc-sysroot.sh arm64  <dir>   # for qemu-aarch64 -L <dir>
#   bash tools/release/fetch-glibc-sysroot.sh x86_64 <dir>   # for <dir>/lib/x86_64-linux-gnu/ld-2.28.so --library-path <dir>/lib/x86_64-linux-gnu <program>
#
# The files are TEST INFRASTRUCTURE ONLY: nothing from them is linked into a release binary
# (zig links against its own glibc 2.28 symbol stubs).
#
# Source: the libc6 package of Debian 10 "buster" (glibc 2.28-10+deb10u1) on archive.debian.org.
# The SHA-256 values below are the ones in the signed index of that release:
# dists/buster/InRelease (Debian 10.13, 2023-06-10) lists main/binary-<arch>/Packages.xz
#   arm64  5384109c4b8ee015a5a913b150f7e07216af14eac5dc1d55e83deee2bb159b95
#   amd64  62e908201deef3b8e0a7da2e770925b31c8a54a8d22fad7cc058034978859a35
# and those index files list the packages with the hashes pinned here (looked up 2026-12-19; the
# OpenPGP signature of InRelease was not checked, the download is over HTTPS).
# Needs: curl, ar (binutils or llvm-ar), tar with xz support, sha256sum or shasum.
set -euo pipefail

arch="${1:?usage: fetch-glibc-sysroot.sh arm64|x86_64 <dir>}"
dir="${2:?usage: fetch-glibc-sysroot.sh arm64|x86_64 <dir>}"
case "$arch" in
  arm64)
    deb=libc6_2.28-10+deb10u1_arm64.deb
    sum=09f5e92b1527cdc06b757499bb4d97ddf1b064fc3d163f978e5de18b131cd330
    probe=lib/ld-linux-aarch64.so.1 ;;
  x86_64)
    deb=libc6_2.28-10+deb10u1_amd64.deb
    sum=0ee0f0bfcd7b59ffda1dbc76ef58fa79512913204f2a336206467bfbf45bc69f
    probe=lib/x86_64-linux-gnu/ld-2.28.so ;;
  *) echo "fetch-glibc-sysroot.sh: unknown architecture '$arch'" >&2; exit 1 ;;
esac
url="https://archive.debian.org/debian/pool/main/g/glibc/$deb"

if [ -e "$dir/$probe" ]; then echo "$dir: already there"; exit 0; fi
mkdir -p "$dir"
tmp="$(mktemp -d "$dir/.fetch.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --max-time 600 -o "$tmp/$deb" "$url"
if command -v sha256sum >/dev/null 2>&1; then got="$(sha256sum < "$tmp/$deb" | cut -d' ' -f1)"
else got="$(shasum -a 256 < "$tmp/$deb" | cut -d' ' -f1)"; fi
if [ "$got" != "$sum" ]; then
  echo "fetch-glibc-sysroot.sh: SHA-256 of $deb is $got, expected $sum" >&2; exit 1
fi
(cd "$tmp" && ar x "$deb" data.tar.xz)
tar -xJf "$tmp/data.tar.xz" -C "$dir"
[ -e "$dir/$probe" ] || { echo "fetch-glibc-sysroot.sh: $probe is missing after unpacking" >&2; exit 1; }
echo "$dir: glibc 2.28 for $arch ($url, sha256 $sum)"
