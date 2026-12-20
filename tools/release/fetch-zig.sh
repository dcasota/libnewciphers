#!/usr/bin/env bash
# Downloads the pinned zig release for THIS machine from ziglang.org, checks its SHA-256 and
# unpacks it. Prints the path of the zig executable on the last line.
#
#   bash tools/release/fetch-zig.sh <dir> [<host>]
#
# <host> (default: detected) is one of
#   x86_64-linux aarch64-linux x86_64-windows aarch64-windows x86_64-macos aarch64-macos
#
# The SHA-256 values are the "shasum" fields of https://ziglang.org/download/index.json for
# 0.17.1 (release date 2026-11-02), copied on 2026-12-19. The pin is the trust anchor: a
# changed download fails here. (ziglang.org also publishes minisign signatures, *.minisig;
# they are not checked by this script.)
# Changing the zig version means: new values here, NC_ZIG_VERSION_PINNED in build.sh, and a
# complete re-run of the tests and of the constant-time checks (see README.md).
# Needs: curl, tar with xz support (Linux, macOS); on Windows unzip, Python or the tar of
# Windows; sha256sum or shasum.
set -euo pipefail

ZIG_VERSION="0.17.1"
dir="${1:?usage: fetch-zig.sh <dir> [<host>]}"
host="${2:-}"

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

if [ -z "$host" ]; then
  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    MINGW*|MSYS*|CYGWIN*) os=windows ;;
    *) echo "fetch-zig.sh: unknown system $(uname -s); pass the host as second argument" >&2; exit 1 ;;
  esac
  arch="$(uname -m)"
  if [ "$os" = windows ]; then
    case "$(win_machine_arch)" in
      ARM64|arm64|aarch64) arch=aarch64 ;;
      AMD64|amd64|X64|x64|x86_64) arch=x86_64 ;;
    esac
  fi
  case "$arch" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) echo "fetch-zig.sh: unknown architecture $arch" >&2; exit 1 ;;
  esac
  host="$arch-$os"
fi

case "$host" in
  x86_64-linux)    ext=tar.xz; sum=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a ;;
  aarch64-linux)   ext=tar.xz; sum=a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795 ;;
  x86_64-windows)  ext=zip;    sum=b03f477a1943673e02aca0f570e8030dffd536ce1f45cbc4d3326ec31159562e ;;
  aarch64-windows) ext=zip;    sum=4789895bdb1e312a2ea73b2a7c0a0cc8d2ab62ba6976e834a7c54cf443377c15 ;;
  x86_64-macos)    ext=tar.xz; sum=9af07b20319fbd0c92ee46ad23e81d6a782b1aaea2cfb8dcbff35f1d2c7ddbb7 ;;
  aarch64-macos)   ext=tar.xz; sum=75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d ;;
  *) echo "fetch-zig.sh: no pinned zig for host '$host'" >&2; exit 1 ;;
esac

name="zig-$host-$ZIG_VERSION"
url="https://ziglang.org/download/$ZIG_VERSION/$name.$ext"
exe="$dir/$name/zig"
[ "${host#*-}" = windows ] && exe="$exe.exe"

if [ ! -x "$exe" ]; then
  mkdir -p "$dir"
  curl -fsSL --retry 3 --max-time 900 -o "$dir/$name.$ext" "$url"
  if command -v sha256sum >/dev/null 2>&1; then got="$(sha256sum < "$dir/$name.$ext" | cut -d' ' -f1)"
  else got="$(shasum -a 256 < "$dir/$name.$ext" | cut -d' ' -f1)"; fi
  if [ "$got" != "$sum" ]; then
    echo "fetch-zig.sh: SHA-256 of $name.$ext is $got, expected $sum" >&2
    rm -f "$dir/$name.$ext"
    exit 1
  fi
  if [ "$ext" = zip ]; then
    # Git Bash on the GitHub Windows runners has no unzip: fall back to Python's zipfile
    # module, then to the tar of Windows itself (bsdtar, which reads zip archives).
    if command -v unzip >/dev/null 2>&1; then (cd "$dir" && unzip -q "$name.zip")
    elif command -v python >/dev/null 2>&1; then (cd "$dir" && python -m zipfile -e "$name.zip" .)
    elif command -v python3 >/dev/null 2>&1; then (cd "$dir" && python3 -m zipfile -e "$name.zip" .)
    elif [ -x "${SYSTEMROOT:-/c/Windows}/System32/tar.exe" ]; then
      (cd "$dir" && "${SYSTEMROOT:-/c/Windows}/System32/tar.exe" -xf "$name.zip")
    else echo "fetch-zig.sh: no tool to unpack $name.zip (unzip, python or Windows tar)" >&2; exit 1; fi
  else tar -xJf "$dir/$name.$ext" -C "$dir"; fi
  rm -f "$dir/$name.$ext"
fi
[ "$("$exe" version)" = "$ZIG_VERSION" ] || { echo "fetch-zig.sh: $exe does not report version $ZIG_VERSION" >&2; exit 1; }
echo "zig $ZIG_VERSION for $host, sha256 $sum" >&2
echo "$exe"
