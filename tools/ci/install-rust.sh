#!/usr/bin/env bash
# Installs one exact Rust release from the standalone installer of the Rust project, after
# checking the SHA-256 of the archive. Prints the directory with cargo and rustc on the last
# line.
#
#   bash tools/ci/install-rust.sh <version, e.g. 1.83.0> <sha256 of the archive> <install dir> [tools]
#
# The archive is https://static.rust-lang.org/dist/rust-<version>-x86_64-unknown-linux-gnu.tar.xz;
# its SHA-256 is published next to it (<archive>.sha256). rustup is not used: it takes the
# hashes of what it downloads from a manifest it fetches itself, so a version number alone
# would be the only pin. Installed: rustc, cargo and the standard library; no documentation.
# [tools]: optional, comma-separated, from the same archive: "rustfmt" and/or "clippy" (for
# example "rustfmt,clippy"). Anything else is refused.
# Linux x86_64 only (the runners of the Rust jobs). Needs curl, tar with xz support, sha256sum.
set -euo pipefail

ver="${1:?usage: install-rust.sh <version> <sha256> <install dir>}"
sum="${2:?usage: install-rust.sh <version> <sha256> <install dir>}"
dest="${3:?usage: install-rust.sh <version> <sha256> <install dir>}"
tools="${4:-}"
here="$(cd "$(dirname "$0")" && pwd)"

if ! [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "install-rust.sh: not a release version: $ver" >&2; exit 1
fi
if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
  echo "install-rust.sh: only Linux x86_64 has a pinned archive here" >&2; exit 1
fi

host="x86_64-unknown-linux-gnu"
components="rustc,cargo,rust-std-$host"
checks=()
if [ -n "$tools" ]; then
  IFS=, read -r -a wanted <<< "$tools"
  for t in "${wanted[@]}"; do
    case "$t" in
      rustfmt) components+=",rustfmt-preview"; checks+=("rustfmt") ;;
      clippy)  components+=",clippy-preview";  checks+=("cargo-clippy") ;;
      *) echo "install-rust.sh: unknown tool '$t' (allowed: rustfmt, clippy)" >&2; exit 1 ;;
    esac
  done
fi
name="rust-$ver-$host"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

bash "$here/fetch.sh" "https://static.rust-lang.org/dist/$name.tar.xz" "$sum" "$work/$name.tar.xz"
tar -xJf "$work/$name.tar.xz" -C "$work" --exclude="$name/rust-docs*"
"$work/$name/install.sh" --prefix="$dest" --disable-ldconfig \
    --components="$components" >/dev/null

got="$("$dest/bin/rustc" --version)"
case "$got" in
  "rustc $ver "*) ;;
  *) echo "install-rust.sh: installed compiler reports '$got', expected $ver" >&2; exit 1 ;;
esac
"$dest/bin/cargo" --version >&2
echo "$got" >&2
for t in "${checks[@]}"; do
  "$dest/bin/$t" --version >&2
done
echo "$dest/bin"
