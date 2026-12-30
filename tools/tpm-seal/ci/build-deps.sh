#!/usr/bin/env bash
# Builds the pinned libtpms, swtpm and tpm2-tss (ci/pins.sh) into one prefix, for the
# workflow tpm-seal (Linux). Does nothing if the prefix already holds exactly these builds
# (the workflow caches the prefix).
#
#   bash tools/tpm-seal/ci/build-deps.sh <prefix, absolute>
#
# Needs: curl, gpgv, gpg (only to read the key files), sha256sum, autoconf, automake, libtool,
# pkg-config, make, a C compiler, and the development packages listed in the workflow. Every
# archive is checked twice before it is unpacked: SHA-256 (tools/ci/fetch.sh) and the
# detached signature with the pinned key (gpgv). Installs nothing outside the prefix and
# needs no elevated rights (tpm2-tss is installed with DESTDIR, which skips its hooks that
# create the system user "tss").
set -euo pipefail

prefix="${1:?usage: build-deps.sh <prefix>}"
case "$prefix" in
  /*) ;;
  *) echo "build-deps.sh: the prefix must be an absolute path" >&2; exit 1 ;;
esac
here="$(cd "$(dirname "$0")" && pwd)"
ci="$(cd "$here/../../ci" && pwd)"
# shellcheck source=tools/tpm-seal/ci/pins.sh
. "$here/pins.sh"

want="libtpms $LIBTPMS_VERSION $LIBTPMS_SHA256; swtpm $SWTPM_VERSION $SWTPM_SHA256; tpm2-tss $TSS_VERSION $TSS_SHA256"
stamp="$prefix/.tpm-seal-deps"
if [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$want" ] && [ -x "$prefix/bin/swtpm" ] &&
   [ -f "$prefix/lib/pkgconfig/tss2-esys.pc" ]; then
  echo "build-deps.sh: $prefix already holds $want"
  exit 0
fi
rm -rf "$prefix"
mkdir -p "$prefix"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
jobs="$(nproc 2>/dev/null || echo 2)"

# fetch_verified <name> <url> <sha256> <sig url> <sig sha256> <key fingerprint> <out>
fetch_verified() {
  local name="$1" url="$2" sum="$3" sigurl="$4" sigsum="$5" fpr="$6" out="$7"
  local keyfile got
  bash "$ci/fetch.sh" "$url" "$sum" "$out"
  bash "$ci/fetch.sh" "$sigurl" "$sigsum" "$out.asc"
  keyfile="$(ls "$here"/keys/*-"$fpr".asc)"
  # The key file must hold exactly the pinned primary key.
  got="$(gpg --batch --quiet --no-default-keyring --show-keys --with-colons "$keyfile" |
         awk -F: '$1 == "pub" { p = 1; next } p && $1 == "fpr" { print $10; p = 0 }')"
  if [ "$got" != "$fpr" ]; then
    echo "build-deps.sh: $keyfile holds key '$got', not $fpr" >&2; exit 1
  fi
  gpg --batch --quiet --dearmor < "$keyfile" > "$work/$name.kbx"
  if ! gpgv --keyring "$work/$name.kbx" "$out.asc" "$out" 2> "$work/$name.gpgv"; then
    cat "$work/$name.gpgv" >&2
    echo "build-deps.sh: the signature of $name does not verify with $fpr" >&2; exit 1
  fi
  grep -q "using RSA key $fpr" "$work/$name.gpgv" ||
    { cat "$work/$name.gpgv" >&2; echo "build-deps.sh: $name not signed by $fpr" >&2; exit 1; }
  echo "build-deps.sh: $name: SHA-256 and signature (key $fpr) ok"
}

log() { # log <file> <command...>: run quietly, show the end of the log on failure
  local f="$1"; shift
  "$@" > "$f" 2>&1 || { tail -n 60 "$f"; echo "build-deps.sh: failed: $*" >&2; exit 1; }
}

export PKG_CONFIG_PATH="$prefix/lib/pkgconfig"

# ---- libtpms ----------------------------------------------------------------------------
fetch_verified libtpms "$LIBTPMS_URL" "$LIBTPMS_SHA256" "$LIBTPMS_SIG_URL" "$LIBTPMS_SIG_SHA256" \
  "$LIBTPMS_KEY_FPR" "$work/libtpms.tar.gz"
mkdir "$work/libtpms" && tar -xzf "$work/libtpms.tar.gz" -C "$work/libtpms" --strip-components=1
( cd "$work/libtpms"
  log "$work/libtpms-conf.log" ./autogen.sh --prefix="$prefix" --with-openssl --with-tpm2
  log "$work/libtpms-make.log" make -j"$jobs"
  log "$work/libtpms-inst.log" make install )

# ---- swtpm ------------------------------------------------------------------------------
fetch_verified swtpm "$SWTPM_URL" "$SWTPM_SHA256" "$SWTPM_SIG_URL" "$SWTPM_SIG_SHA256" \
  "$SWTPM_KEY_FPR" "$work/swtpm.tar.gz"
mkdir "$work/swtpm" && tar -xzf "$work/swtpm.tar.gz" -C "$work/swtpm" --strip-components=1
( cd "$work/swtpm"
  log "$work/swtpm-conf.log" ./autogen.sh --prefix="$prefix" --with-openssl --without-gnutls \
      --without-cuse --without-selinux --disable-tests \
      LDFLAGS="-Wl,-rpath,$prefix/lib"
  log "$work/swtpm-make.log" make -j"$jobs"
  log "$work/swtpm-inst.log" make install )

# ---- tpm2-tss ---------------------------------------------------------------------------
fetch_verified tpm2-tss "$TSS_URL" "$TSS_SHA256" "$TSS_SIG_URL" "$TSS_SIG_SHA256" \
  "$TSS_KEY_FPR" "$work/tpm2-tss.tar.gz"
mkdir "$work/tss" && tar -xzf "$work/tpm2-tss.tar.gz" -C "$work/tss" --strip-components=1
( cd "$work/tss"
  log "$work/tss-conf.log" ./configure --prefix="$prefix" --with-crypto=ossl \
      --disable-fapi --disable-policy --disable-doxygen-doc --disable-tcti-spi-helper \
      --disable-tcti-spi-ltt2go --disable-tcti-spidev --disable-tcti-spi-ftdi \
      --disable-tcti-i2c-helper --disable-tcti-i2c-ftdi \
      --with-udevrulesdir="$prefix/lib/udev/rules.d" \
      --with-sysusersdir="$prefix/lib/sysusers.d" --with-tmpfilesdir="$prefix/lib/tmpfiles.d" \
      --with-runstatedir="$prefix/run" \
      LDFLAGS="-Wl,-rpath,$prefix/lib"
  log "$work/tss-make.log" make -j"$jobs"
  # DESTDIR=/ : the install hooks of tpm2-tss that would create the user "tss" and system
  # directories run only without DESTDIR.
  log "$work/tss-inst.log" make install DESTDIR=/ )

"$prefix/bin/swtpm" --version
pkg-config --modversion tss2-esys
[ "$(pkg-config --modversion tss2-esys)" = "$TSS_VERSION" ] ||
  { echo "build-deps.sh: tss2-esys is not $TSS_VERSION" >&2; exit 1; }
echo "$want" > "$stamp"
