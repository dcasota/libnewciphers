#!/usr/bin/env bash
# Downloads one file over HTTPS and keeps it only if its SHA-256 is the expected one.
#
#   bash tools/ci/fetch.sh <https url> <sha256, 64 hex digits> <output file>
#
# Every tool the CI workflow downloads goes through this script: the pinned SHA-256 in the
# workflow is the trust anchor, a changed download fails here. Redirects are followed, but only
# to HTTPS. Needs curl and sha256sum or shasum.
set -euo pipefail

url="${1:?usage: fetch.sh <https url> <sha256> <output file>}"
want="${2:?usage: fetch.sh <https url> <sha256> <output file>}"
out="${3:?usage: fetch.sh <https url> <sha256> <output file>}"

case "$url" in
  https://*) ;;
  *) echo "fetch.sh: not an https URL: $url" >&2; exit 1 ;;
esac
case "$want" in
  *[!0-9a-f]*) echo "fetch.sh: the SHA-256 must be 64 lower-case hex digits" >&2; exit 1 ;;
esac
if [ "${#want}" -ne 64 ]; then
  echo "fetch.sh: the SHA-256 must be 64 lower-case hex digits" >&2; exit 1
fi

tmp="$out.part"
rm -f "$tmp"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
     --tlsv1.2 --retry 3 --retry-delay 5 --output "$tmp" "$url"

if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$tmp")"
else
  got="$(shasum -a 256 "$tmp")"
fi
# sha256sum puts a backslash in front of the line for a file name that contains one (Windows).
got="${got#\\}"
got="${got%% *}"

if [ "$got" != "$want" ]; then
  rm -f "$tmp"
  echo "fetch.sh: SHA-256 mismatch for $url" >&2
  echo "  expected $want" >&2
  echo "  got      $got" >&2
  exit 1
fi
mv "$tmp" "$out"
echo "fetch.sh: $out, SHA-256 ok"
