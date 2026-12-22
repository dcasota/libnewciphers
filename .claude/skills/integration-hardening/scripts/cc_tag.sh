#!/usr/bin/env bash
# Prints "tag=<suffix>" for the cache key of an OpenSSL build (GitHub step output).
#
#   bash cc_tag.sh [<compiler>]
#
# Without a compiler (the plain builds, made with OpenSSL's default compiler) the suffix is
# empty, so that the key is the one the job openssl-provider of ci.yml uses for the same build.
# With a compiler (the instrumented builds) it is "-<name><major version>", for example
# "-clang18": a sanitizer runtime of another major version must not meet a cached libcrypto.
set -euo pipefail
cc="${1:-}"
if [ -z "$cc" ]; then echo "tag="; exit 0; fi
major="$("$cc" -dumpversion | cut -d. -f1)"
case "$major" in ''|*[!0-9]*) echo "cc_tag.sh: no version from $cc -dumpversion" >&2; exit 1 ;; esac
echo "tag=-$(basename "$cc")$major"
