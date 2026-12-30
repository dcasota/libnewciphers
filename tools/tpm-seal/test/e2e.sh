#!/usr/bin/env bash
# End-to-end test of tools/tpm-seal against swtpm (never against a real TPM).
#
#   bash tools/tpm-seal/test/e2e.sh <tpm-seal> <tpm-seal-testhelper> <libnewciphers root>
#
# Starts its own swtpm (from PATH, or $SWTPM) on 127.0.0.1 only, port $TPMSEAL_TEST_PORT
# (default 2321) and the next one, with a fresh state directory under a temporary directory,
# and stops it at the end. Every case prints "ok" or "FAIL"; the exit status is 1 if one failed.
set -uo pipefail

abs() { (cd "$(dirname "$1")" && printf '%s/%s\n' "$(pwd)" "$(basename "$1")"); }
tool="$(abs "${1:?usage: e2e.sh <tpm-seal> <tpm-seal-testhelper> <libnewciphers root>}")"
helper="$(abs "${2:?usage: e2e.sh <tpm-seal> <tpm-seal-testhelper> <libnewciphers root>}")"
root="$(cd "${3:?usage: e2e.sh <tpm-seal> <tpm-seal-testhelper> <libnewciphers root>}" && pwd)"
swtpm="${SWTPM:-swtpm}"
port="${TPMSEAL_TEST_PORT:-2321}"
tcti="swtpm:host=127.0.0.1,port=$port"

umask 077
work="$(mktemp -d)"
state="$work/state"
mkdir "$state"
bad=0
pid=""

start_tpm() {
  rm -f "$work/swtpm.pid"
  "$swtpm" socket --tpm2 --tpmstate dir="$state" \
    --server type=tcp,bindaddr=127.0.0.1,port="$port" \
    --ctrl type=tcp,bindaddr=127.0.0.1,port="$((port + 1))" \
    --flags not-need-init,startup-clear --pid file="$work/swtpm.pid" \
    --log file="$work/swtpm.log" --daemon || { echo "cannot start swtpm"; exit 1; }
  for _ in $(seq 1 50); do
    [ -s "$work/swtpm.pid" ] && break
    sleep 0.1
  done
  pid="$(cat "$work/swtpm.pid" 2>/dev/null || true)"
  [ -n "$pid" ] || { echo "swtpm did not start"; cat "$work/swtpm.log"; exit 1; }
}
stop_tpm() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    pid=""
  fi
}
cleanup() { stop_tpm; rm -rf "$work"; }
trap cleanup EXIT

ok()   { echo "ok   $*"; }
fail() { echo "FAIL $*"; bad=1; }

# run <name> <expect: 0 | fail> <stderr must contain, or ""> -- <command...>
# Standard output of tpm-seal must be empty in every case: it never prints a secret, or anything.
run() {
  local name="$1" expect="$2" want="$3"
  shift 4
  "$@" > "$work/out" 2> "$work/err"
  local st=$?
  if [ -s "$work/out" ]; then
    fail "$name: wrote to standard output"; return
  fi
  if [ "$expect" = 0 ] && [ "$st" -ne 0 ]; then
    fail "$name: exit $st, expected success"; sed 's/^/     /' "$work/err"; return
  fi
  if [ "$expect" = fail ] && [ "$st" -eq 0 ]; then
    fail "$name: succeeded, expected a failure"; return
  fi
  if [ -n "$want" ] && ! grep -q -F -- "$want" "$work/err"; then
    fail "$name: message without '$want'"; sed 's/^/     /' "$work/err"; return
  fi
  ok "$name"
}

ts() { "$tool" "$@" --tcti "$tcti"; }

start_tpm
cd "$work" || exit 1

# A real private key: ML-KEM-1024 in PKCS#8 (seed and expanded key), from the OpenSSL 3.5.8
# vectors of the repository, converted from PEM to DER (the file is stored with CRLF line ends).
sed '/-----/d' "$root/tests/kat/keys/openssl-3.5.8/mlkem_1024_both.pem" | tr -d '\r\n' |
  base64 -d > key.der || { echo "cannot convert the PEM key"; exit 1; }
head -c 64 /dev/urandom > opaque.bin
printf 'correct horse battery staple\n' > auth
printf 'wrong\n' > auth.wrong

# ---- seal, check, wrap and unwrap ---------------------------------------------------------
run "seal without auth (sha256:0,2,4,7)" 0 "sealed" -- ts seal --pcrs sha256:0,2,4,7 --out kek.tpm
mode="$(stat -c %a kek.tpm)"
if [ "$mode" = 600 ]; then ok "sealed file has mode 600"; else fail "sealed file has mode $mode"; fi
run "check" 0 "can be unsealed" -- ts check --sealed kek.tpm
run "wrap PKCS#8 ML-KEM-1024 key" 0 "wrapped" -- ts wrap --sealed kek.tpm --in key.der --out key.wrapped --key-id test-key --kek-id tpm-kek
run "unwrap" 0 "unwrapped" -- ts unwrap --sealed kek.tpm --in key.wrapped --out key.out
if cmp -s key.der key.out; then ok "PKCS#8 round trip is byte-identical"; else fail "PKCS#8 round trip differs"; fi
mode="$(stat -c %a key.out)"
if [ "$mode" = 600 ]; then ok "unwrapped key has mode 600"; else fail "unwrapped key has mode $mode"; fi
run "wrap opaque 64 octets" 0 "wrapped" -- ts wrap --sealed kek.tpm --in opaque.bin --out opaque.wrapped --form opaque
run "unwrap opaque" 0 "unwrapped" -- ts unwrap --sealed kek.tpm --in opaque.wrapped --out opaque.out
if cmp -s opaque.bin opaque.out; then ok "opaque round trip is byte-identical"; else fail "opaque round trip differs"; fi
run "existing output is not overwritten" fail "exists" -- ts unwrap --sealed kek.tpm --in key.wrapped --out key.out
run "PKCS#8 form refuses non-PKCS#8 input" fail "not a PKCS#8" -- ts wrap --sealed kek.tpm --in opaque.bin --out x.wrapped
run "a second seal is a different KEK" 0 "sealed" -- ts seal --pcrs sha256:0,2,4,7 --out kek2.tpm
run "container of KEK 1 does not unwrap with KEK 2" fail "nc_keys_unwrap failed" -- ts unwrap --sealed kek2.tpm --in key.wrapped --out y.out

# ---- authorization value ------------------------------------------------------------------
run "seal with auth" 0 "sealed" -- ts seal --pcrs sha256:0,2,4,7 --out kek-auth.tpm --auth-file auth
run "check with auth" 0 "can be unsealed" -- ts check --sealed kek-auth.tpm --auth-file auth
# shellcheck disable=SC2016 # $0 and $1 are expanded by the inner sh, on purpose
run "check with auth from standard input" 0 "can be unsealed" -- sh -c '"$0" check --sealed kek-auth.tpm --auth-file - --tcti "$1" < auth' "$tool" "$tcti"
run "wrap with auth" 0 "wrapped" -- ts wrap --sealed kek-auth.tpm --in key.der --out key-a.wrapped --auth-file auth
run "unwrap with auth" 0 "unwrapped" -- ts unwrap --sealed kek-auth.tpm --in key-a.wrapped --out key-a.out --auth-file auth
if cmp -s key.der key-a.out; then ok "round trip with auth is byte-identical"; else fail "round trip with auth differs"; fi
run "wrong auth value fails" fail "wrong authorization value" -- ts check --sealed kek-auth.tpm --auth-file auth.wrong
run "missing auth value fails" fail "give --auth-file" -- ts check --sealed kek-auth.tpm
run "auth value on a file sealed without one fails" fail "leave --auth-file out" -- ts check --sealed kek.tpm --auth-file auth
run "correct auth still works after one failure" 0 "can be unsealed" -- ts check --sealed kek-auth.tpm --auth-file auth

# ---- storage parent -----------------------------------------------------------------------
"$helper" "$tcti" mkparent aes128 0x81000010 || fail "helper: AES-128 parent"
"$helper" "$tcti" mkparent aes256 0x81000011 || fail "helper: AES-256 parent"
run "parent with AES-128 is refused" fail "not AES-256-CFB" -- ts seal --pcrs sha256:23 --out p128.tpm --parent 0x81000010
if [ -e p128.tpm ]; then fail "a file was written for the refused parent"; else ok "nothing written for the refused parent"; fi
run "persistent P-384/AES-256 parent, PCR 23" 0 "sealed" -- ts seal --pcrs sha256:23 --out kek-p.tpm --parent 0x81000011
run "check (persistent parent)" 0 "can be unsealed" -- ts check --sealed kek-p.tpm

# ---- modified sealed files ----------------------------------------------------------------
cp kek.tpm tampered.tpm
size="$(stat -c %s tampered.tpm)"
printf '\001' | dd of=tampered.tpm bs=1 seek="$((size - 1))" conv=notrunc status=none
run "modified private area fails" fail "" -- ts check --sealed tampered.tpm
head -c "$((size - 1))" kek.tpm > truncated.tpm
run "truncated file fails" fail "malformed" -- ts check --sealed truncated.tpm

# ---- PCR policy ---------------------------------------------------------------------------
"$helper" "$tcti" extend sha256 7 || fail "helper: extend PCR 7"
run "unseal fails after PCR 7 was extended" fail "policy is not satisfied" -- ts check --sealed kek.tpm
run "unwrap fails after PCR 7 was extended" fail "policy is not satisfied" -- ts unwrap --sealed kek.tpm --in key.wrapped --out z.out
if [ -e z.out ]; then fail "a key file was written after the failed unseal"; else ok "no key file after the failed unseal"; fi
run "auth file: also fails after PCR 7 was extended" fail "policy is not satisfied" -- ts check --sealed kek-auth.tpm --auth-file auth
run "PCR 23 selection is not affected by PCR 7" 0 "can be unsealed" -- ts check --sealed kek-p.tpm

# ---- restart of the TPM: PCRs back to their initial values, seeds and persistent keys kept ----
stop_tpm
start_tpm
run "after a TPM restart the PCR policy holds again" 0 "can be unsealed" -- ts check --sealed kek.tpm
run "unwrap after restart" 0 "unwrapped" -- ts unwrap --sealed kek.tpm --in key.wrapped --out key-r.out
if cmp -s key.der key-r.out; then ok "round trip after restart is byte-identical"; else fail "round trip after restart differs"; fi

# ---- command line -------------------------------------------------------------------------
run "SHA-1 bank refused" fail "SHA-1 is refused" -- ts seal --pcrs sha1:0 --out s1.tpm
run "empty PCR list refused" fail "no default PCR selection" -- ts seal --pcrs sha256: --out s2.tpm
run "--pcrs is required" fail "--pcrs is required" -- ts seal --out s3.tpm
run "PCR 24 refused" fail "0 .. 23" -- ts seal --pcrs sha256:24 --out s4.tpm
run "unknown TCTI refused" fail "unknown interface" -- "$tool" check --sealed kek.tpm --tcti tabrmd
run "option a command does not take is refused" fail "does not take" -- ts check --sealed kek.tpm --pcrs sha256:0

if [ "$bad" -ne 0 ]; then
  echo "swtpm log:"; sed 's/^/     /' "$work/swtpm.log" 2>/dev/null | tail -n 40
  exit 1
fi
echo "all tpm-seal end-to-end cases passed"
