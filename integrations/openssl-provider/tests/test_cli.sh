#!/bin/bash
# ncprovider tests - the openssl command line: loading through -provider and through an
# openssl.cnf, key and certificate generation, and real TLS 1.3 (and, with OpenSSL >= 4.1,
# DTLS 1.3) connections between
# "openssl s_server" and "openssl s_client" where one side is configured to use ncprovider and
# the other side is the stock OpenSSL (needs OpenSSL >= 3.5 for the stock side; with older
# versions both sides use ncprovider and the skipped part is reported).
#
# usage: test_cli.sh <directory with ncprovider.so> [openssl binary] [work directory]
# The in-process test (test_tls) is the one that proves, with the provider's operation
# counters, which implementation ran; this script shows the same through the command line.
set -u
MOD=$(cd "$1" && pwd)
OPENSSL=${2:-openssl}
WORK=${3:-$(mktemp -d)}
mkdir -p "$WORK"
cd "$WORK" || exit 2
fail=0; skip=0; n=0
ok()   { n=$((n+1)); echo "ok   $*"; }
bad()  { n=$((n+1)); fail=$((fail+1)); echo "FAIL $*"; }
skipm(){ skip=$((skip+1)); echo "SKIP: $*"; }
check(){ if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }

EXT=so; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXT=dll;; Darwin) EXT=dylib;; esac
VER=$($OPENSSL version | awk '{print $2}')
echo "openssl binary: $OPENSSL ($VER), module: $MOD/ncprovider.$EXT"

# ---- configuration files ----
# nc.cnf: default provider + ncprovider, and the preference "?provider=ncprovider"
cat > nc.cnf <<EOF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
alg_section = evp_properties
[provider_sect]
default = default_sect
ncprovider = ncprovider_sect
[default_sect]
activate = 1
[ncprovider_sect]
activate = 1
module = $MOD/ncprovider.$EXT
overlap = on
[evp_properties]
default_properties = ?provider=ncprovider
[req]
distinguished_name = dn
prompt = no
[dn]
CN = localhost
EOF
# stock.cnf: the default provider only
cat > stock.cnf <<EOF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
[default_sect]
activate = 1
[req]
distinguished_name = dn
prompt = no
[dn]
CN = localhost
EOF
# ncfirst.cnf: as nc.cnf, with ncprovider activated before the default provider. Where both
# providers describe a TLS group, libssl takes the protocol versions of the group from the
# provider that was loaded first: with this file from ncprovider's TLS-GROUP entries.
awk '$0 == "default = default_sect" { held = $0; next }
     { print }
     $0 == "ncprovider = ncprovider_sect" && held != "" { print held; held = "" }' nc.cnf > ncfirst.cnf
NC="env OPENSSL_CONF=$WORK/nc.cnf $OPENSSL"
NCFIRST="env OPENSSL_CONF=$WORK/ncfirst.cnf $OPENSSL"
STOCK="env OPENSSL_CONF=$WORK/stock.cnf $OPENSSL"

# ---- 1. loading ----
check "load with -provider-path/-provider" \
  "$STOCK list -providers -provider-path '$MOD' -provider ncprovider -provider default | grep -q 'libnewciphers provider'"
check "load through openssl.cnf" "$NC list -providers | grep -q 'libnewciphers provider'"
check "stock configuration does not load it" "! $STOCK list -providers | grep -q libnewciphers"
check "KEM algorithms listed" "$NC list -kem-algorithms | grep -q 'HQC-1 @ ncprovider'"
check "overlap = on: ML-KEM-768 offered" "$NC list -kem-algorithms | grep -q 'ML-KEM-768.*@ ncprovider'"
CMDLINE="list -kem-algorithms -provider-path $MOD -provider ncprovider -provider default"
check "NCPROVIDER_OVERLAP=on with -provider: ML-KEM-768 offered"   "env NCPROVIDER_OVERLAP=on $STOCK $CMDLINE | grep -q 'ML-KEM-768.*@ ncprovider'"
check "NCPROVIDER_OVERLAP=off with -provider: only HQC and X-Wing"   "env NCPROVIDER_OVERLAP=off $STOCK $CMDLINE | grep -q 'X-Wing @ ncprovider' && ! env NCPROVIDER_OVERLAP=off $STOCK $CMDLINE | grep -q 'ML-KEM-768.*@ ncprovider'"
check "NCPROVIDER_OVERLAP=bogus: the provider refuses to load"   "! env NCPROVIDER_OVERLAP=bogus $STOCK $CMDLINE"
check "signature algorithms listed" "$NC list -signature-algorithms | grep -q 'ncprovider'"

native_pq=0
$STOCK list -kem-algorithms 2>/dev/null | grep -q 'X25519MLKEM768' && native_pq=1
tls_sigalg=0
case "$VER" in 3.0.*|3.1.*) ;; *) tls_sigalg=1;; esac

# ---- 2. keys and certificates ----
check "genpkey ML-DSA-65 (PKCS#8 PEM)" "$NC genpkey -algorithm ML-DSA-65 -out mldsa.key && grep -q 'BEGIN PRIVATE KEY' mldsa.key"
check "pkey -pubout" "$NC pkey -in mldsa.key -pubout -out mldsa.pub && grep -q 'BEGIN PUBLIC KEY' mldsa.pub"
check "pkey -text" "$NC pkey -in mldsa.key -noout -text | grep -q 'ML-DSA-65 Private Key (ncprovider)'"
check "req -x509 with the ML-DSA-65 key" "$NC req -x509 -new -config nc.cnf -key mldsa.key -days 2 -out mldsa.crt"
check "verify the certificate (ncprovider)" "$NC verify -CAfile mldsa.crt mldsa.crt"
check "genpkey SLH-DSA-SHA2-128f + self-signed certificate" \
  "$NC genpkey -algorithm SLH-DSA-SHA2-128f -out slh.key && $NC req -x509 -new -config nc.cnf -key slh.key -days 2 -out slh.crt && $NC verify -CAfile slh.crt slh.crt"
check "genpkey ML-KEM-768 + pubout" "$NC genpkey -algorithm ML-KEM-768 -out mlkem.key && $NC pkey -in mlkem.key -pubout -out mlkem.pub"
# A request for an encrypted key must never end in a clear-text key file: either OpenSSL
# encrypts it or the command fails.
rm -f enc.key
$NC genpkey -algorithm ML-DSA-44 -aes256 -pass pass:secret -out enc.key >/dev/null 2>&1; rc=$?
if [ -s enc.key ] && grep -q 'BEGIN PRIVATE KEY' enc.key; then
  bad "genpkey -aes256 wrote an UNENCRYPTED private key"
elif [ $rc = 0 ] && grep -q 'BEGIN ENCRYPTED PRIVATE KEY' enc.key; then
  ok "genpkey -aes256: encrypted PKCS#8 written"
else
  ok "genpkey -aes256: refused (exit code $rc), no clear-text key written"
fi
# The supported way to an encrypted key file: OpenSSL's pkcs8 command around this provider's
# PKCS#8 encoder; reading it back goes through OpenSSL's decryption and this provider's decoder.
check "pkcs8 -topk8: encrypted PKCS#8 written"   "$NC pkcs8 -topk8 -in mldsa.key -passout pass:secret -out mldsa.enc && grep -q 'BEGIN ENCRYPTED PRIVATE KEY' mldsa.enc"
check "encrypted PKCS#8 read back by ncprovider"   "$NC pkey -in mldsa.enc -passin pass:secret -pubout | cmp -s - mldsa.pub && $NC pkey -in mldsa.enc -passin pass:secret -noout -text | grep -q '(ncprovider)'"
check "wrong passphrase is refused" "! $NC pkey -in mldsa.enc -passin pass:wrong -noout"
echo "data to sign" > msg.txt
check "pkeyutl sign/verify (ML-DSA-65)" \
  "$NC pkeyutl -sign -inkey mldsa.key -in msg.txt -out msg.sig && $NC pkeyutl -verify -pubin -inkey mldsa.pub -in msg.txt -sigfile msg.sig"
if [ $native_pq = 1 ]; then
  check "stock OpenSSL verifies the ML-DSA certificate made with ncprovider" "$STOCK verify -CAfile mldsa.crt mldsa.crt"
  check "stock OpenSSL verifies the SLH-DSA certificate made with ncprovider" "$STOCK verify -CAfile slh.crt slh.crt"
  check "stock OpenSSL verifies the pkeyutl signature" "$STOCK pkeyutl -verify -pubin -inkey mldsa.pub -in msg.txt -sigfile msg.sig"
  check "stock OpenSSL reads the ML-KEM private key" "$STOCK pkey -in mlkem.key -noout"
  check "ncprovider verifies a certificate made by stock OpenSSL" \
    "$STOCK genpkey -algorithm ML-DSA-44 -out n.key && $STOCK req -x509 -new -config stock.cnf -key n.key -days 2 -out n.crt && $NC verify -CAfile n.crt n.crt"
else
  skipm "cross-checks of keys/certificates/signatures with stock OpenSSL need OpenSSL >= 3.5 (this is $VER)"
fi
# classical certificate for the key-exchange tests (default provider)
check "ECDSA P-256 certificate (default provider)" \
  "$STOCK req -x509 -new -config stock.cnf -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ec.key -days 2 -out ec.crt"

# ---- 3. TLS 1.3 and DTLS 1.3 connections ----
port=$((20000 + RANDOM % 20000))
# tls <description> <server cmd> <client cmd> <cert> <key> <group> [protocol option] [more options for both sides]
# protocol option: -tls1_3 (default) or -dtls1_3
tls() {
  local desc=$1 scmd=$2 ccmd=$3 cert=$4 key=$5 group=$6 proto=${7:--tls1_3} more=${8:-} out spid data=0 want
  # The further options for both sides, one word per blank-separated part of $more. The
  # ${extra[@]+...} form expands an empty array also under "set -u" in bash before 4.4.
  local -a extra=()
  read -r -a extra <<< "$more"
  # The port is a guess. If another process holds it, s_server cannot bind: take another one
  # (three attempts).
  for _ in 1 2 3; do
    port=$((port+1))
    if [ "$proto" = -dtls1_3 ]; then
      # s_server refuses -rev (and -www) with DTLS. Plain mode: it prints what the client sends
      # and sends what it reads from its standard input, here a FIFO that this shell holds
      # open for reading and writing (no end-of-file, no blocking) with one line in it.
      rm -f server.in; mkfifo server.in
      exec 9<>server.in
      echo "pong" >&9
      $scmd s_server -accept "$port" -naccept 1 "$proto" -groups "$group" -cert "$cert" -key "$key" ${extra[@]+"${extra[@]}"} <&9 > server.out 2>&1 &
      spid=$!
      # UDP has no connection that could be refused: give the server time to open its socket
      sleep 1
    else
      $scmd s_server -accept "$port" -naccept 1 "$proto" -groups "$group" -cert "$cert" -key "$key" ${extra[@]+"${extra[@]}"} -rev > server.out 2>&1 &
      spid=$!
    fi
    out=""
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
      grep -q "unable to bind" server.out && break
      out=$( (echo "ping"; sleep 1) | $ccmd s_client -connect "127.0.0.1:$port" "$proto" -groups "$group" -CAfile "$cert" ${extra[@]+"${extra[@]}"} 2>&1)
      echo "$out" | grep -q "CONNECTED" && break
      sleep 0.3
    done
    kill $spid 2>/dev/null; wait $spid 2>/dev/null
    [ "$proto" = -dtls1_3 ] && exec 9<&-
    grep -q "unable to bind" server.out || break
    echo "info: port $port is in use, trying another one"
    port=$((port + 100 + RANDOM % 100))
  done
  echo "$out" > client.out
  # application data: TLS: came back reversed. DTLS: the client's line arrived at the server and
  # the server's line at the client.
  if [ "$proto" = -dtls1_3 ]; then
    grep -q "^ping" server.out && echo "$out" | grep -q "^pong" && data=1
    want=DTLSv1.3
  else
    echo "$out" | grep -q "^gnip" && data=1
    want=TLSv1.3
  fi
  # handshake complete, certificate verified, application data exchanged
  if echo "$out" | grep -q "Verify return code: 0 (ok)" && [ $data = 1 ] \
     && echo "$out" | grep -q "$want"; then
    # newer s_client prints the group; if it does, it must be the expected one
    if echo "$out" | grep -qi "group:" && ! echo "$out" | grep -i "group:" | grep -qi "$group"; then
      bad "$desc: negotiated group is not $group"
    else
      ok "$desc ($(echo "$out" | grep -iE 'Negotiated TLS1.3 group|Peer signature type' | tr -s ' \n' ' '))"
    fi
  else
    bad "$desc"; tail -5 client.out; tail -5 server.out
  fi
}
for g in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024; do
  if [ $native_pq = 1 ]; then
    tls "$g: s_server=ncprovider, s_client=stock" "$NC" "$STOCK" ec.crt ec.key $g
    tls "$g: s_server=stock, s_client=ncprovider" "$STOCK" "$NC" ec.crt ec.key $g
  else
    tls "$g: s_server=ncprovider, s_client=ncprovider" "$NC" "$NC" ec.crt ec.key $g
  fi
done
[ $native_pq = 1 ] || skipm "TLS connections against stock OpenSSL's own hybrid groups need OpenSSL >= 3.5 (this is $VER)"
if [ $tls_sigalg = 1 ]; then
  if [ $native_pq = 1 ]; then
    tls "ML-DSA-65 certificate: s_server=ncprovider, s_client=stock" "$NC" "$STOCK" mldsa.crt mldsa.key X25519MLKEM768
    tls "ML-DSA-44 certificate: s_server=stock, s_client=ncprovider" "$STOCK" "$NC" n.crt n.key X25519MLKEM768
  else
    tls "ML-DSA-65 certificate: s_server=ncprovider, s_client=ncprovider" "$NC" "$NC" mldsa.crt mldsa.key X25519MLKEM768
    skipm "ML-DSA certificates against stock OpenSSL need OpenSSL >= 3.5 (this is $VER)"
  fi
else
  skipm "ML-DSA certificates in TLS need provider signature algorithms, OpenSSL >= 3.2 (this is $VER)"
fi

# ---- SLH-DSA certificates in TLS 1.3 (OpenSSL >= 3.2) ----
# SignatureScheme names and code points of draft-reddy-tls-slhdsa-02. Stock OpenSSL has them
# from 4.1 on; "openssl list -tls-signature-algorithms" (OpenSSL >= 3.5) shows whether.
native_slh=0
$STOCK list -tls-signature-algorithms 2>/dev/null | grep -q slhdsa_sha2_128f && native_slh=1
if [ $tls_sigalg = 1 ]; then
  if $STOCK list -help 2>&1 | grep -q -- '-tls-signature-algorithms'; then
    # (where stock OpenSSL has them as well, the list names each of them twice)
    check "ncprovider's twelve SLH-DSA signature schemes are known to libssl" \
      "[ \$($NC list -tls-signature-algorithms | tr ':' '\n' | grep '^slhdsa_' | sort -u | wc -l) = 12 ]"
  fi
  # default signature algorithm lists on both sides
  tls "SLH-DSA-SHA2-128f certificate: s_server=ncprovider, s_client=ncprovider" "$NC" "$NC" slh.crt slh.key X25519MLKEM768
  # both sides restricted to the one scheme. OpenSSL 3.2 to 3.4 know a provider's scheme by
  # its algorithm name only, 3.5 and later by its SignatureScheme name.
  slhname=slhdsa_sha2_128f
  case "$VER" in 3.2.*|3.3.*|3.4.*) slhname=SLH-DSA-SHA2-128f;; esac
  tls "SLH-DSA-SHA2-128f certificate, -sigalgs $slhname: both ncprovider" "$NC" "$NC" slh.crt slh.key X25519MLKEM768 -tls1_3 "-sigalgs $slhname"
  if [ $native_slh = 1 ]; then
    # stock OpenSSL >= 4.1 offers its own SLH-DSA schemes by default as well: once without
    # and once with -sigalgs
    tls "SLH-DSA-SHA2-128f certificate: s_server=ncprovider, s_client=stock (default lists)" "$NC" "$STOCK" slh.crt slh.key X25519MLKEM768
    tls "SLH-DSA-SHA2-128f certificate: s_server=ncprovider, s_client=stock" "$NC" "$STOCK" slh.crt slh.key X25519MLKEM768 -tls1_3 "-sigalgs slhdsa_sha2_128f"
    check "stock OpenSSL: SLH-DSA-SHAKE-192f key and certificate" \
      "$STOCK genpkey -algorithm SLH-DSA-SHAKE-192f -out ns.key && $STOCK req -x509 -new -config stock.cnf -key ns.key -days 2 -out ns.crt"
    tls "SLH-DSA-SHAKE-192f certificate: s_server=stock, s_client=ncprovider" "$STOCK" "$NC" ns.crt ns.key X25519MLKEM768 -tls1_3 "-sigalgs slhdsa_shake_192f"
  else
    skipm "SLH-DSA certificates against stock OpenSSL need its own SLH-DSA signature schemes, OpenSSL >= 4.1 (this is $VER)"
  fi
else
  skipm "SLH-DSA certificates in TLS need provider signature algorithms, OpenSSL >= 3.2 (this is $VER)"
fi

# ---- 4. DTLS 1.3 (OpenSSL >= 4.1): the same groups and ML-DSA certificates over UDP ----
if $STOCK s_client -help 2>&1 | grep -q -- '-dtls1_3'; then
  for g in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024; do
    tls "DTLS 1.3 $g: s_server=ncprovider, s_client=stock" "$NC" "$STOCK" ec.crt ec.key $g -dtls1_3
    tls "DTLS 1.3 $g: s_server=stock, s_client=ncprovider" "$STOCK" "$NC" ec.crt ec.key $g -dtls1_3
  done
  tls "DTLS 1.3 SecP384r1MLKEM1024: both ncprovider, link MTU 576" "$NC" "$NC" ec.crt ec.key SecP384r1MLKEM1024 -dtls1_3 "-mtu 576"
  # ncprovider's own TLS-GROUP entries in force (see ncfirst.cnf above; "openssl list
  # -providers" sorts by name and does not show the order). With a provider that declares
  # its groups as "not for DTLS" these three connections fail.
  tls "DTLS 1.3 X25519MLKEM768: both ncprovider, loaded before the default provider" "$NCFIRST" "$NCFIRST" ec.crt ec.key X25519MLKEM768 -dtls1_3
  tls "DTLS 1.3 SecP384r1MLKEM1024: s_server=ncprovider (loaded first), s_client=stock" "$NCFIRST" "$STOCK" ec.crt ec.key SecP384r1MLKEM1024 -dtls1_3
  tls "DTLS 1.3 SecP256r1MLKEM768: s_server=stock, s_client=ncprovider (loaded first)" "$STOCK" "$NCFIRST" ec.crt ec.key SecP256r1MLKEM768 -dtls1_3
  tls "DTLS 1.3 ML-DSA-65 certificate: s_server=ncprovider, s_client=stock" "$NC" "$STOCK" mldsa.crt mldsa.key X25519MLKEM768 -dtls1_3
  tls "DTLS 1.3 ML-DSA-44 certificate: s_server=stock, s_client=ncprovider" "$STOCK" "$NC" n.crt n.key X25519MLKEM768 -dtls1_3
  tls "DTLS 1.3 SLH-DSA-SHA2-128f certificate: s_server=ncprovider, s_client=stock" "$NC" "$STOCK" slh.crt slh.key X25519MLKEM768 -dtls1_3 "-sigalgs slhdsa_sha2_128f"
  tls "DTLS 1.3 SLH-DSA-SHAKE-192f certificate: s_server=stock, s_client=ncprovider" "$STOCK" "$NC" ns.crt ns.key X25519MLKEM768 -dtls1_3 "-sigalgs slhdsa_shake_192f"
else
  skipm "DTLS 1.3 connections need OpenSSL >= 4.1 (this is $VER; its s_client has no -dtls1_3)"
fi

echo "test_cli: $n checks, $fail failed, $skip skipped parts (OpenSSL $VER)"
[ $fail = 0 ]
