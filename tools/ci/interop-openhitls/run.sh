#!/usr/bin/env bash
# The TLS 1.3 interoperability matrix of libnewciphers against openHiTLS, for
# .github/workflows/interop-openhitls.yml (docs/CI.md, "openHiTLS interoperability"). CI only.
#
#   bash tools/ci/interop-openhitls/run.sh <work directory>
#
# Environment (all required):
#   HITLS_BIN     the openHiTLS command-line tool (bin/hitls of build-openhitls.sh)
#   HITLS_PEER    hitls_peer, compiled from hitls_peer.c against the same build
#   NC_RUSTLS     the example interop_peer of integrations/rustls (cargo build --example)
#   OPENSSL       an openssl program (>= 3.5) that can load ncprovider
#   NCPROV_DIR    the directory with ncprovider.so
#
# libnewciphers' side is either the rustls provider (interop_peer) or the OpenSSL provider
# (openssl s_server / s_client with ncprovider loaded and preferred, the configuration of
# integrations/openssl-provider/tests/test_cli.sh). openHiTLS' side is hitls_peer (every group,
# every ML-DSA signature scheme) or its own "hitls s_server" / "hitls s_client" with their
# defaults. Every connection is over 127.0.0.1. The ML-DSA certificates are made here with the
# OpenSSL provider; nothing generated is kept.
#
# A connection passes only if the handshake completed on both sides, the negotiated group and
# the signature scheme of the server's CertificateVerify are the expected ones on every side
# that reports them (hitls_peer and interop_peer always do, openssl s_client does), and a line
# of application data went each way. The negative cases pass only if the handshake failed on
# both sides and no side reports a negotiated group (in particular no classical one).
#
# Known interoperability gaps go into KNOWN_GAPS below (case id -> reason): such a case is
# reported as "expected failure" when it fails and makes the run fail when it passes, so the
# list cannot go stale. Exit status: 0 if every case gave its expected result.
set -uo pipefail

work="${1:?usage: run.sh <work directory>}"
: "${HITLS_BIN:?}" "${HITLS_PEER:?}" "${NC_RUSTLS:?}" "${OPENSSL:?}" "${NCPROV_DIR:?}"
mkdir -p "$work"
cd "$work" || exit 2

declare -A KNOWN_GAPS=()

GROUPS_HYBRID=(X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024)
declare -A GROUP_ID=([X25519MLKEM768]=0x11ec [SecP256r1MLKEM768]=0x11eb [SecP384r1MLKEM1024]=0x11ed)
LEVELS=(44 65 87)
declare -A SCHEME_ID=([44]=0x0904 [65]=0x0905 [87]=0x0906)
TO=60

ext=so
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
module = $NCPROV_DIR/ncprovider.$ext
overlap = on
[evp_properties]
default_properties = ?provider=ncprovider
EOF
NC=(env "OPENSSL_CONF=$work/nc.cnf" "$OPENSSL")

echo "openssl: $("$OPENSSL" version)"
"${NC[@]}" list -providers | sed 's/^/  /'
if ! "${NC[@]}" list -providers | grep -q 'libnewciphers provider'; then
  echo "::error::ncprovider is not loaded"; exit 1
fi

# ---- certificates: per ML-DSA level a CA and a server certificate signed by it ----------------
cat > ext.cnf <<'EOF'
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
for n in "${LEVELS[@]}"; do
  {
    "${NC[@]}" genpkey -algorithm "ML-DSA-$n" -out "ca-$n.key" &&
    "${NC[@]}" req -new -x509 -key "ca-$n.key" -days 2 -subj "/O=libnewciphers CI TEST ONLY/CN=interop CA ML-DSA-$n" \
        -config ext.cnf -extensions ca -out "ca-$n.pem" &&
    "${NC[@]}" genpkey -algorithm "ML-DSA-$n" -out "server-$n.key" &&
    "${NC[@]}" req -new -key "server-$n.key" -subj "/O=libnewciphers CI TEST ONLY/CN=localhost" \
        -config ext.cnf -out "server-$n.csr" &&
    "${NC[@]}" x509 -req -in "server-$n.csr" -CA "ca-$n.pem" -CAkey "ca-$n.key" -CAcreateserial -days 2 \
        -extfile ext.cnf -extensions server -out "server-$n.pem" &&
    "${NC[@]}" verify -CAfile "ca-$n.pem" "server-$n.pem"
  } > "certs-$n.log" 2>&1 || { cat "certs-$n.log"; echo "::error::certificate generation for ML-DSA-$n failed"; exit 1; }
  echo "certificates ML-DSA-$n: $("${NC[@]}" x509 -in "server-$n.pem" -noout -text | grep -m1 'Signature Algorithm' | sed 's/^ *//')"
done

# ---- helpers ---------------------------------------------------------------------------------
free_port() {
  python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

# wait_for <file> <extended regex> [seconds]: until a line of the file matches
wait_for() {
  local i
  for ((i = 0; i < ${3:-20} * 10; i++)); do
    grep -qE "$2" "$1" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# listen_port <file>: the port of a "listening 127.0.0.1:<port>" line
listen_port() { sed -n 's/^listening 127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p' "$1" | head -n 1; }

results=()
bad=0
n_pass=0; n_fail=0; n_xfail=0

# record <id> <ok 0|1> <detail>
record() {
  local id=$1 ok=$2 detail=$3 verdict
  if [ -n "${KNOWN_GAPS[$id]+x}" ]; then
    if [ "$ok" = 1 ]; then
      verdict="UNEXPECTED PASS (listed as a known gap: ${KNOWN_GAPS[$id]})"; bad=1; n_fail=$((n_fail + 1))
    else
      verdict="expected failure: ${KNOWN_GAPS[$id]}"; n_xfail=$((n_xfail + 1))
    fi
  elif [ "$ok" = 1 ]; then
    verdict=pass; n_pass=$((n_pass + 1))
  else
    verdict=FAIL; bad=1; n_fail=$((n_fail + 1))
  fi
  results+=("| ${id//|/ / } | $verdict | $detail |")
  echo "== $verdict: $id ($detail)"
}

show_logs() {
  local f
  for f in "$@"; do
    echo "---- $f"
    sed 's/^/  /' "$f" 2>/dev/null | head -n 60
  done
}

# check_line <file> <extended regex> <what>: appends a problem to $problems unless found
check_line() {
  if ! grep -qiE "$2" "$1"; then problems+="$3 not found in $(basename "$1"); "; fi
}

# The expected values on each kind of output, set by expect <group> <level>.
expect() {
  E_GROUP=$1; E_LEVEL=$2; E_GID=${GROUP_ID[$1]}; E_SID=${SCHEME_ID[$2]}
}
check_hitls_peer() {
  check_line "$1" "^hitls_peer: group $E_GID " "hitls_peer group $E_GID"
  check_line "$1" "^hitls_peer: signature scheme $E_SID " "hitls_peer signature scheme $E_SID"
  check_line "$1" "^hitls_peer: protocol 0x0304" "hitls_peer TLS 1.3"
  check_line "$1" "^hitls_peer: received $2" "hitls_peer application data"
}
check_rustls() {
  check_line "$1" "^nc_rustls: group .*\\($E_GID\\)$" "nc_rustls group $E_GID"
  check_line "$1" "^nc_rustls: signature scheme .*\\($E_SID\\)$" "nc_rustls signature scheme $E_SID"
  check_line "$1" "^nc_rustls: protocol TLSv1_3" "nc_rustls TLS 1.3"
  check_line "$1" "^nc_rustls: received $2" "nc_rustls application data"
}
check_s_client() {
  check_line "$1" "Negotiated TLS1\\.3 group: $E_GROUP\$" "s_client group $E_GROUP"
  check_line "$1" "Peer signature type: (mldsa$E_LEVEL|ML-DSA-$E_LEVEL)\$" "s_client peer signature type mldsa$E_LEVEL"
  check_line "$1" "Verify return code: 0 \\(ok\\)" "s_client certificate verification"
  check_line "$1" "$2" "s_client application data"
}
# openssl s_server does not print the negotiated group in every mode; if it prints one, it
# must be the expected one.
NEGOTIATED='^(hitls_peer|nc_rustls): group |Negotiated TLS1\.3 group: [^<]|Temp Key:'
check_s_server() {
  local lines
  lines=$(grep -iE "$NEGOTIATED" "$1" || true)
  if [ -n "$lines" ]; then
    printf '%s\n' "$lines" | grep -q "$E_GROUP" || problems+="s_server reports another group: $lines; "
  fi
  check_line "$1" "$2" "s_server application data"
}
# A negative case: nobody may report a negotiated group or a completed handshake, and a
# classical group in such a report is called out as a fallback.
CLASSICAL='(0x001d|0x0017|0x0018|x25519([^M0-9A-Za-z]|$)|secp256r1([^M0-9A-Za-z]|$)|secp384r1([^M0-9A-Za-z]|$)|P-256|P-384)'
check_no_handshake() {
  local f
  for f in "$@"; do
    if grep -iE "$NEGOTIATED" "$f" | grep -qiE "$CLASSICAL"; then
      problems+="CLASSICAL FALLBACK in $(basename "$f"): $(grep -iE "$NEGOTIATED" "$f" | head -n 1); "
    elif grep -qiE "$NEGOTIATED|^CIPHER is|TLS handshake completed successfully|Protocol version: TLSv1\\.3" "$f"; then
      problems+="a handshake completed in $(basename "$f"); "
    fi
  done
}

# ---- 1. hitls_peer server, libnewciphers client ------------------------------------------------
drv_server_nc_client() {
  local stack=$1 g=$2 l=$3 id port s c rc_s rc_c
  id="$stack|openHiTLS server (hitls_peer) <- libnewciphers client|$g|mldsa$l"
  s="s-$stack-$g-$l.log"; c="c-$stack-$g-$l.log"
  expect "$g" "$l"; problems=""
  timeout "$TO" "$HITLS_PEER" server "$g" "mldsa$l" "server-$l.pem" "server-$l.key" > "$s" 2>&1 &
  local spid=$!
  if ! wait_for "$s" '^listening 127\.0\.0\.1:[0-9]+$'; then
    kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
    record "$id" 0 "hitls_peer did not listen"; show_logs "$s"; return
  fi
  port=$(listen_port "$s")
  if [ "$stack" = rustls ]; then
    timeout "$TO" "$NC_RUSTLS" client "$g" "ca-$l.pem" "$port" > "$c" 2>&1; rc_c=$?
  else
    (echo "C2S hello from ncprovider"; sleep 3) |
      timeout "$TO" "${NC[@]}" s_client -connect "127.0.0.1:$port" -nocommands -tls1_3 -groups "$g" -sigalgs "mldsa$l" \
        -CAfile "ca-$l.pem" -verify_return_error -verify_hostname localhost -servername localhost > "$c" 2>&1
    rc_c=$?
  fi
  wait "$spid"; rc_s=$?
  [ "$rc_s" = 0 ] || problems+="hitls_peer exit $rc_s; "
  [ "$rc_c" = 0 ] || problems+="client exit $rc_c; "
  if [ "$stack" = rustls ]; then
    check_hitls_peer "$s" "C2S hello from nc_rustls"
    check_rustls "$c" "S2C hello from openHiTLS"
  else
    check_hitls_peer "$s" "C2S hello from ncprovider"
    check_s_client "$c" "^S2C hello from openHiTLS"
  fi
  if [ -z "$problems" ]; then
    record "$id" 1 "group $E_GID, scheme $E_SID, data both ways; $(grep -m1 '^hitls_peer: cipher suite' "$s" | sed 's/^hitls_peer: //')"
  else
    record "$id" 0 "$problems"; show_logs "$s" "$c"
  fi
}

# ---- 2. libnewciphers server, hitls_peer client ------------------------------------------------
nc_server_drv_client() {
  local stack=$1 g=$2 l=$3 id port s c rc_s rc_c spid try
  id="$stack|libnewciphers server -> openHiTLS client (hitls_peer)|$g|mldsa$l"
  s="s-$stack-$g-$l-r.log"; c="c-$stack-$g-$l-r.log"
  expect "$g" "$l"; problems=""
  for try in 1 2 3; do
    if [ "$stack" = rustls ]; then
      timeout "$TO" "$NC_RUSTLS" server "$g" "server-$l.pem" "server-$l.key" > "$s" 2>&1 &
      spid=$!
      wait_for "$s" '^listening 127\.0\.0\.1:[0-9]+$' && port=$(listen_port "$s") && break
    else
      port=$(free_port)
      timeout "$TO" "${NC[@]}" s_server -accept "127.0.0.1:$port" -naccept 1 -tls1_3 -groups "$g" \
        -cert "server-$l.pem" -key "server-$l.key" -rev > "$s" 2>&1 &
      spid=$!
      wait_for "$s" '^ACCEPT' && break
    fi
    kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null; spid=""
    echo "info: server did not start (attempt $try)"
  done
  if [ -z "$spid" ]; then record "$id" 0 "server did not start"; show_logs "$s"; return; fi
  timeout "$TO" "$HITLS_PEER" client "$g" "mldsa$l" "ca-$l.pem" "$port" > "$c" 2>&1; rc_c=$?
  if [ "$stack" = rustls ]; then
    wait "$spid"; rc_s=$?
  else
    # s_server -naccept 1 ends after the connection; give it a moment, then stop it.
    for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$spid" 2>/dev/null || break; sleep 0.3; done
    kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null; rc_s=0
  fi
  [ "$rc_s" = 0 ] || problems+="server exit $rc_s; "
  [ "$rc_c" = 0 ] || problems+="hitls_peer exit $rc_c; "
  if [ "$stack" = rustls ]; then
    check_hitls_peer "$c" "S2C hello from nc_rustls"
    check_rustls "$s" "C2S hello from openHiTLS"
  else
    # -rev answers with the line reversed
    check_hitls_peer "$c" "SLTiHnepo morf olleh S2C"
    check_s_server "$s" "C2S hello from openHiTLS|CONNECTION ESTABLISHED"
  fi
  if [ -z "$problems" ]; then
    record "$id" 1 "group $E_GID, scheme $E_SID, data both ways; $(grep -m1 '^hitls_peer: cipher suite' "$c" | sed 's/^hitls_peer: //')"
  else
    record "$id" 0 "$problems"; show_logs "$s" "$c"
  fi
}

# ---- 3. openHiTLS' own tools with their defaults ------------------------------------------------
# hitls s_server (default groups and signature schemes) with the ML-DSA-65 certificate
app_server_nc_client() {
  local stack=$1 id port s c rc_c spid
  id="$stack|openHiTLS server (hitls s_server, defaults) <- libnewciphers client|X25519MLKEM768|mldsa65"
  s="s-app-$stack.log"; c="c-app-$stack.log"
  expect X25519MLKEM768 65; problems=""
  port=$(free_port)
  timeout "$TO" "$HITLS_BIN" s_server -accept "127.0.0.1:$port" -tls1_3 -cert server-65.pem -key server-65.key \
    -noverify -accept_once > "$s" 2>&1 &
  spid=$!
  if ! wait_for "$s" "Listening on 127\\.0\\.0\\.1:$port|waiting for connections"; then
    kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
    record "$id" 0 "hitls s_server did not start"; show_logs "$s"; return
  fi
  if [ "$stack" = rustls ]; then
    timeout "$TO" "$NC_RUSTLS" client X25519MLKEM768 ca-65.pem "$port" > "$c" 2>&1; rc_c=$?
  else
    (echo "C2S hello from ncprovider"; sleep 3) |
      timeout "$TO" "${NC[@]}" s_client -connect "127.0.0.1:$port" -nocommands -tls1_3 -groups X25519MLKEM768 \
        -CAfile ca-65.pem -verify_return_error -verify_hostname localhost -servername localhost > "$c" 2>&1
    rc_c=$?
  fi
  for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$spid" 2>/dev/null || break; sleep 0.3; done
  kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
  [ "$rc_c" = 0 ] || problems+="client exit $rc_c; "
  check_line "$s" "TLS handshake completed successfully" "hitls s_server handshake"
  if [ "$stack" = rustls ]; then
    check_rustls "$c" ".*Hello World!"
    check_line "$s" "C2S hello from nc_rustls" "hitls s_server application data"
  else
    check_s_client "$c" "Hello World!"
    check_line "$s" "C2S hello from ncprovider" "hitls s_server application data"
  fi
  if [ -z "$problems" ]; then record "$id" 1 "group $E_GID, scheme $E_SID (reported by the libnewciphers side), data both ways"
  else record "$id" 0 "$problems"; show_logs "$s" "$c"; fi
}

# hitls s_client (defaults) against a libnewciphers server with X25519MLKEM768 only
app_client_nc_server() {
  local stack=$1 id port s c spid
  id="$stack|libnewciphers server -> openHiTLS client (hitls s_client, defaults)|X25519MLKEM768|mldsa65"
  s="s-app-$stack-r.log"; c="c-app-$stack-r.log"
  expect X25519MLKEM768 65; problems=""
  if [ "$stack" = rustls ]; then
    timeout "$TO" "$NC_RUSTLS" server X25519MLKEM768 server-65.pem server-65.key > "$s" 2>&1 &
    spid=$!
    wait_for "$s" '^listening 127\.0\.0\.1:[0-9]+$'; port=$(listen_port "$s")
  else
    # plain mode: s_server prints what it receives and sends what it reads from the FIFO
    rm -f server.in; mkfifo server.in
    exec 9<>server.in
    echo "S2C hello from ncprovider" >&9
    port=$(free_port)
    timeout "$TO" "${NC[@]}" s_server -accept "127.0.0.1:$port" -naccept 1 -tls1_3 -groups X25519MLKEM768 \
      -cert server-65.pem -key server-65.key <&9 > "$s" 2>&1 &
    spid=$!
    wait_for "$s" '^ACCEPT'
  fi
  (echo "C2S hello from hitls s_client"; sleep 3) |
    timeout "$TO" "$HITLS_BIN" s_client -host 127.0.0.1 -port "$port" -verify-host localhost -tls1_3 \
      -CAfile ca-65.pem > "$c" 2>&1
  for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$spid" 2>/dev/null || break; sleep 0.3; done
  kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
  [ "$stack" = rustls ] || exec 9<&-
  check_line "$c" "TLS handshake completed successfully" "hitls s_client handshake"
  if [ "$stack" = rustls ]; then
    check_rustls "$s" "C2S hello from hitls s_client"
    check_line "$c" "Response: S2C hello from nc_rustls" "hitls s_client application data"
  else
    check_s_server "$s" "C2S hello from hitls s_client"
    check_line "$c" "S2C hello from ncprovider" "hitls s_client application data"
  fi
  if [ -z "$problems" ]; then
    if [ "$stack" = rustls ]; then record "$id" 1 "group $E_GID, scheme $E_SID (reported by nc_rustls), data both ways"
    else record "$id" 1 "group X25519MLKEM768 (the only one s_server accepts), data both ways"; fi
  else record "$id" 0 "$problems"; show_logs "$s" "$c"; fi
}

# ---- 4. negative cases: no group in common, a classical one on offer -----------------------------
# hitls s_client offers X25519MLKEM768 and the classical x25519, secp256r1, secp384r1, ...; the
# libnewciphers server takes SecP256r1MLKEM768 only. It must refuse, not fall back.
neg_app_client_nc_server() {
  local stack=$1 id port s c spid
  id="$stack|NEGATIVE: libnewciphers server (SecP256r1MLKEM768 only) -> hitls s_client (defaults: X25519MLKEM768 + classical)|none|-"
  s="s-neg-$stack.log"; c="c-neg-$stack.log"; problems=""
  if [ "$stack" = rustls ]; then
    timeout "$TO" "$NC_RUSTLS" server SecP256r1MLKEM768 server-65.pem server-65.key > "$s" 2>&1 &
    spid=$!
    wait_for "$s" '^listening 127\.0\.0\.1:[0-9]+$'; port=$(listen_port "$s")
  else
    port=$(free_port)
    timeout "$TO" "${NC[@]}" s_server -accept "127.0.0.1:$port" -naccept 1 -tls1_3 -groups SecP256r1MLKEM768 \
      -cert server-65.pem -key server-65.key -rev > "$s" 2>&1 &
    spid=$!
    wait_for "$s" '^ACCEPT'
  fi
  (echo "C2S hello"; sleep 2) |
    timeout "$TO" "$HITLS_BIN" s_client -host 127.0.0.1 -port "$port" -verify-host localhost -tls1_3 \
      -CAfile ca-65.pem > "$c" 2>&1
  for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$spid" 2>/dev/null || break; sleep 0.3; done
  kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
  check_no_handshake "$s" "$c"
  check_line "$c" "handshake failed" "hitls s_client handshake failure"
  if [ "$stack" = rustls ]; then check_line "$s" "FAILED: handshake failed" "nc_rustls handshake failure"
  else check_line "$s" "no suitable key share|no shared groups|handshake failure" "s_server handshake failure"; fi
  if [ -z "$problems" ]; then
    record "$id" 1 "refused on both sides: $(grep -m1 -iE 'FAILED|error|alert' "$s" | cut -c 1-120)"
  else record "$id" 0 "$problems"; show_logs "$s" "$c"; fi
}

# hitls_peer server offers X25519MLKEM768 and the classical x25519; the libnewciphers client
# offers SecP256r1MLKEM768 only.
neg_drv_server_nc_client() {
  local stack=$1 id port s c spid
  id="$stack|NEGATIVE: hitls_peer server (X25519MLKEM768 + x25519) <- libnewciphers client (SecP256r1MLKEM768 only)|none|-"
  s="s-neg2-$stack.log"; c="c-neg2-$stack.log"; problems=""
  timeout "$TO" "$HITLS_PEER" server X25519MLKEM768,x25519 mldsa65 server-65.pem server-65.key > "$s" 2>&1 &
  spid=$!
  if ! wait_for "$s" '^listening 127\.0\.0\.1:[0-9]+$'; then
    kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
    record "$id" 0 "hitls_peer did not listen"; show_logs "$s"; return
  fi
  port=$(listen_port "$s")
  if [ "$stack" = rustls ]; then
    timeout "$TO" "$NC_RUSTLS" client SecP256r1MLKEM768 ca-65.pem "$port" > "$c" 2>&1
  else
    (echo "C2S hello"; sleep 2) |
      timeout "$TO" "${NC[@]}" s_client -connect "127.0.0.1:$port" -nocommands -tls1_3 -groups SecP256r1MLKEM768 \
        -CAfile ca-65.pem -verify_return_error -servername localhost > "$c" 2>&1
  fi
  for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$spid" 2>/dev/null || break; sleep 0.3; done
  kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
  check_no_handshake "$s" "$c"
  check_line "$s" "FAILED: handshake failed" "hitls_peer handshake failure"
  if [ "$stack" = rustls ]; then check_line "$c" "FAILED: handshake failed" "nc_rustls handshake failure"
  else check_line "$c" "alert handshake failure|SSL alert number 40" "s_client handshake failure"; fi
  if [ -z "$problems" ]; then
    record "$id" 1 "refused on both sides: $(grep -m1 -iE 'FAILED|error|alert' "$c" | cut -c 1-120)"
  else record "$id" 0 "$problems"; show_logs "$s" "$c"; fi
}

# ---- the matrix --------------------------------------------------------------------------------
for stack in rustls openssl-provider; do
  for g in "${GROUPS_HYBRID[@]}"; do
    for l in "${LEVELS[@]}"; do
      drv_server_nc_client "$stack" "$g" "$l"
      nc_server_drv_client "$stack" "$g" "$l"
    done
  done
  app_server_nc_client "$stack"
  app_client_nc_server "$stack"
  neg_app_client_nc_server "$stack"
  neg_drv_server_nc_client "$stack"
done

{
  echo "### TLS 1.3 interoperability with openHiTLS"
  echo
  echo "$n_pass passed, $n_xfail expected failures (known gaps), $n_fail failed."
  echo
  echo "| libnewciphers side / pair / group / signature scheme | result | detail |"
  echo "|---|---|---|"
  printf '%s\n' "${results[@]}"
} > summary.md
cat summary.md
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then cat summary.md >> "$GITHUB_STEP_SUMMARY"; fi
exit "$bad"
