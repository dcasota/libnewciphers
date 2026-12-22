#!/bin/sh
# Regenerates the TEST certificates and TEST private keys of this directory.
# TEST KEYS ONLY: the private keys are public (they are in the repository). Never use them
# for anything but the tests of nc_rustls.
#
# Needs OpenSSL >= 3.5 (ML-DSA and SLH-DSA). The committed files were made with the version
# recorded in OPENSSL_VERSION.txt. Run from this directory:
#     MSYS_NO_PATHCONV=1 sh gen.sh        (Git Bash)        sh gen.sh        (Linux)
# The signatures are randomised, so a new run gives different files.
set -eu
O=${OPENSSL:-openssl}
DAYS=36500
$O version > OPENSSL_VERSION.txt

cat > ext.cnf <<'CNF'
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
[client]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:client.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CNF

# ca <name> <genpkey args...>: self-signed CA certificate ca-<name>.pem with key ca-<name>.key
ca() {
    name=$1; shift
    $O genpkey "$@" -out "ca-$name.key"
    $O req -new -x509 -key "ca-$name.key" -days "$DAYS" -subj "/O=libnewciphers TEST ONLY/CN=nc_rustls test CA $name" \
        -config ext.cnf -extensions ca -out "ca-$name.pem"
}

# leaf <kind> <name> <ca> <genpkey args...>: <name>.pem signed by ca-<ca>, key <name>.key (PKCS#8)
leaf() {
    kind=$1; name=$2; ca=$3; shift 3
    $O genpkey "$@" -out "$name.key"
    $O req -new -key "$name.key" -subj "/O=libnewciphers TEST ONLY/CN=nc_rustls test $kind $name" -out "$name.csr"
    $O x509 -req -in "$name.csr" -CA "ca-$ca.pem" -CAkey "ca-$ca.key" -CAcreateserial -days "$DAYS" \
        -extfile ext.cnf -extensions "$kind" -out "$name.pem"
    rm -f "$name.csr"
}

for n in 44 65 87; do
    ca mldsa$n -algorithm ML-DSA-$n
    leaf server server-mldsa$n mldsa$n -algorithm ML-DSA-$n
done
leaf client client-mldsa65 mldsa65 -algorithm ML-DSA-65

# the three private-key forms of RFC 9881 for one key (default output above is "both")
$O pkey -in server-mldsa65.key -provparam ml-dsa.output_formats=seed-only -out server-mldsa65.seed.key
$O pkey -in server-mldsa65.key -provparam ml-dsa.output_formats=priv-only -out server-mldsa65.expanded.key

# an unrelated CA (for the "unknown issuer" test)
ca other-mldsa65 -algorithm ML-DSA-65

# SLH-DSA root above an ML-DSA-65 end-entity certificate
ca slhdsa-sha2-128s -algorithm SLH-DSA-SHA2-128s
leaf server server-mldsa65-by-slhdsa slhdsa-sha2-128s -algorithm ML-DSA-65
ca slhdsa-shake-128f -algorithm SLH-DSA-SHAKE-128f
leaf server server-mldsa44-by-slhdsa-shake slhdsa-shake-128f -algorithm ML-DSA-44

# classical chain for the mixed-provider test (verification by another provider)
ca ecdsa-p256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256
leaf server server-ecdsa-p256 ecdsa-p256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256

# the CA keys are not needed by the tests
rm -f ext.cnf ./*.srl ca-*.key
