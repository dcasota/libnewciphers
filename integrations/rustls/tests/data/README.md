# Test data of nc_rustls

**TEST KEYS ONLY.** Every private key in this directory is public (it is in the repository).
The certificates carry `O=libnewciphers TEST ONLY`. Never use any of these files outside the
tests of `nc_rustls`.

## Certificates and keys

Made with **OpenSSL 3.5.8 25 Aug 2026** (see `OPENSSL_VERSION.txt`) by `gen.sh` in this
directory, on 2026-12-19; validity 36500 days. The signatures are randomised, so running
`gen.sh` again gives different files (the tests do not depend on the exact bytes).

| File | Content |
|---|---|
| `ca-mldsa44.pem`, `ca-mldsa65.pem`, `ca-mldsa87.pem` | self-signed CA certificates with ML-DSA-44 / -65 / -87 keys (RFC 9881) |
| `server-mldsa44.pem` / `.key`, `server-mldsa65…`, `server-mldsa87…` | server certificates (SAN `DNS:localhost`, `IP:127.0.0.1`, EKU serverAuth) signed by the CA of the same parameter set; private keys in PKCS#8, RFC 9881 form "both" (seed and expanded key), as OpenSSL writes them by default |
| `server-mldsa65.seed.key`, `server-mldsa65.expanded.key` | the private key of `server-mldsa65.key` in the other two forms of RFC 9881 (seed only, expanded key only) |
| `client-mldsa65.pem` / `.key` | client certificate (EKU clientAuth) signed by `ca-mldsa65` |
| `ca-other-mldsa65.pem` | an unrelated CA (for the "unknown issuer" test) |
| `ca-slhdsa-sha2-128s.pem`, `server-mldsa65-by-slhdsa.pem` / `.key` | SLH-DSA-SHA2-128s root (RFC 9909) and an ML-DSA-65 server certificate signed by it |
| `ca-slhdsa-shake-128f.pem`, `server-mldsa44-by-slhdsa-shake.pem` / `.key` | SLH-DSA-SHAKE-128f root and an ML-DSA-44 server certificate signed by it |
| `ca-ecdsa-p256.pem`, `server-ecdsa-p256.pem` / `.key` | a classical ECDSA P-256 chain for the mixed-provider tests (verified by *ring*, not by libnewciphers) |

The private keys of the CAs were deleted after signing; they are not needed by the tests.

## RFC 8448

`rfc8448-section3.txt` is lines 152 to 856 of <https://www.rfc-editor.org/rfc/rfc8448.txt>
(RFC 8448, "Example Handshake Traces for TLS 1.3", January 2019; section 3 "Simple 1-RTT
Handshake"), fetched on 2026-12-19 and not modified. `tests/rfc8448.rs` parses the values out
of this text (109 values; the declared octet counts are checked).
