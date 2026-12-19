# Test data of nc_hybrid

Read by `tests/test_hybrid.c`, `src_rust/nc_hybrid/tests/kat.rs` and
`src_python/tests/test_hybrid.py`.

| File | Source | Content |
|---|---|---|
| `xwing_draft11.txt` | draft-connolly-cfrg-xwing-kem-11 (23 September 2026), Appendix C "Test vectors": `https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt` (SHA-256 of the text file `1353f61f0d706199d86b6802eab83cabbb5195b2d99fb35bca20f5e4f83db786`), fetched 2026-12-19 | All 3 vectors of the draft: `seed`, `sk`, `pk`, `eseed`, `ct`, `ss`. Extracted by a script that joins the wrapped hexadecimal lines and drops the page breaks; nothing else changed. Identical to `spec/test-vectors.json` of `github.com/dconnolly/draft-connolly-cfrg-xwing-kem` (branch `main`, same day). They cover GenerateKeyPairDerand, EncapsulateDerand and Decapsulate. |
| `openssl_interop.txt` | created on 2026-12-19 with `tools/gen_openssl_interop.py` and OpenSSL 3.5.8 (25 Aug 2026, `libcrypto-3-x64.dll` of Git for Windows) and OpenSSL 3.5.9 (29 Sep 2026, `libcrypto.so.3`, Linux x86-64 under WSL) | **Not standard vectors.** 36 interoperability samples for X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024: 3 per group, direction and OpenSSL version. Each record names the exact OpenSSL version. |

## Why OpenSSL samples

RFC 10024 (and draft-ietf-tls-ecdhe-mlkem-05 before it) contains no test vectors. None were
found in the working group's repository
(`github.com/post-quantum-cryptography/draft-kwiatkowski-tls-ecdhe-mlkem`: only the draft source)
or in Project Wycheproof (`github.com/C2SP/wycheproof`, tree of branch `main` on 2026-12-19: no
file for X-Wing or for the TLS hybrid groups).

The two kinds of record (details in the header of the file and of the script):

- `openssl_encaps`: this library produced the client key share from the recorded coins; OpenSSL
  (`EVP_PKEY_encapsulate`) produced the server share and the secret. The tests check that
  `keypair_derand` reproduces the share and that `decaps` returns OpenSSL's secret.
- `openssl_decaps`: OpenSSL produced the client key share (`EVP_PKEY_generate`); this library
  produced the server share from the recorded coins; OpenSSL (`EVP_PKEY_decapsulate`) produced
  the secret. The tests check that `encaps_derand` reproduces the share and returns OpenSSL's
  secret.

In both kinds the expected secret is OpenSSL's. The values "of this library" in the file were
produced by the pure-Python port (`newciphers.hybrid`); for C and Rust they are therefore also a
cross-language agreement check.

The OpenSSL command line tool cannot create these samples: OpenSSL 3.5 has no encoders or
decoders for the hybrid keys (`openssl genpkey -algorithm X25519MLKEM768` ends with "No encoders
were found"), so the script calls libcrypto through `ctypes`. To repeat it:

    python tests/kat/hybrid/tools/gen_openssl_interop.py <path to libcrypto> 3

Every run draws new random coins, so the output differs from the committed file.

## What no external data covers

Invalid inputs (low-order X25519 points, points off the curve, ML-KEM keys with a coefficient
>= q), the randomised functions and the error codes are tested by construction in the test
programs, not from external vectors. The components have their own external vectors (ACVP for
ML-KEM, RFC 7748 and Wycheproof for X25519, CAVP / Wycheproof for P-256 and P-384, in the
neighbouring directories).
