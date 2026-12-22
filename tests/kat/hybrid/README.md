# Test data of nc_hybrid

Read by `tests/test_hybrid.c`, `src_rust/nc_hybrid/tests/kat.rs` and
`src_rust/nc_hybrid/tests/acvp.rs`, `src_python/tests/test_hybrid.py` and
`src_python/tests/test_hybrid_acvp.py`.

| File | Source | Content |
|---|---|---|
| `xwing_draft11.txt` | draft-connolly-cfrg-xwing-kem-11 (23 September 2026), Appendix C "Test vectors": `https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt` (SHA-256 of the text file `1353f61f0d706199d86b6802eab83cabbb5195b2d99fb35bca20f5e4f83db786`), fetched 2026-12-19 | All 3 vectors of the draft: `seed`, `sk`, `pk`, `eseed`, `ct`, `ss`. Extracted by a script that joins the wrapped hexadecimal lines and drops the page breaks; nothing else changed. Identical to `spec/test-vectors.json` of `github.com/dconnolly/draft-connolly-cfrg-xwing-kem` (branch `main`, same day). They cover GenerateKeyPairDerand, EncapsulateDerand and Decapsulate. |
| `openssl_interop.txt` | created on 2026-12-19 with `tools/gen_openssl_interop.py` and OpenSSL 3.5.8 (25 Aug 2026, `libcrypto-3-x64.dll` of Git for Windows) and OpenSSL 3.5.9 (29 Sep 2026, `libcrypto.so.3`, Linux x86-64 under WSL) | **Not standard vectors.** 36 interoperability samples for X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024: 3 per group, direction and OpenSSL version. Each record names the exact OpenSSL version. |
| `acvp_xwing_keygen.txt` | NIST ACVP, <https://github.com/usnistgov/ACVP-Server>, `gen-val/json-files/X-WING-keyGen-1.0/internalProjection.json` at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01; SHA-256 of the file `d9f110671dc82c358dca3105d23b9859f7486abc142e120d505f534dd85b982d`), downloaded on 2026-12-22; converted by `tools/acvp/convert_xwing_ascon.py` (format conversion only; SHA-256 of the converted file `723eccfc34e7afa2034b52185993f318d84a7192937b28ea7399db88560a42f7`) | All 25 keyGen tests: `seed`, `pk`, `dk`. GenerateKeyPairDerand(`seed`) must give `pk`, and the private key `dk` (= `seed`). All 25 run in each language. |
| `LICENSE.acvp` | the section "License" of `README.md` of ACVP-Server at that commit (SHA-256 of `README.md` `46e2f346d7ba4755427bd34dac35b091567ebc6778838ab839565d5724525e39`), unchanged; written and checked by the converter | The NIST software notice, the licence of the ACVP file. Source of the data: the National Institute of Standards and Technology. |

## Why OpenSSL samples

RFC 10024 (and draft-ietf-tls-ecdhe-mlkem-05 before it) contains no test vectors. None were
found in the working group's repository
(`github.com/post-quantum-cryptography/draft-kwiatkowski-tls-ecdhe-mlkem`: only the draft source),
in Project Wycheproof (`github.com/C2SP/wycheproof`, tree of branch `main` on 2026-12-19 and
commit `cb2308fa39a7451e03405ef4796d62dc9924d82d` on 2026-12-22: no file for the TLS hybrid
groups and none for X-Wing alone; X-Wing as an HPKE KEM, 0x647a, has no file either) or in NIST
ACVP (ACVP-Server commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`: only the two X-Wing
directories below, nothing for the TLS groups).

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

## ACVP X-Wing encapDecap: not used (defect in the ACVP data)

ACVP-Server has a second X-Wing directory at the same commit, `X-WING-encapDecap-1.0`
(`internalProjection.json`, SHA-256
`36bc3d0ade80cdeb79c1f40837d078f50d74fbd822b7e27fb5b0d030e3f7ae55`; 25 encapsulation tests in
group 1, 15 decapsulation tests in group 2). It was converted and run on 2026-12-22 and is not
in the repository. The library code was not changed.

**Conclusion: the deviation is in the ACVP data, not in this library, and it is not a
difference between draft revisions.** The library follows draft-connolly-cfrg-xwing-kem-11
(23 September 2026), which is the current revision on 2026-12-22. The ACVP-Server source cites
draft-09. Both revisions define the same things: `eseed[0:32]` is the ML-KEM randomness m and
`eseed[32:64]` is the X25519 ephemeral secret key (Sec. 5.4.1); the combiner is
SHA3-256(ss_M || ss_X || ct_X || pk_X || "\./" "/^\") (Sec. 5.3); Decapsulate calls
ML-KEM-768.Decapsulate of FIPS 203 (Sec. 5.5), so X-Wing inherits the implicit rejection of
FIPS 203 Algorithm 18. The ACVP-Server X-Wing code at c719d09 (`XWingKEM.cs`, `MLKEM.cs`) also
implements these, including the implicit rejection. The defects are in how the test cases were
made and published:

- Decapsulation "modified ctM" (tcId 27, 30, 32, 33, 36) and "modified ctX" (tcId 26, 28, 29,
  39, 40). `OracleObserverXWINGDecapCaseGrain.cs` encapsulates, then flips bit 0 of `ct[0]`
  (ctM) or of `ct[1088]` (ctX), and stores the shared secret of the encapsulation, that is of
  the unmodified ciphertext. It never decapsulates the modified ciphertext, although
  `TestCaseValidatorDecapsulationVal.cs` says the expected value is "the implicit rejection
  key". Evidence: in all 10 tests, flipping that bit back and decapsulating gives the expected
  `ss` exactly. For ctM, the flip leaves m' unchanged, so the expected value equals the result
  of an ML-KEM decapsulation **without** implicit rejection; the 5 tests reward an
  implementation that omits the FIPS 203 re-encryption check and fail every correct one. For
  ctX, ss_X and ct_X both change, so no conforming implementation can produce the expected
  value. This library returns the FIPS 203 / draft-11 values and fails all 10, as it must.
- Encapsulation, tcId 1 to 25. The test hands the implementation `pk` and `eseed` and expects
  `ct` and `ss` exactly. In all 25 tests `eseed[0:32]` is zero, but the ML-KEM part of `ct`
  encrypts another, different m in each test (K-PKE.Decrypt of `ct[0:1088]` gives, for tcId 1,
  m = `30702b14f1def67fac40ce639590ca302a9d1eb0b76879c4926e6ea413f42603`; the re-encryption
  check passes). `ct[1088:1120]` is the X25519 public key of `eseed[32:64]`, and
  Decapsulate(`ct`, `dk`) gives `ss` in all 25, so `ct` and `ss` are a consistent pair made with
  an m that the file does not contain. `OracleObserverXWINGEncapCaseGrain.cs` at c719d09
  publishes `eseed` = m || ek_X; why the file has zero bytes where m should be cannot be seen in
  the source at that commit. No conforming implementation can produce the expected `ct` from the
  given `eseed`.
- Decapsulation, the 5 valid tests (tcId 31, 34, 35, 37, 38): pass.

How it was checked: the ACVP-Server files `XWingKEM.cs`, `MLKEM.cs`,
`OracleObserverXWINGEncapCaseGrain.cs`, `OracleObserverXWINGDecapCaseGrain.cs`, the X-Wing test
case generators, validators and contract resolvers were read at c719d09; a standalone Python
script (standard library and the pure-Python port of this library, run with `python -I` and
`NEWCIPHERS_BACKEND=pure`) checked all 40 tests as above. The draft text was compared at
revisions 09 and 11.

Should a later ACVP-Server commit correct the set, it can be added to
`tools/acvp/convert_xwing_ascon.py` (pin, field list) and to the three test programs.

## What no external data covers

Invalid inputs (low-order X25519 points, points off the curve, ML-KEM keys with a coefficient
>= q), the randomised functions and the error codes are tested by construction in the test
programs, not from external vectors. The X-Wing encapsulation and decapsulation have no usable
external vectors beyond the three of the draft (see the section above). The components have
their own external vectors (ACVP and Wycheproof for ML-KEM, RFC 7748 and Wycheproof for X25519,
CAVP / Wycheproof for P-256 and P-384, in the neighbouring directories).
