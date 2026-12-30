# Test-vector coverage inventory

<!-- GENERATED FILE: do not edit by hand. -->
Generated file, do not edit. Regenerate from the repository root with

    python -I .claude/skills/vector-coverage-inventory/scripts/inventory.py --output docs/VECTOR_COVERAGE.md

and check that it is current with `--check --against docs/VECTOR_COVERAGE.md`. Generator, configuration and catalogue: `.claude/skills/vector-coverage-inventory/` (skill `vector-coverage-inventory`; when to run it: `docs/CONVENTIONS.md`, section "Test-vector coverage inventory").

A file counts as read by a language when a test source of that language references it: a string literal outside comments that resolves, relative to a directory the test uses (source directory, CMake `WORKING_DIRECTORY`, Rust crate root, or a directory the source names), to the file. No mark = the literal is the file name; *composed* = the name is built at run time from literals of the same source (a format string whose fields are filled with literals, a Rust `concat!`, a C stringification); *pattern* = a field is filled at run time with a value that is not a literal of the source, so the format string is matched as a pattern; *manifest* = the file is listed in a manifest that a test reads. The inventory says which files are read, not which code paths they reach, and not how many records of a file a test runs.

External catalogue: Project Wycheproof `testvectors_v1/` at commit `cb2308fa39a7451e03405ef4796d62dc9924d82d` (359 files), NIST ACVP-Server `gen-val/json-files/` at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (182 directories), both read on 2026-12-22.

## Check result

No problem: every vector file is read by a test and every expectation holds.

## Coverage by algorithm, source and language

Read / present vector files per source category. *Reduced default run*: a test source of that language reads a switch for the full run (`NC_FULL_KAT`) or has `#[ignore]` tests, so its default run covers fewer records than the files hold.

| Algorithm | Source | Files | C | Rust | Python |
|---|---|---|---|---|---|
| accordion | self-generated | 3 | 3/3 | 3/3 | 3/3 |
| accordion | third-party (google/hctr2) | 3 | 3/3 | 3/3 | 3/3 |
| accordion | third-party (hctr2-rs) | 2 | 2/2 | 2/2 | 2/2 |
| aead | NIST CAVP | 18 | 18/18 | 18/18 | 18/18 |
| aead | RFC | 2 | 2/2 | 2/2 | 2/2 |
| aead | Wycheproof | 8 | 4/8 | 4/8 | 8/8 |
| aead | specification (McGrew-Viega GCM) | 1 | 1/1 | 1/1 | 1/1 |
| ascon | NIST ACVP | 4 | 4/4 | 4/4 | 4/4 |
| ascon | Wycheproof | 1 | 1/1 | 1/1 | 1/1 |
| ascon | upstream KAT (ascon-c) | 4 | 4/4 | 4/4 | 4/4 |
| ecdh | NIST CAVP | 3 | 3/3 | 3/3 | 3/3 |
| ecdh | RFC | 1 | 1/1 | 1/1 | 1/1 |
| ecdh | Wycheproof | 1 | 1/1 | 1/1 | 1/1 |
| ecdh | self-generated | 1 | 1/1 | 1/1 | 1/1 |
| faest | upstream KAT | 12 | 12/12 | 12/12 | 12/12 |
| frodokem | upstream KAT | 6 | 6/6 | 6/6 | 6/6 |
| hash | NIST CAVP | 35 | 35/35 | 35/35 | 35/35 |
| hash | published values (di-mgt.com.au table) | 1 | 1/1 | 1/1 | 1/1 |
| hpke | IETF draft | 1 | 1/1 | 1/1 | 1/1 |
| hpke | RFC | 2 | 2/2 | 2/2 | 2/2 |
| hpke | Wycheproof | 12 | 12/12 | 12/12 | 12/12 |
| hqc | upstream KAT | 3 | 3/3 | 3/3 | 3/3 |
| hybrid | IETF draft | 1 | 1/1 | 1/1 | 1/1 |
| hybrid | NIST ACVP | 1 | 1/1 | 1/1 | 1/1 |
| hybrid | interop sample (OpenSSL) | 1 | 1/1 | 1/1 | 1/1 |
| kdf | NIST CAVP | 1 | 1/1 | 1/1 | 1/1 |
| kdf | RFC | 2 | 2/2 | 2/2 | 2/2 |
| kdf | Wycheproof | 12 | 12/12 | 12/12 | 12/12 |
| keys | RFC | 41 | 41/41 | 41/41 | 41/41 |
| keys | interop sample (OpenSSL) | 34 | 34/34 | 34/34 | 34/34 |
| keys | manifest | 3 | 3/3 | 3/3 | 3/3 |
| keys | self-generated | 98 | 98/98 | 98/98 | 98/98 |
| lms | IETF draft | 1 | 1/1 | 1/1 | 1/1 |
| lms | NIST ACVP | 4 | 4/4 | 4/4 | 4/4 |
| lms | RFC | 1 | 1/1 | 1/1 | 1/1 |
| mayo | upstream KAT | 4 | 4/4 | 4/4 | 4/4 |
| mayo | upstream KAT digests | 1 | - | 1/1 | 1/1 |
| mceliece | upstream KAT | 10 | 10/10 | - | 10/10 |
| mldsa | NIST ACVP | 5 | 5/5 | 5/5 | 5/5 |
| mldsa | Wycheproof | 9 | 9/9 | 9/9 | 9/9 |
| mlkem | NIST ACVP | 1 | 1/1 | 1/1 | 1/1 |
| mlkem | Wycheproof | 12 | 12/12 | 12/12 | 12/12 |
| mlkem | upstream proof data (mlkem-native HOL Light) | 1 | 1/1 | - | - |
| mqom | upstream KAT | 18 | 18/18 | 18/18 | 18/18 |
| qruov | upstream KAT digests | 2 | 1/2 | 2/2 | 2/2 |
| rijndael256 | independent model (Cohen rijndael.py) | 3 | 3/3 | 3/3 | 3/3 |
| rustls | RFC | 1 | - | 1/1 | - |
| rustls | test fixture (made with OpenSSL) | 23 | - | 23/23 | - |
| sdith | upstream KAT | 12 | 12/12 | 12/12 | 12/12 |
| slhdsa | NIST ACVP | 5 | 5/5 | 5/5 | 5/5 |
| snova | upstream KAT | 9 | 9/9 | 9/9 | 9/9 |
| snova | upstream KAT digests | 1 | - | 1/1 | 1/1 |
| sqisign | differential transcripts (upstream C reference) | 15 | - | 15/15 | - |
| sqisign | upstream KAT | 3 | 3/3 | 3/3 | 3/3 |
| uov | upstream KAT digests | 2 | 1/2 | 1/2 | 2/2 |
| wgcm | independent model | 1 | 1/1 | 1/1 | 1/1 |
| wgcm | published paper vectors (Nath-Sarkar) | 1 | 1/1 | 1/1 | 1/1 |
| x25519 | RFC | 1 | 1/1 | 1/1 | 1/1 |
| x25519 | Wycheproof | 1 | 1/1 | 1/1 | 1/1 |
| x25519 | self-generated | 1 | 1/1 | 1/1 | 1/1 |

Reduced default runs:

| Language | Test source | Why | Algorithms of the files it reads |
|---|---|---|---|
| C | `tests/test_faest.c` | reads NC_FULL_KAT | faest |
| C | `tests/test_sqisign.c` | reads NC_FULL_KAT | sqisign |
| C | `tests/test_x25519.c` | reads NC_FULL_KAT | x25519 |
| Rust | `integrations/rustls/tests/openssl_interop.rs` | has #[ignore] tests | rustls |
| Rust | `src_rust/nc_faest/tests/kat.rs` | has #[ignore] tests | faest |
| Rust | `src_rust/nc_mldsa/tests/stack.rs` | has #[ignore] tests | - |
| Rust | `src_rust/nc_qruov/tests/kat.rs` | reads NC_FULL_KAT | qruov |
| Rust | `src_rust/nc_sqisign/tests/kat.rs` | reads NC_FULL_KAT | sqisign |
| Rust | `src_rust/nc_x25519/tests/kat.rs` | reads NC_FULL_KAT | x25519 |
| Python | `src_python/tests/test_aead.py` | reads NC_FULL_KAT | aead |
| Python | `src_python/tests/test_faest.py` | reads NC_FULL_KAT | faest |
| Python | `src_python/tests/test_frodokem.py` | reads NC_FULL_KAT | frodokem |
| Python | `src_python/tests/test_hpke.py` | reads NC_FULL_KAT | hpke |
| Python | `src_python/tests/test_keys.py` | reads NC_FULL_KAT | keys |
| Python | `src_python/tests/test_keys_env.py` | reads NC_FULL_KAT | aead, keys |
| Python | `src_python/tests/test_mayo.py` | reads NC_FULL_KAT | mayo |
| Python | `src_python/tests/test_mceliece.py` | reads NC_FULL_KAT | mceliece |
| Python | `src_python/tests/test_mqom.py` | reads NC_FULL_KAT | mqom |
| Python | `src_python/tests/test_native_cross.py` | reads NC_FULL_KAT | lms |
| Python | `src_python/tests/test_qruov.py` | reads NC_FULL_KAT | qruov |
| Python | `src_python/tests/test_sdith.py` | reads NC_FULL_KAT | sdith |
| Python | `src_python/tests/test_slhdsa.py` | reads NC_FULL_KAT | slhdsa |
| Python | `src_python/tests/test_snova.py` | reads NC_FULL_KAT | snova |
| Python | `src_python/tests/test_sqisign.py` | reads NC_FULL_KAT | sqisign |
| Python | `src_python/tests/test_uov.py` | reads NC_FULL_KAT | uov |

## External suites of the catalogue

Per algorithm, the catalogue entries that `external_suites` in the configuration maps to it, and whether they are in the repository. *available, not in repository* with *not judged yet* is an open finding for the skill: decide whether the suite applies (parameter sets, API shape, licence) and either add it or record the judgement.

| Algorithm | Suite | Entry | Status | Files / reason |
|---|---|---|---|---|
| aead | Wycheproof | `aes_gcm_siv_test.json` | not applicable | AES-GCM-SIV is not implemented (include/nc_aead.h) |
| aead | Wycheproof | `aes_gcm_test.json` | in repository, read | tests/kat/aead/wycheproof_aes_gcm_test.json, tests/kat/aead/wycheproof_aes_gcm_test.txt |
| aead | Wycheproof | `aes_gmac_test.json` | available, not in repository | not judged yet |
| aead | Wycheproof | `aes_kwp_test.json` | in repository, read | tests/kat/aead/wycheproof_aes_kwp_test.json, tests/kat/aead/wycheproof_aes_kwp_test.txt |
| aead | Wycheproof | `aes_wrap_test.json` | in repository, read | tests/kat/aead/wycheproof_aes_wrap_test.json, tests/kat/aead/wycheproof_aes_wrap_test.txt |
| aead | Wycheproof | `chacha20_counter_test.json` | available, not in repository | not judged yet |
| aead | Wycheproof | `chacha20_poly1305_test.json` | in repository, read | tests/kat/aead/wycheproof_chacha20_poly1305_test.json, tests/kat/aead/wycheproof_chacha20_poly1305_test.txt |
| aead | Wycheproof | `xchacha20_poly1305_test.json` | not applicable | XChaCha20-Poly1305 is not implemented (include/nc_aead.h) |
| aead | ACVP | `ACVP-AES-GCM-1.0` | available, not in repository | not judged yet |
| aead | ACVP | `ACVP-AES-GCM-SIV-1.0` | not applicable | AES-GCM-SIV is not implemented (include/nc_aead.h) |
| aead | ACVP | `ACVP-AES-GMAC-1.0` | available, not in repository | not judged yet |
| aead | ACVP | `ACVP-AES-KW-1.0` | available, not in repository | not judged yet |
| aead | ACVP | `ACVP-AES-KWP-1.0` | available, not in repository | not judged yet |
| ascon | Wycheproof | `ascon128_test.json` | not applicable | pre-standard Ascon-128 (v1.2); the library implements SP 800-232 only (src/ascon/README.md) |
| ascon | Wycheproof | `ascon128a_test.json` | not applicable | pre-standard Ascon-128a (v1.2); the library implements SP 800-232 only (src/ascon/README.md) |
| ascon | Wycheproof | `ascon80pq_test.json` | not applicable | pre-standard Ascon-80pq (v1.2); the library implements SP 800-232 only (src/ascon/README.md) |
| ascon | Wycheproof | `ascon_sp800_232_aead128_test.json` | in repository, read | tests/kat/ascon/wycheproof_ascon_sp800_232_aead128_test.txt |
| ascon | ACVP | `Ascon-AEAD128-SP800-232` | in repository, read | tests/kat/ascon/acvp_ascon_aead128.txt |
| ascon | ACVP | `Ascon-CXOF128-SP800-232` | in repository, read | tests/kat/ascon/acvp_ascon_cxof128.txt |
| ascon | ACVP | `Ascon-Hash256-SP800-232` | in repository, read | tests/kat/ascon/acvp_ascon_hash256.txt |
| ascon | ACVP | `Ascon-XOF128-SP800-232` | in repository, read | tests/kat/ascon/acvp_ascon_xof128.txt |
| ecdh | Wycheproof | `ecdh_secp256r1_ecpoint_test.json` | in repository, read | tests/kat/ecdh/wycheproof_ecdh_ecpoint.txt |
| ecdh | Wycheproof | `ecdh_secp256r1_pem_test.json` | available, not in repository | not judged yet |
| ecdh | Wycheproof | `ecdh_secp256r1_test.json` | available, not in repository | not judged yet |
| ecdh | Wycheproof | `ecdh_secp256r1_webcrypto_test.json` | available, not in repository | not judged yet |
| ecdh | Wycheproof | `ecdh_secp384r1_ecpoint_test.json` | in repository, read | tests/kat/ecdh/wycheproof_ecdh_ecpoint.txt |
| ecdh | Wycheproof | `ecdh_secp384r1_pem_test.json` | available, not in repository | not judged yet |
| ecdh | Wycheproof | `ecdh_secp384r1_test.json` | available, not in repository | not judged yet |
| ecdh | Wycheproof | `ecdh_secp384r1_webcrypto_test.json` | available, not in repository | not judged yet |
| ecdh | ACVP | `ECDSA-KeyGen-1.0` | available, not in repository | not judged yet |
| ecdh | ACVP | `ECDSA-KeyGen-FIPS186-5` | available, not in repository | not judged yet |
| ecdh | ACVP | `ECDSA-KeyVer-1.0` | available, not in repository | not judged yet |
| ecdh | ACVP | `ECDSA-KeyVer-FIPS186-5` | available, not in repository | not judged yet |
| ecdh | ACVP | `KAS-ECC-1.0` | available, not in repository | not judged yet |
| ecdh | ACVP | `KAS-ECC-CDH-Component-1.0` | available, not in repository | not judged yet |
| ecdh | ACVP | `KAS-ECC-CDH-Component-Sp800-56Ar3` | available, not in repository | not judged yet |
| ecdh | ACVP | `KAS-ECC-SSC-Sp800-56Ar3` | available, not in repository | not judged yet |
| ecdh | ACVP | `KAS-ECC-Sp800-56Ar3` | available, not in repository | not judged yet |
| hash | Wycheproof | `kmac128_no_customization_test.json` | not applicable | KMAC is not implemented (include/nc_hash.h) |
| hash | Wycheproof | `kmac256_no_customization_test.json` | not applicable | KMAC is not implemented (include/nc_hash.h) |
| hash | ACVP | `KMAC-128-1.0` | not applicable | KMAC is not implemented (include/nc_hash.h) |
| hash | ACVP | `KMAC-256-1.0` | not applicable | KMAC is not implemented (include/nc_hash.h) |
| hash | ACVP | `ParallelHash-128-1.0` | not applicable | ParallelHash (SP 800-185) is not implemented (include/nc_hash.h) |
| hash | ACVP | `ParallelHash-256-1.0` | not applicable | ParallelHash (SP 800-185) is not implemented (include/nc_hash.h) |
| hash | ACVP | `SHA2-224-1.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHA2-256-1.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHA2-384-1.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHA2-512-1.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHA2-512-224-1.0` | not applicable | SHA-512/224 is not implemented (include/nc_hash.h) |
| hash | ACVP | `SHA2-512-256-1.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHA3-224-2.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHA3-256-2.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHA3-384-2.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHA3-512-2.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHAKE-128-1.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHAKE-128-FIPS202` | available, not in repository | not judged yet |
| hash | ACVP | `SHAKE-256-1.0` | available, not in repository | not judged yet |
| hash | ACVP | `SHAKE-256-FIPS202` | available, not in repository | not judged yet |
| hash | ACVP | `TupleHash-128-1.0` | not applicable | TupleHash is not implemented (include/nc_hash.h) |
| hash | ACVP | `TupleHash-256-1.0` | not applicable | TupleHash is not implemented (include/nc_hash.h) |
| hash | ACVP | `cSHAKE-128-1.0` | not applicable | cSHAKE is not implemented (include/nc_hash.h) |
| hash | ACVP | `cSHAKE-256-1.0` | not applicable | cSHAKE is not implemented (include/nc_hash.h) |
| hpke | Wycheproof | `hpke_mlkem1024_decrypt_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_mlkem1024_decrypt_test.txt |
| hpke | Wycheproof | `hpke_mlkem1024_encap_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_mlkem1024_encap_test.txt |
| hpke | Wycheproof | `hpke_mlkem1024_sequence_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_mlkem1024_sequence_test.txt |
| hpke | Wycheproof | `hpke_mlkem512_decrypt_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_mlkem512_decrypt_test.txt |
| hpke | Wycheproof | `hpke_mlkem512_encap_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_mlkem512_encap_test.txt |
| hpke | Wycheproof | `hpke_mlkem512_sequence_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_mlkem512_sequence_test.txt |
| hpke | Wycheproof | `hpke_mlkem768_decrypt_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_mlkem768_decrypt_test.txt |
| hpke | Wycheproof | `hpke_mlkem768_encap_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_mlkem768_encap_test.txt |
| hpke | Wycheproof | `hpke_mlkem768_sequence_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_mlkem768_sequence_test.txt |
| hpke | Wycheproof | `hpke_x25519_decrypt_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_x25519_decrypt_test.txt |
| hpke | Wycheproof | `hpke_x25519_encap_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_x25519_encap_test.txt |
| hpke | Wycheproof | `hpke_x25519_sequence_test.json` | in repository, read | tests/kat/hpke/wycheproof_hpke_x25519_sequence_test.txt |
| hybrid | ACVP | `X-WING-encapDecap-1.0` | not imported (defect in the upstream data) | ACVP-Server c719d09 test generator defect, the library follows FIPS 203 and draft-11: the 10 modified-ciphertext tests (tcId 26-30, 32, 33, 36, 39, 40) expect the shared secret of the unmodified ciphertext (the generator never decapsulates the modified one, so 'modified ctM' expects no implicit rejection); in the 25 encapsulation tests eseed[0..31] is zero, not the m that made ct (tests/kat/hybrid/README.md) |
| hybrid | ACVP | `X-WING-keyGen-1.0` | in repository, read | tests/kat/hybrid/acvp_xwing_keygen.txt |
| kdf | Wycheproof | `hkdf_sha1_test.json` | not applicable | SHA-1 is not implemented (include/nc_hash.h) |
| kdf | Wycheproof | `hkdf_sha256_test.json` | in repository, read | tests/kat/kdf/hkdf_sha256_test.json |
| kdf | Wycheproof | `hkdf_sha384_test.json` | in repository, read | tests/kat/kdf/hkdf_sha384_test.json |
| kdf | Wycheproof | `hkdf_sha512_test.json` | in repository, read | tests/kat/kdf/hkdf_sha512_test.json |
| kdf | Wycheproof | `hmac_sha1_test.json` | not applicable | SHA-1 is not implemented (include/nc_hash.h) |
| kdf | Wycheproof | `hmac_sha224_test.json` | in repository, read | tests/kat/kdf/hmac_sha224_test.json |
| kdf | Wycheproof | `hmac_sha256_test.json` | in repository, read | tests/kat/kdf/hmac_sha256_test.json |
| kdf | Wycheproof | `hmac_sha384_test.json` | in repository, read | tests/kat/kdf/hmac_sha384_test.json |
| kdf | Wycheproof | `hmac_sha3_224_test.json` | in repository, read | tests/kat/kdf/hmac_sha3_224_test.json |
| kdf | Wycheproof | `hmac_sha3_256_test.json` | in repository, read | tests/kat/kdf/hmac_sha3_256_test.json |
| kdf | Wycheproof | `hmac_sha3_384_test.json` | in repository, read | tests/kat/kdf/hmac_sha3_384_test.json |
| kdf | Wycheproof | `hmac_sha3_512_test.json` | in repository, read | tests/kat/kdf/hmac_sha3_512_test.json |
| kdf | Wycheproof | `hmac_sha512_224_test.json` | not applicable | SHA-512/224 is not implemented (include/nc_hash.h) |
| kdf | Wycheproof | `hmac_sha512_256_test.json` | in repository, read | tests/kat/kdf/hmac_sha512_256_test.json |
| kdf | Wycheproof | `hmac_sha512_test.json` | in repository, read | tests/kat/kdf/hmac_sha512_test.json |
| kdf | Wycheproof | `hmac_sm3_test.json` | not applicable | SM3 is not implemented (include/nc_hash.h lists every hash function of the library) |
| kdf | ACVP | `HMAC-SHA-1-1.0` | not applicable | SHA-1 is not implemented (include/nc_hash.h) |
| kdf | ACVP | `HMAC-SHA-1-2.0` | not applicable | SHA-1 is not implemented (include/nc_hash.h) |
| kdf | ACVP | `HMAC-SHA2-224-1.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA2-224-2.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA2-256-1.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA2-256-2.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA2-384-1.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA2-384-2.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA2-512-1.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA2-512-2.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA2-512-224-1.0` | not applicable | SHA-512/224 is not implemented (include/nc_hash.h) |
| kdf | ACVP | `HMAC-SHA2-512-224-2.0` | not applicable | SHA-512/224 is not implemented (include/nc_hash.h) |
| kdf | ACVP | `HMAC-SHA2-512-256-1.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA2-512-256-2.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA3-224-1.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA3-224-2.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA3-256-1.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA3-256-2.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA3-384-1.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA3-384-2.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA3-512-1.0` | available, not in repository | not judged yet |
| kdf | ACVP | `HMAC-SHA3-512-2.0` | available, not in repository | not judged yet |
| kdf | ACVP | `KDA-HKDF-Sp800-56Cr1` | available, not in repository | not judged yet |
| kdf | ACVP | `KDA-HKDF-Sp800-56Cr2` | available, not in repository | not judged yet |
| lms | ACVP | `LMS-keyGen-1.0` | not applicable | LMS key generation is not implemented, on purpose: the scheme is stateful and the library verifies only (include/nc_lms.h, src/lms/README.md) |
| lms | ACVP | `LMS-sigGen-1.0` | in repository, read | tests/kat/lms/acvp_lms_siggen.txt |
| lms | ACVP | `LMS-sigGen-SP800-208` | in repository, read | tests/kat/lms/acvp_lms_siggen_sp800208.txt |
| lms | ACVP | `LMS-sigVer-1.0` | in repository, read | tests/kat/lms/acvp_lms_sigver.txt |
| lms | ACVP | `LMS-sigVer-SP800-208` | in repository, read | tests/kat/lms/acvp_lms_sigver_sp800208.txt |
| mldsa | Wycheproof | `mldsa_44_sign_noseed_test.json` | in repository, read | tests/kat/mldsa/wycheproof_mldsa_44_sign_noseed_test.txt |
| mldsa | Wycheproof | `mldsa_44_sign_seed_test.json` | in repository, read | tests/kat/mldsa/wycheproof_mldsa_44_sign_seed_test.txt |
| mldsa | Wycheproof | `mldsa_44_verify_test.json` | in repository, read | tests/kat/mldsa/wycheproof_mldsa_44_verify_test.txt |
| mldsa | Wycheproof | `mldsa_65_sign_noseed_test.json` | in repository, read | tests/kat/mldsa/wycheproof_mldsa_65_sign_noseed_test.txt |
| mldsa | Wycheproof | `mldsa_65_sign_seed_test.json` | in repository, read | tests/kat/mldsa/wycheproof_mldsa_65_sign_seed_test.txt |
| mldsa | Wycheproof | `mldsa_65_verify_test.json` | in repository, read | tests/kat/mldsa/wycheproof_mldsa_65_verify_test.txt |
| mldsa | Wycheproof | `mldsa_87_sign_noseed_test.json` | in repository, read | tests/kat/mldsa/wycheproof_mldsa_87_sign_noseed_test.txt |
| mldsa | Wycheproof | `mldsa_87_sign_seed_test.json` | in repository, read | tests/kat/mldsa/wycheproof_mldsa_87_sign_seed_test.txt |
| mldsa | Wycheproof | `mldsa_87_verify_test.json` | in repository, read | tests/kat/mldsa/wycheproof_mldsa_87_verify_test.txt |
| mldsa | ACVP | `ML-DSA-keyGen-FIPS204` | in repository, read | tests/kat/mldsa/mldsa_keygen.txt |
| mldsa | ACVP | `ML-DSA-sigGen-FIPS204` | in repository, read | tests/kat/mldsa/mldsa_siggen.txt, tests/kat/mldsa/mldsa_siggen_ext.txt |
| mldsa | ACVP | `ML-DSA-sigGen-FIPS204-tr1` | available, not in repository | not judged yet |
| mldsa | ACVP | `ML-DSA-sigVer-FIPS204` | in repository, read | tests/kat/mldsa/mldsa_sigver.txt, tests/kat/mldsa/mldsa_sigver_ext.txt |
| mlkem | Wycheproof | `mlkem_1024_encaps_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_1024_encaps_test.txt |
| mlkem | Wycheproof | `mlkem_1024_keygen_seed_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_1024_keygen_seed_test.txt |
| mlkem | Wycheproof | `mlkem_1024_semi_expanded_decaps_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_1024_semi_expanded_decaps_test.txt |
| mlkem | Wycheproof | `mlkem_1024_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_1024_test.txt |
| mlkem | Wycheproof | `mlkem_512_encaps_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_512_encaps_test.txt |
| mlkem | Wycheproof | `mlkem_512_keygen_seed_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_512_keygen_seed_test.txt |
| mlkem | Wycheproof | `mlkem_512_semi_expanded_decaps_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_512_semi_expanded_decaps_test.txt |
| mlkem | Wycheproof | `mlkem_512_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_512_test.txt |
| mlkem | Wycheproof | `mlkem_768_encaps_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_768_encaps_test.txt |
| mlkem | Wycheproof | `mlkem_768_keygen_seed_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_768_keygen_seed_test.txt |
| mlkem | Wycheproof | `mlkem_768_semi_expanded_decaps_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_768_semi_expanded_decaps_test.txt |
| mlkem | Wycheproof | `mlkem_768_test.json` | in repository, read | tests/kat/mlkem/wycheproof_mlkem_768_test.txt |
| mlkem | ACVP | `ML-KEM-encapDecap-FIPS203` | in repository, read | tests/kat/mlkem/acvp_mlkem.txt |
| mlkem | ACVP | `ML-KEM-encapDecap-FIPS203-tr1` | available, not in repository | not judged yet |
| mlkem | ACVP | `ML-KEM-keyGen-FIPS203` | in repository, read | tests/kat/mlkem/acvp_mlkem.txt |
| rustls | ACVP | `TLS-v1.3-KDF-RFC8446` | available, not in repository | not judged yet |
| slhdsa | ACVP | `SLH-DSA-keyGen-FIPS205` | in repository, read | tests/kat/slhdsa/slhdsa_keygen.txt |
| slhdsa | ACVP | `SLH-DSA-keyGen-FIPS205-tr1` | available, not in repository | not judged yet |
| slhdsa | ACVP | `SLH-DSA-sigGen-FIPS205` | in repository, read | tests/kat/slhdsa/slhdsa_siggen.txt, tests/kat/slhdsa/slhdsa_siggen_ext.txt |
| slhdsa | ACVP | `SLH-DSA-sigGen-FIPS205-tr1` | available, not in repository | not judged yet |
| slhdsa | ACVP | `SLH-DSA-sigVer-FIPS205` | in repository, read | tests/kat/slhdsa/slhdsa_sigver.txt, tests/kat/slhdsa/slhdsa_sigver_ext.txt |
| slhdsa | ACVP | `SLH-DSA-sigVer-FIPS205-tr1` | available, not in repository | not judged yet |
| x25519 | Wycheproof | `x25519_asn_test.json` | available, not in repository | not judged yet |
| x25519 | Wycheproof | `x25519_jwk_test.json` | available, not in repository | not judged yet |
| x25519 | Wycheproof | `x25519_pem_test.json` | available, not in repository | not judged yet |
| x25519 | Wycheproof | `x25519_test.json` | in repository, read | tests/kat/x25519/wycheproof_x25519_test.json |
| x25519 | ACVP | `XECDH-SSC-RFC7748` | available, not in repository | not judged yet |
| x25519 | ACVP | `XECDH-keyGen-RFC7748` | available, not in repository | not judged yet |
| x25519 | ACVP | `XECDH-keyVer-RFC7748` | available, not in repository | not judged yet |

Algorithms without a catalogue mapping:

| Algorithm | Why |
|---|---|
| accordion | no Wycheproof file or ACVP directory of the catalogue concerns HCTR2 or its variants |
| faest | no Wycheproof file or ACVP directory of the catalogue concerns FAEST |
| frodokem | no Wycheproof file or ACVP directory of the catalogue concerns FrodoKEM |
| hqc | no Wycheproof file or ACVP directory of the catalogue concerns HQC |
| keys | the key encodings are covered per algorithm (the Wycheproof *_pem / *_asn files are mapped to x25519 and ecdh); no catalogue entry concerns ML-KEM, ML-DSA or SLH-DSA key encodings |
| mayo | no Wycheproof file or ACVP directory of the catalogue concerns MAYO |
| mceliece | no Wycheproof file or ACVP directory of the catalogue concerns Classic McEliece |
| mqom | no Wycheproof file or ACVP directory of the catalogue concerns MQOM |
| qruov | no Wycheproof file or ACVP directory of the catalogue concerns QR-UOV |
| rijndael256 | no Wycheproof file or ACVP directory of the catalogue concerns Rijndael-256 |
| sdith | no Wycheproof file or ACVP directory of the catalogue concerns SDitH |
| snova | no Wycheproof file or ACVP directory of the catalogue concerns SNOVA |
| sqisign | no Wycheproof file or ACVP directory of the catalogue concerns SQIsign |
| uov | no Wycheproof file or ACVP directory of the catalogue concerns UOV |
| wgcm | no Wycheproof file or ACVP directory of the catalogue concerns wGCM |

## Files

Per vector file: source category and the test sources that read it, per language (paths without `tests/`, `src_rust/`, `src_python/tests/`; a manifest without `tests/kat/`). **no** = a language the expectations require does not read the file; - = not expected (reason in `expectations` of the configuration). Ignored files (not test vectors) are listed at the end.

### accordion

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/accordion/chctr2_aes128.txt` | self-generated | `test_accordion.c` | `nc_accordion/tests/kat.rs` (composed) | `test_accordion.py` (composed) |
| `tests/kat/accordion/chctr2_aes128_hctr2rs.txt` | third-party (hctr2-rs) | `test_accordion.c` | `nc_accordion/tests/kat.rs` | `test_accordion.py` (composed) |
| `tests/kat/accordion/chctr2_aes256.txt` | self-generated | `test_accordion.c` | `nc_accordion/tests/kat.rs` (composed) | `test_accordion.py` (composed) |
| `tests/kat/accordion/chctr2_aes256_hctr2rs.txt` | third-party (hctr2-rs) | `test_accordion.c` | `nc_accordion/tests/kat.rs` | `test_accordion.py` (composed) |
| `tests/kat/accordion/hctr2_aes128.txt` | third-party (google/hctr2) | `test_accordion.c` | `nc_accordion/tests/kat.rs` (composed) | `test_accordion.py` (composed) |
| `tests/kat/accordion/hctr2_aes192.txt` | third-party (google/hctr2) | `test_accordion.c` | `nc_accordion/tests/kat.rs` (composed) | `test_accordion.py` (composed) |
| `tests/kat/accordion/hctr2_aes256.txt` | third-party (google/hctr2) | `test_accordion.c` | `nc_accordion/tests/kat.rs` (composed) | `test_accordion.py` (composed) |
| `tests/kat/accordion/hctr2_r256.txt` | self-generated | `test_accordion.c` | `nc_accordion/tests/kat.rs` (composed) | `test_accordion.py` (composed) |

### aead

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/aead/KWP_AD_128.txt` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/KWP_AD_192.txt` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/KWP_AD_256.txt` | NIST CAVP | `test_aead.c`, `test_keys_env.c` | `nc_aead/tests/kat.rs` (composed), `nc_keys/tests/envelope.rs` | `test_aead.py` (composed), `test_keys_env.py` |
| `tests/kat/aead/KWP_AE_128.txt` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/KWP_AE_192.txt` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/KWP_AE_256.txt` | NIST CAVP | `test_aead.c`, `test_keys_env.c` | `nc_aead/tests/kat.rs` (composed), `nc_keys/tests/envelope.rs` | `test_aead.py` (composed), `test_keys_env.py` |
| `tests/kat/aead/KW_AD_128.txt` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/KW_AD_192.txt` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/KW_AD_256.txt` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/KW_AE_128.txt` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/KW_AE_192.txt` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/KW_AE_256.txt` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/gcmDecrypt128.rsp` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/gcmDecrypt192.rsp` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/gcmDecrypt256.rsp` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/gcmEncryptExtIV128.rsp` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/gcmEncryptExtIV192.rsp` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/gcmEncryptExtIV256.rsp` | NIST CAVP | `test_aead.c` | `nc_aead/tests/kat.rs` (composed) | `test_aead.py` (composed) |
| `tests/kat/aead/gcm_spec_testcases.txt` | specification (McGrew-Viega GCM) | `test_aead.c` | `nc_aead/tests/kat.rs` | `test_aead.py` |
| `tests/kat/aead/rfc3394_rfc5649_vectors.txt` | RFC | `test_aead.c` | `nc_aead/tests/kat.rs` | `test_aead.py` |
| `tests/kat/aead/rfc8439_vectors.txt` | RFC | `test_aead.c` | `nc_aead/tests/kat.rs` | `test_aead.py` |
| `tests/kat/aead/wycheproof_aes_gcm_test.json` | Wycheproof | - | - | `test_aead.py` (composed) |
| `tests/kat/aead/wycheproof_aes_gcm_test.txt` | Wycheproof | `test_aead.c` | `nc_aead/tests/kat.rs` | `test_aead.py` |
| `tests/kat/aead/wycheproof_aes_kwp_test.json` | Wycheproof | - | - | `test_aead.py` (composed) |
| `tests/kat/aead/wycheproof_aes_kwp_test.txt` | Wycheproof | `test_aead.c` | `nc_aead/tests/kat.rs` | `test_aead.py` |
| `tests/kat/aead/wycheproof_aes_wrap_test.json` | Wycheproof | - | - | `test_aead.py` (composed) |
| `tests/kat/aead/wycheproof_aes_wrap_test.txt` | Wycheproof | `test_aead.c` | `nc_aead/tests/kat.rs` | `test_aead.py` |
| `tests/kat/aead/wycheproof_chacha20_poly1305_test.json` | Wycheproof | - | - | `test_aead.py` (composed) |
| `tests/kat/aead/wycheproof_chacha20_poly1305_test.txt` | Wycheproof | `test_aead.c` | `nc_aead/tests/kat.rs` | `test_aead.py` |

### ascon

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/ascon/LWC_AEAD_KAT_128_128.txt` | upstream KAT (ascon-c) | `test_ascon.c` | `nc_ascon/tests/kat.rs` | `test_ascon.py` |
| `tests/kat/ascon/LWC_CXOF_KAT_128_512.txt` | upstream KAT (ascon-c) | `test_ascon.c` | `nc_ascon/tests/kat.rs` | `test_ascon.py` |
| `tests/kat/ascon/LWC_HASH_KAT_128_256.txt` | upstream KAT (ascon-c) | `test_ascon.c` | `nc_ascon/tests/kat.rs` | `test_ascon.py` |
| `tests/kat/ascon/LWC_XOF_KAT_128_512.txt` | upstream KAT (ascon-c) | `test_ascon.c` | `nc_ascon/tests/kat.rs` | `test_ascon.py` |
| `tests/kat/ascon/acvp_ascon_aead128.txt` | NIST ACVP | `test_ascon.c` | `nc_ascon/tests/external.rs` | `test_ascon_external.py` |
| `tests/kat/ascon/acvp_ascon_cxof128.txt` | NIST ACVP | `test_ascon.c` | `nc_ascon/tests/external.rs` | `test_ascon_external.py` |
| `tests/kat/ascon/acvp_ascon_hash256.txt` | NIST ACVP | `test_ascon.c` | `nc_ascon/tests/external.rs` | `test_ascon_external.py` |
| `tests/kat/ascon/acvp_ascon_xof128.txt` | NIST ACVP | `test_ascon.c` | `nc_ascon/tests/external.rs` | `test_ascon_external.py` |
| `tests/kat/ascon/wycheproof_ascon_sp800_232_aead128_test.txt` | Wycheproof | `test_ascon.c` | `nc_ascon/tests/external.rs` | `test_ascon_external.py` |

### ecdh

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/ecdh/KAS_ECC_CDH_PrimitiveTest.txt` | NIST CAVP | `test_ecdh.c` | `nc_ecdh/tests/kat.rs` | `test_ecdh.py` |
| `tests/kat/ecdh/KeyPair.rsp` | NIST CAVP | `test_ecdh.c` | `nc_ecdh/tests/kat.rs` | `test_ecdh.py` |
| `tests/kat/ecdh/PKV.rsp` | NIST CAVP | `test_ecdh.c` | `nc_ecdh/tests/kat.rs` | `test_ecdh.py` |
| `tests/kat/ecdh/own_public_keys.txt` | self-generated | `test_ecdh.c` | `nc_ecdh/tests/kat.rs` | `test_ecdh.py` |
| `tests/kat/ecdh/rfc5903_sec8.txt` | RFC | `test_ecdh.c` | `nc_ecdh/tests/kat.rs` | `test_ecdh.py` |
| `tests/kat/ecdh/wycheproof_ecdh_ecpoint.txt` | Wycheproof | `test_ecdh.c` | `nc_ecdh/tests/kat.rs` | `test_ecdh.py` |

### faest

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/faest/PQCsignKAT_faest_128f.rsp` | upstream KAT | `test_faest.c` (composed) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_128s.rsp` | upstream KAT | `test_faest.c` (pattern) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_192f.rsp` | upstream KAT | `test_faest.c` (composed) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_192s.rsp` | upstream KAT | `test_faest.c` (pattern) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_256f.rsp` | upstream KAT | `test_faest.c` (composed) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_256s.rsp` | upstream KAT | `test_faest.c` (pattern) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_em_128f.rsp` | upstream KAT | `test_faest.c` (composed) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_em_128s.rsp` | upstream KAT | `test_faest.c` (pattern) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_em_192f.rsp` | upstream KAT | `test_faest.c` (composed) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_em_192s.rsp` | upstream KAT | `test_faest.c` (pattern) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_em_256f.rsp` | upstream KAT | `test_faest.c` (composed) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |
| `tests/kat/faest/PQCsignKAT_faest_em_256s.rsp` | upstream KAT | `test_faest.c` (pattern) | `nc_faest/tests/kat.rs` (composed) | `test_faest.py` (composed) |

### frodokem

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/frodokem/PQCkemKAT_19888.rsp` | upstream KAT | `test_frodokem.c` | `nc_frodokem/tests/kat.rs` | `test_frodokem.py` |
| `tests/kat/frodokem/PQCkemKAT_19888_shake.rsp` | upstream KAT | `test_frodokem.c` | `nc_frodokem/tests/kat.rs` | `test_frodokem.py` |
| `tests/kat/frodokem/PQCkemKAT_31296.rsp` | upstream KAT | `test_frodokem.c` | `nc_frodokem/tests/kat.rs` | `test_frodokem.py` |
| `tests/kat/frodokem/PQCkemKAT_31296_shake.rsp` | upstream KAT | `test_frodokem.c` | `nc_frodokem/tests/kat.rs` | `test_frodokem.py` |
| `tests/kat/frodokem/PQCkemKAT_43088.rsp` | upstream KAT | `test_frodokem.c` | `nc_frodokem/tests/kat.rs` | `test_frodokem.py` |
| `tests/kat/frodokem/PQCkemKAT_43088_shake.rsp` | upstream KAT | `test_frodokem.c` | `nc_frodokem/tests/kat.rs` | `test_frodokem.py` |

### hash

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/hash/SHA224LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA224Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA224ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA256LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA256Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA256ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA384LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA384Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA384ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_224LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_224Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_224ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_256LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_256Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_256ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_384LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_384Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_384ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_512LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_512Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA3_512ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA512LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA512Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA512ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA512_256LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` |
| `tests/kat/hash/SHA512_256Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHA512_256ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` |
| `tests/kat/hash/SHAKE128LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` | `test_hash.py` |
| `tests/kat/hash/SHAKE128Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHAKE128ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` | `test_hash.py` |
| `tests/kat/hash/SHAKE128VariableOut.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` | `test_hash.py` |
| `tests/kat/hash/SHAKE256LongMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` | `test_hash.py` |
| `tests/kat/hash/SHAKE256Monte.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` (composed) | `test_hash.py` (composed) |
| `tests/kat/hash/SHAKE256ShortMsg.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` | `test_hash.py` |
| `tests/kat/hash/SHAKE256VariableOut.rsp` | NIST CAVP | `test_hash.c` (composed) | `nc_hash/tests/kat.rs` | `test_hash.py` |
| `tests/kat/hash/million_a.rsp` | published values (di-mgt.com.au table) | `test_hash.c` | `nc_hash/tests/kat.rs` | `test_hash.py` |

### hpke

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/hpke/hpke_pq_05.txt` | IETF draft | `test_hpke.c` | `nc_hpke/tests/kat.rs` | `test_hpke.py` |
| `tests/kat/hpke/rfc9180_cfrg.txt` | RFC | `test_hpke.c` | `nc_hpke/tests/kat.rs` | `test_hpke.py` |
| `tests/kat/hpke/rfc9861_turboshake.txt` | RFC | `test_hpke.c` | `nc_hpke/tests/kat.rs` | `test_hpke.py` |
| `tests/kat/hpke/wycheproof_hpke_mlkem1024_decrypt_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_mlkem1024_encap_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_mlkem1024_sequence_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_mlkem512_decrypt_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_mlkem512_encap_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_mlkem512_sequence_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_mlkem768_decrypt_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_mlkem768_encap_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_mlkem768_sequence_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_x25519_decrypt_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_x25519_encap_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |
| `tests/kat/hpke/wycheproof_hpke_x25519_sequence_test.txt` | Wycheproof | `test_hpke.c` | `nc_hpke/tests/wycheproof.rs` | `test_hpke_wycheproof.py` |

### hqc

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/hqc/PQCkemKAT_32_hqc-1.rsp` | upstream KAT | `test_hqc.c` | `nc_common/tests/vectors.rs`, `nc_hqc/tests/kat.rs` (pattern) | `test_common.py`, `test_hqc.py` |
| `tests/kat/hqc/PQCkemKAT_32_hqc-3.rsp` | upstream KAT | `test_hqc.c` | `nc_hqc/tests/kat.rs` (pattern) | `test_common.py`, `test_hqc.py` |
| `tests/kat/hqc/PQCkemKAT_32_hqc-5.rsp` | upstream KAT | `test_hqc.c` | `nc_hqc/tests/kat.rs` (pattern) | `test_common.py`, `test_hqc.py` |

### hybrid

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/hybrid/acvp_xwing_keygen.txt` | NIST ACVP | `test_hybrid.c` | `nc_hybrid/tests/acvp.rs` | `test_hybrid_acvp.py` |
| `tests/kat/hybrid/openssl_interop.txt` | interop sample (OpenSSL) | `test_hybrid.c` | `nc_hybrid/tests/kat.rs` | `test_hybrid.py` |
| `tests/kat/hybrid/xwing_draft11.txt` | IETF draft | `test_hybrid.c` | `nc_hybrid/tests/kat.rs` | `test_hybrid.py` |

### kdf

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/kdf/HMAC.rsp` | NIST CAVP | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hkdf_sha256_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hkdf_sha384_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hkdf_sha512_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hmac_sha224_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hmac_sha256_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hmac_sha384_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hmac_sha3_224_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hmac_sha3_256_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hmac_sha3_384_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hmac_sha3_512_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hmac_sha512_256_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/hmac_sha512_test.json` | Wycheproof | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/rfc4231.rsp` | RFC | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |
| `tests/kat/kdf/rfc5869.rsp` | RFC | `test_kdf.c` | `nc_kdf/tests/kat.rs` | `test_kdf.py` |

### keys

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/keys/envelope/vectors.txt` | self-generated | `test_keys_env.c` | `nc_keys/tests/envelope.rs` | `test_keys_env.py` |
| `tests/kat/keys/negative.txt` | manifest | `test_keys.c` | `nc_keys/tests/kat.rs` | `test_keys.py` |
| `tests/kat/keys/negative/der_empty_input_seq.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/der_indefinite.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/der_len_5_octets.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/der_len_leading_zero.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/der_len_not_minimal.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/der_multi_octet_tag.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/der_outer_len_short.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/der_trailing_byte.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/der_trailing_in_seq.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/der_truncated.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_bare_seed.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_both_seed_only.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_both_swapped.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_both_tagged_seed.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_both_three.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_choice_empty.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_choice_tag_1.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_choice_trailing.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_expanded_short.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_seed_63.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_seed_65.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_seed_as_octet_string.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/mlkem_seed_constructed_tag.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_alg_not_sequence.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_attributes_bad_der.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_attributes_deep.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_oid_empty.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_oid_incomplete.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_oid_not_minimal.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_oid_unknown.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_params_null.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_params_two.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_private_is_bitstring.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_public_explicit.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_public_short.pem` | self-generated | `keys/negative.txt` (manifest), `test_keys.c` | `keys/negative.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/negative.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/negative/p8_public_then_attributes.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_public_unused_bits.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_unknown_field.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_v1_with_public.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_v2_without_public.pem` | self-generated | `keys/negative.txt` (manifest), `test_keys.c` | `keys/negative.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/negative.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/negative/p8_version_2.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_version_empty.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_version_negative.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_version_not_minimal.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/p8_version_wrong_type.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_bad_char.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_begin_no_eol.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_data_after_padding.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_empty_body.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_empty_file.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_end_six_dashes.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_extra_padding.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_four_dashes.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_header.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_high_bit_char.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_label_mismatch.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_lowercase_begin.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_no_begin.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_no_end.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_no_padding.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_noncanonical_bits.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_nul_inside.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_only_begin.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_padding_inside.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_public_label.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_text_after.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_text_before.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_three_padding.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_two_blocks.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_urlsafe_char.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/pem_wrong_label.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/slhdsa_key_short.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/slhdsa_key_wrapped.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_bits_empty.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_extra_field.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_is_private_key.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_key_short.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_octet_string.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_oid_unknown.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_params_null.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_slhdsa_key_long.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_trailing_byte.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_truncated.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_unused_bits.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/spki_unused_bits_8.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/x25519_key_31.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/x25519_key_unwrapped.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/negative/x25519_params_null.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_44_both.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_44_expanded.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_44_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_44_seed.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_65_both.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_65_expanded.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_65_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_65_seed.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_87_both.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_87_expanded.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_87_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mldsa_87_seed.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_1024_both.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_1024_expanded.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_1024_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_1024_seed.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_512_both.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_512_expanded.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_512_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_512_seed.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_768_both.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_768_expanded.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_768_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/mlkem_768_seed.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/slhdsa_sha2_128s_priv.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/slhdsa_sha2_128s_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/slhdsa_sha2_192f_priv.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/slhdsa_sha2_192f_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/slhdsa_shake_128f_priv.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/slhdsa_shake_128f_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/slhdsa_shake_256s_priv.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/slhdsa_shake_256s_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/x25519_priv.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl-3.5.8/x25519_pub.pem` | interop sample (OpenSSL) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) | `keys/openssl.txt` (manifest) |
| `tests/kat/keys/openssl.txt` | manifest | `test_keys.c` | `nc_keys/tests/kat.rs` | `test_keys.py` |
| `tests/kat/keys/rfc.txt` | manifest | `test_keys.c` | `nc_keys/tests/kat.rs` | `test_keys.py` |
| `tests/kat/keys/rfc8410/ed25519_priv.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc8410/ed25519_priv_attr_pub.pem` | RFC | `keys/rfc.txt` (manifest), `test_keys.c` | `keys/rfc.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/rfc.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/rfc8410/ed25519_pub.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc8410/invalid_ber_indefinite.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc8410/invalid_ed25519_short_1.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc8410/invalid_ed25519_short_2.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc8410/invalid_x25519_explicit_pub.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc8410/x25519_pub_from_cert.pem` | RFC | `keys/rfc.txt` (manifest), `test_keys.c` | `keys/rfc.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/rfc.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/rfc9881/bad_mldsa_44_1.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/bad_mldsa_44_2.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/bad_mldsa_44_3.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_44_both.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_44_expanded.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_44_pub.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_44_seed.pem` | RFC | `keys/rfc.txt` (manifest), `test_keys.c` | `keys/rfc.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/rfc.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/rfc9881/mldsa_65_both.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_65_expanded.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_65_pub.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_65_seed.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_87_both.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_87_expanded.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_87_pub.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9881/mldsa_87_seed.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9909/slhdsa_sha2_128s_priv.pem` | RFC | `keys/rfc.txt` (manifest), `test_keys.c` | `keys/rfc.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/rfc.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/rfc9909/slhdsa_sha2_128s_pub.pem` | RFC | `keys/rfc.txt` (manifest), `test_keys.c` | `keys/rfc.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/rfc.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/rfc9935/bad_mlkem_512_1.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9935/bad_mlkem_512_2.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9935/bad_mlkem_512_3.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9935/bad_mlkem_512_4.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9935/mlkem_1024_both.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9935/mlkem_1024_expanded.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9935/mlkem_1024_pub.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9935/mlkem_1024_seed.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9935/mlkem_512_both.pem` | RFC | `keys/rfc.txt` (manifest), `test_keys.c` | `keys/rfc.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/rfc.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/rfc9935/mlkem_512_expanded.pem` | RFC | `keys/rfc.txt` (manifest), `test_keys.c` | `keys/rfc.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/rfc.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/rfc9935/mlkem_512_pub.pem` | RFC | `keys/rfc.txt` (manifest), `test_keys.c` | `keys/rfc.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/rfc.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/rfc9935/mlkem_512_seed.pem` | RFC | `keys/rfc.txt` (manifest), `test_keys.c` | `keys/rfc.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/rfc.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/rfc9935/mlkem_768_both.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9935/mlkem_768_expanded.pem` | RFC | `keys/rfc.txt` (manifest), `test_keys.c` | `keys/rfc.txt` (manifest), `nc_keys/tests/kat.rs` | `keys/rfc.txt` (manifest), `test_keys.py` |
| `tests/kat/keys/rfc9935/mlkem_768_pub.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/rfc9935/mlkem_768_seed.pem` | RFC | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) | `keys/rfc.txt` (manifest) |
| `tests/kat/keys/variant/pem_blank_lines.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/variant/pem_cr.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/variant/pem_crlf.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/variant/pem_no_final_eol.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/variant/pem_one_line.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/variant/pem_padding_own_line.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/variant/pem_trailing_space.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/variant/pem_width_1.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |
| `tests/kat/keys/variant/pem_width_76.pem` | self-generated | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) | `keys/negative.txt` (manifest) |

### lms

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/lms/acvp_lms_siggen.txt` | NIST ACVP | `test_lms.c` | `nc_lms/tests/kat.rs` | `test_lms.py` |
| `tests/kat/lms/acvp_lms_siggen_sp800208.txt` | NIST ACVP | `test_lms.c` | `nc_lms/tests/kat.rs` | `test_lms.py` |
| `tests/kat/lms/acvp_lms_sigver.txt` | NIST ACVP | `test_lms.c` | `nc_lms/tests/kat.rs` | `test_lms.py` |
| `tests/kat/lms/acvp_lms_sigver_sp800208.txt` | NIST ACVP | `test_lms.c` | `nc_lms/tests/kat.rs` | `test_lms.py` |
| `tests/kat/lms/draft_fluhrer_lms_more_parm_sets_19.txt` | IETF draft | `test_lms.c` | `nc_lms/tests/kat.rs` | `test_lms.py`, `test_native_cross.py` |
| `tests/kat/lms/rfc8554_testcases.txt` | RFC | `test_lms.c` | `nc_lms/tests/kat.rs` | `test_lms.py`, `test_native_cross.py` |

### mayo

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/mayo/PQCsignKAT_24_MAYO_1.rsp` | upstream KAT | `test_mayo.c` | `nc_common/tests/vectors.rs`, `nc_mayo/tests/kat.rs` | `test_common.py`, `test_mayo.py` |
| `tests/kat/mayo/PQCsignKAT_24_MAYO_2.rsp` | upstream KAT | `test_mayo.c` | `nc_mayo/tests/kat.rs` | `test_common.py`, `test_mayo.py` |
| `tests/kat/mayo/PQCsignKAT_32_MAYO_3.rsp` | upstream KAT | `test_mayo.c` | `nc_mayo/tests/kat.rs` | `test_common.py`, `test_mayo.py` |
| `tests/kat/mayo/PQCsignKAT_40_MAYO_5.rsp` | upstream KAT | `test_mayo.c` | `nc_mayo/tests/kat.rs` | `test_common.py`, `test_mayo.py` |
| `tests/kat/mayo/SHA256SUMS` | upstream KAT digests | - | `nc_mayo/tests/kat.rs` | `test_mayo.py` |

### mceliece

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/mceliece/kat_348864.txt` | upstream KAT | `test_mceliece.c` (pattern) | - | `test_mceliece.py` |
| `tests/kat/mceliece/kat_348864f.txt` | upstream KAT | `test_mceliece.c` (pattern) | - | `test_mceliece.py` |
| `tests/kat/mceliece/kat_460896.txt` | upstream KAT | `test_mceliece.c` (pattern) | - | `test_mceliece.py` |
| `tests/kat/mceliece/kat_460896f.txt` | upstream KAT | `test_mceliece.c` (pattern) | - | `test_mceliece.py` |
| `tests/kat/mceliece/kat_6688128.txt` | upstream KAT | `test_mceliece.c` (pattern) | - | `test_mceliece.py` |
| `tests/kat/mceliece/kat_6688128f.txt` | upstream KAT | `test_mceliece.c` (pattern) | - | `test_mceliece.py` |
| `tests/kat/mceliece/kat_6960119.txt` | upstream KAT | `test_mceliece.c` (pattern) | - | `test_mceliece.py` |
| `tests/kat/mceliece/kat_6960119f.txt` | upstream KAT | `test_mceliece.c` (pattern) | - | `test_mceliece.py` |
| `tests/kat/mceliece/kat_8192128.txt` | upstream KAT | `test_mceliece.c` (pattern) | - | `test_mceliece.py` |
| `tests/kat/mceliece/kat_8192128f.txt` | upstream KAT | `test_mceliece.c` (pattern) | - | `test_mceliece.py` |

### mldsa

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/mldsa/mldsa_keygen.txt` | NIST ACVP | `test_mldsa.c` | `nc_mldsa/tests/kat.rs` | `test_mldsa.py` |
| `tests/kat/mldsa/mldsa_siggen.txt` | NIST ACVP | `test_mldsa.c` | `nc_mldsa/tests/kat.rs` | `test_mldsa.py` |
| `tests/kat/mldsa/mldsa_siggen_ext.txt` | NIST ACVP | `test_mldsa.c` | `nc_mldsa/tests/kat.rs` | `test_mldsa.py` |
| `tests/kat/mldsa/mldsa_sigver.txt` | NIST ACVP | `test_mldsa.c` | `nc_mldsa/tests/kat.rs` | `test_mldsa.py` |
| `tests/kat/mldsa/mldsa_sigver_ext.txt` | NIST ACVP | `test_mldsa.c` | `nc_mldsa/tests/kat.rs` | `test_mldsa.py` |
| `tests/kat/mldsa/wycheproof_mldsa_44_sign_noseed_test.txt` | Wycheproof | `test_mldsa.c` (pattern) | `nc_mldsa/tests/wycheproof.rs` (composed) | `test_mldsa.py` (composed) |
| `tests/kat/mldsa/wycheproof_mldsa_44_sign_seed_test.txt` | Wycheproof | `test_mldsa.c` (pattern) | `nc_mldsa/tests/wycheproof.rs` (composed) | `test_mldsa.py` (composed) |
| `tests/kat/mldsa/wycheproof_mldsa_44_verify_test.txt` | Wycheproof | `test_mldsa.c` (pattern) | `nc_mldsa/tests/wycheproof.rs` (composed) | `test_mldsa.py` (composed) |
| `tests/kat/mldsa/wycheproof_mldsa_65_sign_noseed_test.txt` | Wycheproof | `test_mldsa.c` (pattern) | `nc_mldsa/tests/wycheproof.rs` (composed) | `test_mldsa.py` (composed) |
| `tests/kat/mldsa/wycheproof_mldsa_65_sign_seed_test.txt` | Wycheproof | `test_mldsa.c` (pattern) | `nc_mldsa/tests/wycheproof.rs` (composed) | `test_mldsa.py` (composed) |
| `tests/kat/mldsa/wycheproof_mldsa_65_verify_test.txt` | Wycheproof | `test_mldsa.c` (pattern) | `nc_mldsa/tests/wycheproof.rs` (composed) | `test_mldsa.py` (composed) |
| `tests/kat/mldsa/wycheproof_mldsa_87_sign_noseed_test.txt` | Wycheproof | `test_mldsa.c` (pattern) | `nc_mldsa/tests/wycheproof.rs` (composed) | `test_mldsa.py` (composed) |
| `tests/kat/mldsa/wycheproof_mldsa_87_sign_seed_test.txt` | Wycheproof | `test_mldsa.c` (pattern) | `nc_mldsa/tests/wycheproof.rs` (composed) | `test_mldsa.py` (composed) |
| `tests/kat/mldsa/wycheproof_mldsa_87_verify_test.txt` | Wycheproof | `test_mldsa.c` (pattern) | `nc_mldsa/tests/wycheproof.rs` (composed) | `test_mldsa.py` (composed) |

### mlkem

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/mlkem/acvp_mlkem.txt` | NIST ACVP | `test_mlkem.c` | `nc_mlkem/tests/kat.rs` | `test_mlkem.py` |
| `tests/kat/mlkem/hol_light_kernels.txt` | upstream proof data (mlkem-native HOL Light) | `test_mlkem.c` | - | - |
| `tests/kat/mlkem/wycheproof_mlkem_1024_encaps_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (composed) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_1024_keygen_seed_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (composed) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_1024_semi_expanded_decaps_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (composed) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_1024_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (pattern) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_512_encaps_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (composed) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_512_keygen_seed_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (composed) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_512_semi_expanded_decaps_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (composed) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_512_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (pattern) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_768_encaps_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (composed) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_768_keygen_seed_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (composed) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_768_semi_expanded_decaps_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (composed) | `test_mlkem.py` (pattern) |
| `tests/kat/mlkem/wycheproof_mlkem_768_test.txt` | Wycheproof | `test_mlkem.c` (pattern) | `nc_mlkem/tests/wycheproof.rs` (pattern) | `test_mlkem.py` (pattern) |

### mqom

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/mqom/PQCsignKAT_cat1_gf16_fast_ct.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (composed) |
| `tests/kat/mqom/PQCsignKAT_cat1_gf16_fast_ot.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat1_gf16_short_ct.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat1_gf16_short_ot.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat1_gf2_shorter_ct.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat1_gf2_shorter_ot.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat3_gf16_fast_ct.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat3_gf16_fast_ot.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (composed) |
| `tests/kat/mqom/PQCsignKAT_cat3_gf16_short_ct.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat3_gf16_short_ot.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat3_gf2_shorter_ct.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat3_gf2_shorter_ot.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat5_gf16_fast_ct.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (composed) |
| `tests/kat/mqom/PQCsignKAT_cat5_gf16_fast_ot.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat5_gf16_short_ct.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat5_gf16_short_ot.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |
| `tests/kat/mqom/PQCsignKAT_cat5_gf2_shorter_ct.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (composed) |
| `tests/kat/mqom/PQCsignKAT_cat5_gf2_shorter_ot.rsp` | upstream KAT | `test_mqom.c` (composed) | `nc_mqom/tests/kat.rs` | `test_mqom.py` (pattern) |

### qruov

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/qruov/KAT_SHA256SUMS.txt` | upstream KAT digests | - | `nc_qruov/tests/kat.rs` | `test_qruov.py` |
| `tests/kat/qruov/nc_qruov_first_vectors.h` | upstream KAT digests | `test_qruov.c` | `nc_qruov/tests/kat.rs` | `test_qruov.py` |

### rijndael256

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/rijndael256/ecb_tbl.txt` | independent model (Cohen rijndael.py) | `test_rijndael256.c` | `nc_rijndael256/tests/kat.rs` | `test_rijndael256.py` |
| `tests/kat/rijndael256/ecb_vk.txt` | independent model (Cohen rijndael.py) | `test_rijndael256.c` | `nc_rijndael256/tests/kat.rs` | `test_rijndael256.py` |
| `tests/kat/rijndael256/ecb_vt.txt` | independent model (Cohen rijndael.py) | `test_rijndael256.c` | `nc_rijndael256/tests/kat.rs` | `test_rijndael256.py` |

### rustls

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `integrations/rustls/tests/data/ca-ecdsa-p256.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs`, `integrations/rustls/tests/mixed_provider.rs`, `integrations/rustls/tests/openssl_interop.rs` | - |
| `integrations/rustls/tests/data/ca-mldsa44.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` | - |
| `integrations/rustls/tests/data/ca-mldsa65.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs`, `integrations/rustls/tests/mixed_provider.rs`, `integrations/rustls/tests/openssl_interop.rs` | - |
| `integrations/rustls/tests/data/ca-mldsa87.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` | - |
| `integrations/rustls/tests/data/ca-other-mldsa65.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` | - |
| `integrations/rustls/tests/data/ca-slhdsa-sha2-128s.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs`, `integrations/rustls/tests/mixed_provider.rs`, `integrations/rustls/tests/openssl_interop.rs` | - |
| `integrations/rustls/tests/data/ca-slhdsa-shake-128f.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs`, `integrations/rustls/tests/openssl_interop.rs` | - |
| `integrations/rustls/tests/data/client-mldsa65.key` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` | - |
| `integrations/rustls/tests/data/client-mldsa65.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` | - |
| `integrations/rustls/tests/data/rfc8448-section3.txt` | RFC | - | `integrations/rustls/tests/rfc8448.rs` | - |
| `integrations/rustls/tests/data/server-ecdsa-p256.key` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs`, `integrations/rustls/tests/mixed_provider.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` (composed) | - |
| `integrations/rustls/tests/data/server-ecdsa-p256.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs`, `integrations/rustls/tests/mixed_provider.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` (composed) | - |
| `integrations/rustls/tests/data/server-mldsa44-by-slhdsa-shake.key` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` (composed) | - |
| `integrations/rustls/tests/data/server-mldsa44-by-slhdsa-shake.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` (composed) | - |
| `integrations/rustls/tests/data/server-mldsa44.key` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` (composed) | - |
| `integrations/rustls/tests/data/server-mldsa44.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` (composed) | - |
| `integrations/rustls/tests/data/server-mldsa65-by-slhdsa.key` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` (composed), `integrations/rustls/tests/mixed_provider.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` (composed) | - |
| `integrations/rustls/tests/data/server-mldsa65-by-slhdsa.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` (composed), `integrations/rustls/tests/mixed_provider.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` (composed) | - |
| `integrations/rustls/tests/data/server-mldsa65.expanded.key` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` | - |
| `integrations/rustls/tests/data/server-mldsa65.key` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs`, `integrations/rustls/tests/mixed_provider.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` | - |
| `integrations/rustls/tests/data/server-mldsa65.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs`, `integrations/rustls/tests/mixed_provider.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` | - |
| `integrations/rustls/tests/data/server-mldsa65.seed.key` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` | - |
| `integrations/rustls/tests/data/server-mldsa87.key` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` | - |
| `integrations/rustls/tests/data/server-mldsa87.pem` | test fixture (made with OpenSSL) | - | `integrations/rustls/tests/handshake.rs` (composed), `integrations/rustls/tests/openssl_interop.rs` | - |

### sdith

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/sdith/sdith_cat1_fast.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (composed) |
| `tests/kat/sdith/sdith_cat1_fast_cipherpow.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (composed) |
| `tests/kat/sdith/sdith_cat1_short.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (pattern) |
| `tests/kat/sdith/sdith_cat1_short_cipherpow.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (composed) |
| `tests/kat/sdith/sdith_cat3_fast.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (composed) |
| `tests/kat/sdith/sdith_cat3_fast_cipherpow.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (composed) |
| `tests/kat/sdith/sdith_cat3_short.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (pattern) |
| `tests/kat/sdith/sdith_cat3_short_cipherpow.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (pattern) |
| `tests/kat/sdith/sdith_cat5_fast.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (composed) |
| `tests/kat/sdith/sdith_cat5_fast_cipherpow.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (composed) |
| `tests/kat/sdith/sdith_cat5_short.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (pattern) |
| `tests/kat/sdith/sdith_cat5_short_cipherpow.rsp` | upstream KAT | `test_sdith.c` (composed) | `nc_sdith/tests/kat.rs` | `test_sdith.py` (pattern) |

### slhdsa

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/slhdsa/slhdsa_keygen.txt` | NIST ACVP | `test_slhdsa.c` | `nc_slhdsa/tests/kat.rs` | `test_slhdsa.py` |
| `tests/kat/slhdsa/slhdsa_siggen.txt` | NIST ACVP | `test_slhdsa.c` | `nc_slhdsa/tests/kat.rs` | `test_slhdsa.py` |
| `tests/kat/slhdsa/slhdsa_siggen_ext.txt` | NIST ACVP | `test_slhdsa.c` | `nc_slhdsa/tests/kat.rs` | `test_slhdsa.py` |
| `tests/kat/slhdsa/slhdsa_sigver.txt` | NIST ACVP | `test_slhdsa.c` | `nc_slhdsa/tests/kat.rs` | `test_slhdsa.py` |
| `tests/kat/slhdsa/slhdsa_sigver_ext.txt` | NIST ACVP | `test_slhdsa.c` | `nc_slhdsa/tests/kat.rs` | `test_slhdsa.py` |

### snova

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/snova/KATs` | upstream KAT digests | - | `nc_snova/tests/kat.rs` | `test_snova.py` |
| `tests/kat/snova/PQCsignKAT_SNOVA_III_B_first3.rsp` | upstream KAT | `test_snova.c` (composed) | `nc_snova/tests/kat.rs` (composed) | `test_snova.py` (pattern) |
| `tests/kat/snova/PQCsignKAT_SNOVA_III_K_first3.rsp` | upstream KAT | `test_snova.c` (composed) | `nc_snova/tests/kat.rs` (composed) | `test_snova.py` (pattern) |
| `tests/kat/snova/PQCsignKAT_SNOVA_III_S_first3.rsp` | upstream KAT | `test_snova.c` (composed) | `nc_snova/tests/kat.rs` (composed) | `test_snova.py` (pattern) |
| `tests/kat/snova/PQCsignKAT_SNOVA_I_B_first3.rsp` | upstream KAT | `test_snova.c` (composed) | `nc_snova/tests/kat.rs` (composed) | `test_snova.py` (pattern) |
| `tests/kat/snova/PQCsignKAT_SNOVA_I_K_first3.rsp` | upstream KAT | `test_snova.c` (composed) | `nc_snova/tests/kat.rs` (composed) | `test_snova.py` (pattern) |
| `tests/kat/snova/PQCsignKAT_SNOVA_I_S_first3.rsp` | upstream KAT | `test_snova.c` (composed) | `nc_snova/tests/kat.rs` (composed) | `test_snova.py` (pattern) |
| `tests/kat/snova/PQCsignKAT_SNOVA_V_B_first3.rsp` | upstream KAT | `test_snova.c` (composed) | `nc_snova/tests/kat.rs` (composed) | `test_snova.py` (pattern) |
| `tests/kat/snova/PQCsignKAT_SNOVA_V_K_first3.rsp` | upstream KAT | `test_snova.c` (composed) | `nc_snova/tests/kat.rs` (composed) | `test_snova.py` (pattern) |
| `tests/kat/snova/PQCsignKAT_SNOVA_V_S_first3.rsp` | upstream KAT | `test_snova.c` (composed) | `nc_snova/tests/kat.rs` (composed) | `test_snova.py` (pattern) |

### sqisign

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `src_rust/nc_sqisign/tests/data/ec_p324_3.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/verification/diff_tests.rs` (composed) | - |
| `src_rust/nc_sqisign/tests/data/ec_p500_27.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/verification/diff_tests.rs` (composed) | - |
| `src_rust/nc_sqisign/tests/data/ec_p664_17.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/verification/diff_tests.rs` (pattern) | - |
| `src_rust/nc_sqisign/tests/data/mp_p324_3.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/mp/tests.rs` (pattern) | - |
| `src_rust/nc_sqisign/tests/data/mp_p500_27.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/mp/tests.rs` (pattern) | - |
| `src_rust/nc_sqisign/tests/data/mp_p664_17.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/mp/tests.rs` (pattern) | - |
| `src_rust/nc_sqisign/tests/data/qb_base_p324_3.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/quaternion/tests_base.rs` (pattern) | - |
| `src_rust/nc_sqisign/tests/data/qb_base_p500_27.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/quaternion/tests_base.rs` (pattern) | - |
| `src_rust/nc_sqisign/tests/data/qb_base_p664_17.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/quaternion/tests_base.rs` (pattern) | - |
| `src_rust/nc_sqisign/tests/data/qb_lll_p324_3.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/quaternion/tests_base.rs` (pattern) | - |
| `src_rust/nc_sqisign/tests/data/qb_lll_p500_27.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/quaternion/tests_base.rs` (pattern) | - |
| `src_rust/nc_sqisign/tests/data/qb_lll_p664_17.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/quaternion/tests_base.rs` (pattern) | - |
| `src_rust/nc_sqisign/tests/data/qt_flow_lvl1.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/quaternion/qt_tests.rs` | - |
| `src_rust/nc_sqisign/tests/data/qt_flow_lvl3.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/quaternion/qt_tests.rs` | - |
| `src_rust/nc_sqisign/tests/data/qt_flow_lvl5.txt` | differential transcripts (upstream C reference) | - | `nc_sqisign/src/lvlx/quaternion/qt_tests.rs` | - |
| `tests/kat/sqisign/PQCsignKAT_270_SQIsign_p324_3.rsp` | upstream KAT | `test_sqisign.c` | `nc_sqisign/src/lvlx/verification/diff_tests.rs`, `nc_sqisign/src/lvlx/verification/tests.rs`, `nc_sqisign/tests/kat.rs` | `test_sqisign.py` |
| `tests/kat/sqisign/PQCsignKAT_417_SQIsign_p500_27.rsp` | upstream KAT | `test_sqisign.c` | `nc_sqisign/src/lvlx/verification/diff_tests.rs`, `nc_sqisign/src/lvlx/verification/tests.rs`, `nc_sqisign/tests/kat.rs` | `test_sqisign.py` |
| `tests/kat/sqisign/PQCsignKAT_549_SQIsign_p664_17.rsp` | upstream KAT | `test_sqisign.c` | `nc_sqisign/src/lvlx/verification/diff_tests.rs`, `nc_sqisign/src/lvlx/verification/tests.rs`, `nc_sqisign/tests/kat.rs` | `test_sqisign.py` |

### uov

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/uov/SHA256SUMS` | upstream KAT digests | - | `nc_uov/tests/kat.rs` | `test_uov.py` |
| `tests/kat/uov/nc_uov_first_vectors.h` | upstream KAT digests | `test_uov.c` | - | `test_uov.py` |

### wgcm

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/wgcm/nath_sarkar_hash_vectors.txt` | published paper vectors (Nath-Sarkar) | `test_wgcm.c` | `nc_wgcm/tests/kat.rs` | `test_wgcm.py` |
| `tests/kat/wgcm/wgcm_model_vectors.txt` | independent model | `test_wgcm.c` | `nc_wgcm/tests/kat.rs` | `test_wgcm.py` |

### x25519

| File | Source | C | Rust | Python |
|---|---|---|---|---|
| `tests/kat/x25519/crosscheck_selfgenerated.txt` | self-generated | `test_x25519.c` | `nc_x25519/tests/kat.rs` | `test_x25519.py` |
| `tests/kat/x25519/rfc7748.txt` | RFC | `test_x25519.c` | `nc_x25519/tests/kat.rs` | `test_x25519.py` |
| `tests/kat/x25519/wycheproof_x25519_test.json` | Wycheproof | `test_x25519.c` | `nc_x25519/tests/kat.rs` | `test_x25519.py` |

### Ignored files

| File | Why it is not a test vector |
|---|---|
| `integrations/rustls/tests/data/OPENSSL_VERSION.txt` | records the OpenSSL version gen.sh ran with (integrations/rustls/tests/data/README.md) |
| `integrations/rustls/tests/data/README.md` | documentation of the directory |
| `integrations/rustls/tests/data/gen.sh` | script that generated the certificates and keys (integrations/rustls/tests/data/README.md) |
| `src_rust/nc_sqisign/tests/data/ec_harness.c.txt` | C source of the harness that produced the transcripts next to it; documentation, not read by a test |
| `src_rust/nc_sqisign/tests/data/mp_harness.c.txt` | C source of the harness that produced the transcripts next to it; documentation, not read by a test |
| `src_rust/nc_sqisign/tests/data/qb_harness_c.txt` | C source of the harness that produced the transcripts next to it; documentation, not read by a test |
| `src_rust/nc_sqisign/tests/data/qt_harness_c.txt` | C source of the harness that produced the transcripts next to it; documentation, not read by a test |
| `tests/kat/aead/README.md` | documentation of the directory |
| `tests/kat/ascon/LICENSE.acvp` | licence of the vector files next to it |
| `tests/kat/ascon/LICENSE.wycheproof` | licence of the vector files next to it |
| `tests/kat/ascon/README.md` | documentation of the directory |
| `tests/kat/ecdh/README.md` | documentation of the directory |
| `tests/kat/hash/README.md` | documentation of the directory |
| `tests/kat/hpke/LICENSE.wycheproof` | licence of the vector files next to it |
| `tests/kat/hpke/README.md` | documentation of the directory |
| `tests/kat/hpke/tools/convert.py` | converter or generator of the vector files (tests/kat/<alg>/README.md) |
| `tests/kat/hpke/tools/rfc9861.py` | converter or generator of the vector files (tests/kat/<alg>/README.md) |
| `tests/kat/hybrid/LICENSE.acvp` | licence of the vector files next to it |
| `tests/kat/hybrid/README.md` | documentation of the directory |
| `tests/kat/hybrid/tools/gen_openssl_interop.py` | converter or generator of the vector files (tests/kat/<alg>/README.md) |
| `tests/kat/kdf/README.md` | documentation of the directory |
| `tests/kat/keys/README.md` | documentation of the directory |
| `tests/kat/lms/LICENSE.acvp` | licence of the vector files next to it |
| `tests/kat/lms/README.md` | documentation of the directory |
| `tests/kat/lms/tools/convert_lms.py` | converter or generator of the vector files (tests/kat/<alg>/README.md) |
| `tests/kat/mceliece/README.md` | documentation of the directory |
| `tests/kat/mceliece/tools/digest_rsp.py` | converter or generator of the vector files (tests/kat/<alg>/README.md) |
| `tests/kat/mldsa/LICENSE.wycheproof` | licence of the vector files next to it |
| `tests/kat/mldsa/README.md` | documentation of the directory |
| `tests/kat/mlkem/LICENSE.wycheproof` | licence of the vector files next to it |
| `tests/kat/mlkem/README.md` | documentation of the directory |
| `tests/kat/qruov/nc_test_kat.h` | C test helper code (AES-256, CTR_DRBG, SHA-256), not test data (header comment of the file) |
| `tests/kat/uov/nc_test_kat.h` | C test helper code (AES-256, CTR_DRBG, SHA-256), not test data (header comment of the file) |
| `tests/kat/x25519/README.md` | documentation of the directory |
