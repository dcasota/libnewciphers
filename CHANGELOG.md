# Changelog

Changes that a user of the library has to know about: changed behaviour, added and removed
functions, security fixes. The structure follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Every `0.x` version is a pre-release and may change behaviour without a deprecation period.
The full list of commits is on the release page of each version.

## [Unreleased]

## [0.1.3] - 2026-12-31

The pull request each entry comes from is named at its end. **Behaviour change:**
HashSLH-DSA now refuses a pre-hash function weaker than the parameter set, also when
verifying, so HashSLH-DSA signatures over such pre-hash / parameter-set pairs, made by this
library before or by other implementations, no longer verify (PR #47, see "Changed"). New
schemes: LMS / HSS verification, FrodoKEM and Classic McEliece; the shared library exports
811 functions (761 in 0.1.2).

### Added

- **LMS / HSS signature verification (`nc_lms`, RFC 8554 and NIST SP 800-208), verification
  only.** New header `include/nc_lms.h` with `nc_lms_verify` (one LMS signature) and
  `nc_lms_hss_verify` (HSS with 1 to 8 levels), all 20 LMS and 16 LM-OTS parameter sets
  (SHA-256, SHA-256/192, SHAKE256/256, SHAKE256/192), the XDR encodings of RFC 8554. Strict
  parsing: unknown typecodes, inexact lengths, a signature whose types differ from the key's,
  mixed hash functions and bad level counts are rejected. There is no key generation and no
  signing, by decision: LMS is stateful, and a software library cannot guarantee that a
  one-time key is never reused after a crash or a restore. Own code over `nc_hash`; the same
  in Rust (`nc_lms::verify`, `nc_lms::hss_verify`) and Python (`newciphers.lms`). Tested with
  the test cases of RFC 8554 and of draft-fluhrer-lms-more-parm-sets-19 and the NIST ACVP LMS
  sigVer and sigGen files (`tests/kat/lms`), negative tests and a mutation fuzzer. Two new
  functions (761 exported before, 763 after). Not in the OpenSSL provider or rustls yet.
  (PR #48)
- **FrodoKEM (`nc_frodokem`, Rust crate `nc_frodokem`, Python `newciphers.frodokem`).** The
  standard (salted) FrodoKEM of ISO/IEC 18033-2:2006/Amd 2:2026 and
  draft-longa-cfrg-frodokem-04: FrodoKEM-640, -976 and -1344, each with AES-128 or SHAKE128
  for the matrix A, 18 new C functions `nc_frodokem_<n>_<aes|shake>_keypair/encaps/decaps`
  (763 exported functions before, 781 after). The C code is the official implementation
  PQCrypto-LWEKE v1.1 (MIT), portable code, with the large matrices moved from the stack to a
  wiped heap workspace; the outputs are zeroed when a call fails. The ephemeral eFrodoKEM is
  not included (it allows fewer than 2^8 ciphertexts per public key, which a library cannot
  enforce). C, Rust and Python reproduce the upstream KAT files of all six sets; new
  constant-time targets in `ct_check`, `ct_dudect` and `ct_audit`. No TLS or provider
  exposure: no code points are standardised. (src/frodokem/README.md) (PR #46)
- **Classic McEliece, a code-based KEM (`nc_mceliece`, `include/nc_mceliece.h`).** Ten
  parameter sets: mceliece348864, 460896, 6688128, 6960119, 8192128 and their f variants (the
  f variants differ only in key generation and have their own known answers); not the pc and
  pcf variants. The code is the vec implementation of libmceliece-20260622, the official
  Classic McEliece software (public domain), with local changes for failing RNG calls, wiping,
  and the matrices of key generation on the heap (411,648 to 2,050,048 bytes per call) instead
  of the stack. 30 new functions (781 exported before, 811 after). Tests: all ten official
  round-4 known answers of every set (digests of the official files in `tests/kat/mceliece/`),
  round trips, implicit rejection, the padding checks of 6960119, RNG and allocation failure.
  Python: `newciphers.mceliece`, native backend only. No Rust port, no TLS exposure yet.
  Constant time: Valgrind targets for all ten sets, a dudect target for mceliece348864
  decapsulation. Details and limits: `src/mceliece/README.md`, LIMITATIONS.md, "Classic
  McEliece". (PR #49)
- **`tools/tpm-seal`, an optional tool that keeps the key-encryption key of `nc_keys` in a
  TPM 2.0.** It seals a 32-byte KEK from `nc_randombytes` under an ECC P-384 storage key with
  AES-256-CFB (no fallback to AES-128; a persistent parent without AES-256 is refused) and a
  PCR policy the user must choose (`--pcrs sha256:0,2,4,7`), with an optional authorization
  value read from a file; the sealed object has fixedTPM, fixedParent, no userWithAuth and
  dictionary-attack protection. The KEK crosses the bus only inside salted sessions with
  AES-256-CFB parameter encryption, is never written or printed, and is wiped on every path.
  `wrap` and `unwrap` hand it to the AES-256-KWP container. It is its own CMake project on
  tpm2-tss (ESAPI), not built by default; the library, the provider and the ports do not link
  it, and the library itself still has no TPM access. The session salt is classical
  (ECDH / RSA), used for storage and transport of the KEK only; the data's post-quantum
  protection comes from `nc_keys` (README of the tool, LIMITATIONS.md). Linux, tested against
  swtpm in the new workflow `tpm-seal` (not a required check), with pinned and signature-checked
  tpm2-tss 4.2.3, libtpms 0.10.3 and swtpm 0.10.2; Windows untested. (PR #44)

### Changed

- **Behaviour change: HashSLH-DSA refuses a pre-hash function weaker than the parameter
  set, on signing and on verification** (C library, Rust and Python ports). FIPS 205
  section 10.2: the signed digest "needs to be generated using an approved hash function or
  XOF ... that provides at least 8n bits of classical security strength against both
  collision and second preimage attacks". `nc_slhdsa_*_hash_sign`,
  `_hash_sign_deterministic` and `_hash_verify` now return `NC_ERR` for a pre-hash with less
  collision strength (FIPS 202 Table 4): SHA2-224, SHA2-512/224 and SHA3-224 on every set;
  SHA2-256, SHA2-512/256, SHA3-256 and SHAKE128 on the 192 and 256 sets; SHA2-384 and SHA3-384
  on the 256 sets (the same rule as "digest at least 2n bytes"). Signing refuses before drawing
  randomness and zeroes the signature; verification refuses whatever the signature
  (fail-closed), so such signatures from other implementations no longer verify. Rust:
  `Err(NcError::InvalidInput)` / `false`; Python: `NcError` from signing and verification,
  both backends. The 23 ACVP vectors in `tests/kat/slhdsa` with such combinations are now
  tested as expected refusals (counted per file), and 11 ACVP sigGen vectors with strong
  enough pre-hashes are added to `slhdsa_siggen_ext.txt` so that every set keeps bit-exact
  pre-hash coverage. Table and reasoning: `src/slhdsa/README.md`, "Minimum strength of the
  pre-hash"; LIMITATIONS.md. (PR #47)

### Development (no change to the library's behaviour)

- The BINSEC constant-time job (ct-binsec) now also checks the machine code of the Rust
  ML-KEM, SLH-DSA, HQC (by components), ChaCha20-Poly1305, AES-256-GCM, Ascon-AEAD128,
  HMAC / HKDF, Rijndael-256, X25519, X-Wing and HPKE crates, in one job per driver and
  platform. No leak of a secret was found. The deliberately public points are listed:
  among them the SLH-DSA WOTS+ chain length and the AEAD tag verdict. They are recorded in
  docs/CT_EVIDENCE.md section 15, with the crates that are not covered yet. (PR #43)
- **TLS 1.3 interoperability with openHiTLS, an independent TLS implementation (CI
  only).** A new, non-required workflow, `interop-openhitls`, builds openHiTLS in CI from a
  pinned commit of its GitHub mirror (tag `openhitls-0.4.0-alpha21`, commit and tree
  checked). Nothing of openHiTLS is committed or redistributed. The workflow runs it against
  the rustls provider (new test-only example `interop_peer`) and against the OpenSSL
  provider. Covered: the three RFC 10024 hybrid groups with ML-DSA-44/-65/-87 certificates
  and signature schemes, in both directions; openHiTLS' command-line tools with their
  defaults; and two negative cases that must be refused without a classical fallback.
  First run: 44 of 44 cases pass, no known gap. Licence and supply-chain position: docs/CI.md,
  "The workflow interop-openhitls". The pin is in the upstream drift review
  (`upstreams.yml`, entry `openhitls`). (PR #45)

## [0.1.2] - 2026-12-27

The pull request each entry comes from is named at its end. Security-relevant: a
constant-time fix of the Rust ML-DSA port (PR #40) and outputs that were not wiped on
error paths of the HPKE C functions (PR #31) and of the ML-DSA C key-pair functions
(PR #32); see "Fixed".

### Added

- **OpenSSL provider: ML-DSA external mu and CMS KEMRecipientInfo with ML-KEM keys**, with
  OpenSSL's parameter names and semantics. The signature parameter `mu` (ML-DSA only, as in
  OpenSSL 3.5 and later) signs and verifies a 64-byte mu computed elsewhere (FIPS 204
  Algorithm 7 line 6); the result is an ordinary ML-DSA signature of the message. ML-KEM keys
  report `ri-type` (KEMRecipientInfo) and `kemri-kdf-alg` (HKDF-SHA256), as OpenSSL 3.6 and
  later's own ML-KEM, so CMS encrypts to and decrypts with them (module built for OpenSSL 3.6
  or later). The signature operations also offer `EVP_PKEY_sign_message_init()` /
  `EVP_PKEY_verify_message_init()` (OpenSSL 3.4 and later), through which OpenSSL documents
  external mu. Tested against OpenSSL's own ML-DSA and ML-KEM in both directions
  (`integrations/openssl-provider/README.md`, "Use" and "CMS"). (PR #34)
- **RFC 9180 conformance matrix of HPKE, `docs/conformance/hpke.md`.** Every normative
  statement of RFC 9180 sections 4 to 10 (105 candidates: BCP 14 keywords, stated input
  limits, the pseudocode that raises) is either a row with the enforcing code and the tests in
  C, Rust and Python and a verdict (45 rows: 30 conformant, 5 deviations recorded, 10 caller
  duties documented) or a row that says why it asks nothing of the library (60). No MUST of
  RFC 9180 is violated; the five findings of the first audit are resolved (see "Changed").
  Built with the new project skill `spec-conformance-audit`
  (`.claude/skills/spec-conformance-audit/`); `tools/ci/check-tree.sh` checks the matrix
  (check 5): it fails when a line it cites changes. (PR #28)
- **ML-DSA: tests of the signing mask and of the stack use**, in C, Rust and Python, after
  RustCrypto/signatures pull request 1567 and `ml-dsa/tests/stack.rs`. The mask tests
  (`tests/test_mldsa_mask.c`, `src_rust/nc_mldsa/tests/mask.rs`,
  `src_python/tests/test_mldsa_mask.py`) recover the mask y = z - c*s1 from signatures and the
  secret key and check, for ML-DSA-44, -65 and -87, that the masks of 8 messages under one rnd
  and of one message under 8 values of rnd share no polynomial, and that no mask polynomial has
  4 or more equal coefficients at distance 1 or 2 or 4 or more zeros: the two bug classes of
  D. J. Bernstein, "Exploiting ML-DSA bugs" (2026), which pass every sign-then-verify test but
  give a forgery from two signatures. Each check was shown to fail on a deliberately broken
  build of each language. The stack tests (`tests/test_mldsa_stack.c`,
  `src_rust/nc_mldsa/tests/stack.rs`) run key generation, signing and verification on a thread
  with a small, fixed stack, chosen from measured peaks, in optimised and unoptimised builds;
  CI prints the measured peaks (`docs/CI.md`). No library code changed. (PR #38)
- Tests: the Python Wycheproof test of ML-KEM checks the reason of each rejection (C error
  code with the native backend, else the message), as the C and Rust tests do. (PR #29)

### Changed

- **HPKE: the findings of the RFC 9180 conformance audit are resolved**
  (`docs/conformance/hpke.md`, "Resolved findings").
  - The SHA-256 input limit of `ikm` (2^61 - 84 bytes, RFC 9180 table 4) is checked in the one
    function every DHKEM derivation goes through, in C and Rust as in Python. So
    `nc_hpke_kem_encap_derand` (Rust `kem_encap_derand`) now also refuses a longer `ikmE` with
    `NC_HPKE_ERR_FAIL`; no real input is that long. New C test: one byte above each HKDF-SHA256
    limit of table 4 is refused, without the memory.
  - Rust `derive_key_pair` no longer applies that SHA-256 limit to the ML-KEM and hybrid KEMs:
    they derive with SHAKE256 (draft-ietf-hpke-pq-05 sections 3 and 4), as C and Python
    already did.
  - Documented as decisions, with the RFC text quoted, in the C header, the Rust and Python API
    documentation and `src/hpke/README.md`: the PSK minimum stays 32 bytes for every KDF, not
    the recommended Nh (the RFC's own vectors use 32-byte PSKs with HKDF-SHA512); the
    RECOMMENDED 64-byte limit for psk, psk_id, info and exporter_context is not imposed, and
    callers that must interoperate with implementations applying it keep their values within
    64 bytes. Documented caller duties: an `ikm` must not be reused (RFC 9180 section 9.2.3),
    and the information that orders the messages belongs in the associated data (section 9.7.1).
    (PR #31)

### Fixed

- **ML-DSA (Rust): sign masks of secret coefficients behind a value barrier.** rustc 1.100.1
  compiled the wrap `a1 ^= ((43 - a1) >> 31) & a1` in `decompose` (ML-DSA-44) into a compare
  and a conditional jump on a coefficient of the secret `w = A*y` wherever the loop was not
  vectorised (found by BINSEC: in the scalar fallback of `sign_mu`, which the build selects only
  for overlapping buffers, and in the BINSEC driver). The masks in `decompose`, `poly_caddq`,
  `poly_chknorm` and MakeHint now pass through `nc_common::ct::value_barrier_u32` (a
  best-effort barrier). Outputs are unchanged (KATs, ACVP, Wycheproof, a new exhaustive test of
  `decompose` against FIPS 204 Algorithm 36). Cost, measured on GitHub-hosted runners:
  signing 2 to 5.2 % slower (5.2 % for ML-DSA-44 and -87 on macOS arm64), key generation and
  verification within the noise (`docs/CT_EVIDENCE.md`, section 14). (PR #40, PR #41)
- **HPKE (C): three error paths left an output unwiped**, against the rule "on every failure all
  outputs are zeroed" (`src/hpke/README.md`): `nc_hpke_setup_sender` and
  `nc_hpke_setup_sender_derand` with a known KEM but an unknown KDF or AEAD did not zero `enc`;
  `nc_hpke_context_seal` with a NULL context, or a NULL `aad` or `pt` with a non-zero length,
  did not zero `ct`; `nc_hpke_kdf_derive` with a NULL `ikm` and a non-zero length did not zero
  `out`. All three now zero the output; `ct` is left alone only when it is NULL or
  `ptlen + 16` does not fit a `size_t`. Rust and Python return their outputs and were not
  affected. Found by the api-misuse-and-parity audit. (PR #31)
- **ML-DSA (C): the key-pair functions left an output unzeroed on a NULL argument.**
  `nc_mldsa_<ps>_keypair_internal` with a NULL seed `xi`, and `keypair` /
  `keypair_internal` with only one of `pk`, `sk` NULL, returned an error without zeroing the
  output buffer that was given. They now zero it, as the header states for every failure
  ("keypair zeroizes pk and sk"); all three parameter sets. The Rust and Python APIs cannot
  express these calls (no NULL, no caller buffers) and are unchanged. (PR #32)

### Development (no change to the library's behaviour)

- Binary-level constant-time verification of the Rust ML-DSA port with BINSEC
  (through cargo-checkct), in the new workflow `ct-binsec.yml` on x86-64 and aarch64 Linux.
  The drivers (`src_rust/ct_binsec/`, a separate workspace that is not built with the
  library crates) analyse key generation from the seed, deterministic signing and signing
  with `rnd` through the public API, the parts of both behind the library's deliberate
  declassifications, and verification as a control. Results and their limits:
  `docs/CT_EVIDENCE.md`, section 14. Its first finding, a branch on a secret coefficient in
  the Rust `decompose` of ML-DSA-44, was fixed in PR #40. Not a required check; no change to
  the library. (PR #37)
- The Claude Code project skill `integration-hardening`
  (`.claude/skills/integration-hardening/`) and the workflow `integration-hardening.yml` for
  the OpenSSL provider. Reading parts: a shared-state audit of the provider sources (writes
  to a reference-counted key that an entry point can reach after the key is shared, with the
  chain to the write and the readers), proposals of life-cycle and concurrent mutator tests,
  and a comparison of the parameters and TLS capabilities the provider offers with OpenSSL's
  own implementation of the same algorithms. Run parts, on GitHub: the provider and its tests
  against OpenSSL 3.0.22, 3.2.6, 3.4.8, 3.5.10, 3.6.5, 4.0.4 and 4.1.1 with GCC and clang, and
  under ThreadSanitizer and AddressSanitizer + UndefinedBehaviorSanitizer against OpenSSL
  3.5.10 and 4.1.1 built with the same sanitizer. Weekly, by hand and on pull requests that
  change the provider; not a required check (`docs/CI.md`). Run against the provider sources
  before keys became immutable, it reports the defects fixed then (immutable keys, DTLS 1.3,
  `security-category`). No library or provider code changed. `tools/ci/build-openssl.sh`
  takes optional Configure options for the instrumented builds. (PR #27)
- The Claude Code project skill
  `api-misuse-and-parity` (`.claude/skills/api-misuse-and-parity/`). It maps the public API of
  C, Rust and Python onto each other (from the export list and `_spec.py` that
  `gen_bindings.py` writes), generates misuse cases from the limits the headers and READMEs
  state (lengths, NULL and empty inputs, aliasing, reuse, error codes, zeroisation on error),
  runs them in all three languages, compares the results and holds them against the
  conformance matrix `docs/conformance/<module>.md`. Recipes for HPKE and ML-DSA. New check 6
  of `tools/ci/check-tree.sh`: every exported C function has a Rust and a Python counterpart,
  or the name map records why not. (PR #30)
- The project skill `upstream-drift-review`
  (`.claude/skills/upstream-drift-review/`) records every vendored upstream, the vector sources
  and the Internet-Drafts with their exact pins (`reference/upstreams.yml`), verifies them on
  the upstream hosts, and collects the upstream commits since the last review for triage; the
  review state is kept in `docs/reviews/upstream-drift/ledger.md`, seeded with the 42 items of
  the review of OpenSSL's commits of 2024-12-20 to 2026-12-18. `tools/ci/check-tree.sh` (check
  7) now fails when a pin in `upstreams.yml` and the README it cites disagree, or a vendored
  directory has no pin. First runs (`docs/reviews/upstream-drift/2026-12-22.md`): OpenSSL
  `master` up to 2026-12-22, mlkem-native and mldsa-native since v2.1.0, faest-ref since
  v3.1.0 and the-sqisign since the pin contain no fix that applies to the code built here;
  mqom-v3 since v3.0.0 has three (a fail-open error macro reachable on an allocation failure,
  a constant-time expression, stack wipes of secret seeds), proposed as local patches and since
  ported (the MQOM entry of 0.1.1). `src/qruov/README.md` now names the pqov commit of
  `portable/aes128_4r_ffs.*` (established by content) and the upstream UTC date of the QR-UOV
  commit. (PR #29)
- Release tooling: `tools/release/run_tests.py` accepts the ctest property `SKIP_RETURN_CODE`,
  which the test `mldsa_stack` (PR #38) sets, and records such an exit as "skipped". A skipped
  test counts as not passed, so a release still needs every test to run; before, the script
  refused the property and every release build stopped before its tests. (PR #42)

## [0.1.1] - 2026-12-22

The pull request each entry comes from is named at its end.

### Added

- **SLH-DSA's SHA2 sets use the processor's SHA-256 instructions where it has them.** The
  SHA-256 compression of slhdsa-c (`src/slhdsa/upstream/sha2_256.c`, a small patch marked
  `libnewciphers:`) now calls the hardware compression of `nc_hash` (SHA-NI on x86-64, ARMv8
  SHA-256 on AArch64), chosen at run time at every compression; otherwise slhdsa-c's unchanged
  portable code runs. Results are bit-identical: all ACVP vectors pass on both (ctests `slhdsa`
  and `slhdsa_cpu_env`), and a differential test compares the compression, SHA-224 / SHA-256 and
  keygen / sign / verify of the six SHA2 sets on both. Measured in the release dry run on the
  GitHub runners (`src/slhdsa/README.md`, "Performance"): SLH-DSA-SHA2-128s and -128f sign and
  verify 3.2x to 3.5x faster on the x86-64 runners with SHA-NI, 2.4x to 3.5x on the Linux and
  Windows arm64 runners (Neoverse-N2 and -V3), 3.0x to 4.9x on the Apple M1 runner; the 192 and
  256 sets gain less (mostly 1.9x to 3.6x), because their SHA-512 stays portable. The SHAKE sets are unchanged; so are the Rust
  port and the pure-Python backend. Off with `NC_CPU_DISABLE=sha_ni,sha2` or
  `-DNC_HASH_HWACCEL=OFF`. No function is added. Constant time: ct_check and dudect targets
  `slhdsa_sha2_128f_hw` / `slhdsa_sha2_128f_sign_hw`, and the ctest `slhdsa_hw_disasm`, which
  fails if `libnc_slhdsa.a` contains a SHA-256 instruction of its own (`docs/CT_EVIDENCE.md`,
  section 13). With more samples dudect flags SLH-DSA-SHA2-128f signing on the Neoverse-N2
  runners on both compressions; new null and two-fixed-keys controls show that the time depends
  on the key, and a count of compressions shows a key-dependent number of WOTS+ chain steps,
  set by values that verification recomputes from the signature (section 13 there;
  `LIMITATIONS.md`). (PR #26)
- **SHA-224 and SHA-256 use the processor's SHA instructions where it has them.** `nc_hash`
  (and with it HMAC and HKDF with these hashes in `nc_kdf`, and `nc_hpke`, `nc_keys`, the
  hybrids and the Python native backend wherever they hash with SHA-256) now has a second
  compression function with SHA-NI (with SSSE3 and SSE4.1) on x86-64 and the ARMv8 SHA-256
  instructions on AArch64. Every call chooses it at run time when the processor reports the
  instructions; otherwise the unchanged portable code runs. Results are bit-identical (every
  NIST vector on both, differential test). Measured on
  the GitHub runners for 1 MB: about 5.7x to 6.5x on the x86-64 runners with SHA-NI (AMD EPYC
  9V74 in the final dry run; 5.3x to 7.1x on Intel Xeon and AMD EPYC runners in earlier ones)
  and on the Linux and Windows arm64 runners, 9.5x to 14x on the Apple M1 runner; less for short messages (`src/hash/README.md`, "Performance"). The
  Intel macOS runner has no SHA-NI and keeps the portable code. Off at run time with
  `NC_CPU_DISABLE=sha_ni,sha2`, off at build time with `-DNC_HASH_HWACCEL=OFF`. SHA-384,
  SHA-512, SHA-3 and SHAKE are unchanged. The Rust port and the pure-Python backend are
  unchanged.
  Constant time: Valgrind and dudect for the ARMv8 code, dudect for the SHA-NI code (which does
  not run under Valgrind), and for both a new machine-code audit, ctest `hash_hw_disasm`
  (`tools/ct/disasm_audit.py`), in every C CI job and release build: it fails if a branch or a
  memory address of the compiled compression depends on loaded data
  (`docs/CT_EVIDENCE.md`, section 11). (PR #16)
- Tests: further external conformance suites run in the C, Rust and Python test suites. Project
  Wycheproof (commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, Apache-2.0): the twelve HPKE
  files (367 tests: X25519 and ML-KEM-512/768/1024, base mode; encapsulation-key validation,
  Open, message sequences) and the Ascon-AEAD128 file (252 tests), converted by
  `tools/wycheproof/convert_hpke_ascon.py`. NIST ACVP (ACVP-Server commit
  `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, NIST software notice): the X-Wing keyGen set (25
  tests) and the four Ascon SP 800-232 sample sets (420 tests, of which the 17 with whole-byte
  lengths run and 403 with lengths in bits are counted as not applicable), converted by
  `tools/acvp/convert_xwing_ascon.py`. Every test that runs passes; no library code changed.
  The ACVP X-Wing encapDecap set is not used: its expected values contradict FIPS 203 and the
  draft because of a defect in the ACVP test generator, not in the library
  (`tests/kat/hybrid/README.md`). Upstream files and SHA-256 are in
  `tests/kat/hpke/README.md`, `tests/kat/ascon/README.md` and `tests/kat/hybrid/README.md`.
  (PR #24)
- **Arm DIT (data-independent timing) around the public API on AArch64.** Every public
  function of a scheme header sets PSTATE.DIT for its duration where the system reports
  FEAT_DIT (Linux with `HWCAP_DIT`, macOS; not Windows) and restores the caller's value on
  every return. Done by generated entry wrappers; the functions themselves are unchanged.
  `-DNC_ARM_DIT=OFF` leaves them out. About 40 ns per call on an Apple M1 when the caller
  has the bit clear. No effect on other architectures. Static libraries for AArch64 also
  define the functions behind the wrappers under the suffix `_nodit`; these are not API.
  (PR #18)
- `ct_dudect`: five two-fixed-values controls (`*_fix2`) for the symmetric targets. (PR #18)
- Tests: the Project Wycheproof vectors for ML-KEM (12 files, 1725 tests) and ML-DSA (9 files,
  1138 tests) are run by the C, Rust and Python test suites, next to the NIST ACVP vectors.
  Source: <https://github.com/C2SP/wycheproof>, commit
  `cb2308fa39a7451e03405ef4796d62dc9924d82d`; licence Apache-2.0. The files are in
  `tests/kat/mlkem` and `tests/kat/mldsa` in a line format, converted and checked by
  `tools/wycheproof/convert_mlkem_mldsa.py`; upstream files and SHA-256 are in the `README.md`
  of the two directories. No library function is added. (PR #6)
- **ML-KEM runs mlkem-native's assembly where the processor has it.** `nc_mlkem` (and with it
  `nc_hybrid`, `nc_hpke`, `nc_keys` and the Python native backend) now contains a second build
  of mlkem-native v2.1.0 with upstream's x86_64 AVX2 and AArch64 Neon assembly backends, which
  upstream proves in HOL Light. Every operation chooses it at run time when the processor
  reports the features it needs (x86_64: AVX2, SSE4.1, BMI2, POPCNT; AArch64: Advanced SIMD);
  otherwise the unchanged portable C build runs. Results are bit-identical (all ACVP and
  Wycheproof vectors on both builds, differential test). Measured speed-up on the GitHub
  runners: about 2.6x to 3.5x on x86_64 and 1.4x to 2.0x on arm64 (`src/mlkem/README.md`,
  "Performance"). Off at run time with `NC_CPU_DISABLE=avx2,asimd`, off at build time with
  `-DNC_MLKEM_NATIVE=OFF`. On windows-x86_64 the kernels are called with the System V
  convention that upstream declares for them; a test checks that the Microsoft x64 callee-saved
  registers are preserved. Timing evidence: Valgrind and dudect on x86_64, and since
  ct-evidence run 50981586864 also for the Neon build on arm64 (`docs/CT_EVIDENCE.md`,
  sections 1a, 5e and 9; `LIMITATIONS.md`). The Rust port and the pure-Python port are
  unchanged. (PR #9)
- **One module detects the CPU features for every accelerated code path, and they can be
  switched off.** New public function `size_t nc_cpu_features(char *buf, size_t buflen)` in
  `nc_common.h`: the feature names the library uses in this process (Python:
  `backend.info()["cpu_features"]`). The environment variable `NC_CPU_DISABLE=<name>[,<name>...]`
  or `all`, read once per process, removes features (it can only switch accelerated code off;
  a value that is not understood removes everything; ignored in set-user-ID processes); the
  CMake option `NC_CPU_ENV=OFF` compiles the lookup out. `nc_aead` selects its hardware backend
  through it, with the same selection as before. The binding generator version goes from 2 to
  3 (native API hash `9f434633ba05603a`). New tests `cpu`, `cpu_env_list`, `cpu_env_invalid`,
  `aead_cpu_env`. (PR #3) With the ML-KEM backends `nc_cpu_features()` also reports `popcnt`
  (x86-64), which `NC_CPU_DISABLE` accepts as well. (PR #9)
- **ML-DSA uses the x86-64 AVX2 and AArch64 Neon assembly of mldsa-native**, chosen at run
  time for each operation: on x86-64 when the processor reports AVX2 (with the YMM state saved
  by the operating system) and POPCNT, on AArch64 always (Advanced SIMD is part of every
  supported AArch64 system; with SHA3 where the compiler targets it). Otherwise, and with
  `NC_CPU_DISABLE=avx2` or `asimd`, the portable C runs as before. Outputs are identical byte
  for byte; key generation, signing and verification are faster (measured numbers in
  `src/mldsa/README.md`). The code is from the same release as the portable code (v2.1.0);
  its HOL Light proofs and their limits are summarised in `src/mldsa/README.md`. CMake option
  `NC_MLDSA_NATIVE` (on); `-DNC_MLDSA_NATIVE=OFF` builds the portable code only. The Rust port
  and the pure-Python backend are unchanged; the Python `native` backend gets the assembly
  through the C library. (PR #8)
- The top-level `CMakeLists.txt` enables the assembly language (`.S` files, assembled by the C
  compiler) with GCC and clang (added with the ML-KEM backends, used by both). A project that
  includes the library with `add_subdirectory()` needs nothing else; with another compiler the
  assembly is left out. (PR #9)
- Tests: `mldsa_cpu_env` (the ML-DSA test with `NC_CPU_DISABLE=avx2,asimd`), `mldsa_bench`
  (running times of both code paths, never fails on a time), on Linux `mldsa_asm_proved`
  (the assembled routines are the machine code of upstream's proofs), and on Windows x86-64
  `mldsa_win64_abi` (every callee-saved register of the Microsoft x64 convention survives the
  calls into the SysV assembly). `ct_check` and
  `ct_dudect` have `_native` ML-DSA targets; their existing ML-DSA targets now always run the
  portable code. (PR #8)
- CMake option `NC_WERROR` (default `OFF`), in the library and in
  `integrations/openssl-provider`: with GCC or clang it adds `-Werror` for C and preprocessed
  assembly of this project (not for a project that includes it with `add_subdirectory()`, not
  for CMake's feature checks); with another compiler the configuration stops with an error. The
  CI jobs build with it. The clang warnings it would have turned into errors are gone: the
  GCC-only `-Wno-stringop-*` options of MQOM are passed to GCC only, and two comments in test
  programs were reworded. No generated code changes. (PR #20)

### Changed

- **AES-GCM is faster on the hardware backend** (AES-NI + PCLMULQDQ on x86-64, AES + PMULL on
  AArch64; the same instructions and CPU features as before, nothing new is detected or
  required). GHASH works on 128-bit vectors with one reduction per eight blocks (aggregated
  reduction with H^1 .. H^8 precomputed per call, Karatsuba); counter mode builds its counter
  blocks in registers and runs eight AES blocks per pass on both architectures; encryption
  does counter mode and GHASH in one loop. Decryption still verifies the tag before it writes
  plaintext. Output is identical byte for byte (all vectors on both backends, differential test
  against the portable code and the previous hardware code). The precomputed powers take 256
  bytes in the per-call GCM state, are computed only for inputs of eight blocks or more and are
  wiped with that state. Measured speed-up: see `src/aead/README.md`, "Speed". The portable
  code, AES key wrap and the Rust and Python ports are unchanged. Tests: `aead_speed` (a
  measurement that always passes); `ct_check` target `aead_aes_gcm_hw` also runs a 300-byte
  message, and `ct_dudect` has the targets `aead_aes_gcm_encrypt_long_hw` and
  `aead_aes_gcm_decrypt_long_hw`. (PR #15)
- **The shared library exports only the public API.** `libnewciphers.dll`, `libnewciphers.so`
  and `libnewciphers.dylib` (`-DNC_BUILD_SHARED=ON`, the release archives) export exactly the 761
  functions declared in `include/nc_*.h`. Before, they exported every external symbol of the
  static libraries, internal helpers included (the Windows x86-64 DLL of the release dry run
  listed 8006 names). The list is `src/common/nc_exports.txt`; `gen_bindings.py` writes it from
  the same parse of the headers that gives the API hash of the Python binding, which is
  unchanged. A program that called an undeclared `nc_*` function through the shared library no
  longer links. On macOS, where zig's Mach-O linker ignores export lists, the build compiles
  the C code of the shared library with `-fvisibility=hidden` and force-includes a header,
  generated from the same list, that gives the public functions default visibility; the static
  libraries of such a build (`-DNC_BUILD_SHARED=ON` on macOS) therefore mark their internal
  symbols private external, which changes nothing for a program that links them. Elsewhere the
  static libraries are unchanged. The upstream API functions of SQIsign inside `nc_sqisign` no
  longer carry default visibility. The unexported version string `nc_common_shared_version` is
  no longer in the export table. (PR #12 for Windows and Linux, PR #14 for macOS)
- `ct_dudect` primes the key pool by default (`prime=0` selects the earlier measurement
  loop); `ct_check` prints the ML-KEM / ML-DSA build that its hybrid, HPKE and `keys`
  targets run. (PR #13)
- **`NC_CPU_DISABLE` now applies to FAEST.** FAEST's accelerated code (AES-NI, AVX2 and
  PCLMULQDQ on x86-64, ARMv8 AES and NEON on AArch64) is selected through the shared CPU
  feature module like every other accelerated path; before, FAEST had a detection of its own
  and ignored the variable. `NC_CPU_DISABLE=avx2` gives FAEST its SSE2 field arithmetic and
  AES-NI, `NC_CPU_DISABLE=aes` or `all` its portable code. Mind the cost: without AES
  instructions FAEST uses a C AES that is slower by two orders of magnitude (one signature
  0.7 s to 80 s instead of milliseconds; on Windows the AES of the operating system is used
  and the difference is small). Keys, signatures and known answers do not depend on the
  selection. A process that already set `NC_CPU_DISABLE` for AES-GCM gets the slower FAEST
  with this version. (PR #11)
- **ML-DSA: every signing function refuses a secret key in which a coefficient of s1 or s2 is
  outside [-eta, eta].** Affected: `sign`, `sign_ctx`, `sign_ctx_deterministic`,
  `sign_internal`, `hash_sign_digest`, `hash_sign_digest_deterministic`, `sign_extmu` and
  `sign_extmu_deterministic`, for ML-DSA-44, -65 and -87, in C, Rust and Python (both
  backends). C: non-zero return, zeroized signature, `*siglen = 0`. Rust:
  `NcError::InvalidInput`. Python: `NcError`. The key is checked before random bytes are
  drawn. Before, only `pk_from_sk` checked the range, and the signing functions signed with
  such a key (found with the six `InvalidPrivateKey` vectors of Project Wycheproof); a
  signature made with it can leak secret information, because the rejection sampling of
  ML-DSA relies on that range. Keys made by key generation, and keys that `pk_from_sk`
  accepts, are not affected, and no prototype changed. The check is the range of s1 and s2
  only: `pk_from_sk` remains the complete check of an imported key (t0, tr). (PR #6)
- **FAEST signing refuses a secret key that breaks the key-generation rule.**
  `nc_faest_<ps>_sign` and `nc_faest_<ps>_sign_with_randomness` return `NC_ERR` and wipe the
  output (Rust `sign` / `sign_with_randomness`: `NcError::InvalidInput`; Python: `NcError`)
  for a secret key whose OWF key has its two lowest bits both set. Key generation never
  produces such a key. Before, signing returned success and a signature that does not verify.
  The check comes with upstream faest-ref 3.1.0; `validate_keypair` is unchanged and is still
  what checks that a public key belongs to a secret key. (PR #10)
- **FAEST is upstream's faest-ref 3.1.0 instead of 3.0.0** (same FAEST specification v3.0;
  keys, signatures and known answers are unchanged). The library now selects ARMv8 AES and
  NEON code on AArch64 and AES-NI with AVX2 and AVX2 field arithmetic on x86-64 at run time:
  on arm64 Linux and macOS, where FAEST had no hardware AES and one signature took 0.75 s to
  47 s, the complete FAEST test now takes 66 s and 93 s on the GitHub runners instead of 73
  and 100 minutes. New CMake options: `NC_FAEST_HWACCEL` (default `ON`; `OFF` builds
  the portable code only) and `NC_FAEST_VAES` (default `OFF`). Peak heap use per signature
  is at most 13 MB (FAEST-256s), before 14 MB. See `src/faest/README.md`. (PR #10)
- **HPKE `DeriveKeyPair` refuses input keying material shorter than Nsk, for every KEM.**
  `nc_hpke_derive_key_pair` (Rust `derive_key_pair`, Python `hpke_derive_key_pair`) returns
  `NC_HPKE_ERR_FAIL` (`HpkeError::Fail`, `ERR_FAIL`) when `ikm` is shorter than the private
  key: 32 bytes for DHKEM(P-256), DHKEM(X25519) and the hybrid KEMs MLKEM768-P256,
  MLKEM1024-P384 and MLKEM768-X25519, 48 bytes for DHKEM(P-384), 64 bytes for ML-KEM-512,
  -768 and -1024. Before, every length was accepted, and an empty `ikm` gave a key pair that
  anyone can compute. RFC 9180 section 7.1.3 recommends the length ("SHOULD have length at
  least Nsk"), draft-ietf-hpke-pq-05 section 4 recommends 32 bytes for the hybrid KEMs and
  states nothing for ML-KEM; the library enforces it as a hardening. Keys derived from Nsk
  bytes or more are unchanged. (PR #7)
- **The deterministic HPKE encapsulation of the DHKEMs refuses `ikmE` shorter than Nsk.**
  `nc_hpke_setup_sender_derand` and `nc_hpke_kem_encap_derand` (and their Rust and Python
  counterparts) return the same error for DHKEM(P-256), DHKEM(P-384) and DHKEM(X25519),
  because `ikmE` is the `ikm` of the ephemeral key pair. For the other KEMs `ikmE` already
  had to have exactly `nc_hpke_kem_nrandom(kem)` bytes. (PR #7)
- **X-Wing `DeriveKeyPair` refuses input keying material shorter than 32 bytes.**
  `nc_hybrid_xwing_derive_keypair` returns `NC_HYBRID_ERR_FAIL` (Rust `xwing::derive_keypair`:
  `NcError::InvalidLength`; Python `xwing.derive_keypair`: `NcError`). Before, every length
  was accepted, also zero. draft-connolly-cfrg-xwing-kem-11 states no length; the minimum is
  a hardening of this library. Keys derived from 32 bytes or more are unchanged. (PR #7)
- The pure-Python port refuses an `ikm` above the input limit of SHA-256 (2^61 - 84 bytes) for
  DHKEM(P-256) and DHKEM(X25519), as the C library and the Rust port already did. (PR #7)
- **OpenSSL provider: the three hybrid TLS groups and ML-DSA are offered for DTLS 1.3.** They
  declare minimum DTLS version `DTLS1_3_VERSION` instead of "not for DTLS", in a module built
  against OpenSSL headers that define it (4.1); a module built for OpenSSL 3.0 to 4.0 is
  unchanged. (PR #5)
- **OpenSSL provider: SLH-DSA is a TLS 1.3 signature algorithm.** The twelve SLH-DSA
  parameter sets are registered as TLS-SIGALG capabilities (OpenSSL 3.2 and later; DTLS 1.3
  with 4.1 and later), code points 0x0911 (`slhdsa_sha2_128s`) to 0x091C (`slhdsa_shake_256f`).
  The code points are **provisional**: they are those of the expired individual draft
  draft-reddy-tls-slhdsa-02 and of the IANA registry entries that name it. A client context
  that uses the provider now sends these twelve SignatureScheme values (24 bytes) in its
  ClientHello. (PR #5)
- **OpenSSL provider: key parameter `security-category`** (OpenSSL 3.6 and later,
  `EVP_PKEY_get_security_category()`): every key reports its NIST security category; before,
  -1. ML-KEM 1 / 3 / 5, ML-DSA 2 / 3 / 5, SLH-DSA 1 / 3 / 5, HQC 1 / 3 / 5, X-Wing 1,
  X25519MLKEM768 and SecP256r1MLKEM768 3, SecP384r1MLKEM1024 5; the sources are in
  `integrations/openssl-provider/README.md`. (PR #5)

### Fixed

- **MQOM: signing reported success after a failed memory allocation** (One-Tree sets, `_ot`).
  Upstream's `ERR_NULL()` macro jumped to the cleanup without setting an error, so a failed
  allocation in the BLC commitment after an earlier successful step made `sign` return 0 with
  a signature that does not verify. Fixed by porting upstream mqom-v3 `38213d974a`; a new test
  makes every allocation of keypair, sign and verify fail in turn for all 18 sets. Two more
  upstream fixes are ported with it: `bb0646cc1e` (one GF(16) to GF(256) lift kept
  constant-time against compiler optimisation) and `a698752c44` / `951a72954e` (secret seeds
  wiped from the stack after the bitsliced Rijndael and SeedCommit). Known answers unchanged.
  Not affected: the Rust and Python ports (`nc_mqom`, `newciphers.mqom`). (PR #35)
- **OpenSSL provider: a key that holds key material can no longer be changed (use after
  free).** A second "set public key" (`EVP_PKEY_set1_encoded_public_key`, `km_set_params`,
  import, the decoders) freed the public key in place while operation contexts and other
  threads that share the key read it without a lock: AddressSanitizer showed a
  heap-use-after-free in an encapsulation, ThreadSanitizer 18 data races. Now another value is
  refused, the identical value is accepted without writing anything, and nothing is added to a
  filled key, as in OpenSSL (error `PROV_R_KEY_IMMUTABLE_ONCE_SET` where the headers have it,
  otherwise `PROV_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE`). All 25 algorithms of the
  provider. (PR #5)
- **SDitH, UOV, SNOVA: the four findings of UndefinedBehaviorSanitizer are fixed;** the list
  of known findings is empty, and any report fails the CI job. SDitH: the vendored XKCP Keccak
  accessed byte buffers through `uint64_t *` (misaligned access; now `memcpy` lane access as in
  XKCP commit 78477d2), and `verif_delta0` in `sdith_verify` was mapped without alignment (now
  32-byte aligned, as upstream's open pull request 10 does). UOV: `hash_final_digest(NULL, 0,
  ...)` added 0 to a null pointer (the addition is skipped for zero blocks). SNOVA: the
  library's wrapper passed an empty message as `(NULL, 0)` to a `memcpy` (now a pointer to an
  empty array). No wrong output was seen; a misaligned access can crash on strict-alignment
  processors. Outputs and known answers are unchanged. (PR #22)
- **AES-GCM, HQC, SDitH: no loop control derived from secret data with GCC 13 on AArch64.**
  GCC 13.3 at `-O2` for AArch64 ran three small loops (`aead_gcm_ctr32`, HQC's
  `gf_carryless_mul`, the counter loop of SDitH's AES-CTR) on a secret-derived value and
  ended them by comparing two such values. Iteration counts and addresses did not depend on
  the secret, but Valgrind reported the jumps (`docs/CT_EVIDENCE.md`, section 1a). The
  secret operand now passes an optimisation barrier. Outputs are unchanged. Not affected:
  the release binaries (built with zig) and GCC 13.3 on x86-64. (PR #13)
- SDitH signing no longer calls `memcpy` with identical source and destination
  (`prover_midsize_to_fullsize_std_vole_ct_ref`). (PR #13)
- Rust port: the `nc_sqisign` crate did not compile on Linux and macOS (module paths through a
  non-existent directory); fixed, and the whole Rust workspace is now tested on Linux in CI
  (PR #4).
- Rust port: one item of the `nc_common` crate documentation was parsed as a link definition
  and rendered wrongly. (PR #25)

### Development (no change to the library's behaviour)

- Pull-request CI (`.github/workflows/ci.yml`, described in `docs/CI.md`): C with GCC, clang
  and MinGW GCC, sanitizers, the Rust workspace, the rustls integration, the OpenSSL provider
  against several OpenSSL releases, the Python suites, static hygiene. (PR #1) Since then:
  `shellcheck` on every tracked shell script (PR #17), `cargo fmt --check` after a `cargo fmt`
  over the tree (PR #21), `cargo clippy -D warnings` on every pinned Rust toolchain, with
  `src_rust/clippy.toml` (`msrv = "1.83"`) (PR #25), and compiler warnings as errors (PR #20).
- Timing evidence on arm64 and on all six platforms: time sources of `ct_dudect` for arm64,
  null and other control targets, Valgrind 3.28.1 built from a pinned source tarball, and the
  workflow `.github/workflows/ct-evidence.yml` (`ct_check` under Valgrind on linux-arm64 and
  linux-x86_64, `ct_dudect` on all six platforms; not a required check). (PR #2) A pull
  request that changes only `*.md` files does not start it. (PR #17)
- Documentation of the applied repository settings and current CI run times (PR #19); the
  skill `vector-coverage-inventory`, which lists the test vectors each language reads
  (PR #23).

## [0.1.0] - 2026-12-20

The first pre-release. What it contains, what is verified and what is not is described in
`README.md` and `LIMITATIONS.md` of the tag `v0.1.0`.

[Unreleased]: https://github.com/dcasota/libnewciphers/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/dcasota/libnewciphers/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/dcasota/libnewciphers/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/dcasota/libnewciphers/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/dcasota/libnewciphers/releases/tag/v0.1.0
