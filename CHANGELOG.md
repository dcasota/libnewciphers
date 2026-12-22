# Changelog

Changes that a user of the library has to know about: changed behaviour, added and removed
functions, security fixes. The structure follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Every `0.x` version is a pre-release and may change behaviour without a deprecation period.
The full list of commits is on the release page of each version.

## [Unreleased]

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
  (`integrations/openssl-provider/README.md`, "Use" and "CMS").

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
  `LIMITATIONS.md`).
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
  (`docs/CT_EVIDENCE.md`, section 11).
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
- **Arm DIT (data-independent timing) around the public API on AArch64.** Every public
  function of a scheme header sets PSTATE.DIT for its duration where the system reports
  FEAT_DIT (Linux with `HWCAP_DIT`, macOS; not Windows) and restores the caller's value on
  every return. Done by generated entry wrappers; the functions themselves are unchanged.
  `-DNC_ARM_DIT=OFF` leaves them out. About 40 ns per call on an Apple M1 when the caller
  has the bit clear. No effect on other architectures. Static libraries for AArch64 also
  define the functions behind the wrappers under the suffix `_nodit`; these are not API.
- `ct_dudect`: five two-fixed-values controls (`*_fix2`) for the symmetric targets.
- Tests: the Project Wycheproof vectors for ML-KEM (12 files, 1725 tests) and ML-DSA (9 files,
  1138 tests) are run by the C, Rust and Python test suites, next to the NIST ACVP vectors.
  Source: <https://github.com/C2SP/wycheproof>, commit
  `cb2308fa39a7451e03405ef4796d62dc9924d82d`; licence Apache-2.0. The files are in
  `tests/kat/mlkem` and `tests/kat/mldsa` in a line format, converted and checked by
  `tools/wycheproof/convert_mlkem_mldsa.py`; upstream files and SHA-256 are in the `README.md`
  of the two directories. No library function is added.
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
  registers are preserved. Timing evidence exists for x86_64 only; see `LIMITATIONS.md`. The
  Rust port and the pure-Python port are unchanged.
- `nc_cpu_features()` reports the new feature name `popcnt` (x86-64), which
  `NC_CPU_DISABLE` accepts as well.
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
  through the C library.
- The top-level `CMakeLists.txt` enables the assembly language (`.S` files, assembled by the C
  compiler) with GCC and clang (added with the ML-KEM backends, used by both). A project that includes the library with `add_subdirectory()`
  needs nothing else; with another compiler the assembly is left out.
- Tests: `mldsa_cpu_env` (the ML-DSA test with `NC_CPU_DISABLE=avx2,asimd`), `mldsa_bench`
  (running times of both code paths, never fails on a time), on Linux `mldsa_asm_proved`
  (the assembled routines are the machine code of upstream's proofs), and on Windows x86-64
  `mldsa_win64_abi` (every callee-saved register of the Microsoft x64 convention survives the
  calls into the SysV assembly). `ct_check` and
  `ct_dudect` have `_native` ML-DSA targets; their existing ML-DSA targets now always run the
  portable code.
- Development: the Claude Code project skill `integration-hardening`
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
  takes optional Configure options for the instrumented builds.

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
  `aead_aes_gcm_decrypt_long_hw`.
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
  no longer in the export table.
- `ct_dudect` primes the key pool by default (`prime=0` selects the earlier measurement
  loop); `ct_check` prints the ML-KEM / ML-DSA build that its hybrid, HPKE and `keys`
  targets run.
- **`NC_CPU_DISABLE` now applies to FAEST.** FAEST's accelerated code (AES-NI, AVX2 and
  PCLMULQDQ on x86-64, ARMv8 AES and NEON on AArch64) is selected through the shared CPU
  feature module like every other accelerated path; before, FAEST had a detection of its own
  and ignored the variable. `NC_CPU_DISABLE=avx2` gives FAEST its SSE2 field arithmetic and
  AES-NI, `NC_CPU_DISABLE=aes` or `all` its portable code. Mind the cost: without AES
  instructions FAEST uses a C AES that is slower by two orders of magnitude (one signature
  0.7 s to 80 s instead of milliseconds; on Windows the AES of the operating system is used
  and the difference is small). Keys, signatures and known answers do not depend on the
  selection. A process that already set `NC_CPU_DISABLE` for AES-GCM gets the slower FAEST
  with this version.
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
  only: `pk_from_sk` remains the complete check of an imported key (t0, tr).
- **FAEST signing refuses a secret key that breaks the key-generation rule.**
  `nc_faest_<ps>_sign` and `nc_faest_<ps>_sign_with_randomness` return `NC_ERR` and wipe the
  output (Rust `sign` / `sign_with_randomness`: `NcError::InvalidInput`; Python: `NcError`)
  for a secret key whose OWF key has its two lowest bits both set. Key generation never
  produces such a key. Before, signing returned success and a signature that does not verify.
  The check comes with upstream faest-ref 3.1.0; `validate_keypair` is unchanged and is still
  what checks that a public key belongs to a secret key.
- **FAEST is upstream's faest-ref 3.1.0 instead of 3.0.0** (same FAEST specification v3.0;
  keys, signatures and known answers are unchanged). The library now selects ARMv8 AES and
  NEON code on AArch64 and AES-NI with AVX2 and AVX2 field arithmetic on x86-64 at run time:
  on arm64 Linux and macOS, where FAEST had no hardware AES and one signature took 0.75 s to
  47 s, the complete FAEST test now takes 66 s and 93 s on the GitHub runners instead of 73
  and 100 minutes. New CMake options: `NC_FAEST_HWACCEL` (default `ON`; `OFF` builds
  the portable code only) and `NC_FAEST_VAES` (default `OFF`). Peak heap use per signature
  is at most 13 MB (FAEST-256s), before 14 MB. See `src/faest/README.md`.
- **HPKE `DeriveKeyPair` refuses input keying material shorter than Nsk, for every KEM.**
  `nc_hpke_derive_key_pair` (Rust `derive_key_pair`, Python `hpke_derive_key_pair`) returns
  `NC_HPKE_ERR_FAIL` (`HpkeError::Fail`, `ERR_FAIL`) when `ikm` is shorter than the private
  key: 32 bytes for DHKEM(P-256), DHKEM(X25519) and the hybrid KEMs MLKEM768-P256,
  MLKEM1024-P384 and MLKEM768-X25519, 48 bytes for DHKEM(P-384), 64 bytes for ML-KEM-512,
  -768 and -1024. Before, every length was accepted, and an empty `ikm` gave a key pair that
  anyone can compute. RFC 9180 section 7.1.3 recommends the length ("SHOULD have length at
  least Nsk"), draft-ietf-hpke-pq-05 section 4 recommends 32 bytes for the hybrid KEMs and
  states nothing for ML-KEM; the library enforces it as a hardening. Keys derived from Nsk
  bytes or more are unchanged.
- **The deterministic HPKE encapsulation of the DHKEMs refuses `ikmE` shorter than Nsk.**
  `nc_hpke_setup_sender_derand` and `nc_hpke_kem_encap_derand` (and their Rust and Python
  counterparts) return the same error for DHKEM(P-256), DHKEM(P-384) and DHKEM(X25519),
  because `ikmE` is the `ikm` of the ephemeral key pair. For the other KEMs `ikmE` already
  had to have exactly `nc_hpke_kem_nrandom(kem)` bytes.
- **X-Wing `DeriveKeyPair` refuses input keying material shorter than 32 bytes.**
  `nc_hybrid_xwing_derive_keypair` returns `NC_HYBRID_ERR_FAIL` (Rust `xwing::derive_keypair`:
  `NcError::InvalidLength`; Python `xwing.derive_keypair`: `NcError`). Before, every length
  was accepted, also zero. draft-connolly-cfrg-xwing-kem-11 states no length; the minimum is
  a hardening of this library. Keys derived from 32 bytes or more are unchanged.
- The pure-Python port refuses an `ikm` above the input limit of SHA-256 (2^61 - 84 bytes) for
  DHKEM(P-256) and DHKEM(X25519), as the C library and the Rust port already did.

### Fixed

- **AES-GCM, HQC, SDitH: no loop control derived from secret data with GCC 13 on AArch64.**
  GCC 13.3 at `-O2` for AArch64 ran three small loops (`aead_gcm_ctr32`, HQC's
  `gf_carryless_mul`, the counter loop of SDitH's AES-CTR) on a secret-derived value and
  ended them by comparing two such values. Iteration counts and addresses did not depend on
  the secret, but Valgrind reported the jumps (`docs/CT_EVIDENCE.md`, section 1a). The
  secret operand now passes an optimisation barrier. Outputs are unchanged. Not affected:
  the release binaries (built with zig) and GCC 13.3 on x86-64.
- SDitH signing no longer calls `memcpy` with identical source and destination
  (`prover_midsize_to_fullsize_std_vole_ct_ref`).

- Rust port: the `nc_sqisign` crate did not compile on Linux and macOS (module paths through a
  non-existent directory); fixed, and the whole Rust workspace is now tested on Linux in CI
  (PR #4).

## [0.1.0] - 2026-12-20

The first pre-release. What it contains, what is verified and what is not is described in
`README.md` and `LIMITATIONS.md` of the tag `v0.1.0`.
