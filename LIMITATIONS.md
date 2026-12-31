# Limitations and verification status

This page says what has been verified, what has not, and what cannot be fixed. It is the single
place for these facts; the README and the scheme pages give the details and link back here.

Status as of 2026-12-19, with later additions up to 2026-12-30 that carry their own date or
run. The sixteen schemes were last audited at commit `42ab79c` (the
production-readiness audit). Eight libraries (`nc_hash`, `nc_kdf`, `nc_aead`, `nc_x25519`,
`nc_ecdh`, `nc_hybrid`, `nc_hpke`, `nc_keys`) and two TLS integrations were added after that
commit; for them this page describes the source tree of 2026-12-19.

The library holds only the classical parts that its post-quantum parts need. An Ed25519
library and ECDH on P-521 (with DHKEM(P-521) in HPKE), which the tree contained for a
time, were removed on 2026-12-19 in all three languages: no post-quantum or hybrid
construction of the library uses them. What was run after the removal is in the first
table below.

## Contents

- [Verification status](#verification-status)
- [Limits that cannot be fixed in this library](#limits-that-cannot-be-fixed-in-this-library)
- [Timing side channels: what the evidence covers](#timing-side-channels-what-the-evidence-covers)
- [C library](#c-library)
- [Classic McEliece](#classic-mceliece)
- [Classical primitives, hybrids, HPKE and key management](#classical-primitives-hybrids-hpke-and-key-management)
- [Python package](#python-package)
- [Rust port](#rust-port)
- [TLS integrations](#tls-integrations)
- [Release binaries](#release-binaries)
- [Static analysis](#static-analysis)
- [Tests that were not run in full](#tests-that-were-not-run-in-full)
- [Open decisions](#open-decisions)

## Verification status

The runs in the first table were made on 2026-12-19 on the source tree that contains the
eight new libraries, on Windows 11 with MinGW-w64 GCC 13.2 unless stated otherwise.

The whole-tree rows were repeated on 2026-12-19 on the final tree: with the new default
suite of `nc_keys` (MLKEM1024-P384), without Ed25519 and without P-521. They describe the
tree with 24 libraries (the sixteen schemes and the eight libraries named above).

| Run | Result |
|---|---|
| C, whole tree in one build with `-DNC_BUILD_SHARED=ON` (Ninja, 1681 build steps), `ctest` | 0 compiler warnings, 37 of 37 tests passed (including `all_link` and, against the shared library alone, `all_link_shared`). Repeated on 2026-12-20 after the update of FAEST to faest-ref 3.1.0, on the branch before the CPU feature module was merged into it (1710 build steps): 0 compiler warnings, 37 of 37 tests passed; and after that merge (1713 build steps): 0 compiler warnings, 41 of 41 tests passed |
| Rust, whole workspace, `cargo test --workspace --release` | all 77 test binaries and doc-test groups ok: 717 tests passed, 0 failed, 12 ignored, 0 compiler warnings. `cargo +1.83 check --workspace` succeeds |
| Rust, `integrations/rustls`, `cargo test --release`, with the fail-closed defaults | all ok: 49 passed, 7 ignored (the six opt-in OpenSSL interoperability tests and one documentation example that is not compiled, see [TLS integrations](#tls-integrations)) |
| Python native library, built from this tree | 0 build warnings; `gen_bindings.py --check`: up to date, 757 functions, API hash `17597e900f6e8a3d`. Since the CPU feature module (`nc_cpu_features()` in the export table, generator version 3) the hash is `9f434633ba05603a`, still 757 functions; the other rows of this table were not all repeated for that change, see the next row |
| After the CPU feature module (commit `f4712cf`): dry run 50629350579 of the release workflow, all six platforms, release compiler | every build job passed: complete C suite, now 41 tests (the 37 plus `cpu`, `cpu_env_list`, `cpu_env_invalid`, `aead_cpu_env`), 40 on `linux-arm64` and `macos-arm64` where `faest` runs in its own job; Python native-backend suites passed in the same jobs. Rust, Valgrind and dudect were not run again: the module handles no secret data, and the code of the AES backends did not change, only the question they ask before they are selected |
| After the ML-KEM native build (pull request #9, 2026-12-20): CI run 50650795031 and dry run 50650813873 of the release workflow | CI: every job passed; complete C suite 43 tests (42 on linux-arm64), with `mlkem` (all vectors on both builds, differential test, kernels = proved bytes), `mlkem_cpu_env` and `mlkem_bench`; Python native and pure suites, Rust workspace, OpenSSL provider passed. Release dry run: all six build jobs passed (C suite and Python native-backend suites); on every platform the native build was selected and passed, and 21 of 21 kernels were the proved bytes. Valgrind and dudect: x86_64 only, `docs/CT_EVIDENCE.md` section 7 |
| Python, `tests.test_native_backend` in the strict mode `native` | 34 tests passed |
| Python through the C library, whole suite, `NEWCIPHERS_BACKEND=native+reference` | 597 tests passed, 8 skipped |
| Python, pure port, whole suite, `NEWCIPHERS_BACKEND=pure` | 597 tests passed, 8 skipped |
| Python native backend: functions of `include/nc_*.h` reached through the Python API | 757 of 757 |
| Valgrind timing check of the targets of the new libraries, Linux, Valgrind 3.20, GCC 12.5 and clang 22.1, `-O2 -g`, normal mode. Made before the removal, on the 22 targets of that day; 21 of them still exist (`ecdh_p521` went with P-521) | 0 reports on every target with both compilers, after two fixes (see [Timing side channels](#timing-side-channels-what-the-evidence-covers)) |
| Valgrind after the removal of Ed25519 and P-521: instrumented whole-tree build with GCC 12.5, Valgrind 3.20, normal mode, the seven targets whose code the removal touched: `keys`, `keys_env`, `ecdh_p256`, `ecdh_p384`, `hpke_p256`, `hpke_mlkem1024_p384`, `x25519` | 0 contexts and exit code 0 on each of the seven. `ct_check list`: 77 targets, none for Ed25519 or P-521. **Not run again:** the other targets, clang, the strict mode, the marking audit, dudect |
| Snyk Code on the whole repository; `cargo audit` on both lock files | 1 note left; clean (see [Static analysis](#static-analysis)) |

On 2026-12-20 the Project Wycheproof vectors for ML-KEM and ML-DSA were added to the three
test suites (vector files, a conversion script and test code), and the ML-DSA signing
functions got a range check of s1 and s2 in the secret key ([C library](#c-library)). The
whole-tree rows were repeated on that tree (rebased on `1c3af85`, that is before the CPU
feature module and the HPKE and X-Wing changes of the same day were merged), on the same
machine:

| Run | Result |
|---|---|
| C, whole tree in one build with `-DNC_BUILD_SHARED=ON` (Ninja, 1681 build steps), `ctest` | 0 compiler warnings, 37 of 37 tests passed |
| C, `mlkem` and `mldsa` alone with `-DNC_MLKEM_KEYGEN_PCT=ON -DNC_MLDSA_KEYGEN_PCT=ON` | passed (run before the range check was added, not repeated after it) |
| Rust, whole workspace, `cargo test --workspace --release -j 1 -- --test-threads=1` | all 79 test binaries and doc-test groups ok: 724 tests passed, 0 failed, 12 ignored, 0 compiler warnings |
| Python native library, built from this tree | 0 build warnings; `gen_bindings.py --check`: up to date, 757 functions, API hash `17597e900f6e8a3d`, the value of `main` at `1c3af85`: this work changes no prototype. After the rebase on `f73c091`, which has the CPU feature module: `9f434633ba05603a`, 757 functions, again the value of `main` |
| Python, `tests.test_native_backend` in the strict mode `native` | 34 tests passed |
| Python through the C library, whole suite, `NEWCIPHERS_BACKEND=native+reference` | 605 tests passed, 8 skipped |
| Python, pure port, whole suite, `NEWCIPHERS_BACKEND=pure` | 605 tests passed, 8 skipped |
| Project Wycheproof, ML-KEM (1725 tests) and ML-DSA (1138 tests): tests run / not applicable | C 2644 / 219, Rust 2794 / 69, Python 2863 / 0 in each backend; every test that was run passed. What is not applicable and why: [C library](#c-library) |
| Valgrind on the six ML-DSA targets (`mldsa44`, `mldsa65`, `mldsa87` and their `_ext` targets, which together call all eight signing functions), WSL, GCC 12.5, Valgrind 3.20 | normal mode: 0 errors on each. Strict mode: in the wrapper only the branch on the verdict of the new range check, once per signing call (`docs/CT_EVIDENCE.md`, section 7). No `ct_audit`, no dudect, no second compiler, no independent review of the new marking |
| Pull-request checks on GitHub (run 50645504726, commit `9a571e5`): C with GCC and clang on Linux x86_64, GCC on Linux arm64, MinGW on Windows, AddressSanitizer and UndefinedBehaviorSanitizer; Rust 1.83.0 and 1.100.1; Python 3.11 and 3.14 with both backends; rustls integration; OpenSSL provider | every job passed, `PR CI result` passed (`docs/CI.md`) |

Not repeated on 2026-12-20 on the development machine: `integrations/rustls` (run by the
pull-request checks), the other Valgrind targets, dudect, Snyk and `cargo audit`.

After the update of FAEST to faest-ref 3.1.0 (2026-12-20) only the C row above was repeated
as a whole. Of the others: Rust, only the crate `nc_faest` (`cargo test -p nc_faest --release`:
56 tests passed, 12 ignored, no compiler warning); Python, `tests.test_faest` with the pure
backend (35 tests passed), and the two native suites on the six GitHub runners of the release
workflow (run 50639132881). The whole Rust workspace, the whole Python suites, the
`gen_bindings.py --check` and the static analysis were not run again on the development
machine. In the ports the update changed two things: FAEST signing refuses a malformed secret
key (`src_rust/nc_faest/src/faest.rs`, `src_python/newciphers/faest/__init__.py`, and their
tests), and the parser of the Python table cross-check reads the new source layout.

On 2026-12-22 further external conformance suites were added to the three test suites (vector
files, two conversion scripts, test code; no library code changed): the twelve Project
Wycheproof HPKE files, the Wycheproof Ascon-AEAD128 file, the four NIST ACVP Ascon sample sets
and the ACVP X-Wing keyGen set. On the development machine (MinGW GCC 13.2, Rust 1.97, Python
3.14 with both backends) only the affected programs were run: `test_hpke`, `test_ascon`,
`test_hybrid`; `cargo test --release -p nc_hpke -p nc_ascon -p nc_hybrid`; the three new
Python test files. The whole suites ran on the pull-request checks.

| Suite: tests run / not applicable | C | Rust | Python (each backend) |
|---|---|---|---|
| Wycheproof HPKE, 12 files, 367 tests | 367 / 0 | 367 / 0 | 367 / 0 |
| Wycheproof Ascon-AEAD128, 252 tests | 252 / 0 | 252 / 0 | 252 / 0 |
| ACVP Ascon AEAD128 / Hash256 / XOF128 / CXOF128, 420 tests | 17 / 403 | 17 / 403 | 17 / 403 |
| ACVP X-Wing keyGen, 25 tests | 25 / 0 | 25 / 0 | 25 / 0 |

Every test that was run passed. Not applicable: the ACVP Ascon tests whose lengths in bits are
not whole bytes (the interface takes byte strings; `tests/kat/ascon/README.md`). Not imported:
the ACVP set `X-WING-encapDecap-1.0`, whose expected values contradict FIPS 203 and
draft-connolly-cfrg-xwing-kem-11 because of a defect in the ACVP test generator
(`tests/kat/hybrid/README.md` lists the 25 encapsulation and 10 decapsulation tests concerned
and the evidence).

Carried over from the audit of the sixteen schemes (commit `42ab79c`), not repeated on the
tree with the new libraries:

| Run | Result |
|---|---|
| Rust, QR-UOV with `--features spec-compat` | passed |
| Valgrind timing check, Linux, GCC 12.5 and clang 22, the 55 targets of the sixteen schemes | 54 clean; SQIsign signing is the exception |
| Library used as a CMake subproject (Accordion, wGCM, ML-KEM) | builds and runs |

What the skipped tests are:

- **Rust, ignored tests in the workspace:** the FAEST tests that run all 100 official records
  per parameter set (about half an hour). They passed in a separate run during the audit.
- **Python, 8 skipped:** tests that only run with `NC_FULL_KAT=1`, see
  [Tests that were not run in full](#tests-that-were-not-run-in-full).

The Valgrind run of the 55 older targets was made before three later edits of the audit (the
build-file paths, the return value of Python SQIsign `verify` for a wrong-length signature,
and the licence files) and before the eight libraries were added. Adding them changed, among
the files of the sixteen schemes, only one build file (`src/sqisign/CMakeLists.txt`); the
shared-library stub `src/common/nc_shared.c`, the root build file and the test programs
(`tests/ct/ct_check.c` and `tests/ct/dudect.c` got new targets) changed as well. "54 clean"
is therefore a measurement of the tree before these changes, not of the present one.

## Limits that cannot be fixed in this library

- **Most of the newer schemes are not standards.** Of them, only ML-KEM (FIPS 203), ML-DSA
  (FIPS 204), SLH-DSA (FIPS 205) and Ascon (SP 800-232) are final. HQC is selected but its
  standard is not published. FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM, SDitH and SQIsign are
  round-3 candidates that can still be changed or broken, as HAWK was. Do not protect
  long-lived data with them.
- **X-Wing and post-quantum HPKE follow Internet-Drafts.** X-Wing is pinned to
  draft-connolly-cfrg-xwing-kem-11. HPKE with ML-KEM, with the hybrid KEMs and with the
  one-stage KDFs is pinned to draft-ietf-hpke-pq-05 and the drafts it builds on
  (draft-ietf-hpke-hpke-05, draft-irtf-cfrg-hybrid-kems-12,
  draft-irtf-cfrg-concrete-hybrid-kems-04). Names, code points, labels and encodings may
  change before publication, and data encrypted with them may not be readable by a later
  version of this library. The use of ML-DSA in the TLS 1.3 handshake by the rustls
  integration follows draft-ietf-tls-mldsa-06. Final are: the classical primitives, HPKE
  with the DHKEMs (RFC 9180), the three hybrid TLS groups (RFC 10024) and the key encodings
  (RFC 9935, RFC 9881, RFC 9909, RFC 8410).
- **There is no choice for public-key encryption or key wrapping that is both final and
  post-quantum.** The final HPKE suites are not post-quantum, and the post-quantum ones are
  provisional. Symmetric wrapping with AES-256-KWP is final.
- **X25519 and ECDH on P-256 and P-384 are not post-quantum.** They are in the library
  because they are the classical halves of the hybrid key exchanges (X25519MLKEM768, X-Wing,
  SecP256r1MLKEM768, SecP384r1MLKEM1024; in HPKE MLKEM768-P256, MLKEM1024-P384 and X-Wing)
  and the DHKEMs of plain HPKE (RFC 9180), kept for interoperability. No default uses them
  alone.
- **The library contains no classical signature scheme** (no RSA, ECDSA or Ed25519) and no
  P-521, X448 or Ed448. TLS authentication in the integrations is ML-DSA and SLH-DSA. A
  deployment that still needs a classical signature or one of these curves takes it from
  another library.
- **HPKE covers three of the five KEMs of RFC 9180:** DHKEM(P-256), DHKEM(P-384) and
  DHKEM(X25519). DHKEM(P-521) (0x0012) and DHKEM(X448) (0x0021) are refused as unsupported,
  so a peer that offers only one of these two cannot be served.
- **The raw key container and the wrapped-key container of `nc_keys` are formats of this
  library.** No independent implementation reads them. HQC and the round-3 candidates have
  no standard key encoding at all; the library invents none.
- **wGCM, Rijndael-256 and Accordion follow NIST pre-drafts.** NIST has not published the
  final definitions. For wGCM the polynomial, the byte order, the key derivation, the counter
  layout, the length block and the allowed tag lengths are all still open, so the final
  standard will probably differ. HCTR2 over Rijndael-256 is this library's own construction,
  with no specification and no outside confirmation.
- **No independent external security audit.** The code was tested and checked as described
  here, by its authors and by automated tools. Nobody outside the project has reviewed it.
- **SQIsign key generation and signing are not constant-time.** The upstream algorithms in
  the big-integer, quaternion and ideal-to-isogeny layers are variable-time by design. Fixing
  this would need new algorithms and new test vectors. Verification handles only public data.
- **Pure Python cannot be constant-time.** See [Python package](#python-package).
- **Only timing was examined.** Power and electromagnetic side channels and fault attacks are
  out of scope.

## Timing side channels: what the evidence covers

Details and numbers are in [`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md).

- **arm64 has timing evidence since 2026-12-20, from shared machines only.** Until then
  every measurement was made on x86_64. Now `ct_check` has run under Valgrind 3.28.1 on a
  linux-arm64 machine, and `ct_dudect` on linux-arm64, macos-arm64 and windows-arm64, all on
  GitHub-hosted runners (`docs/CT_EVIDENCE.md`, sections 1a and 5e; the workflow is
  `.github/workflows/ct-evidence.yml`). **Not done on arm64:** the strict mode, the marking
  audit, any compiler other than zig 0.17.1 and GCC 13.3, and any run on a quiet, dedicated
  machine. A runner is a virtual machine on a shared host, and the processor it gets
  changes from job to job (Neoverse-N2 and Neoverse-V3 for the same label in these runs).
- **Valgrind on arm64: clean with the release compiler, and since 2026-12-22 with GCC 13.3.** With zig
  0.17.1 the result is the x86_64 result: 0 contexts on every target but SQIsign, the
  known exception (8,289 contexts): 76 of 77 targets before the FAEST update and 87 of 96
  after it, where the other eight are x86 implementations of FAEST that an arm64 processor
  cannot run. The ARMv8 AES and NEON code of FAEST 3.1.0 is among the clean targets. With GCC 13.3 on arm64, `aead_aes_gcm`, `hqc_1`, `hqc_3`,
  `hqc_5`, `sdith_cat1_fast` and `sdith_cat1_short` have findings that GCC 13.3 on x86_64
  and zig on both architectures do not have. In the machine code all of them are one
  pattern: GCC runs a loop on a variable that contains a secret (a block counter derived
  from the hash key, two bits of a field element, a counter of a pseudo-random generator)
  and ends it by comparing two such values; in one function it also addresses three small
  arrays through that variable. The number of iterations and the addresses do not depend on
  the secret, but Valgrind cannot see that. **Fixed on 2026-12-22**: the secret operand of
  each loop passes an optimisation barrier, and GCC 13.3 on arm64 now reports 0 contexts on
  all six targets, with no other count changed (`docs/CT_EVIDENCE.md`, section 1a, run
  50995693591). One of the five contexts of the two SDitH targets was something else, a
  `memcpy` whose source and destination were the same pointer; it is fixed too. What
  remains true: the property rested on what one compiler version did with a loop, the
  barrier is an `asm` statement that only GCC and clang honour, and a build with another
  compiler or another GCC version for arm64 has no memcheck run.
- **Arm DIT: set around every public function on AArch64, where the system reports it, and
  tested on one machine.** Every public function of a scheme header is entered through a
  generated wrapper that sets PSTATE.DIT and restores the caller's value on return
  (`src/common/nc_dit.h`; `docs/CT_EVIDENCE.md`, section 12). What that does not give:
  - It is active only where `nc_cpu` reports `dit`: Linux with `HWCAP_DIT`, macOS with
    `hw.optional.arm.FEAT_DIT`. **On Windows it is never active** (Windows documents no way
    to ask for the feature), and the Linux arm64 runners of GitHub do not report it, so of
    the three arm64 release platforms only macOS has run with the bit set.
  - DIT is the processor's promise about the instructions the architecture lists. It does
    not cover division, and it does nothing about a branch or an address that depends on a
    secret. No measurement here compares timing with the bit on and off.
  - It costs about 40 ns per public call on the Apple M1 runner when the caller has the bit
    clear (set and clear), about 1 ns where the bit is not used. A caller with many short
    calls can set the bit itself; the wrappers then leave it as it is.
  - The four functions of `nc_common.h` (`nc_randombytes`, `nc_randombytes_set_hook`,
    `nc_memzero`, `nc_cpu_features`) are not wrapped. A callback the library calls (the hook
    of `nc_randombytes_set_hook`) runs with the bit set.
  - An AArch64 static library now also defines every public function a second time with
    the suffix `_nodit` (the function behind the wrapper). These names are not part of the
    API, are not exported by the shared library, and calling one skips the wrapper.
  - `-DNC_ARM_DIT=OFF` builds without the wrappers. On x86 the option changes nothing.
- **Valgrind cannot check everything an arm64 backend might use.** Measured on the runner:
  Valgrind 3.28.1 executes the AES, PMULL, SHA-256, SHA-512 and EOR3 instructions, and
  raises SIGILL on RAX1, XAR and BCAX (the rest of the SHA-3 extension) and on reads and
  writes of the DIT bit. It also hides `HWCAP_SHA3` and `HWCAP_DIT` from the program. The
  Valgrind of Ubuntu 24.04 (3.22.0) lacks SHA-512 and EOR3 as well. A backend built on the
  SHA-3 instructions can therefore not be checked with memcheck at all today, and one that
  is selected from `AT_HWCAP` would silently not run under it. The same probe shows why the
  Linux arm64 runner reports no `dit`: natively the processor executes `msr dit`, but the
  `AT_HWCAP` the virtual machine presents has the DIT bit clear. The instruction is there;
  the feature bit is not shown (whether setting the bit has an effect there was not
  measured).
- **Compilers:** after the audit, only GCC 12.5 and clang 22 were measured in all modes. GCC
  13 and GCC 15 were measured before the audit and not again, except that GCC 13.3 was run in
  normal mode on 2026-12-20 and 2026-12-22 on both Linux architectures (section 1a: clean
  apart from SQIsign on both since the fix of 2026-12-22).
- **Parameter sets:** Valgrind covers one or two parameter sets per scheme, not all of them.
  Not covered: the FAEST "s" sets of levels 3 and 5, SDitH categories 3 and 5, SQIsign levels 3
  and 5, SLH-DSA beyond the 128f sets, and most of the multivariate variants.
- **FAEST was replaced after these measurements** (faest-ref 3.1.0, 2026-12-20), and what was
  measured before does not describe the new code. Measured again on x86-64: Valgrind with GCC
  12.5 in normal and strict mode and with the release compiler (zig 0.17.1) in normal mode,
  for the implementation the library selects (AES-NI with AVX2, AVX2 fields) and for the
  forced SSE2 and portable ones; Valgrind 3.20 stops at an instruction of the AVX2 field
  arithmetic of the FAEST-192 sets, and Valgrind 3.28.1 (run 50958713973 of `ct-evidence`)
  ran those two targets too, so all 23 FAEST targets are clean on x86-64. On ARM, from the
  same run on shared runners: Valgrind 3.28.1 in normal mode on a Neoverse-N2 with zig 0.17.1
  and GCC 13.3 (15 FAEST targets, 0 contexts) and `faest_128f_sign` in dudect at 400 samples
  (`docs/CT_EVIDENCE.md`, sections 1a, 5e and 8e). Not measured: the strict mode and more
  samples on ARM, the opt-in VAES code, the audit of the markings, an independent review of
  the one new and the moved markings. dudect: see [`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md),
  section 8.
- **dudect** (statistical timing measurement) with MinGW GCC was repeated after the audit for
  14 of the then 27 targets only, with small sample sizes and on a machine that was running
  other jobs. The other 13 targets were measured before the audit. All 62 targets of the
  harness of commit `cc7e61f` were run once at the level `normal` on binaries of the
  release compiler, with busy background services on the Windows machine: on the Windows
  binary 54 show nothing and eight are flagged, on the Linux binary 55 and seven (see
  [Release binaries](#release-binaries)). No run of all targets was made on a quiet machine
  or at the level `thorough`.
- **Flagged dudect targets with ML-KEM: the public-data explanation is now measured, with one
  gap.** On 2026-12-19 (MinGW GCC 13.2, one pinned performance core, 50,000 measurements per
  target, two runs, Windows background services running) `hpke_mlkem_768_open`,
  `hybrid_xwing_decaps`, `hybrid_xwing_decaps_valid`, `hybrid_x25519mlkem768_decaps_valid` and
  the new `hpke_mlkem1024_p384_open` were flagged again (max|t| 19 to 132), while their
  variants that hold all public values fixed and vary only secret values show nothing
  (max|t| 1.1 to 3.0). A control that varies only the public seed ρ of an ML-KEM-768 key,
  with no secret differing, is flagged as strongly as the mixed target (max|t| 415 and 426).
  The gap: X-Wing, HPKE ML-KEM and HPKE MLKEM1024-P384 private keys are seeds from which ρ
  and the secrets are derived together, so the expansion of the seed cannot be measured with
  ρ fixed. For X-Wing and MLKEM1024-P384 the secret-only targets time the steps after that
  expansion, rebuilt from the library's public functions, not the library function itself.
  Only `hybrid_x25519mlkem768_decaps_valid` is isolated on the library function with all its
  secrets varying (`docs/CT_EVIDENCE.md`, section 5a).
- **The dudect loop was changed on 2026-12-19.** It selected the secret of a sample with a
  branch on the class; it now uses a mask. The branch made Ascon-AEAD128 encryption look
  class-dependent on one compiler and one kind of processor core, with identical inputs in
  both classes. The mechanism was not isolated. All older dudect numbers were measured with
  the old loop.
- **Review:** 104 marking sites were checked by independent reviewers. Eight values added
  since then carry a written argument and the mechanical checks only.
- **SQIsign:** about 14,200 Valgrind reports with GCC and 9,550 with clang. The secret-key
  validation added by the audit contributes 8 secret-dependent branches.
- **QR-UOV, q = 127 sets:** the event behind one marking is too rare to test statistically
  (4 events in 360 signatures). It is covered by argument and review.
- **Valgrind does not model instructions with variable latency**, such as division on some
  processors. These were reviewed by hand per scheme.
- **The eight new libraries: Valgrind in normal mode only.** Their 21 targets of that run (`hash`,
  `kdf_hmac`, `kdf_hkdf`, `aead_aes_gcm`, `aead_chacha20_poly1305`, `aead_aes_kw`,
  `aead_aes_gcm_hw`, `aead_aes_kw_hw`, `x25519`, `ecdh_p256`, `ecdh_p384`,
  `hybrid_xwing`, `hybrid_x25519mlkem768`, `hybrid_secp256r1mlkem768`,
  `hybrid_secp384r1mlkem1024`, `hpke_x25519`, `hpke_p256`, `hpke_mlkem_768`, `hpke_xwing`,
  `keys`, `keys_env`) show 0 reports with GCC 12.5 and with clang 22.1 (Valgrind 3.20,
  `-O2 -g`); a 22nd target of that run, `ecdh_p521`, was removed with the curve. Not done for them: the strict mode, the marking audit (`ct_audit`), dudect
  with GCC or clang (one run at the level `normal` exists for the zig-built binaries, see
  above), and the independent review of their 16 marking
  sites, which carry a written argument in the source only. Valgrind was also run once with
  zig 0.17.1 (normal mode, 0 reports on these targets). Two short dudect runs made
  during development (ECDH, hybrid decapsulation) are described in `src/ecdh/README.md` and
  `src/hybrid/README.md`; they are indications, not measurements.
- **After the removal of Ed25519 and P-521 only seven targets were run again,** with GCC
  only and in normal mode: `keys`, `keys_env`, `ecdh_p256`, `ecdh_p384`, `hpke_p256`,
  `hpke_mlkem1024_p384` and `x25519` (Valgrind 3.20, GCC 12.5, `-O2 -g`: 0 contexts and exit code 0 on each). The removal changed, in the code these
  targets run, the KEM table and the buffer sizes of `src/hpke/nc_hpke.c` (now those of
  P-384) and the algorithm table of `nc_keys`; the code of P-256, P-384 and X25519 itself is unchanged.
  With the Ed25519 target the harness also lost its only negative control (a variable-time
  verification given a secret signature, which Valgrind had to report and did).
- **Two findings of the run on the eight libraries, both fixed.** HPKE with DHKEM(X25519) branched on the verdict
  of the all-zero check. The verdict depends only on the peer's public value being a
  low-order point, so it is now marked public in `src/hpke/nc_hpke.c` with that argument;
  without the marking Valgrind reports `dhkem_encap`. AES-GCM with an IV that is not 96 bits
  long: GCC 12 built the exit of the counter-block loop from the secret-derived counter,
  although the outcome depends only on the public block count; the loop in `aead_gcm_ctr32`
  was restructured, without a marking.
- **Coverage inside the new libraries.** The HPKE targets cover five of the nine KEMs
  (X25519, P-256, ML-KEM-768, X-Wing, MLKEM1024-P384); the wrapped-key target covers KWP and the suites
  X-Wing, ML-KEM-1024, P-384 and X25519. The import checks of `nc_keys` have no target of
  their own. The hardware backend of `nc_aead` was measured on x86-64 only until 2026-12-20.
  Since then its arm64 code (AES and PMULL instructions) has run under Valgrind on
  linux-arm64 (`aead_aes_gcm_hw`, `aead_aes_kw_hw`: 0 contexts with zig and with GCC 13.3)
  and in dudect on the three arm64 platforms, on shared runners (see the first item of this
  list). The native backends of ML-DSA: their x86-64 AVX2 code was run under Valgrind and
  dudect (`docs/CT_EVIDENCE.md` section 10); their AArch64 Neon code, and that of ML-KEM, ran under Valgrind 3.28.1 on one linux-arm64
  runner (0 contexts on the nine `_native` targets with zig and with GCC 13.3) and in dudect
  on three arm64 runners (ML-DSA-65 signing: nothing flagged at 2,000 and 10,000
  measurements; ML-KEM: see the first item of this list), in run 50981586864 of the workflow
  `ct-evidence` (`docs/CT_EVIDENCE.md`, sections 1a and 5e). Shared machines, normal mode
  only.
- **MLKEM1024-P384 inside HPKE (KEM 0x0051) got a Valgrind target of its own only now.** It
  is the KEM of the default wrapping suite of `nc_keys`; until it became the default, no
  timing target ran it inside HPKE (the TLS group built from the same two components has the
  target `hybrid_secp384r1mlkem1024`). The new target is `hpke_mlkem1024_p384`. Result:
  0 contexts and exit code 0 under Valgrind 3.20 with GCC 12.5 and with clang 22.1 (normal
  mode, `-O2 -g`), as are `keys_env` (now with MLKEM1024-P384, X-Wing, ML-KEM-1024, P-384 and
  X25519), `keys` and `hpke_xwing` on the same tree. Only these four targets were repeated
  after the change of the default. `ct_check` has 77 targets after the removal of
  Ed25519 and P-521.
- **Wrapping with the default suite to an X-Wing recipient key is an error.** A caller that
  relied on the former default gets an error instead of a container (C `NC_KEYS_ERR_ARG`,
  Rust `InvalidInput`, Python `KeysError` code `"arg"`; tested in all three languages) and
  must name `NC_KEYS_SUITE_XWING`. The container records the three suite identifiers but not
  the draft revision they were implemented from: if a later draft changes how KEM 0x0051 is
  computed without changing the code point, a container of this revision fails to unwrap in
  a later library, as for a wrong key. The wrapped-key test vectors for this suite are
  generated by the Python port and cross-checked by C and Rust; only the HPKE layer below
  has a vector from the draft itself.
- **The multiplier is assumed to be constant-time.** GHASH (portable), Poly1305, X25519
  and ECDH multiply secret values with the processor's multiply instruction. Valgrind does not
  model its latency. The assumption holds for the x86-64 and ARMv8-A processors whose vendors
  list the instruction as data-independent. On AArch64 the library sets the DIT bit for the
  duration of every public function where the system reports the feature (the Arm DIT item
  above); on x86
  it does not set DOITM, which only the operating system can. It does not hold on some small or old cores (for example with the 32-bit
  field code on a core with an early-terminating multiplier). For GHASH,
  `-DNC_AEAD_GHASH_BITWISE=ON` avoids multiplications; for the others there is no workaround.
- **ML-KEM's native build (mlkem-native's assembly, on by default since 2026-12-20): timing
  evidence on x86_64, and on arm64 from shared runners only.** On x86_64: Valgrind 3.20 in
  normal mode with GCC 12.5 and clang 22.1 (0 contexts on the three `mlkem*_native` targets and
  on every target that contains ML-KEM), strict mode with GCC 12.5 (all contexts in the
  rejection sampling of the public matrix A in key generation), and dudect with clang 22.1 on
  one developer machine (`docs/CT_EVIDENCE.md`, section 9). On AArch64, since run 50981586864
  of `ct-evidence`: Valgrind 3.28.1 in normal mode on one linux-arm64 runner (Neoverse-N2) with
  zig 0.17.1 and GCC 13.3 (0 contexts on the three `mlkem*_native` targets) and dudect with the
  Neon build selected on the arm64 runners (`docs/CT_EVIDENCE.md`, sections 1a and 5e; for the
  flags the harness itself produces see [Release binaries](#release-binaries)). Not done on
  AArch64: the strict mode, Valgrind on macOS or Windows, any run on a dedicated machine. Beyond
  that the constant-time claim rests on upstream's HOL Light proofs and upstream's own Valgrind
  runs on arm64 Linux, which this repository cites and does not repeat. `NC_CPU_DISABLE=asimd`
  (or `-DNC_MLKEM_NATIVE=OFF`) selects the portable build, whose evidence is that of the
  sections above.
- **The Rust port: BINSEC on eleven crates only.** No Valgrind, no dudect; the binary-level
  analysis of the Rust crates and its limits are in [Rust port](#rust-port) and
  `docs/CT_EVIDENCE.md`, sections 14 and 15.
- **Optimisation barriers need GCC or clang.** The masks of `nc_aead`, `nc_x25519`,
  `nc_ecdh` and `nc_hybrid` pass through an empty `asm` statement; with another compiler the
  barrier is empty.
- The checks are evidence, not a formal proof.

## C library

- **ML-KEM native build: what is assumed and what is not covered.**
  - The x86_64 and AArch64 kernels are upstream's assembly, proved in HOL Light by upstream
    (functional correctness, memory safety, secret-independent timing; the rejection samplers
    correctness and safety only). Nothing of that was re-checked here; the residual risks of
    upstream's `SOUNDNESS.md` apply (hand-kept link between the CBMC contracts and the HOL Light
    specifications, ISA models validated by s2n-bignum, sequential non-speculative model).
    `test_mlkem` checks that the kernels in the test binary are byte for byte the proved code;
    it does not check the binaries a user builds with another assembler, unless that user runs
    the test.
  - This library's glue (the second build, the dispatcher, the constant capability function,
    the Keccak backend selection) is not covered by any proof; it is covered by the tests: all
    ACVP and Wycheproof vectors on both builds, a differential test of the two builds, and the
    forced-portable run, on the four CI platforms and the six release platforms.
  - On AArch64 only the Armv8.0-A kernels are used. Upstream's Armv8.4-A SHA3 Keccak, faster on
    Apple processors, is left out because upstream selects it by compiler macro, which the rule
    for default paths does not allow.
  - No AVX-512 code is used (no feature bit, and Valgrind cannot run it).
  - Windows calling convention: the x86_64 kernels use the System V convention and are called
    through upstream's `__attribute__((sysv_abi))` declarations, so the compiler saves
    xmm6-xmm15, rsi and rdi around each call. `test_mlkem` checks on windows-x86_64 that every
    public function preserves all registers the Microsoft convention makes callee-saved
    (`src/mlkem/README.md`, "Windows x64"). An MSVC build gets no native build at all.
  - Windows unwind information: the kernels have no `.pdata`/`.xdata` entries (neither on
    windows-x86_64 nor on windows-arm64). Windows then treats each of them as a leaf function
    whose stack pointer still points at the return address. That is true at the first
    instruction of every kernel, and for the whole kernel in 19 of the 21 x86_64 kernels; it is
    not true inside two: `rej_uniform_avx2_asm` lowers rsp by 0x210 bytes, and
    `keccak_f1600_x4_avx2_asm` aligns rsp to 32 bytes and lowers it by 0x300 (it keeps the old
    value in r11). On AArch64 the kernels that save d8-d15 or other registers on the stack lower
    sp in the same way. What is affected, only while one of these kernels is running: a
    debugger, a sampling profiler, a crash dump or `RtlVirtualUnwind`/`CaptureStackBackTrace`
    that walks the stack from inside it gets a wrong or truncated call stack; and if an
    exception were raised there, structured exception handling could not unwind through the
    kernel to the handlers of its callers, and the process would be terminated. Why no exception
    is raised inside a kernel in correct use: the kernels contain no call, no division, no
    system call or trap instruction, and no instruction outside the features the dispatcher
    checks (so no illegal-instruction fault); they access only the buffers the library passes
    to them, whose sizes upstream's proofs and the library's own fixed-size buffers fix (memory
    safety is proved by upstream at the object-code level). An access violation could only come
    from a caller that passes pointers to buffers smaller than the API demands, which the C
    portable build would turn into a crash as well; the difference is only how the crash dump
    looks. Results are not affected.
    The same applies to the 19 assembly routines of the ML-DSA native build
    (`nc_mldsa_nup_*_asm`, `src/mldsa`), which have no unwind entries either. On x86_64, 18 of
    them never change rsp (no push, pop or rsp arithmetic) and are leaf-like for their whole
    length; `keccak_f1600_x4_avx2_asm` is not: as in ML-KEM, it keeps rsp in r11, aligns rsp to
    32 bytes and lowers it by 0x300. On AArch64, 4 of the 19 routines of a build lower sp: `ntt`
    and `intt` by 0x40, and both Keccak routines of the target (`keccak_f1600_x1_scalar` by
    0x80 and `x4_v8a_scalar_hybrid` by 0xe0 on linux-arm64 and windows-arm64; `x1_v84a` and
    `x2_v84a` by 0x40 each on macos-arm64). The reasoning about exceptions is the same: none of the
    ML-DSA routines contains a call, a division, a system call or trap instruction (searched in
    the `.S` files), and they access only the fixed-size buffers the library passes.
  - AArch64: the assembly has no BTI landing pads and no GNU property note. A program built
    with `-mbranch-protection=standard` that links `nc_mlkem` statically loses BTI enforcement,
    because the linker marks the program BTI-compatible only if every object is. The release
    binaries are not built with BTI. x86_64 CET: upstream adds `endbr64` and the property note
    when `__CET__` is defined, so a CET build of the library stays CET-compatible.
  - The 21 kernel symbols of the architecture are global (prefix `nc_mlkem_native_`), hidden on
    ELF and Mach-O. COFF has no hidden symbols: `libnewciphers.dll` does not export them
    because it is linked with the list of public functions, but a DLL that someone else links
    from the static library with MinGW's export-all default does.

- **SQIsign big-integer sizes are not proven sufficient at levels 3 and 5.** The largest
  values observed use about 70 % of the capacity. An overflow now makes the operation fail
  with an error, and every signature is verified before it is released, but there is no proof
  that an overflow cannot occur.
- **SQIsign signatures are malleable in a few bits.** Three to four bit positions per level
  can be flipped and the signature still verifies. This follows from the specification, which
  claims only the weaker form of unforgeability.
- **SQIsign key generation has no self-test.** A faulty key would only show at the first
  signature, which then returns an error.
- **Stack and heap needs.** MAYO-5 needs a thread stack of at least 512 KB, HQC-5 about
  210 KB and SQIsign level 5 about 256 KB. SDitH allocates up to 4 MB and FAEST up to 13 MB
  per signature.
- **FrodoKEM (`nc_frodokem`).**
  - Only the standard (salted) FrodoKEM. The ephemeral eFrodoKEM, whose draft forbids
    applications where one public key may produce 2^8 ciphertexts or more, is not offered: a
    library cannot enforce that limit.
  - FrodoKEM-640 is meant for short-term security (draft-longa-cfrg-frodokem-04, section 10);
    use 976 or 1344 otherwise, and preferably in combination with a classical scheme.
  - Keys and ciphertexts are 10 to 43 KB, and every operation regenerates the matrix A. The AES
    sets use upstream's portable byte-wise AES with lookup tables; it only ever processes
    public data (key `seed_A`, block indices). No AES-NI or AVX2 code of upstream is compiled.
  - The large matrices were moved from the stack to a heap workspace of up to 150,880 bytes per
    call (FrodoKEM-1344 decapsulation), wiped before it is freed; an allocation failure makes the
    call fail with zeroed outputs. The deepest stack path needs below 50 KB
    (`src/frodokem/README.md`).
  - Constant-time evidence: Valgrind in normal mode on all six sets with GCC 13.3 and clang 22.1
    on linux-x86_64 and linux-arm64, and dudect on one target (FrodoKEM-640-SHAKE
    decapsulation) on the six CI platforms (`docs/CT_EVIDENCE.md`, section 16). No strict
    mode, no `ct_audit` run, no BINSEC driver, no independent review of the one marking.
  - Not exposed by the OpenSSL provider or the rustls integration: no TLS or other protocol
    code points for FrodoKEM are standardised.
  - The pure-Python port is not constant-time and is slow (0.1 to 1.1 s per operation); the
    native backend is the default.
- **FAEST:** local variables of the upstream code are not wiped from the stack, except the
  buffers upstream clears itself (round keys, the unpacked key, `rho`). Heap memory is wiped.
  FAEST's upstream code (faest-ref 3.1.0) selects AES-NI / AVX2 code on x86-64 and ARMv8 AES /
  NEON code on AArch64 at run time; it is upstream's reference implementation, not its
  optimised one. That accelerated code is recent (October to December 2026), is not formally
  verified, and has constant-time evidence from Valgrind on x86-64 and, since run 50958713973,
  from Valgrind and a short dudect run on shared arm64 runners
  ([`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md), sections 8 and 1a). Upstream's AVX-512, GFNI and
  (by default) VAES code is not compiled. On a processor without AES instructions FAEST falls
  back to a C AES that is slower by two orders of magnitude (Windows: to the AES of the
  operating system). Signing now refuses a secret key that breaks the key-generation rule;
  before the update it returned success and a signature that does not verify.
- **FAEST and the shared CPU detection.** FAEST asks `nc_cpu` (`src/faest/nc_faest_cpu.c`);
  upstream's own detection code is not compiled, and `NC_CPU_DISABLE` and the test mask apply
  to it. Two things differ from the other accelerated code. FAEST asks more than once per
  operation (the upstream code asks at every use of AES, of a helper or of the field
  arithmetic), so a mask that is changed while a FAEST call is running, which only a test
  program can do, takes effect in the middle of that call; the result is still correct,
  because the implementations exchange bytes only. And `NC_CPU_DISABLE=aes` makes FAEST slower
  by two orders of magnitude outside Windows, not by a small factor as for AES-GCM: its
  fallback is upstream's C AES (on Windows the AES of the operating system).
  `nc_cpu_features()` lists what FAEST may use, not what it selected; the FAEST test prints
  the selection.
- **CPU feature detection (`src/common/nc_cpu.c`), what it does not do.**
  - It is implemented for GCC and clang on x86-64 and on AArch64 Linux, macOS and Windows.
    With another compiler, on 32-bit x86, on any other architecture and on any other AArch64
    system it reports nothing, and the library runs its portable code.
  - AVX-512 is not detected (that would need the opmask and ZMM state check), and `vaes` and
    `vpclmulqdq` are reported only for their 256-bit VEX forms and only together with `avx2`.
  - `rdrand` and `rdseed` are the CPUID bits only. Nothing checks the output of these
    instructions, and nothing in the library uses them.
  - AArch64 Windows: `dit` is never reported, because Windows documents no way to ask for it;
    `aes`, `pmull` and `sha2` come from one constant
    (`PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE`), whose documentation names AES, SHA1 and SHA2
    "for example" and does not name PMULL; `sha512` and `sha3` need Windows 11 24H2 or Windows
    Server 2025 and are reported as absent on older systems.
  - AArch64 macOS: on a system that does not know the `hw.optional.arm.FEAT_*` names,
    `asimd`, `aes`, `pmull` and `sha2` are taken as present (the assumption `nc_aead` made on
    every Apple system before), and `sha512`, `sha3` and `dit` are looked up under their older
    names or reported as absent. No such system was available for a test.
  - The masks imitate a processor without a feature. A processor that really lacks AES, AVX
    or Advanced SIMD was not available, and neither was an operating system that does not
    enable the YMM state.
  - `NC_CPU_DISABLE` is read with `getenv()` outside Windows; an application that changes its
    environment from another thread at the moment of the first use of the library has a race
    in the C library's `getenv()`, as with any other use of it. On Windows the variable is
    also read in elevated processes and services: Windows has no counterpart of the
    set-user-ID check. `-DNC_CPU_ENV=OFF` removes the lookup.
  - That a set-user-ID process ignores the variable was checked once by hand on Linux x86_64
    (the release compiler's `test_cpu`, made set-user-ID to an unprivileged account and run by
    another one: the variable was ignored; without the bit it was read). No automatic test
    covers it (it needs a set-user-ID binary), and the macOS and BSD branch (`issetugid()`)
    and the file-capability case were not executed.
- **ML-DSA native backends (mldsa-native's x86-64 AVX2 and AArch64 Neon assembly), what is
  not verified** (details: `src/mldsa/README.md`, `docs/CT_EVIDENCE.md` section 10):
  - The HOL Light proofs are upstream's; they were not re-run here. What this library checked
    is that the assembled routines are byte for byte the proved code: for the objects of
    zig 0.17.1 for all six release targets, GCC 12.5, clang 22.1 and MinGW GCC 13.2 by hand,
    and by the test `mldsa_asm_proved` in every Linux CI job and in the Linux jobs of the
    release workflow (table in `src/mldsa/README.md`). The Mach-O and COFF objects the release
    workflow builds on its own runners were not compared (those of the same zig version were,
    built in WSL); for Mach-O and COFF the comparison uses this library's own reader of those
    formats, not upstream's tool.
  - The C around the assembly (both builds as compiled here, the selection, the CPU detection,
    the Windows calling-convention glue) is not covered by the proofs; it is covered by the
    tests (every vector on both builds, a differential test) and by Valgrind and dudect
    (x86-64; AArch64 on shared runners, see below).
  - Valgrind does not check the two secret rejection samplers of the native build
    (`rej_uniform_eta2` / `_eta4`): upstream marks their whole SHAKE256 input block public
    before the assembly runs. That their timing depends only on the accept/reject pattern is
    upstream's proof claim, not something measured here. In the portable build only the
    per-nibble reject bit is marked public.
  - **Timing evidence for the AArch64 code comes from shared runners only.** Since run
    50981586864 of `ct-evidence`: Valgrind 3.28.1 in normal mode on one linux-arm64 runner
    (Neoverse-N2) with zig 0.17.1 and GCC 13.3, 0 contexts on the six `mldsa*_native` targets,
    and dudect for ML-DSA-65 signing with the Neon code on a Neoverse-N2, the M1 and a Cobalt
    100 (nothing flagged at 2,000 and 10,000 measurements; `docs/CT_EVIDENCE.md`, sections 1a
    and 5e). Not done: the strict mode, Valgrind on macOS or Windows, a dedicated machine, dudect
    for ML-DSA-44 and -87, key generation or verification.
  - A processor without AVX2 or POPCNT, and an operating system that does not save the YMM
    registers, were not available: that the portable build is then selected was tested by
    masking the features (`mldsa_cpu_env`, the test mask), not on such hardware.
  - Registers: the x86-64 routines clear only the upper halves of the YMM registers
    (`vzeroupper`), the AArch64 routines clear nothing; values derived from secrets can stay
    in vector registers until other code overwrites them, as with compiled C. The AArch64
    routines carry no BTI landing pads, so a program built with BTI enforcement loses it if it
    links them (the release builds use neither CET nor BTI).
  - Windows x86-64: the System V routines are called through upstream's
    `__attribute__((sysv_abi))` declarations (21 of 21 x86-64 declarations carry it), so the
    calling C saves xmm6-xmm15, rsi and rdi; `mldsa_win64_abi` checks on windows-x86_64 that
    every public operation preserves all registers the Microsoft convention makes callee-saved.
    No unwind information for the routines: see the ML-KEM entry above ("Windows unwind
    information"), which covers the ML-DSA routines. The 53 private symbols of the native build
    are hidden on ELF and Mach-O; on Windows `libnewciphers.dll` does not export them (export
    list), a DLL that someone else links from the static library with MinGW's export-all
    default does.
  - The library is larger: the native build adds about 160 KB of code (MinGW GCC 13.2).
- **SDitH:** two `abort()` calls remain in branches that no key, message or signature can
  reach. Little-endian targets only (a big-endian build is refused at compile time).
- **MQOM:** unused upstream code paths are still compiled into the library. They are not
  reachable from the public header.
- **SNOVA:** the nine AES parameter sets are not included, only the nine SHAKE sets.
- **Accordion length limits** (2^45 bytes for HCTR2, 2^61 for CHCTR2) are a policy taken from
  NIST's stated data volumes. The HCTR2 paper would allow longer inputs.
- **Nonce uniqueness and per-key data limits** of wGCM and Ascon cannot be enforced by a
  stateless interface. The caller is responsible, or uses the wGCM IV generator.
- **HashML-DSA takes the digest, not the message.** The caller hashes first.
- **ML-DSA signing checks the range of s1 and s2, not the whole secret key.** Every signing
  function, in C, Rust and Python, refuses a secret key in which a coefficient of s1 or s2
  is outside [-eta, eta], before it draws random bytes: a signature made with such a key can
  leak secret information. The six Project Wycheproof tests with the flag
  `InvalidPrivateKey` are such keys; all signing functions and `pk_from_sk` refuse them.
  What signing does not check is the rest of the key: a secret key whose t0 or tr does not
  match its public key is accepted by signing. The
  complete check of an imported secret key is `pk_from_sk`, which `nc_keys` runs on import.
  In C the range check is in the wrapper `src/mldsa/nc_mldsa.c`, not in the vendored
  mldsa-native code. Its Valgrind status is in the verification table above.
- **The C functions of ML-KEM and ML-DSA take no lengths for keys, seeds and ML-KEM
  ciphertexts.** These are pointers to buffers of the fixed size of the parameter set, and
  the length check that FIPS 203 Section 7 calls the type check is left to the caller. Of
  the 2863 Project Wycheproof tests for the two schemes, the 219 that give such an input in
  a wrong length can therefore not be run in C; the Rust tests run all of them except the
  69 seeds (fixed-size arrays there too), the Python tests run all of them.
- **No fault countermeasures** beyond SQIsign's verification of its own signatures. The
  pairwise consistency test after key generation is off by default
  (`NC_MLKEM_KEYGEN_PCT`, `NC_MLDSA_KEYGEN_PCT`): it draws extra random bytes and the Rust
  and Python ports have none, so with it "same random bytes, same keys in three languages"
  would no longer hold. Turn it on for deployments that are exposed to faults.
- **No hardening compiler flags are forced** (stack protector, `_FORTIFY_SOURCE` and the
  like). The timing evidence was measured without them; they can be passed through
  `CMAKE_C_FLAGS`.
- **The random-generator hook exists in default builds.** Hardware generators and the
  known-answer tests need it. Whoever can call it already runs code in the process.
- **`NC_AEAD_GHASH_BITWISE` is off by default,** see the multiplier assumption under
  [Timing side channels](#timing-side-channels-what-the-evidence-covers): the option covers
  GHASH only, and Poly1305, X25519 and ECDH have no such switch.
- **Platforms:** Windows with MinGW-w64 and Linux were built and tested. macOS x86_64 and
  arm64 were built and tested only on GitHub's runners in the release workflow, where the
  complete C suite runs natively (for example dry run 51157830109) and with it the
  `arc4random_buf` path of `nc_randombytes`. No BSD system was used; that path was otherwise
  compiled and run on Linux only. MSVC is not supported.
- **On macOS the export table rests on symbol visibility, not on a linker export list.**
  `libnewciphers` (`-DNC_BUILD_SHARED=ON`) exports exactly the 811 functions of
  `include/nc_*.h` on every platform (list `src/common/nc_exports.txt`; checked in CI on
  Windows and Linux and in the release dry run on all six platforms). zig's Mach-O linker, the
  release toolchain, ignores `-exported_symbols_list`, so the dylib is restricted by the
  compiler instead: the C objects are compiled with `-fvisibility=hidden` and a generated
  header gives the listed functions default visibility (`CMakeLists.txt`). Two things this
  does not cover by construction, and which only the check of the built library (`nm -gU`,
  exact match) catches: a global symbol of assembly code that is not marked
  `.private_extern` (today only ML-KEM and ML-DSA have assembly, and they mark it), and a
  source file that is compiled with `-fvisibility=default` (`src/sqisign/nc_sqisign_api.c`,
  which defines nothing else non-static). CI has no macOS job; the release dry run is the only
  run that builds the dylib.
- **HashSLH-DSA refuses a pre-hash weaker than the parameter set, also on verification**
  (since 2026-12-30; C library, Rust and Python ports). FIPS 205 section 10.2 says the digest
  "needs to be generated using an approved hash function or XOF ... that provides at least 8n
  bits of classical security strength against both collision and second preimage attacks"; it
  does not say that an implementation must refuse a weaker one, and Algorithm 25 has no such
  check. This library refuses it: SHA2-224, SHA2-512/224 and SHA3-224 on every set, the 128-bit
  functions (SHA2-256, SHA2-512/256, SHA3-256, SHAKE128) on the 192 and 256 sets, SHA2-384 and
  SHA3-384 on the 256 sets (table in `src/slhdsa/README.md`). Consequences: a signature that
  another implementation made with such a combination does not verify here, and the three
  224-bit `nc_slhdsa_prehash` ids are accepted by no function. 23 of the 210 ACVP vectors in
  `tests/kat/slhdsa` are such combinations and are tested as refusals; a CAVP/ACVP harness for
  them would have to build M' itself and call `sign_internal` / `verify_internal`. There is no
  switch to accept weaker pre-hashes.

## Classic McEliece

Added on 2026-12-30 (`src/mceliece/README.md`).

- **Not a NIST standard.** Classic McEliece follows the round-4 specification of 2022-10-23,
  which ISO standardised in June 2026 (with 348864 left out of ISO's selection). The ISO text
  itself was not compared with the code; the comparison rests on the official known answers of
  round 4 and on the team's statement that the ISO version is compatible.
- **Only C and the Python native backend.** There is no Rust crate and no pure-Python port;
  `newciphers.mceliece` raises `BackendError` with the backend `pure`. The OpenSSL provider
  and the rustls provider do not offer it (no TLS code point exists for it), and `nc_keys` has
  no encoding for its keys.
- **No pc and pcf variants** (plaintext confirmation, 32 more ciphertext bytes), which ISO
  includes; libmceliece has them, the round-4 KAT archive has no known answers for them.
- **Large keys and a slow key generation.** Public keys of 261,120 to 1,357,824 bytes; key
  generation allocates one heap block of 411,648 to 2,050,048 bytes and needs about 200 KB of
  stack; its run time varies because it restarts on failed attempts.
- **Only the vec implementation.** The AVX2 implementation of libmceliece is not imported, so
  x86-64 runs the portable 64-bit code, without vector instructions.
- **Timing evidence:** Valgrind on all ten sets and dudect on mceliece348864 decapsulation (see
  `docs/CT_EVIDENCE.md`, section 17; one of 18 dudect runs, on windows-arm64, reached
  max|t| = 4.75 and was not repeated); no BINSEC, no strict mode, no `ct_audit` run, no dudect
  of key generation.
  The 58 declassifications are upstream's and were not independently reviewed
  (`docs/CT_DECLASSIFICATIONS.md`).
- **Not all KAT records in every CI job.** The sanitizer jobs regenerate 2 of the 10 records
  per set (`NC_MCELIECE_KAT_RECORDS=2`); the other C jobs and the release tests all 10
  (`docs/CI.md`).

## Classical primitives, hybrids, HPKE and key management

**LMS / HSS verification (`nc_lms`)**

Added after the audit; own code (`src/lms/README.md`), not covered by the audit of the
sixteen schemes.

- **Verification only, by decision.** No key generation, no signing, no LMS private key. LMS
  is stateful; signing safely needs a guarantee that a one-time key is never used twice, also
  after a crash, a backup restore or a cloned machine, and SP 800-208 Section 8.1 allows it
  only in hardware modules. A user who needs LMS signatures has to produce them with an HSM or
  another product that carries that guarantee. XMSS and XMSS^MT are not implemented at all.
- **Not constant-time, on purpose.** Every input (public key, message, signature) is public;
  the code has no secret, and the timing checks of the library (Valgrind, dudect, BINSEC) do
  not cover it.
- **External vectors do not reach every parameter set.** RFC 8554, draft-fluhrer-lms-more-parm-sets-19
  and NIST ACVP (c719d09) together cover SHA-256 (H5, H10; w = 4, 8), SHA-256/192 (H5, H10,
  H20; w = 1, 2, 4, 8) and SHAKE256/256 and SHAKE256/192 only with H5 and w = 8, and HSS with
  one and two levels. Heights 15 and 25, SHAKE with w = 1, 2 or 4 and HSS with three to eight
  levels run through the same code and table but have no third-party signature
  (`tests/kat/lms/README.md`).
- **Raw XDR encodings only.** The functions take the byte strings of RFC 8554 Section 3.3;
  `nc_keys` does not read the RFC 9708 SubjectPublicKeyInfo (id-alg-hss-lms-hashsig), and the
  OpenSSL provider and the rustls integration do not offer LMS.
- **No streaming interface.** The message is passed whole; there is no incremental hash API.

The limits of the eight libraries added after the audit. Each page `src/<name>/README.md`
has the details and the sources.

**Hashes and key derivation (`nc_hash`, `nc_kdf`)**

- Not implemented: SHA-1, SHA-512/224, cSHAKE, KMAC, TupleHash and ParallelHash
  (SP 800-185), messages that are not whole bytes, the one-step KDF of SP 800-56C, the modes
  of SP 800-108, PBKDF2, an incremental HKDF. No hardware acceleration of SHA-384 / SHA-512
  or of Keccak, no vectorised Keccak: apart from the SHA-256 compression the code is the plain
  word-oriented one and is not tuned for speed.
- **Hardware SHA-224 / SHA-256 compression is on by default** (`NC_HASH_HWACCEL`: SHA-NI on
  x86-64, the ARMv8 SHA-256 instructions on AArch64), under the same rule of
  `docs/CONVENTIONS.md` as hardware AES. It is chosen per call at run time; the portable code
  stays the fallback (`NC_CPU_DISABLE=sha_ni,sha2`, `-DNC_HASH_HWACCEL=OFF`). The Rust port
  and the pure-Python backend do not have it. Its timing
  evidence (`docs/CT_EVIDENCE.md`, section 11): on AArch64 Valgrind (0 contexts with zig and
  GCC on linux-arm64) and dudect on the three arm64 runners. **On x86-64 the SHA-NI code cannot
  run under Valgrind** (its emulated CPUID hides SHA-NI); in place of memcheck the ctest
  `hash_hw_disasm` audits the machine code of both instruction sets in every C CI job and every
  release build: no branch and no memory address may depend on loaded data. Neither the audit
  nor memcheck sees the timing of the instructions themselves: Intel documents the SHA
  instructions as data operand independent timing, on Ice Lake and later only with the mode bit
  DOITM set by the operating system, which the library does not do; for the ARMv8 instructions
  no such statement is relied on. dudect measured the SHA-NI code on two runner
  processors only (Intel Xeon Platinum 8573C, AMD EPYC 9V74); for AMD processors no vendor
  statement on instruction timing is cited. The Intel macOS runner has no SHA-NI,
  so the release dry run executed the SHA-NI code on two of the six platforms only.
- **The SHA2 sets of SLH-DSA use the same hardware compression** (since 2026-12-22, a marked
  patch of slhdsa-c's `sha2_256.c`, `src/slhdsa/README.md`), with the same evidence and the same
  gaps as above, plus: `ct_check` and dudect measure SLH-DSA-SHA2-128f only (keygen, sign, verify;
  sign), not the other SHA2 sets, which run the same compression function; under Valgrind only
  on arm64 (SHA-NI is not visible there). The selection is made at every compression;
  `NC_CPU_DISABLE` is read once per process, so only the test mask of the library's own tests
  can change it during a signature, and both compressions give the same result. slhdsa-c's
  SHA-512 (the 192 and 256 sets) and the SHAKE sets have no hardware acceleration; nor does the
  Rust port of SLH-DSA.
- **dudect flags SLH-DSA-SHA2-128f signing on the arm64 runners of Linux and Windows**: the
  linux-arm64 runners (Neoverse-N2) and the windows-arm64 runners (the Windows registry names
  "Cobalt 100" in run 51116837741 and "Cobalt 200" in run 51116814208), portable and hardware
  compression alike, primed passes included (max|t| with 5,000 samples up to 21.39 portable and
  9.57 hardware on a Neoverse-N2, 7.11 and 6.59 on the Cobalt 200), while the null control with
  one key is clean and the control with two fixed keys is flagged too (up to 10.65 on the Cobalt
  200): the signing time depends on the key. A counted cause (`docs/CT_EVIDENCE.md`,
  section 13): the number of WOTS+ chain steps, and so of SHA-256 compressions, depends on the
  values signed in the hypertree, which verification recomputes from the signature; a time that
  depends on them reveals nothing beyond the signature. Not shown: that this effect is the whole
  measured difference. On the other processors: values near the threshold, a few just above it,
  and one single 18.89 (two-keys control, hardware, AMD EPYC 7763 under Windows), not explained.
- **HMAC accepts a key of any length, including 0,** and HKDF does not stretch a weak
  secret. Key strength, one tag length per key and distinct `info` values are the caller's
  duty. HKDF is not a password hash.
- The library implements RFC 5869; it claims no validation against SP 800-56C.

**AES-GCM, ChaCha20-Poly1305, AES key wrap (`nc_aead`)**

- **Nonce uniqueness cannot be enforced by a stateless interface.** Reusing a nonce with the
  same key is catastrophic for both AEADs. The caller is responsible, unless it uses the
  nonce generator (one per key). The generator is plain state in the caller's memory: it is
  not thread-safe, and a generator that is created again with the same fixed field for the
  same key (after a restart, a restored snapshot, a cloned virtual machine) repeats nonces.
- **Who enforces which limit.** The library rejects with an error: a GCM plaintext above
  2^36 - 32 bytes, a GCM tag outside 12 to 16 bytes, a ChaCha20-Poly1305 plaintext above
  (2^32 - 1) * 64 bytes, and key-wrap inputs outside the lengths of SP 800-38F. Only the
  nonce generator in random mode enforces the limit of 2^32 messages per key for random
  96-bit nonces. Nobody but the caller enforces the total amount of data per key, the 2^32
  limit for GCM with an IV that is not 96 bits long, and the rule that the receiver fixes
  the tag length (a 12-byte prefix of a 16-byte tag is a valid 12-byte tag).
- Not implemented: AES-GCM-SIV, XChaCha20-Poly1305, GCM tags of 32 and 64 bits, incremental
  interfaces, a key-context object. Every call expands the AES key again, which dominates
  key wrapping and short messages.
- **Hardware AES is on by default** (`NC_AEAD_HWACCEL`), under the rule of
  `docs/CONVENTIONS.md`: an accelerated path may be on by default only if it is selected by
  run-time CPU detection with a portable constant-time fallback, gives bit-identical output,
  is itself constant time (no secret-dependent branches or table lookups), and is covered by
  the same known-answer tests and by constant-time targets of its own (`aead_aes_gcm_hw`,
  `aead_aes_kw_hw`). Every other optional accelerated path stays off by default. What follows
  is where the evidence for this backend ends.
- **Hardware AES, state of the tests.** The backend is chosen at run time by the shared CPU
  detection of `nc_common` (`CPUID` on x86-64, the operating system on AArch64). The x86-64
  backend passed every vector on real hardware. The AArch64 backend was compiled with clang
  only. On the development machine it was tested only under emulation (qemu-aarch64). On real
  ARM hardware its test ran only inside the dry runs of the release workflow on GitHub's
  runners. For the dry run of 2026-12-20 on commit `f4712cf` (run 50629350579) the test logs
  were read: on all six platforms `test_aead` reported the hardware backend as the automatic
  selection ("x86-64 AES-NI + PCLMULQDQ" on the three x86_64 runners, "AArch64 AES + PMULL" on
  `ubuntu-24.04-arm`, `windows-11-arm` and `macos-15`) and passed every vector on it, on the
  portable code, and with the AES feature masked. The detected feature sets of that run are
  in the next item. The automatic fall-back on a processor that really lacks the
  instructions was not tested (no such machine was available); it is imitated by the CPU
  feature mask (`NC_CPU_DISABLE=aes`, test `aead_cpu_env`), and the forced portable path is
  tested on both architectures. No hardware backend exists for 32-bit targets, for compilers
  other than GCC and clang, or for ChaCha20-Poly1305.
- **CPU features the release runners reported** (test `cpu`, run 50629350579, release
  compiler zig 0.17.1 = clang 22.1.8). These are six machines, not the six platforms: another
  machine of the same platform reports what its processor has.

  | Runner | Detected |
  |---|---|
  | `linux-x86_64` (`ubuntu-24.04`) | `sse2 ssse3 sse4_1 aes pclmulqdq avx avx2 bmi1 bmi2 adx sha_ni vaes vpclmulqdq rdrand rdseed` |
  | `windows-x86_64` (`windows-2022`) | the same fifteen |
  | `macos-x86_64` (`macos-15-intel`) | `sse2 ssse3 sse4_1 aes pclmulqdq avx avx2 bmi1 bmi2 adx rdrand rdseed` (no `sha_ni`, `vaes`, `vpclmulqdq`) |
  | `linux-arm64` (`ubuntu-24.04-arm`) | `asimd aes pmull sha2 sha512 sha3` (no `dit`) |
  | `windows-arm64` (`windows-11-arm`) | `asimd aes pmull sha2 sha512 sha3` (`dit` is never reported on Windows) |
  | `macos-arm64` (`macos-15`) | `asimd aes pmull sha2 sha512 sha3 dit` |

  Consequences for the tests: no runner lacks AES, AVX2 or Advanced SIMD, so every "absent"
  case is a masked one; `sha_ni`, `vaes` and `vpclmulqdq` code could not be executed on the
  Intel macOS runner; code that needs `dit` can be executed on the macOS arm64 runner only.
  Why the Linux arm64 runner reports no `dit` was not investigated (the answer is the
  kernel's `AT_HWCAP`; the test now also compares it with `/proc/cpuinfo`).
- The hardware GCM runs eight blocks per pass with an aggregated GHASH (since 2026-12-22):
  2868 to 3816 MB/s for AES-128-GCM encryption of 64 KiB on the six release runners (dry run
  50998932951, `src/aead/README.md`, "Speed"). Every call still expands the AES key with the
  portable schedule, so short messages gain little.
- Not tested: a message at the exact upper length limits (64 GiB and more); only the
  rejection of the limit plus one is tested, on 64-bit hosts.

**X25519 and ECDH (`nc_x25519`, `nc_ecdh`)**

- The shared secret is not uniformly distributed key material; it must go through a KDF.
- `nc_x25519_shared_secret_raw` and `nc_x25519_scalarmult` do not check for the all-zero
  result, so a peer can force the secret with a low-order point. Use
  `nc_x25519_shared_secret` unless a specification defines the bare function.
- Not implemented: Ed25519, ECDSA and any other signature, X448, P-521, compressed points,
  other curves, a key-derivation step, fixed-base precomputation, scalar blinding. The two
  libraries hold exactly the curves the hybrids use: X25519, P-256 and P-384.
- ECDH public-key validation is not constant-time; it works on public data. The local
  variables inside the fiat-crypto functions are not wiped (the generated code is kept
  unchanged).
- Only the field arithmetic is covered by the fiat-crypto proof. The ladder, the group law,
  the scalar multiplication, the validation and the API are hand-written and covered by
  tests. The complete addition formulas were written from the author's knowledge of the
  paper, which was not fetched for this work; they are checked against textbook affine
  arithmetic and by all vectors.
- The 1,000,000-iteration test of RFC 7748 runs only with `NC_FULL_KAT=1`.

**Hybrid key establishment (`nc_hybrid`)**

- **The three TLS groups are not general KEMs.** Their output is the plain concatenation of
  the two component secrets and must only be fed into the TLS 1.3 key schedule or another
  KDF. For general use, X-Wing or HPKE is the right tool.
- X-Wing is provisional. Do not store long-lived data under an X-Wing key without a plan for
  a changed final specification. X-Wing accepts low-order X25519 points, as its draft
  specifies; the TLS groups reject them.
- RFC 10024 has no test vectors. The share layouts and the order of the concatenated secret
  are confirmed by 36 samples exchanged with OpenSSL 3.5.8 and 3.5.9.
- No conformance to NIST SP 800-227 or SP 800-56C is claimed; X-Wing is outside the approved
  combiners as far as the texts read for this work show.
- Not implemented: a P-521 group, X448MLKEM1024, the TLS key schedule and handshake,
  key-share reuse detection, a cached expanded X-Wing key (every decapsulation runs an
  ML-KEM key generation). None of the constructions is an authenticated KEM.

**HPKE (`nc_hpke`)**

- The post-quantum part is provisional, see above. Of the five KEMs of RFC 9180, three are
  implemented: DHKEM(P-256), DHKEM(P-384) and DHKEM(X25519). DHKEM(P-521, HKDF-SHA512)
  (0x0012) and DHKEM(X448, HKDF-SHA512) (0x0021) are not: the library has neither curve,
  because no hybrid uses them. Every function refuses these two identifiers as unsupported,
  and the official RFC 9180 vectors for them are not in the test files. ML-KEM and the
  hybrid KEMs have no Auth modes.
- Auth and AuthPSK with a DHKEM and a one-stage KDF are accepted but specified by no document
  beyond the generic key schedule and covered by no test vector. P-384 and HKDF-SHA384 are
  confirmed only through the draft vectors, and the one-stage PSK path by no independent
  vector (`tests/kat/hpke/README.md`).
- What HPKE itself does not give: sender authentication in Base mode, forward secrecy
  against a later compromise of the recipient key, replay protection, hiding of the
  plaintext length, message ordering. A password is not a PSK.
- **A sender context must not be copied:** two copies encrypt different messages with the
  same key and nonce. C cannot prevent a struct copy; the Rust type is not `Clone`, and the
  Python class refuses `copy` and `pickle`.
- A context refuses only at 2^64 - 1 messages. The limits of the AEAD are lower and are the
  caller's duty: start a new context long before the data limits of `nc_aead`.
- Sender and recipient must agree on the suite out of band; a message carries no suite
  identifier.
- `nc_hpke_derive_key_pair` and `nc_hybrid_xwing_derive_keypair` give different keys for the
  same input for KEM 0x647a, because the HPKE draft and the X-Wing draft define the
  derivation differently.
- **Length of `ikm` in DeriveKeyPair.** `nc_hpke_derive_key_pair` refuses an `ikm` shorter
  than Nsk for every KEM (32 bytes; 48 for P-384; 64 for ML-KEM), and for the DHKEMs also a
  shorter `ikmE` of the deterministic encapsulation. `nc_hybrid_xwing_derive_keypair` refuses
  less than 32 bytes. The specifications only recommend this or say nothing: RFC 9180
  section 7.1.3 ("SHOULD have length at least Nsk"), draft-ietf-hpke-pq-05 section 4 ("SHOULD
  be at least 32 bytes long", hybrid KEMs; no statement for ML-KEM), and
  draft-connolly-cfrg-xwing-kem-11 states no length. Enforcing it is a choice of this
  library, so an input another implementation accepts can be refused here. The library
  cannot check that `ikm` has entropy. See `src/hpke/README.md`, "Rules the library enforces".
- **CNSA 2.0.** No claim of conformance to CNSA 2.0 or any other profile is made for any
  HPKE suite. The NSA document on CNSA 2.0 (cited in the README, section "Which cipher for
  which job") does not mention HPKE. Of the algorithms the suites are built from, ML-KEM-1024,
  HKDF-SHA384, HKDF-SHA512 and AES-256-GCM use only algorithms of CNSA 2.0; ML-KEM-512 and
  ML-KEM-768, the DHKEMs, the hybrid KEMs, HKDF-SHA256, the SHAKE and TurboSHAKE KDFs,
  AES-128-GCM and ChaCha20-Poly1305 are not in it. NSA does not require hybrids and counts
  only a hybrid that it has identified itself as compliant.

**Key encodings and key management (`nc_keys`)**

- The decoder accepts DER only. BER is rejected, although RFC 5958 asks acceptors to take
  it. Not implemented: X.509 certificates, CMS, JOSE and COSE, encrypted PKCS#8, PKCS#12,
  password-based key derivation, identifiers for the hybrid KEMs, Ed25519, X448, Ed448. Of
  RFC 8410 the X25519 encodings only are implemented; Ed25519 is not implemented. An Ed25519
  key of RFC 8410 is well-formed for the generic parsers (`nc_keys_spki_parse`,
  `nc_keys_pkcs8_parse`) and is refused by the typed decoders as unsupported (C
  `NC_KEYS_ERR_UNSUPPORTED`, Rust `NcError::Unsupported`, Python `KeysError` with the code
  `"unsupported"`); the example keys of the RFC are test cases for exactly that.
- **A PKCS#8 file with version 1 (v2) and no public key is refused**, as RFC 5958 section 2
  requires ("If publicKey is present, then version is set to v2 else version is set to v1"),
  in C, Rust and Python. OpenSSL 3.5 and later read such a file, so a key written that way by
  another tool loads there and not here. This is kept on purpose. To convert the file:
  `openssl pkey -in key.pem -out key-v1.pem` writes it again with version 0
  (`src/keys/README.md`, "Version and public key").
- **The core decoder checks the encoding only.** Whether seed, expanded key and public key
  belong together is checked by the optional import functions (`nc_keys_mlkem_import`,
  `nc_keys_mldsa_import`, `nc_keys_slhdsa_import`). Nothing checks an X25519 key, or the
  modulus check of an ML-KEM public key from a SubjectPublicKeyInfo.
- **The raw container is not encrypted and not authenticated.** It is a labelled byte string.
- **The default suite for wrapping to a public key is provisional.** `NC_KEYS_SUITE_DEFAULT`
  is MLKEM1024-P384 (HPKE KEM 0x0051) with HKDF-SHA384 and AES-256-GCM, the highest
  security category among the suites; it follows Internet-Drafts. It replaced X-Wing
  (X25519 with ML-KEM-768), which stays available by explicit name. Containers written with
  the former default still unwrap, because the suite is stored and authenticated in the
  header. A container is 545 bytes larger than with X-Wing (encapsulated key 1665 instead
  of 1120 bytes; public key 1665 instead of 1216 bytes). For keys that must stay readable
  for decades the fail-safe choice is AES-256-KWP, a final standard and quantum-safe.
- **Unwrapping accepts every supported suite with a real AEAD,** not only the default one;
  see the policy note below.
- **The hash of the key hierarchy is not recorded anywhere.** The default is SHA-384. Pass
  the hash explicitly if the derived keys protect stored data: a later change of the
  default would derive different keys.
- **The wrapped-key container:** no other implementation reads it, and its vectors are
  self-generated (the three languages agree; that is not outside proof). Wrapping with
  AES-256-KWP is deterministic, so wrapping the same key with the same header under the
  same key-encryption key twice gives the same container. An HPKE Base-mode container
  proves nothing about who made it. The header is authenticated but not confidential. The
  library enforces no suite policy: a recipient that wants to refuse a weaker suite compares
  the parsed suite itself.
- **Not a key server.** The layer keeps no state, stores nothing, enforces no usage policy
  and writes no audit log. It has no access to an HSM, a TPM, an operating-system key store
  or a cloud key service (for a TPM 2.0 there is the separate, optional tool
  `tools/tpm-seal`, below); an HPKE recipient key must be in process memory. Re-wrapping does
  not make the old container unreadable; rotation is complete only when the old key is
  destroyed.
- The key hierarchy is HKDF: not a password hash, and not forward secure. Whoever holds the
  master key derives every subkey of every epoch.
- Plain AES-256-KWP was checked against the NIST vectors, not against another program.
- `tools/keys/nc_keytool.py` is a convenience for tests, migrations and inspection: keys
  pass through process memory and files, and with the pure backend nothing is constant-time.
- **The optional tool `tools/tpm-seal`** (not part of the library, not built by default;
  the library itself still has no TPM access) seals the 32-byte KEK of the AES-256-KWP
  container in a TPM 2.0 with tpm2-tss. What protects what: the data keys are protected
  by `nc_keys` (AES-256-KWP; post-quantum); the sealed blob at rest by the TPM's AES-256
  storage key. The release path is **classical algorithms used for storage and transport
  only**: the session that carries the KEK between TPM and program is salted with ECDH on
  P-384 (or RSA-OAEP for an RSA parent), so a future quantum computer could recover the KEK
  from a recording of the bus or operating-system traffic to the TPM ("harvest now, decrypt
  later" needs that capture). ML-KEM in the TPM 2.0 Library Specification v1.85 may remove the
  classical part once TPMs ship it (not confirmed from the specification text; a follow-up).
  Further limits, all in `tools/tpm-seal/README.md`: tpm2-tss 4.2.3 leaves plaintext copies
  of the unsealed KEK in its own buffers that the tool cannot wipe; the storage key is trusted
  on first use; PCR policies break on firmware and boot updates and the KEK is lost with the
  TPM (`TPM2_Clear`, new mainboard), so a recovery wrap is needed; tested on Linux against
  swtpm only, Windows untested, the SHA-384 and SHA-512 banks untested.

## Python package

Pure Python cannot hide secret keys from timing attacks, and no change to Python code can fix
that: integer arithmetic takes a time that depends on the value, every intermediate value is
a new object, and objects that held a key cannot be wiped. The package therefore has a
`native` backend, which runs every operation in the C library through `ctypes`. It is the
default, and it never falls back to pure Python silently. Details:
[`src_python/README.md`](src_python/README.md).

What this does not solve:

- **A fresh checkout does not run until the library is built.** Without the shared library
  every operation raises an error, and so do the tests. Build it with
  `python native/build.py`, or select `NEWCIPHERS_BACKEND=pure` by name.
- **Keys in Python objects cannot be wiped.** Keys, shared secrets and plaintexts come back
  as immutable `bytes`. They stay in memory until freed, are not cleared afterwards, and are
  not locked against swapping.
- **The native backend is exactly as constant-time as the C library.** SQIsign key
  generation and signing are not.
- **Developed and tested on Windows with MinGW-w64 GCC 13.2.** The release tooling built
  `newciphers_native` for linux-x86_64 and ran both native test suites there, ran them on
  Windows with the cross-built DLL as well, and cross-built the library for the other four
  platforms, all on the tree of commit `cc7e61f` (see
  [Release binaries](#release-binaries)). On the development machine the linux-arm64 library
  was not run from Python. The linux-arm64 and the two macOS libraries were run from Python
  only in the dry runs of the release workflow on GitHub runners (the jobs passed), and so
  was the windows-arm64 library, first in run 50612059382 (2026-12-20) and in every dry run
  since (for example 51157830109).
- **No Valgrind run through the binding.** The timing evidence was gathered on the static C
  library. Through Python, timing was measured for two operations only (ML-KEM-768
  decapsulation and ML-DSA-44 signing); nothing was detected.
- **The random-generator hook is a test facility.** While it is installed, random bytes pass
  through Python.
- **One operation has no native form:** QR-UOV signing in the specification-exact mode. In
  the default mode it raises an error.
- **Wrong argument types:** several pure ports raise `TypeError` or accept an integer where
  the native backend raises `NcError`. The HPKE lookups of the pure port no longer accept
  `1.0` or `True` as an identifier.
- **The pure port** keeps up to 256 expanded AES keys in a process-wide cache.
- **A wheel that contains the shared library** is platform-specific although it is tagged
  "any".

## Rust port

- **Not checked with Valgrind or dudect, and only eleven crates at the binary level.**
  The port keeps the constant-time structure of the C code. Since 2026-12-27 the machine
  code of
  `nc_mldsa` is analysed with BINSEC (workflow `ct-binsec.yml`, x86-64 and aarch64 Linux,
  `docs/CT_EVIDENCE.md` section 14): on x86-64 key generation, signing up to SampleInBall
  and the signing response are SECURE for all secret values, on the binary of that build;
  aarch64 gives no SECURE result yet (instructions BINSEC does not decode cut the paths).
  Its first finding, a branch on a secret coefficient in `decompose` of ML-DSA-44, is fixed
  (value barriers, `std::hint::black_box`, which are best-effort; signing 2 to 5 % slower).
  The same job also analyses `nc_mlkem`, `nc_slhdsa`, `nc_hqc` (by components, whole
  functions exceed the memory limit), `nc_aead` (ChaCha20-Poly1305 and AES-256-GCM),
  `nc_ascon`, `nc_kdf`, `nc_rijndael256`, `nc_x25519`, `nc_hybrid` (X-Wing) and `nc_hpke`
  (`docs/CT_EVIDENCE.md` section 15): no leak of a secret, several aarch64 entry points
  "unknown" for the same decoder gaps, and `nc_common` and `nc_hash` only inside those
  probes. `nc_ecdh`, `nc_wgcm`, `nc_accordion`, `nc_keys`, `nc_frodokem`, the eight
  round-3 signature crates and AES key wrap have no timing evidence of any kind; `nc_lms`
  handles no secret.
- **Wiping is best-effort.** The port forbids `unsafe`, so it has no volatile writes and
  relies on `std::hint::black_box`. A proper fix needs the `zeroize` crate, which would be a
  second external dependency. This holds for the new crates as well: the compiler may leave
  copies of moved values behind, and keys and shared secrets returned as `Vec` or array are
  the caller's to wipe.
- **No hardware AES.** AES-NI, PCLMULQDQ and the ARMv8 Cryptography Extensions are reachable
  in Rust only through intrinsics, which need `unsafe`. AES-GCM and AES key wrap always run
  the portable code (22 MB/s for AES-256-GCM on the test machine). The bit-by-bit GHASH is
  the cargo feature `ghash-bitwise`.
- **`nc_hybrid` in Rust handles the component results with an ordinary `match`,** where the
  C code combines them without a branch.
- **Allocation failure aborts the process,** as in any safe Rust code. The C library returns
  an error.
- **Some functions panic on misuse** instead of returning an error, for example block
  functions called with a length that is not a multiple of the block size. They are
  documented, and variants that return an error exist.
- **Minimum Rust version: 1.83, declared by three crates only.**
  `cargo +1.83 check --workspace --all-targets` in `src_rust` succeeds; Rust 1.78 is refused,
  because `nc_ecdh`, `nc_hybrid` and `nc_x25519` declare `rust-version = "1.83"` (the
  fiat-crypto field code uses `const fn` with `&mut` parameters). The workspace and the other
  crates declare no minimum. `integrations/rustls` does not build with 1.83, because one of
  its dependencies needs edition 2024; it builds with 1.85, and its `Cargo.toml` declares
  `rust-version = "1.85"`. Versions between 1.83 and 1.85 were not tried.
- **Platforms the Rust port was run on.** It was developed and tested on Windows 11
  (x86_64-pc-windows-gnu) only, and was not compiled on any other system before v0.1.0 was
  published. The pull-request checks now run `cargo test --workspace --release` on Linux
  x86_64 with Rust 1.83.0 and 1.100.1 ([`docs/CI.md`](docs/CI.md)); 717 tests passed there
  when they were added, the same number as on Windows, and 738 passed (12 ignored, 83 groups)
  with both versions in CI run 51157804350 of 2026-12-22. Not run: macOS, any arm64 system,
  any 32-bit target.
- **The crate `nc_sqisign` of v0.1.0 does not compile on Linux,** and by the same rule not on
  macOS (macOS was not run). Its `lib.rs` loaded the files of each level through
  `#[path = "../..."]` inside an inline module, which the compiler resolves through a
  directory that does not exist (`src/lvl1/`); only Windows opens such a path. `cargo test
  --workspace` and every build that depends on `nc_sqisign` fail there with "couldn't read
  ...: No such file or directory"; the other 24 crates of the workspace are not affected. It
  is fixed after v0.1.0 (each level is a file of its own, no `..` in the paths, same public
  interface). No other assumption of this kind was found in the Rust workspace or in
  `integrations/rustls`.
- **Rust SNOVA is not a line-by-line port:** it computes the same algebra without lookup
  tables. It is checked against all 100 official vectors of each of the nine sets.

## TLS integrations

Both integrations are glue between a TLS stack and this library. The stack does the protocol
and the certificate validation. Details and the exact versions tested:
`integrations/openssl-provider/README.md` and `integrations/rustls/README.md`.

**OpenSSL provider (`ncprovider`)**

- **Tested against OpenSSL 3.0.22, 3.2.6, 3.4.8, 3.5.9, 3.6.5, 4.0.4 and 4.1.1 on Linux
  x86_64**, each with GCC 12.5 and with clang 22 (complete suite, 2026-12-20), as recorded
  with the numbers in its page. Not tested: OpenSSL 3.1, 3.3, macOS,
  MSVC, a build against an installed libnewciphers, other TLS implementations on the other
  side, other post-quantum providers loaded at the same time, client certificates with
  ML-DSA or SLH-DSA, certificate chains longer than a self-signed certificate, QUIC, the FIPS
  provider next to this one. On Windows there was one cross-check with borrowed headers,
  which is not a supported build recipe.
- **The module must be loaded by the libcrypto it was built for** (same major.minor
  version). It was not loaded into the Windows build of Python, which ships its own
  libcrypto.
- **Keys of the provider are immutable once they hold key material** (since 2026-12-20).
  A second `EVP_PKEY_set1_encoded_public_key()` or an import with another value fails; the
  identical value is accepted and changes nothing; nothing is added to a filled key (no
  private key to a public key, no public key or seed afterwards). Before that change a
  second "set public key" freed a buffer that another thread could be reading: reproduced
  with AddressSanitizer (heap-use-after-free) and ThreadSanitizer on the old code, clean on
  the new code. An empty key that is still being filled must not be shared between threads.
  Applications that reused one key object for several peer key shares must create a new one
  per share (libssl already does).
- **DTLS 1.3 only with OpenSSL 4.1 and later** (since 2026-12-20). A module built for 4.1
  declares its three groups and ML-DSA for DTLS 1.3, as OpenSSL does for its own; built for
  3.0 to 4.0 it declares them as not usable in DTLS (those versions have no DTLS 1.3).
  Tested with 4.1.1: handshakes over in-memory datagram pairs and over UDP on the loopback
  interface, both role assignments against OpenSSL's own implementation, MTUs from 1472 down
  to 256 bytes. Not tested: packet loss, reordering and retransmission, the cookie exchange,
  a network path with a small MTU, SCTP. A handshake is 3 to 10 datagrams to the server and
  6 to 29 to the client (key shares of 1.2 to 1.7 kilobytes, ML-DSA certificates of 8 to 14
  kilobytes); fragmentation is done by libssl. With 4.1.1 the declaration changes behaviour
  only where ncprovider is loaded before the default provider; in the other order the
  handshakes ran on ncprovider before (details in its page).
- **SLH-DSA in TLS 1.3 uses code points from an Internet-Draft** (since 2026-12-20). The
  twelve SignatureScheme values 0x0911 to 0x091C (`slhdsa_sha2_128s` ... `slhdsa_shake_256f`)
  are those of draft-reddy-tls-slhdsa-02 ("Use of SLH-DSA in TLS 1.3", 18 November 2025), an
  individual Internet-Draft that expired on 22 May 2026 without a later revision. On
  2026-12-20 the IANA "TLS SignatureScheme" registry listed the same values (Recommended
  "N", reference draft-reddy-tls-slhdsa-01) and OpenSSL 4.1.1 used them. They are not an
  RFC: names and values can still change, and a module with the old values then no longer
  completes a handshake with peers that use the new ones. Tested: all twelve sets with
  ncprovider on both sides (OpenSSL 3.2.6 to 4.1.1), and against OpenSSL's own SLH-DSA
  schemes in both role assignments with 4.1.1, the only tested version that has them. Not
  tested: any other TLS implementation, client certificates, certificate chains. A context
  that uses the provider offers these schemes in its ClientHello without being asked. A
  handshake carries two SLH-DSA signatures (certificate and CertificateVerify), 16 to 100
  kilobytes in all; the "s" sets sign slowly.
- **The key parameter `security-category` exists only in a module built for OpenSSL 3.6 or
  later** (since 2026-12-20). The values are those of FIPS 203, FIPS 204 and FIPS 205, of
  the HQC specification (version 5.1, Table 8) and of the X-Wing draft (1: "NIST PQC level
  1"); the three TLS groups report the category of their ML-KEM part, which is OpenSSL's
  convention for its own and not a statement of RFC 10024. X-Wing therefore reports 1 and
  X25519MLKEM768 reports 3 although both combine X25519 with ML-KEM-768. HQC and X-Wing are not final standards, and OpenSSL has no
  value to compare theirs with.
- **ML-DSA external mu and CMS KEMRecipientInfo follow OpenSSL's own implementation**
  (since 0.1.2). The signature parameter `mu` (ML-DSA only) and the ML-KEM key parameters
  `ri-type` and `kemri-kdf-alg` have OpenSSL's names, values and semantics as of OpenSSL 3.5
  (mu) and 3.6 (CMS), read from OpenSSL's source and manual pages at the release tags; the
  `evp` test compares them with OpenSSL's ML-DSA and ML-KEM (OpenSSL 3.5.10 and later for mu,
  3.6.5 and later for CMS). The CMS parameters exist only in a module built for OpenSSL 3.6
  or later with CMS. Not tested: `openssl cms` itself, CMS with other implementations than
  OpenSSL, AuthEnvelopedData, a KDF other than the default HKDF-SHA256. Streaming a message
  for an external mu (update/final with `mu` set) is refused, as by OpenSSL 3.6 and later.
- **OpenSSL 3.0 and 3.1 have no provider signature algorithms in TLS.** ML-DSA and SLH-DSA
  certificates work there for X.509 and EVP, not in a handshake. The hybrid groups work
  from 3.0 on.
- **With OpenSSL 3.5 and later and `overlap = on`, a fetch without a property query is not
  defined by OpenSSL.** Always give `?provider=ncprovider`.
- **Wrong alert for an invalid server key share.** RFC 10024 wants `illegal_parameter`;
  libssl sends `internal_error` for every failed decapsulation, and a provider cannot choose
  the alert. The handshake is aborted in any case; this is so in every release up to 4.1.1.
  On the server side a client share that fails its validation gets `illegal_parameter` in
  every release. A share that passes validation and makes the server's **encapsulation**
  fail (an X25519 value of order 1) gets `internal_error` from older releases and
  `illegal_parameter` from **3.0.17, 3.2.5, 3.3.4, 3.4.2, 3.5.1 and every release from 3.6.0
  on** (OpenSSL commit e66097fc66 of 2025-05-16 and its backports; 3.1 never got it). Read
  from the release tags; run with 3.0.13 (`internal_error`) and with 3.0.22, 3.2.6, 3.4.8,
  3.5.9, 3.6.5, 4.0.4 and 4.1.1 (`illegal_parameter`). An earlier text of this entry said
  that no release had changed either alert; that was wrong, it rested on late patch releases
  only.
- **Randomness does not come from OpenSSL's DRBG** but from `nc_randombytes()`. A `RAND`
  method or provider configured in OpenSSL has no effect on this provider.
- **The provider does not encrypt key files,** and refuses a request to do so. An SLH-DSA
  private key is taken as it is; its root is not recomputed. Signing with update/final
  buffers the message in memory (limit 1 GiB).
- Not exposed: the round-3 signature candidates, the pre-hash variants, X-Wing and HQC as
  TLS groups. HQC keys exist only as raw bytes.
- **The provider sets no group list.** Which groups a connection offers is decided by
  OpenSSL and the application. The examples of its page use
  `SecP384r1MLKEM1024:X25519MLKEM768` and ML-DSA-87; a list of hybrid groups only fails
  closed against peers without one.
- **The provider itself was not put through the Valgrind harness.** That it has no branch on
  secret values is by inspection. It is not a FIPS 140 module.

**rustls provider (`nc_rustls`)**

- **Pinned to rustls 0.23.49 exactly.** The provider traits change between rustls versions;
  another version means reading them again and re-running the tests.
- **The defaults fail closed.** `nc_rustls::provider()` offers hybrid key-exchange groups
  only, strongest first (SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768), and the
  cipher suites TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256. A peer with
  classical groups only, or with TLS_AES_128_GCM_SHA256 only, gets no connection. The
  classical groups and TLS_AES_128_GCM_SHA256 are implemented and exported for explicit
  opt-in. The price: the first ClientHello of a default client carries two hybrid key shares
  and is 3055 bytes long, and a full handshake costs about 7.5 to 11.9 ms against 3.6 to
  4.4 ms with X25519MLKEM768.
- **A rustls server does not enforce its own group order.** Among the hybrid groups the
  order of the client decides (rustls 0.23.49). A default server therefore negotiates
  X25519MLKEM768 with a client that lists it first, which OpenSSL 3.5 does by default. To
  force SecP384r1MLKEM1024, list it alone, or choose the configuration per ClientHello with
  `rustls::server::Acceptor`.
- **TLS 1.3 only.** No TLS 1.2, no QUIC, no session-ticket encrypter, no HPKE provider for
  ECH, no pure ML-KEM groups, no SLH-DSA in the handshake.
- **No RSA, ECDSA or Ed25519** (the library contains no classical signature scheme). The provider alone authenticates only with ML-DSA and
  SLH-DSA certificates and cannot talk to a server with a classical certificate; for that it
  is combined with another provider.
- **ML-DSA in the TLS 1.3 handshake follows an Internet-Draft** (draft-ietf-tls-mldsa-06) and
  is provisional.
- **Constant time not measured** for the integration; of the Rust crates it uses, BINSEC
  analyses the entry points named in [Rust port](#rust-port) of `nc_mldsa`, `nc_slhdsa`,
  `nc_mlkem`, `nc_hybrid`, `nc_x25519`, `nc_aead` and `nc_kdf`, and not `nc_ecdh` and
  `nc_keys`. Wiping is best-effort.
  Record protection runs on the portable AES of the Rust port, without hardware AES (about
  30 to 38 MB/s for AES-256-GCM on the test machine).
- **Needs Rust 1.85 or newer:** it does not build with 1.83 (a dependency needs edition
  2024) and builds with 1.85, which its `Cargo.toml` declares. Versions between were not
  tried.
- **Tested on two platforms:** developed on x86_64-pc-windows-gnu with Rust 1.97, against
  rustls with ring and against OpenSSL 3.5.8; the pull-request checks run its default tests on
  Linux x86_64 with Rust 1.100.1 and 1.85.0 ([`docs/CI.md`](docs/CI.md)). Not tested: early data, stateless tickets, ECH, certificate
  revocation, memory exhaustion, the combination with aws-lc-rs.
- The six OpenSSL interoperability tests are opt-in and are not part of the 49 tests of the
  default run; they passed with OpenSSL 3.5.8 on 2026-12-19 as recorded in the page of the
  integration.
- It is not a member of the `src_rust` workspace and has its own lock file with 41 packages,
  among them `zeroize`, which comes in through rustls. It is not a FIPS 140 module.

## Release binaries

**These statements describe the source tree of commit `cc7e61f` (snapshot of 2026-12-19,
23:55 CET; builds and checks in the following night), with 24 libraries** (the sixteen
original schemes and `nc_hash`, `nc_kdf`, `nc_aead`, `nc_x25519`, `nc_ecdh`, `nc_hybrid`,
`nc_hpke`, `nc_keys`). P-521 and Ed25519 are not in this tree; the default suite of `nc_keys`
(MLKEM1024-P384) is. A later commit that only changes `tools/release/fetch-zig.sh` was not
part of the local run. Two measurements below are older and say so: the Ascon experiments
and the FAEST times were made on the tree of 2026-12-19, 15:38 CET.

- **The release compiler is not the compiler of the timing evidence.** The downloadable
  binaries of all six platforms are built with zig 0.17.1 (clang 22.1.8, optimisation level
  `-O2`). The constant-time evidence in [`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md) was
  gathered with GCC 12.5 and clang 22.1 on Linux and with MinGW GCC 13.2 on Windows. A
  compiler can turn constant-time source code into machine code that is not constant-time.
- **Valgrind on a zig-built library.** The Valgrind check was repeated on a zig-built x86_64
  Linux library (all 77 targets, normal mode): no finding on 76 targets, and 9,491 contexts
  for SQIsign, the known residual leak. This was an instrumented `-O2 -g` build, not the
  shipped files. Strict mode and the marking audit were not run with this compiler. On
  2026-12-20 the same check was run on GitHub runners with Valgrind 3.28.1, on linux-x86_64
  (76 clean, SQIsign 9,459 contexts) and for the first time on linux-arm64 (76 clean, SQIsign
  8,289 contexts). The optimisation level of that build is the level of the release: `zig
  cc` compiles C at one level whatever `-O1`, `-O2` or `-O3` it is given (measured: the
  three object files of `src/mlkem/nc_mlkem.c` are byte-identical on both architectures, and
  the whole test program built with `-O2` and with `-O3` had the same section sizes and
  results). What differs from the shipped files is the instrumentation and the debug
  information.
- **dudect on the zig-built binaries.** All 62 targets of the harness of commit `cc7e61f`
  (the harness has 98 now; the count per commit is in `docs/CT_EVIDENCE.md`, section 5) at
  level `normal` on the Windows
  x86_64 binary (pinned to one performance core) and on the Linux x86_64 binary; the Windows
  machine had busy background services. No evidence for 54 targets on Windows and 55 on
  Linux (largest |t| 3.6). Flagged on both: the three ML-KEM-768 targets that vary public key
  data (one of them varies nothing else) and four HPKE and hybrid targets that contain an
  ML-KEM-768 decapsulation with a fresh key pair per sample; the variants of these targets
  that vary only the secret show nothing. Flagged on Windows only: `hpke_mlkem1024_p384_open`
  (fresh key pair per sample), |t| 4.9 at 1,000 samples and 5.7 at 5,000; its secret-only
  variant shows nothing (1.1 and 0.3). That was a small sample. Controls that vary only public data were
  then added and measured on 2026-12-20, on the MinGW binary and on the zig-built Windows and
  Linux binaries at the level `extreme`: with all secrets fixed and only the public seed ρ of
  the ML-KEM-1024 key varying, ML-KEM-1024 decapsulation is flagged as strongly as with fresh
  key pairs (`mlkem_1024_decaps_public` |t| 359 to 624 at 500,000 samples), and so are the
  HPKE steps of MLKEM1024-P384 (`hpke_mlkem1024_p384_open_public` 13 to 32 on the zig
  binaries, 7 to 26 on MinGW, at 50,000 samples), while the secret-only variants show nothing
  (at most 2.1). The flag is therefore an effect of public data. What cannot be isolated this
  way is the expansion of the 32-byte private seed, from which ρ and the secrets are derived
  together; for it the evidence is the Valgrind check. The sample sizes are small (200 to 20,000). Details:
  `docs/CT_EVIDENCE.md`, section 5.
- **The earlier Ascon finding was a defect of the test.** The flag on Ascon-AEAD128
  encryption on the Windows binary came from a jump on the class bit in the measurement loop;
  it appeared with identical inputs in both classes and disappeared when the jump was
  removed (measured on the tree of 2026-12-19, 15:38 CET). The loop is fixed; the release
  binary of that tree shows nothing at 1,000,000 samples, the one of commit `cc7e61f`
  nothing at 100,000.
- **Timing measurements on arm64 and on macOS: made on shared runners, none on dedicated
  hardware.** Until 2026-12-20 there was no timing measurement of any kind for the arm64
  binaries and none for the macOS x86_64 binary. Since then `ct_dudect`, built with the
  release compiler and the release options, has run on GitHub-hosted runners of all six
  platforms (`docs/CT_EVIDENCE.md`, section 5e), and `ct_check` under Valgrind on
  linux-arm64 (section 1a). What that gives and what it does not:
  - The machines are virtual machines on shared hosts. A result from them can show a gross
    timing difference and whether a flag repeats; it cannot show that a small difference is
    absent, and a flag from them is not by itself a finding.
  - On arm64 the harness reads a counter with steps of 8 or 4 ns (Linux, by processor), 41.67 ns (macOS) and
    100 ns (Windows), against a fraction of a nanosecond on x86. Short operations are
    measured in batches there, which keeps a difference in the amount of work visible and
    dilutes one that exists only on the first call after the secret changed.
  - The public-data effect of ML-KEM decapsulation is as visible on arm64 as on x86_64.
  - With the option `prime=1` of the harness (see the next item), every ML-KEM decapsulation
    target that holds the public key material fixed (13 targets, alone and inside HPKE,
    X-Wing and X25519MLKEM768) and both ML-KEM null controls are below the threshold on all
    six machines of run 50640696661, at 500,000 measurements for ML-KEM and 50,000 for the
    HPKE and hybrid targets (largest |t| 4.04 for a null control, 3.49 for a target). In
    the repetition on the current `main` (run 50648117602) one of the 180 values was above
    the threshold: 4.62 for `mlkem_1024_decaps_secret` in one pass on the Linux x86_64
    runner, 1.59 in the next pass on the same input.
  - Nothing here is a measurement on a quiet machine, and there is no arm64 measurement on
    dedicated hardware at all.
- **The dudect harness produces flags of its own on some machines.** The first arm64 runs
  flagged the secret-only ML-KEM targets on the Neoverse-N2 runners. Null controls, added
  because of that, showed that the same machines flag a target whose two classes get
  byte-identical input (|t| up to 71 at 500,000 measurements): the harness copies the
  secret of a sample from pool entry 0 for one class and from one of 16 other entries for
  the other, and on these machines that alone changes the time of the call that follows.
  `prime=1` makes both classes read the same two pool entries and removes the effect for the
  ML-KEM targets on every machine measured. It does not remove it for UOV signing (278,087
  byte keys) on the Neoverse-N2 runners. Priming is the default of the harness since 2026-12-22 (`prime=0` is the
  earlier loop). It is not a cure everywhere: on one processor of the runners (EPYC 9V74)
  null controls and ML-KEM targets were flagged with priming as well. **No dudect number
  measured before 2026-12-20 had a null control next to it**; on the machine those numbers
  come from, both loops and the null controls were measured side by side on 2026-12-22 and
  show nothing (`docs/CT_EVIDENCE.md`, section 5f).
- **Three dudect observations from the runners are not resolved** (`docs/CT_EVIDENCE.md`,
  section 5e, "What is not resolved"):
  - `uov_ip_sign` is flagged on the two Neoverse-N2 runners with and without priming; its
    null control is flagged there as well, and the target varies a whole key pair. Whether
    UOV signing has a key-dependent running time on that processor is not known.
  - `qruov_q7_sign` and `qruov_sign` are flagged in a minority of the runs at 400
    measurements on all four arm64 server processors the runners have used (Neoverse-N2,
    Cobalt 100, Neoverse-V3, Cobalt 200; |t| 4.56 to 10.1, with and without `prime=1`) and
    on no other machine. No variant of these targets separates a key-dependent running
    time from the public-data effect expected for the scheme, so what the flags mean is
    not known.
  - On the Windows x86_64 runner a family of symmetric targets of `nc_aead` and `nc_kdf`
    (AES-GCM, ChaCha20-Poly1305, key wrap, HMAC, HKDF) was flagged in some runs and not in
    others, with values such as 33.3 and 1.86 for the same target in two runs on identical
    input. On one of the two processors behind that label (EPYC 9V45) the null controls show
    it to be the defect of the previous item: the null control is flagged like its target,
    and `prime=1` removes both. **On the other (EPYC 7763) it is not that defect:** in the
    one run with null controls there (50958713973), ChaCha20-Poly1305 encryption was
    flagged in all four passes of 100,000 measurements (|t| 7.4 to 30.9), AES-GCM encryption
    in all four (5.0 to 6.2) and key wrap in two, with and without `prime=1`, while the
    null controls of the same targets stayed below 2.4. No other machine shows this, and
    Valgrind reports no secret-dependent branch or address in that code. A third run there
    (51025598745) added controls with two different fixed values, one per class: they are
    flagged too (ChaCha20-Poly1305 up to |t| 227) while the null controls stay below 2.4, so
    the difference comes with the content of key and plaintext, not with one class repeating
    its value. It is not stable between passes on identical input and does not show in the
    medians. Whether these
    functions have a running time that depends on key or plaintext on that processor, or
    the measurement has a second defect there, is not known; it needs a dedicated machine
    with that processor and a control whose two classes hold two different fixed values.
    A second run on that processor (50990465621, priming the default) showed the same:
    key wrap, ChaCha20-Poly1305 encryption and AES-GCM decryption flagged in the primed
    passes (|t| 5.8 to 11.1), no null control above 2.9. On a third processor (EPYC 9V74,
    under Linux and Windows) targets of this family, ML-KEM targets and null controls are
    flagged with priming as well (runs 50965550252, 50977289728, 50990465621,
    50995693591): there priming reduces the defect of the harness and does not remove it,
    and **the secret-only ML-KEM targets are not cleared on that processor**.
- **What was executed where.** linux-x86_64: complete C suite and Python native suites on the
  development machine and on a GitHub runner. windows-x86_64: complete C suite and Python
  native suites on the development machine, with binaries cross-built on Linux. linux-arm64:
  on the development machine under emulation, 36 of 37 tests (FAEST left out); natively on a
  GitHub runner. macos-x86_64 and macos-arm64: only on GitHub runners. On the runners the
  build jobs passed (C suite, on the two arm64 platforms without `faest`, and the Python
  native suites), and the separate FAEST job passed on both arm64 platforms. windows-x86_64 has
  also passed on a GitHub runner (run 50591644513). windows-arm64: only on GitHub runners
  (`windows-11-arm`), first in run 50612059382 of 2026-12-20 (commit `5069204`: complete C
  suite of 37 tests and both Python native suites passed), and in every dry run since. Since
  dry run 50639132881 `faest` is part of the complete suite on all six platforms and the
  separate job is gone; in dry run 51157830109 the complete suite had 53 to 56 tests per
  platform, all passed natively. The build record next to each download says which tests ran
  on it.
- **FAEST was replaced after the snapshot this section describes** (faest-ref 3.1.0 instead
  of 3.0.0, 2026-12-20). What the bullets above say about Valgrind and dudect on the
  zig-built binaries was measured with the old FAEST code; for FAEST it no longer describes
  what is in the library. Re-measured for the new code: Valgrind on a zig-built Linux
  library for the 23 FAEST targets (normal mode: 21 clean; two, FAEST-192f with the AVX2
  field arithmetic, could not be executed by Valgrind 3.20, see
  [`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md), section 8; with Valgrind 3.28.1 on the runners,
  run 50958713973, all 23 are clean), and the complete test suite on
  all six runners (below). Not re-measured: dudect on the zig-built binaries.
- **FAEST and hardware AES.** With faest-ref 3.0.0 FAEST had no accelerated AES for ARM and
  ran a bit-level C AES on arm64 Linux and arm64 macOS (one signature 0.75 s to 47 s), and
  its test ran in a separate job that did not block a release. With faest-ref 3.1.0 the
  library selects ARMv8 AES and NEON code on arm64 and AES-NI and AVX2 code on x86-64 at run
  time. In dry run 50639132881 (commit `d26bb0d`) the test `faest`, now part of the blocking suite on
  every platform, passed on all six runners (linux-x86_64 56.6 s, linux-arm64 65.8 s, windows-x86_64 40.4 s, windows-arm64 69.8 s, macos-x86_64 92.5 s, macos-arm64 93.2 s) and printed the selection
  `fields=neon aes=armv8-aes simd=neon` on the three arm64 runners and
  `fields=avx2 aes=aesni+avx2 simd=avx2` on the three x86_64 runners. That is one run per
  platform on GitHub's machines; a different processor can select differently, and a
  processor without AES instructions gets the slow C AES (Windows: the AES of the operating
  system), which the test forces on every run.
- **`nc_aead` on arm64 processors without AES instructions** falls back to the portable code;
  that selection was not executed (the portable code itself is tested on every platform that
  was run).
- **The release workflow** (`.github/workflows/release.yml`) first ran as a dry run that
  publishes nothing on commits `2d6e3b9` and `cc7e61f` (2026-12-19 and 2026-12-20): the four
  Linux and macOS build jobs passed, both Windows jobs failed before the build started, on two
  defects of the download script that are fixed since (see above for the state of Windows). It
  published v0.1.0 on 2026-12-20 (run 50622813334) and has run as a dry run many times since.
  The procedure, the runs and what was tried by hand are in
  [`docs/RELEASING.md`](docs/RELEASING.md).

## Static analysis

- **Snyk Code** (`snyk code test`) on the whole repository leaves one finding, a note:
  `cpp/NonPqcEncryption/test` at `integrations/openssl-provider/tests/test_tls.c`. The test
  of the hybrid key-exchange groups creates a P-256 key for the server certificate; OpenSSL
  itself generates that key and signs with it, not this library, which contains no classical
  signature scheme. It is
  kept: that part of the test must run on OpenSSL 3.0 and 3.1, which cannot use ML-DSA
  certificates in TLS, and it tests the combination that is deployed today (post-quantum
  key exchange with a classical certificate). ML-DSA certificates are tested in a separate
  part of the same test.
- **`cargo audit`** on both lock files (`src_rust/Cargo.lock`,
  `integrations/rustls/Cargo.lock`): clean. It was not repeated after the removal of Ed25519
  and P-521, which changed the lock file of `src_rust` only by the entry of the library's
  own crate `nc_ed25519`.
- A static analyser reports patterns; a clean result is not a statement about the
  correctness or the timing behaviour of the code.

## Tests that were not run in full

- **QR-UOV levels 3 and 5 in C:** the default test checks the first official vector of each
  of the 20 sets. All 100 vectors per set were confirmed with the Rust port only; the C run
  takes hours.
- **Python with `NC_FULL_KAT=1`:**
  - SLH-DSA: 2 of the 6 gated sets were run. The same vectors pass in C and Rust.
  - MQOM: all 180 vectors passed, before a later one-line change to the verifier.
  - SDitH: all 80 records passed, before the default was cut to 20.
  - SQIsign, MAYO-3 and MAYO-5, FAEST (5 records per set): not run.
- **Rust with `NC_FULL_KAT=1`:** run for QR-UOV; not run for SQIsign.
- **Options of the standards without published vectors:** Ascon tag truncation and nonce
  masking are tested against their definitions only.
- **Schemes without any official vectors:** wGCM, Rijndael-256 (one third-party vector) and
  HCTR2 over Rijndael-256 are checked against a model written for this library.
- **New libraries without official vectors:** the hybrid TLS groups (RFC 10024 publishes
  none; checked against OpenSSL 3.5), and the wrapped-key container and key hierarchy of
  `nc_keys` (self-generated vectors only).
- **X25519, 1,000,000 iterations of RFC 7748:** only with `NC_FULL_KAT=1` in C and Rust; not
  run in Python.
- **Python with `NC_FULL_KAT=1` after the new packages were added:** the comparison of the
  native backend with the pure port over all 115 signature sets and all 6 KEM sets was made
  before the eight packages were added and not repeated since.
- **`nc_aead`:** no message at the exact upper length limits; on ARM hardware only on
  GitHub's arm64 runners (CI and release workflow), none on a dedicated machine; no run on a
  processor without the AES instructions with the hardware backend enabled.
- **Valgrind on the tree with the new libraries:** with GCC 12.5 and clang 22.1 only the then 22
  new targets were run; the 55 targets of the sixteen schemes were not run again with these
  compilers. All 77 targets were run with zig 0.17.1 in normal mode on commit `cc7e61f` (see
  [Release binaries](#release-binaries)). Neither the strict mode nor the marking audit was
  run on the new targets, and dudect only at the level `normal` on the zig-built binaries.

## Open decisions

- **Rust wiping:** add the `zeroize` crate or keep the single-dependency rule.
- **Independent review of the 16 new marking sites** (`docs/CT_DECLASSIFICATIONS.md`): not
  done yet.
- **BearSSL notice for `nc_aead`:** no BearSSL file was copied, but the S-box program and the
  multiplication formula coincide with BearSSL's; adding its MIT notice as
  `src/aead/LICENSE-bearssl` would be the conservative choice (`src/aead/README.md`).
