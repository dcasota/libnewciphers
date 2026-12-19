# Limitations and verification status

This page says what has been verified, what has not, and what cannot be fixed. It is the single
place for these facts; the README and the scheme pages give the details and link back here.

Status as of 2026-12-19, after the production-readiness audit (commit `42ab79c`).

## Contents

- [Verification status](#verification-status)
- [Limits that cannot be fixed in this library](#limits-that-cannot-be-fixed-in-this-library)
- [Timing side channels: what the evidence covers](#timing-side-channels-what-the-evidence-covers)
- [C library](#c-library)
- [Python package](#python-package)
- [Rust port](#rust-port)
- [Tests that were not run in full](#tests-that-were-not-run-in-full)
- [Open decisions](#open-decisions)

## Verification status

All runs below were made on the sources of commit `42ab79c`, on Windows 11 with MinGW-w64
GCC 13.2 unless stated otherwise.

| Run | Result |
|---|---|
| C, all 16 schemes in one build, `ctest` | 0 compiler warnings, 23 of 23 tests passed |
| Rust, whole workspace, `cargo test --workspace --release` | 638 passed, 0 failed, 12 skipped |
| Rust, QR-UOV with `--features spec-compat` | passed |
| Python through the C library, `NEWCIPHERS_BACKEND=native+reference` | 453 tests passed, 8 skipped |
| Python, pure port, `NEWCIPHERS_BACKEND=pure` | 410 tests passed, 10 skipped |
| Valgrind timing check, Linux, GCC 12.5 and clang 22, 55 targets | 54 clean; SQIsign signing is the exception |
| Library used as a CMake subproject (Accordion, wGCM, ML-KEM) | builds and runs |

What the skipped tests are:

- **Rust, 12 skipped:** the FAEST tests that run all 100 official records per parameter set
  (about half an hour). They passed in a separate run during the audit.
- **Python, 8 skipped:** tests that only run with `NC_FULL_KAT=1`, see
  [Tests that were not run in full](#tests-that-were-not-run-in-full).
- **Python pure, 2 more skipped and 43 fewer tests:** the tests of the native backend need the
  shared library, which the pure run does not load.

The Valgrind run was made before three later edits: the build-file paths, the return value of
Python SQIsign `verify` for a wrong-length signature, and the licence files. None of them
touches secret-handling C code.

## Limits that cannot be fixed in this library

- **Most schemes are not standards.** Only ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA
  (FIPS 205) and Ascon (SP 800-232) are final. HQC is selected but its standard is not
  published. FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM, SDitH and SQIsign are round-3 candidates
  that can still be changed or broken, as HAWK was. Do not protect long-lived data with them.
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

- **Compilers:** after the audit, only GCC 12.5 and clang 22 were measured. GCC 13 and GCC 15
  were measured before the audit and not again.
- **Parameter sets:** Valgrind covers one or two parameter sets per scheme, not all of them.
  Not covered: FAEST 192 and 256, SDitH categories 3 and 5, SQIsign levels 3 and 5, SLH-DSA
  beyond the 128f sets, and most of the multivariate variants.
- **dudect** (statistical timing measurement) was repeated after the audit for 14 of the 27
  targets only, with small sample sizes and on a machine that was running other jobs. The
  other 13 targets were measured before the audit.
- **Review:** 104 marking sites were checked by independent reviewers. Eight values added
  since then carry a written argument and the mechanical checks only.
- **SQIsign:** about 14,200 Valgrind reports with GCC and 9,550 with clang. The secret-key
  validation added by the audit contributes 8 secret-dependent branches.
- **QR-UOV, q = 127 sets:** the event behind one marking is too rare to test statistically
  (4 events in 360 signatures). It is covered by argument and review.
- **Valgrind does not model instructions with variable latency**, such as division on some
  processors. These were reviewed by hand per scheme.
- The checks are evidence, not a formal proof.

## C library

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
  210 KB and SQIsign level 5 about 256 KB. SDitH allocates up to 4 MB and FAEST up to 14 MB
  per signature.
- **FAEST:** a few local variables of the upstream code are not wiped from the stack. Heap
  memory is wiped. FAEST's upstream code uses AES-NI and AVX2 by itself when the processor
  has them; everything else is portable C and slower than the optimised upstream versions.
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
- **No fault countermeasures** beyond SQIsign's verification of its own signatures.
- **Platforms:** Windows with MinGW-w64 and Linux were built and tested. The macOS and BSD
  random-number paths were compiled and run on Linux only. MSVC is not supported.
- **The shared library** (`-DNC_BUILD_SHARED=ON`) exports every symbol of every scheme.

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
- **Built and tested on Windows with MinGW-w64 GCC 13.2 only.** The Linux and macOS builds
  are written but were never run.
- **No Valgrind run through the binding.** The timing evidence was gathered on the static C
  library. Through Python, timing was measured for two operations only (ML-KEM-768
  decapsulation and ML-DSA-44 signing); nothing was detected.
- **The random-generator hook is a test facility.** While it is installed, random bytes pass
  through Python.
- **One operation has no native form:** QR-UOV signing in the specification-exact mode. In
  the default mode it raises an error.
- **Wrong argument types:** several pure ports raise `TypeError` or accept an integer where
  the native backend raises `NcError`.
- **The pure port** keeps up to 256 expanded AES keys in a process-wide cache.
- **A wheel that contains the shared library** is platform-specific although it is tagged
  "any".

## Rust port

- **Not checked with Valgrind or dudect.** The port keeps the constant-time structure of the
  C code, but the compiler's output was never measured.
- **Wiping is best-effort.** The port forbids `unsafe`, so it has no volatile writes and
  relies on `std::hint::black_box`. A proper fix needs the `zeroize` crate, which would be a
  second external dependency.
- **Allocation failure aborts the process,** as in any safe Rust code. The C library returns
  an error.
- **Some functions panic on misuse** instead of returning an error, for example block
  functions called with a length that is not a multiple of the block size. They are
  documented, and variants that return an error exist.
- **No minimum Rust version is declared.** The code needs Rust 1.73 or newer.
- **Clippy style lints remain** in some crates. The compiler itself reports no warnings.
- **Rust SNOVA is not a line-by-line port:** it computes the same algebra without lookup
  tables. It is checked against all 100 official vectors of each of the nine sets.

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

## Open decisions

- **Rust wiping:** add the `zeroize` crate or keep the single-dependency rule.
- **Repository visibility:** private at the moment.
