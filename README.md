# libnewciphers

**The newest NIST cryptography in one portable C library.**

libnewciphers collects the post-quantum and symmetric schemes that NIST has standardised
recently or is still evaluating, and puts them behind one small, uniform C API. Every scheme
is a separate static library, and all of them can be linked into the same program.

> [!WARNING]
> **Research and evaluation code. Do not use it to protect real data.**
> Only ML-KEM, ML-DSA, SLH-DSA and Ascon are final standards. Everything else is a candidate
> or a pre-draft that can still change or be broken. See [Security notes](#security-notes).

## Contents

- [What is inside](#what-is-inside)
- [Quick start](#quick-start)
- [Using the library](#using-the-library)
- [Build options](#build-options)
- [Tests](#tests)
- [Timing side-channel checks](#timing-side-channel-checks)
- [Security notes](#security-notes)
- [Python and Rust ports](#python-and-rust-ports)
- [Repository layout](#repository-layout)
- [Licences](#licences)

## What is inside

### Final NIST standards

| Scheme | Library | What it does | Standard | Parameter sets |
|---|---|---|---|---|
| **ML-KEM** | `nc_mlkem` | Key exchange (lattice KEM) | FIPS 203 | 512, 768, 1024 |
| **ML-DSA** | `nc_mldsa` | Signatures (lattice) | FIPS 204 | 44, 65, 87 |
| **SLH-DSA** | `nc_slhdsa` | Signatures (hash-based) | FIPS 205 | all 12 |
| **Ascon** | `nc_ascon` | Lightweight AEAD, hash, XOF, CXOF | SP 800-232 | AEAD128, Hash256, XOF128, CXOF128 |

### Selected, standard in preparation

| Scheme | Library | What it does | Status |
|---|---|---|---|
| **HQC** | `nc_hqc` | Key exchange (code-based KEM) | Selected by NIST in March 2025; draft FIPS in progress |

### Round-3 signature candidates (NIST IR 8610)

| Scheme | Library | Family |
|---|---|---|
| **FAEST** | `nc_faest` | VOLE-in-the-head over AES |
| **MAYO** | `nc_mayo` | Multivariate |
| **UOV** | `nc_uov` | Multivariate |
| **QR-UOV** | `nc_qruov` | Multivariate |
| **SNOVA** | `nc_snova` | Multivariate |
| **MQOM** | `nc_mqom` | MPC-in-the-head |
| **SDitH** | `nc_sdith` | Code-based VOLE-in-the-head |
| **SQIsign** | `nc_sqisign` | Isogenies |

### Symmetric proposals (NIST pre-drafts)

| Scheme | Library | What it does | Status |
|---|---|---|---|
| **Rijndael-256** | `nc_rijndael256` | Block cipher with a 256-bit block | SP 800-197 pre-draft |
| **wGCM** | `nc_wgcm` | AEAD over Rijndael-256 | SP 800-38D Rev. 1 pre-draft. **Provisional** |
| **Accordion** | `nc_accordion` | Tweakable wide-block encryption (for example for storage): HCTR2, CHCTR2, HCTR2 over Rijndael-256 | SP 800-197A pre-draft. HCTR2-Rijndael-256 is **experimental** |

### Not built by default

| Scheme | Library | Why |
|---|---|---|
| HAWK | `nc_hawk` | Withdrawn by its authors on 2026-07-29 after a key-recovery attack. Kept for research only (`-DNC_ENABLE_WITHDRAWN=ON`). |

Each scheme has its own page, `src/<scheme>/README.md`, with the exact upstream version, the
parameter sets, key and signature sizes, the test vectors used and every change made to the
upstream code.

<details>
<summary>Which code each scheme is based on</summary>

| Scheme | Code base | Licence |
|---|---|---|
| ML-KEM | mlkem-native v2.1.0 | Apache-2.0 / ISC / MIT |
| ML-DSA | mldsa-native v2.1.0 | Apache-2.0 / ISC / MIT |
| SLH-DSA | slhdsa-c @4d41884 | Apache-2.0 / ISC / MIT |
| Ascon | ascon-c @446347f | CC0 |
| HQC | pqc-hqc v5.1.1 | Public domain |
| FAEST | faest-ref v3.0.0 (round-3 package) | MIT |
| MAYO | MAYO-C @eb67d6a (round-3 parameters) | Apache-2.0 |
| UOV | pqov `round3` @7409e03 | CC0 / Apache-2.0 |
| QR-UOV | qruov `round3` @bd284d2 (OpenSSL replaced) | 0BSD |
| SNOVA | SNOVA v3.1 @bad3360 | MIT |
| MQOM | MQOM v3.0.0 (round-3 package) | MIT |
| SDitH | SDitH v3.0.0 | Apache-2.0 |
| SQIsign | the-sqisign `nist-v3` (no GMP) | Apache-2.0 |
| Rijndael-256, wGCM, Accordion | Written for this library (HCTR2 checked against Google's vectors) | see [Licences](#licences) |
| HAWK | Round-2 submission | see `src/hawk/LICENSE.txt` |

</details>

<details>
<summary>What is deliberately not included</summary>

- Round-2 signature candidates that did not advance: CROSS, LESS, Mirath, PERK, RYDE.
- Areas where NIST runs no evaluation rounds yet: format-preserving encryption (SP 800-38G
  revision), fully homomorphic encryption, multi-party and threshold schemes (IR 8214C),
  zero-knowledge proofs, private set intersection.

</details>

## Quick start

You need a C11 compiler with GNU extensions (GCC or clang), CMake 3.16 or newer, and Ninja or
Make. No other dependencies: no OpenSSL, no GMP, no assembly.

```sh
git clone https://github.com/dcasota/libnewciphers.git
cd libnewciphers
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

The full test run takes about 8 minutes. Most of that is the QR-UOV known-answer test.

Tested with:

| Platform | Compiler |
|---|---|
| Windows 11 | MinGW-w64 GCC 13.2 |
| Linux (Ubuntu) | GCC 13.4, GCC 15.2 |
| Linux (Photon OS 5) | GCC 12.5, clang 22 |

MSVC is not supported.

## Using the library

### Add it to your CMake project

```cmake
add_subdirectory(libnewciphers)
target_link_libraries(my_app PRIVATE nc_mlkem nc_mldsa)   # only what you need
```

Each scheme has exactly one public header, `include/nc_<scheme>.h`. Every exported symbol
starts with `nc_<scheme>_`, so schemes never clash with each other or with your code.

### The rules that hold everywhere

- Every function returns `0` on success and non-zero on failure.
- Sizes are compile-time constants: `NC_<SCHEME>_<SET>_PUBLICKEYBYTES`, `_SECRETKEYBYTES`,
  `_CIPHERTEXTBYTES`, and `_BYTES` (shared-secret size for a KEM, maximum signature size for
  a signature scheme).
- Signatures are detached: the signature is returned separately from the message.
- Randomness comes from the operating system (`BCryptGenRandom` on Windows, `getrandom` on
  Linux) through `nc_randombytes()`.
- `nc_memzero()` wipes secrets in a way the compiler cannot remove.

### Key exchange (KEM): ML-KEM, HQC

```c
#include "nc_mlkem.h"

uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES], sk[NC_MLKEM_768_SECRETKEYBYTES];
uint8_t ct[NC_MLKEM_768_CIPHERTEXTBYTES];
uint8_t ss_sender[NC_MLKEM_768_BYTES], ss_receiver[NC_MLKEM_768_BYTES];

nc_mlkem_768_keypair(pk, sk);              /* receiver creates a key pair        */
nc_mlkem_768_encaps(ct, ss_sender, pk);    /* sender: ciphertext + shared secret */
nc_mlkem_768_decaps(ss_receiver, ct, sk);  /* receiver: the same shared secret   */
```

HQC works the same way: `nc_hqc_1_keypair`, `nc_hqc_1_encaps`, `nc_hqc_1_decaps` (also `_3_`
and `_5_`).

### Signatures: ML-DSA, SLH-DSA and all round-3 candidates

```c
#include "nc_mldsa.h"

uint8_t pk[NC_MLDSA_65_PUBLICKEYBYTES], sk[NC_MLDSA_65_SECRETKEYBYTES];
uint8_t sig[NC_MLDSA_65_BYTES];
size_t  siglen;

nc_mldsa_65_keypair(pk, sk);
nc_mldsa_65_sign(sig, &siglen, msg, msglen, sk);
if (nc_mldsa_65_verify(sig, siglen, msg, msglen, pk) != 0) {
    /* signature is not valid */
}
```

Every signature scheme follows the same pattern, `nc_<scheme>_<set>_{keypair,sign,verify}`.
For example `nc_mayo_mayo_1_sign`, `nc_faest_128f_sign`, `nc_slhdsa_sha2_128f_sign`,
`nc_sqisign_lvl1_sign`. The header of each scheme lists its parameter sets.

### Authenticated encryption: Ascon, wGCM

```c
#include "nc_wgcm.h"

uint8_t key[NC_WGCM_KEYBYTES];       /* 32 bytes                         */
uint8_t nonce[NC_WGCM_NONCEBYTES];   /* 24 bytes, never reuse with a key */
uint8_t tag[32];                     /* tag length 16, 24 or 32 bytes    */

nc_wgcm_encrypt(key, sizeof key, nonce, sizeof nonce,
                aad, aadlen, plaintext, len, ciphertext, tag, sizeof tag);

if (nc_wgcm_decrypt(key, sizeof key, nonce, sizeof nonce,
                    aad, aadlen, ciphertext, len, plaintext, tag, sizeof tag) != 0) {
    /* forged or damaged: plaintext has been zeroed */
}
```

`nc_wgcm_ivgen_*` produces nonces safely (counter-based or random). Ascon offers
`nc_ascon_aead128_encrypt` / `_decrypt`, `nc_ascon_hash256`, `nc_ascon_xof128` and
`nc_ascon_cxof128`.

### Wide-block encryption: Accordion

A wide-block cipher encrypts a whole sector or record as one block, without making it longer.
The tweak is public and selects the position, for example a sector number.

```c
#include "nc_accordion.h"

uint8_t key[NC_ACCORDION_HCTR2_AES256_KEYBYTES];

nc_accordion_hctr2_aes256_encrypt(key, tweak, tweaklen, sector, encrypted, len);
nc_accordion_hctr2_aes256_decrypt(key, tweak, tweaklen, encrypted, sector, len);
```

| Mode | Functions | Security | Largest message |
|---|---|---|---|
| HCTR2 over AES-128/192/256 | `nc_accordion_hctr2_aes*_` | up to the birthday bound | 2^45 bytes |
| CHCTR2 over AES-128/256 | `nc_accordion_chctr2_aes*_` | beyond the birthday bound | 2^61 bytes |
| HCTR2 over Rijndael-256 (experimental) | `nc_accordion_hctr2_r256_` | 256-bit block | limited only by `size_t` |

Inputs must be at least one cipher block long (16 bytes, or 32 for Rijndael-256). Larger
inputs than the limit are rejected with an error.

## Build options

| Option | Default | Effect |
|---|---|---|
| `-DNC_ONLY=<scheme>` | empty | Build only one scheme, for example `-DNC_ONLY=mlkem` |
| `-DNC_EXCLUDE="a;b"` | empty | Skip the listed schemes |
| `-DNC_BUILD_TESTS=OFF` | `ON` | Do not build the tests |
| `-DNC_ENABLE_WITHDRAWN=ON` | `OFF` | Also build HAWK (broken, research only) |
| `-DNC_QRUOV_SPEC_COMPAT=ON` | `OFF` | QR-UOV signing exactly as specified, with its timing leak (see [Security notes](#security-notes)) |
| `-DNC_CT_TESTING=ON` | `OFF` | Build the timing-check tools (Linux with Valgrind) |
| `-DNC_CT_MODE=normal\|strict\|audit` | `normal` | Mode of the timing check |

## Tests

`ctest` runs one test program per scheme. Each one checks the implementation against known
answers and then runs round-trip and tamper tests.

| Scheme | Checked against |
|---|---|
| ML-KEM, ML-DSA, SLH-DSA | NIST ACVP vectors |
| HQC, FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM, SDitH, SQIsign | Official known-answer tests of the submissions, reproduced with the NIST CTR_DRBG |
| Ascon | Official ascon-c vectors |
| Accordion, HCTR2 over AES | Google's HCTR2 vectors |
| Accordion, CHCTR2 and HCTR2 over Rijndael-256 | Vectors from an independent model written for this library |
| Rijndael-256 | One published third-party vector plus 576 vectors from an independent reference |
| wGCM | Vectors from an independent model, plus published hash-level vectors for two profiles. **No NIST vectors exist yet** |

Further tests:

- `all_link` links all 16 schemes into one program and uses each of them.
- `accordion_caps` checks that over-long inputs are rejected.
- `qruov` tests the default leak-free signing; `qruov_spec_kat` reproduces the official
  QR-UOV vectors with the specification-exact build.

The test vectors are in `tests/kat/`. Tests replace the system random generator with the NIST
CTR_DRBG through `nc_randombytes_set_hook()`.

## Timing side-channel checks

Correct test vectors only show that the mathematics is right. Whether secret keys leak
through running time is a separate question, and this repository contains the tools used to
check it. The full results are in [`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md).

| Check | What it does | Where |
|---|---|---|
| **Valgrind** | Marks keys and random numbers as "secret" and reports every branch or memory access that depends on them | `tests/ct/ct_check.c`, `tools/ct/` |
| **Strict mode** | The same, but ignores every "this value is public" marking in the code | `-DNC_CT_MODE=strict` |
| **Marking audit** | Records every value that the code marks as public, checks that it really appears in the public output, and tests rejection decisions for key dependence | `tests/ct/ct_audit.c` |
| **Review** | Written justification for all 103 markings by independent reviewers | `docs/CT_DECLASSIFICATIONS.md`, `docs/ct_review/` |
| **dudect** | Measures real running times with fixed and random secrets and compares them statistically | `tests/ct/dudect.c` |

Run the Valgrind check on Linux:

```sh
CC=gcc tools/ct/ct_build.sh /tmp/ct       # copies and builds the library in /tmp/ct
CT_JOBS=2 tools/ct/ct_run.sh /tmp/ct      # all 38 targets; prints a summary
```

Set `CC=clang` to test another compiler, and `NC_CT_MODE=strict` or `NC_CT_MODE=audit` for
the other modes. In audit mode, run `/tmp/ct/b/ct_audit all normal`.

Run the timing measurement on any x86-64 machine, using the normal build:

```sh
build/ct_dudect all normal                # levels: quick, normal, thorough, extreme
```

`ct_dudect all` exits with a non-zero code because of two ML-KEM targets whose running time
depends on *public* key data. This is expected and explained in the evidence document.

**Result in short:** with GCC 12, 13 and 15 and clang 22, Valgrind reports nothing for any
scheme except SQIsign. Testing several compilers mattered: clang turned one masked operation
in the Accordion code into a secret-dependent jump, which was found this way and fixed.

## Security notes

- **Most schemes are not standards.** Only ML-KEM, ML-DSA, SLH-DSA and Ascon are final. The
  round-3 candidates can still be changed or broken, as HAWK was.
- **SQIsign signing is not constant-time.** Its big-integer and quaternion code leaks through
  timing; the upstream authors say so. Treat it as not hardened against side channels.
- **QR-UOV signs differently from the specification, on purpose.** The specified signing
  procedure leaks through timing. By default this library uses a leak-free variant. Its
  signatures are ordinary QR-UOV signatures and verify with any QR-UOV verifier, but they are
  not byte-identical to the official test vectors. `-DNC_QRUOV_SPEC_COMPAT=ON` gives the
  exact, leaky behaviour. Details: `src/qruov/README.md`.
- **wGCM is provisional.** NIST has not published a complete definition. Where the pre-draft
  leaves choices open, the library offers three profiles taken from the public comments
  (`WGHASH`, `DGGP`, `AVANZI`). Expect the final standard to differ. Details:
  `src/wgcm/README.md`.
- **Accordion follows proposals, not a standard.** NIST's Acc128, Acc256 and BBBAcc are not
  defined yet. HCTR2 and CHCTR2 follow their published specifications; HCTR2 over
  Rijndael-256 is this library's own experiment.
- **Rijndael-256 has no official test vectors yet.**
- **Portable code only.** No AVX2, AES-NI or assembly. The library is slower than the
  optimised upstream versions.
- **Only timing was examined.** Power and electromagnetic side channels, and fault attacks,
  are out of scope. The timing checks are evidence, not a formal proof.
- **If the system random generator fails,** UOV and QR-UOV abort the process. All other
  schemes return an error.

Known remaining timing-related items are listed at the end of
[`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md).

## Python and Rust ports

All 16 schemes are also available as native ports, with every parameter set of the C library.
Both ports reproduce the same test vectors as the C code, bit for bit.

| Port | Where | Run the tests | Notes |
|---|---|---|---|
| **Python** | [`src_python/`](src_python/README.md) | `cd src_python && python -m unittest discover -s tests` | Pure Python 3.11+, standard library only. Slow, and **not constant-time**: for study, testing and interoperability only. The full run takes roughly 20 minutes. |
| **Rust** | [`src_rust/`](src_rust/README.md) | `cd src_rust && cargo test --release` | One crate per scheme, no `unsafe`, one external dependency (`getrandom`). Keeps the constant-time structure of the C code, but has **not** been checked with Valgrind or dudect. |

Both ports read their test vectors from `tests/kat/` and some reference values from the C test
sources, so they need the whole repository. HAWK is not ported.

## Repository layout

```
include/            public headers, one per scheme: nc_<scheme>.h
src/<scheme>/       sources, CMake file, README and upstream licence of each scheme
src/common/         random numbers, secure wipe, audit recorder
tests/              one test program per scheme, plus test_all.c
tests/kat/          known-answer test vectors
tests/ct/           timing-check programs: ct_check, ct_audit, dudect
tools/ct/           scripts that build and run the Valgrind check
src_python/         pure-Python port: package newciphers, tests, porting rules
src_rust/           Rust port: Cargo workspace with one crate per scheme
docs/               timing evidence, list of markings, reviewer reports, conventions
```

## Licences

Every scheme keeps the licence of the code it is based on. The licence and notice files are
next to the sources, in `src/<scheme>/`, and the table under
[What is inside](#what-is-inside) gives an overview.

No licence has been chosen yet for the code written for this library (Rijndael-256, wGCM,
Accordion, the common code, the tests and the tools).

## Acknowledgements

This library builds on the work of the ML-KEM, ML-DSA and SLH-DSA teams of the
pq-code-package project, and of the Ascon, HQC, FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM, SDitH,
SQIsign and HAWK teams, and on Google's HCTR2 reference vectors.
