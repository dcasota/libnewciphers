# libnewciphers

**The newest NIST cryptography in one portable C library, with Python and Rust ports.**

libnewciphers collects the post-quantum and symmetric schemes that NIST has standardised
recently or is still evaluating, and puts them behind one small, uniform C API. Every scheme
is a separate static library, and all of them can be linked into the same program.

> [!WARNING]
> **Know what you are deploying.**
> Only ML-KEM, ML-DSA, SLH-DSA and Ascon are final standards. Everything else is a candidate
> or a pre-draft that can still change or be broken; do not protect long-lived data with it.
> The code has been tested and checked for timing leaks as described below, but it has had
> no independent external security audit. See [Security notes](#security-notes) and the
> complete list in [`LIMITATIONS.md`](LIMITATIONS.md).

## Contents

- [What is inside](#what-is-inside)
- [Which cipher for which job](#which-cipher-for-which-job)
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
| **HQC** | `nc_hqc` | Key exchange (code-based KEM), HQC-1, -3, -5 | Selected by NIST in March 2025; draft FIPS in progress |

### Round-3 signature candidates (NIST IR 8610)

| Scheme | Library | Family | Parameter sets |
|---|---|---|---|
| **FAEST** | `nc_faest` | VOLE-in-the-head over AES | all 12 |
| **MAYO** | `nc_mayo` | Multivariate | all 4 |
| **UOV** | `nc_uov` | Multivariate | all 12 (classic, compressed public key, both keys compressed) |
| **QR-UOV** | `nc_qruov` | Multivariate | all 30 |
| **SNOVA** | `nc_snova` | Multivariate | the 9 SHAKE sets of 18 |
| **MQOM** | `nc_mqom` | MPC-in-the-head | all 18 |
| **SDitH** | `nc_sdith` | Code-based VOLE-in-the-head | all 12 |
| **SQIsign** | `nc_sqisign` | Isogenies | levels 1, 3, 5 |

### Symmetric proposals (NIST pre-drafts)

| Scheme | Library | What it does | Status |
|---|---|---|---|
| **Rijndael-256** | `nc_rijndael256` | Block cipher with a 256-bit block | SP 800-197 pre-draft |
| **wGCM** | `nc_wgcm` | AEAD over Rijndael-256 | SP 800-38D Rev. 1 pre-draft. **Provisional** |
| **Accordion** | `nc_accordion` | Tweakable wide-block encryption (for example for storage): HCTR2, CHCTR2, HCTR2 over Rijndael-256 | SP 800-197A pre-draft. HCTR2-Rijndael-256 is **experimental** |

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
| Rijndael-256, wGCM, Accordion | Written for this library (HCTR2 checked against Google's vectors) | MIT |

</details>

<details>
<summary>What is deliberately not included</summary>

- HAWK. Its authors withdrew it on 2026-07-29 after a key-recovery attack, so it was removed
  from this library in all three languages.
- Round-2 signature candidates that did not advance: CROSS, LESS, Mirath, PERK, RYDE.
- The nine AES variants of SNOVA. They differ from the nine included SHAKE variants only in
  how the public matrices are expanded.
- Areas where NIST runs no evaluation rounds yet: format-preserving encryption (SP 800-38G
  revision), fully homomorphic encryption, multi-party and threshold schemes (IR 8214C),
  zero-knowledge proofs, private set intersection.

</details>

## Which cipher for which job

Data needs protection in three states: **in transit** (on the network), **at rest** (on a disk
or in a backup) and **in use** (in memory while it is processed). The tables compare what is
deployed today with the best newer option in this library, and say why to consider it.

Two quantum algorithms drive most of the changes:

- **Shor's algorithm** breaks RSA, Diffie-Hellman and elliptic curves completely, at every key
  size. A large quantum computer would recover the private key from the public key. Larger
  keys do not help; the mathematics has to change.
- **Grover's algorithm** speeds up key search for symmetric ciphers and hashes, but only
  quadratically, and it parallelises badly. The answer is a larger margin, not a new design:
  256-bit keys and hash outputs of at least 256 bits.

A third reason is not about quantum computers at all: several classic modes have
**birthday limits** that come from the 128-bit block of AES, and newer designs remove them.

"Harvest now, decrypt later" decides the urgency. An attacker can record encrypted traffic or
copy encrypted files today and decrypt them once a quantum computer exists. Key exchange and
key wrapping are therefore urgent now. Signatures are less urgent, because a forged signature
needs the quantum computer at the moment of the attack.

### Data in transit

| Job | In use today | Problem | Best newer option here | Why consider it |
|---|---|---|---|---|
| Key exchange (TLS, SSH, IPsec, messaging) | ECDH (X25519, P-256), RSA, DH | **Shor**; recorded traffic can be decrypted later | **ML-KEM-768** (FIPS 203), ML-KEM-1024 for the highest level | Final standard; fast; keys and ciphertexts of about 1.1 KB. Deploy it as a hybrid with X25519 while confidence in lattices grows |
| Key exchange, second line | the same | A break of lattices would hit ML-KEM | **HQC** | Code-based, so it rests on a different problem. Selected by NIST as backup; standard not final yet |
| Server and client authentication, certificates | RSA, ECDSA, Ed25519 | **Shor**; no "harvest now" risk, but certificates live for years | **ML-DSA-65** (FIPS 204), ML-DSA-87 for the highest level | Final standard; fast; signatures of about 3.3 KB against 64 bytes for Ed25519 |
| Authentication on constrained links | ECDSA, Ed25519 | **Shor**; ML-DSA signatures may be too large | MAYO, UOV, SNOVA, SQIsign (candidates) | Signatures of about 100 to 500 bytes at level 1 (UOV 96, SQIsign 200, MAYO 239). Candidates only: evaluate, do not deploy for long-lived trust |
| Bulk encryption of the channel | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | **Grover** weakens 128-bit keys in theory; GCM has nonce and volume limits | Keep **AES-256-GCM** or ChaCha20-Poly1305 (not part of this library). **wGCM** (provisional) | 256-bit keys answer Grover. wGCM uses a 256-bit block, which lifts GCM's random-nonce and message-size limits; wait for the final NIST text |
| Bulk encryption on small devices | AES-CCM, AES-GCM | Cost in code size and energy; side channels of table-based AES | **Ascon-AEAD128** (SP 800-232) | Final standard for constrained devices; easy to implement in constant time. 128-bit key, so not for the highest level |

### Data at rest

| Job | In use today | Problem | Best newer option here | Why consider it |
|---|---|---|---|---|
| Disk and sector encryption | AES-XTS, AES-CBC-ESSIV | Not quantum: XTS works on 16-byte blocks, so an attacker sees which block changed and can tamper block by block; per-key data limits | **HCTR2** over AES-256 (Accordion); **CHCTR2** for very large volumes | Wide-block: the whole sector is one block, so any change scrambles all of it. Same length as the plaintext. 256-bit key against **Grover**; CHCTR2 goes beyond the birthday bound |
| Wrapping file, backup and database keys | RSA-OAEP, ECIES | **Shor**; stored data is the classic "harvest now" target and often must stay secret for decades | **ML-KEM-1024** (or ML-KEM-768) to wrap a 256-bit data key | The data key stays symmetric; only the wrapping changes. Re-wrap old archives, because copies made today stay breakable |
| Encrypting the files themselves | AES-256-GCM, AES-256-CBC with HMAC | **Grover** only; fine with 256-bit keys | Keep **AES-256**; wGCM later | No urgent change. Check that no 128-bit keys or short tags remain |
| Firmware, software and document signatures | RSA, ECDSA | **Shor**; signatures must stay valid for the lifetime of the product | **SLH-DSA** (FIPS 205) or **ML-DSA-87** | SLH-DSA relies only on hash functions, the most conservative assumption; its signatures are large (8 to 50 KB) and signing is slow, which matters little for firmware |
| Integrity, fingerprints, password hashing input | SHA-256, SHA-3 | **Grover** and quantum collision search reduce the margin of short hashes | Keep SHA-2 and SHA-3 with at least 256 bits; **Ascon-Hash256** on small devices | No break; only output length matters |

### Data in use

Data in use is protected mainly by isolation (trusted execution environments, memory
encryption by the processor) and by computing on encrypted data (homomorphic encryption,
multi-party computation). This library contains none of these: NIST runs no evaluation
rounds for them yet. It contributes the pieces around them.

| Job | In use today | Problem | Best newer option here | Why consider it |
|---|---|---|---|---|
| Attestation of an enclave or device | ECDSA, RSA signatures | **Shor**; a forged attestation makes a hostile machine look trusted | **ML-DSA-65** or **ML-DSA-87** | Final standard; drop-in for the signature step of the attestation report |
| Sending secrets into an enclave | ECDH, RSA key transport | **Shor**, with "harvest now" | **ML-KEM-768** or **ML-KEM-1024** | Same role as in transit: agree the session key that carries the data in |
| Keys in memory while they are used | Any cipher, implemented with tables or secret-dependent branches | Not quantum: **timing side channels** leak the key to a neighbour on the same machine | The constant-time implementations of this library, and `nc_memzero()` | The timing behaviour was measured, see [Timing side-channel checks](#timing-side-channel-checks). SQIsign signing is the exception |
| Memory and swap encryption | AES-XTS in the processor | Narrow-block weaknesses as for disks | **HCTR2** (Accordion) as a design option | Wide-block modes are what NIST's accordion effort aims at; not available in current processors |
| Computing on encrypted data | Homomorphic encryption (CKKS, BFV, TFHE), multi-party computation | Slow and specialised; the lattice-based schemes are already believed to resist **Shor** | Not in this library | See "What is deliberately not included" above |

How to read "best option": for anything that must stay secure for years, use the final
standards (ML-KEM, ML-DSA, SLH-DSA, Ascon). The candidates and pre-drafts are listed for
evaluation and planning. This library provides the algorithms only: it has no TLS, no hybrid
key-exchange combiner, no AES-GCM and no key management. Its own limits are in
[`LIMITATIONS.md`](LIMITATIONS.md).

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

The build compiles about 1,600 files, because every parameter set is compiled separately.
The full test run takes about 15 minutes; UOV, QR-UOV and FAEST take most of it.

Tested with:

| Platform | Compiler |
|---|---|
| Windows 11 | MinGW-w64 GCC 13.2 |
| Linux (Photon OS 5) | GCC 12.5, clang 22 |
| Linux (Ubuntu) | GCC 13.4, GCC 15.2 (before the latest changes; since then only the common code) |

MSVC is not supported.

## Using the library

### Add it to your CMake project

As a subdirectory of your project:

```cmake
add_subdirectory(libnewciphers)
target_link_libraries(my_app PRIVATE newciphers::nc_mlkem newciphers::nc_mldsa)   # only what you need
```

Or installed once and found as a package:

```sh
cmake -S . -B build -G Ninja -DCMAKE_INSTALL_PREFIX=/opt/newciphers
cmake --build build && cmake --install build
```

```cmake
find_package(newciphers 0.1 REQUIRED COMPONENTS mlkem mldsa)
target_link_libraries(my_app PRIVATE newciphers::nc_mlkem newciphers::nc_mldsa)
```

`-DNC_BUILD_SHARED=ON` additionally builds one shared library `libnewciphers` (`.dll`, `.so`
or `.dylib`) that contains every scheme, for use from other languages.

Each scheme has exactly one public header, `include/nc_<scheme>.h`. Every exported symbol
starts with `nc_<scheme>_`, so schemes never clash with each other or with your code.

### The rules that hold everywhere

- Every function returns `0` on success and non-zero on failure. No function terminates the
  process or prints anything; a failing random generator, a failed allocation or a malformed
  key is reported as an error.
- Verification functions accept arbitrary bytes. A malformed or wrong-length signature is
  simply "not valid".
- Sizes are compile-time constants: `NC_<SCHEME>_<SET>_PUBLICKEYBYTES`, `_SECRETKEYBYTES`,
  `_CIPHERTEXTBYTES`, and `_BYTES` (shared-secret size for a KEM, maximum signature size for
  a signature scheme).
- Signatures are detached: the signature is returned separately from the message.
- Randomness comes from the operating system through `nc_randombytes()`: `BCryptGenRandom`
  on Windows, `getrandom` on Linux, `arc4random_buf` on macOS and the BSDs.
  `nc_randombytes_set_hook()` replaces it for the whole process, for example with a hardware
  generator; the replacement must be thread-safe.
- The library shares no mutable state between threads, so different threads can use it at the same
  time. Input and output buffers must not overlap unless the header of the scheme says so.
- Some schemes need a large stack or heap: MAYO-5 needs a thread stack of at least 512 KB,
  HQC-5 about 210 KB, and SDitH and FAEST allocate up to 4 MB and 14 MB per signature. The
  page of each scheme gives the numbers.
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

The standards define more than the basic pattern, and the headers expose it:

| Scheme | Additional functions |
|---|---|
| ML-KEM | Key generation and encapsulation from a seed (`_keypair_derand`, `_encaps_derand`), for seed-based key storage |
| ML-DSA | Context strings, deterministic signing, pre-hash signing (HashML-DSA, the caller passes the digest), external mu, `_pk_from_sk` to validate a secret key |
| SLH-DSA | Context strings, deterministic signing, pre-hash signing with 12 hash functions |
| FAEST | `_sign_with_randomness`, `_validate_keypair` for imported keys |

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

`nc_wgcm_ivgen_*` produces nonces safely (counter-based or random). The tag is checked before
anything is decrypted.

Ascon offers `nc_ascon_aead128_encrypt` / `_decrypt`, `nc_ascon_hash256`, `nc_ascon_xof128`
and `nc_ascon_cxof128`. For data that arrives in pieces there are incremental forms:
`nc_ascon_hash256_init` / `_update` / `_final`, and `_init` / `_absorb` / `_squeeze` for the
two XOFs. `nc_ascon_aead128_encrypt_ex` / `_decrypt_ex` add the two options of SP 800-232:
truncated tags and nonce masking with a 32-byte key.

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
| `-DNC_ONLY="a;b"` | empty | Build only the listed schemes, for example `-DNC_ONLY=mlkem` |
| `-DNC_EXCLUDE="a;b"` | empty | Skip the listed schemes |
| `-DNC_BUILD_TESTS=OFF` | `ON` | Do not build the tests |
| `-DNC_BUILD_SHARED=ON` | `OFF` | Also build one shared library with all schemes (GCC and clang) |
| `-DNC_INSTALL=OFF` | `ON` | Do not create install rules (off by default as a subproject) |
| `-DNC_MLKEM_KEYGEN_PCT=ON`, `-DNC_MLDSA_KEYGEN_PCT=ON` | `OFF` | Pairwise consistency test after key generation, as FIPS 140-3 modules need it |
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
| Accordion, CHCTR2 | Three third-party vectors (hctr2-rs) plus vectors from an independent model written for this library |
| Accordion, HCTR2 over Rijndael-256 | Vectors from an independent model written for this library only. No specification exists |
| Rijndael-256 | One published third-party vector plus 576 vectors from an independent reference |
| wGCM | Vectors from an independent model, plus published hash-level vectors for two profiles. **No NIST vectors exist yet** |

Further tests:

- `common` tests the random generator interface and the secure wipe.
- `all_link` links all 16 schemes into one program, uses each of them, and checks that each
  one reports a failing random generator as an error.
- `accordion_caps` checks that over-long inputs are rejected. The limits are a policy taken
  from the data volumes NIST names for its accordion targets, not a technical limit.
- `qruov` tests the default leak-free signing and checks key generation against the official
  vectors; `qruov_spec_kat` reproduces the official QR-UOV signatures with the
  specification-exact build; `qruov_sampler_*` prove that the constant-time sampler gives
  the same output as the specified one.
- Signature schemes are tested with damaged and wrong-length signatures,
  and the schemes with large buffers run once on a small thread stack.
- `NC_FULL_KAT=1` in the environment makes several tests run every official vector instead
  of the first ones.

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
| **Review** | Written justification for every marking. 104 sites were checked by independent reviewers; 8 values added since then carry a written argument and the mechanical checks only | `docs/CT_DECLASSIFICATIONS.md`, `docs/ct_review/` |
| **dudect** | Measures real running times with fixed and random secrets and compares them statistically | `tests/ct/dudect.c` |

Run the Valgrind check on Linux:

```sh
CC=gcc tools/ct/ct_build.sh /tmp/ct       # copies and builds the library in /tmp/ct
CT_JOBS=2 tools/ct/ct_run.sh /tmp/ct      # all 55 targets; prints a summary
```

Set `CC=clang` to test another compiler, and `NC_CT_MODE=strict` or `NC_CT_MODE=audit` for
the other modes. In audit mode, run `/tmp/ct/b/ct_audit all normal`.

Run the timing measurement on any x86-64 machine, using the normal build:

```sh
build/ct_dudect all normal                # levels: quick, normal, thorough, extreme
```

`ct_dudect all` exits with a non-zero code because of two ML-KEM targets whose running time
depends on *public* key data. This is expected and explained in the evidence document.
`ct_audit all` prints two "KEY-DEPENDENT?" lines for SQIsign; they concern hint bytes that
are part of the public key and the signature.

**Result in short:** with GCC 12 and clang 22, Valgrind reports nothing for 54 of the 55
targets. The exception is SQIsign signing (about 14,200 reports with GCC, 9,550 with clang),
which is known not to be constant-time. The last measurement, on 2026-12-19, confirmed that
the QR-UOV and HQC samplers no longer leak how often the secret key made them reject or
draw, and it found two unmarked result branches in FAEST's key-pair validation.

Limits of that measurement: GCC 13 and 15 were measured only before the latest changes.
Valgrind covers one or two parameter sets per scheme, not all of them. The dudect timing
measurement was repeated only for the changed functions and with small sample sizes.
Testing several compilers matters: clang once turned a masked operation in the Accordion
code into a secret-dependent jump, which was found this way and fixed.

## Security notes

- **Most schemes are not standards.** Only ML-KEM, ML-DSA, SLH-DSA and Ascon are final. The
  round-3 candidates can still be changed or broken, as HAWK was (it has been removed).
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
- **Portable code.** No assembly and no mandatory CPU extensions, so the library is slower
  than the optimised upstream versions. The one exception is FAEST, whose upstream code uses
  AES-NI and AVX2 by itself when the CPU has them.
- **Only timing was examined.** Power and electromagnetic side channels, and fault attacks,
  are out of scope. The timing checks are evidence, not a formal proof.
- **If the system random generator fails,** every scheme returns an error from key
  generation, signing or encapsulation. No function terminates the process.
- **SQIsign verification is stricter than the reference code.** It rejects field elements
  that are not in canonical form. A few bits of a valid SQIsign signature can still be
  changed without making it invalid; this follows from the specification, which does not
  claim strong unforgeability.

**Everything that is not verified, not covered or not fixable is listed in one place:
[`LIMITATIONS.md`](LIMITATIONS.md).** It also records which test runs the current state
passed. The timing measurements themselves are in
[`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md).

## Python and Rust ports

All 16 schemes are also available in Python and Rust, with every parameter set and function of
the C library. Both reproduce the same test vectors as the C code, bit for bit.

| Port | Where | Notes |
|---|---|---|
| **Python** | [`src_python/`](src_python/README.md) | Package `newciphers`, Python 3.11+, no third-party packages. Two backends behind one API, see below. |
| **Rust** | [`src_rust/`](src_rust/README.md) | One crate per scheme, no `unsafe`, one external dependency (`getrandom`). Run `cargo test --release` in `src_rust`. |

### Python: two backends

Pure Python cannot hide secret keys from timing attacks, and no change to Python code can fix
that: integer arithmetic takes a time that depends on the value, every intermediate value is
a new object, and objects that held a key cannot be wiped. The package therefore does what
established Python cryptography libraries do. The secret-dependent work runs in the C library.

| Backend | What runs | Use it for |
|---|---|---|
| `native` (default) | The C library, loaded as one shared library through `ctypes` | Real keys |
| `pure` | The pure-Python port | Study, testing, interoperability checks |

```sh
cd src_python
python native/build.py --build-dir /some/build/dir --install    # builds the shared library once
python -c "from newciphers import backend; backend.require_native(); print(backend.info())"
```

- **No silent fall-back.** If the shared library is missing or was built from other headers,
  every operation raises an error. Pure Python runs only when you select it by name
  (`NEWCIPHERS_BACKEND=pure` or `backend.select("pure")`).
- **The binding is generated from the C headers** and checked by the C compiler and by a hash
  at load time, so a wrong prototype or buffer size stops the build or the import.
- **Run the tests** with `NEWCIPHERS_BACKEND=native+reference python -m unittest discover -s tests`
  (about 5 minutes), or with `NEWCIPHERS_BACKEND=pure` for the pure port alone (about 20
  minutes).

What the native backend cannot do:

- Keys, shared secrets and plaintexts come back as immutable Python `bytes`. They cannot be
  wiped and are not locked in memory.
- It is exactly as constant-time as the C library. SQIsign key generation and signing are
  not.
- It was built and tested on Windows with MinGW-w64 GCC 13.2 only. The Linux and macOS
  builds are written but untested, and the Valgrind check has not been run through the
  Python binding.

### Rust

The Rust port keeps the constant-time structure of the C code, but it has **not** been checked
with Valgrind or dudect, and wiping memory is best-effort because the port uses no `unsafe`.
If memory allocation fails, Rust aborts the process, where the C library returns an error.

Both ports read their test vectors from `tests/kat/` and some reference values from the C test
sources, so they need the whole repository.

## Repository layout

```
include/            public headers, one per scheme: nc_<scheme>.h
src/<scheme>/       sources, CMake file, README and upstream licence of each scheme
src/common/         random numbers, secure wipe, audit recorder
tests/              one test program per scheme, plus test_all.c and test_common.c
tests/kat/          known-answer test vectors
tests/ct/           timing-check programs: ct_check, ct_audit, dudect
tools/ct/           scripts that build and run the Valgrind check
src_python/         Python package newciphers: native backend, pure port, tests, porting rules
src_rust/           Rust port: Cargo workspace with one crate per scheme
docs/               timing evidence, list of markings, reviewer reports, conventions
LIMITATIONS.md      verification status and every known limitation
LICENSE             MIT licence of the code written for this library
```

## Licences

Every scheme keeps the licence of the code it is based on. The licence and notice files are
next to the sources, in `src/<scheme>/`, and the table under
[What is inside](#what-is-inside) gives an overview.

The code written for this library is under the **MIT licence**, see [`LICENSE`](LICENSE):
Rijndael-256, wGCM, Accordion, the common code, the wrappers and headers, the tests, the
tools, the documentation, and the Python and Rust ports. The ports of third-party schemes are
translations of that code, so the upstream licence terms apply to them as well.

## Acknowledgements

This library builds on the work of the ML-KEM, ML-DSA and SLH-DSA teams of the
pq-code-package project, and of the Ascon, HQC, FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM, SDitH
and SQIsign teams, and on Google's HCTR2 reference vectors.
