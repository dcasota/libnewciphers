# Limitations and verification status

This page says what has been verified, what has not, and what cannot be fixed. It is the single
place for these facts; the README and the scheme pages give the details and link back here.

Status as of 2026-12-19. The sixteen schemes were last audited at commit `42ab79c` (the
production-readiness audit). Eight libraries (`nc_hash`, `nc_kdf`, `nc_aead`, `nc_x25519`,
`nc_ecdh`, `nc_hybrid`, `nc_hpke`, `nc_keys`) and two TLS integrations were added after that
commit; for them this page describes the source tree of 2026-12-19.

## Contents

- [Verification status](#verification-status)
- [Limits that cannot be fixed in this library](#limits-that-cannot-be-fixed-in-this-library)
- [Timing side channels: what the evidence covers](#timing-side-channels-what-the-evidence-covers)
- [C library](#c-library)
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

| Run | Result |
|---|---|
| C, whole tree in one build with `-DNC_BUILD_SHARED=ON` (Ninja, 1683 build steps), `ctest` | 0 compiler warnings, 37 of 37 tests passed (including `all_link` and, against the shared library alone, `all_link_shared`) |
| Rust, whole workspace, `cargo test --workspace --release` | all 77 test binaries and doc-test groups ok, 0 failed, 0 compiler warnings |
| Rust, `integrations/rustls`, `cargo test --release` | all ok: 40 passed, 6 ignored (the five opt-in OpenSSL interoperability tests and one documentation example that is not compiled, see [TLS integrations](#tls-integrations)) |
| Python native library, built from this tree | 0 build warnings; `gen_bindings.py --check`: up to date, 761 functions, API hash `7cb9da4de3308ae0` |
| Python, `tests.test_native_backend` in the strict mode `native` | 34 tests passed |
| Python through the C library, whole suite, `NEWCIPHERS_BACKEND=native+reference` | 594 tests passed, 8 skipped |
| Python, pure port, whole suite, `NEWCIPHERS_BACKEND=pure` | 594 tests passed, 8 skipped |
| Python native backend: functions of `include/nc_*.h` reached through the Python API | 761 of 761 |
| Valgrind timing check of the 22 targets of the new libraries, Linux, Valgrind 3.20, GCC 12.5 and clang 22.1, `-O2 -g`, normal mode | 0 reports on every target with both compilers, after two fixes (see [Timing side channels](#timing-side-channels-what-the-evidence-covers)) |
| Snyk Code on the whole repository; `cargo audit` on both lock files | 1 note left; clean (see [Static analysis](#static-analysis)) |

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
- **X25519 and ECDH on P-256, P-384 and P-521 are not post-quantum.** They are in the library
  as the classical half of the hybrids.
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
- **The eight new libraries: Valgrind in normal mode only.** Their 22 targets (`hash`,
  `kdf_hmac`, `kdf_hkdf`, `aead_aes_gcm`, `aead_chacha20_poly1305`, `aead_aes_kw`,
  `aead_aes_gcm_hw`, `aead_aes_kw_hw`, `x25519`, `ecdh_p256`, `ecdh_p384`, `ecdh_p521`,
  `hybrid_xwing`, `hybrid_x25519mlkem768`, `hybrid_secp256r1mlkem768`,
  `hybrid_secp384r1mlkem1024`, `hpke_x25519`, `hpke_p256`, `hpke_mlkem_768`, `hpke_xwing`,
  `keys`, `keys_env`) show 0 reports with GCC 12.5 and with clang 22.1 (Valgrind 3.20,
  `-O2 -g`). Not done for them: the strict mode, the marking audit (`ct_audit`), dudect in
  the full harness, any other compiler, and the independent review of their 16 marking
  sites, which carry a written argument in the source only. Two short dudect runs made
  during development (ECDH, hybrid decapsulation) are described in `src/ecdh/README.md` and
  `src/hybrid/README.md`; they are indications, not measurements.
- **Two findings of that run, both fixed.** HPKE with DHKEM(X25519) branched on the verdict
  of the all-zero check. The verdict depends only on the peer's public value being a
  low-order point, so it is now marked public in `src/hpke/nc_hpke.c` with that argument;
  without the marking Valgrind reports `dhkem_encap`. AES-GCM with an IV that is not 96 bits
  long: GCC 12 built the exit of the counter-block loop from the secret-derived counter,
  although the outcome depends only on the public block count; the loop in `aead_gcm_ctr32`
  was restructured, without a marking.
- **Coverage inside the new libraries.** The HPKE targets cover four of the ten KEMs
  (X25519, P-256, ML-KEM-768, X-Wing); the wrapped-key target covers KWP and the suites
  X-Wing, ML-KEM-1024, P-384 and X25519. The import checks of `nc_keys` have no target of
  their own. The hardware backend was measured on x86-64 only; there is no timing
  measurement on any ARM processor.
- **The multiplier is assumed to be constant-time.** GHASH (portable), Poly1305, X25519 and
  ECDH multiply secret values with the processor's multiply instruction. Valgrind does not
  model its latency. The assumption holds for the x86-64 and ARMv8-A processors whose vendors
  list the instruction as data-independent; the library does not set the DOITM or DIT control
  bits itself. It does not hold on some small or old cores (for example with the 32-bit
  field code on a core with an early-terminating multiplier). For GHASH,
  `-DNC_AEAD_GHASH_BITWISE=ON` avoids multiplications; for the others there is no workaround.
- **Optimisation barriers need GCC or clang.** The masks of `nc_aead`, `nc_x25519`,
  `nc_ecdh` and `nc_hybrid` pass through an empty `asm` statement; with another compiler the
  barrier is empty.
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

## Classical primitives, hybrids, HPKE and key management

The limits of the eight libraries added after the audit. Each page `src/<name>/README.md`
has the details and the sources.

**Hashes and key derivation (`nc_hash`, `nc_kdf`)**

- Not implemented: SHA-1, SHA-512/224, cSHAKE, KMAC, TupleHash and ParallelHash
  (SP 800-185), messages that are not whole bytes, the one-step KDF of SP 800-56C, the modes
  of SP 800-108, PBKDF2, an incremental HKDF. No hardware acceleration and no vectorised
  Keccak: the code is the plain word-oriented one and is not tuned for speed.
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
- **Hardware AES, state of the tests.** The backend is chosen at run time from `CPUID` on x86-64 and from the
  operating system on AArch64. The x86-64 backend passed every vector on real hardware. The
  AArch64 backend was compiled with clang only and tested only under emulation
  (qemu-aarch64), never on real ARM hardware; its macOS and Windows detection paths were
  compiled but never executed. The automatic fall-back on a processor without the
  instructions was not tested (no such machine was available); the forced portable path is
  tested on both architectures. No hardware backend exists for 32-bit targets, for compilers
  other than GCC and clang, or for ChaCha20-Poly1305.
- The hardware backend is simple, not tuned (about half a GB/s on the loaded test machine).
- Not tested: a message at the exact upper length limits (64 GiB and more); only the
  rejection of the limit plus one is tested, on 64-bit hosts.

**X25519 and ECDH (`nc_x25519`, `nc_ecdh`)**

- The shared secret is not uniformly distributed key material; it must go through a KDF.
- `nc_x25519_shared_secret_raw` and `nc_x25519_scalarmult` do not check for the all-zero
  result, so a peer can force the secret with a low-order point. Use
  `nc_x25519_shared_secret` unless a specification defines the bare function.
- Not implemented: Ed25519, ECDSA and any other signature, X448, compressed points, other
  curves, a key-derivation step, fixed-base precomputation, scalar blinding. Ed25519
  (RFC 8032) is planned as the next addition, in all three languages.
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

- The post-quantum part is provisional, see above. DHKEM(X448, HKDF-SHA512) is not
  implemented. ML-KEM and the hybrid KEMs have no Auth modes.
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
  password-based key derivation, identifiers for the hybrid KEMs, Ed25519, X448. Of RFC 8410
  only the X25519 encodings are implemented; Ed25519 itself is not implemented.
- **The core decoder checks the encoding only.** Whether seed, expanded key and public key
  belong together is checked by the optional import functions (`nc_keys_mlkem_import`,
  `nc_keys_mldsa_import`, `nc_keys_slhdsa_import`). Nothing checks an X25519 key, or the
  modulus check of an ML-KEM public key from a SubjectPublicKeyInfo.
- **The raw container is not encrypted and not authenticated.** It is a labelled byte string.
- **The wrapped-key container:** no other implementation reads it, and its vectors are
  self-generated (the three languages agree; that is not outside proof). Wrapping with
  AES-256-KWP is deterministic, so wrapping the same key with the same header under the
  same key-encryption key twice gives the same container. An HPKE Base-mode container
  proves nothing about who made it. The header is authenticated but not confidential. The
  library enforces no suite policy: a recipient that wants to refuse a weaker suite compares
  the parsed suite itself.
- **Not a key server.** The layer keeps no state, stores nothing, enforces no usage policy
  and writes no audit log. It has no access to an HSM, a TPM, an operating-system key store
  or a cloud key service; an HPKE recipient key must be in process memory. Re-wrapping does
  not make the old container unreadable; rotation is complete only when the old key is
  destroyed.
- The key hierarchy is HKDF: not a password hash, and not forward secure. Whoever holds the
  master key derives every subkey of every epoch.
- Plain AES-256-KWP was checked against the NIST vectors, not against another program.
- `tools/keys/nc_keytool.py` is a convenience for tests, migrations and inspection: keys
  pass through process memory and files, and with the pure backend nothing is constant-time.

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
  `newciphers_native` for linux-x86_64 and ran both native test suites there, on the
  snapshot with the sixteen original schemes, and cross-built it for the other five
  platforms (see [Release binaries](#release-binaries)); the windows-arm64 and the two macOS
  libraries were never executed.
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

- **Not checked with Valgrind or dudect.** The port keeps the constant-time structure of the
  C code, but the compiler's output was never measured.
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
- **Clippy style lints remain** in some crates. The compiler itself reports no warnings.
- **Rust SNOVA is not a line-by-line port:** it computes the same algebra without lookup
  tables. It is checked against all 100 official vectors of each of the nine sets.

## TLS integrations

Both integrations are glue between a TLS stack and this library. The stack does the protocol
and the certificate validation. Details and the exact versions tested:
`integrations/openssl-provider/README.md` and `integrations/rustls/README.md`.

**OpenSSL provider (`ncprovider`)**

- **Tested against OpenSSL 3.0.22, 3.2.6, 3.4.8 and 3.5.9 on Linux x86_64** (GCC 12.5 and
  clang 22), as recorded in its page. Not tested: OpenSSL 3.1, 3.3, 3.6 and later, macOS,
  MSVC, a build against an installed libnewciphers, other TLS implementations on the other
  side, other post-quantum providers loaded at the same time, client certificates with
  ML-DSA, certificate chains longer than a self-signed certificate, DTLS, QUIC, the FIPS
  provider next to this one. On Windows there was one cross-check with borrowed headers,
  which is not a supported build recipe.
- **The module must be loaded by the libcrypto it was built for** (same major.minor
  version). It was not loaded into the Windows build of Python, which ships its own
  libcrypto.
- **OpenSSL 3.0 and 3.1 have no provider signature algorithms in TLS.** ML-DSA certificates
  work there for X.509 and EVP, not in a handshake. The hybrid groups work from 3.0 on.
- **With OpenSSL 3.5 and later and `overlap = on`, a fetch without a property query is not
  defined by OpenSSL.** Always give `?provider=ncprovider`.
- **Wrong alert for an invalid server key share.** RFC 10024 wants `illegal_parameter`;
  libssl sends `internal_error` for every failed decapsulation, and a provider cannot choose
  the alert. The handshake is aborted in any case.
- **Randomness does not come from OpenSSL's DRBG** but from `nc_randombytes()`. A `RAND`
  method or provider configured in OpenSSL has no effect on this provider.
- **The provider does not encrypt key files,** and refuses a request to do so. An SLH-DSA
  private key is taken as it is; its root is not recomputed. Signing with update/final
  buffers the message in memory (limit 1 GiB).
- Not exposed: the round-3 signature candidates, the pre-hash variants, X-Wing and HQC as
  TLS groups, SLH-DSA as a TLS signature algorithm. HQC keys exist only as raw bytes.
- **The provider itself was not put through the Valgrind harness.** That it has no branch on
  secret values is by inspection. It is not a FIPS 140 module.

**rustls provider (`nc_rustls`)**

- **Pinned to rustls 0.23.49 exactly.** The provider traits change between rustls versions;
  another version means reading them again and re-running the tests.
- **TLS 1.3 only.** No TLS 1.2, no QUIC, no session-ticket encrypter, no HPKE provider for
  ECH, no pure ML-KEM groups, no SLH-DSA in the handshake.
- **No RSA, ECDSA or Ed25519** (none of them is implemented in this library). The provider alone authenticates only with ML-DSA and
  SLH-DSA certificates and cannot talk to a server with a classical certificate; for that it
  is combined with another provider.
- **ML-DSA in the TLS 1.3 handshake follows an Internet-Draft** (draft-ietf-tls-mldsa-06) and
  is provisional.
- **Constant time not measured,** as for the whole Rust port, and wiping is best-effort.
  Record protection runs on the portable AES of the Rust port, without hardware AES (about
  30 to 38 MB/s for AES-256-GCM on the test machine).
- **Needs Rust 1.85 or newer:** it does not build with 1.83 (a dependency needs edition
  2024) and builds with 1.85, which its `Cargo.toml` declares. Versions between were not
  tried.
- **Tested on one platform:** x86_64-pc-windows-gnu with Rust 1.97, against rustls with ring
  and against OpenSSL 3.5.8. Not tested: early data, stateless tickets, ECH, certificate
  revocation, memory exhaustion, the combination with aws-lc-rs.
- The five OpenSSL interoperability tests are opt-in and are not part of the 40 tests of the
  default run; they passed with OpenSSL 3.5.8 on 2026-12-19 as recorded in the page of the
  integration.
- It is not a member of the `src_rust` workspace and has its own lock file with 41 packages,
  among them `zeroize`, which comes in through rustls. It is not a FIPS 140 module.

## Release binaries

**These measurements are from the morning snapshot of 2026-12-19 with the sixteen original
schemes. The re-build and the complete re-verification with all libraries is in progress; it
was not finished when this was written.**

- **The release compiler is not the compiler of the timing evidence.** The downloadable
  binaries of all six platforms are built with zig 0.17.1 (clang 22.1.8, optimisation level
  `-O2`). The constant-time evidence in [`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md) was
  gathered with GCC 12.5 and clang 22.1 on Linux and with MinGW GCC 13.2 on Windows, not
  with this compiler. A compiler can turn constant-time source code into machine code that
  is not constant-time.
- **Valgrind on a zig-built library.** On 2026-12-19 the Valgrind check was repeated on a
  zig-built x86_64 Linux library (all 55 targets of that day, normal mode): no finding on 54
  targets, and 9,491 contexts for SQIsign, the known residual leak. This was an instrumented
  `-O2 -g` build, not the shipped files.
- **dudect on the zig-built Windows binary: Ascon is unexplained.** dudect on the zig-built
  Windows x86_64 binary (level `normal`, on a busy machine) showed no evidence for 24 of 27
  targets and the documented public-data effect for two ML-KEM targets. For Ascon-AEAD128
  encryption it gave results between "no evidence" and "strong evidence" in repeated runs
  (|t| from 1.6 to 12.5 over nine runs of 100,000 samples; 6.05 at 1,000,000), while the
  MinGW GCC binary (0.43 to 2.46) and the zig-built Linux binary (1.04 to 1.99) showed
  nothing. This is unexplained and under investigation. Until it is settled, the Windows
  release binary has weaker timing evidence for Ascon than a build with MinGW GCC.
- **No timing measurement on arm64 or on macOS.** There is no timing measurement of any kind
  for the arm64 binaries (Linux, Windows, macOS) and none for the macOS x86_64 binary.
- **Three platforms were never executed.** The windows-arm64, macos-x86_64 and macos-arm64
  binaries were cross-built and had never been executed. The build record next to each
  download says which tests ran on it.
- **FAEST without hardware AES.** FAEST has no hardware AES on arm64 Linux and arm64 macOS
  and uses a bit-level portable AES there: its test needs hours instead of about a minute,
  and one signature takes tens of seconds to minutes.
- **The release workflow** (`.github/workflows/release.yml`) has never run. The procedure and
  what was tried by hand are in [`docs/RELEASING.md`](docs/RELEASING.md).

## Static analysis

- **Snyk Code** (`snyk code test`) on the whole repository leaves one finding, a note:
  `cpp/NonPqcEncryption/test` at `integrations/openssl-provider/tests/test_tls.c`. The test
  of the hybrid key-exchange groups creates a P-256 key for the server certificate. It is
  kept: that part of the test must run on OpenSSL 3.0 and 3.1, which cannot use ML-DSA
  certificates in TLS, and it tests the combination that is deployed today (post-quantum
  key exchange with a classical certificate). ML-DSA certificates are tested in a separate
  part of the same test.
- **`cargo audit`** on both lock files (`src_rust/Cargo.lock`,
  `integrations/rustls/Cargo.lock`): clean.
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
- **`nc_aead`:** no message at the exact upper length limits; no run on real ARM hardware; no
  run on a processor without the AES instructions with the hardware backend enabled.
- **Valgrind on the tree with the new libraries:** only the 22 new targets were run. The 55
  targets of the sixteen schemes were not run again, and neither the strict mode nor the
  marking audit nor dudect was run on the new targets.

## Open decisions

- **Rust wiping:** add the `zeroize` crate or keep the single-dependency rule.
- **Independent review of the 16 new marking sites** (`docs/CT_DECLASSIFICATIONS.md`): not
  done yet.
- **BearSSL notice for `nc_aead`:** no BearSSL file was copied, but the S-box program and the
  multiplication formula coincide with BearSSL's; adding its MIT notice as
  `src/aead/LICENSE-bearssl` would be the conservative choice (`src/aead/README.md`).
- **Repository visibility:** private at the moment.
