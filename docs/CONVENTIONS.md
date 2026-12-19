# libnewciphers — integration conventions (every scheme MUST follow these)

Root: the repository root. Reference toolchain: MinGW-w64 gcc 13 + CMake + Ninja on Windows (Git Bash available).

## Your footprint (only touch these)
- `src/<scheme>/`            vendored/ported sources + `CMakeLists.txt` + `README.md` + `LICENSE*` copied from upstream
- `include/nc_<scheme>.h`    the ONLY public header for the scheme
- `tests/test_<scheme>.c`    test program (registered from src/<scheme>/CMakeLists.txt via add_test)
- `tests/kat/<scheme>/`      optional KAT files (keep < 2 MB; trim to first N vectors if needed)
Do NOT edit the root CMakeLists.txt, include/nc_common.h, src/common/*, or other schemes' dirs.

## Build target
- `src/<scheme>/CMakeLists.txt` defines `add_library(nc_<scheme> STATIC ...)`, links `nc_common`,
  exposes `${NC_ROOT_DIR}/include` publicly, keeps upstream headers PRIVATE.
  `NC_ROOT_DIR` is set by the root `CMakeLists.txt` and always names the libnewciphers root, also
  when the library is used through `add_subdirectory()` / FetchContent. `CMAKE_SOURCE_DIR` is the
  root of the *consuming* project in that case; scheme directories that still write
  `${CMAKE_SOURCE_DIR}/include` or `${CMAKE_SOURCE_DIR}/tests/...` only keep working because the
  root redefines that name for its own directory scope. Use `NC_ROOT_DIR` in new or edited files.
- Portable C (C11, no mandatory AVX2/asm): every function must work on a CPU without any
  extension. An accelerated path (SIMD, AES or carry-less multiplication instructions) sits
  behind a CMake option, and that option may be ON by default only if all of the following hold:
  1. the path is selected by run-time CPU detection, and a portable constant-time implementation
     remains as the fallback (no global `-maes` / `-mavx2`; the accelerated functions carry
     `target` attributes), so the binary runs on every CPU;
  2. its output is bit-identical to that of the portable code;
  3. it is itself constant time: no secret-dependent branches and no secret-dependent table
     lookups;
  4. it is covered by the same known-answer tests as the portable code, and by constant-time
     targets of its own in `tests/ct/ct_check.c`.
  An option whose path does not meet all four stays OFF by default.
  `NC_AEAD_HWACCEL` (`src/aead`: AES-NI with PCLMULQDQ on x86-64, ARMv8 Cryptography Extensions
  on AArch64) is ON by default under this rule: the backend is chosen at run time, the bitsliced
  AES and the portable GHASH stay the fallback and are tested by themselves, `test_aead` runs the
  same vectors on both, and the constant-time targets `aead_aes_gcm_hw` and `aead_aes_kw_hw` run
  the hardware backend. What is still missing for the AArch64 half of it (tested only under
  emulation, no timing measurement on ARM) is stated in `src/aead/README.md` and `LIMITATIONS.md`.
  The AES-NI / AVX2 code of FAEST is not such an option: it is upstream code that upstream's
  `compat.h` enables and selects at run time by itself (`src/faest/README.md`).
- Build & test in your own dir: `cmake -S . -B build-<scheme> -G Ninja -DNC_ONLY=<scheme> && cmake --build build-<scheme> && ctest --test-dir build-<scheme> --output-on-failure`
  - `NC_ONLY` takes one scheme or a semicolon list (`-DNC_ONLY="mlkem;mldsa"`); an unknown name is a
    configuration error. `NC_EXCLUDE` (semicolon list) skips schemes. A scheme that another one needs
    (wgcm needs rijndael256) is pulled in automatically.
  - Every build with tests also contains the test `common` (`tests/test_common.c`: RNG and wiping
    primitives of the shared core), so `ctest` in a single-scheme build runs at least two tests.
  - The all-in-one link test (`all_link`), `ct_check`, `ct_audit` and `ct_dudect` exist only when
    every scheme is built (the list is `NC_ALL_TEST_NEEDS` in the root `CMakeLists.txt`; it
    includes the libraries `hash`, `kdf`, `aead`, `x25519`, `ed25519`, `ecdh`, `hybrid`, `hpke` and `keys`).
- Must compile warning-clean enough to be sane with `-O2` (don't chase every upstream warning).

## Symbol hygiene (critical — all 25 scheme directories are linked into one binary)
- Every upstream ships its own Keccak/SHAKE, AES, randombytes, etc. These WILL clash.
- Every non-static symbol in `libnc_<scheme>.a` must start with `nc_<scheme>_` (or `NC_<SCHEME>_`).
  Technique: a private `src/<scheme>/nc_<scheme>_namespace.h` with `#define foo nc_<scheme>_foo` force-included
  via `target_compile_options(... PRIVATE -include ...)`, or upstream's own NAMESPACE macro.
- Verify: `nm -g --defined-only build-<scheme>/src/<scheme>/libnc_<scheme>.a | grep -v ' nc_<scheme>_'` must print
  only archive member headers / nothing.
- Replace upstream randombytes with a call to `nc_randombytes()` from `nc_common.h`.
  `nc_randombytes()` can fail (it returns `NC_ERR`): check the return value and pass the failure
  on to the caller of the scheme function; never use the buffer after a failure.
- `nc_randombytes_set_hook()` is a supported part of the public API, not a test-only device: an
  application may install a hardware RNG or an approved DRBG with it (see `include/nc_common.h`
  for the thread-safety rules). The known-answer tests use the same hook for the deterministic
  NIST DRBG. Scheme code must therefore not assume which RNG is behind `nc_randombytes()`.
- Wipe keys, seeds and secret intermediate state with `nc_memzero()` (never plain `memset`).
- "This value is public" markings for the constant-time checks go through `NC_CT_DECLASSIFY`
  (`include/nc_ct.h`), each with a comment that says why the value is public, and each listed in
  `docs/CT_DECLASSIFICATIONS.md`. The audit log behind the audit mode (`src/common/nc_ct_audit.c`)
  is compiled into `nc_common` only in an `NC_CT_TESTING` build.

## Public API (in include/nc_<scheme>.h; include nc_common.h)
Signatures (one set of functions per parameter set, suffix = param-set name, lower_snake):
  #define NC_<SCHEME>_<PS>_PUBLICKEYBYTES / _SECRETKEYBYTES / _BYTES (max signature size)
  int nc_<scheme>_<ps>_keypair(uint8_t *pk, uint8_t *sk);
  int nc_<scheme>_<ps>_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);   /* detached */
  int nc_<scheme>_<ps>_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
KEM:
  ..._PUBLICKEYBYTES/_SECRETKEYBYTES/_CIPHERTEXTBYTES/_BYTES(shared secret)
  int nc_<scheme>_<ps>_keypair(pk, sk); int nc_<scheme>_<ps>_encaps(ct, ss, pk); int nc_<scheme>_<ps>_decaps(ss, ct, sk);
AEAD/hash (Ascon): follow SP 800-232 naming (nc_ascon_aead128_encrypt/decrypt, nc_ascon_hash256, nc_ascon_xof128, nc_ascon_cxof128).
All return 0 on success, non-zero on failure. Signature of verify failure must return non-zero.

## Parameter sets
Required: every NIST security level-1 parameter set the upstream defines as primary (pick the "recommended" L1 one;
if a scheme has small/fast variants at L1, include both). Levels 3/5 are welcome if they come for free from the same
code via compile-time params (build each param set as a separate set of objects with distinct prefixes).

## Tests (tests/test_<scheme>.c)
1. Round-trip: keygen/sign/verify (or encaps/decaps, encrypt/decrypt) x N, plus tampered message/signature must fail.
2. KAT: reproduce upstream's official KAT (PQCsignKAT_*.rsp / PQCkemKAT_*.rsp / Ascon LWC_*_KAT) for at least the first
   few vectors. Use the NIST AES-256 CTR_DRBG (rng.c from the submission package, namespaced; the DRBG itself is
   test code and is linked into the test program only) installed via nc_randombytes_set_hook(). Compare against a
   SHA-256/SHAKE digest of the .rsp or embedded expected values.
3. Register with add_test(NAME <scheme> COMMAND test_<scheme>).

## README in src/<scheme>/README.md
Upstream URL, exact commit/tag or package version (round 2 or round 3 "tweaked" package), license, which parameter
sets are included, what you changed, KAT status.
