# libnewciphers — integration conventions (every scheme MUST follow these)

Root: the repository root. Reference toolchain: MinGW-w64 gcc 13 + CMake + Ninja on Windows (Git Bash available).

## Your footprint (only touch these)
- `src/<scheme>/`            vendored/ported sources + `CMakeLists.txt` + `README.md` + `LICENSE*` copied from upstream
- `include/nc_<scheme>.h`    the ONLY public header for the scheme
- `tests/test_<scheme>.c`    test program (registered from src/<scheme>/CMakeLists.txt via add_test)
- `tests/kat/<scheme>/`      optional KAT files (keep < 2 MB; trim to first N vectors if needed)
  Exception, external conformance suites: the files of a published conformance suite
  (Project Wycheproof, NIST ACVP) may exceed 2 MB per scheme directory, untrimmed, when the
  tests run every vector of the suite. All of the following are then required: the files are
  in the repository (the tests need no network); the `README.md` of the directory records the
  upstream repository, the commit, and the SHA-256 of every upstream file; if the files are
  converted, the converter is committed, deterministic, copies values without computing any,
  and can check the committed files against the upstream ones; the licence of the data is
  next to the files. The exception covers that suite only, not other files of the directory.
  In use (2026-12-20): `tests/kat/mlkem`, 12 Wycheproof files, 8,198,023 bytes, next to the
  ACVP file of 1,340,166 bytes; `tests/kat/mldsa`, 9 Wycheproof files, 9,648,366 bytes, next to
  the five ACVP files of 3,845,499 bytes; largest single file 2,418,710 bytes. Converter:
  `tools/wycheproof/convert_mlkem_mldsa.py`. Added 2026-12-22 under the same requirements,
  the suite files of each directory below 2 MB: `tests/kat/hpke`, 12 Wycheproof files,
  1,457,245 bytes; `tests/kat/ascon`, 1 Wycheproof file of 87,050 bytes and 4 ACVP files of
  198,994 bytes (next to the ascon-c KAT files of 2,865,286 bytes); `tests/kat/hybrid`, 1 ACVP
  file of 65,688 bytes. Converters: `tools/wycheproof/convert_hpke_ascon.py`,
  `tools/acvp/convert_xwing_ascon.py`. The ACVP Ascon files leave out the hex values of the
  tests whose lengths in bits are not whole bytes, which no test can run (they would add
  6.2 MB); their tcId and lengths are kept, so the tests still account for every test of the
  suite (`tests/kat/ascon/README.md`).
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
  1. the path is selected by run-time CPU detection through the shared module
     `src/common/nc_cpu.h` (rules in [CPU features](#cpu-features-how-an-accelerated-path-asks-for-them)
     below), and a portable constant-time implementation remains as the fallback (no global
     `-maes` / `-mavx2`; the accelerated functions carry `target` attributes, or are assembly
     that no compiler flag reaches), so the binary runs on every CPU;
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
  `NC_MLDSA_NATIVE` (`src/mldsa`: mldsa-native's x86-64 AVX2 and AArch64 Neon assembly) is ON
  by default under the same rule: the library contains a portable and a native build of the
  upstream code, every operation chooses one by `nc_cpu_has()`, `test_mldsa` runs every vector
  on both and compares them, and `ct_check` / `ct_dudect` have `_native` targets. What is
  missing for its AArch64 half (no timing measurement on ARM) is in `src/mldsa/README.md` and
  `LIMITATIONS.md`.
  `NC_FAEST_HWACCEL` (`src/faest`, upstream's code from faest-ref 3.1.0: AES-NI and AVX2 on
  x86-64, ARMv8 AES and NEON on AArch64) is ON by default under this rule too. Its selection is
  at run time and never uses `__builtin_cpu_supports()`; the portable code stays in the library
  and `test_faest` forces every implementation of the build through the same known-answer
  records; `ct_check` has targets for the library's own selection and for forced ones. One
  backend is compiled with `-mavx2 -mpclmul`: the objects of the AVX2 field arithmetic, which
  contain nothing else and are only entered after the CPUID check; no other file gets such a
  flag. What is missing: no timing evidence of any kind on ARM, and with the release compiler
  one AVX2 path that Valgrind 3.20 cannot execute (`src/faest/README.md`, `LIMITATIONS.md`,
  `docs/CT_EVIDENCE.md` section 8). `NC_FAEST_VAES` is OFF by default because of condition 4:
  no `ct_check` target can execute the VAES code under Valgrind 3.20. Upstream's AVX-512 and
  GFNI code is not compiled at all, for the same reason. FAEST asks `nc_cpu.h` like every
  other accelerated path (`src/faest/nc_faest_cpu.c`; see the last rule of the next section).
  `NC_MLKEM_NATIVE` (`src/mlkem`: mlkem-native's x86_64 AVX2 and AArch64 Neon assembly) is ON
  by default under the same rule. Its accelerated code is upstream assembly, not intrinsics: the
  upstream C source is built a second time with the assembly backends (`nc_mlkem_native.c`, no
  ISA flag on any C file), each public function asks `nc_cpu_has()` once and runs the whole
  operation in one of the two builds, `test_mlkem` runs every vector on both and compares them,
  and `ct_check` has the targets `mlkem512_native`, `mlkem768_native` and `mlkem1024_native`.
  What is missing for its AArch64 half (no timing measurement on an ARM processor) is stated in
  `src/mlkem/README.md` and `LIMITATIONS.md`.
  `NC_HASH_HWACCEL` (`src/hash`: the SHA-224 / SHA-256 compression with SHA-NI on x86-64 and
  the ARMv8 SHA-256 instructions on AArch64, intrinsics in functions with `target` attributes,
  `nc_hash_sha256_hw.h`) is ON by default under the same rule: every `nc_hash_update` /
  `nc_hash_final` asks `nc_cpu_has()` once, the portable compression stays the fallback,
  `test_hash` runs every vector on both and compares them, and `ct_check` / `ct_dudect` have
  `_hw` targets. The `_hw` targets of `ct_check` execute the
  AArch64 code only: under Valgrind the program does not see SHA-NI. For the x86-64 code the
  ctest `hash_hw_disasm` (`tools/ct/disasm_audit.py`) takes the place of memcheck: it
  disassembles the compression in the built library and fails on a branch, conditional move or
  address that depends on loaded data; CI and the release build configure with
  `NC_HASH_REQUIRE_DISASM_AUDIT=ON`, so it cannot be skipped there (`src/hash/README.md`,
  `LIMITATIONS.md`, `docs/CT_EVIDENCE.md` section 11). The SHA2 sets of SLH-DSA use the same
  compression through `nc_hash_internal_sha256_hw_compress()` instead of a copy of the
  intrinsics (a marked patch of slhdsa-c's `sha2_256.c`, `src/slhdsa/README.md`); the ctest
  `slhdsa_hw_disasm` fails if `libnc_slhdsa.a` contains any SHA-256 instruction, `test_slhdsa`
  runs every vector on both compressions (`slhdsa`, `slhdsa_cpu_env`) and compares them, and
  `ct_check` / `ct_dudect` have `slhdsa_sha2_128f_hw` / `slhdsa_sha2_128f_sign_hw`
  (`docs/CT_EVIDENCE.md` section 13).
- Build & test in your own dir: `cmake -S . -B build-<scheme> -G Ninja -DNC_ONLY=<scheme> && cmake --build build-<scheme> && ctest --test-dir build-<scheme> --output-on-failure`
  - `NC_ONLY` takes one scheme or a semicolon list (`-DNC_ONLY="mlkem;mldsa"`); an unknown name is a
    configuration error. `NC_EXCLUDE` (semicolon list) skips schemes. A scheme that another one needs
    (wgcm needs rijndael256) is pulled in automatically.
  - Every build with tests also contains the tests of the shared core: `common`
    (`tests/test_common.c`: RNG and wiping primitives) and `cpu`, `cpu_env_list`,
    `cpu_env_invalid` (`tests/test_cpu.c`: CPU feature detection and its masks), so `ctest` in a
    single-scheme build runs at least five tests.
  - The all-in-one link test (`all_link`), `ct_check`, `ct_audit` and `ct_dudect` exist only when
    every scheme is built (the list is `NC_ALL_TEST_NEEDS` in the root `CMakeLists.txt`; it
    includes the libraries `hash`, `kdf`, `aead`, `x25519`, `ecdh`, `hybrid`, `hpke` and `keys`).
- Must compile warning-clean enough to be sane with `-O2` (don't chase every upstream warning).
- Assembly: the root `CMakeLists.txt` enables the language `ASM` for GCC and clang (zig cc
  included) and sets `NC_ASM_ENABLED`; with any other compiler it is `OFF`. A scheme adds `.S`
  files (assembly through the C preprocessor) only `if(NC_ASM_ENABLED)`, behind an option of its
  own, and must still build its portable code without them. The release toolchain
  (`tools/release/zig-toolchain.cmake`) gives the assembler the same driver and target as the C
  compiler. Assembly symbols are global: they need the `nc_<scheme>_` prefix like every other
  external symbol (`src/mlkem` and `src/mldsa` use upstream's namespace macro and mark their
  assembly routines hidden on ELF and Mach-O).

## CPU features: how an accelerated path asks for them
`nc_common` has one module that knows which instruction-set extensions the machine has:
`src/common/nc_cpu.c`, private header `src/common/nc_cpu.h` (not installed). It asks CPUID and
XGETBV on x86-64, `getauxval(AT_HWCAP)` on AArch64 Linux, `sysctlbyname("hw.optional...")` on
AArch64 macOS and `IsProcessorFeaturePresent()` on AArch64 Windows, once per process and
thread-safely, with GCC and clang. The primary documentation for each is cited at the top of
`nc_cpu.c`. Every accelerated path of every scheme follows these rules:

1. **Ask `nc_cpu_has()` and nothing else.** No CPUID, `getauxval`, `sysctl`,
   `IsProcessorFeaturePresent`, `__builtin_cpu_supports`, `__builtin_cpu_init` or compiler macro
   (`__AVX2__`, `__ARM_FEATURE_AES`) decides at run time. (`__builtin_cpu_supports` always
   answers 0 with the release compiler on x86_64 Linux, `tools/release/zig-toolchain.cmake`.)
   CMake: `target_include_directories(nc_<scheme> PRIVATE ${NC_ROOT_DIR}/src/common)`.
2. **Name everything the code needs in one mask**, base features included, for example
   `#define X_NEED (NC_CPU_X86_SSE2 | NC_CPU_X86_AES | NC_CPU_X86_PCLMULQDQ)` or
   `(NC_CPU_ARM_NEON | NC_CPU_ARM_SHA2)`, and call `nc_cpu_has(X_NEED)`. A bit that is set
   means the instructions exist AND the operating system keeps their register state (for AVX and
   AVX2: OSXSAVE and XCR0 were checked), so no further check is needed. A bit that is clear
   means "do not use", whatever the reason; never probe by executing an instruction.
3. **Decide once per operation and do not cache the answer.** `nc_cpu_has()` is two atomic
   loads; call it at the start of each public operation and use the implementation it selects
   for the whole operation. A scheme keeps no copy of the answer in a static variable: the
   test mask must take effect at the next operation.
4. **Both paths are tested, by masking.** The scheme's test runs its known-answer vectors on
   the automatic selection and again with the path's features removed by
   `nc_cpu_internal_set_mask()` (it returns the previous mask: restore it), compares the
   outputs of the two, and prints which path the automatic selection took, so that a CI log
   shows what ran on each platform. The constant-time targets of the path (`ct_check`, dudect)
   select it the same way. The model is `tests/test_aead.c` (`test_cpu_mask`, and the run
   `aead_cpu_env`, which is the whole test with `NC_CPU_DISABLE=aes` in the environment).
5. **A feature the module does not know is added to the module**, never detected inside a
   scheme: a bit in `nc_cpu.h`, its name (the flag name of Linux `/proc/cpuinfo`), detection on
   x86-64 or on all three AArch64 systems with the documentation cited, its row in the
   "needs" table, and the tables of `tests/test_cpu.c`. An AVX-512 bit additionally needs the
   opmask and ZMM state check (XCR0 bits 5 to 7) before it may be reported; there is none today
   on purpose.
6. **What the masks can do.** The environment variable `NC_CPU_DISABLE` (read once per process;
   not in set-user-ID programs; compiled out with `-DNC_CPU_ENV=OFF`) and the test mask can only
   REMOVE features, so they can only select the portable code. The environment variable cannot
   remove `NC_CPU_ARM_DIT`: DIT is a protection, not an acceleration. Syntax and rules for users:
   `README.md`, "CPU features".
7. **Upstream code with its own dispatch** is routed to `nc_cpu_has()` when it comes in; its
   own detection code is not compiled. The model is FAEST: upstream's `cpu.c` (CPUID,
   `getauxval`, ...) is in the tree unmodified and is not built; `src/faest/nc_faest_cpu.c`
   answers upstream's one question, `cpu_supports()`, from `nc_cpu.h`, with the mapping of
   upstream's capability bits written down in that file; and where upstream caches a
   selection (FAEST's field backend, chosen once in a constructor), the cache is removed, so
   that both masks take effect at once. `tests/test_faest.c` masks features in `nc_cpu` and
   checks that FAEST follows and still reproduces its known answers, and `faest_cpu_env` does
   the same with `NC_CPU_DISABLE=all`. No upstream code in the library asks the processor by
   itself any more.

## Symbol hygiene (critical — all 24 scheme directories are linked into one binary)
- Every upstream ships its own Keccak/SHAKE, AES, randombytes, etc. These WILL clash.
- Every non-static symbol in `libnc_<scheme>.a` must start with `nc_<scheme>_` (or `NC_<SCHEME>_`).
  Technique: a private `src/<scheme>/nc_<scheme>_namespace.h` with `#define foo nc_<scheme>_foo` force-included
  via `target_compile_options(... PRIVATE -include ...)`, or upstream's own NAMESPACE macro.
- Verify: `nm -g --defined-only build-<scheme>/src/<scheme>/libnc_<scheme>.a | grep -v ' nc_<scheme>_'` must print
  only archive member headers / nothing.
- The shared library (`NC_BUILD_SHARED`) exports exactly the functions of `include/nc_*.h`, from the
  list `src/common/nc_exports.txt`. A change of a public header is not complete until
  `src_python/native/gen_bindings.py` has rewritten that list (and `_spec.py`); CI fails otherwise
  (`gen_bindings.py --check`, and the export check of the C jobs). A function in `src/` that is not
  declared in a public header is not exported on Windows and Linux.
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

## Test-vector coverage inventory
`docs/VECTOR_COVERAGE.md` says, per algorithm and for each of C, Rust and Python, which vector
files the tests read, which source each file comes from, and which Wycheproof and ACVP suites
exist and are not in the repository. It is generated by the project skill
`vector-coverage-inventory` (`.claude/skills/vector-coverage-inventory/`; procedure in its
`SKILL.md`); never edit it by hand. Check, from the repository root:

    python -I .claude/skills/vector-coverage-inventory/scripts/inventory.py --check --against docs/VECTOR_COVERAGE.md

The check runs in `tools/ci/check-tree.sh` (hygiene job). Run it, and regenerate the document
with `--output docs/VECTOR_COVERAGE.md` in the same commit, whenever a change:
- adds, removes, renames or moves a file under `tests/kat/`, `src_rust/*/tests/data/` or
  `integrations/rustls/tests/data/`;
- adds or renames a test source, or changes which vector files a test opens or how it builds
  their names (C, Rust or Python);
- adds an algorithm or a port (also add its entries to `classification` and to
  `external_suites` or `external_suites_none` in the skill's `reference/config.json`).

Run the whole skill (catalogue refresh with `scripts/catalogue.py --refresh`, then a judgement
of every external suite marked *not judged yet*) before a release and when Wycheproof or the
ACVP-Server publishes new files. A vector file that no test reads fails the check; so does a
file that one language reads and another does not, unless `reference/config.json` records the
reason with the place in the tree that states it.

## README in src/<scheme>/README.md
Upstream URL, exact commit/tag or package version (round 2 or round 3 "tweaked" package), license, which parameter
sets are included, what you changed, KAT status.

## Upstream pins and drift review
Every pin a README records (vendored code, vector sources, the rustls version, the Internet-Drafts
the code follows) is also an entry of `.claude/skills/upstream-drift-review/reference/upstreams.yml`.
When a change imports a new upstream version, adds a vendored directory or refreshes a vector
source, update the README and `upstreams.yml` in the same commit and run, from the repository root,

    python -I .claude/skills/upstream-drift-review/scripts/collect.py check
    python -I .claude/skills/upstream-drift-review/scripts/collect.py verify <name>

The check runs in `tools/ci/check-tree.sh` (hygiene job). Before a pin bump, run the skill on that
upstream from its last reviewed commit (`docs/reviews/upstream-drift/ledger.md`); the review never
changes vendored code itself, it proposes.
