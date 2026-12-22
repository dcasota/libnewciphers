# ML-KEM (FIPS 203) in libnewciphers

Module-Lattice-Based Key-Encapsulation Mechanism, FIPS 203 (final, August 2024).

## Upstream
- mlkem-native, pq-code-package (Linux Foundation PQCA): https://github.com/pq-code-package/mlkem-native
- Tag `v2.1.0` (latest release at import, published 2026-11-26), commit
  `4d69d6b0358e678e3a694ea1bb8404a41770f68e` ("Add release notes for v2.1.0").
- License: Apache-2.0 OR ISC OR MIT (your choice) for everything under `mlkem/`; `LICENSE`
  copied from upstream. Every imported file carries `SPDX-License-Identifier: Apache-2.0 OR ISC
  OR MIT` (the two `README.md` of the backends: CC-BY-4.0); some AArch64 files name additional
  copyright holders (Arm Limited, Hanno Becker, Matthias Kannwischer, Amin Abdulrahman) under
  the same licence expression.
- Implementation: FIPS 203 final. The portable C code and, since 2026-12-20, upstream's x86_64
  (AVX2) and AArch64 (Neon) assembly backends for the arithmetic and for Keccak, from the SAME
  release (section "Native backends"). Not imported: the RISC-V, PPC64LE and Armv8.1-M
  backends.
- Release check: v2.1.0 was still the latest tag of the repository on 2026-12-20
  (`git ls-remote --tags`: v1.0.0 ... v2.0.0, v2.1.0), so the backends come from the release
  the portable code was taken from, and no version change was needed: the ACVP vectors and
  every other test are unchanged. On 2026-12-22 v2.1.0 was still the latest release
  (`gh api repos/pq-code-package/mlkem-native/releases/latest`).
- To re-check at the next import (from the review of OpenSSL's commits of 2024-12-20 to
  2026-12-18, item K1): OpenSSL's own ML-KEM was changed to wipe more of its secret
  intermediate values (commits `9a79d4088f`, `5d44f67aaf`, `c9248e19dd`, `3d2b2f01f0`,
  `febac4fbf3`, `6a95dcf9aa`, `e0b716092d`): the seed values `d` and `z`, the temporary
  sampling buffers, the key of the implicit rejection on a failed decapsulation, and the seed
  of a key generation. The review found nothing to change here because mlkem-native wipes its
  own intermediate values (`mlk_zeroize`). A new release has to be checked for the same before
  it is imported.

## Parameter sets (API in `include/nc_mlkem.h`)
| set | NIST cat. | pk (ek) | sk (dk) | ct | ss | functions |
|---|---|---|---|---|---|---|
| ML-KEM-512 | 1 | 800 | 1632 | 768 | 32 | `nc_mlkem_512_*` |
| ML-KEM-768 | 3 | 1184 | 2400 | 1088 | 32 | `nc_mlkem_768_*` |
| ML-KEM-1024 | 5 | 1568 | 3168 | 1568 | 32 | `nc_mlkem_1024_*` |

Per set: `keypair`, `encaps`, `decaps` (library convention), `keypair_derand(pk, sk, d||z)`
(ML-KEM.KeyGen_internal: the key pair determined by the 64-byte seed — the supported way to store
only the seed (d, z) as private key and re-expand it; the seed must come from an approved RBG),
`encaps_derand(ct, ss, pk, m)` (ML-KEM.Encaps_internal, for known-answer tests or a caller-supplied
RBG; m must be fresh and secret for every call), `check_pk`, `check_sk`.
Return 0 on success, otherwise a negative `NC_MLKEM_ERR_*` code (= upstream `MLK_ERR_*`):
- RNG failure from `nc_randombytes()` -> `NC_MLKEM_ERR_RNG_FAIL` (-3) from keypair/encaps.
- FIPS 203 §7.2 encapsulation-key modulus check (ByteEncode12(ByteDecode12(ek)) == ek) is run by
  upstream inside every `encaps`/`encaps_derand` -> `NC_MLKEM_ERR_INVALID_PK` (-4).
- FIPS 203 §7.3 decapsulation-key hash check (H(ek) stored in dk matches) is run by upstream
  inside every `decaps` -> `NC_MLKEM_ERR_INVALID_SK` (-5).
- `decaps` uses implicit rejection: a modified ciphertext returns 0 and K' = J(z || c).
- The §7.1/7.3 length ("type") checks are implied by the fixed-size C API.
- Pairwise consistency test (PCT): **off by default**. FIPS 203 itself does not require one; it
  is a FIPS 140-3 IG 10.3.A requirement on validated modules, it more than doubles the cost of
  key generation, and the Python and Rust ports do not have it. A deployment that wants the
  self-check configures with `-DNC_MLKEM_KEYGEN_PCT=ON`: upstream's `MLK_CONFIG_KEYGEN_PCT` then
  runs encaps + decaps with every fresh key in `keypair` / `keypair_derand` and returns
  `NC_MLKEM_ERR_PCT_FAIL` (-6, keys zeroized) on a mismatch. The test suite passes in both
  configurations.

## Layout / changes
- `upstream/mlkem/` = upstream `mlkem/mlkem_native.{c,h}` + `mlkem/src/` (portable code, imported
  first) + the native backends and `mlkem/mlkem_native_asm.S` (imported 2026-12-20, file list in
  "Native backends"). The portable files are stored with CRLF line ends (as they were first
  committed; they differ from upstream's blobs in the line ends only); the native files are
  stored byte for byte as in the tag (LF), and their git blob ids equal those of the tag.
- `nc_mlkem.c`: the portable build and the public API. Monolithic multi-level build (upstream's
  documented pattern): includes `mlkem_native.c` three times (512 with shared code, 768/1024
  without), then defines the `nc_mlkem_<ps>_*` functions, which choose between the portable and
  the native build per operation, and static-asserts sizes / error codes against upstream.
- `nc_mlkem_native.c`, `nc_mlkem_native_asm.S`, `nc_mlkem_fips202_backend.h`,
  `nc_mlkem_internal.h`: the native build, see "Native backends".
- `nc_mlkem_config.h` (selected with `-DMLK_CONFIG_FILE`) replaces upstream's config:
  `MLK_CONFIG_MULTILEVEL_BUILD`, `MLK_CONFIG_NAMESPACE_PREFIX=nc_mlkem_mlk` (-> `nc_mlkem_mlk512_*`
  etc.), `MLK_CONFIG_INTERNAL_API_QUALIFIER=static` and `MLK_CONFIG_EXTERNAL_API_QUALIFIER=static`
  (every upstream C function is static; `nm -g --defined-only libnc_mlkem.a | grep -v ' nc_mlkem_'`
  -> nothing),
  `MLK_CONFIG_CUSTOM_RANDOMBYTES` -> `nc_randombytes()` (failure propagated),
  `MLK_CONFIG_CUSTOM_ZEROIZE` -> `nc_memzero()`. Keygen PCT (FIPS 140-3 IG): CMake option
  `NC_MLKEM_KEYGEN_PCT`, default OFF (see above).
- Only upstream source change: `upstream/mlkem/src/common.h`, `MLK_CT_TESTING_SECRET/DECLASSIFY`
  are routed through `NC_CT_SECRET/NC_CT_DECLASSIFY` (include/nc_ct.h) instead of calling
  Valgrind directly, so the library-wide normal/strict/audit modes apply. Enabled when
  `NC_CT_TESTING` is defined.
- `ct_check`, `ct_audit`, `ct_dudect` and `test_all` link `nc_mlkem` through the root list
  `NC_ALL_TEST_NEEDS`.

## Native backends (x86_64 AVX2, AArch64 Neon)

Upstream's assembly backends, from the same release as the portable code, built as a second copy
of the library code and chosen per operation at run time. CMake option `NC_MLKEM_NATIVE`, ON by
default under the rule of `docs/CONVENTIONS.md` for accelerated paths; `-DNC_MLKEM_NATIVE=OFF`
leaves the native build out, `NC_CPU_DISABLE=avx2,asimd` switches it off at run time.

### What was imported
From mlkem-native `v2.1.0`, commit `4d69d6b0358e678e3a694ea1bb8404a41770f68e` (the same tag and
commit as the portable code), fetched with `git clone --branch v2.1.0` into an empty directory,
HEAD checked against the commit id, and every file compared after the import: the 84 files are
stored byte for byte as in the tag (LF line ends; the git blob id of each equals the blob id in
the tag's tree). Unchanged; nothing was patched.

| Upstream path (under `mlkem/`) | Files | Used here |
|---|---|---|
| `mlkem_native_asm.S` | 1 | the single assembly unit, included by `nc_mlkem_native_asm.S` |
| `src/native/api.h`, `src/native/meta.h` | 2 | arithmetic backend interface and default selection |
| `src/native/x86_64/` (`meta.h`, `README.md`, `src/*`) | 28 | all: 20 AVX2 kernels (`*_avx2_asm.S`), `consts.c`, `compress_consts.c`, `rej_uniform_table.c`, headers |
| `src/native/aarch64/` (`meta.h`, `README.md`, `src/*`) | 29 | all: 19 Neon kernels (`*_aarch64_asm.S`), 7 constant tables (`*.c`), header |
| `src/fips202/native/api.h`, `src/fips202/native/auto.h` | 2 | interface; `auto.h` is NOT used (see below) |
| `src/fips202/native/x86_64/` | 9 | `keccak_f1600_x4_avx2.h`, `src/keccak_f1600_x4_avx2_asm.S`, `src/keccakf1600_constants.c`, `src/fips202_native_x86_64.h`. Imported but empty in this build: the AVX-512 Keccak files (`keccak_f1600_x1_avx512*`, `keccak_f1600_x4_avx512*`), `auto.h` |
| `src/fips202/native/aarch64/` | 13 | `x1_scalar.h`, `x4_v8a_scalar.h`, `src/keccak_f1600_x1_scalar_aarch64_asm.S`, `src/keccak_f1600_x4_v8a_scalar_hybrid_aarch64_asm.S`, `src/keccakf1600_round_constants.c`, `src/fips202_native_aarch64.h`. Imported but empty in this build: the Armv8.4-A SHA3 variants (`x1_v84a`, `x2_v84a`, `x4_v8a_v84a_scalar`), `auto.h` |

The unused files are imported because upstream's assembly unit includes every kernel file of the
architecture; each is guarded by upstream and assembles to nothing unless its backend header
requests it. Not imported: `src/native/riscv64`, `src/native/ppc64le`,
`src/fips202/native/armv81m` (never reached on the six release platforms).

Licence: the same as the portable code (`LICENSE`, Apache-2.0 OR ISC OR MIT); see "Upstream".

### Formal verification: what upstream states, for exactly these files
Quoted from the upstream documents at the tag; nothing of it was re-run here.

- `README.md`, section "Formal Verification": "All AArch64 and x86_64 assembly is proved
  functionally correct, memory-safe, and to have secret-independent timing (constant-time), at
  the object-code level", with HOL Light and the s2n-bignum infrastructure
  (`proofs/hol_light`). That covers all 21 kernels per architecture used here: each has a proof
  file `proofs/hol_light/<arch>/proofs/<kernel>.ml` and an entry in
  `proofs/hol_light/bind.yml`.
- `SOUNDNESS.md`, A2: the rejection-sampling kernels (`rej_uniform_avx2_asm`,
  `rej_uniform_aarch64_asm`) are "safely variable-time as they operate on public data only",
  so they have correctness and safety specifications only, no constant-time one.
- `README.md`: "All C code in mlkem/src/* and mlkem/src/fips202/*, except for the backends for
  platforms other than AArch64 and x86_64 and the debug code, is proved memory-safe ... and
  type-safe" with CBMC. That includes the C parts of the two imported backends (the wrappers in
  `meta.h` and the headers, the constant tables). `SOUNDNESS.md` A2: CBMC does NOT prove
  functional correctness or constant time of C code.
- Residual risks that `SOUNDNESS.md` itself names and that apply here: the CBMC contracts of the
  assembly functions and the HOL Light specifications are kept in sync by hand (A4); the ISA
  models are validated by s2n-bignum's co-simulation, not by mlkem-native (B1); the proofs are
  about object code, and every build reassembles the `.S` files (B2, "Reassembly risk"); the
  model is sequential and non-speculative (B3); the constant-time notion covers timing, not
  power or speculation (A3).
- Not covered by any upstream proof: this library's own glue (`nc_mlkem_native.c`,
  `nc_mlkem_config.h` with its constant capability function, `nc_mlkem_fips202_backend.h`, the
  dispatcher in `nc_mlkem.c`). The CBMC proofs are made for upstream's configurations, not for
  this one (static API qualifiers, custom RNG and zeroization, multi-level monobuild).

What this library adds against the reassembly risk: `tests/test_mlkem.c` compares the machine
code of every kernel in the test program, byte for byte, with the byte lists of the HOL Light
proofs (`tests/kat/mlkem/hol_light_kernels.txt`, written by `hol_light_kernels.py` from the
proof files and checked against the SHA-256 values of upstream's `bind.yml`). On x86_64 the
proofs' code begins with ENDBR64; a build without CET contains the same code without those 4
bytes, and both are accepted. The test fails if any kernel differs. It ran on every platform
listed under "Equivalence" below.

### Selection at run time
- Upstream selects its backends at compile time (`__AVX2__`, `__ARM_NEON`,
  `__ARM_FEATURE_SHA3` in `src/sys.h` and `fips202/native/aarch64/auto.h`). A release binary must
  run on processors without AVX2, so the upstream C source is built **twice**:
  `nc_mlkem.c` is the portable build exactly as before (prefix `nc_mlkem_mlk`, all static), and
  `nc_mlkem_native.c` builds it again with `MLK_CONFIG_USE_NATIVE_BACKEND_ARITH` and
  `..._FIPS202` (prefix `nc_mlkem_native`). No C file is compiled with `-mavx2` or any other ISA
  flag; the AVX2 and Neon instructions are those of the assembly kernels
  (`nc_mlkem_native_asm.S` includes upstream's `mlkem_native_asm.S`). For x86_64 the native
  build defines `MLK_SYS_X86_64_AVX2` itself, which upstream otherwise derives from `__AVX2__`.
- Each public function (`nc_mlkem_<ps>_keypair`, `_keypair_derand`, `_encaps`,
  `_encaps_derand`, `_decaps`, `_check_pk`, `_check_sk`) asks
  `nc_cpu_has(NC_MLKEM_NATIVE_NEED)` once and runs the whole operation in one build
  (`nc_mlkem_internal.h`). The question reads the CPU feature set only (two atomic loads), never
  an argument: there is no secret-dependent control flow in the dispatcher.
- Inside the native build upstream's `mlk_sys_check_capability()` is a constant
  (`MLK_CONFIG_CUSTOM_CAPABILITY_FUNC` in `nc_mlkem_config.h`). Upstream asks it before every
  kernel call; asking `nc_cpu` there instead would let one operation mix kernels and C code if
  the test mask changed meanwhile, and on x86_64 that would give wrong results, because the AVX2
  NTT keeps polynomials in a permuted order that the C code does not use.
- What the native build needs (`NC_MLKEM_NATIVE_NEED`), from reading every instruction of the
  kernels: x86_64 AVX2, SSE4.1 (with SSSE3, SSE2), BMI2 (`pext`) and POPCNT (`popcnt`), the last
  two in the rejection sampler. POPCNT was added to `src/common/nc_cpu` for this (bit 15, name
  `popcnt`, CPUID.1:ECX bit 23). AArch64: Advanced SIMD; every instruction of the kernels used
  is Armv8.0-A.
- AArch64: Advanced SIMD is required by the AArch64 ABIs of Linux, macOS and Windows, so the
  check is not needed for correctness there; it is kept, costs two atomic loads, and is what
  makes `NC_CPU_DISABLE=asimd` (and the test mask) select the portable build. `test_mlkem` fails
  on AArch64 if the native build is not selected without such a setting.
- Keccak: on x86_64 the AVX2 Keccak-f1600x4 (single Keccak stays C, as in upstream's default
  profile without AVX-512); on AArch64 the scalar Keccak-f1600 and the scalar/Neon hybrid x4,
  both Armv8.0-A (`nc_mlkem_fips202_backend.h`). Upstream's default profile would pick the
  Armv8.4-A SHA3 variants whenever the compiler targets SHA3 (every macOS arm64 build): a
  compile-time decision that `docs/CONVENTIONS.md` does not allow for a default path, and not
  covered by the run-time check. Left out; on Apple processors this costs Keccak speed.
- Not used: the AVX-512 Keccak (`nc_cpu` has no AVX-512 bit, and Valgrind cannot execute EVEX
  code), RISC-V, PPC64LE, Armv8.1-M.
- Where the native build exists: GCC and clang (zig cc included), on x86_64 and little-endian
  AArch64, decided by the compilation target in `nc_mlkem_internal.h`; anywhere else (another
  compiler, a 32-bit target) both native files compile to nothing. Windows x86_64 calls the
  System V kernels through upstream's `__attribute__((sysv_abi))` declarations, as upstream
  does with MinGW-w64. windows-arm64 gets the native build like the other AArch64 platforms;
  upstream has no CI for it, the tests of this library ran there (see "Equivalence").
- Symbols: the C functions of both builds are static. The 21 kernels of the architecture are
  global symbols `nc_mlkem_native_<kernel>` (assembly has no file-local linkage the C build can
  call), marked hidden on ELF and Mach-O so a shared library does not export them; on COFF they
  are ordinary external symbols with the `nc_mlkem_` prefix, which the DLL of this library does
  not export (its export list holds the public functions only, `src/common/nc_exports.txt`). The seven entry points of the
  native build (`nc_mlkem_native_<ps>_*`) and four test queries (`nc_mlkem_internal_*`) are
  hidden in the same way.

### Windows x64: calling convention of the x86_64 kernels
The x86_64 kernels are written for the System V convention: arguments in rdi, rsi, rdx, rcx;
xmm6-xmm15, rsi and rdi are scratch registers they may change. 17 of the 21 kernels use some of
ymm6-ymm15, and all take their first two arguments in rdi and rsi. Under the Microsoft x64
convention of windows-x86_64 the arguments arrive in rcx, rdx, r8, r9, and xmm6-xmm15, rsi and
rdi belong to the caller (callee-saved).

How the two meet, at the tag: upstream declares every x86_64 kernel with `MLK_SYSV_ABI`
(`src/native/x86_64/src/arith_native_x86_64.h`: 20 of 20 declarations;
`src/fips202/native/x86_64/src/fips202_native_x86_64.h`: 3 of 3), and `src/sys.h` defines it as
`__attribute__((sysv_abi))` when `_WIN32` is defined and the compiler is GCC or clang (otherwise,
for example MSVC, `MLK_SYSV_ABI_SUPPORTED` stays undefined and the x86_64 backend is not
compiled at all). With that attribute the C compiler calls each kernel with the System V
convention and treats xmm6-xmm15, rsi and rdi as clobbered by the call: the calling C function
saves and restores them itself. The assembly has no Windows-specific prologue, and needs none.
This library adds no kernel declaration of its own that is ever called (`test_mlkem` names the
kernels only to read their bytes). Upstream's own statement: the comment at `MLK_SYSV_ABI` in
`src/sys.h` ("The x86_64 assembly backend uses the SysV calling convention. On Windows ... it can
still be used with compilers that allow choosing the calling convention per function"), and its
CI job `quickcheck-windows-mingw-w64` (`.github/workflows/base.yml`: MinGW-w64 5.4.0, 13.2.0,
14.2.0, 15.2.0, among others with `CFLAGS="-mavx2 -mbmi2"`, which enables the AVX2 backend).
`BUILDING.md` says the assembly backends are not supported on Windows: that sentence is about
the MSVC/nmake build.

Seen in the object code (MinGW-w64 GCC 13.2, `nc_mlkem_native.c`): the 199 call sites of
kernels pass their first argument in rdi, and the functions that contain them, for example
`nc_mlkem_native1024_indcpa_keypair_derand`, push rsi and rdi and store xmm6-xmm15 in their
prologue.

Checked at run time (`test_mlkem`, part 7, windows-x86_64 only; `tests/test_mlkem_winabi.S`):
every public function of every parameter set (keypair, keypair_derand, encaps, encaps_derand,
decaps of a valid and of a modified ciphertext, check_pk, check_sk: 24 calls per build) is called
under the Microsoft convention with known values in rbx, rbp, rsi, rdi, r12-r15 and xmm6-xmm15,
on the native build and on the portable build, and every one of those registers must come back
unchanged. A deliberately non-conforming function (it zeroes xmm6, xmm15, rsi, rdi and r12) must
be reported, so the check is shown to see a violation. Results are under "Equivalence".

### Equivalence (both builds, every vector)
`test_mlkem` runs the round trips, the tamper tests, all 240 ACVP vectors and the 1533 applicable
Project Wycheproof tests (of 1725 in 12 files; section "Tests" below) first on the native
build (where the CPU selects it) and then on the portable build (native features removed with
the test mask), runs a differential test (50 pseudo-random inputs per parameter set: key
generation from a seed, encapsulation with a given m, decapsulation of the valid, a modified and
an unrelated ciphertext, `check_pk` and encapsulation with random and valid keys, `check_sk`
with a modified H(ek); every output byte and return code of the two builds compared, with every
byte buffer at an odd address), and checks the kernels' machine code against the proofs (above).
`mlkem_cpu_env` runs it with `NC_CPU_DISABLE=avx2,asimd` and requires the portable build.

Where it ran, 2026-12-20 (ACVP vectors, round trips, differential test; before the Wycheproof
vectors were on `main`), all passed:

| Platform | Compiler | Native build in the binary | Kernels = proved bytes |
|---|---|---|---|
| CI `gcc, linux-x86_64`, `clang, linux-x86_64`, sanitizer jobs (`ubuntu-24.04`) | GCC 13.3, clang 18.1 | x86_64 AVX2 | test passed |
| CI `gcc, linux-arm64` (`ubuntu-24.04-arm`) | GCC 13.3 | AArch64 Neon (required by the test) | test passed |
| CI `MinGW gcc, windows-x86_64` (`windows-2022`) | MinGW-w64 GCC 14.2 | x86_64 AVX2 | test passed |
| release dry run, all six platforms | zig 0.17.1 | see the table under "Performance" | 21 of 21 on each |
| developer machine, Windows 11 | MinGW-w64 GCC 13.2 | x86_64 AVX2 | 21 of 21 |
| developer machine, WSL Photon OS 5, under Valgrind 3.20 | GCC 12.5 | x86_64 AVX2 | 21 of 21 |

(The CI jobs run `ctest`, which shows the output of a test only when it fails; there the
selected build is not in the log, on the arm64 entry the test itself fails if Neon is not
selected. The release dry run keeps the output of every test.)

Again on 2026-12-22, after the rebase onto `main` with the Wycheproof vectors in `suite()`: the
same CI jobs passed, and in the release dry run (zig 0.17.1) the log of `mlkem` on each of the
six platforms shows the native build selected, ACVP and the 1533 Wycheproof tests passed on the
native and on the portable build, the differential test identical and 21 of 21 kernels equal to
the proved bytes; `mlkem_cpu_env` passed on the portable build on each. On windows-x86_64 the
calling-convention check reported the negative control detected and every register preserved on
both builds. Developer machine, MinGW-w64 GCC 13.2: the same.

### Constant time
- Valgrind (x86_64, WSL, Valgrind 3.20, `-O2 -g`): `mlkem512_native`, `mlkem768_native`,
  `mlkem1024_native` and the nine targets that contain ML-KEM on the native build: 0 contexts,
  normal mode, with GCC 12.5 and with clang 22.1. Valgrind 3.20 runs every instruction of the
  x86_64 kernels (checked by running the complete functional test on the native build under
  memcheck). Strict mode (GCC 12.5): 30 / 68 / 42 contexts against 12 / 27 / 12 of the portable
  build, every one of them in the rejection sampling of the public matrix A during key
  generation, which upstream's ρ declassification covers; the native sampler is assembly with
  data-dependent branches and table lookups on that public data (upstream proves it correct and
  safe, not constant-time, `SOUNDNESS.md` A2). No new marking was added.
- dudect (x86_64, clang 22.1, WSL): every secret-only target shows nothing on the native build
  (largest max|t| 2.49 at 1,000 to 10,000 measurements; 2.02 at 500,000); the fresh-key targets
  and the public-seed controls are flagged as for the portable build.
- **AArch64: measured on shared GitHub runners since run
  [50981586864](https://github.com/dcasota/libnewciphers/actions/runs/50981586864) of the
  workflow `ct-evidence`.** Valgrind 3.28.1 on a Neoverse-N2, normal mode, zig 0.17.1 and
  GCC 13.3: `mlkem512_native`, `mlkem768_native` and `mlkem1024_native` (Neon build) report 0
  contexts. dudect on a Neoverse-N2, an Apple M1 and a Cobalt 100 with the Neon build
  selected: the secret-only targets and both null controls show nothing with the harness
  option `prime=1` (largest max|t| 3.78 at 5,000 to 50,000 measurements). Not done on
  AArch64: strict mode, the marking audit, a dedicated machine. Beyond that the
  constant-time property of the Neon kernels rests on upstream's proofs and upstream's
  Valgrind runs on arm64 Linux (`.github/workflows/ct-tests.yml` of the tag), which are
  cited, not repeated.
- Details and all numbers: `docs/CT_EVIDENCE.md`, section 9.

### Performance
Measured by `test_mlkem bench` (ctest `mlkem_bench`) in the release dry run
[50650813873](https://github.com/dcasota/libnewciphers/actions/runs/50650813873) of
2026-12-20 (commit `765f302`, the first commit of this change before it was rebased onto `main`; the code of `src/mlkem` and `src/common` is unchanged since), on the GitHub runner of each platform, binaries of the release
compiler (zig 0.17.1, `-O3`). Method: `keypair_derand`, `encaps_derand` and `decaps` (no
operating-system random generator in the loop), wall-clock time per call, median of 15
batches of at least 10 ms each; both builds in the same process, the portable one selected
with the test mask. The runners ran two tests at a time (`NC_TEST_JOBS=2`), so another test
shared the machine during the measurement; single values are noisy (see windows-x86_64),
ratios of neighbouring rows are the more reliable reading. Processor as the program read it.

Microseconds per operation, native / portable (speed-up):

| Platform (runner) | Processor | Set | keygen | encaps | decaps |
|---|---|---|---|---|---|
| linux-x86_64 (`ubuntu-24.04`) | Intel Xeon 6975P-C | 512 | 5.28 / 14.30 (2.71x) | 6.25 / 17.61 (2.82x) | 8.19 / 22.55 (2.75x) |
| | | 768 | 8.92 / 23.17 (2.60x) | 9.73 / 26.73 (2.75x) | 12.59 / 33.41 (2.65x) |
| | | 1024 | 12.60 / 34.52 (2.74x) | 13.73 / 38.24 (2.79x) | 17.69 / 47.01 (2.66x) |
| windows-x86_64 (`windows-2022`) | AMD EPYC 9V74 | 512 | 5.56 / 22.32 (4.01x) | 6.60 / 19.85 (3.01x) | 8.96 / 25.14 (2.80x) |
| | | 768 | 9.62 / 26.97 (2.80x) | 10.44 / 30.61 (2.93x) | 13.74 / 66.19 (4.82x) |
| | | 1024 | 20.36 / 40.11 (1.97x) | 14.31 / 44.27 (3.09x) | 18.87 / 53.20 (2.82x) |
| macos-x86_64 (`macos-15-intel`) | Intel Core i7-8700B | 512 | 6.74 / 19.96 (2.96x) | 8.18 / 25.36 (3.10x) | 10.71 / 30.49 (2.85x) |
| | | 768 | 11.51 / 31.82 (2.76x) | 12.45 / 36.56 (2.94x) | 17.00 / 44.71 (2.63x) |
| | | 1024 | 15.56 / 48.58 (3.12x) | 17.07 / 59.48 (3.49x) | 22.44 / 65.41 (2.92x) |
| linux-arm64 (`ubuntu-24.04-arm`) | Arm Neoverse N2 (implementer 0x41, part 0xd49) | 512 | 6.84 / 12.77 (1.87x) | 7.81 / 15.49 (1.98x) | 9.86 / 19.72 (2.00x) |
| | | 768 | 11.52 / 21.26 (1.85x) | 12.39 / 24.17 (1.95x) | 15.26 / 29.86 (1.96x) |
| | | 1024 | 16.98 / 31.74 (1.87x) | 18.28 / 35.28 (1.93x) | 22.02 / 42.65 (1.94x) |
| windows-arm64 (`windows-11-arm`) | "ARMv8 (64-bit) Family 8 Model D49" (part 0xd49, Neoverse N2) | 512 | 10.25 / 16.22 (1.58x) | 12.60 / 20.32 (1.61x) | 15.45 / 25.46 (1.65x) |
| | | 768 | 17.79 / 27.62 (1.55x) | 20.30 / 34.30 (1.69x) | 24.18 / 39.00 (1.61x) |
| | | 1024 | 26.32 / 41.31 (1.57x) | 29.72 / 47.30 (1.59x) | 34.78 / 56.29 (1.62x) |
| macos-arm64 (`macos-15`) | Apple M1 (Virtual) | 512 | 9.97 / 15.26 (1.53x) | 10.79 / 18.05 (1.67x) | 14.79 / 20.43 (1.38x) |
| | | 768 | 16.80 / 24.67 (1.47x) | 16.99 / 28.45 (1.67x) | 19.70 / 31.21 (1.58x) |
| | | 1024 | 25.19 / 34.21 (1.36x) | 24.52 / 45.19 (1.84x) | 27.44 / 43.73 (1.59x) |

Reading: x86_64 about 2.6x to 3.5x (the two windows-x86_64 extremes, 1.97x and 4.82x, come
from single portable or native values that are out of line with their neighbours, which is the
noise of the shared runner); arm64 1.4x to 2.0x. On Apple processors the Armv8.4-A SHA3 Keccak
that this build leaves out would add more (not measured). The same program on the developer
machine (Core i9-13905H, MinGW GCC 13.2, Windows with background load) gave 1.7x to 3.2x.

## Tests (`tests/test_mlkem.c`, ctest `mlkem`)
- NIST ACVP vectors from https://github.com/usnistgov/ACVP-Server, `gen-val/json-files`
  (commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`), files
  `ML-KEM-keyGen-FIPS203/internalProjection.json` and
  `ML-KEM-encapDecap-FIPS203/internalProjection.json`, converted (offline Python script; SHA-256 of
  the sources recorded in the file header) to the line format of
  `tests/kat/mlkem/acvp_mlkem.txt` (1.3 MB). All 240 test cases of both files:
  keyGen 3x25 (d, z -> ek, dk), encapsulation 3x25 (ek, m -> c, K), decapsulation 3x10
  (5 valid + 5 "modified ciphertext" -> implicit-rejection K), decapsulationKeyCheck 3x10
  ("modified H"), encapsulationKeyCheck 3x10 ("noisy linear system values too large").
  Encaps vectors omit the unused `dk` field. All pass.
- Project Wycheproof, https://github.com/C2SP/wycheproof `testvectors_v1/`, commit
  `cb2308fa39a7451e03405ef4796d62dc9924d82d`: all twelve ML-KEM files
  (`mlkem_{512,768,1024}_{keygen_seed_,encaps_,,semi_expanded_decaps_}test.json`, 1725 tests),
  converted by `tools/wycheproof/convert_mlkem_mldsa.py` to
  `tests/kat/mlkem/wycheproof_*.txt` (8.2 MB; licence Apache-2.0, `LICENSE.wycheproof` there;
  source files, SHA-256 and format in `tests/kat/mlkem/README.md`). Per parameter set:
  key generation from the seed d || z (100 tests, ek and dk byte-exact); encapsulation with a
  given m (133 valid; 108 / 112 / 116 encapsulation keys with a coefficient that is not reduced
  must fail in `check_pk`, `encaps_derand` and `encaps` with `NC_MLKEM_ERR_INVALID_PK`, without
  output); key generation plus decapsulation (160 / 161 / 162 valid, of which 29 / 30 / 31
  expect the implicit-rejection key, among them the `Strcmp` and `MalleableCiphertext` cases);
  decapsulation with a given dk (3 valid; 2 with a corrupted H(ek) or embedded ek must fail in
  `check_sk` and `decaps` with `NC_MLKEM_ERR_INVALID_SK`). 1533 tests are run and pass. The
  other 192 have a key, seed or ciphertext of a wrong length (per set 20 ek, 20 seeds, 22 c,
  2 dk); the C functions have no length arguments, so these are counted as not applicable
  (the Rust and Python tests run them). The test fails unless run + not applicable equals
  `numberOfTests` of each file.
- Per set 10 random round trips; tampered ciphertext (implicit rejection), tampered dk_PKE,
  tampered ek copy / H(ek) in dk (-> INVALID_SK), tampered z, ek coefficient >= q (-> INVALID_PK),
  coefficient q-1 accepted; randomized keypair/encaps equal the derand variants on the same
  RNG bytes; RNG failure -> `NC_MLKEM_ERR_RNG_FAIL` from keypair and encaps.
- The vector parser validates every token length against the parameter set before decoding.
- Since the native build: everything above runs on each build the machine can run, plus the
  differential test and the check of the kernels' machine code (see "Native backends",
  "Equivalence"); ctest `mlkem_cpu_env` (`NC_CPU_DISABLE=avx2,asimd`, portable build only) and
  `mlkem_bench` (running times of both builds).

## Constant-time
`tests/ct/ct_check mlkem512|mlkem768|mlkem1024`: keypair, encaps, decaps of the valid
ciphertext and decaps of a modified ciphertext (implicit-rejection path), on the portable build
(the targets mask the native build's CPU features; the native build has the targets
`mlkem512_native` etc., see "Native backends", "Constant time"). The harness marks
the RNG output secret and pk, ct, return codes and the ek || H(ek) slice embedded in dk public.
No NC_CT_DECLASSIFY was added by libnewciphers; upstream's own markings (now routed through
NC_CT_DECLASSIFY) are: rho in keygen (`indcpa.c`, public seed of A, part of ek; needed for the
rejection sampling of A), rho in (re-)encryption (`indcpa.c`, from ek), ek in keygen (`kem.c`),
ek || H(ek) in the hash check (`kem.c`), PCT result (`kem.c`, PCT disabled).

Results (WSL Ubuntu, gcc 15.2, -O2 -g, `tools/ct/ct_build.sh` + `ct_run.sh`, CT_JOBS=1):
- normal mode: mlkem512 / mlkem768 / mlkem1024: 0 errors.
- strict mode (all declassifications ignored): encaps, decaps and decaps-with-rejection: 0
  errors. Keygen only: branches in `mlk_rej_uniform_c` (sampling.c:71/75) called from
  `mlk_gen_matrix` in `indcpa_keypair_derand` (12 / 27 / 13 contexts). These are the rejection
  sampling of the public matrix A from rho, which is derived from the secret d by G but is
  published as part of ek; they disappear exactly through upstream's rho declassification
  (`indcpa.c`, keygen). Expected and public by design.
