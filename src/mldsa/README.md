# ML-DSA (FIPS 204) — libnewciphers integration

- **Standard:** FIPS 204, *Module-Lattice-Based Digital Signature Standard*, final (August 2024).
- **Upstream:** pq-code-package **mldsa-native**, https://github.com/pq-code-package/mldsa-native,
  release tag **`v2.1.0`** (2026-11-26), commit **`c9999d77599a9f0f0281ad745ad59a83f177b22c`**.
- **License:** `Apache-2.0 OR ISC OR MIT` (all vendored files; see `LICENSE`, copied from upstream).
  mldsa-native is a fork of the public-domain Dilithium reference implementation.
- **Code paths:** the portable C on every platform; in addition, on x86-64 and AArch64 with GCC or
  clang, upstream's **native backends** (x86-64 AVX2 assembly, AArch64 Neon assembly) from the same
  tag, chosen at run time per operation by the CPU features, with the portable C as the fallback
  (section [Native backends](#native-backends-x86-64-avx2-aarch64-neon)).
- **To re-check at the next import** (from the review of OpenSSL's commits of 2024-12-20 to
  2026-12-18, item D3): OpenSSL's own ML-DSA got more wiping of secret intermediate values
  (`63c17a531c`), AVX2 and Arm code for the NTT (`3c07701bf5`, `24486294f7`, `241114689e`) and a
  digest for the external mu (`175cda569d`, `57887e7aed`). The review found nothing to change
  here: the code is mldsa-native's, which wipes its own intermediate values (`mld_zeroize`) and
  has its own native backends, and the external mu is in `include/nc_mldsa.h`. A new release
  has to be checked for the wiping before it is imported. On 2026-12-22 v2.1.0 was still the
  latest release (`gh api repos/pq-code-package/mldsa-native/releases/latest`).

## Parameter sets

| Set       | NIST category | pk (B) | sk (B) | sig (B) | API prefix       |
|-----------|---------------|--------|--------|---------|------------------|
| ML-DSA-44 | 2             | 1312   | 2560   | 2420    | `nc_mldsa_44_`   |
| ML-DSA-65 | 3             | 1952   | 4032   | 3309    | `nc_mldsa_65_`   |
| ML-DSA-87 | 5             | 2592   | 4896   | 4627    | `nc_mldsa_87_`   |

API (`include/nc_mldsa.h`), per set:
- `keypair` / `sign` / `verify` — pure ML-DSA (Alg. 1–3) with an **empty context**; hedged signing
  (rnd = 32 bytes from `nc_randombytes()`); detached, fixed-length signatures; `verify` rejects any
  other signature length (FIPS 204 §3.6.2).
- `sign_ctx` / `verify_ctx` — same with a context string of 0..255 bytes; `ctxlen > 255` → error.
- `sign_ctx_deterministic` — the FIPS 204 deterministic variant (rnd = 0^32); uses no RNG.
- `hash_sign_digest` / `hash_sign_digest_deterministic` / `hash_verify_digest` — **HashML-DSA**
  (Alg. 4/5, pre-hash). The caller hashes the message with one of the 12 approved functions
  (`NC_MLDSA_PH_SHA2_224` ... `NC_MLDSA_PH_SHAKE_256`, same numbering as `nc_slhdsa_prehash`) and
  passes the digest; the library adds `0x01 || ctxlen || ctx || OID` and rejects a digest whose
  length does not match the function. (mldsa-native contains SHA-3/SHAKE only, so the library does
  not hash the message itself; this is also the interface a hash-then-sign deployment needs.)
- `compute_mu` / `sign_extmu` / `sign_extmu_deterministic` / `verify_extmu` — **external mu**:
  `mu = H(H(pk) || 0x00 || ctxlen || ctx || M)` is computed from public data (possibly in another
  module) and signed / verified as a 64-byte value. Such a signature is an ordinary ML-DSA signature.
- `pk_from_sk(pk, sk)` — **key-format check** for an imported secret key (s1/s2 range, stored t0 and
  tr consistent with the recomputed public key) and recovery of pk. The signing functions do not
  run this whole check on every call; they run the range check described next.
- **Range check of s1 and s2 in every signing function** (`nc_mldsa_sk_range_ok` in `nc_mldsa.c`,
  not in the upstream code): `sign`, `sign_ctx`, `sign_ctx_deterministic`, `sign_internal`,
  `hash_sign_digest*` and `sign_extmu*` refuse a secret key in which a coefficient of s1 or s2 is
  outside [-eta, eta], before they draw random bytes and before any upstream function is called:
  non-zero return, zeroized signature, `*siglen = 0`. skEncode stores a coefficient as eta - c in
  3 bits (eta = 2) or 4 bits (eta = 4), so the stored values 5..7 and 9..15 are coefficients below
  -eta; FIPS 204 Algorithm 25 (skDecode) is specified for trusted input and upstream decodes
  such values without a check. The rejection sampling of ML-DSA.Sign hides the secret key only
  if c*s1 and c*s2 stay below beta = tau*eta, which needs that range, so a signature made with
  such a key can leak secret information. The check costs one pass over the 768 to 1440 bytes of
  packed s1 and s2. It is constant time: every stored value is examined, 2*eta - value is OR-ed
  into one word without a branch, and only the final verdict is declassified (table below). It
  is the range check alone: a key whose t0 or tr was modified passes it and is rejected by
  `pk_from_sk`. Independently of this, a malformed sk cannot hang the signer (upstream bounds
  the number of signing attempts by the 16-bit ExpandMask counter).
- `keypair_internal(pk, sk, xi)` — Alg. 6: the key pair determined by the 32-byte seed ξ. This is
  the supported way to store only the seed as private key and re-expand it.
- `sign_internal(sig, siglen, M', M'len, rnd, sk)`, `verify_internal(sig, siglen, M', M'len, pk)` —
  Alg. 7/8 for ACVP/KAT testing (all-zero rnd = deterministic variant). M' is passed pre-formatted
  (pure: `0x00 || ctxlen || ctx || M`).
- Errors (RNG failure, bad lengths, unknown pre-hash id, `MLD_ERR_*` from upstream) return `NC_ERR`;
  failed signing leaves an all-zero signature and `*siglen = 0`; failed keygen zeroizes pk and sk.
- Key-pair consistency test: off by default (FIPS 204 does not require it; it is a FIPS 140-3
  IG 10.3.A module requirement and roughly triples keygen cost). `-DNC_MLDSA_KEYGEN_PCT=ON`
  compiles upstream's PCT (sign + verify with the fresh key) into `keypair` / `keypair_internal`.
Not exposed: upstream's `signature_pre_hash_shake256` convenience (covered by `hash_*_digest` with
`NC_MLDSA_PH_SHAKE_256`), the pausable-signing hooks and custom allocators.

## Build / what was changed

- Vendored (`upstream/`): `mldsa/mldsa_native.{c,h}`, `mldsa/src/*.{c,h,inc}`, `mldsa/src/fips202/*.{c,h}`;
  for the native backends `mldsa/mldsa_native_asm.S`, `mldsa/src/native/{api,meta}.h` with
  `x86_64/` and `aarch64/`, `mldsa/src/fips202/native/{api,auto}.h` with `x86_64/` and
  `aarch64/`; for checking the assembly against its proofs `scripts/check-binary` and
  `proofs/hol_light/bind.yml` (not built). Per-file list with the git blob ids of the tag:
  `upstream-native-files.txt`.
  **Not vendored:** the RV32IM and Armv8.1-M (MVE) backends, upstream default config, tests,
  proofs (except the hash list `bind.yml`), examples.
- `nc_mldsa.c` is a single translation unit that includes `mldsa_native.c` three times
  (ML-DSA-44 with the shared code, then 65 and 87), as in upstream
  `examples/monolithic_build_multilevel`, followed by the `nc_mldsa_*` wrappers.
- `nc_mldsa_config.h` (`MLD_CONFIG_FILE`): `MLD_CONFIG_MULTILEVEL_BUILD`, namespace prefix
  `nc_mldsa_up` (upstream's own namespace mechanism), `MLD_CONFIG_INTERNAL_API_QUALIFIER static` and
  `MLD_CONFIG_EXTERNAL_API_QUALIFIER static __attribute__((unused))` → **every upstream C function is
  static**. External symbols of `libnc_mldsa.a`: the 51 public `nc_mldsa_{44,65,87}_*` functions;
  four private `nc_mldsa_internal_*` functions for the tests (`nc_mldsa_internal.h`); where the
  native build exists, its 30 entry points `nc_mldsa_nat{44,65,87}_*` and the global labels of the
  assembly, `nc_mldsa_nup_*_asm` (19 on x86-64; 19 on AArch64: 17 arithmetic routines and two
  Keccak routines, which two depends on the target, see below). All start with `nc_mldsa_` (`nm -g --defined-only build-mldsa/src/mldsa/libnc_mldsa.a |
  grep -v ' nc_mldsa_'` prints only member headers and, with MinGW, the `.refptr.nc_mldsa_nat*`
  indirection cells of the compiler). The private ones (`nc_mldsa_internal_*`, `nc_mldsa_nat*`,
  `nc_mldsa_nup_*_asm`) have hidden visibility on ELF and Mach-O, so a shared library built from
  the archive (`NC_BUILD_SHARED`, the Python native library) exports only the 51 public
  functions of ML-DSA; `mldsa_asm_proved` checks the attribute on Linux. COFF (Windows) has no
  such attribute: the DLL of this library lists only the public functions in its export table
  because it is linked with an export list (`src/common/nc_exports.txt`); a DLL that someone
  else links from the archive with MinGW's export-all default lists the private ones too. Custom hooks: `mld_zeroize` → `nc_memzero()`, `mld_randombytes` → `nc_randombytes()`
  (failure → `MLD_ERR_RNG_FAIL` → `NC_ERR`). `MLD_CONFIG_CT_TESTING_ENABLED` iff `NC_CT_TESTING`.
- **Upstream edits** (only these):
  1. `upstream/src/common.h`: `MLD_CT_TESTING_SECRET/DECLASSIFY` map to `NC_CT_SECRET/NC_CT_DECLASSIFY`
     (`include/nc_ct.h`) instead of including `<valgrind/memcheck.h>` directly.
  2. `upstream/src/sign.c`, `upstream/src/poly_kl.c`: comment-only `/* libnewciphers: ... */` lines in
     front of each declassification citing FIPS 204 / the upstream reference.
  3. `upstream/src/native/x86_64/meta.h`, `upstream/src/native/aarch64/meta.h`: the same kind of
     comment line in front of each of their two declassifications (the secret rejection samplers,
     see the constant-time section). No assembly file and no other file of the native backends
     was changed.
- `CMakeLists.txt` links `nc_mldsa` into `ct_check`/`ct_audit` via `cmake_language(DEFER)` when
  `NC_CT_TESTING` is on (the root `NC_ALL_TEST_NEEDS` list does not include ML-DSA).

## Native backends (x86-64 AVX2, AArch64 Neon)

**Source.** The release the portable code comes from, mldsa-native **v2.1.0**, commit
`c9999d77599a9f0f0281ad745ad59a83f177b22c`, contains the backends; no upgrade of the import was
needed, and the portable files are unchanged. The tag was cloned into an empty directory, its
commit compared with the one above, and every imported file compared with its git blob at that
commit: 73 of the 75 files are byte for byte upstream's, the two `meta.h` files differ by the
comment lines listed under "Upstream edits" (`upstream-native-files.txt` lists all 75 with their
blob ids). Licence: `Apache-2.0 OR ISC OR MIT`, stated in every imported file; `LICENSE` is
unchanged.

**What runs.**

| Target | Arithmetic (`upstream/src/native/`) | Keccak (`upstream/src/fips202/native/`) |
|---|---|---|
| x86-64 | 18 AVX2 routines: NTT, inverse NTT, NTT unpack (the AVX2 NTT uses its own coefficient order), pointwise multiplication, pointwise multiply-accumulate for l = 4, 5, 7, `caddq`, `chknorm`, `decompose` and `use_hint` for both values of gamma2, `polyz_unpack` for gamma1 = 2^17 and 2^19, `rej_uniform` (matrix A), `rej_uniform_eta2`, `rej_uniform_eta4` | 4-way Keccak-f[1600] (AVX2); the single Keccak stays C |
| AArch64 | the same 17 functions in Neon (no unpack: the Neon NTT uses the standard order) | single Keccak: scalar assembly with lazy rotations; 4-way: scalar/Neon hybrid. Where the compiler targets FEAT_SHA3 (`__ARM_FEATURE_SHA3`): single and 2-way Keccak with the SHA3 instructions on Apple targets, the 4-way scalar/Neon/SHA3 "triple hybrid" elsewhere |

Imported but never compiled in: the AVX-512 Keccak (single and 4-way). `nc_mldsa_config.h`
undefines `MLD_SYS_X86_64_AVX512` also when the compiler targets AVX-512: Valgrind cannot run
AVX-512, and `nc_cpu` reports no AVX-512.

**Build and selection** (`nc_mldsa_internal.h`, `nc_mldsa_config.h`, `nc_mldsa_native.c`,
`nc_mldsa_native_asm.S`). `libnc_mldsa.a` contains mldsa-native twice:

1. `nc_mldsa.c`, the portable build, exactly as before (upstream namespace `nc_mldsa_up`);
2. `nc_mldsa_native.c` and `nc_mldsa_native_asm.S`: the same upstream C with
   `MLD_CONFIG_USE_NATIVE_BACKEND_ARITH` and `MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202` (upstream's
   default backends) under the namespace `nc_mldsa_nup`, and upstream's `mldsa_native_asm.S`
   once for all three parameter sets (upstream example `monolithic_build_multilevel_native`).

No ISA option (`-mavx2`, `+sha3`, ...) is passed to any file: the compiler generates no AVX2
instruction from C, also not in the C of the native build; only the assembly uses the
extensions. Upstream enables its x86-64 backend only when the compiler targets AVX2; the
native configuration sets `MLD_SYS_X86_64_AVX2` itself instead.

Every public `nc_mldsa_*` function evaluates `NC_MLDSA_IMPL(PS, fn)` once, at its start, and
makes one upstream call with the result: the native build if it is in the library and
`nc_cpu_has(NC_MLDSA_NATIVE_NEED)` answers 1, otherwise the portable build. The condition is the
CPU feature word of `nc_common` (two atomic loads), never a key, message, length or other input.
`NC_MLDSA_NATIVE_NEED` names every extension the assembly uses, counted in the `.S` files:

| Target | Needed |
|---|---|
| x86-64 | `avx2` (which in `nc_cpu` includes the check that the OS saves the YMM registers) and `popcnt` (9 uses in the three rejection samplers; it has a CPUID bit of its own, which `nc_cpu` gained for this) |
| AArch64 | `asimd`, plus `sha3` where the compiler targets FEAT_SHA3 |

Inside the native build upstream asks a capability function before every assembly call; it is
configured to answer a constant (1 for what the wrapper checked, 0 otherwise), not to ask
`nc_cpu` again. A change of the test mask in the middle of an operation must not mix the two
NTT coefficient orders of the x86-64 code (`MLD_USE_NATIVE_NTT_CUSTOM_ORDER`: the matrix A is
permuted only when the check answers 1).

**Is a run-time check needed on AArch64?** Not for correctness: Advanced SIMD is mandatory in
the execution environments the library supports (the AArch64 ABIs of Linux, Apple and Windows
require it, and GCC and clang use it in ordinary C code, so a processor without it could not run
the library at all). The check is kept anyway: it costs two atomic loads per operation, and it
lets `NC_CPU_DISABLE=asimd` and the test mask select the portable build, as on x86-64. Where the
SHA3 Keccak is compiled in, the check of `sha3` is a real one: a processor without FEAT_SHA3
gets the portable build.

`-DNC_MLDSA_NATIVE=OFF` leaves the native build out (portable C only). The native files are also
left out with a compiler that is not GCC or clang (`NC_ASM_ENABLED` of the top-level
`CMakeLists.txt`), and they compile to empty objects on other architectures and for the x32
ABI.

**Windows x64: calling convention of the x86-64 routines.** The routines are written for the
System V convention (arguments in rdi, rsi, rdx, rcx; xmm6 to xmm15, rsi and rdi are scratch
registers they may change). Under the Microsoft x64 convention of windows-x86_64 those registers
belong to the caller. How the two meet, at the tag: upstream declares every x86-64 routine with
`MLD_SYSV_ABI` (`src/native/x86_64/src/arith_native_x86_64.h`: 18 of 18 declarations;
`src/fips202/native/x86_64/src/fips202_native_x86_64.h`: 3 of 3, of which the two AVX-512 ones
are not compiled here), and `src/sys.h` defines it as `__attribute__((sysv_abi))` when
`MLD_SYS_WINDOWS` is set and the compiler is GCC or clang. The C compiler then calls each routine
with the System V convention and treats xmm6 to xmm15, rsi and rdi as clobbered by the call: the
calling C function saves and restores them itself. This library declares no routine of its own
that is ever called (`tests/mldsa_asm_check.py` names them only to read their bytes), and
nothing was changed. Seen in the object code (MinGW-w64 GCC 13.2, `nc_mldsa_native.c`, read
with `objdump -d -r`): 157 call sites of the 19 routines in 22 functions; every one of the 22
pushes rsi and rdi and stores xmm6 to xmm15 before its first such call (for example
`nc_mldsa_nup44_keypair_internal`), and rdi is loaded before every call. The same check as for
ML-KEM (`src/mlkem/README.md`, "Windows x64").

Checked at run time by CTest `mldsa_win64_abi` (`tests/test_mldsa_win64_abi.c`, Windows x86-64
only), with the register helper of the ML-KEM test, `tests/test_mlkem_winabi.S`: known values in
all 18 callee-saved registers of the Microsoft convention (rbx, rbp, rsi, rdi, r12 to r15, xmm6
to xmm15), then key generation, signing, verification, HashML-DSA, external mu and `pk_from_sk`
of each parameter set, on the native and on the portable build; every register must come back.
The helper's deliberately non-conforming function must be reported with exactly the mask of
rsi, rdi, r12, xmm6 and xmm15. Windows has no unwind information for the routines; which of them
are not leaf-like and what that means is in `LIMITATIONS.md` (ML-KEM entry, "Windows unwind
information"). Windows on AArch64
needs no such glue: the routines follow AAPCS64, whose callee-saved set (x19 to x28, d8 to d15)
the Windows ARM64 convention shares, and none of them uses x18, which Windows reserves (checked
with a search of the `.S` files); there is no register test for it.

Size: with MinGW-w64 GCC 13.2 (`-O3`) the portable object has 137 KB of code; the native build
adds 120 KB (C) and 41 KB (assembly).

**Verification status, as upstream states it** (upstream `SOUNDNESS.md` and
`proofs/hol_light/README.md` at the commit above; not repeated here):

- Every imported x86-64 and AArch64 routine that runs (the table above) has a HOL Light proof,
  built on s2n-bignum's ISA models, of three properties: functional correctness, memory safety,
  and secret-independent timing ("the sequence of microarchitectural events ... is a function of
  public inputs only"). Exceptions as upstream states them: `rej_uniform` (expansion of the
  public matrix A) is proved correct and memory-safe and deliberately **not** constant-time;
  `rej_uniform_eta2` / `_eta4` (secret s1, s2) are proved to emit an event trace that is a
  function of the public pointers and the accept/reject pattern only, which the Dilithium round-3
  specification (section 5.5) shows to be independent of the accepted values.
- The proofs are about the machine code of upstream's object files. Upstream's analysis of the
  trusted base and the residual risks is that of mlkem-native's and s2n-bignum's `SOUNDNESS.md`,
  to which its own refers; it also names CBMC proofs of its C code (memory safety, absence of
  undefined behaviour), a few of them checked by one solver only (upstream issue 1527).
- What the proofs do not cover in this library: the CPU detection, the selection above, the C
  of both builds as compiled here, and the operating-system and calling-convention glue. These
  are covered by the tests, Valgrind and dudect below, which are evidence, not proofs.

**Is the assembled code the proved code?** Upstream's `scripts/check-binary` compares the SHA-256
of each routine in an ELF file with the hash of the byte list in its proof (`bind.yml`). CTest
`mldsa_asm_proved` (`tests/mldsa_asm_check.py`) runs it on `libnc_mldsa.a` and requires every
`nc_mldsa_nup_*_asm` routine to match. It is registered on Linux when Python 3 and readelf are
found at configure time; where PyYAML is missing, the wrapper reads `bind.yml` with a strict
parser of its five line shapes (equal to PyYAML's result on all 48 entries; any other line fails
the test), and a changed hash fails it (negative control run once by hand). Mach-O and COFF
objects, which `check-binary` cannot read, are checked by hand with
`tests/mldsa_asm_check.py --object <object> <bind.yml>` (own parser of the two formats; the
routine's bytes from its symbol to the next, alignment padding allowed for; no relocation
allowed).

Results, 2026-12-20 (every routine of the object compared; x86-64 matched the `_tmc` byte lists,
without `endbr64`, AArch64 the `_mc` lists):

| Assembler | Targets | Routines identical to the proved code |
|---|---|---|
| zig 0.17.1 (the release compiler), objects built in WSL | `linux-x86_64`, `linux-arm64` (ELF, `check-binary`); `windows-x86_64`, `windows-arm64` (COFF), `macos-x86_64`, `macos-arm64` (Mach-O) (`--object`) | 19 of 19 on each of the six; on `macos-arm64` the two Keccak routines are the SHA3 forms (x1 and x2 v8.4-A) |
| GCC 12.5 and clang 22.1, Linux x86-64 (WSL) | ELF | 19 of 19 |
| GitHub CI, pull request run 50653628908: GCC 13 and clang 18 on `ubuntu-24.04` (also under ASan and UBSan), GCC on `ubuntu-24.04-arm` | ELF, CTest `mldsa_asm_proved` | passed in all five jobs (the test fails unless all 19 match) |
| MinGW-w64 GCC 13.2, Windows x86-64 | COFF (`--object`) | 19 of 19 |

What this does not cover: the release workflow builds the objects again on its own runners, and
those objects were not compared (the zig version, the source and the targets are the same as
above); other compilers and assembler versions. Which of the two byte lists matched in the CI
jobs is not in their logs (CTest shows the output of passing tests only); Ubuntu's GCC enables
`-fcf-protection` by default, so the GCC jobs probably built the `endbr64` form.

**Registers, CET, BTI.** The x86-64 routines end with `vzeroupper`, which clears bits 128 to 255
of the YMM registers; the low 128 bits of the registers they used keep their last values until
other code overwrites them, as with compiled C. The AArch64 routines do not clear the vector
registers. This was left as upstream wrote it: a change would no longer be the proved code.
Built with `-fcf-protection` (`__CET__`), every x86-64 routine starts with `endbr64` (upstream
`common.h`, `MLD_ASM_FN_SYMBOL`); `bind.yml` holds the hash of both forms. The AArch64 routines
carry no BTI landing pads and no GNU property note: a program linked with BTI enforcement loses
it when it contains them (the release builds enable neither CET nor BTI).

## Running times

CTest `mldsa_bench` (`tests/bench_mldsa.c`), in the dry run 50954257825 of the release workflow
(2026-12-22, commit `1dccdfc` of this branch, release compiler zig 0.17.1, `Release`, one job per
platform on GitHub-hosted runners; the library code of ML-DSA is the same in the merged branch,
whose later commits changed tests and documentation only). Median microseconds per operation
over 200 operations: key generation from a seed, `sign_ctx_deterministic` of a 32-byte message
(200 different messages, so the median is over the rejection-round distribution),
verification. Native = the automatic selection, portable = the native build's features
masked, in the same process, right after. The processor is what the program read on the
runner (CPUID brand string; on Linux arm64 the Arm part number, 0xd49 = Neoverse N2; on
Windows arm64 the registry name). These are shared virtual machines: a run on another day can
differ, and runners of one label do not always have the same processor (an earlier dry run,
50651001732, got an AMD EPYC 7763 on `windows-2022` and a "Cobalt 200" on `windows-11-arm`).
The ratio is the column to read, not the absolute time.

| Platform (runner) | Processor | Set | keygen native / portable (µs) | sign native / portable | verify native / portable | ratio keygen / sign / verify |
|---|---|---|---|---|---|---|
| linux-x86_64 (`ubuntu-24.04`; x86-64 AVX2) | Intel(R) Xeon(R) 6975P-C | 44 | 19.5 / 51.7 | 46.8 / 188.6 | 19.5 / 58.2 | 2.65 / 4.03 / 2.98 |
| | | 65 | 34.0 / 98.2 | 76.2 / 286.1 | 32.8 / 92.3 | 2.89 / 3.75 / 2.81 |
| | | 87 | 54.1 / 138.1 | 96.7 / 375.2 | 52.5 / 147.4 | 2.55 / 3.88 / 2.81 |
| windows-x86_64 (`windows-2022`; x86-64 AVX2) | AMD EPYC 9V74 80-Core Processor | 44 | 19.9 / 115.7 | 46.7 / 210.4 | 20.5 / 68.5 | 5.81 / 4.51 / 3.34 |
| | | 65 | 34.6 / 114.5 | 74.3 / 326.6 | 34.3 / 108.5 | 3.31 / 4.40 / 3.16 |
| | | 87 | 53.6 / 166.4 | 94.3 / 515.3 | 53.6 / 174.1 | 3.10 / 5.46 / 3.25 |
| linux-arm64 (`ubuntu-24.04-arm`; AArch64 Neon) | Arm Neoverse N2 (implementer 0x41, part 0xd49) | 44 | 26.4 / 49.6 | 63.6 / 162.5 | 26.9 / 52.9 | 1.88 / 2.56 / 1.97 |
| | | 65 | 45.3 / 89.5 | 101.2 / 255.6 | 44.6 / 85.1 | 1.98 / 2.53 / 1.91 |
| | | 87 | 75.1 / 134.5 | 139.0 / 328.9 | 73.8 / 137.7 | 1.79 / 2.37 / 1.87 |
| windows-arm64 (`windows-11-arm`; AArch64 Neon) | "Cobalt 100" (Windows registry name) | 44 | 39.3 / 62.5 | 95.4 / 195.2 | 39.6 / 65.8 | 1.59 / 2.05 / 1.66 |
| | | 65 | 68.1 / 112.7 | 145.9 / 305.4 | 66.1 / 106.7 | 1.65 / 2.09 / 1.61 |
| | | 87 | 114.4 / 174.6 | 211.7 / 400.6 | 112.0 / 176.3 | 1.53 / 1.89 / 1.57 |
| macos-x86_64 (`macos-15-intel`; x86-64 AVX2) | Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz | 44 | 22.0 / 75.0 | 53.5 / 243.0 | 24.0 / 82.0 | 3.41 / 4.54 / 3.42 |
| | | 65 | 39.0 / 137.0 | 96.0 / 385.5 | 40.0 / 128.0 | 3.51 / 4.02 / 3.20 |
| | | 87 | 61.0 / 201.0 | 112.0 / 507.5 | 62.0 / 203.0 | 3.30 / 4.53 / 3.27 |
| macos-arm64 (`macos-15`; AArch64 Neon + SHA3) | Apple M1 (Virtual) | 44 | 15.0 / 41.0 | 45.5 / 130.5 | 15.0 / 44.0 | 2.73 / 2.87 / 2.93 |
| | | 65 | 26.0 / 82.0 | 81.5 / 206.0 | 26.0 / 72.0 | 3.15 / 2.53 / 2.77 |
| | | 87 | 42.0 / 113.5 | 77.5 / 338.0 | 41.0 / 120.0 | 2.70 / 4.36 / 2.93 |

On the two macOS runners every median is a whole or half microsecond, which indicates a clock
resolution of 1 µs there; the short operations are therefore resolved more coarsely.

Why the Windows arm64 ratios are smaller than those of Linux arm64 was not investigated (another
processor, another operating system; the same zig version and the same source).

## Tests (`tests/test_mldsa.c`, CTest `mldsa`)

1. Round trips ×4 per set (empty and 0/85/170/255-byte contexts), tamper rejection (message, length,
   signature bytes incl. hint area, siglen ±1, pk, context changed/dropped/shortened), hedged
   signatures differ, ctx of 256 bytes rejected with zeroized output, RNG failure propagated by
   `sign` and `keypair` with wiped outputs.
2. **NIST ACVP vectors** — usnistgov/ACVP-Server commit `975de31eb83d87039ec88934fdc47d8c312b892d`
   (tag v1.1.0.43, the version mldsa-native v2.1.0 tests against), `gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204/internalProjection.json`,
   trimmed (1.4 MB) and converted to a line format in `tests/kat/mldsa/` by a one-off
   `python -I` script (fixed paths, no argv):
   - `mldsa_keygen.txt`: 12 vectors (4 per set), ξ → pk, sk byte-exact.
   - `mldsa_siggen.txt`: 42 vectors, all three sets × {deterministic, hedged} × {external/pure with
     context (incl. ctxlen 0 and 255), internal (M')}. External vectors run through the public
     `sign_ctx` (rnd delivered via `nc_randombytes_set_hook`), `sign` (if ctx empty), and
     `sign_internal` on a locally formatted M'; every signature is also verified.
   - `mldsa_sigver.txt`: 30 vectors, per set and interface one valid + each failure reason
     (modified message / commitment / z / hint) → 6 valid, 24 invalid.
   - `mldsa_siggen_ext.txt` (1.35 MB): 66 vectors from the same ACVP file, the **preHash** groups
     (HashML-DSA: per set all 12 hash functions deterministic + 4 hedged) and the **externalMu**
     groups (per set 3 deterministic + 3 hedged). Hedged vectors run through the public hedged API
     with rnd delivered by the RNG hook; deterministic ones through the `_deterministic` API with a
     failing RNG installed. The vectors carry no pk: it is recovered with `pk_from_sk` (which thereby
     also validates 66 ACVP secret keys) and every signature is verified.
   - `mldsa_sigver_ext.txt` (1.09 MB): 78 vectors, preHash (11 per set, every failure reason) and
     externalMu (all 15 per set) → 16 valid, 62 invalid.
   - For the preHash vectors the converter added `ph = PH(msg)` (Python `hashlib`); the C test signs
     that digest. The Python port's test recomputes every digest from `msg` independently.
   - Every deterministic external/pure vector is also reproduced through `sign_ctx_deterministic`
     and through `compute_mu` + `sign_extmu_deterministic`; every keyGen vector also checks
     `pk_from_sk(sk) == pk`.
   The parser validates every hex length against fixed buffer caps before decoding, and all
   lengths against the parameter set before use. **Status: all 228 vectors pass.**
3. **Project Wycheproof** — https://github.com/C2SP/wycheproof `testvectors_v1/`, commit
   `cb2308fa39a7451e03405ef4796d62dc9924d82d`: all nine ML-DSA files
   (`mldsa_{44,65,87}_{sign_seed,sign_noseed,verify}_test.json`, 1138 tests), converted by
   `tools/wycheproof/convert_mlkem_mldsa.py` to `tests/kat/mldsa/wycheproof_*.txt` (9.6 MB; licence
   Apache-2.0, `LICENSE.wycheproof` there; source files, SHA-256, format and the meaning of every
   check in `tests/kat/mldsa/README.md`). Applied as `doc/mldsa.md` of Wycheproof describes:
   - sign_seed: `keypair_internal(xi)` must give the public key of the group; sign_noseed:
     `pk_from_sk(sk)` must give it.
   - Every signing test without `rnd` runs `sign_ctx_deterministic` with a failing RNG installed,
     the one test per file with `rnd` runs the hedged `sign_ctx` with rnd delivered by the RNG
     hook; both also run `sign_internal` on M'. The signature must equal the vector and verify
     (`verify_ctx`, `verify_internal`, `verify` for an empty context); `compute_mu` must equal `mu`;
     `sign_extmu_deterministic` / `sign_extmu` on `mu` must give the same signature and
     `verify_extmu` must accept it. Tests with the flag `Internal` have only `mu`.
   - A context of 256 bytes must be refused by `sign_ctx_deterministic`, `sign_ctx`, `compute_mu`
     and `verify_ctx` (zeroized signature, `siglen` 0).
   - verify: 77 / 79 / 71 valid signatures must verify; 99 / 127 / 166 invalid ones must not
     (modified signatures, invalid hint encodings, infinity-norm violations, zero public key,
     signatures of a wrong length, contexts of 256 bytes).
   1111 tests are run and pass. The other 27 have a seed, secret key or public key of a wrong
   length (per set 3 + 2 + 4); the C functions have no length arguments for keys, so these are
   counted as not applicable (the Python tests run all of them, the Rust tests all but the
   seeds). The test fails unless run + not applicable equals `numberOfTests` of each file.
   The two `InvalidPrivateKey` tests per sign_noseed file (s1 or s2 out of range) expect signing
   to fail. The test requires every signing function to refuse these six keys (error, zeroized
   output, no random byte drawn) and `pk_from_sk` to reject them. Before the range check was
   added the signing functions returned a signature for them.
4. Deterministic / HashML-DSA / external-mu / `pk_from_sk` behaviour per set: all 12 pre-hash ids
   round trip; wrong OID, wrong digest length, unknown id (0, 13, -1), pure-vs-pre-hash and
   internal domain separation, 256-byte context rejected; external-mu signatures verify as pure and
   vice versa; `pk_from_sk` rejects a modified rho / tr / t0 and an out-of-range s1; RNG failure is
   propagated by `hash_sign_digest` and `sign_extmu` with wiped outputs, and the deterministic
   functions work with a failing RNG. Signing with an s1 / s2 coefficient out of range: the
   stored values 2*eta + 1 and the largest one the encoding holds, at the first and last
   coefficient of s1 and of s2, are refused by all eight signing functions; 2*eta and 0 are
   accepted; a modified t0 is not refused by signing.
5. The whole test also passes with `-DNC_MLDSA_KEYGEN_PCT=ON`.
6. **Both builds.** Where the native build is selected, `test_mldsa` runs items 1 to 4 twice:
   on the automatic selection (native) and with the native build's CPU features removed by the
   test mask of `nc_common` (portable); every ACVP and Wycheproof vector must give its expected result on both.
   Then a differential test feeds the same inputs to both builds, per parameter set 10 message
   lengths around the SHAKE256 rate (0, 1, 135, 136, 137, 271, 272, 273, 1000, 4096 bytes) and
   context lengths 0 to 255: key generation from a seed, five signing functions
   (`sign_ctx_deterministic`, hedged `sign_ctx` and `hash_sign_digest` with a fixed rnd,
   `sign_extmu_deterministic`, `sign_internal`) and `pk_from_sk` must give identical bytes, and
   each build must accept the other build's signatures and reject a modified signature and a
   modified public key. The program prints which build the automatic selection took and fails
   if, with `NC_MLDSA_NATIVE` on, GCC or clang, x86-64 or AArch64, the native build is missing
   from the library. CTest `mldsa_cpu_env` runs the program with `NC_CPU_DISABLE=avx2,asimd`:
   the automatic selection must then be the portable build. CTest `mldsa_bench`
   (`tests/bench_mldsa.c`) times both builds (section [Running times](#running-times)); CTest
   `mldsa_asm_proved` checks the assembled bytes against the proofs (Linux, see above).

## Constant time (`tests/ct/ct_check mldsa44|mldsa65|mldsa87`, keygen + sign)

The functions added later (`sign_ctx_deterministic`, `hash_sign_digest*`, `sign_extmu*`,
`pk_from_sk`) are not separate `ct_check` targets (they are the `mldsa<nn>_ext` targets).
The range check of s1 and s2 that every signing function runs first (added 2026-12-20) was
checked on these and on the `mldsa<nn>` targets: Valgrind 3.20, GCC 12.5, normal mode 0 errors
on all six; strict mode shows, in the wrapper, only the one branch on the verdict per signing
call (`docs/CT_EVIDENCE.md` section 7). The signing variants run the same
`mld_sign_signature_internal` as `sign` (they differ only in how the public M' / mu and rnd are
formed); `compute_mu` handles public data only; `pk_from_sk` adds the one declassification
listed in the table. The results below were measured before these functions were exposed.

Secrets: ξ (poisoned RNG) and sk; rnd for hedged signing is poisoned too. Upstream's own
declassification hooks (routed through `NC_CT_DECLASSIFY`) mark as public only:

| Site | Value | Justification |
|------|-------|---------------|
| `sign.c` keygen / sign | ρ | first field of pk (FIPS 204 Alg. 22 pkEncode) |
| `sign.c` keygen | pk | public output of Alg. 1/6 |
| `sign.c` `z_invalid` | reject bit of Alg. 7 line 23 (‖z‖∞ check) | rejection decision / iteration count may leak; the rejected z is never declassified and is wiped (§3.6.3). Upstream: [Round3_Spec §5.5] |
| `sign.c` `challenge_bytes` | c̃ (Alg. 7 line 15) | random-oracle output of a fresh commitment; part of the signature when accepted [Round3_Spec §5.5] |
| `sign.c` `w0_invalid`, `h_invalid` | reject bits of Alg. 7 lines 23 (r0) and 28 (ct0) | evaluated only after z was accepted; FIPS 204 §6.2 allows the [Round3_Spec §5.1] formulation |
| `sign.c` `w0`, `w1_packed` (accepted attempt only) | computable from (σ, pk); t0 not secret (FIPS 204 §6.1) |
| `sign.c` `sig` | σ, output of Alg. 7 line 33 |
| `sign.c` verify `cmp` | Boolean output of Alg. 8 |
| `poly_kl.c` `t_valid` | per-nibble rejection in RejBoundedPoly (Alg. 31/15) during keygen s1/s2 sampling | reveals which positions of the SHAKE256 stream were rejected, not accepted coefficients (upstream comment) |
| `nc_mldsa.c` `nc_mldsa_sk_range_ok`, `bad` | 1 bit: "a coefficient of s1 or s2 in sk is outside [-eta, eta]", evaluated by every signing function before anything else | it is the return value of the signing call, which fails for such a key and for no other; every key made by key generation passes, so for a well-formed key the bit is the constant 0 and says nothing about it. The differences 2*eta - value are accumulated without branching; nothing else of the check is marked |
| `sign.c` pk_from_sk `check`, pk | Boolean result of the secret-key validation and the recomputed public key (`nc_mldsa_<ps>_pk_from_sk`) | the comparisons of t0 / tr and the range checks are accumulated without branching; only the verdict and pk (zeroized on failure) are public |

No division/modulo on secrets (upstream uses Barrett/Montgomery and constant-time selects).
Results (Valgrind memcheck, gcc 15.2 -O2, WSL Ubuntu): **normal mode 0 errors** for mldsa44/65/87.
**Strict mode** (declassifications ignored) reports only branches/addresses at the sites above:
ExpandA rejection (`poly.c` rej_uniform, from ρ), RejBoundedPoly (`poly_kl.c` rej_eta, `t_valid`),
SampleInBall (`poly_kl.c`, from c̃), the three reject branches in `sign.c` (z, r0, ct0) and
hint packing (`packing.c` pack_sig_h / `rounding.h` make_hint, from w0/w1 of the accepted attempt),
plus the return value derived from them — no finding outside the declassified values.
These targets force the portable build since the native backends exist.

**Native build** (`ct_check mldsa<nn>_native`, `mldsa<nn>_ext_native`; full record in
`docs/CT_EVIDENCE.md` section 10). Two more upstream markings are active there:

| Site | Value | Justification |
|------|-------|---------------|
| `native/x86_64/meta.h` (x86-64), `native/aarch64/meta.h` (AArch64): `rej_uniform_eta2_native`, `rej_uniform_eta4_native` | the SHAKE256 output block from which s1 / s2 are sampled (secret), for the duration of the assembly call; the accepted coefficients are marked secret again afterwards | upstream's HOL Light proof that the routine's event trace depends only on the public pointers and the accept/reject pattern (upstream `SOUNDNESS.md`, "Rejection sampling"); memcheck cannot check that, so these two routines are not covered by Valgrind |

Results on x86-64 (Valgrind 3.20, `-O2 -g`): **normal mode 0 contexts** for the six native targets
with GCC 12.5 and with clang 22.1, and again with GCC 12.5 on the tree with the range check.
**Strict mode** (GCC 12.5, tree with the range check): 124 / 129 / 132 contexts (`_ext`: 159 /
164 / 167), all at the sites of the portable list above (including the one branch on the
range-check verdict per signing call) or in the three assembly rejection samplers; none in the
other assembly routines. AArch64: measured on shared GitHub runners in run
[50981586864](https://github.com/dcasota/libnewciphers/actions/runs/50981586864) of the workflow
`ct-evidence`: Valgrind 3.28.1 on a Neoverse-N2, normal mode, zig 0.17.1 and GCC 13.3, **0 contexts**
for the six native targets (they print `ML-DSA build: AArch64 Neon`); dudect, ML-DSA-65 signing with
the Neon build on a Neoverse-N2, an Apple M1 and a Cobalt 100, nothing flagged at 2,000 and 10,000
measurements (largest max|t| 2.70). No strict mode, no marking audit and no dedicated machine on
AArch64 (`docs/CT_EVIDENCE.md`, sections 1a and 5e).
