# FAEST in libnewciphers

FAEST is a VOLE-in-the-head signature scheme whose security rests on AES (or Even-Mansour
built from AES). NIST advanced it to round 3 of the Additional PQC Signatures process
(NIST IR 8610).

## Upstream

- Source: **faest-ref v3.1.0**, https://github.com/faest-sign/faest-ref, tag `v3.1.0` (signed
  annotated tag, object `95d89328a4fa5c077864b40e1d02d042efe42292`), commit
  `859768a9393e0f007c0ebf3840c11fea1ac4bfc2` of 2026-12-19, the head of `main` on the day of the
  import (2026-12-20). A final GitHub release, not a pre-release. The tag `nist-submission-v3.1.0`
  names the same commit. Reference implementation of **FAEST specification v3.0**, the same
  specification as the round-3 package this directory held before.
- What was copied: the submission package attached to that release,
  `faest-v3.1.0-submission-package.zip`
  (SHA-256 `8e1aceffe956a7c9a61125d02ead2d6dd23a3eb6c4b47d835fd03ba1519a7992`, equal to the
  digest GitHub shows for the release asset), directory `Reference_Implementation/faest_<ps>/`.
  The package is used, not a checkout, because it contains the files that faest-ref generates
  at build time with meson and a C++ program (`parameters.h`, `faest_aes_*.c`,
  `faest_<ps>.c/.h`, `tables_*.h`).
- How the package was checked against the tag (2026-12-20, nothing of it was executed):
  - every file of `faest_128f/` that exists in the repository at `v3.1.0` is byte-identical to
    it (85 files; the `sha3/` files are those of `sha3/` and `sha3/opt64/` of the repository),
    except the package's own `README.md`;
  - the shared files are identical in all 12 parameter-set directories of the package;
  - `faest_aes_128/192/256.c`, the 12 `faest_<ps>.c` and the 12 `faest_<ps>.h` are identical
    to the tag's templates (`faest_aes.c.in`, `faest_param.c.in`, `faest_param.h.in`) with the
    values of the tag's `meson.build` substituted, and the 228 values of `parameters.h` are
    the values of `meson.build`;
  - the eight `tables_*.h` were **reproduced** on 2026-12-22 and are byte-identical to the
    vendored files. They are written by the tag's `tables/vole_mult_tables.cpp`. How: a fresh
    clone of the tag in an empty directory (Linux, GCC 12.5; `git clone --branch v3.1.0
    --depth 1`, `HEAD` = `859768a9393e0f007c0ebf3840c11fea1ac4bfc2`); `parameters.h`, which
    the generator includes and upstream writes with meson, written into the clone from the
    values of the tag's `meson.build` (231 macros, equal to the vendored `parameters.h`);
    then

    ```sh
    g++ -std=c++17 -O2 -o vole_mult_tables tables/vole_mult_tables.cpp   # no warning
    for p in 128s 128f 192s 192f 256s 256f em_192s em_192f; do
      ./vole_mult_tables --preset $p --emit-c tables_$p.h && cmp tables_$p.h <repo>/src/faest/upstream/tables_$p.h
    done
    ```

    SHA-256 of the generator source: `be86cf83d69aa0eb8be73837d5bb0497df522f94e88c00a8f0d57cbf2094e241`.
    SHA-256 of the generated and of the vendored file, equal in every case:

    | File | SHA-256 |
    |---|---|
    | `tables_128s.h` | `28953c2bd37c8979a3a357b548f4acb867ea484b280a4d2f50e3e26c588a9fce` |
    | `tables_128f.h` | `a06d9a8a5913a8ffc5aad7293bd4e2c18561e693134ed19131c42048b90dce0a` |
    | `tables_192s.h` | `b2cac35f35453b9ecc50ab675ef9fa10bd46f7d937fd8ac92a9d3aa56591ba66` |
    | `tables_192f.h` | `f455b997ee96e6db60138457abc17578e4039b0ae8818491786e50ee4235ba24` |
    | `tables_256s.h` | `0bb03db65a183d4b104140c02f25cb4823c6fae0598ea1265e8faf7b12db4cfd` |
    | `tables_256f.h` | `3ae658672cdee566963922b7a86d0acc922c4557f30b28f357ca09ba824b460d` |
    | `tables_em_192s.h` | `6b8c0986b2bcdcce0df3dd4b37a2c2d4a6a6a7fd358f5eb7f2842e3d0e4be3ae` |
    | `tables_em_192f.h` | `e6816bfeda61556af03b7efb1d6489c2edd31638ab254af04cb8eb32557a0ab2` |

    So every file under `upstream/` is now either identical to the tag or reproduced from it.
- Known answers: the twelve `PQCsignKAT_faest_<ps>.rsp` of the v3.1.0 package have the same
  SHA-256 as those of the NIST round-3 package (`FAEST_round3.zip`,
  SHA-256 `cd3d2228db4244a825e8931daf90c1ca6f795184339358f1b32c4f14fd64bc48`, which matched
  faest-ref `v3.0.0`). The update changes no signature, key or parameter.
- Homepage: https://faest.info
- License: MIT (`LICENSE` and `AUTHORS` are copied from the tag; against v3.0.0 only the
  copyright years changed, "2023" to "2023-2026"). The bundled Keccak is XKCP `opt64` (public
  domain / CC0, as before). The NIST `rng.c` is not used; `tests/test_faest.c` has its own
  CTR_DRBG.
- Upstream changes taken with this update (faest-ref `CHANGELOG.md`, 3.0.1 to 3.1.0), as far
  as they concern this library: ARMv8 AES for PRG and OWF; AES-NI for the EM-192/256 OWF;
  VAES; SSE2, AVX2+PCLMULQDQ and NEON field arithmetic with run-time dispatch (3.1.0; 3.0.3
  and 3.0.4 select the field arithmetic at compile time); NEON bit-matrix transpose; lower
  memory use; secrets cleared from more buffers and from the stack (3.0.1, 3.0.4, 3.1.0 #42);
  a workaround for clang turning masks made from secret bits into branches (3.0.4 #36);
  32-bit length overflows (3.0.4 #38); allocation and AES-backend failures are returned as
  errors (3.1.0); **signing refuses a secret key that breaks the key-generation rule**
  (3.1.0 #41; before, it returned 0 and a signature that does not verify); the unpacked-key
  API is gone (3.1.0 #40; this library never exposed it).
- Why 3.1.0 and not an older tag: see "Choice of the upstream version" at the end.

## Parameter sets

Every set is built from the same shared core, which selects parameters at runtime through
`instances.c`.

| API suffix | Name | Level | pk | sk | sig |
|---|---|---|---|---|---|
| `128s` | FAEST-128s | L1 | 32 | 32 | 4066 |
| `128f` | FAEST-128f | L1 | 32 | 32 | 5170 |
| `192s` | FAEST-192s | L3 | 48 | 40 | 9410 |
| `192f` | FAEST-192f | L3 | 48 | 40 | 11738 |
| `256s` | FAEST-256s | L5 | 48 | 48 | 16626 |
| `256f` | FAEST-256f | L5 | 48 | 48 | 20856 |
| `em_128s` | FAEST-EM-128s | L1 | 32 | 32 | 3466 |
| `em_128f` | FAEST-EM-128f | L1 | 32 | 32 | 4170 |
| `em_192s` | FAEST-EM-192s | L3 | 48 | 48 | 7874 |
| `em_192f` | FAEST-EM-192f | L3 | 48 | 48 | 9818 |
| `em_256s` | FAEST-EM-256s | L5 | 64 | 64 | 14554 |
| `em_256f` | FAEST-EM-256f | L5 | 64 | 64 | 18084 |

The API lives in `include/nc_faest.h`. Each set has

- `nc_faest_<ps>_keypair(pk, sk)`,
- `nc_faest_<ps>_sign(sig, &siglen, m, mlen, sk)`: detached, randomized (`lambda/8` fresh random
  bytes `rho`), fixed signature length,
- `nc_faest_<ps>_sign_with_randomness(sig, &siglen, m, mlen, sk, rho, rholen)`: FAEST.Sign with
  caller-supplied `rho` of any length (deterministic for fixed inputs; `rholen = 0` is the
  deterministic variant of the specification; no RNG use),
- `nc_faest_<ps>_verify(sig, siglen, m, mlen, pk)`,
- `nc_faest_<ps>_validate_keypair(pk, sk)`: checks the key-generation rule on the OWF key and that
  `pk` belongs to `sk`. Both signing functions refuse a secret key that breaks the
  key-generation rule (`NC_ERR`, output wiped), but they do not check that the public key
  belongs to it, so call this for keys that come from storage or from another party.

All functions return 0 on success. `keypair` and `sign` fail (and wipe their outputs) if the random
number generator fails; every function fails cleanly if a heap allocation fails (see below).

Not exposed: upstream's `faest_<ps>_sign_deterministic` (`sign_with_randomness` with `rho` =
`lambda/8` zero bytes; pass that `rho` yourself) and `faest_<ps>_clear_private_key`
(`nc_memzero`).

## Backends

What is compiled is written down in `nc_compat/config.h` (it takes the place of the `config.h`
that upstream's meson build generates) and in `CMakeLists.txt`:

| | x86-64 | AArch64 (little-endian) | any other target |
|---|---|---|---|
| AES of PRG, OWF and witness | AES-NI with AVX2, AES-NI (VAES only with `NC_FAEST_VAES`) | ARMv8 AES | - |
| XOR and bit-matrix transpose helpers | AVX2, SSE2 | NEON | - |
| Field arithmetic, prover, verifier, VOLE and leaf hash | `avx2` (AVX2 + PCLMULQDQ), `sse2` | `neon` | - |
| Portable code, always in the library | C AES (Windows: CNG, see below), C helpers, `u64` fields | the same | the same |

- **Selection is at run time, by the shared CPU feature module of the library**
  (`src/common/nc_cpu.h`). FAEST has no detection code of its own: upstream's `cpu.c` is in
  the tree unmodified and is not compiled, and `nc_faest_cpu.c` answers upstream's one
  question, `cpu_supports()`, from `nc_cpu`. The mapping of upstream's capability bits is
  SSE2 → `sse2`, AVX2 → `avx2` (which `nc_cpu` reports only if the operating system saves the
  YMM state, XGETBV), AES-NI → `aes`, PCLMULQDQ → `pclmulqdq`, VAES → `vaes`, NEON → `asimd`,
  ARMv8 AES → `aes`; AVX-512, VPCLMULQDQ and GFNI are answered "no". Nothing is cached in
  FAEST: upstream's once-only choice of the field backend (made in a constructor) is replaced
  by a choice at every call (`upstream/field_dispatch.c`, marked change). Therefore the
  environment variable **`NC_CPU_DISABLE`** and the test mask of `nc_cpu` apply to FAEST at
  once, as `docs/CONVENTIONS.md` requires: `NC_CPU_DISABLE=avx2` gives the SSE2 field
  arithmetic and AES-NI, `NC_CPU_DISABLE=aes` the C AES (Windows: CNG), `NC_CPU_DISABLE=all`
  the completely portable code. No file is compiled with `-maes` or
  `-mavx2` except the objects of the `avx2` field backend (`-mavx2 -mpclmul`), which are only
  entered after the CPUID check; everything else carries per-function target attributes. The
  library therefore runs on a processor without any of the extensions.
- **`__builtin_cpu_supports()` is not used.** Upstream uses it where it expects it to work,
  and with zig 0.17.1, the compiler of the release binaries, it always answers 0 on x86-64
  Linux: the library would silently run its portable code. `upstream/cpu.h` (marked change)
  routes every check to `cpu_supports()`.
- **Not compiled:** upstream's AVX-512F / AVX-512BW / VPCLMULQDQ field and helper code and
  its GFNI transpose. Valgrind cannot execute these instructions, so the constant-time check
  of this library could not cover them, and no test machine of the project is guaranteed to
  have them. The files are in `upstream/` unmodified (`fields_avx512.*`); there is no switch
  for them. Also not compiled: the `vector` field backend (GCC vector extensions), 32-bit x86
  and 32-bit ARM code (those targets get the portable code), the OpenSSL and liboqs code
  paths, XKCP Keccak variants other than `opt64`.
- **CMake option `NC_FAEST_VAES`** (default `OFF`): also builds upstream's 256-bit VAES code
  for the AES of PRG and OWF on x86-64, selected at run time before AES-NI. It is off by
  default because it cannot get constant-time evidence here: Valgrind 3.20 presents a
  processor without VAES (under it the library reports `aes=aesni+avx2` on a machine where
  it reports `aes=vaes` natively), so no `ct_check` target can execute this code, and
  `docs/CONVENTIONS.md` allows a default-on path only with such a target. Functional
  evidence with the option on: the complete FAEST test (known answers with VAES, and every
  other implementation forced) passed on one machine, a Core i9-13905H, on 2026-12-20, with
  MinGW GCC 13.2, with zig 0.17.1 for Windows, and with GCC 12.5 on Linux. It is not built by
  the release workflow, so the release binaries do not contain it. **This code has no timing
  evidence of any kind** (no Valgrind run, no dudect run), and the reason is the tool, not a
  finding: the Valgrind in use lacks VAES. Do not switch the option on where timing matters.
  State on 2026-12-22: a newer, pinned Valgrind is proposed for the project (pull request 2,
  branch `ct-arm64`) and is not merged; until a Valgrind that reports VAES is in use, this
  stays as it is, and so does the gap for `faest_192f` with the AVX2 field arithmetic on the
  release compiler (`docs/CT_EVIDENCE.md`, section 8).
- **Windows CNG:** on Windows, upstream's fallback AES for a processor *without* AES
  instructions is CNG (`BCryptEncrypt`, AES-ECB), not its C AES; `bcrypt` stays a link
  dependency for that reason. With faest-ref 3.0.0 this was the AES of every arm64 Windows
  machine. Now it is only reached on a Windows machine whose processor has neither AES-NI nor
  ARMv8 AES; the tests force it on every Windows run.
- **CMake option `NC_FAEST_HWACCEL`** (default `ON`): `OFF` builds the portable code only.
  The default is `ON` under the rule of `docs/CONVENTIONS.md`: (1) run-time selection with a
  portable constant-time fallback, see above; (2) and (4) `tests/test_faest.c` forces every
  implementation the build contains and the processor can run and compares the official
  known-answer records byte for byte, see "KAT status"; (3) and (4) the constant-time targets
  of `tests/ct/ct_check.c` exist for the library's own selection and, with the suffixes
  `_portable`, `_sse2`, `_avx2`, for forced implementations. What was actually run under
  Valgrind, and on which processors, is in `docs/CT_EVIDENCE.md`; nothing was run on ARM.
- **Test selectors:** `nc_faest_internal.h` (private, not installed) lets test programs force
  a field backend and an instruction set level and ask which implementation the next call
  uses. They can only remove capabilities, and they act after `nc_cpu`: what `NC_CPU_DISABLE`
  or the test mask of `nc_cpu` removed is gone for them too.

## Changes from upstream

`upstream/` holds the package's sources; no generator runs at build time. Every change inside
an upstream file is marked with a comment that starts with `libnewciphers:`.

Changed files (7 marked changes in 4 shared files, 3 in each of the 12 `faest_<ps>.c`):

| File | Change | Why |
|---|---|---|
| `cpu.h` | one block at the end redefines every `CPU_SUPPORTS_*` macro as a call of `cpu_supports()`, and as 0 for AVX-512, GFNI, VPCLMULQDQ | no `__builtin_cpu_supports()` (zig); one detection for the whole library; a mask can switch every path off; the code that is not compiled is never selected |
| `cpu.c` | **unmodified and not compiled.** `nc_faest_cpu.c` (a libnewciphers file) provides `cpu_supports()` instead | upstream's CPUID / `getauxval` code would be a second detection next to `nc_cpu`, would ignore `NC_CPU_DISABLE`, and detects nothing on macOS/arm64 and with MinGW compilers on Windows/arm64. (Until 2026-12-22 this file was compiled with local changes for these two platforms.) |
| `field_dispatch.c` | `faest_get_field_backend()` chooses at every call, through `cpu_supports()`, asks for SSE2 and NEON instead of assuming them, and honours the override `nc_faest_field_force`; upstream's cached choice and its constructor are compiled out | the masks of `nc_cpu` must take effect at once and must reach the portable backend; test selector |
| `aes.c` | Windows CNG backend: a block count that the 32-bit `ULONG` length would truncate is an error; `const` dropped explicitly for `BCryptEncrypt` | kept from the previous import; upstream still multiplies into a `ULONG` |
| `aes.c` | `w_out` in `aes_extend_witness_7` is declared unconditionally (was under `!NDEBUG`) | kept from the previous import; `assert()` is always checked in this build |
| `macros.h` | `faest_declassify()` goes through `NC_CT_DECLASSIFY` (`include/nc_ct.h`) | kept from the previous import: one switch for normal / strict / audit mode |
| `faest_<ps>.c` (12) | key generation: the restart flag is marked public | upstream 3.0.0 marked it (`done`); 3.1.0 branches on the result of `faest_validate_owf_key()` without a marking |
| `faest_<ps>.c` (12) | `validate_keypair`: the two verdicts (`malformed`, `differ`) are computed without branching and marked public | kept from the previous import (`docs/CT_DECLASSIFICATIONS.md`) |

Not copied from the package: `randomness.c` (`nc_faest.c` provides `rand_bytes()` on top of
`nc_randombytes()`, so the randomness hook of `nc_common` applies), `crypto_sign.c/.h`,
`api.h`, `compat_aligned_alloc.c` (the tracked heap provides `aligned_alloc`), the `Makefile`,
`README.md`, `NIST-KATs/` and `tests/`.

Changes of the previous import (v3.0.0) that are **no longer made**, each because upstream
now does it:

- The OpenSSL (EVP) PRG backend was cut out of `aes.c`. It is back, unmodified, and never
  compiled (`HAVE_OPENSSL` is not defined), like the liboqs code next to it: a smaller
  difference from upstream.
- `aes.c` (`generic_prg`, `aes_extend_witness_7`) and `owf.c` released the AES context before
  a failed `assert()` ended the call. Upstream now returns the error and releases the context
  itself.

Namespacing: `nc_faest_namespace.h` is force-included into every object (`-include`). It renames
every non-static upstream symbol to `nc_faest_<name>`: the symbols of the objects that are
compiled once, and the symbols of the field backends, which upstream already prefixes with
`faest_<backend>_` (`upstream/field_backend_namespace.h`) and which become
`nc_faest_faest_<backend>_<name>`. Checked with `nm -g --defined-only` on builds for all six
release platforms: every global symbol starts with `nc_faest_` (on Windows also
`.refptr.nc_faest_*`).

## Failure handling

Upstream 3.1.0 has an error path of its own: allocations and AES-backend calls are checked,
errors are returned and stack buffers are cleared on the way out. libnewciphers adds:

- `nc_faest_namespace.h` redirects `malloc` / `calloc` / `aligned_alloc` / `free` of the upstream
  sources to a tracked heap in `nc_faest.c` (`HAVE_ALIGNED_ALLOC` is defined so that upstream's
  `faest_aligned_alloc` goes there too). Every block is wiped when it is freed; blocks that a
  call still holds when it returns are wiped and released by the API function.
- A failed allocation is handed to upstream as `NULL` and takes upstream's error path. (With
  v3.0.0, which had no error path, it ended the call with `longjmp()`.)
- `nc_compat/assert.h` shadows `<assert.h>` for this target: a false `assert()` condition calls
  `nc_faest_fail()` in every build type, which ends the API call with `longjmp()`; the API
  function then wipes its outputs and returns `NC_ERR`. The 15 `assert()` conditions of the
  compiled upstream code (13 on x86-64; two more in the ARMv8 AES key schedule) test public
  values (bit widths, the alignment of an output pointer, block and key sizes, a length
  derived from the parameter set, indices derived from the public challenge), so no
  secret-dependent branch is added.
- `rand_bytes()` failures set a per-call flag that turns the result into `NC_ERR` with wiped
  outputs.

The state of a call is per thread (`_Thread_local`); FAEST shares nothing between threads.
(The detected processor features are cached by `nc_cpu`, in one atomic word; FAEST keeps no
copy and no selected backend.)

`tests/test_faest.c` makes **every single** allocation of a signature and of a verification
fail in turn (GNU ld `--wrap=malloc`, no hook in the library) for the six "f" sets, with the
library's own field backend and with the portable one, and checks the error return, the wiped
output and that no block is leaked. Since a failed allocation now reaches upstream as `NULL`,
this test is also what shows that upstream checks every allocation on these paths.

## KAT status

`tests/kat/faest/PQCsignKAT_faest_<ps>.rsp` holds the first 5 records of each of the 12 official
known-answer files (cut after record 4, 1.3 MB in total; the official files have 100 records
and 38 MB). They are unchanged by this update; the official files of the v3.1.0 package and
of the round-3 package are the same files (see "Upstream").

`tests/test_faest.c` runs the NIST AES-256 CTR_DRBG, with a portable AES in the test only, and

- regenerates these 5 records per parameter set and compares them byte for byte with the stored
  file, i.e. seed, message, public key, secret key and signed message field by field. A mismatch
  is reported with record number and field name. The SHA-256 of each stored file is compared with
  the digest of the same prefix of the official file. **All 12 match.**
- repeats that comparison with every other implementation that the build contains and the
  processor can run, forced through `nc_faest_internal.h`: each field backend, each instruction
  set level below the processor's, and the completely portable code. With upstream's C AES
  (any non-Windows machine, forced) it regenerates the first record of the six "f" sets only,
  because that AES is slower by two orders of magnitude.
- with `NC_FULL_KAT=1` in the environment regenerates all 100 records of every file and compares
  the SHA-256 of the text with the SHA-256 of the complete official file.
- with `NC_FAEST_REQUIRE_HW=1` in the environment (set by the release workflow) fails if the
  library did not select hardware AES and a SIMD field backend.
- masks features in the shared CPU feature module (`nc_cpu_internal_set_mask`) and checks
  that FAEST follows at once and reproduces the same records: AES masked (the selection must
  be the C AES or Windows CNG), AVX2 masked (x86-64: no AVX2 and no VAES in the selection),
  everything masked (the selection must be `fields=u64 aes=c|cng simd=c`), and the selection
  must be the original one after the mask is removed.
- as `test_faest cpu-env` (ctest name `faest_cpu_env`) puts `NC_CPU_DISABLE=all` into its
  environment before the first call into the library: the library's own selection must then
  be the portable code, and it must reproduce the known answers. Both checks run on every
  platform of the pull-request and release workflows.
- if the library's *own* AES is upstream's C AES (a build with `-DNC_FAEST_HWACCEL=OFF`, or a
  processor without AES instructions; not on Windows), announces a **reduced run**: only the
  six "f" sets, one key pair in the round trip, the first known-answer record, the
  allocation-failure test for two sets. The six "s" sets are then **not tested**.
  `NC_FAEST_SLOW=1` in the environment runs everything (hours). Checked on 2026-12-20 with
  `-DNC_FAEST_HWACCEL=OFF`: GCC 12.5 on Linux (reduced run, passed in 3 min 34 s) and MinGW
  GCC 13.2 (complete run with Windows CNG, passed in 3 min 48 s).

Also tested for every set: round trip; altered message, altered signature (six positions),
truncated and empty signature and wrong public key are rejected; `sign_with_randomness` is
deterministic, does not touch the RNG and reproduces the KAT signature when given the DRBG output
that `sign` would draw; `validate_keypair`; signing with a secret key that breaks the
key-generation rule fails and wipes the output; RNG failure on each RNG call; NULL arguments;
allocation failure (see above).

## Performance and memory

One run on the development machine (Core i9-13905H, one thread, Linux under WSL2, GCC 12.5,
`Release`, 2026-12-20, load average about 1; mean of 20 operations, message of 32 bytes). Not
a benchmark; it shows the order of magnitude and what the selection is worth.

| Set | sign | verify | peak heap, sign | peak heap, verify |
|---|---|---|---|---|
| 128s | 17.3 ms | 12.3 ms | 2.4 MB | 0.7 MB |
| 128f | 2.0 ms | 1.4 ms | 0.3 MB | 0.1 MB |
| 192s | 54.8 ms | 41.8 ms | 6.8 MB | 2.1 MB |
| 192f | 10.6 ms | 6.9 ms | 0.9 MB | 0.3 MB |
| 256s | 81.4 ms | 52.0 ms | 12.9 MB | 3.4 MB |
| 256f | 7.2 ms | 5.6 ms | 1.5 MB | 0.5 MB |
| em_128s | 10.0 ms | 7.6 ms | 2.0 MB | 0.6 MB |
| em_128f | 1.7 ms | 1.2 ms | 0.2 MB | 0.1 MB |
| em_192s | 22.6 ms | 19.6 ms | 6.5 MB | 2.0 MB |
| em_192f | 3.3 ms | 2.4 ms | 0.7 MB | 0.2 MB |
| em_256s | 48.0 ms | 49.6 ms | 10.7 MB | 3.2 MB |
| em_256f | 7.2 ms | 9.2 ms | 1.2 MB | 0.4 MB |

That is the library's own selection on this machine (`fields=avx2 aes=aesni+avx2 simd=avx2`).
The same build with other implementations forced, signing: SSE2 fields with AES-NI
(`fields=sse2 aes=aesni simd=sse2`) 8 ms (em_128f) to 203 ms (256s); portable fields with
the same AES (`fields=u64`) 10 ms to 394 ms; **with upstream's C AES** (one operation per set,
on the same machine under heavier load) 0.66 s (em_128f) to 80 s (256s). The previous import
(faest-ref 3.0.0 with AES-NI) needed 43 ms (128f) to 270 ms (256s) per signature on this
machine, as measured before the update (`docs/CT_EVIDENCE.md`, section 5a).

Heap: 24 to 55 allocations per signature in most runs (the number varies from signature to
signature; 134 were seen once), 15 or 16 per verification. The peak is the sum of the sizes
passed to `malloc` and is the same for every implementation to within a few percent.
Stack: the largest frame of any function of the library is 3.6 kB (`-fstack-usage`, GCC 12.5, `-O3`:
the provers of the field backends; 564 functions looked at), the working memory is on the heap.

The complete test (`ctest -R faest`): 63 s to 123 s in four runs on this machine with MinGW
GCC 13.2, depending on what else was running; on the
GitHub runners of the release workflow 40 s to 93 s, of which 38 s to 64 s are the two passes
with the C AES on the non-Windows runners (`tools/release/README.md`).

## Constant-time

With `-DNC_CT_TESTING=ON` the CMake file defines upstream's `WITH_VALGRIND`, and
`upstream/macros.h` (marked change) maps upstream's `faest_declassify()` to `NC_CT_DECLASSIFY`.
Eight values are marked public, seven in each `faest_<ps>.c` and one in `faest_impl.c`;
`docs/CT_DECLASSIFICATIONS.md` lists them with the reason for each:

- by upstream: the OWF input and the OWF output (together the public key), the public key
  itself, `chall_3` (the Fiat-Shamir challenge that is written into the signature; grinding,
  `decode_all_chall_3` and every index of `bavc_open` are functions of it), and, new in 3.1.0,
  the verdict "the OWF key breaks the key-generation rule" with which signing refuses a key;
- by libnewciphers: the restart flag of key generation (the same rule, for a candidate key that
  is thrown away; upstream marked it in 3.0.0 and no longer does), and the two verdicts of
  `validate_keypair`.

Evidence (`docs/CT_EVIDENCE.md`, section 8, all on x86-64, 2026-12-20): the `ct_check` targets
`faest_128s`, `faest_128f`, `faest_em_128s`, `faest_em_128f`, `faest_192f`, `faest_256f`,
`faest_em_192f`, `faest_em_256f` and `faest_128f_ext` (RNG output, secret key and `rho`
poisoned) are clean under Valgrind with the implementation the library selects there
(AES-NI with AVX2, AVX2 helpers, AVX2 + PCLMULQDQ fields), and so are the targets that force
the SSE2 implementation (`_sse2`) and the completely portable one (`_portable`). In strict
mode, which ignores the markings, all reports are at the branches and copies that depend on
the marked values; none is in the AES code, the field arithmetic, the PRG, the VOLE or the
hash code. These runs were made with GCC 12.5. With the release compiler (zig 0.17.1, normal
mode) the same targets are clean with one gap: `faest_192f` with the AVX2 field arithmetic
does not run to its end, because Valgrind 3.20 does not know an instruction that clang emits
there, so this path has a Valgrind result with GCC only. dudect on `faest_128f_sign` (MinGW
GCC 13.2, up to 20,000 measurements) shows nothing.

AES: upstream's C AES computes the S-box arithmetically (`bf8_inv` = x^254 by masked
shift-and-add multiplications in GF(2^8)), without tables or secret-dependent branches; it is
what the `_portable` targets run. The AES-NI and ARMv8 AES code uses the AES instructions.
On Windows without AES instructions the AES is CNG's.

Not covered: the ARM code (no Valgrind run and no timing measurement on ARM), the VAES code
(opt-in), the Windows CNG path, the four level-3 and level-5 "s" sets, compilers other than
those named in `docs/CT_EVIDENCE.md`. The review of divisions and modulo operations that was
made for the 3.0.0 sources (they only appeared on public loop indices and sizes) was not
repeated for 3.1.0; Valgrind does not model instructions with data-dependent latency.

## Caveats

- FAEST is a round-3 candidate of the NIST Additional Signatures process, not a standard. The
  specification can still change.
- This is upstream's *reference* implementation. Upstream recommends its separate optimised
  implementation (`faest-arch-opt`, C++) for benchmarks; that one is not part of this library.
- The accelerated code is new: it entered upstream between October and December 2026
  (faest-ref 3.0.3 to 3.1.0) and has no formal verification. v3.1.0 was one day old when it was
  imported. What speaks for it: the official known answers, reproduced here by every
  implementation of the build on every release platform, and upstream's own CI on the tagged
  commit (91 jobs, all passed: x86-64 and arm64 Linux with GCC and clang, macOS, Windows
  with MSVC, 32-bit, big-endian, every field backend by itself). Upstream does not test with
  MinGW-w64, with zig, or on Windows/arm64; the release workflow of this library does.
- Without AES instructions (a forced selection in the tests; in practice an old or unusual
  processor) signing and verifying are slower by two orders of magnitude, see "Performance".
  The Rust and Python ports have no hardware AES at all.
- Secrets in stack frames: upstream clears the buffers it knows about (round keys, the
  unpacked key, `rho`); other local variables of the upstream code are not wiped. Heap blocks
  are wiped (see "Failure handling").

## Choice of the upstream version

Considered on 2026-12-20, when v3.1.0 was the newest release and the head of `main`:

| | v3.0.3 (2026-10-22) | v3.0.4 (2026-12-10) | v3.1.0 (2026-12-19) |
|---|---|---|---|
| ARMv8 AES, run-time selected | yes | yes | yes |
| SSE2 / AVX2 / NEON field arithmetic | compile-time selection | compile-time selection | run-time dispatch |
| clang turns secret-bit masks into branches (issue 36) | **open** | fixed | fixed |
| 32-bit length overflows (issue 38) | open | fixed | fixed |
| round keys of the secret key left on the stack (issue 42) | open | open | fixed |
| signing with an out-of-domain key returns 0 (issue 41) | open | open | fixed |
| allocation and AES-backend failures | `assert()` | `assert()` | returned as errors |
| specification, known answers, licence | v3.0, same, MIT | v3.0, same, MIT | v3.0, same, MIT |

(The rows for 3.0.3 and 3.0.4 are from upstream's changelog and issue tracker; these two
versions were not built here. None of the three has upstream's switch
`WITHOUT_BUILTIN_CPU_SUPPORTS` any more, which v3.0.0 had and the zig build needed: the
change in `cpu.h` would have been necessary with each of them.)

v3.0.3 is not the safer choice although it is older: it still has the constant-time defect of
issue 36, and the release compiler of this library is clang. Between v3.0.4 and v3.1.0 the
decision is run-time dispatch: with compile-time selection an x86-64 library that has to run
on every processor is limited to the SSE2 field arithmetic, and getting AVX2 would mean
building the dispatch locally, which is what upstream did in 3.1.0. v3.1.0 also closes two
defects (41, 42) and has an error path, which allowed two local patches to be dropped. The
price is its age, and the AVX-512 and GFNI code that came with it, which is not compiled here.
No issue was open at upstream on the day of the import.
