# nc_hash: SHA-2, SHA-3 and SHAKE

Public hash API of libnewciphers (`include/nc_hash.h`). Own implementation in portable C11
(`nc_hash.c`), with a hardware SHA-224 / SHA-256 compression (`nc_hash_sha256_hw.h`) that is
chosen at run time; nothing is vendored. The copies of SHA-2 and Keccak inside the vendored schemes
stay private to them and are not used or exposed here.

## What is implemented

| Standard | Functions |
|---|---|
| FIPS 180-4 (August 2015) | SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256 |
| FIPS 202 (August 2015) | SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256 |

- One-shot: `nc_hash_sha224`, `nc_hash_sha256`, `nc_hash_sha384`, `nc_hash_sha512`,
  `nc_hash_sha512_256`, `nc_hash_sha3_224`, `nc_hash_sha3_256`, `nc_hash_sha3_384`,
  `nc_hash_sha3_512`, `nc_hash_shake128`, `nc_hash_shake256`.
- Generic layer by identifier (`nc_hash_id`): `nc_hash_digest_len`, `nc_hash_block_len`,
  `nc_hash_digest`, `nc_hash_xof`.
- Incremental, one context type `nc_hash_ctx` for all eleven functions: `nc_hash_init`,
  `nc_hash_update` (absorb), `nc_hash_final`, `nc_hash_squeeze` (XOFs, repeatable),
  `nc_hash_copy`, `nc_hash_clear`.

`nc_kdf`, and the hybrid KEM, HPKE and key-encoding parts, build on the generic layer.

## Not implemented

SHA-1, SHA-512/224, cSHAKE / KMAC / TupleHash / ParallelHash (SP 800-185), bit-oriented
messages (all lengths are whole bytes), hardware acceleration of SHA-384 / SHA-512 (ARMv8
SHA-512 instructions) and of Keccak (ARMv8 SHA-3 instructions, vectorised Keccak). Apart from
the hardware SHA-256 compression the implementation is the plain word-oriented one; it is not
tuned for speed.

## Hardware SHA-224 / SHA-256 compression

`nc_hash_sha256_hw.h` has a second implementation of the SHA-256 compression function (used by
SHA-224 and SHA-256, and with them by HMAC and HKDF with these hashes in `nc_kdf`, and by
`nc_hpke`, `nc_keys` and the hybrids wherever they hash with SHA-256; since 2026-12-22 also by
the SHA-256 of slhdsa-c in `src/slhdsa`, see below):

| Architecture | Instructions | Needs (`nc_cpu.h`) |
|---|---|---|
| x86-64 | SHA-NI: `SHA256RNDS2`, `SHA256MSG1`, `SHA256MSG2`, with `PSHUFB` / `PALIGNR` (SSSE3) and `PBLENDW` (SSE4.1) | `sse2` `ssse3` `sse4_1` `sha_ni` |
| AArch64 | FEAT_SHA256: `SHA256H`, `SHA256H2`, `SHA256SU0`, `SHA256SU1`, with `REV32` (Advanced SIMD) | `asimd` `sha2` |

- **Chosen at run time.** Every `nc_hash_update` and `nc_hash_final` (and so every one-shot
  function) asks `nc_cpu_has()` once and uses the implementation it selects for all blocks of
  that call; nothing is cached. Without the instructions, with a compiler other than GCC or
  clang, or on another architecture the portable code runs, which is unchanged.
- **The same results.** Both implementations keep the chaining value in the same format, so a
  context may even be continued by the other one between two calls (the test does that).
- **No global ISA flag.** The functions carry `target` attributes; the rest of the library is
  compiled for the baseline instruction set and the binary runs on every processor.
- **Switching it off:** at run time with `NC_CPU_DISABLE=sha_ni,sha2` (one setting for both
  architectures; `asimd` or `all` switch it off as well), at build time with
  `-DNC_HASH_HWACCEL=OFF` (portable code only).
- SHA-384, SHA-512, SHA-512/256, SHA-3 and SHAKE have the portable code only (no SHA-512 or
  SHA-3 instructions are used).
- **The ports are unchanged.** The Rust port keeps its own portable SHA-2 code (`nc_common::sha2`)
  and does not read `NC_CPU_DISABLE`; the pure-Python backend uses `hashlib` as before. The
  Python *native* backend calls this C library and therefore uses the hardware compression
  where the processor has it.

The selection is reported by the private test entry points of `nc_hash_internal.h`
(`nc_hash_internal_sha256_hw_need`, `_selected`, `_name`); they are not part of the public API.
**SLH-DSA** has its own SHA-256 code (vendored slhdsa-c, `src/slhdsa/upstream/sha2_256.c`). Its
compression function calls `nc_hash_internal_sha256_hw_compress()` (same header, not exported):
if the hardware compression is selected, that runs `sha256_hw_blocks`, the same function as
`nc_hash` itself, and returns 1; otherwise it returns 0 and slhdsa-c's portable code runs. So
there is one hardware SHA-256 compression in the library, and the audit below covers it
(`src/slhdsa/README.md`, "Hardware SHA-256 compression").

### Performance

Measured by `test_hash bench` (ctest `hash_bench`) in the release dry run
[51071896829](https://github.com/dcasota/libnewciphers/actions/runs/51071896829) of 2026-12-22
(commit `6bb0bf6`, this change rebased onto `main` `93de135`; then rebased onto `bcde110`, whose
changes are in the Rust port and CI only, and given a documentation commit), on the GitHub
runner of each platform, binaries of the release compiler (zig 0.17.1). Method: `nc_hash_sha256()` one-shot, wall-clock time per call, median of 15
batches of at least 10 ms each; both compressions in the same process, the portable one
selected with the test mask. The runners ran two tests at a time, so single values are noisy.
Processor as the program read it. GitHub assigns different machines from run to run: the dry
runs of this change on earlier bases measured 5.3x to 7.1x at 1,000,000 bytes on Intel Xeon
(Platinum 8573C, 8370C, 6975P-C, 6973P-C) and AMD EPYC 7763 runners, and 9.9x to 14.4x on the M1.

MB/s, hardware / portable (speed-up):

| Platform (runner) | Processor | 64 bytes | 1024 bytes | 16384 bytes | 1,000,000 bytes |
|---|---|---|---|---|---|
| linux-x86_64 (`ubuntu-24.04`) | AMD EPYC 9V74 | 482 / 125 (3.87x) | 1542 / 259 (5.95x) | 1786 / 278 (6.42x) | 1803 / 279 (6.45x) |
| windows-x86_64 (`windows-2022`) | AMD EPYC 9V74 | 479 / 118 (4.06x) | 1545 / 258 (5.99x) | 1802 / 280 (6.43x) | 1821 / 282 (6.46x) |
| macos-x86_64 (`macos-15-intel`) | Intel Core i7-8700B, **no SHA-NI** | - / 93 | - / 220 | - / 261 | - / 246 |
| linux-arm64 (`ubuntu-24.04-arm`) | Arm, CPU part 0xd49 (Neoverse-N2) | 498 / 129 (3.86x) | 1456 / 272 (5.35x) | 1655 / 293 (5.65x) | 1662 / 294 (5.66x) |
| windows-arm64 (`windows-11-arm`) | ARMv8 Family 8 Model D49 | 172 / 71 (2.43x) | 1080 / 246 (4.40x) | 1617 / 290 (5.57x) | 1663 / 293 (5.67x) |
| macos-arm64 (`macos-15`) | Apple M1 (Virtual) | 526 / 90 (5.85x) | 1603 / 179 (8.94x) | 1958 / 193 (10.15x) | 1919 / 201 (9.54x) |

Long messages: about 5.7x to 6.5x on the x86-64 and the two other ARM runners, 9.5x on the
Apple M1. Short messages gain less, because the call itself (context set-up, padding, wiping)
is not accelerated: 32 bytes, 1.8x to 4.7x. The Intel macOS runner has no SHA-NI and runs the
portable code (as the `cpu` test of earlier dry runs already showed, `LIMITATIONS.md`); the
SHA-NI code was executed on the two other x86-64 runners and on the developer machine (Intel
Core i9-13905H, MinGW-w64 GCC 13.2 and clang 16: 6.1x and 6.9x at 1,000,000 bytes).

## Behaviour worth knowing

- `nc_hash_final` wipes the context. A context used for squeezing, or abandoned, must be wiped
  with `nc_hash_clear`. A wiped context is rejected by every function except `nc_hash_init`.
- The digest length of the XOFs is reported as 0; `nc_hash_digest` / `nc_hash_final` refuse an
  XOF, `nc_hash_xof` / `nc_hash_squeeze` refuse a fixed-length hash.
- One-shot output may overlap the input.
- Message length limits of FIPS 180-4 (2^64 - 1 bits for SHA-224/256, 2^128 - 1 bits for the
  SHA-512 family) are not checked; they cannot be reached.
- The length lookups return `size_t`, not a status code (the one exception to "functions
  return 0 on success").

## Constant time

SHA-2 uses additions, rotations and boolean operations on words; Keccak uses XOR, AND, NOT and
rotations. There is no table lookup with a data-dependent index (the round constants and the
rho/pi tables are indexed by the round or lane number) and no data-dependent branch. Control
flow depends on the input and output lengths and on the algorithm identifier, which are public.
Message schedules, working variables and the Keccak column sums are wiped with `nc_memzero`.

`tests/ct/ct_check.c` has the target `hash` (every function, one-shot and incremental, on
input marked secret). It was run on 2026-12-19 under Valgrind 3.20 on Linux (library built with
`-O2 -g` and `NC_CT_TESTING`, normal mode): 0 contexts with GCC 12.5 and with clang 22.1. Strict
and audit modes were not run. That was the portable code, the only one at the time; the
targets `hash`, `kdf_hmac` and `kdf_hkdf` now force it with the test mask of `nc_cpu`.

**Hardware compression.** The code is straight-line: the only memory it reads is the input
block, the chaining value and the round constants, at offsets given by the block counter and
the round number; no branch depends on data. The rest of each call (buffering, padding,
length counter) is the portable code above. Whether the instructions themselves take a time
that depends on their operands is a property of the processor. Intel lists `SHA256RNDS2`,
`SHA256MSG1`, `SHA256MSG2` and the other instructions of this code as having data operand
independent timing; on Ice Lake and later this holds when the operating system has set the
mode bit DOITM, which the library cannot set or see (`docs/CT_EVIDENCE.md`, section 11, with
the sources). For the ARMv8 instructions this README states no such guarantee. The
measurements below are the evidence for the processors that were measured.

- Machine-code audit, ctest `hash_hw_disasm` (`tools/ct/disasm_audit.py`): disassembles
  `sha256_hw_blocks` (kept out of line for this) in the built library and fails if a
  conditional branch, a conditional move or select, or a memory address depends on a value
  loaded from memory, or on an instruction it does not understand. In the built code the only
  branches are the loop on the block count (and a loop counter over the round groups where the
  compiler keeps that loop), and every address is the input, state or `K256` pointer or the
  stack pointer plus a constant or a counter. It runs in every C job of `ci` and in the six
  release builds, for both instruction sets wherever they are compiled, and before each audit
  it checks that eleven built-in negative controls are rejected. It reads the instructions,
  not their timing (see below).
- `ct_check` targets `hash_hw`, `kdf_hmac_hw` and `kdf_hkdf_hw`: the same steps as `hash`,
  `kdf_hmac` and `kdf_hkdf` on the hardware compression (exit code 2 where the machine cannot
  run it).
- dudect targets `hash_sha256` and `hash_sha256_hw` (SHA-256 of a secret 128-byte message),
  `kdf_hmac_sha256_hw` and `kdf_hkdf_sha256_hw`; `kdf_hmac_sha256`, `kdf_hkdf_sha256` and
  `kdf_hkdf_sha256_null` now force the portable compression. Where a machine has no hardware
  compression, the `_hw` targets print so and measure the portable code again.

Results (`docs/CT_EVIDENCE.md`, section 11; `ct-evidence` run 51071917399, `ci` run 51071917310
and release dry run 51071896829, all on commit `6bb0bf6`, the change rebased onto `main` `93de135`):

- Machine-code audit: passed in the four C jobs of `ci` (GCC and clang on linux-x86_64, GCC
  on linux-arm64, MinGW GCC on windows-x86_64) and in the six release builds (zig 0.17.1),
  on x86-64 ELF, COFF and Mach-O and AArch64 ELF, COFF and Mach-O. In each release build the
  function has two conditional branches, the test of the block count before the loop and the
  loop branch on it.
- Valgrind 3.28.1, normal mode, on linux-arm64 with zig 0.17.1 and with GCC 13.3: 0 contexts on
  all six targets, the `_hw` ones on the ARMv8 SHA-256 instructions. On linux-x86_64 (zig and
  GCC 13.3) `hash`, `kdf_hmac`, `kdf_hkdf` have 0 contexts, and the `_hw` targets are "not
  available here": under memcheck the program does not see SHA-NI. For the SHA-NI code the
  machine-code audit takes the place of memcheck.
- dudect, release compiler, three runs at the level `normal` on each of the six release
  platforms, and four analysis passes with 100,000 samples: no hardware (`_hw`) target above
  the threshold of 4.5 in any run or pass (largest 3.64, linux-arm64). Two portable targets,
  whose code is unchanged, were above it in one pass of four each (`kdf_hkdf_sha256` 4.52 on
  windows-x86_64, `kdf_hmac_sha256` 7.89 on windows-arm64), in passes where targets without a
  secret were flagged as well (`docs/CT_EVIDENCE.md`, sections 5e and 11). The SHA-NI code was measured on two runner
  processors (Intel Xeon Platinum 8573C, AMD EPYC 9V74).
- Strict and audit modes were not run for the new targets.

## Tests

`tests/test_hash.c`, vectors in `tests/kat/hash/` (see the README there for sources and the
trimming rule):

- NIST CAVP ShortMsg and LongMsg files for the nine hash functions (one-shot, by identifier,
  incremental with two chunk patterns), and their Monte Carlo files.
- NIST CAVP SHAKE128/256 ShortMsg, LongMsg, VariableOut and Monte Carlo files (also squeezed
  in pieces).
- One million `a` for the eight functions with a published value.
- Incremental against one-shot for 34 chunk sizes at all lengths within 20 bytes of 0, 1, 2
  and 3 blocks, for every function.
- Context copy (also in the middle of squeezing), wiping by `final` and `clear`, in-place and
  overlapping output, NULL arguments, unknown identifiers, wrong call order.
- All of the above on the SHA-256 compression the library selects and, where that is the
  hardware one, again on the portable one (hardware features removed with the test mask of
  `nc_cpu`). The log names the selection (`hardware SHA-256 compression: x86-64 SHA-NI;
  selected ...`) and says `NOT TESTED in this run` where the hardware compression could not
  run.
- Differential test of the two compressions for SHA-224 and SHA-256: every length from 0 to
  300 bytes, 38 edge lengths around block and padding boundaries up to 16385 bytes (at an odd
  address, and all-zero / all-one input), 200 random lengths up to 20000 bytes and one of
  1,000,000 bytes; each one-shot, incremental in random pieces, and incremental with the
  compression chosen at random for every call (a context that changes implementation).
- `hash_cpu_env`: the whole test with `NC_CPU_DISABLE=sha_ni,sha2` in its environment; the
  portable compression must be selected.
- `hash_bench`: running times of `nc_hash_sha256()` on both compressions (fails only on a
  wrong result).
- `hash_hw_disasm`: machine-code audit of the hardware compression in `libnc_hash.a`
  (`tools/ct/disasm_audit.py`, see "Constant time"). Registered for GCC and clang builds for
  x86-64 and AArch64 when Python 3 and llvm-objdump or objdump are found, not in sanitizer
  builds (their instrumentation is not the code of a normal build);
  `-DNC_HASH_REQUIRE_DISASM_AUDIT=ON` (set by CI and the release build) makes their absence an
  error.

Tools: `tools/prep_vectors.py` (copies and trims the CAVP files), `tools/million_a.py`.
