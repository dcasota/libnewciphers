# nc_aead: AES-GCM, ChaCha20-Poly1305, AES Key Wrap

Code written for libnewciphers (MIT, root `LICENSE`). No third-party source file is included;
two well-known designs are followed and credited (see "Origin of the AES and GHASH code").
Public header: `include/nc_aead.h`.

| File | Content |
|---|---|
| `nc_aead.c` | the modes (GCM, ChaCha20-Poly1305, KW, KWP), nonce helper, backend selection |
| `aead_aes_ct64.h` | portable constant-time AES: 64-bit bitsliced, four blocks per pass, encryption and decryption |
| `aead_ghash.h` | portable constant-time GHASH: integer-multiplication version and bit-by-bit version |
| `aead_hw.h` | optional hardware backends: AES-NI + PCLMULQDQ (x86-64), ARMv8 Cryptography Extensions (AArch64); eight-block GCTR, aggregated GHASH |
| `nc_aead_internal.h` | PRIVATE header for the library's own tests: backend selector, raw AES and GHASH |

## What is implemented

| Function family | Standard | Notes |
|---|---|---|
| `nc_aead_aes_gcm_encrypt` / `_decrypt` | NIST SP 800-38D (November 2007) | AES-128/192/256 by `keylen`; **AES-256-GCM is the default** (`NC_AEAD_AES_GCM_KEYBYTES` = 32); 96-bit nonce; tag 12..16 bytes, default 16 |
| `nc_aead_aes_gcm_encrypt_iv` / `_decrypt_iv` | SP 800-38D section 7.1 | IV of any length from 1 byte; for lengths other than 12 bytes J0 = GHASH(IV, padding, length). For interoperability only |
| `nc_aead_aes_gcm_seal` / `_open` | | combined form `ciphertext || tag` (16-byte tag), as TLS and most APIs use |
| `nc_aead_chacha20_poly1305_encrypt` / `_decrypt` / `_seal` / `_open` | RFC 8439 (June 2018), AEAD_CHACHA20_POLY1305 | 256-bit key, 96-bit nonce, 128-bit tag |
| `nc_aead_chacha20_xor` | RFC 8439 section 2.4 | raw stream, no authentication: see the warning in the header |
| `nc_aead_poly1305` | RFC 8439 section 2.5 | one-time MAC: see the warning in the header |
| `nc_aead_aes_kw_wrap` / `_unwrap` | NIST SP 800-38F (December 2012) KW = RFC 3394 | AES-128/192/256 key-encryption keys |
| `nc_aead_aes_kwp_wrap` / `_unwrap` | SP 800-38F KWP = RFC 5649 | plaintext of 1 .. 2^32 - 1 bytes |
| `nc_aead_noncegen_*`, `nc_aead_random_nonce` | SP 800-38D sections 8.2.1, 8.2.2, 8.3 | 96-bit nonce generators |

Nothing here follows an Internet-Draft; nothing is provisional.

## What is NOT implemented

- **AES-GCM-SIV (RFC 8452)** and **XChaCha20-Poly1305**: the two usual answers to "I cannot
  guarantee unique nonces" / "I want random nonces without a 2^32 limit". Possible later additions.
- A key-context object: every call expands the AES key again (see "Speed" for what that costs on
  short messages).
- GMAC as a function of its own (AES-GCM with an empty plaintext gives it), incremental
  (init / update / final) interfaces, GCM tags of 32 and 64 bits (SP 800-38D appendix C allows
  them only under special conditions), IVs generated inside the module other than through the
  nonce helper, KW with the AES inverse cipher (the CAVP `_inv` files), TKW (Triple-DES).
- Hardware backends for compilers other than GCC and clang, for 32-bit x86 and 32-bit ARM, and
  hardware acceleration of ChaCha20-Poly1305 (the portable code is used).

## Nonces: read this

**Reusing a nonce with the same key is catastrophic for both AEADs.** Two messages encrypted
with the same (key, nonce) reveal the XOR of their plaintexts; in GCM an attacker also recovers
the hash key H and can forge arbitrary messages for that key; in ChaCha20-Poly1305 the one-time
Poly1305 key repeats, with the same result. The encrypt functions are stateless and cannot
detect reuse. **Uniqueness is the caller's responsibility, unless the nonce generator is used**:

- `nc_aead_noncegen_init_deterministic(g, fixed)`: nonce = 32-bit fixed field || 64-bit
  big-endian counter from 0. Never wraps: after 2^64 - 1 nonces `nc_aead_noncegen_next` fails.
  The fixed field must differ between devices / directions that share a key.
- `nc_aead_noncegen_init_random(g)`: 96 random bits from `nc_randombytes()`; fails after 2^32
  nonces.

One generator per key. The generator is plain state in the caller's memory: it is not
thread-safe, and a generator that is re-created with the same fixed field for the same key (after
a restart, a restored snapshot, a cloned virtual machine) repeats nonces. Persist the counter or
change the key.

## Limits and who enforces them

| Limit | Source | Enforced by |
|---|---|---|
| GCM plaintext <= 2^39 - 256 bits (2^36 - 32 bytes) per message | SP 800-38D 5.2.1.1 | the library (error) |
| GCM AAD <= 2^64 - 1 bits, IV 1 .. 2^64 - 1 bits | SP 800-38D 5.2.1.1 | the library (error) |
| GCM tag 12..16 bytes | SP 800-38D 5.2.1.2 (shorter tags not offered) | the library (error) |
| GCM with random 96-bit nonces, or any IV that is not 96 bits: <= 2^32 messages per key | SP 800-38D 8.3 | only `nc_aead_noncegen` in random mode; otherwise the caller |
| ChaCha20-Poly1305 plaintext <= (2^32 - 1) * 64 bytes per message | RFC 8439 2.8 (32-bit block counter from 1) | the library (error) |
| ChaCha20-Poly1305 with random 96-bit nonces: <= 2^32 messages per key | same collision bound as GCM; this library's rule, RFC 8439 gives no number | only `nc_aead_noncegen` in random mode |
| KW plaintext: multiple of 8 bytes, 16 bytes .. 2^54 - 1 semiblocks | SP 800-38F 5.3.1 | the library (error) |
| KWP plaintext: 1 .. 2^32 - 1 bytes | SP 800-38F 5.3.1, RFC 5649 | the library (error) |
| Total data per key (GCM forgery / confidentiality bounds grow with the number of blocks) | SP 800-38D appendix B and C | the caller; rekey long before 2^32 messages of maximal size |

**The receiver must fix the GCM tag length.** The tag length is a parameter of
`nc_aead_aes_gcm_decrypt`. A 12-byte prefix of a 16-byte tag is a valid 12-byte tag for the same
message, so an application that takes the tag length from the incoming message lets an attacker
reduce the forgery cost to that of the shortest accepted tag. Use one tag length per key.

## Behaviour on failure (the same in every backend)

- Decryption computes and compares the tag in constant time **before** any keystream is applied.
  On a mismatch nothing is decrypted, the plaintext buffer is zeroed and the function returns
  non-zero. With `pt == ct` (in place) the rejected ciphertext is erased.
- Key unwrapping can only check integrity after the decryption (that is how KW works). The
  check - for KWP the initial value, the length field and the padding together - is made in
  constant time, and on failure the output buffer is zeroed; `*ptlen` is set to 0.
- Invalid parameters (NULL pointers, wrong lengths, exceeded limits) return non-zero. Output
  buffers are zeroed where their size is known; a length above a limit is never used to touch
  memory.
- "In place" means output pointer == input pointer. Other overlaps are not supported.

## Backends

AES-GCM and AES key wrap have a portable implementation and, optionally, a hardware one.
ChaCha20-Poly1305 is always the portable code.

| Backend | Used when | Status |
|---|---|---|
| portable: bitsliced AES + integer-multiplication GHASH | always available; the fallback | tested on x86-64 (native) and AArch64 (emulated) |
| portable with `-DNC_AEAD_GHASH_BITWISE=ON`: bit-by-bit GHASH | chosen at build time for CPUs without a constant-time multiplier | tested (second test program `aead_bitwise`) |
| x86-64 AES-NI + PCLMULQDQ | `NC_AEAD_HWACCEL=ON` (default), GCC or clang, CPUID reports AES and PCLMULQDQ | tested on real hardware with every vector |
| AArch64 AES + PMULL (ARMv8 Cryptography Extensions) | `NC_AEAD_HWACCEL=ON`, GCC or clang, the OS reports the features | **compiled with clang (zig cc 0.17) for Linux, macOS and Windows targets; on the development machine tested only under emulation** (qemu-aarch64 10.2 user mode, static musl binary, every vector, CPU models max / cortex-a53 / cortex-a35). On real ARM hardware the test ran only in the dry runs of the release workflow on GitHub's arm64 runners (Linux, macOS, Windows). In run 50629350579 of 2026-12-20 the test logs were read: on all three the automatic selection was this backend and every vector passed on it. Not compiled with GCC for AArch64 |

`NC_AEAD_HWACCEL` is **ON by default** because that is what deployments expect, the x86-64
backend passes the complete vector set on real hardware, and a build with the option on is still
safe on every CPU: the hardware functions carry `target` attributes (no global `-maes`), and they
are called only after a run-time check. Set it OFF for a build that must contain only portable
code. With MSVC, on 32-bit targets and on other architectures the option has no effect.

Run-time detection comes from the shared module of `nc_common` (`src/common/nc_cpu.h`); this
library only names what it needs: `sse2`, `aes` and `pclmulqdq` on x86-64 (`CPUID.1`: EDX bit
26, ECX bits 25 and 1), `asimd`, `aes` and `pmull` on AArch64 (Linux: `getauxval(AT_HWCAP)`;
macOS: `sysctlbyname("hw.optional.arm.FEAT_AES")` and `FEAT_PMULL`, taken as present on a system
too old to know these names; Windows:
`IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)`; any other AArch64 system:
portable code). The selection is the same as before the shared module existed, with one
addition: the environment variable `NC_CPU_DISABLE=aes` (or `pclmulqdq`, `pmull`, `all`, ...)
makes the library take the portable code at run time (root `README.md`, "CPU features").

The fallback is tested by masking: `test_aead` removes the AES feature with the test mask of
the module and checks that the automatic selection becomes the portable code, that the hardware
backend is then refused, and that AES-GCM and AES key wrap give the same bytes as before; the
run `aead_cpu_env` is the complete test with `NC_CPU_DISABLE=aes`. Not tested: a CPU that
really lacks the instructions (no such x86-64 machine was available, and this qemu version
cannot switch the ARM features off).

Global state: the library keeps one atomic integer, the test-only override below. The cached
result of the CPU check is in `nc_common` (computed once per process, published atomically).

What a backend replaces is small: single-block AES encryption and decryption, the counter-mode
keystream, the GHASH block function (section "AES and GHASH primitives" in `nc_aead.c`) and,
for encryption of 128 bytes or more, one loop that does counter mode and GHASH together.
The key schedule is always the portable constant-time one, and the mode code - J0, lengths, tag
comparison, verify before decrypt, wiping - is shared, so the backends cannot differ in it.

### Hardware AES-GCM: aggregated GHASH, eight-block GCTR

Same instructions and CPU features as the first version of the backend (`AEAD_HW_NEED` is
unchanged: SSE2, AES, PCLMULQDQ; ASIMD, AES, PMULL). Written once for both architectures on top
of a few vector operations per backend (`aead_hw.h`, section "common to both backends"):

- **GHASH**: 128-bit vectors, Karatsuba (three carry-less multiplications per block), and the
  reduction of `aead_ghash_reduce` on two lanes at a time. **Aggregated reduction**: eight
  blocks are multiplied by H^8 .. H^1, the eight unreduced 255-bit products are added, and
  there is one reduction per eight blocks (`Y' = (Y ^ X_1) H^8 ^ X_2 H^7 ^ ... ^ X_8 H`); a last
  group of 1 .. 7 blocks uses H^n .. H^1 the same way. An input (IV, AAD or ciphertext) of fewer
  than eight blocks goes through the previous scalar code, one block at a time
  (`aead_hw_ghash_blocks`), so that short messages do not pay for the table (a first version
  with a vector multiplication per block made 64-byte messages 5 to 22 % slower on the release
  runners). Byte reversal with SSE2 shuffles (no SSSE3 `PSHUFB`) and `REV64` on AArch64.
- **Precomputed table**: H^1 .. H^8 and, for each, the XOR of its two halves (the second
  Karatsuba operand): 16 x 16 bytes = **256 bytes** (`AEAD_HW_HTAB_BYTES`) in the GCM state of
  one call, on the stack. It is computed from H (7 multiplications) the first time an input of
  eight blocks or more comes, so whether it exists depends on public lengths only, and it is read
  at offsets that depend only on the public block count. **Wiping**: the table is part of the
  state that `aead_gcm_clear` overwrites with `nc_memzero` at the end of every call (also after a
  rejected tag); the test entry point `nc_aead_internal_ghash` wipes its own table before it
  returns. Register contents and compiler spills of the vector code are not wiped (as for the
  round keys and the keystream before).
- **GCTR**: eight counter blocks per pass built in registers (`J0[0..11] || [c]_32`, the counter
  inserted as a vector lane), eight AES blocks in flight, 16-byte loads, XOR and stores; the
  last 1 .. 127 bytes as before through a buffer that is wiped. AArch64 now also runs eight
  blocks per pass (was four). The counter depends on H when the IV is not 96 bits long; an
  optimisation barrier after each increment keeps the compiler from making it the variable of a
  loop exit (the finding described under "Constant time"), and every loop is bounded by the
  public length.
- **Encryption** of whole 128-byte groups runs counter mode for group k and GHASH of the
  ciphertext of group k - 1 in the same loop (`aead_hw_gcm_encrypt_bulk`): the AES rounds and the
  carry-less multiplications are independent and execute side by side. **Decryption** keeps two
  passes, GHASH first and then counter mode: the tag is verified before any plaintext is
  written, as on the portable path.

The previous hardware code stays in the source as a test reference: the one-block GHASH
(`NC_AEAD_GHASH_HW` of `nc_aead_internal_ghash`; it also still hashes the inputs shorter than
eight blocks) and the GCTR that built counter blocks in memory (`nc_aead_internal_gcm_hw_ref`,
AES-GCM encryption, used by no public function).

Test-only selector (private header `nc_aead_internal.h`, not installed):
`nc_aead_internal_set_backend(NC_AEAD_BACKEND_PORTABLE | _HW | _AUTO)`. It can only choose
between implementations of the same function and refuses a hardware backend the CPU lacks. The
test program and the constant-time harness use it; applications must not.

## Origin of the AES and GHASH code

- **AES** (`aead_aes_ct64.h`): written for this library. The *design* is that of BearSSL's
  `aes_ct64` (Thomas Pornin): eight 64-bit words hold the bits of up to four blocks and SubBytes
  is a Boolean circuit. The S-box circuit is the published straight-line program of Boyar and
  Peralta ("A new combinational logic minimization technique with applications to cryptology",
  SEA 2010, ePrint 2009/191; 113 gates), with the variable names of the paper, as BearSSL and
  many others use it. The bit layout (rows as 16-bit lanes), ShiftRows, MixColumns, the inverse
  cipher and the key schedule are this file's own and differ from BearSSL's.
- **GHASH** (`aead_ghash.h`): written for this library. The carry-less multiplication by integer
  multiplications "with holes" is the technique of BearSSL's `ghash_ctmul64`; the 16-product
  formula of `aead_bmul64` is necessarily the same as there. Karatsuba, the bit-reversal trick
  for the high half and the reduction are derived in the comments.

No BearSSL source file was copied or consulted while writing; the files therefore carry no
third-party licence notice. Should the project prefer to be conservative because the S-box
program and the multiplication formula coincide with BearSSL's (MIT), adding BearSSL's notice as
`src/aead/LICENSE-bearssl` is harmless.

## Constant time

Secret: keys, plaintexts, key data to wrap, and everything derived from them before output.
Public: nonces / IVs, associated data, all lengths, ciphertexts, tags, and the accept / reject
verdict.

- **Portable AES**: only AND / OR / XOR / NOT and shifts by constants on 64-bit words; no table,
  no branch or index that depends on key or data; key schedule through the same S-box circuit.
- **Portable GHASH** (default): 96 integer multiplications 64 x 64 -> 64 per block plus shifts
  and XORs. **Assumption: the CPU's integer multiplication takes time independent of its
  operands.** That holds for the x86-64 and ARMv8-A processors whose vendors list the multiply
  instructions among those with data-independent timing (Intel's data-operand-independent-timing
  list, Arm's DIT feature for A-profile cores; the same assumption as in `src/x25519`); it does
  not hold for some microcontrollers and some older or
  small cores with early-terminating multipliers. For those, build with
  `-DNC_AEAD_GHASH_BITWISE=ON`: 128 masked shift-and-add steps per block, no multiplication, every
  mask behind an optimisation barrier (`AEAD_CT_OPAQUE`, an empty `asm` statement; clang has been
  seen to turn `z ^= mask & v` into a branch elsewhere in this library; with compilers other than
  GCC and clang the barrier is empty).
- **Hardware backends**: AESENC / AESDEC / AESIMC / PCLMULQDQ and AESE / AESD / AESMC / AESIMC /
  PMULL have data-independent timing by design (they are on the vendors' lists); the code around
  them is straight-line, loops run over public block counts. The aggregated GHASH reads its
  table of powers of H at offsets given by the public block count, computes the table depending
  on public lengths only, and has no branch on data; the counter of the eight-block GCTR sits
  behind an optimisation barrier after each increment (see the last item).
- **ChaCha20**: 32-bit additions, rotations by constants, XOR.
- **Poly1305**: five 26-bit limbs, 32x32->64-bit products (same multiplier assumption), final
  reduction by a masked select with a barrier on the mask.
- **Comparisons**: tags and KW initial values are compared by accumulating XOR differences over
  the whole value; the result is reduced to one bit without a branch. That bit is the only thing
  marked public (`NC_CT_DECLASSIFY`): `nc_aead.c` lines 489 (GCM), 840 (ChaCha20-Poly1305), 953
  (KW), 1041 (KWP verdict) and 1049 (KWP plaintext length, after acceptance: it is an output).
- **KWP padding check**: the length field is secret until the verdict is known, so the padding is
  tested over the last eight bytes with a mask `index >= length` instead of a loop bounded by the
  length.
- With an IV that is not 96 bits long, J0 depends on H; the counter arithmetic on it is
  branch-free. This needed a change after the Valgrind run below: the loop of `aead_gcm_ctr32`
  that writes the counter blocks first ran to the number of blocks of the pass and incremented
  the counter, and GCC 12 at `-O2` expressed its exit as a comparison on the counter itself.
  The outcome depends only on the public block count, but it is a jump on secret-derived
  operands, and memcheck reported it (target `aead_aes_gcm`). The loop was restructured: all
  four counter blocks of a pass are always written and the counter is advanced afterwards. No
  marking was added.
  GCC 13.3 at `-O2` for AArch64 then did the same to the loop of four: it ran it on the counter
  value `c + b` and ended it with a comparison against `c + 4` (memcheck on linux-arm64, target
  `aead_aes_gcm`, 2 contexts, only with an IV that is not 96 bits long; `docs/CT_EVIDENCE.md`,
  section 1a). Since 2026-12-22 the counter passes the optimisation barrier `AEAD_CT_OPAQUE` in
  every iteration, so the compiler cannot run the loop on it and the public block index stays
  the loop counter. The barrier emits no instruction; outputs are unchanged. Checked in the
  machine code of GCC 13 for AArch64 (the exit is `cmp x1, 4`) and by memcheck with GCC 13.3
  and zig 0.17.1 on linux-arm64 and linux-x86_64: 0 contexts (run [50995693591](https://github.com/dcasota/libnewciphers/actions/runs/50995693591)).
  The eight-block GCTR of the hardware backend met the same pattern: in the first version of
  the pull request that added it, the eight counter blocks of the last partial group were
  written by a loop over b with the counter c + b, and GCC 13 at `-O2` on AArch64 made c + b
  the variable of that loop's exit test (ct-evidence run 50998947456, job `linux-arm64, gcc`,
  target `aead_aes_gcm_hw`, 13-byte IV; zig and both x86-64 compilers were clean). They are
  now written by straight-line code without a loop, and the counter of the whole groups sits
  behind `AEAD_CT_OPAQUE` after each increment. No marking was added.

Verification status:

- `tests/ct/ct_check.c` (Valgrind): targets `aead_aes_gcm`, `aead_chacha20_poly1305`,
  `aead_aes_kw` **force the portable backend**, so the bitsliced AES and the portable GHASH are
  what memcheck sees; `aead_aes_gcm_hw` and `aead_aes_kw_hw` run the hardware backend.
  `aead_aes_gcm_hw` also encrypts and decrypts (accept and reject) a 300-byte message with
  200 bytes of AAD, 96-bit and 13-byte IV, so that the table of powers of H, the aggregated
  GHASH, the interleaved encryption loop and the eight-block GCTR run (the 100-byte message of
  the other steps stays below eight blocks). The portable target `aead_aes_gcm` is unchanged.
- `tests/ct/dudect.c`: `aead_aes_gcm_encrypt`, `aead_aes_gcm_decrypt`, `aead_aes_gcm_reject`,
  `aead_aes_kw_wrap`, `aead_aes_kw_unwrap` (portable, forced), the same five with the suffix
  `_hw`, `aead_aes_gcm_encrypt_long_hw` and `aead_aes_gcm_decrypt_long_hw` (hardware, 512-byte
  message, 200 bytes of AAD), and `aead_chacha20_poly1305_encrypt` / `_decrypt`.
- **Valgrind result** (2026-12-19, Valgrind 3.20 on Linux, library built with `-O2 -g` and
  `NC_CT_TESTING`, normal mode): 0 contexts in each of the five targets, with GCC 12.5 and with
  clang 22.1, after the restructuring of the counter loop described above. Strict and audit
  modes were not run.
- **dudect has not been run on this code.**
- Also inspected: the x86-64 code generated by GCC 13.2 and clang 16 at `-O2` for the S-box,
  ShiftRows, MixColumns, the packing, `aead_bmul64`, the reduction, the GHASH loops, the
  four-block encryption and decryption and the hardware loops: the only conditional jumps are loop
  counters over public values (round number, block count).

## Speed

### Hardware AES-GCM after the aggregated GHASH (2026-12-22)

`test_aead speed` (ctest `aead_speed`) in the release dry run 50998932951 on GitHub's runners,
release compiler (zig 0.17.1 = clang 22.1), each line 0.25 s, the new code and the previous
hardware code (`nc_aead_internal_gcm_hw_ref`, raw one-block GHASH) one after the other in the
same process. MB/s now / before, and the ratio:

| Runner | AES-128-GCM enc 64 KiB | AES-256-GCM enc 64 KiB | AES-256-GCM dec 64 KiB | AAD only 64 KiB | raw GHASH 64 KiB |
|---|---|---|---|---|---|
| linux-x86_64 | 3816 / 1069 (3.6x) | 3273 / 1005 (3.3x) | 3020 / 1324 (2.3x) | 7262 / 2028 (3.6x) | 8082 / 2088 (3.9x) |
| windows-x86_64 | 3695 / 790 (4.7x) | 2481 / 835 (3.0x) | 3546 / 1276 (2.8x) | 5395 / 1954 (2.8x) | 6498 / 1744 (3.7x) |
| macos-x86_64 | 2868 / 722 (4.0x) | 2372 / 662 (3.6x) | 2271 / 977 (2.3x) | 5960 / 1668 (3.6x) | 6887 / 1625 (4.2x) |
| linux-arm64 | 3274 / 782 (4.2x) | 2904 / 746 (3.9x) | 3020 / 1142 (2.6x) | 6846 / 2010 (3.4x) | 7522 / 2060 (3.7x) |
| windows-arm64 | 3208 / 778 (4.1x) | 2844 / 744 (3.8x) | 2962 / 1135 (2.6x) | 6502 / 1984 (3.3x) | 7695 / 2082 (3.7x) |
| macos-arm64 | 3599 / 452 (8.0x) | 3089 / 425 (7.3x) | 2399 / 591 (4.1x) | 6013 / 1206 (5.0x) | 6429 / 1172 (5.5x) |

- The previous code had no decryption of its own; the "before" figure of the decryption column
  is its encryption, which runs the same two passes (GHASH, then counter mode). Decryption gains
  less than encryption because it keeps two passes over the data (verify before decrypt).
- Short messages gain little or nothing: every call expands the AES key with the portable
  schedule (see below), and inputs of fewer than eight blocks are hashed by the previous code.
  1 KiB messages: 1.35x to 1.58x. 64-byte messages: in this run, with a vector multiplication
  per block for short inputs, 0.78x to 1.05x; that path was then replaced by the previous
  scalar code (local measurement after the change: 0.98x; the release runners' numbers for the
  final code are in the `aead_speed` log of the final dry run, see the pull request).
- Shared runners, one run each: the numbers move by 10 - 20 % between runs; the ratios are more
  stable than the absolute values because both versions run back to back.
- Portable code for scale (same log, AES-256-GCM encryption, 64 KiB): 65 - 101 MB/s, so the
  hardware backend is now 29x to 38x faster than the portable code there.

### First version (2026-12-19)

`test_aead bench`, GCC 13.2 `-O2`, x86-64, one core of a shared development machine that was
under load from other builds during the measurement (ChaCha20-Poly1305, whose code did not
change, measured between 156 and 267 MB/s in different runs, which shows how much the load moves
the numbers). Slowest / fastest of the runs:

| Operation | portable | AES-NI + PCLMULQDQ |
|---|---|---|
| AES-128-GCM encrypt, 64 KiB | 37 - 45 MB/s | 373 - 545 MB/s |
| AES-256-GCM encrypt, 64 KiB | 32 - 35 MB/s | 369 - 476 MB/s |
| AES-256-GCM encrypt, 1 KiB | 23 - 28 MB/s | 180 - 201 MB/s |
| GHASH alone (AAD only) | 143 - 158 MB/s (bit-by-bit build: 8 - 38 MB/s) | 532 - 617 MB/s |
| AES-256-KW wrap of a 32-byte key | 38 - 42 us | 3.3 - 3.4 us |
| AES-256-KW unwrap of a 40-byte ciphertext | 56 - 65 us | 3.3 - 4.9 us |
| AES-256-KWP wrap of a 32-byte key | 38 - 44 us | 3.3 - 4.0 us |
| ChaCha20-Poly1305 encrypt, 64 KiB | 159 - 267 MB/s | (portable code) |

For comparison, the first version of this module (shared Rijndael core, bit-by-bit GHASH) ran
AES-256-GCM at 1.2 - 2.2 MB/s and wrapped a key in 250 - 450 us.

Honest remarks:

- (Remark of 2026-12-19, superseded by the section above.) The hardware backend was simple,
  not tuned: GHASH multiplied one block at a time through general-purpose registers and counter
  blocks were built in memory; it reached about half a GB/s on the loaded machine.
- Every call expands the AES key with the portable schedule, which the hardware backends also
  use (roughly 2 - 3 us, estimated from the key-wrap figures). That dominates key wrapping with AES-NI and costs more than half of the
  throughput on 1 KiB messages. A key-context API would remove it.
- Portable key wrap runs one block per bitsliced pass (the algorithm is sequential), so three of
  the four lanes are idle; 24 AES calls take about 30 us.

## Tests

`tests/test_aead.c` builds two ctest programs: `aead` (the default build, also run as
`aead_cpu_env` and `aead_speed`) and `aead_bitwise`
(no hardware backend, bit-by-bit GHASH). Vectors are in `tests/kat/aead/` (sources, versions and
trim rules in its `README.md`). Everything that uses AES runs once per available backend:

- AES itself: FIPS 197 appendix B and C.1 - C.3, encryption and decryption; a Monte-Carlo
  cross-check against the independent Rijndael core of `src/rijndael256` (4500 random keys,
  AES-128/192/256, 1 to 9 blocks per call so that every lane count occurs, both directions, in
  place);
- GHASH: the integer-multiplication, bit-by-bit and both hardware versions (one block at a time,
  and eight blocks per reduction) against each other on 3000 random and special inputs of 1 to
  20 blocks, so that every remainder of the eight-block groups occurs (zero, all ones, single
  bits; H = 1 as identity);
- NIST CAVP `gcmEncryptExtIV{128,192,256}.rsp` and `gcmDecrypt{128,192,256}.rsp`, 1125 vectors
  each (trimmed), including 1703 decryptions that must fail;
- the 18 test cases of the McGrew-Viega GCM specification;
- RFC 3394 section 4 (6) and RFC 5649 section 6 (2);
- NIST CAVP `KW_AE`, `KW_AD`, `KWP_AE`, `KWP_AD` for 128/192/256, 100 vectors each (trimmed);
- Wycheproof `aes_gcm_test` (316), `aes_wrap_test` (165), `aes_kwp_test` (254): valid cases must
  be reproduced in both directions, invalid cases must be rejected with a zeroed output;
- round trips for lengths 0..1000, in place, combined form, all tag lengths; tampering with
  every tag bit and every byte of ciphertext, AAD and nonce, and every bit of wrapped keys;
  NULL / length / limit checks.

Independent of the backend: RFC 8439 (28 vectors: block function, stream, Poly1305 incl. the
eleven of appendix A.3, key generation, AEAD), Wycheproof `chacha20_poly1305_test` (325; nine
tests have a nonce that is not 12 bytes long and cannot be submitted through the C interface, the
Rust and Python ports take a length and reject them), the nonce generators incl. refusal at both
limits and RNG failure, and the automatic backend selection.

Differential test of the hardware AES-GCM (where the CPU has the instructions): 1233 random
cases, every message length from 0 to 300 bytes and ten longer ones up to 70000 bytes, AAD of 0
to 300 bytes and AAD-only messages up to 69668 bytes, 96-bit IVs and IVs of 1 to 64 bytes, the
three key sizes, input, output and AAD at every offset 0 .. 15 from a 16-byte boundary, and in
place. The hardware backend must give the same ciphertext and tag as the portable code and as
the hardware code before the aggregated GHASH (`nc_aead_internal_gcm_hw_ref`), each backend must
decrypt the other's output, and a modified tag must be rejected. With `NC_CPU_DISABLE=aes`
(`aead_cpu_env`) the test reports that it did not run, and every other test runs on the
portable code.

`aead_speed` (`test_aead speed`) is a measurement, not a test: it always passes and writes the
speed of the hardware backend next to that of the previous hardware code (and of the portable
code) into its log, for the machine that runs the suite.

Not tested: a message at the exact upper length limits (64 GiB and more); only the rejection of
limit + 1 is tested, on 64-bit hosts. The largest stack frame holds one AES key schedule in both
forms (about 1.2 KiB), so there is no small-stack test.

The vector files can be rebuilt with `tools/prepare_vectors.py` (selection and re-formatting
only).
