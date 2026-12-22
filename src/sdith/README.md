# SDitH (Syndrome Decoding in the Head) — libnewciphers integration

## Upstream
- Repository: https://github.com/sdith/sdith
- Version: tag **v3.0.0**, commit `ce7adf06476674d4ff990f378f83f9981cd6745b` (2026-09-08),
  i.e. the **round-3 "tweaked"** submission (SDitH v3, VOLE-in-the-Head) for NIST's Additional
  PQC Signatures (round 3 per NIST IR 8610). Specification: `docs/sdith-v3.0.pdf` in upstream.
- License: Apache-2.0 (`LICENSE.txt`, `NOTICE` copied verbatim). `lib/sha3` is from XKCP
  (XKCP licensing, "multiple licenses" per upstream NOTICE), `lib/aes/aes_ansi_*` is the public-domain Rijmen–Bosselaers–Barreto
  Rijndael code; see `NOTICE`.

## Parameter sets
The specification (SDitH v3.0) defines 12 instances: NIST category 1 / 3 / 5 x {short, fast} x
{proof of work over SHAKE, proof of work over the block cipher}. All 12 are built; parameters are
run-time tables in upstream, so they come from one compiled code base:

| set (`nc_sdith_<ps>_*`) | pk | sk | sig |
|---|---|---|---|
| cat1_short / cat1_short_cipherpow | 70 | 147 | 3721 / 3721 |
| cat1_fast / cat1_fast_cipherpow   | 70 | 147 | 4914 / 4643 |
| cat3_short / cat3_short_cipherpow | 98 | 208 | 8484 / 8484 |
| cat3_fast / cat3_fast_cipherpow   | 98 | 208 | 10852 / 10452 |
| cat5_short / cat5_short_cipherpow | 132 | 275 | 15147 / 15147 |
| cat5_fast / cat5_fast_cipherpow   | 132 | 275 | 19144 / 19144 |

`*_cipherpow` = the official variant whose proof-of-work grinding uses the block cipher instead of SHAKE.
Signatures are fixed-length and detached; secret key = pk || secret part (upstream layout).

## What was vendored / changed
- `upstream/src/`: all of upstream `src/` except the `*_avx2.c` files. Unmodified except for the
  constant-time changes listed below (`ct_utils.c`, `rsd.c`, `sdith_signature.c`) and the
  robustness fixes listed under "Robustness fixes" (`sdith_signature.c/.h`, `rsd.c`,
  `sdith_prng.c`), and the alignment of one verification buffer (`sdith_signature.c`, see
  "Undefined behaviour fixed").
- `upstream/lib/sha3/`: XKCP Keccak with the portable `opt64` backend (no AVX2/NEON/asm).
  Unmodified except for the lane access of `opt64/KeccakP-1600-opt64.c` and
  `opt64/KeccakP-1600-64.macros` (see "Undefined behaviour fixed" below).
- `upstream/lib/aes/`: portable AES-128 / Rijndael-256 sources (no AES-NI). Kept for reference and
  headers only; the four `.c` files are **no longer compiled** (replaced by `ct/ct_rijndael.c`).
- Built with `-DONLY_REF_IMPLEMENTATION` (upstream's portable reference path, like the NIST
  `Reference_Implementation` package) and GNU C11 (upstream uses `typeof`).
- `nc_sdith_namespace.h` (generated from `nm`) is force-included and renames every external
  upstream symbol to `nc_sdith_*`.
- `nc_sdith.c` replaces upstream's `kat/sdith_cat1_short/sign.c`: same entropy draw order (so the
  NIST KATs are reproduced), randomness from `nc_randombytes()`, detached signature API,
  scratch buffers zeroized, NULL / length argument checks.

## Undefined behaviour fixed (results unchanged; all KATs still match)
UndefinedBehaviorSanitizer (clang 18.1.3, the CI workflow, `docs/CI.md`) reported misaligned
`uint64_t` loads in two places; both are fixed locally and marked `libnewciphers` in the source.
On x86-64 and AArch64 the compilers produced working code; on processors that fault on a
misaligned access (32-bit Arm, SPARC, MIPS) they can crash.
- **XKCP Keccak** (`KeccakP-1600-opt64.c`, `KeccakP-1600-64.macros`): `AddLanes`,
  `ExtractAndAddLanes` and the two `FastLoop_Absorb` functions read (and wrote) the caller's
  byte buffers through `uint64_t` pointers; messages and scheme buffers need not be 8-aligned.
  They now use `memcpy` (`nc_xkcp_load64` / `nc_xkcp_store64`, `addInput` takes a byte pointer
  through `loadInputLane`), the same change as XKCP commit 78477d2 (2026-06-12, "Fix unaligned
  and aliasing-violating lane accesses in portable code"), which SDitH's copy predates. The
  compilers emit one load or store for each, as before.
- **GGM tree, verification** (`sdith_signature.c`): `verif_delta0` in `sdith_verify` was mapped
  without alignment directly after the `tau * 4` bytes of `verif_hidden_leaves_idx`, so for an
  odd `tau` (8 of the 12 sets) `extract_kappabit_uint` (`ggm.c`, from `hidden_leaves_indexes2`
  and `delta1_from_delta0_ref`) read it as misaligned `uint64_t` words. It is now mapped with
  alignment 32, like the buffers around it, in `sdith_verify` and `sdith_verify_tmp_bytes` (the
  scratch area grows by at most 31 bytes). Upstream issue 9 of `sdith/sdith` reports it, and
  the open pull request 10 there makes the same change.

## Robustness fixes (behaviour of valid inputs unchanged; all KATs still match)
- **No process abort when signing fails.** `sdith_sign()` called `abort()` when the 32-bit
  proof-of-work counter space was exhausted ("TODO return code?" in upstream). It now returns a
  status; `nc_sdith_<ps>_sign` returns an error, wipes the partial signature and sets
  `*siglen = 0`.
- **Endless loop removed.** If the proof of work returned an all-zero `delta0` (which the verifier
  rejects), upstream retried *without advancing the counter*: the same counter gives the same
  `delta0`, forever. The counter is now advanced. Probability per signature: 2^-(tau*kappa)
  (2^-119 or less), i.e. never observed, but a library must not be able to hang.
- **Secret key-generation state wiped.** `rsd_generate_random_instance_ref` left the keygen PRNG
  context (round keys of the secret-key seed, buffered key stream) and the last accepted draw on
  the stack; the category-3 key schedule left a copy of the secret-key seed on the stack. All are
  now wiped with `nc_memzero`.
- **Opaque context sizes checked.** The public headers declare `xof_ctx`, `matrix_rng_t` and
  `keygen_rng_ctx` as fixed-size blobs that `sdith_prng.c` casts to the real structures; nothing
  checked the sizes. `_Static_assert`s now do, and a big-endian target is refused at compile time
  (the code reads integers through `memcpy`/unions).
- **Message length.** XKCP counts lengths in bits in a `size_t`; `nc_sdith.c` rejects messages of
  `SIZE_MAX / 8` bytes or more (512 MB on a 32-bit target) instead of hashing a wrapped length.
- **Global state / threads.** There is no writable static data; all functions are re-entrant.
- **Stack / heap.** The scheme uses one heap scratch area per call (`sdith_*_tmp_bytes`, up to
  4.0 MB for signing with `cat5_short`, 0.3-2.3 MB for the other sets), allocated and checked in `nc_sdith.c` and wiped before `free` for keygen and
  signing. Stack use is small: keypair + sign + verify of all 12 sets complete on a thread with a
  64 KB stack (the smallest Windows reservation).
- **Malformed signatures.** The signature has a fixed length and fixed field offsets; any other
  length is rejected before the buffer is read. Everything that indexes memory during
  verification (the hidden-leaf indexes, the number of opened nodes) is recomputed from the
  proof-of-work output and bounded (`topen <= target_topen`) before use; the unused tail of the
  sibling path must be zero. The remaining `CREQUIRE`/`abort()` sites are parameter-table
  consistency checks and two unreachable `default:` arms of the GGM opening (their selector is
  written by the same function); none depends on a signature, key or message.

## Tests / KAT status
`tests/test_sdith.c`: per set, keygen/sign/verify round trips with tampered message, tampered
signature and truncated-length rejection; then KAT reproduction with the NIST AES-256 CTR_DRBG
(portable AES in the test, no OpenSSL). `tests/kat/sdith/*.rsp` are the first 10 records (cat1) or
the first 5 records (cat3/cat5) of upstream `kat_r3/SDITH_<SET>/PQCsignKAT_*.rsp` (byte-identical
prefixes, 88-198 KB each). The earlier 3 / 1 records were a file-size and run-time economy (a
category-5 record is about 39 KB of hex and the pure-Python port needs up to 13 s per record);
the code has no limitation. The test runs every record of a file, so the complete official files
can be checked by running the test binary in a directory that contains them.
**Status: all 12 sets match byte for byte (pk, sk, signature) on all 80 records and the KAT
signatures verify;** in addition the complete official files were run once during the audit:
all 12 x 100 records match.

Negative tests (every set): one bit flipped in every region of the signature, truncated / halved /
empty / extended signatures, all-zero, all-ones and pseudo-random signatures, a valid
proof-of-work trailer with a pseudo-random body, wrong public key, modified and extended message,
NULL arguments, over-long message length, failing RNG.

## Constant-time
Checked with the Valgrind "ctgrind" harness (`tools/ct/ct_build.sh` + `ct_run.sh`, targets
`sdith_cat1_short`, `sdith_cat1_fast`; RNG output and secret keys poisoned). Additionally run with
a local sdith-only harness on `cat1_fast_cipherpow`, `cat3_fast`, `cat5_fast_cipherpow` (Rijndael-256
and cipher-PoW paths). Before: ~58M errors / ~530 contexts. After: **0 errors, 0 contexts**.

Changes (outputs unchanged: all 12 KATs still match byte for byte):
- **AES-128 / Rijndael-256** (`ct/ct_rijndael.c`, new): upstream's portable path used T-tables /
  S-box and xtime tables indexed by GGM seeds and secret-key-seed keystream (the AES *keys* are
  secret). Replaced by a constant-time implementation with the same API and the same round-key byte
  layout: SubBytes = BearSSL `ct64` ortho transpose + Boyar-Peralta bitsliced S-box (MIT) over 64
  bytes (4 AES / 2 Rijndael-256 blocks per batch, CTR calls batched), ShiftRows as a public byte
  permutation, MixColumns with branch-free SWAR xtime. Key schedules use the same bitsliced S-box
  (no table). Key-schedule and state buffers are wiped with `nc_memzero`.
- `ct_utils.c`: `mask_lt` / `mask_eq` rewritten without comparison operators (borrow / `(t|-t)>>63`
  arithmetic) and passed through an `asm volatile` value barrier so GCC cannot turn the selects back
  into branches; `div_rem_u32` (secret dividend, used to reduce the secret solution positions and in
  the mux encoding) had an `if (rem >= d)` per bit -> branch-free conditional subtract. No other `/`
  or `%` touches secret data (grepped: all remaining ones are on public dimensions/indices).
- `ct/ct_rijndael.c` `aes128_nocarry_ct` (2026-12-22): the loop that prepares up to four counter
  blocks computes `c = lo + i + b` from the secret-derived low half of the counter block. GCC 13.3
  at `-O2` for AArch64 ran the loop on `c`, ended it by comparing `c` with `lo + i + n` and
  addressed the three pointer arrays through `c` (memcheck on linux-arm64, `sdith_cat1_fast` and
  `sdith_cat1_short`: one branch at `:326`, three stores at `:329` to `:331`). Iterations and
  addresses were the same for every secret, but they were computed from secret-derived values.
  `lo` now passes an optimisation barrier (`SDITH_CT_OPAQUE`, an empty `asm` statement) in every
  iteration, so the public `b` stays the loop counter and the index. Outputs unchanged (all KATs).
- `upstream/src/vole_expansion.c` `prover_midsize_to_fullsize_std_vole_ct_ref` (**local change to
  an upstream file**, 2026-12-22): `sdith_sign` calls it with `out_u == in_u`, and the function
  copied with `memcpy(out_u, in_u, ...)`, i.e. onto itself, which `memcpy` does not allow.
  memcheck reported it where the call is not inlined ("Source and destination overlap in
  memcpy", GCC 13.3 on linux-arm64; it was the fifth context of the two targets there and is a
  memory-rule finding, not a timing one). The copy is skipped when the two pointers, both public,
  are equal. After both changes: 0 contexts for `sdith_cat1_fast` and `sdith_cat1_short` with
  GCC 13.3 and with zig 0.17.1 on linux-arm64 and linux-x86_64 (run [50995693591](https://github.com/dcasota/libnewciphers/actions/runs/50995693591);
  `docs/CT_EVIDENCE.md`, section 1a).
- `rsd.c` (keygen): the rejection test of the position sampler is computed branch-free and only the
  1-bit reject flag is declassified (see below).

Declassifications (`NC_CT_DECLASSIFY`, all public by design, each commented in the source):
- `rsd.c`: rejection flag of the uniform sampler (`pos >= npw_max`). Whether a draw is rejected is
  independent of the accepted value; the number of retries reveals nothing about the solution.
- `sdith_signature.c`: `global_salt` (a signature field); `hash_aux` and `hash_lines` (Fiat-Shamir
  challenges recomputed by the verifier; they seed the public consistency-check matrix and the PIOP
  batching challenges); `hash_piop` (Fiat-Shamir challenge stored in the signature). Everything that
  branches after it -- the PoW grinding counter, `delta0`/`delta1`, the hidden-leaf indexes, the
  quicksort / `estimate_topen` / GGM sibling-path opening -- is a function of `hash_piop` only and is
  recomputed by the verifier. Without these declassifications the run shows 25 contexts, all in
  exactly those challenge-driven code paths (PoW loop, `bitvec_is_zero_nonct`, quicksort,
  `estimate_topen`, GGM opening, cchk matrix-times-vector).

Residual risks / scope:
- memcheck checks the compiled `-O2` GCC/Linux binary; other compilers/flags (e.g. MSVC, `-O3`
  with aggressive if-conversion reversal) are not verified. Variable-latency instructions are not
  seen by memcheck: secret-dependent shift counts (`rsd_encode_solution`) and 64-bit multiplies
  (MixColumns xtime) are assumed constant time on x86-64 / AArch64.
- `gfXXX_inverse_ref` (variable-time extended Euclid): resolved by reading the call graph. Its only
  caller is `delta2_from_delta1_ref`, whose only caller is `sdith_verify` (the signer never
  inverts). The argument is the verifier's public point `delta1`, and it is non-zero: `delta0` is
  rejected if zero and `delta1` is its block-wise Gray code (a bijection), so the
  `CREQUIRE("inverse of 0")` abort cannot be reached from a signature.
- Verification is not constant-time (it only handles public data, as upstream intends).
- The bitsliced AES is slower than the old T-table code (no AES-NI path is built).

## Caveats
- Upstream states that only its AVX2/AES-NI backend is constant-time; this port hardens the
  portable path instead (see "Constant-time" above) and checks it with memcheck, so the caveat
  does not apply to the code that is built here.
- The reference path is markedly slower than upstream's optimized build (no AVX2/AES-NI/PCLMUL
  code is compiled); this is a performance limitation only.
- Little-endian targets only (compile-time check).
- Stack temporaries of the signer (field elements, XOF states) are not wiped, as upstream; the
  heap scratch area, which holds the VOLE correlation, the GGM tree and the expanded witness, is.
