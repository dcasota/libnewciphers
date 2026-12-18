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
Parameters are run-time tables in upstream, so all 12 sets come from one compiled code base:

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
  constant-time changes listed below (`ct_utils.c`, `rsd.c`, `sdith_signature.c`).
- `upstream/lib/sha3/`: XKCP Keccak with the portable `opt64` backend (no AVX2/NEON/asm). Unmodified.
- `upstream/lib/aes/`: portable AES-128 / Rijndael-256 sources (no AES-NI). Kept for reference and
  headers only; the four `.c` files are **no longer compiled** (replaced by `ct/ct_rijndael.c`).
- Built with `-DONLY_REF_IMPLEMENTATION` (upstream's portable reference path, like the NIST
  `Reference_Implementation` package) and GNU C11 (upstream uses `typeof`).
- `nc_sdith_namespace.h` (generated from `nm`) is force-included and renames every external
  upstream symbol to `nc_sdith_*`.
- `nc_sdith.c` replaces upstream's `kat/sdith_cat1_short/sign.c`: same entropy draw order (so the
  NIST KATs are reproduced), randomness from `nc_randombytes()`, detached signature API,
  scratch buffers zeroized.

## Tests / KAT status
`tests/test_sdith.c`: per set, keygen/sign/verify round trips with tampered message, tampered
signature and truncated-length rejection; then KAT reproduction with the NIST AES-256 CTR_DRBG
(portable AES in the test, no OpenSSL). `tests/kat/sdith/*.rsp` are the first 3 records (cat1) or
the first record (cat3/cat5) of upstream `kat_r3/SDITH_<SET>/PQCsignKAT_*.rsp`.
**Status: all 12 sets match byte for byte (pk, sk, signature) and the KAT signatures verify.**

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
- `gfXXX_inverse_ref` (variable-time extended Euclid) is only reached on public values in signing;
  re-check if it is ever applied to secrets.
- Verification is not constant-time (it only handles public data, as upstream intends).
- The bitsliced AES is slower than the old T-table code (no AES-NI path is built).

## Caveats
- Upstream states that only its AVX2/AES-NI backend is constant-time; this port hardens the
  portable path instead (see "Constant-time" above).
- The reference path is markedly slower than upstream's optimized build.
