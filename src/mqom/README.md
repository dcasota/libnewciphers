# MQOM (libnewciphers integration)

MQOM ("MQ on my Mind") is a post-quantum signature scheme based on the hardness of the
unstructured multivariate quadratic (MQ) problem, built with the MPC-in-the-head /
VOLE-in-the-head paradigm. It is a round-3 candidate of NIST's additional PQC signatures
process (NIST IR 8610).

## Upstream

- Website: https://mqom.org (resources page: https://mqom.org/resources.html)
- Version: **MQOM v3.0.0 = NIST round-3 ("tweaked") submission package**
  - Package: https://mqom.org/docs/mqom-v3.zip, `submission_package_v3/Reference_Implementation/mqom3_cat1_*`
  - The C code is identical to git tag `v3.0.0` (commit `d9c64e386b186ee186684a0389fc32009bd67cd1`)
    of https://github.com/mqom/mqom-v3 (the git tree keeps parameter headers in `parameters/`;
    the package flattens them, as done here).
  - Later upstream `main` commits: the one constant-time related commit, `2b0780e` ("refuse the
    table implementations on secret data unless accepted"), is ported (compile-time guards only, see
    "Constant-time"). The others (fail-closed checks, extra wiping in code paths we do not build,
    liboqs/SUPERCOP/AVX/NEON integration) are not included; none changes outputs.
- License: MIT (CryptoExperts), see `LICENSE`. Third-party parts keep their in-file notices:
  XKCP Keccak (`sha3/`, CC0/public domain), BearSSL-derived bitsliced AES/Rijndael
  (`rijndael/rijndael_ct64*`, MIT).

## Parameter sets included

All 18 instances of the specification (MQOM v3.0.0 defines exactly these: NIST security
category 1 / 3 / 5 x {gf16-fast, gf16-short, gf2-shorter} x {correlated trees, one tree}; the
round-2 base fields GF(256) and the 3-/5-round variants no longer exist in v3). Each instance is
built from the same sources with its own compile-time parameters and its own symbol prefix
`nc_mqom_<ps>_`:

| ps (`_ct` / `_ot`)        | cat | field  | trade-off | cipher / XOF            | pk  | sk  | sig `_ct` / `_ot` |
|---------------------------|-----|--------|-----------|-------------------------|-----|-----|-------------------|
| `cat1_gf16_fast_{ct,ot}`  | 1   | GF(16) | fast      | AES-128 / SHAKE128      | 64  | 96  | 3316 / 3316       |
| `cat1_gf16_short_{ct,ot}` | 1   | GF(16) | short     | AES-128 / SHAKE128      | 64  | 96  | 2932 / 2932       |
| `cat1_gf2_shorter_{ct,ot}`| 1   | GF(2)  | shorter   | AES-128 / SHAKE128      | 52  | 72  | 2492 / 2492       |
| `cat3_gf16_fast_{ct,ot}`  | 3   | GF(16) | fast      | Rijndael-256* / SHAKE256| 96  | 144 | 7564 / 7660       |
| `cat3_gf16_short_{ct,ot}` | 3   | GF(16) | short     | Rijndael-256* / SHAKE256| 96  | 144 | 6556 / 6556       |
| `cat3_gf2_shorter_{ct,ot}`| 3   | GF(2)  | shorter   | Rijndael-256* / SHAKE256| 78  | 108 | 5932 / 5890       |
| `cat5_gf16_fast_{ct,ot}`  | 5   | GF(16) | fast      | Rijndael-256 / SHAKE256 | 128 | 192 | 13540 / 13380     |
| `cat5_gf16_short_{ct,ot}` | 5   | GF(16) | short     | Rijndael-256 / SHAKE256 | 128 | 192 | 12100 / 11716     |
| `cat5_gf2_shorter_{ct,ot}`| 5   | GF(2)  | shorter   | Rijndael-256 / SHAKE256 | 104 | 144 | 10836 / 10804     |

`_ct` = Correlated-Trees batch line commitment, `_ot` = One-Tree. Rijndael-256 = 256-bit block,
256-bit key; (*) category 3 pads its 192-bit keys and plaintexts with 64 zero bits and truncates
the ciphertext (`enc_local.h`).

Public API: `include/nc_mqom.h` (`nc_mqom_<ps>_keypair/sign/verify`, detached signatures).
The parameter headers `mqom3_parameters_cat{1,3,5}_*.h` are unmodified copies of upstream's
`parameters/` directory.

## Build configuration

Portable reference configuration (equivalent to upstream `FORCE_PLATFORM_REF=1`): `FIELDS_REF`,
constant-time bitsliced Rijndael (`RIJNDAEL_BITSLICE`; public-data Rijndael uses upstream's
table code as upstream does by default), `KECCAK_PLATFORM=opt64`, and upstream's default speed toggles
(`USE_PIOP_CACHE USE_XOF_X4 AES_GRINDING_X4 USE_ENC_X8 LARGE_TREE_BFS LARGE_TREE_BFS_X8`).
No AVX2/AVX-512/AES-NI/NEON code is compiled.

## Changes vs. upstream

- Copied only the files needed for the portable build (no benchmark/, generator/, Makefiles,
  SIMD/AES-NI/VAES/ARM/external Rijndael backends, non-opt64 Keccak backends, times8 Keccak).
- `common.h`: removed the weak dummy `alloc_peak_usage` variable (unused outside benchmarks;
  MinGW emits un-prefixed `.weak.*` symbols for it).
- Added `nc_mqom_namespace.h` (force-included): sets upstream's `MQOM_NAMESPACE` /
  `MQOM_PUBLIC_API_NAMESPACE` to `nc_mqom_<ps>_`, namespaces XKCP Keccak symbols, maps
  `randombytes` to `nc_mqom_randombytes`.
- Added `nc_mqom_randombytes.c` (shim to `nc_randombytes()`) and `nc_mqom_api.c` (public wrapper,
  with static asserts that the public size macros match upstream's).
- `mqom_cleanse` (`common.h`) and `rijndael_cleanse` (`rijndael/rijndael_common.h`) now call
  `nc_memzero()`; the remaining plain `memset` wipes (signature/key buffers on error, table/ref
  Rijndael state) go through them, so no wipe can be elided as a dead store.
- `mqom_free(ptr, size)` (`common.h`) wipes the buffer with `nc_memzero()` before `free()`.
  Upstream wipes the buffers it considers secret by hand before releasing them; the wrapper makes
  "every heap buffer is wiped before it is released" independent of the call sites (the size
  passed to `mqom_free` is the allocation size at every call site; cross-checked).
- `NC_CT_DECLASSIFY` annotations for public-by-design values (see "Constant-time").
- Fixes ported from upstream commits after v3.0.0 (found by the upstream drift review of
  2026-12-22, `docs/reviews/upstream-drift/`, rows MQOM-1 to MQOM-3; each hunk is marked
  `libnewciphers:` with the commit link). Known answers are unchanged for all 18 sets.
  - [`38213d974a`](https://github.com/mqom/mqom-v3/commit/38213d974a) (`common.h`):
    `ERR_NULL()` sets `ret = -1` before it jumps to the cleanup. Before, a NULL result after an
    earlier success left `ret == 0`: in the One-Tree (`_ot`) sets, a failed allocation of
    `lseed_e` in `blc/blc_ot_default.c` (BLC commit) made `sign` return success with a
    signature that does not verify. All 18 `ERR_NULL` sites were checked; the other ones
    already had `ret = -1`, or test a key schedule that fails only for a NULL context. No
    direct `goto` to a cleanup is reached with `ret == 0` other than the deliberate early
    successes (nothing to encrypt, no challenge index requested).
  - [`bb0646cc1e`](https://github.com/mqom/mqom-v3/commit/bb0646cc1e)
    (`fields/fields_ref.h`, `gf16_lift_ref`): the last bit of the GF(16) value is passed
    through the `volatile` mask like the other three, so that a compiler cannot see it as a
    0/1 value and branch on it. The value can be secret (the witness of the GF(16) sets).
  - [`a698752c44`](https://github.com/mqom/mqom-v3/commit/a698752c44)
    (`rijndael/rijndael_ct64_enc.h`) and
    [`951a72954e`](https://github.com/mqom/mqom-v3/commit/951a72954e)
    (`blc/seed_commit_impl.h`, `blc/seed_commit_memopt_impl.h`): the bitsliced Rijndael
    states and words, and the LinOrtho seeds, flat seed copies and ciphertexts of the
    SeedCommit x2/x4 variants, are wiped after use; they held secret seeds (as plaintexts) and
    their encryptions. The `keygen.c` part of `951a72954e` was already done here.

## Constant-time

Checked with the library's Valgrind/memcheck harness (`tools/ct/`, targets `mqom_gf16_fast_ct`
and `mqom_gf2_shorter_ct`: all RNG output and the whole secret key poisoned, keypair + sign).
Before: ~29M errors / ~1190 contexts. After: **0 errors / 0 contexts** for both targets.

Root cause: every finding came from *public* data that the harness poisons, not from secret data:
the salt and the public seed `mseed_eq` come from `randombytes`, `sk` starts with a copy of `pk`,
and the Fiat-Shamir digest `sig_id` (hence the grinding nonce and `i_star`) is computed from
poisoned values. The tweaked salts and `mseed_eq` are the AES *keys* (non-CT bitsliced key
schedule `aes128_ct64_setkey_enc`, table `enc_key_sched_pub`); `mseed_eq` keys the table-AES PRG
of `ExpandEquations`; `i_star` drives the challenge grinding (`DeriveChallenge_x2`) and the opening
(`SmallGGMTree_Open`, `CT_BLC_Open` memcpy). Once those are declassified at their source, nothing
else is flagged, which also shows that the table AES (`*_pub` path) never processes a secret seed
when signing: secret GGM-tree seeds go through the constant-time bitsliced AES (`RIJNDAEL_BITSLICE`),
and the `*_pub` GGM functions are only used by verification. GF(2)/GF(16)/GF(256) arithmetic in
`FIELDS_REF` is mask-based (no tables, branches or secret-dependent division; `/` and `%` only on
public sizes/indices).

Declassifications (`NC_CT_DECLASSIFY`, no-ops unless `NC_CT_TESTING`):
- `crypto_sign.c`: the salt (written in clear into the signature) and the first `MQOM3_PK_SIZE`
  bytes of `sk` (= `pk` = `mseed_eq | y`).
- `keygen.c`: `mseed_eq` (the public seed, copied into `pk`).
- `sign.c`, `sign_memopt.c`, `sign_pre.c`: `sig_id` (first field of the signature).

Hardening ported from upstream `2b0780e`: `RIJNDAEL_TABLE` (table AES as the *private* backend) and
`USE_GF256_TABLE_MULT` / `USE_GF256_TABLE_LOG_EXP` with `FIELDS_REF` now refuse to compile unless
`NON_CONSTANT_TIME_LUT` is defined. None of these is enabled in this build.

### Which Rijndael and field back ends are on the call path

Checked on the built objects (`nm` on the archive members), not only from the build flags:

- Every cipher call that can see secret data (the `enc_*` functions without `_pub`: GGM
  expansion, SeedCommit and SeedExpand of the signer) resolves to `aes128_ct64_*` (category 1) or
  `rijndael256_ct64_*` (categories 3 and 5): the BearSSL-derived **bitsliced, table-free**
  implementation of `rijndael/rijndael_ct64.c`.
- The `enc_*_pub` functions resolve to `*_table_*` (`rijndael/rijndael_table.c`, T-tables). They
  are called only with public keys *and* public plaintexts: the PRG of ExpandEquations (public
  `seed_eq`, counters), the grinding (keys and plaintexts derived from the public `sig_id`), and
  the verifier's GGM / SeedCommit / SeedExpand. This is upstream's default split.
- `rijndael/rijndael_ref.c` is compiled but empty in this configuration (it is the body of the
  `RIJNDAEL_CONSTANT_TIME_REF` back end, which is not selected).
- Fields: `fields/fields_ref.h` (mask based). The table variants (`USE_GF256_TABLE_*`) are not
  defined; their tables are not in the library.

### Resolved / remaining risks

- *Key schedule.* The bitsliced key schedule is the non-constant-time variant
  (`RIJNDAEL_CT64_CT_KEYSCHED` unset), as upstream. This is not a leak: every one of the 53
  `enc_key_sched*` call sites in the tree was read, and each key is a tweaked salt (public salt,
  public tree / repetition index), the public `seed_eq`, or a grinding key derived from the
  public `sig_id`. No secret value is ever used as a cipher key in MQOM v3; secrets are
  plaintexts only.
- *Heap.* All heap buffers are wiped before release (see "Changes vs. upstream"); every
  allocation result is checked and an allocation failure makes sign / verify return an error.
- *Not resolvable here:* memcheck only covers the executed configuration (portable C, `-O2`,
  x86-64 gcc, the two `_ct` targets named above). Other compilers / flags and the 16 other
  parameter sets (same code families; `sig_id` is declassified in their code paths too) are not
  dynamically verified; the harness needs Linux/Valgrind.

## Robustness

- **No global state.** The library has no writable static data and no lazily initialised
  tables: all functions are re-entrant and may be called from several threads at once.
- **Stack.** Large buffers (GGM trees, leaf seeds and commitments, the BLC key, PIOP caches) are
  heap-allocated by upstream. Measured: the largest single frame on the public call path is
  about 20 KB (`-fstack-usage`; the 100-158 KB frames of the `*_memopt` functions are not on
  it), and keypair + sign + verify of all 18 sets complete on a thread with a 128 KB stack
  (16 of the 18 on 64 KB; the two `cat3_gf2_shorter` sets need between 64 and 128 KB). A 1 MB
  thread stack therefore leaves a margin of more than 8x.
- **Errors.** No `abort`/`assert`/`exit` and no printing on the public call path: the only
  `abort()` calls in the library are in XKCP's `ODDuplexingFast*` functions (never called by
  SHAKE) and the only `printf` calls in the `*_BLC_PrintConfig_*` diagnostics (never called).
  RNG failure, allocation failure and NULL arguments are returned as errors; on a signing error the signature buffer is wiped
  and `*siglen` is 0. `tests/test_mqom.c` checks this for allocations: with GNU ld it wraps
  `malloc`/`calloc`/`free` and makes every single allocation of keypair, sign and verify fail
  in turn, for all 18 sets; each call must then fail with wiped output, or (for the optional
  SeedExpand cache) succeed with exactly the output of an undisturbed run, verify must never
  accept a forged signature, and nothing may leak. A message length whose bit count does not fit in a `size_t` is rejected
  before the message is read.
- **Malformed signatures.** The signature has a fixed length and fixed field offsets; `verify`
  rejects any other length before touching the buffer. For One-Tree sets the set of revealed
  GGM nodes is recomputed from the challenge and bounded by `T_open` before any node is read.
- Dead code: the memory-optimised sign/verify paths (`*_memopt`), the pre-signature API
  (`sign_pre.c`) and the streaming verifier (`verify_stream_*.c`) are compiled, as upstream
  does, but are not reachable from `nc_mqom.h`.

## KAT status

`tests/test_mqom.c` re-implements the NIST AES-256 CTR_DRBG (portable AES, no OpenSSL) and
reproduces pk, sk and signature of the official round-3 `KAT/mqom3_<ps>/PQCsignKAT_*.rsp` for
all 18 parameter sets. `tests/kat/mqom/PQCsignKAT_<ps>.rsp` holds the first 10 of the 100
official vectors of each set (byte-identical prefixes of the official files, 61-286 KB each);
the test runs every vector found in a file, so the complete official files can be checked by
running the test binary in a directory that contains them. Status: **all 18 x 10 vectors
match**; in addition the complete official files were run once during the audit: all
18 x 100 vectors match.

Negative tests (every set): one bit flipped in every signature field, truncated / halved /
empty / extended signatures, all-zero, all-ones and pseudo-random signatures, valid header with
a pseudo-random opening or tail, wrong public key, modified and extended message, NULL
arguments, over-long message length, failing RNG (keypair and sign must fail, `*siglen == 0`).
