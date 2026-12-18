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

All six NIST category 1 instances, each built from the same sources with its own compile-time
parameters and its own symbol prefix `nc_mqom_<ps>_`:

| ps                    | field  | trade-off | BLC          | pk | sk | sig  |
|-----------------------|--------|-----------|--------------|----|----|------|
| `cat1_gf16_fast_ct`   | GF(16) | fast      | correlated trees | 64 | 96 | 3316 |
| `cat1_gf16_fast_ot`   | GF(16) | fast      | one tree     | 64 | 96 | 3316 |
| `cat1_gf16_short_ct`  | GF(16) | short     | correlated trees | 64 | 96 | 2932 |
| `cat1_gf16_short_ot`  | GF(16) | short     | one tree     | 64 | 96 | 2932 |
| `cat1_gf2_shorter_ct` | GF(2)  | shorter   | correlated trees | 52 | 72 | 2492 |
| `cat1_gf2_shorter_ot` | GF(2)  | shorter   | one tree     | 52 | 72 | 2492 |

Public API: `include/nc_mqom.h` (`nc_mqom_<ps>_keypair/sign/verify`, detached signatures).

## Build configuration

Portable reference configuration (equivalent to upstream `FORCE_PLATFORM_REF=1`): `FIELDS_REF`,
constant-time bitsliced Rijndael (`RIJNDAEL_BITSLICE`; public-data Rijndael uses upstream's
table code as upstream does by default), `KECCAK_PLATFORM=opt64`, and upstream's default speed toggles
(`USE_PIOP_CACHE USE_XOF_X4 AES_GRINDING_X4 USE_ENC_X8 LARGE_TREE_BFS LARGE_TREE_BFS_X8`).
No AVX2/AVX-512/AES-NI/NEON code is compiled.

## Changes vs. upstream

- Copied only the files needed for the portable build (no benchmark/, generator/, Makefiles,
  SIMD/AES-NI/VAES/ARM/external Rijndael backends, non-opt64 Keccak backends, times8 Keccak, L3/L5 params).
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
- `NC_CT_DECLASSIFY` annotations for public-by-design values (see "Constant-time").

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

Residual risks: memcheck only covers the executed configuration (portable C, `-O2`, x86-64 gcc);
other compilers/flags or the not-checked `_ot` variants and `SIGN_MEMOPT`/pre-signature paths
(same code families, `sig_id` declassified there too) are not dynamically verified. The
bitsliced key schedule is the non-CT variant (`RIJNDAEL_CT64_CT_KEYSCHED` unset) as upstream,
which is fine only because all AES keys are public salts/seeds.

## KAT status

`tests/test_mqom.c` re-implements the NIST AES-256 CTR_DRBG (portable AES, no OpenSSL) and
reproduces the first 3 vectors (pk, sk, signature) of the official round-3
`KAT/mqom3_cat1_*/PQCsignKAT_*.rsp` for all six parameter sets (trimmed copies in
`tests/kat/mqom/`). Status: **all match**.
