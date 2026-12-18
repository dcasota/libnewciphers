# SNOVA in libnewciphers

**Scheme:** SNOVA, multivariate signature over a non-commutative matrix ring; Round 3 of the
NIST Additional Digital Signature Schemes process (SNOVA v3.1).

## Upstream
- Repository: https://github.com/PQCLAB-SNOVA/SNOVA (linked from https://snova.pqclab.org)
- Commit: `bad3360841d6195b49b556876a1e8ed0bc209c54` (2026-12-13, "Implementation update: Performance
  improvements and better side-channel resistance"), branch `main`, SNOVA v3.1 (Round 3).
- Cross-checked against the Round 3 submission package https://snova.pqclab.org/files/SNOVA_Round3.zip
  (`KAT/KAT-SHAKE256`).
- License: MIT (`LICENSE`, Copyright (c) 2026 SNOVA TEAM). Files under `upstream/` keep their headers.

## Implementation chosen
Upstream's `OPT=OPT` variant (`snova_opt.c` + `symmetric.c`): portable 64-bit C, no intrinsics,
constant-time (per upstream: no secret-dependent branches/addresses at -O2/-O3), thread-safe,
clears secrets from the stack. The reference implementation (`snova_ref.c`) was *not* used because
upstream states it is not constant-time and not thread-safe. Produces identical KATs.
No AVX2/GFNI/NEON code is vendored. Little-endian targets only (as upstream).

## Parameter sets (NIST level I, public key expanded with SHAKE)
| API prefix      | upstream name | (v,o,q,l,r,m1)   | pk   | sk | sig |
|-----------------|---------------|------------------|-----:|---:|----:|
| `nc_snova_i_k_` | SNOVA_I_K     | (29,3,16,4,8,5)  |  376 | 96 | 528 |
| `nc_snova_i_b_` | SNOVA_I_B     | (27,4,16,4,6,5)  |  656 | 96 | 388 |
| `nc_snova_i_s_` | SNOVA_I_S     | (27,5,16,4,4,5)  | 1016 | 96 | 272 |

These are all three recommended level-I sets (K = smallest pk, B = balanced, S = smallest signature).
The `_AES` variants (AES-CTR public-key expansion) and levels III/V are not included; they would
need `aes.c` / additional `abq/` tables from the same commit.

## Files
- `upstream/`: `snova_opt.c`, `symmetric.c`, `symmetric.h`, `snova.h`, `keccak_opt64.h`, `abq_snova.h`,
  `abq/abq_opt.h`, `abq/abq_opt_i_{k,b,s}.h`, `abq/abq_snova_i_{k,b,s}.h` (unmodified except below).
- `nc_snova_api.c`: replaces upstream `sign.c`; detached sign/verify, same algorithm
  (48-byte seed and 16-byte salt from `nc_randombytes()`, message digest = SHAKE256(m, 64 bytes)).
  `sig` is the first `CRYPTO_BYTES` of upstream's `sm`.
- `nc_snova_namespace.h`: force-included; renames all non-static symbols to `nc_snova_<ps>_*`.
  Each parameter set is compiled as its own object library.

## Changes to upstream
- `upstream/symmetric.c`: the `__AVX512F__` / `__AVX2__` Keccak selection is disabled (guarded by an
  undefined macro) so the portable `keccak_opt64.h` is always used, even with `-march=native`.
- `upstream/snova_opt.c`: includes `nc_ct.h` and declassifies the singular-system restart flag returned
  by `solve_gauss()` in `sign_impl` (constant-time annotation only, no-op in normal builds; see below).
- Upstream `sign.c`, `rng.c`, `aes.c`, `PQCgenKAT_sign.c`, `speed.c` are not vendored.

## KAT status
- The unmodified upstream `OPT=OPT` build at the commit above reproduces the official Round 3
  `PQCsignKAT_SNOVA_I_{K,B,S}.{req,rsp}` SHAKE256-192 digests from `KAT/KAT-SHAKE256` (all 100 vectors, after
  normalising Windows CRLF line endings).
- `tests/test_snova.c` replays the first 3 vectors of each set (`tests/kat/snova/*_first3.rsp`) through
  this library using a test-only NIST AES-256 CTR_DRBG and checks pk, sk, signature and verification: **pass**.

## Constant-time
Checked with the Valgrind "ctgrind" harness (`tests/ct/ct_check.c`, `tools/ct/ct_run.sh`, targets
`snova_i_k`, `snova_i_s`): RNG output and secret keys are poisoned, keygen + sign are run under memcheck.

- **Baseline (before):** 276,082 (snova_i_k) and 244,082 (snova_i_s) reports, 22 contexts each. Almost all were `ADDR lookup_row`
  (genkeys, sk_expand, sign) plus `BRANCH sign_impl` and `nc_snova_api.c` (sign return value).
- **Root cause:** not a secret-indexed table. `lookup_row` indexes its 16-multiple tables only by
  coefficients of the *public* matrices P11/P12/P21 (expanded from the public seed); the tables
  themselves hold the secret rows (T12, vinegar). The harness poisons the whole RNG output and the
  whole sk, so the public seed (and H(pk)) looked secret. Upstream's design note ("tables must never be
  indexed by a secret"; secret x secret products are bitsliced in `bs_matmul`, the Gaussian
  elimination and GF(16) inverse are mask-based) holds. Upstream `main` at the vendored commit is the
  newest, already side-channel-hardened code; no arithmetic changes were needed, so KATs are unchanged.
- **Declassifications (NC_CT_DECLASSIFY, each commented in place):**
  1. `nc_snova_api.c` keypair: the 16-byte public seed (copied verbatim into pk).
  2. `nc_snova_api.c` sign: the pk_seed and H(pk) parts of a local copy of sk (public key material;
     sk_seed stays secret).
  3. `nc_snova_api.c` sign: the 16-byte salt (appended verbatim to the signature).
  4. `snova_opt.c` sign_impl: the 1-bit "linear system singular, retry with next counter" flag
     (probability ~1/16 per attempt, standard UOV-family rejection; reveals only that a discarded
     vinegar choice was unusable).
- **After:** 0 memcheck errors for both targets.
- **div/mod:** all `/` and `%` operate on loop indices / compile-time constants. Secret GF(16)
  products use plain integer multiplication of nibble-spread values (`gen_a_FqS_sec`, `ct_gf_mult`,
  `spread`); this is constant time on x86-64 / AArch64 but may not be on CPUs with early-terminating
  multipliers (some Cortex-M3, old PowerPC).
- **Performance:** no change (the annotations compile to nothing; one extra 96-byte copy of sk in
  sign).
