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

## Parameter sets (public key expanded with SHAKE)
| API prefix        | upstream name | level | (v,o,q,l,r,m1)   | pk   | sk | sig |
|-------------------|---------------|-------|------------------|-----:|---:|----:|
| `nc_snova_i_k_`   | SNOVA_I_K     | 1 | (29,3,16,4,8,5)  |  376 | 96 | 528 |
| `nc_snova_i_b_`   | SNOVA_I_B     | 1 | (27,4,16,4,6,5)  |  656 | 96 | 388 |
| `nc_snova_i_s_`   | SNOVA_I_S     | 1 | (27,5,16,4,4,5)  | 1016 | 96 | 272 |
| `nc_snova_iii_k_` | SNOVA_III_K   | 3 | (38,4,16,4,8,7)  |  912 | 96 | 688 |
| `nc_snova_iii_b_` | SNOVA_III_B   | 3 | (38,5,16,4,6,7)  | 1416 | 96 | 532 |
| `nc_snova_iii_s_` | SNOVA_III_S   | 3 | (38,6,16,4,5,7)  | 2032 | 96 | 456 |
| `nc_snova_v_k_`   | SNOVA_V_K     | 5 | (40,4,16,5,8,6)  | 1216 | 96 | 896 |
| `nc_snova_v_b_`   | SNOVA_V_B     | 5 | (40,5,16,5,6,6)  | 1891 | 96 | 691 |
| `nc_snova_v_s_`   | SNOVA_V_S     | 5 | (40,6,16,5,5,6)  | 2716 | 96 | 591 |

K = smallest public key, B = balanced, S = smallest signature. SNOVA v3.1 defines 18 parameter sets:
these nine and the same nine with the public key expanded by AES-128-CTR (`*_AES`).
**In:** all nine SHAKE sets. **Out:** the nine `*_AES` sets. Reason: they need upstream's `aes.c`
(55 KB, a copy of liboqs' AES with its own allocation and platform switches) or a second AES in this
library, they differ from the SHAKE sets only in how the public matrices are expanded from the public
seed (same sizes, same security claim; the AES variant exists for speed on CPUs with AES instructions,
which the portable build does not use), and neither port has them. Adding them is a build-system change
(`-DAESCTR` + `aes.c`), not a change to the scheme code.

Return values: every function returns `NC_ERR` (never aborts) on a NULL argument or when the system RNG
fails or an internal allocation fails. No global mutable state (see "Thread safety and stack").

## Files
- `upstream/`: `snova_opt.c`, `symmetric.c`, `symmetric.h`, `snova.h`, `keccak_opt64.h`, `abq_snova.h`,
  `abq/abq_opt.h`, `abq/abq_opt_{i,iii,v}_{k,b,s}.h`, `abq/abq_snova_{i,iii,v}_{k,b,s}.h` (unmodified
  except below; the level III/V tables were taken from the same upstream commit).
- `nc_snova_api.c`: replaces upstream `sign.c`; detached sign/verify, same algorithm
  (48-byte seed and 16-byte salt from `nc_randombytes()`, message digest = SHAKE256(m, 64 bytes)).
  `sig` is the first `CRYPTO_BYTES` of upstream's `sm`. An empty message given as `(NULL, 0)`
  reaches upstream's `shake256()` as a valid pointer with length 0: that function copies the
  last partial block with `memcpy(block, in, inlen)`, undefined behaviour for a null `in` even
  with length 0 (UndefinedBehaviorSanitizer reported it, `docs/CI.md`). Same digest.
- `nc_snova_namespace.h`: force-included; renames all non-static symbols to `nc_snova_<ps>_*`.
  Each parameter set is compiled as its own object library.

## Changes to upstream
- `upstream/symmetric.c`: the `__AVX512F__` / `__AVX2__` Keccak selection is disabled (guarded by an
  undefined macro) so the portable `keccak_opt64.h` is always used, even with `-march=native`.
- `upstream/snova_opt.c`: includes `nc_ct.h` and declassifies the singular-system restart flag returned
  by `solve_gauss()` in `sign_impl` (constant-time annotation only, no-op in normal builds; see below).
- Upstream `sign.c`, `rng.c`, `aes.c`, `PQCgenKAT_sign.c`, `speed.c` are not vendored.

## Thread safety and stack
- The vendored `snova_opt.c` has **no global mutable state**: its only writable static, `fixedq12[]`,
  exists under `SNOVA_GEN_TABLES` (a generator build that is never defined here); in the library build
  every table (`fixedAm`, `fixedBm`, `fixedq1`, `fixedq2`, `fixedq12`, `gf_S`, `gf_Sx`) is `static const`
  data generated ahead of time (`abq/*.h`). There is no lazily built GF table and therefore no
  initialisation race. `size libnc_snova.a` reports 0 bytes of `.data` and `.bss` for every object. The reference
  implementation `snova_ref.c`, which upstream describes as not thread-safe and not constant-time, is
  not vendored. `tests/test_snova.c` signs and verifies with one key from four threads at once.
- Stack / heap: upstream declares every working array as an automatic variable, and upstream's
  `sign.c` keeps the expanded key on the stack as well. Measured with `-fstack-usage` (gcc 13, -O3) that
  is 0.43 MB of stack for a level-I signature, 0.77 MB for level III and 1.3 MB for level V; a Windows
  thread has 1 MB by default, and the unmodified code crashed in the test's 256 KB thread already for
  SNOVA_I_K. In the vendored `snova_opt.c` (comment "libnewciphers: heap workspaces") the arrays of
  `genkeys_impl`, `sk_expand_impl`, `sign_impl`, `gen_gauss`, `pk_expand` and `verify` are the members of
  one `malloc()`ed struct per function (same names and dimensions, every use `name` became `ws->name`;
  no arithmetic was touched), and `nc_snova_api.c` allocates the expanded keys. Blocks that hold
  secrets are wiped before `free()`; upstream's stack clearing stays for what is left on the stack. A
  failed allocation is an error return. Remaining stack: below 110 KB for every set (largest frames:
  `clear_stack_sign` 106 KB and `apply_E` 78 KB for SNOVA_V_K). `tests/test_snova.c` runs every set on a
  256 KB thread stack.

## KAT status
- `tests/test_snova.c` reproduces **all 100 official vectors of all nine sets**: the complete
  `PQCsignKAT_<name>.rsp` is regenerated in memory with a test-only NIST AES-256 CTR_DRBG, exactly as
  upstream's `PQCgenKAT_sign.c` writes it, and its SHAKE256 digest (24 bytes) is compared with the
  official value in upstream's `dist/KATs` (copy: `tests/kat/snova/KATs`; the same digests as
  `KAT/KAT-SHAKE256` of the Round 3 submission package). **All nine match.**
- In addition the first 3 vectors of each set (`tests/kat/snova/*_first3.rsp`) are compared field by
  field (pk, sk, signature, verification). The level-I files are trimmed copies of the official files;
  the level-III/V files were written by `test_snova --emit-first3 <name>` from the build whose
  whole-file digests match (they are used by the Python port, which is too slow for 100 vectors per set
  in its default run).
- Also tested: round trip x10 with tamper rejection, failing RNG hook -> error return, NULL arguments,
  wrong lengths.

## Constant-time
The level-III and level-V sets were added after this check; they are the same source file with other
compile-time parameters, but a Valgrind run for them is still owed.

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
