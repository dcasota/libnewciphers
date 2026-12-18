# QR-UOV (quotient-ring UOV) in libnewciphers

- **Upstream:** https://info.isl.ntt.co.jp/crypt/qruov/ -> reference code https://github.com/qruov/round3
  ("QR-UOV Round 3 Reference Implementation (Frozen)", linked from https://github.com/qruov/qruov).
- **Version:** NIST **round 3** reference implementation, commit `bd284d2dc7af0482c398fb29dd7dc4eb821e107c`
  (2026-11-06; code identical to the 2026-09-07 round-3 release, later commits only touch README.md).
  Specification v3.0 (2026-10-08).
- **License:** Zero-Clause BSD for all QR-UOV sources (`LICENSE`, copied from upstream); `api.h`, `rng.h`
  are based on NIST code (NIST notice kept in the files). `portable/aes128_4r_ffs.*` comes from pqov
  (CC0-1.0 OR Apache-2.0, `portable/LICENSE-pqov`).
- **Implementation:** upstream `ref` (straightforward C). Upstream `opt`/`avx2` are not included.

## Parameter sets (all NIST level 1; secret key = 32-byte seed)

| suffix            | upstream PARAM / PRG | (q, L, v, m)      | pk bytes | sig bytes |
|-------------------|----------------------|-------------------|---------:|----------:|
| `1q127l3_aes`     | 1q127L3 / aes        | 127, 3, 156, 54   | 24,256 | 200 |
| `1q127l3_shake`   | 1q127L3 / shake      | 127, 3, 156, 54   | 24,256 | 200 |
| `1q127l10_aes`    | 1q127L10 / aes       | 127, 10, 540, 60  | 11,041 | 541 |
| `1q127l10_shake`  | 1q127L10 / shake     | 127, 10, 540, 60  | 11,041 | 541 |
| `1q31l3_aes`      | 1q31L3 / aes         | 31, 3, 165, 60    | 23,641 | 157 |
| `1q31l3_shake`    | 1q31L3 / shake       | 31, 3, 165, 60    | 23,641 | 157 |
| `1q31l10_aes`     | 1q31L10 / aes        | 31, 10, 600, 70   | 12,266 | 435 |
| `1q31l10_shake`   | 1q31L10 / shake      | 31, 10, 600, 70   | 12,266 | 435 |
| `1q7l10_aes`      | 1q7L10 / aes         | 7, 10, 740, 100   | 20,641 | 331 |
| `1q7l10_shake`    | 1q7L10 / shake       | 7, 10, 740, 100   | 20,641 | 331 |

`_aes` = public-seed expansion with AES-128-CTR (upstream default), `_shake` = SHAKE128.
API: `nc_qruov_<suffix>_{keypair,sign,verify}` in `include/nc_qruov.h` (detached signatures).
Levels 3/5 would come for free by adding `3q.../5q...` to `NC_QRUOV_PARAMS` in `CMakeLists.txt`.

## Files copied

`upstream/src/`: `api.h fql.h gf.h linsys.[ch] prg.[ch] prim.h qrop.[ch] qruov.h qruov_common.[ch]
qruov_param.h qruov_tau.h rng.h sign.c util.h`, `ref/qruov.c`, `ref/fastop.h`. Not copied: `prim.c`
(OpenSSL), `rng.c` (NIST DRBG over OpenSSL), `PQCgenKAT_sign.c`, `opt/`, `avx2/`, tests, tools.
Upstream `test/KAT_SHA256SUMS.txt` is in `tests/kat/qruov/`.

## Changes vs upstream

1. `upstream/src/prim.h`: under `NC_QRUOV_PORTABLE_PRIM` the OpenSSL context structs are replaced by
   portable state (Keccak state / AES round keys). Function API unchanged.
2. New `portable/nc_qruov_prim.c` replaces `prim.c`: Keccak-f[1600] SHAKE128/256 (incremental squeeze) and
   AES-128-CTR (IV || 64-bit BE counter, as OpenSSL `EVP_aes_128_ctr`) on top of the constant-time
   fixsliced AES-128 from pqov.
3. New `portable/nc_qruov_randombytes.c`: `randombytes()` -> `nc_randombytes()` (aborts on RNG failure,
   since upstream's `randombytes()` returns void).
4. New `nc_qruov_namespace.h` (force-included): every global symbol becomes `nc_qruov_<ps>_*`
   (per parameter set) or `nc_qruov_*` (shared primitives).
5. New `nc_qruov_api.c`: detached `sign`/`verify`, a line-for-line mirror of upstream `crypto_sign()` /
   `crypto_sign_open()` (`sm = sig || m`) without the message copy; `keypair` calls upstream
   `crypto_sign_keypair()`. Sizes are `_Static_assert`ed against upstream `api.h`.

## Tests / KAT status

`tests/test_qruov.c`: 5x keygen/sign/verify per set with tampered message / signature / length / public-seed
rejection, and a **full KAT**: all 100 vectors of `PQCsignKAT_32.rsp` are regenerated in memory with the
NIST AES-256 CTR_DRBG (portable test-only AES, `tests/kat/qruov/nc_test_kat.h`), SHA-256 hashed and compared
with upstream `test/KAT_SHA256SUMS.txt` (= upstream `make check-kat`). These digests were independently
confirmed against the official KAT archive https://github.com/qruov/kat/tree/main/round3 (`kat_q127_aes.zip`,
1q127L3-aes and 1q127L10-aes). **All 10 level-1 sets match.** Runtime ~5 min (Release, ref code).

## Constant-time

Checked with Valgrind memcheck ("ctgrind", `tools/ct/`, RNG output and secret key poisoned);
targets `qruov_1q127l3_aes`, `qruov_1q31l3_shake`, `qruov_1q7l10_aes`. Outputs unchanged (full KATs match).
Before: 785,704 / 1,107,677 / 11,827,476 errors (74 / 84 / 98 contexts). After: 0 / 0 / 0.

Fixes (all marked `libnewciphers` in the source):
- `gf.h`: `gf_reduce` is a Barrett reduction with one masked correction (no `%`, which may compile to a
  variable-latency division); `gf_inv` (was a table indexed by secret pivots) is `a^(q-2)` with a fixed
  square-and-multiply chain. `ref/fastop.h`: the remaining `% QRUOV_q` replaced by `gf_reduce`.
- `linsys.[ch]`: constant-time LU decomposition. Every column is processed (public loop) with a secret
  running rank; pivot search, row swap (rows are swapped physically, no pointer array), normalisation and
  elimination are masked (masks pass through an asm value barrier so gcc cannot turn them back into
  branches or secret-dependent loop counters); consistency cache, forward and back substitution use masked gathers/scatters
  over the secret row permutation and pivot columns. Same writes as upstream, so outputs are identical.
- `qruov_common.c`: `is_canonical_s` / `canonicalize_s` branch-free (sig_s is secret until output).
- `portable/aes128_4r_ffs.c`: the key schedule's S-box LUT replaced by an arithmetic S-box (GF(2^8)
  inversion `x^254` with branch-free multiplication + affine map).

Declassified values (`NC_CT_DECLASSIFY`, each commented at the call site):
- `seed_pk` (`qrop.c`): part of the public key.
- Rejection flags in `fastop_rejection_sample` (`ref/fastop.h`): only the 1-bit "raw byte == q" test is
  made public; given any rejection pattern the accepted coefficients are still i.i.d. uniform, so the
  pattern carries no information about the sampled secret values (same argument as FIPS 204 ExpandS).
- The rank of the oil system after LU (`linsys.c`) and the per-salt consistency verdict in the
  rank-deficient case. This is QR-UOV's analogue of UOV's "singular -> retry": with rank r < m the signer
  needs about q^(m-r) salt trials, which timing reveals anyway; each verdict is accepted with probability
  exactly q^-(m-r) independently of the secret, and rejected salts are never output.

Residual risk: the rank of the linear system belonging to the *published* signature is observable through
the number of salt retries (rank < m happens with probability ~1/q per signature, e.g. ~1/7 for q = 7).
Upstream's algorithm defines its output through this retry loop, so it cannot be hidden without changing
signatures. Not covered: compiler-introduced branches on other toolchains, power/EM side channels.

## Caveats

- Upstream warns that the reference signing is not constant time; this port fixes that (see below).
- Ref keygen/sign keep a few tens of KB on the stack (largest for the L10 sets).

## Leak-free signing (default) - deliberate deviation from the round-3 signing procedure

**Problem (independent review, docs/ct_review/group_B.md #29).** Upstream signing continues with a
rank-deficient oil system (rank < m, probability ≈ 1/q per vinegar, ≈ 14 % for q = 7) and searches
for a salt whose target is consistent with it. The rank and the number of salts tried are then
visible through timing, and the published signature is bound to a rank-deficient, secret-dependent
system. The original justification ("the rank leaks anyway via the number of salts") is circular:
that count *is* the timing channel.

**Fix.** A rank-deficient system is never used. `qruov_common_sign_solve_oil()` computes the bit
`rank == m` in constant time and declassifies only that bit (the rank itself stays secret); on 0 the
signer discards the vinegar and draws a fresh one (`nc_qruov_api.c`, at most 64 attempts), exactly
as UOV does when its vinegar system is singular. Discarded vinegar is never output. With full rank
the first salt is always consistent, so no salt-dependent consistency check remains.

**Compatibility.**
- Signatures are ordinary QR-UOV signatures; the verifier is unchanged and spec-exact, so any
  spec-compliant verifier accepts them. Key generation is unchanged (same keys as the official KATs).
- Only the signer's choice changes: for vectors whose first vinegar gives a rank-deficient system the
  signature differs from the official KAT `sm`.
- `-DNC_QRUOV_SPEC_COMPAT=ON` restores the exact round-3 procedure (rank leaks via timing). The test
  suite always builds a separate spec-exact copy (`test_qruov_spec`, ctest `qruov_spec_kat`) to prove
  that keygen, signing and verification still reproduce all official KATs byte for byte, while
  `test_qruov` exercises the leak-free default.
