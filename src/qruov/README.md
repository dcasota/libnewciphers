# QR-UOV (quotient-ring UOV) in libnewciphers

- **Upstream:** https://info.isl.ntt.co.jp/crypt/qruov/ -> reference code https://github.com/qruov/round3
  ("QR-UOV Round 3 Reference Implementation (Frozen)", linked from https://github.com/qruov/qruov).
- **Version:** NIST **round 3** reference implementation, commit `bd284d2dc7af0482c398fb29dd7dc4eb821e107c`
  (2026-11-05 UTC; code identical to the 2026-09-07 round-3 release, later commits only touch README.md).
  Specification v3.0 (2026-10-08).
- **License:** Zero-Clause BSD for all QR-UOV sources (`LICENSE`, copied from upstream); `api.h`, `rng.h`
  are based on NIST code (NIST notice kept in the files). `portable/aes128_4r_ffs.*` comes from pqov
  (CC0-1.0 OR Apache-2.0, `portable/LICENSE-pqov`), https://github.com/pqov/pqov `utils/`, commit
  `7409e038d2bee2e92fed54f2566a0feb93a2cb25` (the pqov commit of `src/uov`). No commit was written
  down at the import; this one is established by content (checked 2026-12-22): `aes128_4r_ffs.c`
  equals pqov's file at that commit except for the S-box change listed below, and
  `aes128_4r_ffs.h` equals it except for its CRLF line endings. Upstream has not changed either
  file since `a427e152027bc01b17596b45fea6cdc6285d5edd` (2023-03-01), so every pqov commit from
  then to `7409e038` holds the same content.
- **Implementation:** upstream `ref` (straightforward C). Upstream `opt`/`avx2` are not included.

## Parameter sets (all fifteen of the round-3 specification x two PRGs; secret key = 32-byte seed)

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
| `3q127l3_{aes,shake}`  | 3q127L3   | 127, 3, 228, 78    |  71,884 | 292 |
| `3q127l10_{aes,shake}` | 3q127L10  | 127, 10, 820, 90   |  35,454 | 821 |
| `3q31l3_{aes,shake}`   | 3q31L3    | 31, 3, 246, 87     |  70,976 | 233 |
| `3q31l10_{aes,shake}`  | 3q31L10   | 31, 10, 890, 100   |  34,391 | 643 |
| `3q7l10_{aes,shake}`   | 3q7L10    | 7, 10, 1100, 140   |  55,141 | 489 |
| `5q127l3_{aes,shake}`  | 5q127L3   | 127, 3, 306, 105   | 173,660 | 392 |
| `5q127l10_{aes,shake}` | 5q127L10  | 127, 10, 1040, 110 |  63,541 | 1,039 |
| `5q31l3_{aes,shake}`   | 5q31L3    | 31, 3, 324, 114    | 158,405 | 306 |
| `5q31l10_{aes,shake}`  | 5q31L10   | 31, 10, 1120, 120  |  58,516 | 807 |
| `5q7l10_{aes,shake}`   | 5q7L10    | 7, 10, 1490, 190   | 135,391 | 662 |

The leading digit is the NIST security category (1, 3, 5); the salt is 16, 24 or 32 bytes.
`_aes` = public-seed expansion with AES-128-CTR (upstream default), `_shake` = SHAKE128.
API: `nc_qruov_<suffix>_{keypair,sign,verify}` in `include/nc_qruov.h` (detached signatures). 30 sets.

Return values: every function returns `NC_ERR` (never aborts) on a NULL argument, when the system RNG
fails, or when the heap workspace cannot be allocated (`verify` then reports "not verified").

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
3. New `portable/nc_qruov_randombytes.c`: `randombytes()` -> `nc_randombytes()`. It **returns the
   result** (`int`, 0 = ok; the prototype in `upstream/src/rng.h` was changed from NIST's `void`), and
   every caller checks it: `crypto_sign_keypair()` / `crypto_sign()` in `upstream/src/sign.c` and the four
   calls in `nc_qruov_api.c`. A failing system RNG is an error return of `keypair`/`sign`; earlier
   versions called `abort()` here because the void prototype left no other way to report it.
4. New `nc_qruov_namespace.h` (force-included): every global symbol becomes `nc_qruov_<ps>_*`
   (per parameter set) or `nc_qruov_*` (shared primitives).
5. New `nc_qruov_api.c`: detached `sign`/`verify`, a line-for-line mirror of upstream `crypto_sign()` /
   `crypto_sign_open()` (`sm = sig || m`) without the message copy; `keypair` calls upstream
   `crypto_sign_keypair()`. Sizes are `_Static_assert`ed against upstream `api.h`.

6. Heap workspace (`qruov_ws` in `upstream/src/qrop.[ch]`): `qruov_keygen()`, the signing core and
   `qruov_verify()` take the `V x V x L` matrix `pi1`, its `tau_n1` raw coefficients and the scratch
   space of the constant-time sampler from one `malloc()` block (wiped, freed). Upstream keeps them on
   the stack: 55 KB + 33 KB for 1q7L10 and 222 KB + 130 KB for 5q7L10, i.e. more than a third of a 1 MB
   Windows thread stack for one frame. `qruov_keygen()` now returns `int`. Remaining stack on the
   deepest path (gcc 13 -O3, `-fstack-usage`, largest set 5q7L10): sign about 170 KB (131 KB frame of
   the signing core + 34 KB + small frames), keygen about 145 KB, verify about 95 KB; the level-1 sets
   need a small fraction of that. The test runs every set on a 256 KB thread.
7. Constant-time rejection sampling for secret seeds, see "Rejection sampling" below.

## Tests / KAT status

`tests/test_qruov.c` is built twice:

- `test_qruov` (ctest `qruov`) links the default, leak-free library. Per set: round trip with tampered
  message / signature / length / public-seed rejection (5x for level 1, 2x for levels 3 and 5), error
  paths (the RNG hook fails at the first, second or third draw of `sign` and in `keypair` -> error
  return; NULL arguments; empty message; wrong lengths; out-of-range coefficients), one round trip on a
  256 KB thread stack, and a **bit-exact key-generation check** against the official vectors (pk and sk
  of the first 3 vectors for level 1, of the first vector for levels 3 and 5; the signatures of this
  mode are only verified, they differ from the official ones by design).
- `test_qruov_spec` (ctest `qruov_spec_kat`) links the specification-exact copy and reproduces the
  official known answers. **Level 1 (10 sets): all 100 vectors** of `PQCsignKAT_32.rsp` are regenerated in
  memory with the NIST AES-256 CTR_DRBG (portable test-only AES, `tests/kat/qruov/nc_test_kat.h`), SHA-256
  hashed and compared with upstream `test/KAT_SHA256SUMS.txt` (= upstream `make check-kat`; the digests
  were independently confirmed against https://github.com/qruov/kat/tree/main/round3, `kat_q127_aes.zip`).
  **Levels 3 and 5 (20 sets):** the reference code is several times slower there, so the default run checks
  the first official vector (pk, sk, sm) against `tests/kat/qruov/nc_qruov_first_vectors.h`, and
  `test_qruov_spec --full` runs all 100 vectors of all 30 sets against the official digests (hours with the reference code; not run for the level-3/5 sets when they were added - their 100-vector digests were confirmed with the Rust port, which agrees with this table) and re-checks
  that table. The table (SHA-256 of pk, sk and sm of the first three official vectors per set) is written
  by `test_qruov_spec --emit-first-vectors`; the Rust and Python ports use it too.
- `test_qruov_sampler_{1q7l10,1q31l3,1q127l3}` (ctest `qruov_sampler_*`): the constant-time rejection
  sampler against upstream's branching one, see below.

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
- Rejection flags in `fastop_rejection_sample` (`ref/fastop.h`): this branching sampler is now used on
  public data only (public-key expansion, message hash); see "Rejection sampling" below.
- The rank of the oil system after LU (`linsys.c`) and the per-salt consistency verdict in the
  rank-deficient case. This is QR-UOV's analogue of UOV's "singular -> retry": with rank r < m the signer
  needs about q^(m-r) salt trials, which timing reveals anyway; each verdict is accepted with probability
  exactly q^-(m-r) independently of the secret, and rejected salts are never output.

Residual risk: the rank of the linear system belonging to the *published* signature is observable through
the number of salt retries (rank < m happens with probability ~1/q per signature, e.g. ~1/7 for q = 7).
Upstream's algorithm defines its output through this retry loop, so it cannot be hidden without changing
signatures. Not covered: compiler-introduced branches on other toolchains, power/EM side channels.

## Rejection sampling of secret seeds (constant time since the production-readiness audit)

**Finding.** `docs/CT_EVIDENCE.md` reports KEY-DEPENDENT flags at `fastop.h:22` in QR-UOV signing (z up to
15.2). That line is the rejection test of `fastop_rejection_sample()`. Signing re-expands the secret
matrix `Sd` from `seed_sk` (`prepare_sd_from_seed`), and that expansion went through the branching
sampler: which and how many of the `tau_n2` raw bytes are rejected is a fixed function of the secret
seed, and the sampler's branches, its spare-pointer walk and its loop counts follow that pattern. The same
holds for the vinegar (`seed_y`) and the free oil variables (`seed_sol`), which are per-signature
secrets. This is independent of the signing mode: **the default (leak-free) build had it exactly like
the spec-compat build**; the leak-free mode only removed the rank / salt-count channel.

**Root cause.** One sampler was used for public and secret inputs, and it is branching by construction.
The earlier note that removing the signal "would need fixed-iteration expansion, which would change key
derivation and the official KAT keys" was wrong: the *function* computed by the sampler (mask to
`q_LOG` bits; the k-th rejected output byte is replaced by the k-th accepted spare byte, or 0) can be
evaluated without data-dependent control flow.

**Fix.** `fastop_rejection_sample_ct()` (`ref/fastop.h`) computes the same bytes with three constant-time
sorts of 32-bit words (`flag << 30 | position << 8 | value`): sort the spares so that the accepted ones
come first; sort the outputs so that the holes come first; give hole k spare k under a mask; sort back
by position. The sorting network is Batcher's merge exchange for arbitrary n (the comparator sequence
of djbsort's portable `int32_sort`); compare-exchange is a masked XOR swap behind the value barrier.
No branch, memory index or loop count depends on the data. `prepare_sd_from_seed`,
`prepare_y_from_seed` and `prepare_sol_from_seed` use it; the branching sampler remains for the
public-key matrices and the message hash, where it is cheaper (one linear pass) and leaks nothing.
Cost: three sorting networks over at most `tau_n2` words per secret expansion (n log^2 n
compare-exchanges); not measured separately, the total test time did not change noticeably.

**Evidence.** Output is bit-identical: (1) `tests/test_qruov_sampler.c` compares both samplers on random
buffers for q = 7, 31, 127, rejection rates 0 .. 100 % (including "spares exhausted", which no KAT
reaches), all shapes up to 96 bytes and the real `(tau, length)` shapes, and checks the sorting network
against `qsort()`; (2) the official KATs still match (level 1: all 1000 vectors; all 30 sets: first
vectors, and all 3000 with `--full`). **A new Valgrind / `ct_audit` measurement is still owed**: the
timing tooling runs under WSL and was not available when this was changed. Expected result: the
`fastop.h` site no longer appears for signing with a secret-dependent count; its remaining calls are the
public-key expansion (identical sequence for a fixed key, different for different keys: class D/P, not
R) and the message hash.

## Caveats

- Upstream warns that the reference signing is not constant time; this port fixes that (see below).
- Stack: see item 6 of "Changes vs upstream" (at most about 175 KB, for 5q7L10 signing).
- Speed: this is the portable reference code. Level-5 sets need seconds per key generation.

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
