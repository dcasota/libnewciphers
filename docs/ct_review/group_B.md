# CT declassification review – group B

Scope: `src/sqisign`, `src/hqc`, `src/qruov`, `src/uov`, `src/ascon`, `src/wgcm`, `src/accordion`, `src/rijndael256`.
Read-only review; no code changed. Paths are relative to `src/`.

How the sites were found: `grep -rn "NC_CT_DECLASSIFY\|CT_TESTING_MAKE_PUBLIC"` over the scope, plus the wrappers.
- `sqisign/upstream/include/ct_testing.h:21` maps `CT_TESTING_MAKE_PUBLIC` to `NC_CT_DECLASSIFY`, but only under `ENABLE_CT_TESTING`. `sqisign/CMakeLists.txt:102-106` sets that define on the library object targets only when `NC_CT_TESTING` is on.
- `uov/pqov/src/config.h:90-93` defines `_VALGRIND_` only under `_UTILS_OQS_`, so the pqov `#if defined(_VALGRIND_)` sites are inactive in this build. The two `l1_succ` sites in `ov.c` are not guarded, so they are active.
- `accordion` and `rijndael256` have no markings and no value barriers (`rijndael256/rijndael_ct_impl.h:29` `volatile` is only used for a memzero).

Categories: **P** = literally part of a public output; **F** = deterministic function of public data (or constant); **R** = depends on secret data, and the leak is argued to be harmless; **X** = wrong or over-broad.

## Site table

| # | file:line | value declassified (data flow) | cat | evidence | verdict | fix suggestion |
|---|---|---|---|---|---|---|
| 1 | sqisign/upstream/src/common/ref/randombytes_ctrdrbg.c:153 | *old* contents of the caller's buffer, before the DRBG overwrites it; re-secreted at :155 | F | The data is overwritten right away by `randombytes_nist` (:154) and re-marked secret (:155). The file is compiled only into `test_sqisign` (CMakeLists.txt:137-147), which never gets `ENABLE_CT_TESTING`, so the site is inactive. | OK | none |
| 2 | sqisign/.../ec/ref/lvlx/basis.c:132 | `found` = !is_square(A²(z−1)−z²) for candidate b=n−1 in `find_nqr_factor`; depends only on the curve's A and the public counter n | F | Each loop exit sets n, so the bit sequence is 0…0,1 at n = hint. The hint is published (`hint = n-1`, :147 → `pk->hint_pk` keygen.c:45, `sig->hint_chall/hint_aux` sign.c:169-170). The curves (E_pk, E_chall, E_aux_2) are public: E_aux_A is in the signature (sign.c:151), and E_chall is recomputed by the verifier (verify.c:51,102). The fallback when n>128 (hint=0) is a negligible event, and the verifier replays it from public data (basis.c:359-370). | OK | none |
| 3 | basis.c:189 | `on_curve(n·A)` in `find_nA_x_coord`, same trajectory argument | F | Same as #2: the accepted n is the hint (:200). Also called from `from_hint` in verify (public). | OK | none |
| 4 | basis.c:261 | `a_is_zero` = (A==0) for E_pk / E_chall / E_aux_2 | F | A is public (#2). A==0 also forces hint 0 (:263). | OK | none |
| 5 | basis.c:269 | `hint_A` = is_square(A) | P | The LSB of the returned hint (:323), which is stored in `pk->hint_pk` / `sig->hint_chall` / `sig->hint_aux`. | OK | none |
| 6 | basis.c:344 | `a_is_zero` in `ec_curve_to_basis_2f_from_hint` | F | Only called from verify (verify.c:51,102,105) on public curves. | OK | none |
| 7 | basis.c:354 | `hint_A = hint & 1` | P | Taken from the published hint (verify.c:52,102,105). | OK | none |
| 8 | basis.c:355 | `hint_P = hint >> 1` | P | Same as #7. | OK | none |
| 9 | sqisign/.../ec/ref/lvlx/biextension.c:283 | `valid = f_is_one \| f_equals_g` at a dlog leaf | R | For honest input, f is in {1, g} at the order-2 leaf, so `valid` is constant 1. The digit itself stays masked (:275-280). Only malformed input fails. | OK | none |
| 10 | sqisign/.../ec/ref/lvlx/ec.c:390 | `invalid_input` = some coordinate of P, Q or P−Q is zero (biladder) | R | For honest bases of order 2^f, f≥2, a zero x or z coordinate is impossible or negligible, so the bit is constant 0. **The source comment's reason** ("bases are published in or recomputable from the signature") **is inaccurate**: `ec_biscalar_mul` also runs on secret data inside id2iso and keygen. The declassification is still harmless. | OK | Reword the comment to "never-failing validity bit". |
| 11 | ec.c:468 | `invalid_sum` = x(P+Q) or z has a zero | R | P+Q has full order 2^f for a basis, so the bit is constant 0 for honest input. Same comment issue as #10. | OK | as #10 |
| 12 | ec.c:480 | `A_is_zero` of the biladder curve | R | True only for E0 (public, constant). A secret curve equal to E0 (A=0) has negligible probability, so in practice the bit is a function of public facts. | OK | as #10 |
| 13 | ec.c:638 | `pmq_invalid` = (PmQ.z == 0) | R | Never set for an honest basis (PmQ has order 2^f). | OK | none |
| 14 | ec.c:668 | `a_is_zero` in `ec_biscalar_mul` | R | Same as #12. | OK | none |
| 15 | sqisign/.../ec/ref/lvlx/normalize.c:88 | `coef_is_zero` (a Montgomery coefficient of the theta null point is 0) | R | Validity check that never fails for honest input. The coefficients and the selected `max` stay tainted (:96 onward). | OK | none |
| 16 | sqisign/.../hd/ref/lvlx/gluing.c:464 | `t_coords_zero` (TT1.t, TT2.t == 0) | R | For a correct gluing kernel, D=0 makes t identically 0, so the bit is constant 1. There is no retry loop in id2iso: `dim2id2iso.c:91-95` calls the chain once, and Qlapoty aborts on failure (:38-41). So the validity bits never drive a secret-dependent number of attempts. | OK | none |
| 17 | gluing.c:473 | `proj_factor_zero` | R | Negligible for honest kernels (as #16). | OK | none |
| 18 | gluing.c:591 | `t_coord_zero` (special-case evaluation) | R | Always 0 by construction (comment :586-587). | OK | none |
| 19 | sqisign/.../hd/ref/lvlx/splitting.c:32 | `is_product` | R | A theta point that splits is always a product for an honest chain (no retry, #16). | OK | none |
| 20 | splitting.c:74 | `coord_is_zero` of the dual null point | R | Same as #19. | OK | none |
| 21 | sqisign/.../quaternion/ref/lvlx/ideal.c:317 | `found` = Legendre(rp, N)==1 ∧ (tmp mod 4 < 2), with x fresh uniform in [0, N−1] and N = SEC_DEGREE/COM_DEGREE public | R | The acceptance depends only on the fresh x and the public N. Its probability does **not** depend on any secret, and rejected x are discarded. This is textbook rejection sampling (same argument as the FIPS 204 ExpandMask/rejection argument). | OK | none |
| 22 | ideal.c:806 | `coeffs_zero` = all 4 fresh coefficients are 0 | R | Depends only on fresh randomness. The probability (2m+1)^-4 is key-independent. | OK | none |
| 23 | ideal.c:825 | `found = is_odd(nrd(Σ c_i b_i)/N(I))`, where b_i is the **LLL-reduced basis of a secret ideal** | R | The claim (:802-804) is that rejection is "independent of the accepted one". That is true, but it is the wrong criterion. The acceptance probability is a function of the input lattice. The callers are `keygen.c:35` (secret_ideal), `sign.c:46` (ephemeral commitment ideal) and **`protocol.c:32` (sk ∩ challenge ideal, once per signature)**. So every signature leaks one geometric sample whose parameter depends on the reduced basis of a key-dependent ideal. Without coprimality checks the odd-norm probability is nearly key-independent (all maximal orders are locally isomorphic at 2), but coefficient-box effects make it basis-dependent. No published argument covers this, and upstream SQIsign does not claim constant time here. | UNSURE | Quantify, or argue that the acceptance probability depends only on public data / the ideal class. Otherwise document this as residual leakage. A real fix is fixed-trip sampling with a masked select of the first accepted candidate. |
| 24 | ideal.c:835 | `found` = `ibz_probab_prime(n)` (prime case: protocol.c:32, keygen) or gcd(n, 2)==1 (commit) on the same secret-lattice-dependent n | R | Same concern as #23, and stronger. The prime density ≈ 1/ln n depends on the size of n, which depends on the successive minima of the secret ideal's lattice. This runs once per signature on sk∩chall (protocol.c:32-33). | UNSURE | as #23 |
| 25 | sqisign/.../signature/ref/lvlx/keygen.c:66 | `found` after `while(!found)` | F | The loop (:31-38) exits only when found ≠ 0, so the value is always 1 here. The comment ("failure observable") does not matter. | OK | none |
| 26 | sqisign/.../signature/ref/lvlx/sign.c:41 | `found` = return value of `quat_random_ideal_O0_given_prime_norm`, which is the RNG-success flag `ret` | R | Constant 1 unless the PRNG fails. The internal rejection bit is #21. | OK | none |
| 27 | sign.c:47 | `found` after `quat_ideal_small_equivalent_coprime` (return value of the enumeration loop) | R | Always 1 on return unless the PRNG fails (ideal.c:788-791,853). The per-iteration leak is in #23/#24. | OK | none |
| 28 | hqc/upstream/ref/vector.c:120 | `done = (i == weight)` in `vect_generate_random_support1`; i = accepted count | R | Leak = total number of draws = weight + #(≥threshold) + #duplicates. The reject probability per draw is constant, and the duplicate probability at state i is i/N, independent of the drawn values. So the count is independent of the support. Called only with secret-key seeds: keygen hqc.c:44-45, dk expansion parsing.c:22, decaps re-keygen hqc-kem.c:205. That is a fixed value per key, not attacker-influenced. The m-dependent encaps/re-encrypt sampling uses the fixed-trip `support2` (hqc.c:97-99). This is exactly the fix for Guo–Johansson–Nilsson 2022 ("Don't Reject This", timing on m-dependent rejection sampling). The marking is placed after i is final. Length is 4 bytes. | OK | none |
| 29 | qruov/upstream/src/linsys.c:117 | `echelon->rank` = rank of the oil system L(y); y = the vinegar of **the signature that is output** | R | The claim (:111-115) that rank "leaks anyway via the number of salts" is circular: the salt-retry count (qruov_common.c:127-136, expected q^(m−rank)) is the same timing channel the checker would flag. Unlike UOV (#33), the rank-deficient y is **not discarded**: it is used for the published signature (qruov_common.c:160-166). So each such signature tells the attacker det L(y)=0, i.e. O ∩ ker J(s) ≠ 0, an algebraic relation between the public s and the secret oil space. The rate is about 1/q per signature (about 14% for q=7 in 1q7l10). The leak is inherent to upstream's algorithm (the output is defined through the retry loop with fixed y), so it cannot be removed without changing KATs. The README already admits it (qruov/README.md "Residual risk"). No published security argument was found. | UNSURE | Keep it, but record it as an algorithm-level leak and ask the QR-UOV designers. A CT-clean variant would resample y when rank<m (UOV-style), which changes signatures. |
| 30 | linsys.c:177 | `ok` = per-salt consistency verdict (t ∈ u + Im L) | R | For fixed L of rank r and t = H(mu, salt) uniform, Pr[ok] = q^−(m−r) exactly, independent of the secret given r. Rejected salts are never output. The bit is reduced to `ok_mask & 1` before marking (:176), so it is not over-broad. | OK | none (conditional on #29) |
| 31 | qruov/upstream/src/qrop.c:145 | `seed_pk` = SHAKE256(seed_sk ‖ 1) | P | First SEED_PK_LEN bytes of pk: `memcpy(pk, seed_pk, SEED_PK_LEN)` (sign.c:14). Marked after `digestfinal`. Exact length. | OK | none |
| 32 | qruov/upstream/src/ref/fastop.h:22 | `rej` = (raw masked byte == q), with q = 2^k−1 | R | Each masked byte is uniform on [0, 2^k), so the reject bit is i.i.d. Bernoulli(2^−k) and the accepted values are uniform on [0, q), independent of the pattern. Only discarded bytes are revealed (equal to q). Same argument as FIPS 204 ExpandS/RejBoundedPoly. Used for the secret sd, y and free_oil too (qrop.c:116,129,158). This is fine. | OK | none |
| 33 | uov/pqov/src/ov.c:152 (GF256) | `l1_succ` = Gaussian elimination succeeded (L(v) invertible) | R | v = H(M‖salt‖sk_seed‖ctr) is fresh per attempt (:124-130). A singular v is discarded (`continue`). Leak = number of attempts, with Pr[singular] ≈ 1/q for any key. This is the standard UOV retry argument (UOV spec, implementation notes; pqov upstream marks this flag itself). Active (not under `_VALGRIND_`); `nc_ct.h` is included unconditionally at ov.c:18. | OK | none |
| 34 | ov.c:164 (GF16) | same as #33 | R | same | OK | none |
| 35 | ov.c:227 (inactive) | `signature` in `ov_verify` | P | A verify input (signature w‖salt), OV_SIGNATUREBYTES. | OK | none |
| 36 | uov/pqov/src/ov_keypair.c:47 (inactive) | `pk_seed` = the first LEN_PKSEED bytes of H(sk_seed) | P/F | In the classic variant pk_seed itself is not serialized, but P1‖P2 = PRNG(pk_seed) is the public key (:52-55). pk_seed is a hash part independent of O, so it is equivalent to public. | OK | none |
| 37 | ov_keypair.c:130 (inactive) | `pk_seed` in `derive_sk_from_seed` | P | `cpk->pk_seed` in pkc/pkc_skc (:190). For classic, as #36. | OK | none |
| 38 | ov_keypair.c:187 (inactive) | `pk_seed` in `generate_keypair_pkc` | P | Copied into `pk->pk_seed` (:190). | OK | none |
| 39 | uov/pqov/src/sign.c:46 (inactive) | `pk` buffer, OV_PUBLICKEYBYTES | P | The keypair output pk. | OK | none |
| 40 | sign.c:47 (inactive) | return value `r` of keygen | F | Always 0 (keygen has no failure path depending on secrets). | OK | none |
| 41 | ascon/nc_ascon.c:53 | `r` ∈ {0, −1} = tag verdict | R (verdict) | Upstream computes it branch-free (upstream/aead128/aead.c:236-238). It becomes the API return (NC_OK/NC_ERR). Plaintext written before the check is wiped on reject (:55-59). | OK | none |
| 42 | wgcm/nc_wgcm.c:257 | `diff` = OR of (full[i] ^ tag[i]), a full byte | R (verdict) | Only `diff==0` is used (:258), which is the API return. The marking declassifies 8 bits where only 1 bit is public. Nothing reads the other bits, so there is no real leak, and audit mode only logs them. | OK | Optional: declassify a 0/1 flag computed branch-free from `diff` to keep the marking minimal. |

### Value barriers / "opaque" tricks
- `hqc/upstream/common/ct_opaque.h:15` `CT_OPAQUE(x)` is `asm("" : "+r"(x))`. It emits no instructions, and memcheck keeps the definedness of x unchanged, so it **does not hide anything from the checker**. It is applied to:
  - masks (`gf.c:120,133`, `reed_muller.c:158`, `reed_solomon.c:56,73`, `vector.c:113,182`)
  - the **public** loop counter `jj` (`vector.c:104,111`), so that GCC cannot split the fixed `weight` loop at the secret i

  The trip counts stay public (weight, 128, 4). These are genuine optimizer barriers. OK.
- `qruov/upstream/src/gf.h:68` `gf_ct_barrier`: same kind of barrier on masks and on the public counter `r` (linsys.c:47). The loop runs exactly QRUOV_m times. Genuine. OK.
- `uov/pqov/src/gf16.h:25,30` value barriers on masks. Genuine. OK.

## Summary

42 sites (34 active, 8 inactive: pqov `_VALGRIND_` and the test-only SQIsign DRBG).
- P: 9 (#5, 7, 8, 31, 35, 36, 37, 38, 39)
- F: 7 (#1, 2, 3, 4, 6, 25, 40)
- R: 26
- X: 0

NEEDS-FIX: none. All marked lengths are exact, and every marking is placed after the value is final.

UNSURE (3):
- **#23, #24 SQIsign `ideal.c:825/835`**: the rejection flags of `quat_ideal_small_equivalent_coprime_enumeration`. Their acceptance probability depends on the reduced basis of a secret ideal. This happens per signature, via `quat_response_element` on sk∩challenge (`protocol.c:32`). The source comment argues independence from the *accepted candidate*, but the relevant question is independence from the *secret input*, and that is not established.
- **#29 QR-UOV `linsys.c:117`**: rank of L(y). The "leaks anyway via number of salts" argument is circular. The rank-deficient vinegar is kept in the published signature (about 1/q of signatures; about 14% for q=7), so this is an algorithm-level leak with no published argument. It cannot be fixed without changing KATs. It is already acknowledged in `qruov/README.md`.

Comment inaccuracies (verdict unaffected): SQIsign `ec.c:388-389/466-467/478-479/636-637` justify the flags as "bases published/recomputable". The correct reason is "validity bit that is constant for honest inputs".

Documentation gap: `include/nc_ct.h:11-12` says every use is listed in `docs/CT_DECLASSIFICATIONS.md`, but that file does not exist.

## Addendum (2026-12-18): line numbers after the fixes

This report describes the code as it was when reviewed. Sites that moved or changed afterwards:

| In this report | Now | Change |
|---|---|---|
| #29 `qruov/upstream/src/linsys.c:117` (rank) | `linsys.c:118` | only compiled with `NC_QRUOV_SPEC_COMPAT`; the default build declassifies just the bit `rank == m` at `qruov_common.c:131` and resamples the vinegar otherwise |
| #30 `linsys.c:177` (`ok`) | `linsys.c:181` | unchanged in meaning |
| #42 `wgcm/nc_wgcm.c:257` (`diff` byte) | `nc_wgcm.c:260` | only the 1-bit `ok` is declassified |

## Addendum 2 (2026-12-18, after the production-readiness audit)

The audit changed code around several reviewed sites, moved some of them and added six. This
addendum is written by the agent that re-measured the constant-time evidence, **not by the original
reviewers**: the entries marked "new" below carry the argument of the code comment and of the
auditor who added them, plus the mechanical checks in `docs/CT_EVIDENCE.md`; they have not had a
second independent review.

Count correction: the summary above says "34 active, 8 inactive". Counting the table gives 35
active (#2–#34, #41, #42) and 7 inactive (#1, #35–#40). With the six new sites the group has
**41 active sites** in the default build.

### Moved or changed

| In this report | Now | Change |
|---|---|---|
| #16 `gluing.c:464`, evidence text "Qlapoty aborts on failure (`dim2id2iso.c:38-41`)" | same line | **No longer true as written.** `dim2id2iso.c:38-41` now returns 0 instead of calling `abort()` (a library must not terminate the process). The conclusion is unchanged: `dim2id2iso_arbitrary_isogeny_evaluation` is still called once per commitment (`sign.c:48`); a failure makes signing fail, it does not start another attempt with the same secret. Key generation now has a bounded retry loop (`keygen.c:36`, `NC_SQISIGN_KEYGEN_MAX_ATTEMPTS`), but every attempt draws a fresh secret ideal and discards the failed one, so the number of attempts says nothing about the key that is returned. |
| #25 `signature/ref/lvlx/keygen.c:66` (`found` after the loop) | `keygen.c:78` | moved; still constant 1 at that point (the function has already returned at `:48-51` otherwise) |
| #28 `hqc/upstream/ref/vector.c:120` (`done = (i == weight)`, draw count of `vect_generate_random_support1`) | `vector.c:173` and `:177` in `vect_generate_random_supports1` | **Changed in substance.** The sampler now does a fixed number of draws, `count * weight + SUPPORT1_EXTRA_DRAWS` (64), each of which touches every slot with masks. `:173` is the flag "all positions accepted after the fixed draws"; `:177` is the same flag inside a completion loop that only runs if the fixed number was not enough. For an honestly generated seed the flag at `:173` is 1 except with probability below 2^-256 (code comment), so the draw count no longer depends on the seed in practice, and the leak described in #28 (total number of draws) is gone. Keygen samples y and x in one call (`count` = 2). Category stays R; the value is now a constant for every real key. |
| #29 `qruov/upstream/src/linsys.c:117` → `:118` (first addendum) | `linsys.c:118` | unchanged: spec-compat build only |
| #30 `linsys.c:181` (`ok`) | `linsys.c:181` | unchanged |
| #31 `qruov/upstream/src/qrop.c:145` (`seed_pk`) | `qrop.c:187` | moved only |
| #32 `qruov/upstream/src/ref/fastop.h:22` (`rej`) | `fastop.h:29`, function `fastop_rejected` | **Changed in substance.** The branching sampler that uses this flag (`fastop_rejection_sample`) now only runs on public data: the public-key matrices expanded from `seed_pk` and the message hash. Everything expanded from a secret seed (Sd from `seed_sk`, the vinegar, the free oil) goes through the new `fastop_rejection_sample_ct`, which has no marking: three constant-time sorts, no data-dependent branch, index or loop count. The evidence text of #32 ("used for the secret sd, y and free_oil too ... This is fine") described the old code; the review accepted it with the FIPS 204 argument, and the audit mode later showed that the flag sequence was key-dependent (a fixed function of the secret seed). That use no longer exists, in the default and in the spec-compat build. Category of the remaining site: F (function of public data). |
| #33 / #34 `uov/pqov/src/ov.c:152 / :164` (`l1_succ`) | `ov.c:158 / :170` | moved only |
| #35 `ov.c:227` (inactive) | `ov.c:247` | moved only, still inactive |
| #36–#38 `ov_keypair.c:47 / :130 / :187` (inactive) | `:49 / :134 / :193` | moved only, still inactive |
| #39 / #40 `uov/pqov/src/sign.c:46 / :47` (inactive) | `:51 / :52` | moved only, still inactive |
| #41 `ascon/nc_ascon.c:53` (`r`, tag verdict of `nc_ascon_aead128_decrypt`) | `nc_ascon.c:57` | moved only |
| #42 `wgcm/nc_wgcm.c:260` (first addendum) | `nc_wgcm.c:255`, inside `wgcm_core` | moved. Decryption now computes and compares the tag **before** it applies the keystream, so on a reject no plaintext is ever written; the marked value is the same 1-bit `ok`. |

SQIsign sites #2–#24, #26, #27: line numbers unchanged (`basis.c:132/189/261/269/344/354/355`,
`biextension.c:283`, `ec.c:390/468/480/638/668`, `normalize.c:88`, `gluing.c:464/473/591`,
`splitting.c:32/74`, `ideal.c:317/806/825/835`, `sign.c:41/47`).

### New sites (not in the original review)

| # | file:line | value declassified | cat | argument |
|---|---|---|---|---|
| 43 | `sqisign/upstream/src/signature/ref/lvlx/keygen.c:47` | `found` after the bounded keygen loop | R | 1 unless all attempts failed; an attempt fails only on RNG failure or a negligible event, each attempt uses a fresh secret ideal, and a keygen failure is reported to the caller anyway. Same class as #25–#27. |
| 44 | `sqisign/upstream/src/sqisign.c:67` | `sk_valid`, result of `secret_key_from_bytes_checked` in signing | R (verdict) | The API returns an error for a malformed secret key, so the bit is the public return value. It is constant 1 for every honestly generated key. The checks themselves run the variable-time big-integer code on the secret key, like the rest of signing (residual leakage, not hidden by this marking: the marking covers the result bit only). |
| 45 | `sqisign.c:84` | `enc`, the encoded signature (SIGNATURE_BYTES) | P | It is the signature that is returned (`memcpy(sig, enc, ...)` at `:90`) unless the self-verification fails. Marked after `signature_to_bytes`, i.e. when the value is final. On a self-verification failure the bytes are wiped and not returned; that case needs a miscomputation or a corrupted key. |
| 46 | `sqisign.c:85` | `sk[0 .. PUBLICKEY_BYTES)`, the public-key part of the secret key | P | The secret-key encoding starts with the public key. Like MQOM `crypto_sign.c:73`, this marks the caller's buffer, a harmless persistent side effect. The exact length is the public-key size. |
| 47 | `hqc/upstream/ref/vector.c:177` | `done` inside the completion loop | R | See #28 above: same flag, only reached with probability below 2^-256 per call. |
| 48 | `ascon/nc_ascon.c:247` | `ok`, 1-bit tag verdict of `nc_ascon_aead128_decrypt_ex` | R (verdict) | Computed without branching from the OR of the byte differences over the (possibly truncated) tag, `((diff - 1) >> 8) & 1`; it is the return value. The state, the key words and the computed tag are wiped before the marking; on reject the plaintext buffer is wiped. |

### UNSURE items of the original review: status

- **#23, #24 SQIsign `ideal.c:825/835`** — changed from UNSURE to **accepted with argument**. The
  argument (from the audit of the SQIsign integration): both flags are functions of a freshly drawn
  candidate that is discarded on rejection, so the only thing the loop count can reveal is the
  acceptance **rate**. At `:825` (odd norm) the rate depends on the secret reduced basis only
  through the slight non-uniformity of the coefficient box [-m, m] modulo 2. At `:835` (primality,
  or coprimality to 2 for the commitment) it depends on the basis only through the logarithm of the
  size of the norm, a relative variation of about 1 %. One signature gives one geometric sample of
  a rate that is almost the same for every key. This is an argument, not a proof, and there is still
  no published analysis; the item stays in the residual-leakage table of `docs/CT_EVIDENCE.md`.
- **#29 QR-UOV rank** — closed by the first addendum (default build resamples the vinegar; only the
  bit `rank == m` is public). Unchanged by the audit.
