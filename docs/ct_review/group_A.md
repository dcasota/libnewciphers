# CT declassification review, group A (faest, mqom, sdith, snova, mayo)

Independent, read-only review of every "this value is public" marking in `src/faest`, `src/mqom`,
`src/sdith`, `src/snova`, `src/mayo`. I treated source comments as claims and checked each one against
the data flow and the serialization code. Paths are relative to the repository root.

Method: grep for `NC_CT_DECLASSIFY`, `faest_declassify`, `picnic_declassify`, `crypto_declassify`,
`CT_TESTING_MAKE_PUBLIC`, `VALGRIND_MAKE_MEM_*`, `ENABLE_CT_TESTING`, plus a search for value barriers
(`volatile`, `__asm__ volatile`) that might only be there to silence the checker.

Which markings are active: `faest_declassify` becomes `NC_CT_DECLASSIFY` because `src/faest/CMakeLists.txt:46`
defines `WITH_VALGRIND` (`src/faest/upstream/macros.h:262-265`). MAYO's markings are active because
`src/mayo/CMakeLists.txt:10` defines `ENABLE_CT_TESTING`. MQOM's `crypto_declassify` calls are compiled
only under `#ifdef SUPERCOP`, which this build never defines, so they are inactive. They are listed in a
separate table at the end.

Categories: P = part of a public output; F = deterministic function of public data; R = secret-dependent,
but the leak is argued to be harmless; X = wrong or over-broad.

## Active sites

### FAEST (12 parameter files with the same structure; per-file differences are listed in the evidence column)

| file:line | value | cat | evidence | verdict | fix |
|---|---|---|---|---|---|
| `src/faest/upstream/faest_{128,192,256}{f,s}.c:42`, `faest_em_{128,192,256}{f,s}.c:42` (12 sites) | `done`: the keygen rejection flag, `(bit0 & bit1) == 0` of a fresh candidate `SK_KEY` (`:40-41`) | R | Each loop iteration draws fresh `rand_bytes`, and a rejected candidate is overwritten. The accepted key is therefore uniform on the accepted set and independent of how many iterations ran. The iteration count is geometric with p = 3/4 for every key, so it carries no key information. The flag is a `bool` (1 byte), declassified after it is computed. The leak is the iteration count only, not which condition failed, so the "Don't Reject This" concern (Berzati et al., TCHES 2023: leaking *which* rejection test failed) does not apply. | OK | - |
| same 12 files `:46` | `SK_INPUT(sk)`, the OWF input (16 B; 24 B for em_192, 32 B for em_256) | P | `memcpy(PK_INPUT(pk), SK_INPUT(sk), n)` at `:48` copies it verbatim to the start of pk (`PK_INPUT(pk) = pk`, `:23`). The length matches the `PK_OUTPUT` offset and the static_asserts at `:29-30` in every variant (e.g. `faest_em_192s.c` uses 24/24, `faest_em_256f.c` uses 32/32). It is fresh randomness that is never processed with the key before being declassified. | OK | - |
| same 12 files `:51` | the whole `pk` (32/48/48 B for AES; 32/48/64 B for EM) | P | This is the output pk = OWF input followed by OWF output. The length equals the first static_assert in each file (`:29`). It is declassified after `owf()` and the `memcpy`, so the value is final. | OK | - |
| same 12 files `:65` | `unpacked_sk->owf_output`, recomputed from sk during unpack/sign | P | This is the same value as `PK_OUTPUT(pk)`. `sizeof` is 16/32/32 (AES) and 16/24/32 (EM) (`faest_*.h:38`), which is exactly the OWF-output part of pk. It equals the public key only if sk is well-formed, which is fine for the threat model. Marked after `owf()`. | OK | - |
| `src/faest/upstream/faest_impl.c:469` | `chall_3` (lambda/8 B) for each grinding counter `ctr` | P (final) / F (rejected ctr) | `signature_chall_3()` (`faest_impl.c:70-74`) is a lambda_bytes field inside `sig`. Rejected iterations write different values into the same buffer. Each is `H(chall_2, a0_tilde, a1toi_tilde, ctr')`. The verifier recomputes `a0_tilde` from the signature (`faest_impl.c:565-572`), so every candidate is a function of the public signature. `check_challenge_3`, `decode_all_chall_3` and `bavc_open` success depend only on `chall_3`, and the final `ctr` is published (`:494`). Declassified right after `hash_challenge_3_final`. | OK | - |

### MQOM

| file:line | value | cat | evidence | verdict | fix |
|---|---|---|---|---|---|
| `src/mqom/crypto_sign.c:70` | `salt` (`MQOM3_PARAM_SALT_SIZE`) | P | Fresh RNG output, copied verbatim to `sig[D..D+SALT)` (`sign.c:74`). The length is exact, and it is marked before any secret processing (it is raw randomness). | OK | - |
| `src/mqom/crypto_sign.c:73` | `sk[0..MQOM3_PK_SIZE)` | P | `KeyGen` writes `sk[0..2S) = mseed_eq` and `sk[2S..PK) = serialized y`, copied from pk (`keygen.c:134-138`). This is byte-identical to pk (`common.h:255-256`), so the length is exact and the secret `x` that follows is excluded. Note: this marks the *caller's* const sk buffer as defined, a persistent side effect that is harmless because the bytes are public. | OK | (nit) comment that the marking persists on the caller's buffer |
| `src/mqom/keygen.c:178` | `mseed_eq` (2·SEED) | P | Copied verbatim into `pk[0..2S)` (`keygen.c:134`). Fresh randomness, independent of `seed_x`. `sizeof` is the exact array size. | OK | - |
| `src/mqom/sign.c:189` | `sig_id` = Hash_4(presig_id, msg_hash) | P | `sig_id = &sig[0]` (`sign.c:72`), D bytes, and the verifier compares it at `sign.c:347`. Marked after the final `xof_squeeze`. The nonce/`i_star` grinding that follows (`SampleChallenge`) is F from `sig_id`, and the nonce is in the signature. | OK | - |
| `src/mqom/sign_memopt.c:360` | `sig_id` | P | Same as above; `sig_id = &sig[0]` (`sign_memopt.c:197`). | OK | - |
| `src/mqom/sign_pre.c:326` | `sig_id` = Hash_4(presig_id, msg_hash) in finalize | P | `sig_id = &sig[0]` (`sign_pre.c:290`). `presig_id` = Hash_2(pk, com1, com2) is itself a public transcript hash. | OK | - |

### SDitH

| file:line | value | cat | evidence | verdict | fix |
|---|---|---|---|---|---|
| `src/sdith/upstream/src/rsd.c:68` | `reject`, a 0/1 flag for `pos >= npw_max` (8 B variable, 1 bit of information) | R | This is textbook rejection sampling for a uniform value mod `npw`. `npw_max` is a multiple of `npw`, so the accepted range is uniform. Draws are successive i.i.d. PRF words, so the number of rejected draws is independent of every accepted value, and its distribution, geometric with p ≈ (2^32 mod npw)/2^32, is the same for all keys. `pos` stays secret, and the `& 1` makes the declassified value exactly the flag. `mask_lt_ct_ref` is branch-free (`ct_utils.c:25-30`). The solution is stored in sk, not re-derived per signature, so the leak happens once, at keygen. | OK | - |
| `src/sdith/upstream/src/sdith_signature.c:353` | `sign.global_salt` (lambda_bytes) | P | Signature field `global_salt` (`MAP_FIELD`, `:242`, length lambda_bytes). It is copied from the entropy buffer, and the adjacent `root_seed` stays secret. | OK | - |
| `sdith_signature.c:380` | `hash_aux` (2·lambda_bytes) = XOF(2, hash_com, corr_u) | F | `corr_u` is a signature field. `hash_com` is recomputed by the verifier from the sibling path and the hidden-leaf commitments (`verif_hash_com`, `:676-683`), and `hash_aux` is recomputed at `:700-703`. Not in the signature, but a deterministic function of it. Marked after finalize. | OK | - |
| `sdith_signature.c:426` | `hash_lines` (2·lambda_bytes) = XOF(3, hash_aux, cchk_u, cchk_res_v, circuit_in_pub) | F | The verifier recomputes it at `:713ff`. `cchk_res_v` is the V side, which the verifier gets as Q − Δ·u (standard VOLE-in-the-head). The other inputs are signature fields. | OK | - |
| `sdith_signature.c:490` | `sign.hash_piop` (2·lambda_bytes) | P | Signature field (`:249`). The PoW (`proofow_grind_w`), `delta0`, `hidden_leaves_idx` and `topen` derived from it (`:500-510`) are F, and `pow_ctr` is revealed (`:511`). | OK | - |

### SNOVA

| file:line | value | cat | evidence | verdict | fix |
|---|---|---|---|---|---|
| `src/snova/nc_snova_api.c:19` | `seed[0..SEED_LENGTH_PUBLIC)` (16 B) | P | `memcpy(pk, seed, SEED_LENGTH_PUBLIC)` (`upstream/snova_opt.c:704`). The private 32 B that follow are not marked. | OK | - |
| `nc_snova_api.c:34` | `skc[0..16)`, the pk_seed copy in sk | P | `sk = seed[0..48) ‖ H(pk)` (`snova_opt.c:706-709`), and `sk[0..16)` equals the `pk[0..16)` written at `:704`. | OK | - |
| `nc_snova_api.c:35` | `skc[48..BYTES_SK)` = SHAKE256(pk), `BYTES_PK_HASH` = 48 B | F | Hash of the public key (`snova_opt.c:709`, `snova.h:161-165`). The length is exact. When `HASH_PK` = 0 it is 0 bytes, a no-op. | OK | - |
| `nc_snova_api.c:47` | `salt` (16 B) | P | `memcpy(sig + BYTES_SIGNATURE - BYTES_SALT, salt, BYTES_SALT)` (`snova_opt.c:1275`). Fresh RNG output. | OK | - |
| `src/snova/upstream/snova_opt.c:1226` | `redo` = `flag_redo & 1` from `solve_gauss`, i.e. a singular-system flag | R | The flag is exactly 1 bit (`snova_opt.c` `return flag_redo & 1`), and Gaussian elimination is branch-free (`:999ff`). The vinegar for each attempt is SHAKE(sk_seed, digest, salt, num_sign), so it is fresh per attempt. The accepted attempt is independent of the earlier failures. The retry count is geometric with p(sk) = Pr_v[the vinegar-induced system is singular] ≈ 1/16. That probability depends on F12/F21 only through the rank statistics of a random-looking matrix. This is the standard UOV-family "restart leakage is harmless" argument (UOV/pqov and MAYO reference implementations declassify the same bit). I know of no published attack using the restart count. | OK | - |

### MAYO

| file:line | value | cat | evidence | verdict | fix |
|---|---|---|---|---|---|
| `src/mayo/upstream/src/arithmetic.c:80` | `full_rank`: the **byte** OR of the last row of the echelon form of A (`:73-76`) | R, slightly over-broad | The decision "A is not full rank, so restart" is the MAYO restart bit, which upstream also declassifies ("okay to leak if we need to restart"). The fresh vinegar (`mayo.c:463-490`) gives the same independence argument as SNOVA. Rank failure has probability about q^-(ko-m+1) for every key. However, the marked value is the OR of up to `A_cols-1` secret GF(16) nibbles, not the 0/1 flag. Memcheck is told the whole byte (up to 4 bits of OR'ed secret coefficients) is public. Today only `== 0` is branched on, so nothing more leaks. A future use of `full_rank` would be hidden, though. | NEEDS-FIX (low) | Compute `uint8_t fr_bit = ct_is_nonzero(full_rank)` (e.g. `(uint8_t)((-(uint32_t)full_rank) >> 31)`) and declassify only that. |
| `src/mayo/upstream/src/mayo.c:355` | `seed_pk` = `S[0..pk_seed_bytes)` in `expand_sk_internal` | P | `S = SHAKE256(seed_sk)`, and its prefix is the same `seed_pk` stored in `cpk` by keygen (`mayo.c:648`). Only `pk_seed_bytes` are marked; the `O` bytes after it in `S` stay secret. | OK | - |
| `mayo.c:452` | `salt` (`SALT_BYTES_MAX`) = SHAKE256(digest ‖ R ‖ seed_sk) | P | Copied verbatim into the signature tail (`mayo.c:500`, `sig + sig_bytes - salt_bytes`). Marked after it is final. The salt depends on `seed_sk`, but publishing it is part of the scheme. Length: in this build each variant defines `MAYO_VARIANT` (`src/mayo/CMakeLists.txt:41`), so `SALT_BYTES_MAX == param_salt_bytes` (`mayo_constants.h:293`) and the length is exact. Under `ENABLE_PARAMS_DYNAMIC` it is 40 B, which also marks up to 16 uninitialized stack bytes of `salt[]` (`mayo.c:397`) as defined. | OK (this build); NEEDS-FIX (low, hygiene) | Use `param_salt_bytes`. |
| `mayo.c:638` | `seed_pk` in keygen | P | `memcpy(cpk, seed_pk, param_pk_seed_bytes)` (`mayo.c:648`). The length is exact. | OK | - |

## Inactive sites (compiled only with `SUPERCOP`, which this build does not define)

None of these mask anything in the current Valgrind run. I checked them in case someone turns them on later.

| file:line | value | cat | verdict |
|---|---|---|---|
| `src/mqom/crypto_sign.c:66`, `sign_pre.c:380` | salt | P (in `sig` / presig) | OK |
| `src/mqom/expand_mq.c:15`, `:131` | `mseed_eq` | P (pk prefix). Note: it declassifies through a `const` pointer to the caller's pk/sk prefix. | OK |
| `src/mqom/sample_challenge_sign.h:175`, `:313`, `:435`, `:473` | grinding result `k` / `v` | F (function of `sig_id` and the public nonce counter) | OK |
| `src/mqom/blc/blc_ct_default.c:144`, `blc_ct_memopt.c:180`, `blc_ot.h:33`, `blc_ot_default.c:152`, `blc_ot_memopt.c:203` | `i_star[e]` | F (derived from `sig_id` and the nonce) | OK |

## Macros and barriers

- `src/mqom/sha3/macros.h:240-241` and `src/sdith/upstream/lib/sha3/macros.h:240-241`: `picnic_declassify` maps to raw
  `VALGRIND_MAKE_MEM_DEFINED` under `WITH_VALGRIND`, bypassing `nc_ct.h`. In STRICT mode it would still
  declassify, and in AUDIT mode it would not be recorded. There are no call sites in group A, so nothing is hidden today.
  Fix: route it through `NC_CT_DECLASSIFY`, as already done in `src/faest/upstream/macros.h:265`.
- Value barriers (`ct_barrier_u64` in `sdith/.../ct_utils.c:20`, `volatile` masks in `mqom/fields/fields_ref.h`,
  `mqom/rijndael/rijndael_ref.c:35`, `volatile` pointers in `mqom/fields_bitsliced/*composite.h:12,27`,
  `SNOVA_CT_ZERO` in `snova/upstream/snova.h:326`, MAYO `*_blocker` in `arithmetic.c:133-135`): all of these
  stop the compiler from reintroducing branches. Memcheck propagates definedness through `volatile`
  loads and stores and through empty `asm` register moves, so none of them can hide a finding from the checker.
  None makes a secret-dependent loop counter or array index opaque. No silencing tricks found.
- `src/mayo/upstream/src/common/randombytes_ctrdrbg.c:130` is a *secret* marking (`MAKE_MEM_UNDEFINED`), not a declassification.

## Summary

- Active sites: 69. Of these, 51 are P (FAEST 37, including `chall_3`; MQOM 6; SDitH 2; SNOVA 3; MAYO 3),
  3 are F (SDitH `hash_aux` and `hash_lines`; SNOVA `H(pk)`), 15 are R (FAEST keygen `done` ×12, SDitH `reject`,
  SNOVA `redo`, MAYO `full_rank`), and 0 are X. 13 more sites are SUPERCOP-only and inactive (P/F, OK).
- Every declassified value checks out against the serialization code or the verifier's recomputation.
  Every R site is a rejection or restart flag whose candidates are freshly sampled and discarded. Each leaks the
  iteration count only, never which condition failed or the rejected value, and every one is marked right
  after the flag is computed.
- NEEDS-FIX (low): `mayo/upstream/src/arithmetic.c:80` declassifies the OR byte of the secret last row
  instead of a 0/1 flag. `mayo/upstream/src/mayo.c:452` uses `SALT_BYTES_MAX` instead of `param_salt_bytes`
  (exact in this build). Hygiene: `picnic_declassify` in the mqom/sdith `sha3/macros.h` bypasses `nc_ct.h`.
- Process gap: `include/nc_ct.h:11` says every use is listed in `docs/CT_DECLASSIFICATIONS.md`, but that
  file does not exist (`docs/` contains only `CONVENTIONS.md`).
- Coverage caveat (not a marking issue): the MQOM pre-signature path (`crypto_sign_prepare`/`Sign_Prepare`)
  does not mark its salt or the pk prefix of sk as public, so a CT run over it would show false positives.
  The README says it is not dynamically checked.
- Limits of the R arguments: for SNOVA and MAYO, the probability of a restart depends formally on the
  secret matrices. It is negligible-biased (about 1/16 for SNOVA, about q^-(ko-m+1) for MAYO) and matches what
  upstream reference implementations accept. I did not verify the exact spec section wording.

## Addendum (2026-12-18): line numbers after the fixes

This report describes the code as it was when reviewed. Sites that moved or changed afterwards:

| In this report | Now | Change |
|---|---|---|
| `mayo/upstream/src/arithmetic.c:80` (byte OR of the last row) | `arithmetic.c:83` | NEEDS-FIX applied: only the 1-bit `rank_ok` is declassified |

## Addendum 2 (2026-12-18, after the production-readiness audit): moved line numbers

The audit added wipes, error paths and heap allocation around the reviewed code. It added **no**
marking in this group and removed none (checked with `git diff HEAD -U0 -- src` filtered for the
marking macros, and by a fresh `grep` of the tree). The 69 reviewed sites are the same values at
the places listed below. The constant-time re-measurement after the audit then added two values
in FAEST (24 lines), described at the end; the group now has 93 active sites.

| In this report | Now | Change |
|---|---|---|
| FAEST `faest_*.c:42 / :46 / :51 / :65` (12 files), `faest_impl.c:469` | unchanged | none |
| MQOM `crypto_sign.c:70 / :73`, `keygen.c:178`, `sign.c:189`, `sign_memopt.c:360`, `sign_pre.c:326` | unchanged | none; the same source files are compiled for all 18 parameter sets (12 of them new: cat 3 and cat 5), so the new sets add no site |
| SDitH `rsd.c:68` (`reject`) | `rsd.c:69` | moved only |
| SDitH `sdith_signature.c:353 / :380 / :426 / :490` | `:355 / :382 / :428 / :492` | moved only |
| SNOVA `nc_snova_api.c:19` (public seed part) | `nc_snova_api.c:29` | moved only |
| SNOVA `nc_snova_api.c:34 / :35` (pk_seed copy and H(pk) inside sk) | `:55 / :56` | moved only; the length of the second one is now written as `BYTES_SK - SEED_LENGTH_PUBLIC - SEED_LENGTH_PRIVATE`, the same number as before |
| SNOVA `nc_snova_api.c:47` (`salt`) | `nc_snova_api.c:64` | now inside the `if` that checks the RNG return value; same value, same length |
| SNOVA `upstream/snova_opt.c:1226` (`redo`) | `snova_opt.c:1276` | moved only |
| MAYO `arithmetic.c:83` (`rank_ok`, see the first addendum) | unchanged | none |
| MAYO `mayo.c:355` (`seed_pk` in `expand_sk_internal`) | `mayo.c:380` | moved only |
| MAYO `mayo.c:452` (`salt`) | `mayo.c:477` | the length is now `param_salt_bytes` (was `SALT_BYTES_MAX`): the low-priority NEEDS-FIX of this report is applied |
| MAYO `mayo.c:638` (`seed_pk` in keygen) | `mayo.c:677` | moved only |
| `picnic_declassify` in `mqom/sha3/macros.h` and `sdith/upstream/lib/sha3/macros.h` (hygiene item) | `macros.h:242` in both | routed through `NC_CT_DECLASSIFY`; still no call site |

The mechanical re-check of these sites after the audit (containment in the public output, key
independence of the rejection flags) is in `docs/CT_EVIDENCE.md`, section 3.

### New sites: FAEST `validate_keypair` (written by the measuring agent, not independently reviewed)

The audit exposed upstream's `faest_<ps>_validate_keypair` as `nc_faest_<ps>_validate_keypair`.
Under Valgrind (new target `faest_128f_ext`) it showed two secret-dependent branches: the early
return on the key-generation rule (`faest_128f.c:78` before the change) and the mapping of the
comparison result to the return code (seen in the caller, `nc_faest.c:203`). Both are the public
result of the function, so they were marked instead of rewritten:

| file:line | value | cat | argument | verdict |
|---|---|---|---|---|
| `src/faest/upstream/faest_{128,192,256}{f,s}.c:84`, `faest_em_*.c:84` (12 sites) | `malformed` = `(bit0 & bit1) != 0` of the OWF key | R (verdict) | The function returns 1 in this case, so the bit is its return value. It is the same rule whose negation keygen declassifies as `done` (`:42`), and it is false for every key that keygen produced. One `bool`. | OK |
| same 12 files `:98` | `differ` = "recomputed public key ≠ `pk`", one bit | R (verdict) | The function returns 2 in this case. `faest_timingsafe_bcmp` may return the OR of all byte differences (`compat.c:120-124`), which would be up to 8 bits about the recomputed public key; the value is therefore reduced to one bit without branching (`(diff \| -diff) >> 31`) **before** the marking. `pk_check` itself is not marked. For a matching pair the bit is 0. | OK |

Not changed: return values (0 / 1 / 2 / -1) and behaviour of the function; in a build without
`NC_CT_TESTING` the markings compile to nothing. Checked after the change: Valgrind
`faest_128f_ext` 0 contexts (valid pair and wrong public key), `ct_audit
faest_128f_validate_keypair` (each bit a single value per case in both key classes), and the FAEST
functional test including the known-answer vectors (Linux, GCC 12.5).

## Addendum 3: FAEST sources replaced (faest-ref 3.1.0, 2026-12-20)

Everything above about FAEST refers to the faest-ref 3.0.0 sources: the file and line
references (`faest_<ps>.c:42 / :46 / :51 / :65 / :84 / :98`, `faest_impl.c:469`,
`macros.h:262-265`, `compat.c:120-124`, `CMakeLists.txt:46`) no longer point at these lines.
The values are the same; `docs/CT_DECLASSIFICATIONS.md`, "FAEST after the update to faest-ref
3.1.0", maps every old site to the new one. One value is new (the key-rule verdict in signing,
`faest_<ps>.c:64`, marked by upstream) and one marking changed its author (the restart flag of
key generation, now a libnewciphers marking at `:99`). Neither has been reviewed by a second
reader; the group now has 105 active sites.
