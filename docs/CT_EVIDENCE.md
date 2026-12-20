# Constant-time evidence (re-measured 2026-12-18 / 19, after the production-readiness audit; section 6 added 2026-12-19 for the libraries added since; sections 7 and 8 added 2026-12-20 for the ML-DSA range check and for the replaced FAEST code; section 9 the same day for the native ML-KEM build and section 10 for the ML-DSA native backends)

**FAEST:** the FAEST code was replaced on 2026-12-20 (faest-ref 3.1.0). Everything that sections
1 to 6 say about FAEST was measured on the code before that and is superseded by section 8,
which also lists what was not measured again.

Passing test vectors only shows that the maths is correct. This file collects the **independent
lines of evidence** that the library does not leak secrets through timing, and says what each
line can and cannot show. None of them is a formal proof (that would need tools such as
Binsec/Rel or ct-verif). Together they cover different failure modes, and for line 5 none of them
depends on the "this value is public" markings.

Tools: `tools/ct/` (Valgrind harness), `tests/ct/ct_check.c`, `tests/ct/ct_audit.c`, `tests/ct/dudect.c`;
markings are switched centrally in `include/nc_ct.h` (modes normal / strict / audit).

**How to read the numbers.** The production-readiness audit changed secret-handling code in almost
every scheme (fixed-draw sampler in HQC, constant-time sampler in QR-UOV, tag-before-keystream in
wGCM, new entry points in Ascon, ML-DSA and FAEST, heap workspaces, wipes, new parameter sets).
Everything in sections 1–3 was therefore measured again on the changed code, in one session on
2026-12-18 / 19 (WSL, Photon OS 5, Valgrind 3.20). Numbers that were **not** measured again are
labelled "carried over" with their date; they describe the code before the audit.

Sections 1–4 and the MinGW parts of section 5 are about the sixteen schemes that existed at the
audit; section 5a (dudect on the binaries of the release compiler) covers the sixteen schemes and
the eight libraries. Eight libraries were added
afterwards (`nc_hash`, `nc_kdf`, `nc_aead`, `nc_x25519`, `nc_ecdh`, `nc_hybrid`, `nc_hpke`,
`nc_keys`). What was measured for them is in **section 6**, and it is less: Valgrind in normal mode
with two compilers, and the dudect runs of section 5a, nothing else. The 55 targets of sections 1–3 were **not** run again with GCC 12.5 or clang 22.1 on the tree
that contains the new libraries; the one run of all 77 targets on that tree was made with the
release compiler (section 5a). ECDH on P-521 (with DHKEM(P-521) in HPKE) was part of the tree
when sections 5a and 6 were measured and was removed afterwards, together with an Ed25519
library that the tree held for a short time; what was run after the removal is at the end of
section 6.

## 1. Valgrind "ctgrind" (secret-dependent branches and memory addresses)

All RNG output and secret keys are marked secret; memcheck reports every branch and every memory
address that depends on them. `ct_check` has **55 targets** for the sixteen schemes (38 before the
audit; with the 22 targets of section 6 the program now lists 77):

| Group | Targets |
|---|---|
| Signatures: keygen + sign + verify (32) | FAEST 128s / 128f / EM-128s; MAYO 1 / 2 / **5**; UOV Ip / Is / Ip-pkc-skc / **III** / **V**; QR-UOV 1q127L3-aes / 1q31L3-shake / 1q7L10-aes / **3q127L3-shake** / **5q7L10-aes**; SNOVA I-k / I-s / **III-k** / **V-k**; MQOM cat1-gf16-fast / cat1-gf2-shorter / **cat3-gf16-fast** / **cat5-gf16-fast**; SDitH cat1 short / fast; SQIsign lvl1; ML-DSA-44 / 65 / 87; SLH-DSA SHA2 / SHAKE 128f |
| New signing entry points (4) | **`mldsa44_ext` / `mldsa65_ext` / `mldsa87_ext`**: sign_ctx_deterministic, hash_sign_digest, hash_sign_digest_deterministic, sign_extmu, sign_extmu_deterministic, pk_from_sk; **`faest_128f_ext`**: sign_with_randomness (secret rho, and rholen = 0), validate_keypair (valid pair, wrong public key) |
| KEMs: keygen + encaps + decaps + decaps of a modified ciphertext (6) | HQC-1 / **3** / **5**; ML-KEM-512 / 768 / 1024 |
| Symmetric (13) | Ascon-AEAD128, **Ascon-AEAD128 `_ex`** (nonce masking with a 32-byte key, truncated tag, accept and reject), Ascon-Hash256, **incremental Hash256 / XOF128 / CXOF128**; Rijndael-256; HCTR2-AES256, CHCTR2-AES128 / 256, HCTR2-R256; wGCM default and the three profiles (accept and reject) |

Bold = added for this re-measurement. Choice of the new parameter sets: the largest set of each
scheme where it runs in reasonable time (UOV-V, SNOVA-V, MQOM cat 5, MAYO-5, HQC-5, QR-UOV 5q7L10:
level 5 **and** q = 7, the field with the highest rejection rate, 1/8), plus one level-3 set where
the level-3 code differs (MQOM cat 3 and cat 5 use Rijndael-256 where cat 1 uses AES-128). The
level-5 sets were no runtime problem: the slowest target, QR-UOV 5q7L10, takes about 10 minutes
under Valgrind; the whole list takes about 12 minutes with one Valgrind process. FAEST 192/256,
SDitH cat 3/5, SQIsign lvl3/lvl5, SLH-DSA beyond 128f and the remaining variants of the
multivariate schemes are built from the same source files with other parameters and are **not**
run under Valgrind.

| Compiler | Mode | Result (this session, all 55 targets) |
|---|---|---|
| GCC 12.5 (Photon OS 5) | normal | **0 findings on 54 of 55 targets; SQIsign lvl1: 14,221 contexts** (known, see residuals) |
| clang 22.1 (Photon OS 5) | normal | **0 findings on 54 of 55 targets; SQIsign lvl1: 9,550 contexts** |

Every target also has to finish with exit code 0 (key generation, signing, verification,
decryption with the right result); `ct_run.sh` now records the exit code in each log. With clang,
three wGCM profile targets first returned 2 with 0 Valgrind findings. The cause was the harness:
it passed the 24-byte nonce array as 37 bytes of associated data, so 13 bytes of neighbouring
stack were authenticated; with clang's stack layout the result was not stable (two of the three
targets also failed natively, the third only under Valgrind), which fits bytes that change between
encryption and decryption. The harness now uses a 37-byte buffer; all four wGCM targets were run again with both
compilers (0 contexts, exit code 0). The library was not involved.

Carried over from before the audit (2026-12-18, earlier the same day, old code, 38 targets; not
repeated): GCC 15.2 and GCC 13.4 (Ubuntu) normal mode, 0 on every target except SQIsign (14,183 and
14,254 contexts). These compilers were not available in this session.

**What this run found in the changed code, and what was done about it:**
- *FAEST `validate_keypair` (new entry point)* — two branches on the function's own result bits
  (key-generation rule violated; recomputed public key differs). Not a leak of a valid key, but a
  real secret-dependent branch for the checker. Fixed in the 12 parameter files: both bits are now
  marked public with a written argument, and the comparison result is reduced to one bit without
  branching before the marking (the comparison routine may return the OR of all byte differences).
  Re-run: 0 contexts; FAEST functional test and known answers pass. Details:
  `docs/ct_review/group_A.md`, addendum 2.
- *ML-DSA `pk_from_sk` (newly exposed)* — 4–5 contexts in `poly.c:584` (`mld_rej_uniform`), the
  rejection sampling of the **public** matrix A from the seed ρ. The signing functions declassify
  ρ themselves after unpacking the secret key; `pk_from_sk` does not, and the harness had marked the
  whole secret key secret. ρ is the first 32 bytes of the secret key and of the public key, so the
  harness now marks that slice public before the call (the same treatment as `ek ‖ H(ek)` inside an
  ML-KEM decapsulation key). No source change. Re-run: 0 contexts.
- *SQIsign* — 14,221 contexts against 13,711 before the audit (GCC 12.5, carried over). The
  increase comes from the secret-key validation that signing now runs first: 31 contexts have
  `secret_key_from_bytes_checked` in their call stack. Most of them are the big-integer code it
  calls (`ibz_cmp`, `ibz_mod`, `ibz_probab_prime` on the secret ideal). Eight are in the validation
  code itself: the short-circuit branches between the individual checks (`encode_secret.c:149`,
  `:156` ×3, `:158` ×2, `:173`) and `ec.c:181` (`ec_curve_verify_A`). Each of these is a validity
  predicate that is true for every honestly generated key, so the branch never goes the other way
  for a real key; `encode_secret.c:149` and `ec.c:181` only look at the public-key part of the
  secret key, which the code marks public a few lines later. They were left as they are and count
  as part of SQIsign's known residual leakage. The signature self-check that signing now runs
  (`protocols_verify` on the encoded signature) contributes **0** contexts: it sees public data
  only. The three new markings in `sqisign.c` are covered in section 3.
- *HQC* — 0 on all three parameter sets, keygen, encaps, decaps and decaps of a modified
  ciphertext, with the fixed-draw-count sampler. The old residual "draw count at `vector.c:120`"
  no longer exists (see section 3 and the residual table).
- *QR-UOV* — 0 on all five parameter sets. In addition, as a direct test of the new constant-time
  sampler, the single marking of the branching sampler (`fastop.h:29`) was **removed** in the
  work copy and the five targets were run again: 2 to 5 contexts per target, **every one of them in
  `compute_hash`** (the hash of the message and the salt, which the verifier recomputes), none in
  key generation and none in the expansion of the secret matrix, the vinegar or the free oil
  variables. So the marking hides nothing that depends on the secret key. The same holds for the
  spec-compat build (`-DNC_QRUOV_SPEC_COMPAT=ON`, four parameter sets: the three level-1 sets and
  3q127L3): 0 contexts in normal mode, and with the marking removed again 2 to 5 contexts, all in
  `compute_hash`.
- *wGCM, Ascon, Rijndael-256, Accordion, UOV, SNOVA, MAYO, MQOM, SDitH, ML-KEM, SLH-DSA* — 0,
  including the new entry points and parameter sets.

**Compiler matrix findings of the first measurement (clang 22 only; carried over, both fixed then):**
- *Accordion - real compiler-induced leak.* clang knows that `m = 0 - bit` is 0 or all-ones and compiled
  the masked GF(2^n) multiply `r ^= m & b` into `test m; je` (verified in the disassembly of
  `acc_polyval_block` / `acc_hctr2`), i.e. a branch on bits of the hash key H and the data. Fixed with an
  optimization barrier (`ACC_CT_OPAQUE`, empty `asm` that hides the mask's value).
- *HQC - Valgrind modelling artefact.* clang vectorized `1 << pos` into SSE `psllq` with a per-lane
  variable count; memcheck models that count with a case split and reports it ("use of uninitialised value
  of size 1"). The instruction is constant time on x86-64. The loop is kept scalar under clang
  (`#pragma clang loop vectorize(disable)`), like GCC already does.
This is exactly why a single compiler is not enough: identical source, different machine code.

Limits: memcheck does not see variable-latency instructions (division/modulo on secrets — covered
by source review in every scheme's README), and it only covers the code paths the harness executes.

## 2. Strict mode (all "public" markings ignored)

Same harness, but `NC_CT_DECLASSIFY` does nothing. Non-zero exactly for the schemes that use
markings.

Contexts per target (GCC 12.5, all 55 targets, this session; every target finished
with exit code 0):

| Target | Strict contexts | First frame in |
|---|---|---|
| Ascon-AEAD128 / `_ex` | 1 / 2 | `nc_ascon.c` (tag verdict) |
| wGCM default / each profile | 1 / 3 | `nc_wgcm.c` (tag verdict; accept, reject) |
| MAYO-1 / 2 / 5 | 1 each | `arithmetic.c` (rank verdict) |
| UOV Ip, Is, Ip-pkc-skc, III, V | 1 each | `ov.c` |
| HQC-1 / 3 / 5 | 3 each | `vector.c` (completion flag; 5 before the audit) |
| FAEST-128f / 128s / EM-128s | 20 each | `bavc.c`, `faest_impl.c`, parameter file, `memcmp`/`memcpy` |
| FAEST-128f `_ext` | 24 | the same plus `validate_keypair` (parameter file, `nc_faest.c`) |
| SNOVA I-k / I-s / III-k / V-k | 22 / 22 / 22 / 26 | `snova_opt.c`, `nc_snova_api.c` |
| SDitH cat1 fast / short | 24 / 26 | `ggm.c`, `vole_expansion.c`, `rsd.c`, … |
| QR-UOV 1q127L3, 3q127L3 / 1q31L3, 1q7L10, 5q7L10 | 27 / 34 | `fastop.h`, `gf.h`, `qruov_common.c` (44–54 before the audit) |
| ML-KEM-512 / 768 / 1024 | 12 / 27 / 12 | `sampling.c` (rejection sampling of the public matrix A) |
| ML-DSA-44 / 65 / 87 | 47 / 55 / 71 | `poly_kl.c`, `poly.c`, `sign.c`, `rounding.h`, `packing.c` |
| ML-DSA-44 / 65 / 87 `_ext` | 82 / 92 / 101 | the same files |
| SLH-DSA SHA2 / SHAKE 128f | 11 / 8 | `slh_sha2.c` / `slh_shake.c`, `slh_dsa.c` |
| MQOM cat1 gf16-fast / gf2-shorter | 1,192 / 1,196 | `rijndael_table.c` (public-seed expansion), `rijndael_ct64.c`, `sample_challenge_sign.h`, … |
| MQOM cat3 / cat5 gf16-fast | 2,452 each | the same files |
| SQIsign lvl1 | 14,336 (normal: 14,221) | as in normal mode plus `ec.c`, `basis.c`, `gluing.c`, `verify.c`, … |

Zero even in strict mode (7 targets): Rijndael-256, HCTR2-AES256, CHCTR2-AES128 / 256, HCTR2-R256,
Ascon-Hash256 and the incremental Ascon hash / XOF / CXOF.

Since normal = 0 and strict > 0 for every scheme except SQIsign, **every hidden finding is caused by
a marking**, and every marking is covered by lines 3 and 4. For each target the files of the
first frames were compared with the files that contain markings or that process a value right
after it was marked (checked per file, not per line, and not per context for the large MQOM and
SQIsign lists). The counts of the targets that existed before the audit are unchanged (Ascon,
MAYO, UOV, FAEST, SNOVA, SDitH, ML-KEM, ML-DSA, SLH-DSA, MQOM) or lower (HQC, QR-UOV). Two went
up: the wGCM profile targets (3; the earlier table said "1–2" for this group; all three are in
`nc_wgcm.c`, where decryption now decides on the tag before it produces plaintext) and SQIsign
(13,755 → 14,336, for the reason given in section 1). Strict mode was not run with clang.

## 3. Mechanical audit of the markings (`ct_audit`, NC_CT_MODE=audit)

Each marking is logged with call site and bytes, then:
- **P – is it really in the public output?** A marking that claims to be part of the public key,
  signature or ciphertext must be found there byte-for-byte in every operation.
- **F – hash-like values** (Fiat–Shamir challenges, FAEST grinding): all distinct, as expected.
- **D – determined by the key**: identical sequence in every fixed-key operation **and** different
  in every random-key operation.
- **C – constant sequence**: identical for the fixed key and for all random keys, so it carries no
  key information.
- **R – flags not in the output** (restart / rejection / rank / verdict bits): distribution compared
  between a fixed and random secret keys (chi-square; z > 4 is reported as "KEY-DEPENDENT?").

Run of this session (GCC 12.5, level `normal`, final source): **43 targets, exit code 0, no record
lost.** `ct_audit` now also covers the level-3/5 sets listed in section 1, HQC-3/5, the ML-DSA-65
entry points hash_sign_digest / sign_extmu / sign_ctx_deterministic / pk_from_sk, FAEST
validate_keypair, and the tag verdicts of Ascon-AEAD128 (both entry points) and wGCM.

| Class | Site lines (site × phase × target) | Result |
|---|---|---|
| P | 93 | all found in the public output in 100 % of the operations |
| F | 29 | all values distinct |
| D | 9 | see below |
| C | 2 | SQIsign `ec.c:480`, `ec.c:668` |
| R | 121 | 75 show a single value; 46 have a statistic: z between −1.32 and 1.93 for 44 of them, 4.02 and 5.83 for the two SQIsign sites discussed below |

**QR-UOV: the KEY-DEPENDENT flag is gone.** Before the audit the rejection flag of the sampler
(then `fastop.h:22`) was reported as key-dependent in signing (z = 4.4–15.2, carried over), because
signing re-expanded the secret key through the branching sampler. The earlier text of this file
said that removing it "would need fixed-iteration expansion, which would change key derivation and
the official KAT keys". **That was wrong.** The function the sampler computes can be evaluated
without data-dependent control flow, and the audit did exactly that: `fastop_rejection_sample_ct`
(three constant-time sorting networks, same output bytes) is now used for everything expanded from
a secret seed, in the default and in the spec-compat build; keys and known answers are unchanged
(`src/qruov/README.md`). Measured now, five parameter sets:
- key generation, `fastop.h:29`: R, z between −0.01 and 1.18, no evidence of key dependence;
- signing, `fastop.h:29`: class D for all five sets. The first 4,096 flags of a signature are the
  expansion of the **public** matrices from `seed_pk`, the same sequence for one key and a
  different one for another key. This class cannot tell "public key" from "secret key"; the
  Valgrind experiment in section 1 does, and shows that the flag is only ever computed on public
  data and on the message hash. The site is still sampled (the first 4,096 of 0.38–37.5 million
  calls per operation are logged, i.e. between 0.01 % and 1.1 %; the call counts are printed);
- rank bit `qruov_common.c:131`: no evidence of key dependence where the event is frequent enough
  to test (q = 7: z = −0.01 for 1q7L10 with 426 values, −0.80 for 5q7L10 with 73 values). For
  q = 127 and q = 31 a resample happened 1 to 4 times in 120–360 signatures, too rare for a
  statistic; there the evidence is the argument in the code comment plus the review.

**HQC.** `vector.c:173` (sampling complete after the fixed number of draws) has the single value 1
in every key generation and decapsulation of all three parameter sets (121 + 480 calls each); the
completion loop (`vector.c:177`) was never entered. The draw count that the old code exposed
(`vector.c:120`) no longer exists.

**New markings.**
- Ascon `nc_ascon.c:247` and `:57`, wGCM `nc_wgcm.c:255`: one value for all accepted and one for
  all rejected decryptions (1,200 each), identical for the fixed and the random keys.
- ML-DSA-65 `pk_from_sk`: `sign.c:1764` (validity bit) single value; `sign.c:1776` (public key)
  found in the output 300/300. The three other new entry points show the same sites and classes as
  `sign`: ρ, pk, σ in the output 100 %, c̃ and w0/w1 hash-like, rejection flags in signing z between
  −1.32 and 0.34.
- FAEST `faest_128f.c:84` / `:98` (validate_keypair): one value per case (valid pair, wrong public
  key, malformed key) in both key classes.
- SQIsign `sqisign.c:67` (secret-key validity): single value; `sqisign.c:84` (encoded signature) and
  `:85` (public-key part of the secret key): in the public output 180/180; `keygen.c:47`: single
  value.

**The two SQIsign "KEY-DEPENDENT?" lines are public-key data.** `basis.c:354` and `:355` (z = 4.02
and 5.83, signing phase) are the two halves of the basis *hint*, read in
`ec_curve_to_basis_2f_from_hint`. Before the audit that function only ran in verification. Signing
now verifies its own signature before returning it, so the function runs three times per signature
(540 values in 180 signatures): once with `hint_pk`, a byte of the public key, and twice with
`hint_chall` and `hint_aux`, bytes of the signature (`verify.c:52`, `:102`, `:105`). With one fixed
key a third of the values is the same public-key byte every time, which is what the statistic
sees. The audit compares "fixed key" with "random keys" and cannot separate the public from the
secret part of a key (the same limitation as in section 5 for ML-KEM). The values are one byte
long, below the 8-byte minimum of the containment test, so the tool cannot confirm this by itself;
the attribution rests on the call sites. `ct_audit all` still exits with code 0: the flag is a
report line, not a failure.

SQIsign `ideal.c:825` / `:835` (the two rejection flags that the first review left open): signing
z = −0.36 and 0.86 over 35,760 and 13,915 values, key generation z = 1.10 at `:825`. No evidence of
key dependence at this sample size; see the residual table for the argument.

Other D sites: SNOVA `nc_snova_api.c:56` (H(pk) inside the secret key, a function of the public
key) for all four SNOVA sets.

Carried over (harness properties established on 2026-12-18 before the audit, unchanged code in
`src/common/nc_ct_audit.c`): the log is capped per call site (4,096 records per operation, all
calls counted), sampled sites are labelled, a lost record makes `ct_audit` fail.

## 4. Independent review of every marking

Fresh reviewers, not given the original justifications, checked the marking sites that existed
before the audit (`docs/ct_review/group_A.md`, `group_B.md`): **0 wrong (X)**. That review covered
104 active sites (earlier versions of this file said 103; the group-B table has 35 active rows,
not 34).

State after the audit and this re-measurement (`docs/CT_DECLASSIFICATIONS.md`): **134 active sites**
in the two review groups, i.e. 68 distinct values (FAEST repeats six lines in 12 generated files),
plus 31 in ML-KEM / ML-DSA / SLH-DSA (upstream hooks, justified in the scheme READMEs). Eight
values are new and have **not** been through the independent review: the six added by the audit
(Ascon `_ex` verdict, HQC completion-loop flag, SQIsign keygen `found`, SQIsign secret-key
validity, encoded signature and public-key part of the secret key) and the two FAEST
`validate_keypair` verdict bits added in this session. Each has a written argument in the addenda
of the review files and passed sections 1–3.

Fixed as a result of the first review (carried over):
- UOV `blas_u32.h` (8 sites, inactive in this build): a too-broad marking that also declared copied
  secret bytes public → replaced by zero-initialisation.
- MAYO: declassified the OR of the secret last matrix row → now only the 0/1 restart bit; salt with
  exact length.
- wGCM: only the 1-bit verdict instead of the 8-bit difference.
- MQOM/SDitH `picnic_declassify`, FAEST, SQIsign, MAYO, UOV hooks: all routed through `nc_ct.h`.
- **QR-UOV rank** (user decision): the "rank leaks anyway via the number of salts" argument was
  circular. Signing now never uses a rank-deficient system (resample vinegar, only the bit
  `rank == m` is public). A separate spec-exact build still reproduces all official KATs.
- ML-DSA `w0` marking: checked mathematically – at that point the variable holds
  `w − c·s2 + c·t0 = A·z − c·t1·2^d`, which the verifier computes from (pk, sig).

## 5. dudect (measured running times; no markings involved)

`ct_dudect` (`tests/ct/dudect.c`): Welch t-test of execution time, fixed vs. random secret,
classes randomly interleaved; |t| > 10 = strong evidence, < 4.5 = no evidence at this sample
size.

**The harness.** It had 19 targets at the first measurement, 27 after the audit and 56 in the
first run on the release compiler (tree of 2026-12-19, 15:38 CET): the eight libraries added
after the audit brought targets for HMAC, HKDF, AES-GCM, key wrap, ChaCha20-Poly1305, X25519,
ECDH, the hybrids and HPKE. After that run the secret-only targets and the public-only
control named in 5a were added and the two P-521 targets were removed with the curve; the
harness of commit `cc7e61f`, the one measured at the level `normal` in 5a, has 62 targets.
Commit `71982d7` added four more, the controls for the default suite of `nc_keys` measured
at the level `extreme` in 5a (`hpke_mlkem1024_p384_open_public`, `mlkem_1024_decaps`,
`mlkem_1024_decaps_secret`, `mlkem_1024_decaps_public`). **The harness has 66 targets since
then** (the entries of the table `TARGETS` in `tests/ct/dudect.c`; `ct_dudect list` prints
them), and 66 is the number that the runs of section 5e measured. Where this file says 62,
it describes a run of the harness of commit `cc7e61f`. A target prepares 17 secrets, one fixed (class 0) and a pool of 16 random ones
(class 1). Before every measurement the selected secret is copied into one fixed working
buffer outside the timed region, so both classes touch the same addresses.

**Changed on 2026-12-19: the pool slot is selected with a mask, not with a branch.** The loop
used to read `int idx = cls[k] ? 1 + (int)(rnd64() % POOL) : 0;`. Compilers turn that into a
conditional jump on the class bit, directly before the timed call. The jump is outside the
timed region, but on one processor and one compiler it was enough to make a short target look
class-dependent (5b). The loop now draws a slot for every sample and selects it with
`slot & -(int)cls[k]`. Every dudect number in this file that is older than this change (the
MinGW tables in 5c and 5d) was measured with the old loop.

### 5a. The release compiler, the 62 targets of commit `cc7e61f` (2026-12-20)

Binaries built with zig 0.17.1 (clang 22.1.8), the compiler of the release archives, from the
source tree of commit `cc7e61f` (the sixteen schemes and the eight libraries of section 6,
without P-521), with the fixed loop. Level `normal`, all 62 targets that the harness had at
that commit (the four added later were measured on their own, further down in this section;
all 66 together were first run in section 5e), Core i9-13905H, no other
build or test running. **The Windows machine was not quiet:** in the ten seconds before the
run its background services used several processor cores (a firewall service, an update
service, the WSL virtual machine). The Windows run was pinned to one performance core at
high priority; the Linux run used one CPU inside WSL.

Valgrind on the same tree and compiler (`build.sh ct linux-x86_64`, `-O2 -g`, normal mode):
all 77 targets of `ct_check` ended with exit code 0; 76 report 0 contexts, `sqisign_lvl1`
9,491 (the known residual). Strict mode and the marking audit were not run with zig.

Flagged targets (max|t| > 4.5):

| Target | What varies | Samples | `windows-x86_64` | `linux-x86_64` |
|---|---|---|---|---|
| `mlkem_768_decaps` | fresh key pair per sample | 10,000 | 55.0 | 82.0 |
| `mlkem_768_decaps_valid` | fresh key pair per sample | 10,000 | 79.6 | 84.0 |
| `mlkem_768_decaps_public` | only ρ and H(ek) | 10,000 | 90.7 | 68.9 |
| `hpke_mlkem_768_open` | fresh key pair per sample | 1,000 | 32.6 | 28.1 |
| `hybrid_xwing_decaps` | fresh key pair per sample | 1,000 | 31.9 | 18.8 |
| `hybrid_xwing_decaps_valid` | fresh key pair per sample | 1,000 | 26.4 | 25.4 |
| `hybrid_x25519mlkem768_decaps_valid` | fresh key pair per sample | 1,000 | 23.5 | 26.6 |
| `hpke_mlkem1024_p384_open` | fresh key pair per sample | 1,000 | 4.87 | 2.57 (not flagged) |

Their counterparts with public data fixed, same runs:

| Target | Samples | `windows-x86_64` | `linux-x86_64` |
|---|---|---|---|
| `mlkem_768_decaps_secret` | 10,000 | 1.23 | 1.72 |
| `mlkem_768_decaps_reject` | 10,000 | 2.18 | 1.02 |
| `hpke_mlkem_768_open_secret` | 1,000 | 2.35 | 0.99 |
| `hpke_mlkem_768_open_secret_z` | 1,000 | 2.10 | 1.05 |
| `hybrid_xwing_decaps_secret` | 1,000 | 0.88 | 2.97 |
| `hybrid_xwing_decaps_valid_secret` | 1,000 | 1.08 | 1.86 |
| `hybrid_x25519mlkem768_decaps_valid_secret` | 1,000 | 1.58 | 1.36 |
| `hpke_mlkem1024_p384_open_secret` | 1,000 | 1.13 | 1.37 |

The other targets show nothing: 54 on Windows (largest max|t| 3.58, `aead_aes_gcm_reject`)
and 55 on Linux (largest 3.43, `wgcm_decrypt`). `hpke_x25519_open`, the same HPKE code
without ML-KEM, gives 1.41 and 1.88.

Samples per target: 20,000 for the symmetric, AEAD and KDF targets; 10,000 for ML-KEM; 2,000
for ML-DSA, HQC, MAYO, SNOVA and X25519; 1,000 for UOV, P-256, HPKE and the hybrids; 400 for
QR-UOV, FAEST, MQOM, SDitH and P-384; 200 for SLH-DSA and SQIsign. 200 to 2,000 samples
can only show a large effect.

Selected targets again on the Windows binary, pinned, level `thorough`:

| Target | Samples | max\|t\| |
|---|---|---|
| `hpke_mlkem1024_p384_open` | 5,000 | 5.72 |
| `hpke_mlkem1024_p384_open_secret` | 5,000 | 0.29 |
| `hpke_mlkem_768_open_secret` | 5,000 | 0.82 |
| `hybrid_xwing_decaps_secret` | 5,000 | 1.54 |
| `mlkem_768_decaps_secret` | 50,000 | 1.61 |
| `ascon_aead128` | 100,000 | 0.93 |

Reading: the seven targets flagged on both binaries are the public-data effect of 5d. Each
sample of class 1 uses another complete key pair, so the public seed ρ varies with the
secret; the control that varies only public data is flagged as strongly, and every variant
with public data fixed shows nothing. `hpke_mlkem1024_p384_open` is flagged on the Windows
binary only and weakly (4.87, and 5.72 at 5,000 samples); it also uses a fresh key pair per
sample, and its secret-only variant shows nothing. That reading was a small sample.

Controls that vary only public data exist since 2026-12-20 for this suite.
`mlkem_1024_decaps_public` holds s, z and the ciphertext of one ML-KEM-1024 key fixed and
varies only the public seed ρ (and H(ek), which has to follow it).
`hpke_mlkem1024_p384_open_public` runs the same recomposed steps as
`hpke_mlkem1024_p384_open_secret` with every secret identical in both classes (the
ML-KEM-1024 s and z and the P-384 scalar; also t̂, ek_T, enc and the ciphertext) and only ρ
varying; every open is rejected in both classes. Level `extreme` (500,000 measurements for
the ML-KEM-1024 targets, 50,000 for the HPKE targets), one pinned performance core on
Windows, max|t| per run:

| Target | What varies | MinGW GCC 13.2 | zig, Windows (two runs) | zig, Linux |
|---|---|---|---|---|
| `mlkem_1024_decaps` | fresh key pair | 726.1 / 589.8 | 341.1 / 327.7 | 369.8 |
| `mlkem_1024_decaps_secret` | secrets only | 0.60 / 1.79 | 1.61 / 2.11 | 2.14 |
| `mlkem_1024_decaps_public` | only ρ and H(ek) | 364.8 / 623.7 | 485.0 / 359.3 | 500.1 |
| `hpke_mlkem1024_p384_open` | fresh key pair | 27.6 / 12.5 / 8.6 | 41.5 / 38.9 | 19.6 |
| `hpke_mlkem1024_p384_open_secret` | secrets only | 1.57 / 1.65 / 1.29 | 1.82 / 1.81 | 1.27 |
| `hpke_mlkem1024_p384_open_public` | only ρ | 26.1 / 7.0 / 7.0 | 20.3 / 32.4 | 12.9 |

The public seed alone reproduces the difference on every binary, and no secret-only variant
reaches 2.2. On MinGW the second run was disturbed by Windows background services (80 % total
load at its end), which is why there is a third for the HPKE targets; during the zig runs no
build or test was running (OneDrive and the search indexer were). The zig `ct_dudect` was
rebuilt from the changed harness file against the libraries of commit `cc7e61f`. Not covered:
the expansion of the 32-byte private seed, which cannot be run with ρ fixed, and the other
public values that vary with a fresh key pair (t̂, ek_T, enc).

The first run on the release compiler, on the tree of 2026-12-19, 15:38 CET (56 targets, the
harness without the secret-only variants, a machine running other jobs), gave the same
picture: six targets flagged in three runs (Windows pinned, Windows not pinned, Linux), the
two ML-KEM targets with max|t| 65 to 87 and the four HPKE and hybrid targets with 4.9 to 30,
and at most 3.2 for the other 50.

Secret-only variants were added to `tests/ct/dudect.c` after that first run and measured on 2026-12-19 with
MinGW GCC 13.2, pinned to one performance core, level `extreme` (50,000 measurements for the
HPKE and hybrid targets, 500,000 for ML-KEM), each twice; the machine ran Windows background
services (17 to 24 % total load) and no build or test. max|t|, run 1 / run 2:

| Target | What varies | max\|t\| |
|---|---|---|
| `mlkem_768_decaps` (reference) | fresh key pair per sample | 466.6 / 490.5 |
| `mlkem_768_decaps_secret` | secrets only | 1.11 / 1.54 |
| `mlkem_768_decaps_public` (new control) | only ρ and H(ek); s, z and the ciphertext identical | 414.6 / 426.2 |
| `hpke_mlkem_768_open` | fresh key pair per sample | 54.1 / 66.2 |
| `hpke_mlkem_768_open_secret` | secrets only | 2.63 / 1.77 |
| `hpke_mlkem_768_open_secret_z` | z only, through `nc_hpke_open` | 1.16 / 1.25 |
| `hybrid_xwing_decaps` | fresh key pair per sample | 83.7 / 82.0 |
| `hybrid_xwing_decaps_secret` | secrets only | 1.19 / 1.98 |
| `hybrid_xwing_decaps_valid` | fresh key pair per sample | 107.5 / 132.1 |
| `hybrid_xwing_decaps_valid_secret` | secrets only | 1.29 / 1.52 |
| `hybrid_x25519mlkem768_decaps_valid` | fresh key pair per sample | 55.6 / 117.5 |
| `hybrid_x25519mlkem768_decaps_valid_secret` | secrets only | 2.24 / 3.04 |
| `hpke_mlkem1024_p384_open` (new) | fresh key pair per sample | 19.0 / 30.7 |
| `hpke_mlkem1024_p384_open_secret` (new) | secrets only | 2.04 / 1.07 |

So a difference of public data alone reproduces the flag, and with public data fixed no
secret-only variant reaches 4.5.

What the variants hold fixed and vary: `hybrid_x25519mlkem768_decaps_valid_secret` calls the
library function; fixed are ek (t̂, ρ), H(ek) and the server share, varied are s, z and the
X25519 key. `hpke_mlkem_768_open_secret_z` calls `nc_hpke_open`; fixed are d (so ρ, s, ek),
enc and the ciphertext, varied is z. The X-Wing variants and `hpke_*_open_secret` do not call
the library function: these private keys are seeds from which ρ and the secrets come
together, so they time the steps behind the expansion of the seed, composed of the same
public library functions (`setup()` checks the result against the library function for the
genuine key), with s, z and the X25519 or P-384 scalar varied. **Not measured with fixed
public data, because it cannot be:** the expansion of the seed (SHAKE256, ML-KEM
KeyGen_internal, the base-point multiplication). For that part the evidence is Valgrind.
The measurements of this table were made with MinGW GCC; the same targets on the zig-built
binaries, at the level `normal`, are in the tables at the top of this section.

With six flagged targets `ct_dudect all` exits with a non-zero code.

The Valgrind check of section 1 was repeated with the same compiler on the same tree
(`linux-x86_64`, normal mode, `-O2 -g`): all 77 targets of `ct_check` finished with exit code
0; 76 targets have 0 contexts, and `sqisign_lvl1` has 9,491 (the known residual; 9,550 with
clang 22.1 of the distribution). The instrumented build is not the shipped object code.

Not done with this compiler: strict mode and `ct_audit`; dudect on a quiet machine; a run of
all targets at the level `thorough`. **There is no timing measurement of any kind on arm64**
(Linux, Windows, macOS) and none on macOS x86_64.

**The next paragraph and its table describe faest-ref 3.0.0 and are superseded (section 8):
since 2026-12-20 the library has ARMv8 AES and NEON code and selected it on all three arm64
runners.** FAEST on arm64, as far as it is known without such a machine: the upstream code has AES-NI and
AVX2 code for x86 and no accelerated AES for ARM, so linux-arm64 and macos-arm64 run its
bit-level generic AES (windows-arm64 uses the AES of the operating system). The same generic
code, measured on x86_64, per signature and per verification:

| FAEST set | with AES-NI (sign / verify) | generic code, which is what arm64 runs (sign / verify) |
|---|---|---|
| 128f | 0.043 / 0.016 s | 0.75 / 0.71 s |
| 128s | 0.091 / 0.045 s | 7.7 / 7.8 s |
| 192f | 0.097 / 0.070 s | 3.0 / 3.1 s |
| 192s | 0.21 / 0.10 s | 25.9 / 25.5 s |
| 256f | 0.12 / 0.076 s | 4.5 / 4.2 s |
| 256s | 0.27 / 0.19 s | 47.1 / 45.9 s |

These are running times, not a leakage measurement: the generic path has no dudect and no
Valgrind run on ARM. Under qemu-aarch64 four of the twelve parameter sets of the FAEST test
passed in 50 minutes before the run was stopped.

### 5b. The Ascon flag was an artefact of the measurement loop

With the old loop, `ascon_aead128` (Ascon-AEAD128 encryption, the shortest target) was flagged
on the zig-built Windows binary and on no other binary. It was not a property of the library.
100,000 samples, pinned to a performance core, the original zig Windows binary and
byte-patched copies of it:

| Binary | Classes differ in data? | Jump on the class bit? | max\|t\| in 4 interleaved runs |
|---|---|---|---|
| original | yes | yes | 11.9, 15.4, 8.5, 9.7 |
| slot 0 for both classes | no (identical key and plaintext) | yes | 8.5, 4.5, 10.3, 6.5 |
| mask instead of the jump | yes | no | 1.0, 1.5, 1.1, 0.8 |
| both changes | no | no | 0.7, 1.6, 1.1, 1.2 |

The flag appears with identical inputs in both classes and disappears when the jump is
removed, with the data unchanged. Before and after the change of `tests/ct/dudect.c` (8
interleaved runs each, 100,000 samples, pinned):

| Binary | max\|t\| range | 1,000,000 samples |
|---|---|---|
| zig Windows, old loop | 8.6 to 16.6 | 23.5 |
| zig Windows, fixed loop | 0.96 to 2.24 | 0.95 |
| MinGW GCC 13.2, old loop | 1.49 to 3.74 | not run |
| MinGW GCC 13.2, fixed loop | 0.71 to 2.45 | not run |

MinGW GCC compiles the old line to the same jump; the effect did not appear there, and it did
not appear on the efficiency cores of the same processor. In the disassembly of
`nc_ascon_aead128_encrypt` (zig, Windows) the permutations are straight-line code, every
conditional jump compares lengths or loop counters, and there is no division, no `rep`
instruction and no call to `memcpy`. The mechanism is probably the branch-predictor history
that the timed call starts with; it was **not isolated further**.

### 5c. The native Windows binary after the audit (MinGW GCC 13.2, old loop)

**Measured after the audit (2026-12-19), changed targets only.** The harness had 27 targets then (19
before); the new ones are wGCM decryption, Ascon `_ex` encryption and decryption, HQC-1 key
generation (the randomness is the secret: the RNG hook replays a fixed or a random seed), QR-UOV
1q7L10 signing and the three new ML-DSA-65 signing entry points. Binary: `tests/ct/dudect.c`
compiled with MinGW GCC 13.2 `-O3` and linked against the static libraries of the release build of
the audited source. Sample level `normal`, which is **smaller** than the first measurement
(20,000 instead of 100,000 for the symmetric targets), on a machine that was running other jobs:

| Target | Samples | max\|t\| | Result |
|---|---|---|---|
| wGCM encrypt / **decrypt** | 20,000 | 1.07 / 1.47 | no evidence |
| Ascon-AEAD128 encrypt | 20,000 | 1.27 | no evidence |
| **Ascon-AEAD128 `_ex` encrypt / decrypt** (32-byte key, 8-byte tag) | 20,000 | 0.51 / 0.57 | no evidence |
| Rijndael-256 | 20,000 | 1.67 | no evidence |
| HQC-1 decaps | 2,000 | 2.66 | no evidence |
| **HQC-1 keygen** | 2,000 | 0.59 | no evidence |
| ML-DSA-65 sign | 2,000 | 1.03 | no evidence |
| **ML-DSA-65 hash_sign_digest / sign_extmu / sign_ctx_deterministic** | 2,000 | 1.53 / 1.29 / 1.26 | no evidence |
| QR-UOV 1q127L3 sign | 400 | 0.80 | no evidence |
| **QR-UOV 1q7L10 sign** | 400 | 0.92 | no evidence |

Bold = new target. 400 to 2,000 samples can only show a large effect; these rows say "nothing
gross", not more. **Owed:** the other 13 targets (ML-KEM ×4, SLH-DSA, MAYO, SNOVA, UOV, FAEST,
MQOM, SDitH, SQIsign, HCTR2) were not run again after the audit, and no target was run at the
`thorough` level on a quiet machine.

### 5d. Carried over from before the audit (MinGW GCC 13.2, old loop)

**All numbers in the following table are carried over from 2026-12-18, before the audit.** They
describe the old code. For the targets whose code the audit changed (HQC, QR-UOV, wGCM, Ascon,
ML-DSA entry points, and to a smaller degree every scheme that got wipes or heap workspaces) they
are history, not evidence for the current binary.

| Target | Samples | max\|t\| | Result |
|---|---|---|---|
| Rijndael-256, wGCM, Ascon-AEAD128 | 100,000 | 2.3 – 3.5 | no evidence |
| ML-DSA-65 sign | 10,000 | 0.74 | no evidence |
| SLH-DSA-SHA2-128f sign | 500 | 0.69 | no evidence |
| HQC-1 decaps | 10,000 | 1.03 | no evidence |
| MAYO-1, SNOVA, QR-UOV, FAEST, MQOM, SDitH sign | 2,000 – 10,000 | 0.40 – 2.0 | no evidence |
| SQIsign sign | 250 | 1.22 | no evidence at this tiny sample size - Valgrind shows real leakage (see residuals) |
| HCTR2-AES256 | 100,000 | 1.76 (first run 7.75) | no evidence |
| UOV-Ip sign | 5,000 | 3.40 (first run 7.45) | no evidence |
| **ML-KEM-768 decaps, only the secret s varies** | 500,000 | **1.78** | no evidence |
| **ML-KEM-768 decaps, success vs. implicit rejection** | 500,000 | **1.56** | no evidence |
| ML-KEM-768 decaps, whole key varies (incl. public ρ) | 50,000 | 115 | depends on PUBLIC data (see below) |
| ML-KEM-768 decaps, valid ciphertexts, whole key varies (`mlkem_768_decaps_valid`) | 500,000 | 136 | same PUBLIC-data effect (see below) |

Two lessons about the test itself (carried over):
- **Cache artefact (fixed):** the first version let class 0 reuse one cache-hot key while class 1
  cycled through 16 keys; HCTR2 (7.75) and UOV (7.45; 16 × 278 KB keys) looked "suspicious". Now every
  measurement first copies the selected secret into one fixed working buffer outside the timed
  region; both alarms disappeared.
- **Public vs. secret key parts:** "fixed vs. random key" also varies the public part of a key. ML-KEM
  decapsulation re-expands the matrix A from the *public* seed ρ by rejection sampling, so its time
  depends on ρ (|t| = 115). Isolating the secret (same ek/ρ/H(ek)/z/ciphertext, only s random) and the
  path (one key, valid vs. manipulated ciphertext) gives no evidence of a leak at 500,000 samples.
  No division instruction exists in the ML-KEM machine code (objdump), ruling out the KyberSlash class.
  Public-data timing can cause false alarms in this test design, but cannot hide a secret leak.
  The same holds for `mlkem_768_decaps_valid`: each of its keys is a complete fresh key pair with its
  own ciphertext, so ρ, ek and the ciphertext vary together with s. The attribution to ρ is **by
  elimination, not isolated directly**: no target varies ρ alone. What is measured directly is that
  the secret alone (`_secret`) and the success/rejection path alone (`_reject`) show nothing.

Because of these two public-data targets `ct_dudect all` exits with a non-zero code; that is expected.
(In the runs of 5a four more targets were flagged; what is known about them is said there.)
The same kind of public-data effect is possible for the signature targets of schemes that re-expand
public matrices by rejection sampling while signing (QR-UOV, see section 3); at 400 samples it did
not show.

## 6. The libraries added after the audit (Valgrind, normal mode only; 2026-12-19)

Eight libraries were added after the audit. `ct_check` got 22 targets for them; the table lists
the 21 that still exist (the 22nd, `ecdh_p521`, showed 0 with both compilers as well and was
removed later together with P-521). They were run on
2026-12-19 under Valgrind 3.20 on Linux, the library built with `-O2 -g` and `NC_CT_TESTING`, in
normal mode, with two compilers:

| Library | Targets | What a target runs (secret: keys, RNG output, shared secrets, plaintexts) | GCC 12.5 | clang 22.1 |
|---|---|---|---|---|
| `nc_hash` | `hash` | every function, one-shot and incremental, on input marked secret | 0 | 0 |
| `nc_kdf` | `kdf_hmac`, `kdf_hkdf` | HMAC with secret keys of seven lengths including the hashed-key path, secret message, right and wrong tags; HKDF with secret IKM, PRK and salt | 0 | 0 |
| `nc_aead` | `aead_aes_gcm`, `aead_chacha20_poly1305`, `aead_aes_kw` | the portable backend, forced: bitsliced AES and portable GHASH | 0 | 0 |
| `nc_aead` | `aead_aes_gcm_hw`, `aead_aes_kw_hw` | the same steps on the hardware backend (AES-NI, PCLMULQDQ) | 0 | 0 |
| `nc_x25519` | `x25519` | keypair, public_from_private, shared_secret (accepted, and rejected for a low-order peer key), shared_secret_raw, scalarmult, check_nonzero | 0 | 0 |
| `nc_ecdh` | `ecdh_p256`, `ecdh_p384` | key generation with a rejected and an accepted candidate, public key from private key, shared secret on both sides, invalid peer key, secret scalar 0 | 0 | 0 |
| `nc_hybrid` | `hybrid_xwing`, `hybrid_x25519mlkem768`, `hybrid_secp256r1mlkem768`, `hybrid_secp384r1mlkem1024` | key generation, encapsulation, decapsulation (valid, modified ML-KEM part, rejected ECDH part), derandomised functions with secret coins, rejected encapsulation key | 0 | 0 |
| `nc_hpke` | `hpke_x25519`, `hpke_p256`, `hpke_mlkem_768`, `hpke_xwing` | key generation, sender setup and seal, receiver setup and open (accepted and rejected), export, PSK mode, AuthPSK for the DHKEMs, both kinds of KDF | 0 | 0 |
| `nc_keys` | `keys` | PKCS#8, PEM and raw container, encode and decode, for ML-KEM and ML-DSA in all three forms, SLH-DSA and X25519; key octets secret | 0 | 0 |
| `nc_keys` | `keys_env` | wrap, unwrap, re-wrap and rejected containers for KWP and for the HPKE suites X-Wing, ML-KEM-1024, P-384 and X25519 in Base and PSK mode; the key hierarchy for the three hashes | 0 | 0 |

"0" = 0 contexts reported by memcheck for every target of the row. That is the state after the two
fixes below.

**What this run found, and what was done about it:**
- *HPKE with DHKEM(X25519)* — a branch on the verdict of the all-zero check of the X25519 result
  (RFC 9180 section 7.1.4). `nc_x25519` computes that verdict from the secret product and returns
  it without a branch; `nc_hpke` branched on the return code. The verdict depends only on the
  peer's public value being a low-order point (argument in the comment at the site and in
  `docs/CT_DECLASSIFICATIONS.md`), so the return code is now marked public in `src/hpke/nc_hpke.c`
  (`grp_dh`, now line 450) at the place where it is first branched on. Negative control: without the
  marking memcheck reports `dhkem_encap`. Because of this finding the wrapped-key target `keys_env`
  had left out the suite with X25519 during development; it is included now.
- *AES-GCM with an IV that is not 96 bits long* — with such an IV the first counter block J0 is
  derived from the hash key H and is therefore secret. GCC 12 at `-O2` expressed the exit of the
  loop that writes the counter blocks as a comparison on the counter itself. The outcome depends
  only on the public number of blocks, but it is a jump on secret-derived operands. The loop in
  `aead_gcm_ctr32` was restructured: all four counter blocks of a pass are always written and the
  counter is advanced afterwards. No marking was added.

Both are examples of what the earlier sections also show: the same source can be constant-time
with one compiler and not with another, and a verdict that is public by argument is still a
secret-dependent branch for the checker until it is marked with that argument.

**Not done for these libraries:**
- Strict mode (markings ignored) and the marking audit (`ct_audit`) on the 22 targets. Sections 2
  and 3 say nothing about the 16 marking sites of the new libraries.
- dudect as part of this measurement. `tests/ct/dudect.c` has targets for HMAC, HKDF,
  AES-GCM, key wrap, ChaCha20-Poly1305, X25519, ECDH, the hybrids and HPKE; they were run later
  the same day at the level `normal` on the binaries of the release compiler, on a machine that
  was not quiet (section 5a: four of them were flagged), and not with GCC or at a higher level. Two short runs made during development are recorded in
  `src/ecdh/README.md` (six ECDH targets, 1,000 to 5,000 measurements, max |t| between 0.87 and
  1.75) and `src/hybrid/README.md` (three targets, 1,000 measurements, max |t| < 3); both were
  made on a loaded machine and are indications only.
- Any compiler other than GCC 12.5 and clang 22.1, and any optimisation level other than `-O2`.
- The independent review (section 4) of the 16 new marking sites.
- The ARM hardware backend of `nc_aead`, and any timing measurement on an ARM processor.
- The Rust and Python ports, and the two TLS integrations.

Limits that apply as in section 1: memcheck does not see instructions with variable latency. The
portable GHASH, Poly1305, X25519 and ECDH multiply secret values and rely on a constant-time
multiplier (`src/aead/README.md`, `src/x25519/README.md`, `src/ecdh/README.md`). And memcheck only
covers the code paths the harness executes: in that run four of the then ten HPKE KEMs (a fifth
target, `hpke_mlkem1024_p384`, was added later; the library now has nine KEMs), and no target of
their own for the import checks of `nc_keys`.

**After the removal of Ed25519 and P-521 (2026-12-19).** The removal deleted the target
`ecdh_p521`, the Ed25519 targets and the Ed25519 part of `keys`, and it changed code that other
targets run: the KEM table and the buffer sizes of `src/hpke/nc_hpke.c` (now those of P-384) and the
algorithm table of `nc_keys`. The code of P-256, P-384 and X25519 is unchanged. Seven targets were run
again on the tree after the removal (WSL, Photon OS 5, Valgrind 3.20, GCC 12.5, whole library built with `-O2 -g` and
`NC_CT_TESTING`, normal mode): `keys`, `keys_env`, `ecdh_p256`, `ecdh_p384`, `hpke_p256`,
`hpke_mlkem1024_p384` and `x25519`. Result: `ERROR SUMMARY: 0 errors from 0 contexts` and exit code 0 for each of the seven. `ct_check list` prints 77 targets, none for
Ed25519 or P-521. Not run again: the other targets, clang, the strict mode, `ct_audit` and
dudect. With the Ed25519 target the harness lost its negative control (a variable-time
verification given a signature marked secret, which memcheck reported, as it had to).

## 7. ML-DSA range check of 2026-12-20 (Valgrind, normal and strict mode)

On 2026-12-20 every ML-DSA signing function got a range check of s1 and s2 in the secret key
(`nc_mldsa_sk_range_ok` in `src/mldsa/nc_mldsa.c`; why: `src/mldsa/README.md`). It reads the
whole packed s1 and s2, which are secret, and adds one marking, `nc_mldsa.c:98`, the 1-bit
verdict (`docs/CT_DECLASSIFICATIONS.md`). The `mldsa<nn>_ext` targets of `ct_check` were
extended by `sign_ctx` and `sign_internal` (with a secret `rnd`), so that together with
`mldsa<nn>` (`sign`) the six targets call all eight signing functions.

Run on that tree: WSL, GCC 12.5.0, Valgrind 3.20.0, `-O2 -g`, `tools/ct/ct_build.sh` and
`ct_run.sh`, whole secret key and all RNG output secret.

| Mode | `mldsa44` / `65` / `87` | `mldsa44_ext` / `65_ext` / `87_ext` |
|---|---|---|
| normal | 0 errors from 0 contexts, each | 0 errors from 0 contexts, each |
| strict (markings ignored), contexts | 48 / 56 / 72 | 107 / 116 / 118 |

Strict mode, reports whose innermost frame is in the wrapper `nc_mldsa.c`: one conditional
jump per signing call and nothing else. That is 1 in each `mldsa<nn>` target (`sign_ctx`,
reached from `sign`) and 7 in each `_ext` target (`sign_ctx_deterministic`, `hash_sign_any`
twice, `sign_extmu_any` twice, `sign_ctx`, `sign_internal`). It is the branch on the verdict,
the value that the marking makes public. There is no report of a secret-dependent memory
address in the wrapper, and no other branch: the loop over the packed coefficients is free of
both. The other strict-mode reports are at the upstream sites that section 2 lists; the
context counts of the `mldsa<nn>` targets are one higher than in section 2 (47 / 55 / 71
there), those of the `_ext` targets are higher by the new marking and the two added steps.

Not done for this marking: `ct_audit`, dudect, a second compiler, the independent review.
The Rust and Python ports have the same check; neither is measured (the Python port is not
constant time at all).

## 8. FAEST after the update to faest-ref 3.1.0 (2026-12-20)

The FAEST sources were replaced on 2026-12-20 (`src/faest/README.md`): upstream's 3.1.0 has
new field arithmetic (SSE2, AVX2 with PCLMULQDQ, NEON, a portable one), new AES code (ARMv8
AES, AES-NI for the EM-192/256 one-way function), an error path, and a different structure.
**Every FAEST number in sections 1 to 6 was measured on the faest-ref 3.0.0 code and does not
describe the code that is in the library now.** That concerns:

- section 1: the targets `faest_128s`, `faest_128f`, `faest_em_128s`, `faest_128f_ext` (clean
  with GCC 12.5 and clang 22.1) and the finding about `validate_keypair`;
- section 2: the strict-mode rows "FAEST-128f / 128s / EM-128s, 20 each" and "`_ext`, 24";
- section 3: the audit values of `faest_128f.c:84` / `:98` (the two values exist unchanged, at
  `:134` / `:151`; the audit was not run again);
- section 5a: the four FAEST targets among the 77 that were run on a zig-built library, the
  dudect result of `faest_128f_sign` on the zig-built binaries, and the table "FAEST on arm64",
  which describes a library without any ARM code;
- sections 5c and 5d: the dudect rows that name FAEST.

What was measured on the new code is below. Everything was run on one machine (Core
i9-13905H, WSL2, Valgrind 3.20.0) on 2026-12-20, with the tree of the branch `faest-update`.

### 8a. Which code a target runs

The library selects its implementation at run time, so "the target is clean" is a statement
about the implementation that was selected in that process. Each FAEST target now prints it,
and three suffixes force one (`tests/ct/ct_check.c`, which lists 96 targets now, 23 of them
FAEST; it listed 77 with 4 FAEST targets):

| Targets | Implementation in the log | What it is |
|---|---|---|
| plain names (`faest_128s`, `faest_128f`, `faest_em_128s`, `faest_em_128f`, `faest_192f`, `faest_256f`, `faest_em_192f`, `faest_em_256f`, `faest_128f_ext`) and `_avx2` (`faest_128f_avx2`, `faest_192f_avx2`, `faest_256f_avx2`, `faest_em_256f_avx2`) | `fields=avx2 aes=aesni+avx2 simd=avx2` | the library's own selection under Valgrind on this machine, and the selection of the three x86_64 release runners: AES-NI with AVX2, AVX2 helpers, AVX2 + PCLMULQDQ field arithmetic |
| `_sse2` (`faest_128f_sse2`, `faest_192f_sse2`, `faest_256f_sse2`, `faest_em_256f_sse2`) | `fields=sse2 aes=aesni simd=sse2` | what an x86-64 processor with AES-NI and without AVX2 runs |
| `_portable` (`faest_128f_portable`, `faest_128f_ext_portable`, `faest_em_128f_portable`, `faest_192f_portable`, `faest_256f_portable`, `faest_em_256f_portable`) | `fields=u64 aes=c simd=c` | no instruction set extension at all: upstream's C AES, C helpers, 64-bit-word field arithmetic; also the code of a build with `-DNC_FAEST_HWACCEL=OFF` |

Valgrind 3.20 presents a processor **without VAES**: natively the same machine has it. This is
why upstream's VAES code is not compiled by default (`NC_FAEST_VAES`, `src/faest/README.md`):
it cannot be reached under Valgrind, so it could not get a target.

### 8b. Valgrind, normal mode

| Compiler | Targets | Result |
|---|---|---|
| GCC 12.5.0, `-O2 -g` (`tools/ct/ct_build.sh`, `ct_run.sh`) | the 23 FAEST targets of 8a | **23 of 23: 0 errors from 0 contexts**, each with `ct_check` exit code 0 |
| zig 0.17.1 (clang 22.1.8), `-O2 -g` (`tools/release/build.sh ct linux-x86_64`) | the same 23 | **21 clean** (0 errors from 0 contexts, exit code 0). **`faest_192f` and `faest_192f_avx2` did not run to their end:** Valgrind 3.20 stops at an instruction it does not know, `vmovq %xmm11, %xmm0` in VEX encoding (bytes `C5 79 D6 D8`), which clang emits in `bf576_mul_192_inplace` (`fields_avx2.c:466`), reached from the level-3 leaf hash. A limit of the tool, not a finding; but the AVX2 field arithmetic of the FAEST-192 sets, as the release compiler builds it, therefore has **no Valgrind result**. On the same build `faest_192f_sse2` and `faest_192f_portable` are clean, and so is `faest_em_192f` with the AVX2 implementation; with GCC `faest_192f` is clean with all three implementations |

The log of a target that Valgrind stops in this way still ends with "ERROR SUMMARY: 0 errors from 0
contexts"; only the exit code (132) shows that the program was killed. Until 2026-12-20
`tools/ct/ct_run.sh` and `tools/ct/summarize.py` looked at the summary line alone and would have
counted such a target as clean. They now report every target whose `ct_check` exit code is not 0 as
not valid, and `ct_run.sh` exits with code 4. **Whether one of the earlier runs in this document
contains such a false "clean" was not checked**: the logs of those runs were not examined for
this, and this document does not record their exit codes.

New against sections 1 and 6: 19 targets, among them the first Valgrind runs of FAEST at
levels 3 and 5 and of the EM sets at levels 3 and 5 (`192f`, `256f`, `em_192f`, `em_256f`: the
AES-192/256 key schedules and the Rijndael-192/256 one-way functions), `em_128f`, and the
portable code as a target of its own (before, the C AES was what every non-Windows run
used; now it is a fallback that needs a forced selection to be seen).

### 8c. Valgrind, strict mode (all markings ignored)

GCC 12.5.0, 20 of the 23 targets (the three forced variants of `faest_192f` were not run in
strict mode):

| Target | Contexts |
|---|---|
| `faest_128s`, `faest_128f`, `faest_em_128s`, `faest_em_128f`, `faest_192f`, `faest_256f`, `faest_em_192f`, and every `_portable` / `_sse2` / `_avx2` variant of `128f`, `em_128f`, `256f` | 25 each |
| `faest_em_256f` and its `_portable` / `_sse2` / `_avx2` variants | 24 each |
| `faest_128f_ext`, `faest_128f_ext_portable` | 30 each |

(3.0.0: 20 and 24.) The reporting frames, the same list for every implementation of a set:

| Where | Which marked value it depends on |
|---|---|
| `faest_<ps>.c:89`, key generation loop | restart flag of key generation |
| `faest_<ps>.c:65`, `internal_unpack_private_key()` | key-rule verdict of signing (new in 3.1.0) |
| `faest_impl.c:487`, grinding loop | `chall_3` |
| `bavc.c:415`, `:418`, `:420`, `:441` (`bavc_open`), `bavc.c:129` (`pos_in_tree`), `memmove` called from `faest_mempcpy` | positions derived from `chall_3` |
| `faest_<ps>.c:135`, `:152` (`_ext` targets only) | the two verdicts of `validate_keypair` |

No report is in the AES code (C, AES-NI, AES-NI with AVX2), in the field arithmetic of any
backend, in the PRG, the VOLE or the hash code: with every marking ignored, the three
implementations of a parameter set have the same number of contexts at the same places.
`faest_em_256f` has one context fewer than the other sets with the same list of reporting
source lines; a context is a distinct call stack, and which stack is missing was not analysed.

### 8d. dudect

The one FAEST target of the harness, `faest_128f_sign`, on the native Windows binary (MinGW
GCC 13.2, `Release`, the library's own selection `fields=avx2 aes=aesni+avx2 simd=avx2`),
process pinned to one core of the Core i9-13905H, while a compiler job was running on other
cores:

| Level | Measurements | max \|t\| | Verdict of the harness |
|---|---|---|---|
| `normal` | 400 | 1.48 | no evidence of leak |
| `thorough` | 2,000 | 1.81 | no evidence of leak |
| `extreme` | 20,000 | 0.50 | no evidence of leak |

One run per level. The median time per signature in these runs was 7.0 to 13.1 million
cycles; the spread shows how loaded the machine was. The forced implementations (`_sse2`,
`_portable`) have no dudect target, and there is no measurement on ARM (the harness reads
the x86 time-stamp counter).

### 8e. Not measured for the new FAEST code

- **ARM.** The ARMv8 AES code and the NEON helpers and field arithmetic have no Valgrind run
  and no timing measurement. They were executed on three arm64 runners (Linux, macOS,
  Windows; known answers only, release dry run 50639132881).
- **VAES** (opt-in) and upstream's AVX-512 and GFNI code (not compiled): nothing.
- **Windows CNG** as the AES fallback: Valgrind runs on Linux only. Known answers only.
- **Parameter sets:** `192s`, `256s`, `em_192s`, `em_256s` under Valgrind (same code as the
  `f` sets, other parameters and tables).
- **Compilers:** clang 22.1 of the distribution, GCC 13, GCC 15, MinGW GCC under Valgrind:
  not run for the new code. With zig: strict mode, and the two targets named in 8b.
- **`ct_audit`** (audit mode: values of the markings over many keys): not run again. The
  one marked value that is new (key-rule verdict of signing) has not been through it.
- **Independent review:** the new and the moved markings are not reviewed by a second
  reader (`docs/CT_DECLASSIFICATIONS.md`).
- **dudect** on the zig-built binaries, at the level `thorough`, or on a quiet machine.

## 9. The native ML-KEM build (mlkem-native's x86_64 AVX2 assembly; 2026-12-20)

`nc_mlkem` contains two builds of mlkem-native since 2026-12-20 (`src/mlkem/README.md`,
"Native backends"): the portable C build that sections 1 to 6 measured, and a native build with
upstream's assembly, which every public function selects at run time where the processor has
AVX2, SSE4.1, BMI2 and POPCNT (x86_64) or Advanced SIMD (AArch64). On such a processor the
native build is what runs by default, also inside `nc_hybrid`, `nc_hpke` and `nc_keys`.

`ct_check` therefore has three more targets (80 in all when the runs below were made, 99 with
the FAEST targets of section 8a): `mlkem512_native`, `mlkem768_native`
and `mlkem1024_native` run the steps of `mlkem512` / `768` / `1024` (key generation,
encapsulation, decapsulation of the valid and of a modified ciphertext) on the native build and
fail with exit code 2 where it cannot run. The three old targets now remove the native build's
CPU features with the test mask first, so they still measure the portable build. Every other
target that contains ML-KEM runs whatever the library selects; `NC_CPU_DISABLE=avx2` selects
the portable build for them.

Everything below ran on x86_64 only: WSL, Photon OS 5, Valgrind 3.20.0, Core i9-13905H, tree of
commit `765f302` (the first version of the pull request that added the native build, before it
was rebased onto `main`; `src/mlkem`, `src/common` and `tests/ct` are unchanged since, apart
from documentation and the build rule of a test).
The AArch64 kernels have **no timing evidence of their own** in this repository (see the end of
this section).

**Can Valgrind run the native build?** The kernels use AVX2, BMI1/BMI2 (`pext`), POPCNT and
SSE4.1 instructions; Valgrind 3.20 implements all of them on amd64. Checked by running, not
only by reading the release notes: `test_mlkem` (every ACVP vector, the round trips and the
differential test, on the native build and then on the portable one) under memcheck without
markings: native build selected under Valgrind (its synthetic CPUID reports AVX2, BMI2 and
POPCNT), all tests passed, `ERROR SUMMARY: 0 errors`, no "unhandled instruction" in any log of
this section.

**Normal mode** (`tools/ct/ct_build.sh`, `-O2 -g`; contexts, every target with exit code 0):

| Targets | GCC 12.5 | clang 22.1 |
|---|---|---|
| `mlkem512_native`, `mlkem768_native`, `mlkem1024_native` | 0, 0, 0 | 0, 0, 0 |
| `mlkem512`, `mlkem768`, `mlkem1024` (portable, forced) | 0, 0, 0 | 0, 0, 0 |
| `hybrid_xwing`, `hybrid_x25519mlkem768`, `hybrid_secp256r1mlkem768`, `hybrid_secp384r1mlkem1024`, `hpke_mlkem_768`, `hpke_xwing`, `hpke_mlkem1024_p384`, `keys`, `keys_env` on the native build (automatic selection) | 0 on each | 0 on each |
| the same nine with `NC_CPU_DISABLE=avx2` (portable build) | 0 on each | 0 on each |

**Strict mode** (all `NC_CT_DECLASSIFY` ignored; GCC 12.5):

| Target | Contexts | Where |
|---|---|---|
| `mlkem512_native` / `768_native` / `1024_native` | 30 / 68 / 42 | all in key generation, in `gen_matrix` (the matrix A): the AVX2 rejection sampler `mlkem_rej_uniform_avx2_asm.S` (lines 91, 104, 106, 110, 113, 122; branches and table lookups), its C caller `sampling.c:131/132/187/237` and the C fallback `mlk_rej_uniform_c` for the last coefficients (`sampling.c:54/71/73/75`) |
| `mlkem512` / `768` / `1024` (portable) | 12 / 27 / 12 | all in `gen_matrix`, `mlk_rej_uniform_c` (the numbers of section 2, unchanged) |

Every strict-mode context of both builds has `indcpa_keypair_derand` and `gen_matrix` in its
call stack (checked per context in the logs): it is the rejection sampling of the public
matrix A from ρ, which upstream declassifies in `indcpa.c` (the marking listed in
`docs/CT_DECLASSIFICATIONS.md`), and which disappears with it. The native build has more
contexts because its sampler is assembly with branches and table lookups of its own; upstream's
`SOUNDNESS.md` (A2) states that the rejection-sampling kernels are "safely variable-time as they
operate on public data only" and are proved correct and safe, not constant-time. Encapsulation
and both decapsulations: 0 contexts in strict mode on both builds. The marking audit
(`ct_audit`) was not run for the native build.

**dudect** (`tests/ct/dudect.c`, which now prints the CPU features in use; built with clang 22.1,
`-O3` (Release), in WSL; one process pinned to one logical CPU with `taskset -c 2`; level
`normal`; each target once on the native build and directly after it with `NC_CPU_DISABLE=avx2`
on the portable build of the same binary). max|t|, and the median time of one operation in
cycles:

| Target | What varies | n | native: max\|t\| (median) | portable: max\|t\| (median) |
|---|---|---|---|---|
| `mlkem_768_decaps` | fresh key pair per sample | 10,000 | 11.97 (53,750) | 70.08 (139,676) |
| `mlkem_768_decaps_valid` | fresh key pair per sample | 10,000 | 12.46 (54,874) | 52.68 (140,112) |
| `mlkem_768_decaps_public` | only ρ and H(ek) | 10,000 | 5.40 (51,154) | 52.74 (151,472) |
| `mlkem_768_decaps_secret` | secrets only | 10,000 | 1.10 (59,712) | 1.93 (145,110) |
| `mlkem_768_decaps_reject` | valid vs. rejected ciphertext | 10,000 | 0.37 (50,470) | 1.51 (132,508) |
| `mlkem_1024_decaps` | fresh key pair | 10,000 | 16.36 (67,128) | 38.19 (215,212) |
| `mlkem_1024_decaps_public` | only ρ and H(ek) | 10,000 | 13.10 (70,056) | 65.38 (212,168) |
| `mlkem_1024_decaps_secret` | secrets only | 10,000 | 0.58 (78,646) | 1.33 (188,058) |
| `hpke_mlkem_768_open` | fresh key pair | 1,000 | 43.48 (119,260) | 5.72 (275,990) |
| `hpke_mlkem_768_open_secret` | secrets only | 1,000 | 1.38 (81,910) | 1.36 (160,398) |
| `hpke_mlkem_768_open_secret_z` | z only | 1,000 | 0.92 (127,690) | 1.63 (277,674) |
| `hybrid_xwing_decaps` | fresh key pair | 1,000 | 1.86 (381,686) | 16.57 (499,214) |
| `hybrid_xwing_decaps_valid` | fresh key pair | 1,000 | 2.08 (336,784) | 21.43 (468,850) |
| `hybrid_xwing_decaps_secret` | secrets only | 1,000 | 1.32 (189,682) | 0.78 (272,704) |
| `hybrid_xwing_decaps_valid_secret` | secrets only | 1,000 | 0.90 (196,402) | 1.00 (283,398) |
| `hybrid_x25519mlkem768_decaps_valid` | fresh key pair | 1,000 | 2.87 (167,674) | 24.28 (243,628) |
| `hybrid_x25519mlkem768_decaps_valid_secret` | secrets only | 1,000 | 1.22 (180,430) | 0.78 (259,520) |
| `hpke_mlkem1024_p384_open` | fresh key pair | 1,000 | 2.82 (3,897,736) | 1.68 (4,381,276) |
| `hpke_mlkem1024_p384_open_secret` | secrets only | 1,000 | 2.49 (2,122,140) | 2.46 (2,352,690) |
| `hpke_mlkem1024_p384_open_public` | only ρ | 1,000 | 2.63 (2,023,888) | 4.02 (2,146,580) |

Reading: the same picture as in section 5a for the portable build. Every target that holds the
public values fixed and varies only secrets shows nothing on the native build (largest max|t|
2.49); the flagged targets are those that draw a fresh key pair per sample, and the controls that
vary only the public seed ρ are flagged as well (5.40 and 13.10 on the native build). The native
build is flagged more weakly than the portable one on most of them, and not at all on the
X-Wing and X25519MLKEM768 targets at 1,000 samples; `hpke_mlkem_768_open` is the exception
(43.48 native, 5.72 portable), with its two secret-only variants at 1.38 and 0.92. The machine
was a developer laptop with Windows background services, not a quiet machine.

The secret-only targets and the public-only control again at the level `extreme` (500,000
measurements), same binary, same pinning, native build then portable build:

| Target | native: max\|t\| (median) | portable: max\|t\| (median) |
|---|---|---|
| `mlkem_768_decaps_secret` | 2.02 (46,518) | 1.61 (116,088) |
| `mlkem_1024_decaps_secret` | 1.06 (64,364) | 1.03 (170,976) |
| `mlkem_768_decaps_reject` | 1.93 (47,370) | 1.31 (116,384) |
| `mlkem_1024_decaps_public` (only ρ varies) | 36.75 (63,990) | 504.31 (176,930) |

At half a million measurements the native build shows no dependence on the secret key or on the
validity of the ciphertext, and the public-seed effect is still there (smaller than with the
portable build, as at the level `normal`). For comparison, section 5a measured the portable build
of the release compiler on `mlkem_1024_decaps_public` at 365 to 624 and on
`mlkem_1024_decaps_secret` at 0.60 to 2.14 at the same level.

**What is missing.**
- **AArch64 (the Neon kernels): no timing evidence of their own.** No Valgrind run and no dudect
  run on an ARM processor exists in this repository; the arm64 evidence workflow is still an open
  pull request (#2, not merged when the native build was added). For the AArch64 kernels the
  constant-time property rests on upstream's HOL Light proofs (`SOUNDNESS.md`, A2: functional
  correctness, memory safety and secret-independent timing, at the object-code level), which
  this repository cites and does not re-check, on upstream's own Valgrind runs on arm64 Linux
  (`.github/workflows/ct-tests.yml` of the tag: `ubuntu-26.04-arm`), and on the check in
  `test_mlkem` that the kernels in the binary are the proved bytes. What runs on the arm64
  runners here is functional: every vector on both builds, the differential test and that
  byte check.
- x86_64: Valgrind with GCC 12.5 and clang 22.1 only, not with the release compiler (zig) and
  not with the GCC of the CI runners; dudect with clang 22.1 only, on one machine. Strict mode
  with GCC only; no `ct_audit`.
- The instrumented build is not the shipped object code, as everywhere in this file. For the
  assembly itself this matters less: `test_mlkem` shows that the kernels in the binaries of the
  CI jobs and of the release dry run are byte for byte the code of the proofs.

## 10. ML-DSA native backends (mldsa-native x86-64 AVX2; 2026-12-20)

Since 2026-12-20 ML-DSA runs mldsa-native's assembly where the processor allows it
(`src/mldsa/README.md`, "Native backends"). `ct_check` runs the native build with the targets
`mldsa44_native`, `mldsa65_native`, `mldsa87_native` (keygen + sign + verify) and
`mldsa44_ext_native`, `mldsa65_ext_native`, `mldsa87_ext_native` (the functions of the `_ext`
targets of section 1); the six targets without the suffix force the portable build with the
CPU test mask and are the targets of sections 1 and 2. Each target prints which build ran
(`[ct] ML-DSA build: ...`); every run below printed the build it was meant to run.

Machine and tools: WSL 2, Photon OS 5, 13th Gen Intel Core i9-13905H, Valgrind 3.20.0; the
whole library built by `tools/ct/ct_build.sh` (`-O2 -g`, `NC_CT_TESTING`) from the tree of
commit `9783de1` with the comment lines that commit `f7cbae9` added to the two `meta.h` files.
`f7cbae9` also replaced the text of the shared CPU-detection and CMake changes by that of the
ML-KEM branch (same bit, same detection, same CMake switch); the ML-DSA code is the same.
That tree did not yet contain the range check of section 7; the normal-mode, strict-mode,
instruction and dudect results below are from it unless marked otherwise.

**Re-run after the rebase onto the range check** (2026-12-22; same machine, GCC 12.5.0,
Valgrind 3.20.0, `ct_build.sh` / `ct_run.sh`; tree of commit `1dccdfc`: the native backends on
top of the range check and of the `_ext` targets extended by `sign_ctx` and `sign_internal`,
symbols of the native build hidden). The twelve ML-DSA targets:

| Mode | `mldsa44` / `65` / `87` | `_ext` | `mldsa44_native` / `65` / `87` | `_ext_native` |
|---|---|---|---|---|
| normal | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| strict, contexts | 48 / 56 / 72 | 107 / 116 / 118 | 124 / 129 / 132 | 159 / 164 / 167 |

Normal mode: `ERROR SUMMARY: 0 errors from 0 contexts` and exit code 0 for each. The portable
strict counts are exactly those of section 7. In the native targets the reports in the wrapper
`nc_mldsa.c` are the same as in the portable ones: the branch on the verdict of the range
check, once per signing call (1 in each `mldsa<nn>_native`, 7 in each `_ext_native`); all
other reports lie in the files listed below for the first run. Not re-run on that tree: clang,
`keys` / `keys_env`, callgrind and dudect (the range check is C code of the wrapper that runs
before either build is chosen; the assembly and the upstream C are unchanged).

**Normal mode.** All twelve ML-DSA targets, with two compilers:

| Targets | Build | GCC 12.5 | clang 22.1 |
|---|---|---|---|
| `mldsa44`, `mldsa65`, `mldsa87`, `mldsa44_ext`, `mldsa65_ext`, `mldsa87_ext` | portable (forced) | 0 | 0 |
| `mldsa44_native`, `mldsa65_native`, `mldsa87_native`, `mldsa44_ext_native`, `mldsa65_ext_native`, `mldsa87_ext_native` | native, x86-64 AVX2 | 0 | 0 |

"0" = `ERROR SUMMARY: 0 errors from 0 contexts` and exit code 0 for every target of the row.
With GCC 12.5 also `keys` and `keys_env`, which contain ML-DSA through `nc_keys`, ran twice,
with the automatic selection (native) and with `NC_CPU_DISABLE=avx2` (portable): 0 contexts and
exit code 0 in all four runs.

**Strict mode** (every marking ignored; GCC 12.5): the portable targets give the counts of
section 2 exactly (47 / 55 / 71 contexts; `_ext` 82 / 92 / 101). The native targets give 123 /
128 / 131 and `_ext` 138 / 143 / 146 contexts (first run; the re-run above: 124 / 129 / 132 and
159 / 164 / 167). Classified by the file of the first frame, they lie only in:

- `mldsa_rej_uniform_eta2_avx2_asm.S` (ML-DSA-44, -87) and `mldsa_rej_uniform_eta4_avx2_asm.S`
  (ML-DSA-65): the secret rejection samplers. In normal mode upstream marks their SHAKE256 input
  public (`docs/CT_DECLASSIFICATIONS.md`), so these are the reports that marking suppresses: the
  assembly's branches and table addresses follow the accept/reject pattern;
- `mldsa_rej_uniform_avx2_asm.S`: expansion of the public matrix A (ρ is marked public in normal
  mode; upstream proves this routine correct, not constant-time);
- `poly_kl.c`, `poly.c`, `sign.c`, `packing.c`, `rounding.h`: the C sites of section 2
  (rejection-loop control of RejBoundedPoly and ExpandA, SampleInBall, the three reject bits,
  hint packing), in the native build also the loop around the assembly samplers.

No report lies in any of the other 16 assembly routines (NTT, inverse NTT, pointwise
arithmetic, decompose, use_hint, chknorm, caddq, polyz_unpack, the 4-way Keccak), which handle
secret data in both modes. The difference in the number of contexts comes from the samplers:
the assembly has more distinct branch and load sites than the C loop it replaces.

**Instructions.** Valgrind 3.20 executed every assembly routine without an "unhandled
instruction" message (none in any of the 40 memcheck logs or the 6 callgrind logs). The routines use AVX2, AVX and POPCNT
instructions and general-purpose instructions only (`objdump` of the GCC object: 52 VEX
mnemonics such as `vpmuldq`, `vpsubd`, `vmovdqa`, `vpblendd`, `vpshufb`, `vpermq`, and 25
general-purpose ones including `popcnt` and the alignment padding; none of AVX-512, VAES, GFNI
or BMI). Which routines Valgrind actually executed was recorded with callgrind on the six
native targets (GCC 12.5 build): each target ran 13 of the 19 routines (those of its parameter
set), and the six together ran all 19. Valgrind names the routines `???` in its reports: the
upstream x86-64 labels carry no `.type` directive, so they are `NOTYPE` symbols; the source
file and line of each report are given.

**dudect.** `tests/ct/dudect.c` got `_native` variants of the four ML-DSA-65 targets; the four
existing ones now force the portable build (test mask, reset before every target). Binary:
`ct_dudect` built with GCC 12.5 (`Release`, `-O3`) from the tree of commit `f7cbae9` in the same
WSL, run on one CPU (`taskset -c 3`, `nice -n -5`) of the Core i9-13905H; other build jobs were
running on the machine. max|t| (class 0: one fixed secret key; class 1: one of 16 others):

| Target | Level `normal` (2,000 samples) portable / native | Level `thorough` (10,000 samples) portable / native | Median cycles, portable / native |
|---|---|---|---|
| `mldsa_65_sign` | 0.86 / 1.36 | 1.22 / 1.48 | 1,176,654 / 371,478 |
| `mldsa_65_hash_sign_digest` | 0.89 / 2.77 | 1.37 / 0.96 | 1,176,256 / 381,520 |
| `mldsa_65_sign_extmu` | 1.14 / 1.10 | 1.86 / 2.17 | 1,220,592 / 377,434 |
| `mldsa_65_sign_ctx_det` | 1.53 / 1.16 | 1.18 / 0.81 | 1,271,510 / 403,484 |

(Medians from the `thorough` run.) No target reaches 4.5: no evidence of a timing difference
on either build, at sample sizes that can only show large effects, the same reading as the
ML-DSA rows of sections 5a and 5c. Not run: the release compiler, Windows, a quiet machine,
the levels `extreme`, ML-DSA-44 and -87 (dudect has ML-DSA-65 targets only).

**What the native targets cannot show.** In normal mode the two secret rejection samplers are
not checked (their input is marked public); that their timing depends only on the
accept/reject pattern is upstream's HOL Light claim. memcheck does not see instruction
latency. And nothing in this section ran on an ARM processor: the AArch64 Neon code has **no
timing evidence of its own** (no Valgrind, no dudect; the arm64 evidence workflow of pull
request 2 was not merged when this was measured).

## Residual leakage (known, documented)

| Item | Status |
|---|---|
| SQIsign big-integer / quaternion / id2iso layers | not constant-time (14,221 contexts with GCC 12.5 in this session; first frame in `mp.c` 11,024, `modqx.c` 1,824, `primality_test.h` 389, the rest in `memmove` and 128-bit division helpers called from those files and in `ideal.c`, `qlapoty.c`, `dim2.c`, `lattice.c` and a few others); upstream states this; field and curve arithmetic is clean. Treat signing as not side-channel hardened. |
| SQIsign secret-key validation in signing (`secret_key_from_bytes_checked`, new) | runs the same variable-time big-integer code on the secret ideal and branches between its individual checks (8 contexts in `encode_secret.c` / `ec.c:181`); every check is true for an honestly generated key. Part of the count above. Not fixed. |
| SQIsign `ideal.c:825/835` rejection flags | **accepted with argument** (was: reviewer UNSURE). Both flags are functions of a freshly drawn candidate that is discarded on rejection, so only the acceptance *rate* can leak. At `:825` the rate depends on the secret basis only through the slight non-uniformity of [−m, m] modulo 2; at `:835` only through the logarithm of the size of the norm (about 1 % relative variation). The audit statistic shows no key dependence (z between −0.36 and 1.10). This is an argument, not a proof; there is no published analysis. |
| QR-UOV secret-key re-expansion rejection count | **removed.** Secret seeds are expanded by a constant-time sampler; Valgrind 0 and, with the remaining marking removed, findings only in the message hash (section 1). |
| HQC draw count of the secret-key re-expansion (`vector.c:120`) | **removed.** Fixed number of draws; the only marking is the completion flag at `vector.c:173/177`, which is 1 except with probability below 2^-256 per call (argument in the code and in `src/hqc/README.md`; observed: always 1). |
| QR-UOV rank bit `qruov_common.c:131`, q = 127 and q = 31 parameter sets | too rare to test statistically (1 to 4 events in 120–360 signatures); covered by argument and review only |
| Eight marking values added after the independent review | written argument and mechanical checks only (section 4) |
| The marking of the ML-DSA secret-key range check (`nc_mldsa.c:98`, 2026-12-20) | written argument and Valgrind in normal and strict mode with GCC 12.5 only; no `ct_audit`, no dudect, no independent review (section 7) |
| The 16 marking sites of the libraries added after the audit | written argument and Valgrind in normal mode only; no strict mode, no `ct_audit`, no independent review (section 6) |
| The libraries added after the audit: dudect | level `normal` only, on zig-built binaries of commit `cc7e61f`, with busy background services on the Windows machine (section 5a) |
| `hpke_mlkem_768_open`, `hybrid_xwing_decaps`, `hybrid_xwing_decaps_valid`, `hybrid_x25519mlkem768_decaps_valid`, `hpke_mlkem1024_p384_open` in dudect | flagged (max\|t\| 19 to 132 at 50,000 measurements); their secret-only variants show nothing (max\|t\| at most 3.1) and the ρ-only control `mlkem_768_decaps_public` is flagged (415 / 426): effect of public data. Seed expansion cannot be isolated (section 5a) |
| The libraries added after the audit: Valgrind with other compilers than GCC 12.5, clang 22.1 and zig 0.17.1 | not measured |
| The 55 targets of the sixteen schemes on the tree with the new libraries | not run again with GCC 12.5 or clang 22.1; the numbers of sections 1–3 describe the tree before the libraries were added. All 77 targets were run with zig 0.17.1 in normal mode on commit `cc7e61f` (section 5a) |
| Multiplier timing in portable GHASH, Poly1305, X25519, ECDH | assumed constant-time; true for the x86-64 and ARMv8-A processors whose vendors say so, not for some small or old cores; `-DNC_AEAD_GHASH_BITWISE=ON` removes the assumption for GHASH only |
| Parameter sets not run under Valgrind | FAEST 192s / 256s / EM-192s / EM-256s (the level-3 and level-5 "f" sets were added on 2026-12-20, section 8), SDitH cat 3/5, SQIsign lvl3/5, most SLH-DSA sets, and the variants of UOV / SNOVA / MQOM / QR-UOV / MAYO not listed in section 1: same source, other parameters |
| Valgrind does not model variable-latency instructions | division/modulo on secrets reviewed per scheme |
| ML-DSA native build, AArch64 Neon code | no timing evidence of any kind (section 10); upstream's HOL Light claim only |
| ML-DSA native build, `rej_uniform_eta2` / `_eta4` assembly | not checked by Valgrind in normal mode (input marked public by upstream); upstream's proof claim; strict mode shows the expected reject-pattern-dependent branches and loads (section 10) |
| Power / EM side channels | out of scope |
