# Constant-time evidence (as of 2026-12-18)

Passing test vectors only shows that the maths is correct. This file collects the **independent
lines of evidence** that the library does not leak secrets through timing, and says what each
line can and cannot show. None of them is a formal proof (that would need tools such as
Binsec/Rel or ct-verif). Together they cover different failure modes, and for line 5 none of them
depends on the "this value is public" markings.

Tools: `tools/ct/` (Valgrind harness), `tests/ct/ct_check.c`, `tests/ct/ct_audit.c`, `tests/ct/dudect.c`;
markings are switched centrally in `include/nc_ct.h` (modes normal / strict / audit).

## 1. Valgrind "ctgrind" (secret-dependent branches and memory addresses)

All RNG output and secret keys are marked secret; memcheck reports every branch and every memory
address that depends on them. 30+ targets (keygen + sign / encaps + decaps / encrypt + decrypt).

| Compiler | Mode | Result |
|---|---|---|
| GCC 15.2 (Ubuntu) | normal | **0 findings on every target except SQIsign** (14,183 contexts, known, see residuals) |
| GCC 13.4 (Ubuntu, closest to the production MinGW GCC 13.2) | normal | **identical: 0 except SQIsign** (14,254) |
| GCC 15.2, QR-UOV leak-free code | normal | 0 (all three parameter sets) |
| GCC 13.4, QR-UOV leak-free code | normal | 0 |
| GCC 15.2, ML-KEM / ML-DSA / SLH-DSA | normal | 0 (run by the integrating agents) |
| GCC 12.5 (Photon OS 5) | normal | **0 on every target except SQIsign** (13,711 contexts), 38 targets incl. ML-KEM/ML-DSA/SLH-DSA |
| clang 22 (Photon OS 5) | normal | first run: **new findings in HCTR2 / CHCTR2 / HCTR2-R256 and HQC** (see below); after the fixes **0 on every target except SQIsign** (8,877 contexts) |

**What the compiler matrix found (clang 22 only; GCC 12/13/15 clean):**
- *Accordion - real compiler-induced leak.* clang knows that `m = 0 - bit` is 0 or all-ones and compiled
  the masked GF(2^n) multiply `r ^= m & b` into `test m; je` (verified in the disassembly of
  `acc_polyval_block` / `acc_hctr2`), i.e. a branch on bits of the hash key H and the data. Fixed with an
  optimization barrier (`ACC_CT_OPAQUE`, empty `asm` that hides the mask's value); clang and GCC now 0.
- *HQC - Valgrind modelling artefact.* clang vectorized `1 << pos` into SSE `psllq` with a per-lane
  variable count; memcheck models that count with a case split and reports it ("use of uninitialised value
  of size 1"). The instruction is constant time on x86-64. The loop is now kept scalar under clang
  (`#pragma clang loop vectorize(disable)`), like GCC already does; clang and GCC now 0.
This is exactly why a single compiler is not enough: identical source, different machine code.

Limits: memcheck does not see variable-latency instructions (division/modulo on secrets — covered
by source review in every scheme's README), and it only covers the code paths the harness executes.

## 2. Strict mode (all "public" markings ignored)

Same harness, but `NC_CT_DECLASSIFY` does nothing. Non-zero exactly for the schemes that use
markings. Contexts per target (GCC 12.5, independent re-run of 2026-12-18):

| Target | Strict contexts |
|---|---|
| Ascon-AEAD128, wGCM (all profiles), MAYO-1/2, UOV (3 sets) | 1–2 each (tag / rank verdict) |
| HQC-1 | 5 (`vector.c`, keygen and decaps) |
| FAEST-128f / 128s / EM-128s | 20 each |
| SNOVA-I k / s | 22 each |
| SDitH cat1 fast / short | 24 / 26 |
| QR-UOV (3 sets) | 44 – 54 |
| ML-KEM-512 / 768 / 1024 | 12 / 27 / 12, keygen only (rejection sampling of the public matrix A) |
| ML-DSA-44 / 65 / 87 | 47 / 55 / 71 |
| SLH-DSA SHA2 / SHAKE 128f | 11 / 8, sign only |
| MQOM gf16-fast / gf2-shorter | 1,192 / 1,196 |
| SQIsign lvl1 | 13,755 (normal: 13,711) |

Since normal = 0 and strict > 0, **every hidden finding is caused by a marking**, and every marking is
covered by lines 3 and 4. In the re-run every strict context has a file with a marking in its call
stack (checked per file, not per line). Zero even in strict mode: Rijndael-256, HCTR2, CHCTR2,
HCTR2-R256, Ascon-Hash, ML-KEM encaps/decaps, SLH-DSA keygen.

## 3. Mechanical audit of the markings (`ct_audit`, NC_CT_MODE=audit)

Each marking is logged with call site and bytes, then:
- **P – is it really in the public output?** Every marking that claims to be part of the public key,
  signature or ciphertext was found there byte-for-byte in **100 %** of the operations (FAEST, MAYO,
  QR-UOV, SNOVA, MQOM, SDitH, …).
- **F – hash-like values** (Fiat–Shamir challenges, FAEST grinding): 100 % distinct, as expected.
- **D – determined by the key** (e.g. SNOVA pk_seed‖H(pk), derived from the public key): identical
  sequence in every fixed-key operation **and** different in every random-key operation (the second
  half is tested since 2026-12-18; before, it was only assumed).
- **C – constant sequence**: identical for the fixed key and for all random keys, so it carries no
  key information (SQIsign `ec.c:480` and `ec.c:668`, which the older rule reported as D).
- **R – flags not in the output** (restart / rejection / rank bits): distribution compared between a
  fixed and random secret keys (chi-square). No evidence of key dependence, except the expected
  case below.

Expected detection: QR-UOV signing, `fastop.h:22` (z = 4.4–15.2 over several runs; verdict D for
the q = 7 parameter set). Signing re-expands the secret
key from its seed by rejection sampling, so the *number* of rejected bytes is a fixed function of the
seed. Rejected bytes are discarded and the accepted values are independent of the rejection
pattern – the same class FIPS 204 accepts for ExpandS and that ML-DSA (RejBoundedPoly) declassifies.
Removing it would need fixed-iteration expansion, which would change key derivation and the
official KAT keys (offered as an option, not done).

**Coverage gap found by the independent re-run and closed (2026-12-18).** The audit log had one
global cap of 65,536 records per operation. QR-UOV calls `fastop.h:22` 0.4–4.8 million times per
operation, so that one site filled the log and every later record was dropped without a message —
including the rank bit `qruov_common.c:131` of the leak-free signing fix, which therefore had never
been audited. The log is now capped **per call site** (4,096 records per operation; all calls are
still counted), sampled sites are labelled `[SAMPLED …]` with their call counts, and a lost record
makes `ct_audit` fail. Re-run with GCC 12.5, all 24 targets, exit code 0, no record lost:
- `qruov_common.c:131` (bit "rank == m") is now in the log for all three parameter sets. No evidence
  of key dependence for q = 31 (z = −0.80) and q = 7 (z = −0.35 and −0.01 in two runs). For q = 127
  the event is too rare to test at this size (4 resamples in 360 signatures); there the evidence is
  the argument in the code comment plus the review, not this statistic.
- `fastop.h:22` is sampled: the statistic covers the first 4,096 flags of each operation (under
  0.1–1 % of all calls). The total number of calls per operation is printed for both key classes.
- 57 of 57 P sites are still found in the public output in 100 % of operations; the only
  "KEY-DEPENDENT?" flags remain QR-UOV signing `fastop.h:22`.
- HQC `vector.c:120` (decaps) is now classified R with no evidence of key dependence (z = −1.47),
  because some random keys produce the same short sequence as the fixed key. The count is still a
  function of the secret seed; see residuals.

Bug found and fixed in the harness itself: sites first seen during an operation started their
fingerprint at 0 instead of the FNV basis, which turned SNOVA's public-key-derived value into a false
"KEY-DEPENDENT?" alarm.

ML-DSA-44/65/87 and SLH-DSA-SHA2/SHAKE-128f (2026-12-18): every P claim (ρ, pk, σ, PK.seed‖PK.root,
R) found in the output 100 %; c̃, w0/w1 and the SLH-DSA tree roots hash-like; all rejection flags
(z, r0/ct0, RejBoundedPoly) without evidence of key dependence (|z| ≤ 1.93). ML-KEM's only markings
are upstream's and concern public data: the rejection sampling of the public matrix A in keygen, and
the public seed ρ in the encryption routine (`indcpa.c`). The latter hides nothing: strict mode is 0
for encaps and decaps.

## 4. Independent review of every marking

Fresh reviewers, not given the original justifications, checked all 103 active marking sites
(`docs/ct_review/group_A.md`, `group_B.md`): **0 wrong (X)**.
Fixed as a result:
- UOV `blas_u32.h` (8 sites, inactive in this build): a too-broad marking that also declared copied
  secret bytes public → replaced by zero-initialisation.
- MAYO: declassified the OR of the secret last matrix row → now only the 0/1 restart bit; salt with
  exact length.
- wGCM: only the 1-bit verdict instead of the 8-bit difference.
- MQOM/SDitH `picnic_declassify`, FAEST, SQIsign, MAYO, UOV hooks: all routed through `nc_ct.h`.
- **QR-UOV rank** (user decision): the "rank leaks anyway via the number of salts" argument was
  circular. Signing now never uses a rank-deficient system (resample vinegar, only the bit
  `rank == m` is public). Verified: 9 of 10 parameter sets produce different signatures from the
  official KATs (the resampling path is exercised), all of them verify with the unchanged spec
  verifier; a separate spec-exact build still reproduces all official KATs.
- ML-DSA `w0` marking: checked mathematically – at that point the variable holds
  `w − c·s2 + c·t0 = A·z − c·t1·2^d`, which the verifier computes from (pk, sig).

## 5. dudect on the native Windows binary (no markings involved)

`ct_dudect` (MinGW GCC 13.2 production build): Welch t-test of execution time, fixed vs. random
secret, classes randomly interleaved; |t| > 10 = strong evidence, < 4.5 = no evidence at this
sample size. Run on 2026-12-18.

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

Two lessons about the test itself:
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

Independent re-run (2026-12-18, fresh build, "normal" sample level, machine under heavy load):
all 17 other targets max|t| 0.56 – 2.81; `_secret` 1.05 and `_reject` 2.59 at 500,000 samples.

## Residual leakage (known, documented)

| Item | Status |
|---|---|
| SQIsign big-integer / quaternion layers | not constant-time (~14,200 contexts); upstream states this; field and curve layers are clean. Treat signing as not side-channel hardened. |
| SQIsign `ideal.c:825/835` rejection flags | reviewer UNSURE: rejection frequency depends on the secret ideal; no published argument |
| QR-UOV secret-key re-expansion rejection count | seed-determined count, FIPS 204-style argument (see 3) |
| HQC decaps `vector.c:120`, draw count of the secret-key re-expansion | same class: the number of draws is a fixed function of the secret seed; reviewed as acceptable (`ct_review/group_B.md` #28), not removed; audit shows no statistical key dependence (z = −1.47) |
| QR-UOV rank bit `qruov_common.c:131`, q = 127 parameter set | too rare to test statistically (4 events in 360 signatures); covered by argument and review only |
| Valgrind does not model variable-latency instructions | division/modulo on secrets reviewed per scheme |
| Power / EM side channels | out of scope |
