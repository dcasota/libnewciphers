# Constant-time evidence (re-measured 2026-12-18 / 19, after the production-readiness audit; section 6 added 2026-12-19 for the libraries added since; sections 1a and 5e added 2026-12-20: arm64, and all six platforms on GitHub-hosted runners; sections 7 and 8 added 2026-12-20 for the ML-DSA range check and for the replaced FAEST code; section 9 the same day for the native ML-KEM build and section 10 for the ML-DSA native backends; section 11 added 2026-12-22 for the hardware SHA-224 / SHA-256 compression, section 12 the same day for Arm DIT and section 13 for the use of the hardware SHA-256 compression by the SHA2 sets of SLH-DSA; section 14 added 2026-12-27: BINSEC on the Rust ML-DSA port; section 16 added 2026-12-30 for FrodoKEM; section 17 added 2026-12-30: Classic McEliece)

**FAEST:** the FAEST code was replaced on 2026-12-20 (faest-ref 3.1.0). Everything that sections
1 to 6 say about FAEST was measured on the code before that and is superseded by section 8,
which also lists what was not measured again.

Passing test vectors only shows that the maths is correct. This file collects the **independent
lines of evidence** that the library does not leak secrets through timing, and says what each
line can and cannot show. Sections 1 to 13 are measurements and audits, not proofs. Section 14 is
the one line of formal, binary-level evidence: BINSEC (relational symbolic execution) on the
machine code of the Rust ML-DSA port, for all secret inputs. It does not cover the C library.
Together they cover different failure modes, and for line 5 none of them depends on the "this
value is public" markings.

Tools: `tools/ct/` (Valgrind harness), `tests/ct/ct_check.c`, `tests/ct/ct_audit.c`, `tests/ct/dudect.c`;
markings are switched centrally in `include/nc_ct.h` (modes normal / strict / audit). The
workflow `.github/workflows/ct-evidence.yml` runs `ct_check` under a pinned Valgrind on
`linux-arm64` and `linux-x86_64` and `ct_dudect` on all six release platforms (sections 1a
and 5e).

**Where the arm64 evidence is.** Sections 1 to 4, 5a to 5d and 6 were measured on x86_64
only. Section 1a is `ct_check` under Valgrind on arm64, section 5e is dudect on arm64 and,
for the same commit, on x86_64. Both were made on shared GitHub-hosted runners, not on
dedicated hardware.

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

## 1a. Valgrind on linux-arm64, with the same runs on linux-x86_64 (2026-12-20)

(The runs of this section were made before the native ML-KEM build of section 9 was added:
the ML-KEM targets and the targets built on ML-KEM ran the portable C build in them.)

Until 2026-12-20 every Valgrind run of this file was made on x86_64. This section is the first
run of `ct_check` on an arm64 processor. It was made by the workflow
`.github/workflows/ct-evidence.yml` on GitHub-hosted runners, together with the same runs on
x86_64 for the same commit. All 77 targets, normal mode; the strict mode and the marking audit
were **not** run on arm64.

**Result in one paragraph.** With the release compiler (zig 0.17.1, clang 22.1.8) the arm64
result is the x86_64 result: 0 contexts on 76 targets, SQIsign as the known residual. With
the GCC of the runner image (13.3.0) on arm64, **six targets have findings that zig on arm64
and both compilers on x86_64 do not show**: `aead_aes_gcm`, `hqc_1`, `hqc_3`, `hqc_5`,
`sdith_cat1_fast` and `sdith_cat1_short`. In the machine code they
are all the same thing: GCC replaced a loop counter by a value derived from secret data, so
that the loop ends on a comparison of two secret-derived values whose outcome depends on the
iteration count alone. No secret reaches the outcome of a branch or the value of an address,
but for the checker these are jumps and addresses computed from secret data. They were
**fixed on 2026-12-22** (the end of "The six GCC findings on arm64" below): since then GCC
13.3 on arm64 gives the result of the other three builds.

### Which Valgrind, and what it can execute on arm64

On arm64 the set of instructions memcheck can execute grew release by release, and Valgrind
hides from the program the processor features it does not implement, so the version decides
which code is checked at all. From Valgrind's release notes (`NEWS` in the source tree, also
at <https://valgrind.org/docs/manual/dist.news.html>) and from the source of 3.22.0, 3.24.0
and 3.28.1 (`VEX/priv/guest_arm64_toIR.c`, `coregrind/m_initimg/initimg-linux.c`):

| Valgrind | Released | arm64 instructions added (release notes) | Features left visible in `AT_HWCAP` |
|---|---|---|---|
| 3.22.0 (the package of Ubuntu 24.04: `1:3.22.0-0ubuntu3`) | 2023-10-31 | none in this release; AES, PMULL, SHA-1, SHA-256, CRC32 and the LSE atomics were already there | FP, ASIMD, AES, PMULL, SHA1, SHA2, CRC32, ATOMICS |
| 3.23.0 | 2024-04-26 | "ARM64 now supports dotprod instructions (sdot/udot)" | the same and ASIMDDP |
| 3.24.0 | 2024-10-31 | "447989 Support Armv8.2 SHA-512 instructions" | the same and SHA512 |
| 3.25.0 to 3.27.1 | 2025-04-25 to 2026 | 3.26.0: "476465 AArch64 ARMv8.3 LDAPR/LDAPRH/LDAPRB instructions not supported" (fixed) | unchanged |
| 3.28.0 | 2026-10-23 | "arm64: Add support for the EOR3 instruction" | unchanged: SHA3 is still hidden |
| **3.28.1** (used here) | 2026-12-12 | bug fixes | unchanged |

Not in 3.28.1: the other three instructions of the SHA-3 extension (RAX1, XAR, BCAX), reading
or writing the DIT bit (`mrs`/`msr dit`), and SVE. This was measured, not only read: the
program `tests/ct/vg_arm64_probe.c` executes one instruction of each group under a SIGILL
handler. On the arm64 runner (Neoverse-N2; runs 50633281482, 50636325336 and 50640696661
gave the same output):

| Instruction (feature) | natively | Valgrind 3.28.1 | Valgrind 3.22.0 (Ubuntu package) |
|---|---|---|---|
| `aese` (AES), `pmull` (PMULL), `sha256h` (SHA-256) | executes | executes | executes |
| `sha512h`, `sha512su0` (SHA-512) | executes | executes | SIGILL |
| `eor3` (SHA-3) | executes | executes, but `HWCAP_SHA3` is hidden | SIGILL |
| `rax1`, `xar`, `bcax` (SHA-3) | executes | **SIGILL** | SIGILL |
| `mrs x9, dit`, `msr dit, #1` (DIT) | executes | **SIGILL** | SIGILL |
| `AT_HWCAP` seen by the program | `0xeeffffff` | `0x3001fb` | `0x1fb` |

What follows from the table:

- The library as it is today needs nothing beyond 3.22.0 on arm64: its only arm64-specific
  code is the AES and PMULL backend of `nc_aead`. The statement that 3.28 is *needed* is
  therefore not true for the present code. 3.28.1 is used anyway, as a pinned build, so that
  the same checker runs on both Linux platforms and on every runner image, and so that it is
  in place when code arrives that needs it.
- A backend with the SHA-512 instructions can be checked from 3.24.0 on.
- A Keccak backend with the SHA-3 instructions **cannot be run under any released Valgrind**:
  EOR3 alone is implemented, and `HWCAP_SHA3` is hidden, so a library that selects its backend
  from `AT_HWCAP` silently runs its portable code under Valgrind. A clean memcheck run would
  then say nothing about the SHA-3 code.
- Code that sets the DIT bit cannot run under Valgrind 3.28.1. A library that tests
  `HWCAP_DIT` first does not reach the instruction under Valgrind (the bit is hidden), and
  does not reach it on this runner natively either: the virtual machine executes `msr dit`
  but does not advertise `HWCAP_DIT` (first row of `AT_HWCAP` above, bit 24 is clear).
- memcheck reports branches and addresses. Whether an instruction's latency depends on its
  operands, which is what DIT is about, is outside what it can see on any architecture.

**How the pinned Valgrind is obtained.** `tools/ct/fetch-valgrind.sh` downloads
`valgrind-3.28.1.tar.bz2` from sourceware.org, compares its SHA-256 with the value pinned in
the script (`7e3b7a78a2a98bb66152568307c6ada34fa792f5a284d4b684b8dabae508edcb`), builds it
(`./configure --prefix=/usr --enable-only64bit`, `make install DESTDIR=<root>`) and checks
that memcheck can run a program. The result has the layout `ct_build.sh` and `ct_run.sh`
already accepted through `VG_ROOT`. The pinned value was computed on 2026-12-20 from a
download whose MD5 and SHA-1 matched the values on valgrind.org and whose detached signature
verified against the release key (fingerprint `28FF 4B30 A88D 5523 A7E2 CBA2 0376 A15C 6FFC
11CD`); the script itself checks the SHA-256 only. In the workflow the built tree is kept in
the Actions cache under a key that contains the hash of the script; download and build took
57 to 81 seconds on the four runners that found the cache empty (run 50629804538). The only package taken from the distribution is
`libc6-dbg` (memcheck needs the symbols of the dynamic loader); its version follows the
runner image and is printed by the job. The alternative, `apt-get install valgrind`, gives
3.22.0 on Ubuntu 24.04: enough for today's code, but tied to the image, different from the
3.20 of the earlier sections, and without the SHA-512 instructions.

### What ran, and the result

Workflow run 50640696661, jobs "ct_check under Valgrind". A pull-request run builds the
head commit merged into the base branch: here `5019d5e` merged into `169e56f`, which is the
library of commit `169e56f` with the harness of this work. Every job: runner
of the named image, 4 CPUs, Ubuntu 24.04.5, Valgrind 3.28.1 built as above, `libc6-dbg`
2.39-0ubuntu8.13, instrumented build of the whole library (`NC_CT_TESTING`, `-O2 -g`, normal
mode), all 77 targets with four memcheck processes at a time; the whole list took two to
seven minutes. "CPU" is the model name `lscpu` printed; GitHub assigns the machine, and two
jobs of one run can get different processors.

| Platform | Runner image | CPU as reported | Compiler | Targets with 0 contexts and exit code 0 | `sqisign_lvl1` | Other targets with findings |
|---|---|---|---|---|---|---|
| `linux-arm64` | `ubuntu-24.04-arm` 20261213.212.1, kernel 7.0.0-1020-azure | Neoverse-N2 | zig 0.17.1 (clang 22.1.8) | 76 of 77 | 8,289 contexts | none |
| `linux-arm64` | the same | Neoverse-N2 | GCC 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.2) | 70 of 77 | 14,641 contexts | **6: `aead_aes_gcm` 2 contexts, `hqc_1`, `hqc_3`, `hqc_5` 50 each, `sdith_cat1_fast`, `sdith_cat1_short` 5 each** |
| `linux-x86_64` | `ubuntu-24.04` 20261129.29.1, kernel 7.0.0-1020-azure | AMD EPYC 7763 64-Core Processor | zig 0.17.1 (clang 22.1.8) | 76 of 77 | 9,459 contexts | none |
| `linux-x86_64` | the same | INTEL(R) XEON(R) PLATINUM 8573C | GCC 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.1) | 76 of 77 | 14,404 contexts | none |

Every target of every job ended with exit code 0 (the operations gave the right results), and
no log has an instruction that Valgrind could not execute. The same four jobs gave the same
numbers, context counts included, in the three earlier runs of the workflow on this branch
(50629804538, 50633281482, 50636325336), on other machines: the arm64 zig job of the first
run got a Neoverse-V3, the x86_64 jobs an EPYC 9V45, an EPYC 9V74 and two different Xeons.

**Repeated on the current `main`.** While this work was under way `main` received the
shared CPU detection module (`nc_cpu`, commits `048b3e3` and `364b38a`), which `nc_aead` now
uses to choose its backend. Run 50648117602 (`740731f` merged into `364b38a`) repeated the
four jobs on that tree: the same table, number for number (76 of 77, 8,289 and 14,641
contexts on arm64, 9,459 and 14,404 on x86_64, the same six GCC findings with the same
context counts), on a Neoverse-N2 (zig) and a Neoverse-V3 (GCC), an EPYC 9V74 and an EPYC
9V45. `aead_aes_gcm_hw` and `aead_aes_kw_hw` still end with exit code 0 on arm64, so the
hardware backend is still the one that runs under memcheck with the new detection. The
instruction probe printed the same on the Neoverse-V3 as on the Neoverse-N2. Run 50660430535
(`5b1ed03` merged into `a35433d`) gave the same table a third time, on two Neoverse-N2, a
Xeon 6975P-C (GCC) and an EPYC 9V74 (zig). The zig rows repeat, for the first time on arm64, the
result of section 5a (9,491 contexts for SQIsign there, with Valgrind 3.20). GCC 13.3 on
x86_64 was not measured after the audit until now (section 1 has GCC 12.5; 13.4 and 15.2 are
carried over): it is clean on 76 targets as well.

New on arm64, beyond the architecture itself:

- **The arm64 hardware backend of `nc_aead` ran under memcheck for the first time.** The
  targets `aead_aes_gcm_hw` and `aead_aes_kw_hw` force the hardware backend and end with exit
  code 2 where there is none; on arm64 they ended with 0, so the ARMv8 AES and PMULL code
  ran (Valgrind keeps `HWCAP_AES` and `HWCAP_PMULL` visible, table above). 0 contexts with
  both compilers. This closes the item "the ARM hardware backend of `nc_aead`" of section 6
  for memcheck.
- **FAEST's generic AES**, which is what `linux-arm64` and `macos-arm64` ran with faest-ref
  3.0.0 (section 5a): the four FAEST targets report 0 contexts on arm64 with both
  compilers. That code has been replaced; the next paragraph has the new one.

**After the FAEST update: 96 targets, and the ARM code of FAEST under memcheck.** Run
50958713973 (`d9c42a2` on `main` at `366fb97`) is the first on the tree with faest-ref 3.1.0,
on which `ct_check` lists 96 targets, 23 of them FAEST (section 8a). Valgrind 3.28.1 from the
same pinned build, the two compilers as above:

| Platform | CPU as reported | Compiler | 0 contexts, exit code 0 | SQIsign (known residual) | Forced implementation not on this processor | Findings |
|---|---|---|---|---|---|---|
| `linux-arm64` | Neoverse-N2 | zig 0.17.1 (clang 22.1.8) | 87 of 96 | 8,289 contexts | 8 | none |
| `linux-arm64` | Neoverse-N2 | GCC 13.3.0 | 81 of 96 | 14,641 contexts | 8 | the six of the table above, with the same context counts (2, 50, 50, 50, 5, 5) |
| `linux-x86_64` | AMD EPYC 7763 64-Core Processor | zig 0.17.1 (clang 22.1.8) | 95 of 96 | 9,459 contexts | 0 | none |
| `linux-x86_64` | AMD EPYC 9V74 80-Core Processor | GCC 13.3.0 | 95 of 96 | 14,404 contexts | 0 | none |

- **The ARMv8 AES and NEON code of FAEST is clean under memcheck with both compilers.**
  The nine FAEST targets that leave the selection to the library (`faest_128s`,
  `faest_128f`, `faest_em_128s`, `faest_em_128f`, `faest_192f`, `faest_256f`,
  `faest_em_192f`, `faest_em_256f`, `faest_128f_ext`) print
  `fields=neon aes=armv8-aes simd=neon` on the arm64 runner and report 0 contexts with exit
  code 0; the six `_portable` targets print `fields=u64 aes=c simd=c` and are clean as
  well. This is the Valgrind run that section 8e lists as missing for ARM. It is one
  machine, normal mode only.
- **Eight targets measure nothing on arm64, and the table says so:** the `_sse2` and `_avx2`
  targets of FAEST end with exit code 2 because the processor does not have the
  implementation. `tools/ct/ct_results.py` lists them as "not available here" and counts
  them separately; any other exit code than 0 is still a failure of the job.
- **On x86_64 all 23 FAEST targets are clean with both compilers**, the plain and `_avx2`
  targets with `fields=avx2 aes=aesni+avx2 simd=avx2`, `_sse2` with
  `fields=sse2 aes=aesni simd=sse2`. That includes `faest_192f` and `faest_192f_avx2` built
  with zig, which Valgrind 3.20 could not execute (section 8b): Valgrind 3.28.1 runs them
  to the end, exit code 0, 0 contexts. GCC 13.3 is new for the FAEST 3.1.0 code as well.
- Every other number is the one of the table further up: no change in the 73 targets that
  are not FAEST.

**After the native builds of ML-KEM and ML-DSA: 105 targets, and their Neon code under
memcheck.** Run 50981586864 (`36d0294` on `main` at `66758a4`) is the first on the tree with
both native builds (sections 9 and 10). `ct_check` lists 105 targets there: the 96, three
`mlkem*_native` and six `mldsa*_native` targets. Valgrind 3.28.1, normal mode:

| Platform | CPU as reported | Compiler | 0 contexts, exit code 0 | SQIsign (known residual) | Forced implementation not on this processor | Findings |
|---|---|---|---|---|---|---|
| `linux-arm64` | Neoverse-N2 | zig 0.17.1 (clang 22.1.8) | 96 of 105 | 8,289 contexts | 8 (FAEST `_sse2`, `_avx2`) | none |
| `linux-arm64` | Neoverse-N2 | GCC 13.3.0 | 90 of 105 | 14,641 contexts | 8 | the six of the first table, same context counts |
| `linux-x86_64` | Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz | zig 0.17.1 (clang 22.1.8) | 104 of 105 | 9,459 contexts | 0 | none |
| `linux-x86_64` | AMD EPYC 9V74 80-Core Processor | GCC 13.3.0 | 104 of 105 | 14,404 contexts | 0 | none |

The native targets on arm64, with what each printed about the build it ran:

| Target | Build printed by `ct_check` | zig 0.17.1: contexts, exit code | GCC 13.3: contexts, exit code |
|---|---|---|---|
| `mlkem512_native` | `nc_mlkem build: native` | 0, 0 | 0, 0 |
| `mlkem768_native` | `nc_mlkem build: native` | 0, 0 | 0, 0 |
| `mlkem1024_native` | `nc_mlkem build: native` | 0, 0 | 0, 0 |
| `mldsa44_native` | `ML-DSA build: AArch64 Neon` | 0, 0 | 0, 0 |
| `mldsa65_native` | `ML-DSA build: AArch64 Neon` | 0, 0 | 0, 0 |
| `mldsa87_native` | `ML-DSA build: AArch64 Neon` | 0, 0 | 0, 0 |
| `mldsa44_ext_native` | `ML-DSA build: AArch64 Neon` | 0, 0 | 0, 0 |
| `mldsa65_ext_native` | `ML-DSA build: AArch64 Neon` | 0, 0 | 0, 0 |
| `mldsa87_ext_native` | `ML-DSA build: AArch64 Neon` | 0, 0 | 0, 0 |

- **This is the first memcheck run of the AArch64 Neon kernels of mlkem-native and
  mldsa-native in this repository**, which sections 9 and 10 list as missing: no
  secret-dependent branch and no secret-dependent address in key generation,
  encapsulation, both decapsulations, signing and the extended ML-DSA entry points, with
  the markings in place (normal mode), with both compilers. No instruction that Valgrind
  3.28.1 could not execute.
- The targets without the suffix print `nc_mlkem build: portable` and
  `ML-DSA build: portable C` on both architectures and are clean as before, so the portable
  builds keep their evidence on the tree that contains both.
- The targets built on ML-KEM (`hybrid_*`, `hpke_mlkem_768`, `hpke_xwing`,
  `hpke_mlkem1024_p384`, `keys`, `keys_env`) run what the library selects and are among
  the clean targets on both architectures; they do not print the build, so this run does
  not show by itself which one they ran under Valgrind on arm64.
- On x86_64 the same nine targets print `native` and `x86-64 AVX2` and are clean with both
  compilers under Valgrind 3.28.1 (section 9 and 10 have Valgrind 3.20).
- One machine, normal mode only: no strict mode and no marking audit on arm64.
- Run 50977289728 (`main` at `d4206fc`, native ML-KEM only, 99 targets) had given the same
  for the three `mlkem*_native` targets on another Neoverse-N2 job: 0 contexts with both
  compilers.

**The instrumented build has the optimisation level of the release archives.** Earlier
versions of this file and of `tools/release/README.md` said that the instrumented build uses
`-O2` and the release `-O3`. For the release compiler that difference does not exist:
`zig cc` 0.17.1 compiles C at one optimisation level whatever `-O1`, `-O2` or `-O3` it is
given. Measured: `src/mlkem/nc_mlkem.c` compiled for `aarch64-linux-gnu.2.28` and for
`x86_64-linux-gnu.2.28` with each of the three options gives byte-identical object files
(equal SHA-256), and in run 50636325336 `ct_check` built with `-O2 -g` and with `-g -O3
-DNDEBUG` had identical section sizes on both platforms (text 3,582,624 bytes on arm64,
4,641,853 on x86_64) and identical results. What still separates the instrumented build
from the shipped objects is the instrumentation itself (`NC_CT_TESTING`: the markings become
Valgrind client requests) and `-g`. For GCC the level matters, and only `-O2` was run.

### The six GCC findings on arm64

All six targets report the same places in all five runs (at the same addresses in the four
runs on the tree of `169e56f`). The machine code at the reported
addresses was taken from the `ct_check` binary of the job (`tools/ct/ct_disasm.py`, artifact
`ctlogs-linux-arm64-gcc-O2`, files `disasm/sites_code.txt` and one file per function):

| Target | Reported at | What the source does | What GCC 13.3 made of it on arm64 |
|---|---|---|---|
| `aead_aes_gcm` (only with a 13-byte IV, where the first counter block is derived from the hash key) | `nc_aead.c:213` (`:211` on the current `main`), one conditional branch, in `aead_gcm_ctr32` | `for (b = 0; b < 4; b++)` writes four counter blocks with the counter `c + b` | the loop runs on the counter itself: `w13 = c + 4` before the loop, then `add w1, w1, #1; cmp w13, w1; b.ne` |
| `hqc_1`, `hqc_3`, `hqc_5` | `gf.c:117` and `gf.c:130`, one conditional branch each, in `gf_carryless_mul` | `for (i = 0; i < 4; i++)` computes a mask from `tmp1 - i`, where `tmp1` is two bits of a secret field element | the loop counts `tmp1 - i` down and ends on `cmp w1, w4; b.ne`, where `w1 = (a & 3) - 4` was computed before the loop |
| `sdith_cat1_fast`, `sdith_cat1_short` | `ct_rijndael.c:326` (one branch) and `:329`, `:330`, `:331` (three stores), in `aes128_nocarry_ct` | `for (b = 0; b < n; b++)` forms the counter `lo + i + b` and fills three small arrays at index `b` | the loop runs on the counter value: the arrays are addressed as `base - 8*lo` plus `8*counter` (`str x5, [x21, x26, lsl #3]`), and it ends on `cmp x24, x26; b.ne` with both registers holding counter values |

In every case the compiler removed the loop index and kept a variable that the source
derives from it and from a secret (an optimisation called induction-variable elimination).
The branch then compares two values that both contain the secret, and the stores compute
their address from two values that both contain it. Arithmetically the secret cancels: each
loop runs exactly 4 (or `n`) times and each store goes to the same stack slot whatever the
secret is. So these places do **not** make the running time or the memory access pattern
depend on a secret. They are findings all the same, for two reasons: memcheck cannot see
the cancellation, so a build with this compiler cannot be shown clean by this check; and
the property rests on what one compiler version chose to do with a loop, not on the source.

The first row is a finding this file has seen before. GCC 12 on x86_64 did the same to an
earlier form of that loop, and the loop was restructured because of it (section 6); the
comment above the loop in `src/aead/nc_aead.c` describes the fix. GCC 13.3 on arm64
reintroduces the comparison in the restructured loop.

**Fixed on 2026-12-22, and one correction of the table above.** In each of the three loops
the secret operand now passes an optimisation barrier in every iteration (an empty `asm`
statement that hides its value from the optimiser and emits no instruction:
`AEAD_CT_OPAQUE` in `src/aead/nc_aead.c`, `CT_OPAQUE` in `src/hqc/upstream/ref/gf.c`, a new
`SDITH_CT_OPAQUE` in `src/sdith/ct/ct_rijndael.c`). The compiler then cannot treat the
secret-derived value as the same in every iteration, cannot run the loop on it, and keeps
the public counter. The scheme READMEs record the changes to the vendored files.

What the first run with these three changes showed (50990465621, GCC 13.3.0 on a
Neoverse-N2): `aead_aes_gcm`, `hqc_1`, `hqc_3` and `hqc_5` at 0 contexts, and
`sdith_cat1_fast` and `sdith_cat1_short` at **1 context instead of 5**. The four contexts
of the loop (one branch, three stores) were gone. The fifth had been there in every earlier
run and is of another kind, which the table above and the earlier text of this section did
not say: memcheck's "Source and destination overlap in memcpy(0x4ecf860, 0x4ecf860, 143)"
at `vole_expansion.c:744`, in `prover_midsize_to_fullsize_std_vole_ct_ref`, which
`sdith_sign` calls with the same pointer for source and destination. That is a rule of
`memcpy` broken (a copy onto itself), not a branch or an address that depends on a secret;
it shows with GCC on arm64 because that build calls the library function instead of
expanding the copy inline. So the five contexts counted for the two SDitH targets in this
section were four of the loop and one of this copy. The copy is now skipped when the two
pointers, both public, are equal.

The run with all four changes (50995693591, `30592ac` on `main` at `c613cbf`; 105 targets):

| Platform | CPU as reported | Compiler | 0 contexts, exit code 0 | SQIsign (known residual) | Forced implementation not on this processor | Findings |
|---|---|---|---|---|---|---|
| `linux-arm64` | Neoverse-N2 | zig 0.17.1 (clang 22.1.8) | 96 of 105 | 8,289 contexts | 8 | none |
| `linux-arm64` | Neoverse-V3 | GCC 13.3.0 | **96 of 105** (90 before) | 14,641 contexts | 8 | **none** |
| `linux-x86_64` | AMD EPYC 9V74 80-Core Processor | zig 0.17.1 (clang 22.1.8) | 104 of 105 | 9,459 contexts | 0 | none |
| `linux-x86_64` | Intel(R) Xeon(R) 6975P-C | GCC 13.3.0 | 104 of 105 | 14,404 contexts | 0 | none |

No other number changed: the SQIsign context counts are those of every earlier run with
each compiler, and no target that was clean has a context now. The job "ct_check under
Valgrind (linux-arm64, gcc, O2)" passes for the first time. Outputs are unchanged: the
project's `ci` workflow passed on the same commit (run 50995693856): the complete C test
suite with all known-answer tests built with GCC on linux-arm64, the compiler and
architecture of the finding, and with GCC and clang on linux-x86_64 and MinGW GCC on
windows-x86_64, with AddressSanitizer and UndefinedBehaviorSanitizer.

The generated code was read as well. With an aarch64 GCC 13.4.0 (Ubuntu
13.4.0-10ubuntu1.1, `-O2 -g`, the options of `tools/ct/ct_build.sh`), before the change the
three functions show the constructs of the table (`cmp w1, w4; bne` in `gf_carryless_mul`
with `w4 = (a & 3) - i`); after it the loops end on the public counter (`cmp w4, 4`,
`cmp w3, 4` in `gf_carryless_mul`; `cmp x1, 4` in the counter loop of `aead_gcm_ctr32`;
`cmp x19, x28` in `aes128_nocarry_ct`, where `x28` is `b + 1` and `x19` is `n + 1`, and the
three stores are addressed with `x28`). With GCC 15.2.0 for x86_64 the loops of
`gf_carryless_mul` end on `cmpl $4` after the change. With zig 0.17.1 (clang 22.1.8), for
aarch64 and for x86_64, `gf_carryless_mul` has no branch at all before and after (the loops
are unrolled). GCC 13.3 itself, the compiler of the finding, is what the run above checked.

What this does not give: a guarantee for other compilers or versions. The barrier is an
`asm` statement that GCC and clang honour; with a compiler that has neither, the macros are
empty (HQC falls back to `volatile`), and whether such a compiler builds a secret-derived
loop control there has to be checked on its own output.

**The targets built on ML-KEM and ML-DSA now print the build they run** (the gap named
above). In the same run, on arm64 with both compilers: `hybrid_xwing`,
`hybrid_x25519mlkem768`, `hybrid_secp256r1mlkem768`, `hybrid_secp384r1mlkem1024`,
`hpke_mlkem_768`, `hpke_xwing` and `hpke_mlkem1024_p384` print
`nc_mlkem build: native (selected by the library)`; `keys` and `keys_env` print that and
`ML-DSA build: AArch64 Neon (selected by the library)`. All nine are among the clean
targets, so the Neon code of both schemes has run under memcheck inside these protocols as
well. On x86_64 they print `native` and `x86-64 AVX2`.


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
`mlkem_1024_decaps_secret`, `mlkem_1024_decaps_public`), which made 66; an earlier version
of this section still said 62 for the harness as a whole. On 2026-12-20 twelve controls
were added with the arm64 work (section 5e): four for ML-KEM decapsulation that make both
classes reject or both accept, and eight null controls (two for ML-KEM, one for UOV, five
for the symmetric targets of `nc_aead` and `nc_kdf`). That made 78; the four `_native` targets of ML-DSA (section 10) made 82, six targets that came with the
hardware code of `nc_aead` and `nc_hash` (`aead_aes_gcm_encrypt_long_hw`, `aead_aes_gcm_decrypt_long_hw`, `hash_sha256`,
`hash_sha256_hw`, `kdf_hmac_sha256_hw`, `kdf_hkdf_sha256_hw`) made 88, and five
two-fixed-values controls (section 5e) were added on 2026-12-22, making 93; SLH-DSA-SHA2-128f signing on the hardware SHA-256
compression and four controls for the two SLH-DSA targets (section 13) made 98. **The harness has 98 targets** (the
entries of the table `TARGETS` in `tests/ct/dudect.c`; `ct_dudect list` prints them). Where
this file says 62, it describes a run of the harness of commit `cc7e61f`; where it says 66,
70 or 73, one of the runs of section 5e, which lists the count of each. A target prepares 17 secrets, one fixed (class 0) and a pool of 16 random ones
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
all targets at the level `thorough`. When this section was written there was no timing
measurement of any kind on arm64 (Linux, Windows, macOS) and none on macOS x86_64. Since
2026-12-20 there is: Valgrind on `linux-arm64` in section 1a, dudect on the three arm64
platforms and on `macos-x86_64` in section 5e, all on shared runners.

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

These are running times, not a leakage measurement. Under qemu-aarch64 four of the twelve
parameter sets of the FAEST test passed in 50 minutes before the run was stopped. Since
2026-12-20 the generic path has been run on arm64 processors: the four FAEST targets of
`ct_check` under Valgrind (0 contexts, section 1a) and `faest_128f_sign` in dudect (400
samples per run, max|t| 0.68 to 1.71 on the three arm64 platforms in run 50640696661,
section 5e). The medians of that run are the first measured FAEST-128f signing times on
arm64 processors: 0.40 s on the Neoverse-N2 under Linux and 0.65 s on the M1, both with the
generic AES, and 0.036 s on the Windows arm64 runner, which uses the AES of the operating
system.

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

### 5e. arm64, and all six platforms on GitHub-hosted runners (2026-12-20)

**Which ML-KEM code these runs measured.** Every run of this section up to and including
50972937536 was made on a tree without the native ML-KEM build (section 9; the runs with it
are in the subsection "The native builds of ML-KEM and ML-DSA"): what the ML-KEM,
HPKE and hybrid targets measured here is the portable C build of mlkem-native. Since that
build was added, the same targets run the native build wherever the processor has it (AVX2
on the x86_64 runners, Neon on the arm64 runners), so the ML-KEM results of this section
describe the code that the library now uses only with `NC_CPU_DISABLE` or on a processor
without those instructions.

Until 2026-12-20 `tests/ct/dudect.c` read time with `rdtscp` only and could not be built for
arm64. It now has a time source for arm64 Linux, macOS and Windows, and the workflow
`.github/workflows/ct-evidence.yml` builds `ct_dudect` with the release compiler and the
release options for all six platforms (`tools/ct/dudect_build.sh`) and runs it on a runner
of each. This section says which time source each platform uses and why, what the coarser
arm64 counters do to the test, what a result from these machines can show, and what was
measured.

**The x86 measurement is unchanged.** The time source is `lfence; rdtscp; lfence` as before,
and the default measurement loop is the same sequence of instructions. This was compared in
the machine code, old source (commit `169e56f`) against new, for three compilers: with MinGW
GCC 13.2 (`-O3 -DNDEBUG`) the loop is identical, operands included (48 instructions); with
zig for `x86_64-linux-gnu` it is the same 47 instructions with other registers or stack
slots in 5 of them, none inside the timed region; with zig for `x86_64-windows-gnu` the same
46 instructions with other registers in 10 of them. (The compiler allocates registers for
the whole of `main`, so any code added there can move them.) New on x86 are the sub-command
`ct_dudect timer`, the option `prime=1` described below, which has a copy of the loop of
its own, the targets added below, and one behaviour: an unknown word after the level is now
an error (exit code 2) instead of being ignored. A short run of the new program on the
development machine (Windows 11 x86_64, MinGW GCC 13.2, level `quick`, other builds running,
so a check that it works and not a measurement) gave `ascon_aead128` 1.20 and 1.32 with
`prime=1`, `mlkem_768_decaps_secret` 0.90, `mlkem_768_decaps_null` 2.52 with `prime=1`, and
`mlkem_768_decaps_public` 23.15, flagged as it has to be.

#### The time source per platform

`ct_dudect timer` prints the frequency of the time source and measures it: one million
consecutive readings, the greatest common divisor of the differences (the step the counter
really advances by), the smallest difference, and the cost of one reading. On arm64
`ct_dudect timer probe` also tries the alternatives, each under a fault handler. Measured in
run 50640696661 (the machines are in the table further down):

| Platform | Time source chosen | Frequency reported | Measured step | One reading | Alternatives, as measured on the runner |
|---|---|---|---|---|---|
| `linux-arm64` | `cntvct_el0`, read as `isb; mrs; isb` | `cntfrq_el0` = 1,000,000,000 | 8 ns: the counter is scaled to 1 GHz and advances in steps of 8 (Neoverse-N2; 4 ns on the Neoverse-V3 of run 50660430535) | 34.5 ns | `pmccntr_el0` (cycle counter) at EL0: SIGILL. `perf_event_open` for the cycle counter: refused for a normal user (the runner has `perf_event_paranoid` = 4 and `perf_user_access` = 0), available to root. `clock_gettime(CLOCK_MONOTONIC_RAW)`: the same counter behind a function call (clocksource `arch_sys_counter`), same step, 35.9 ns per reading |
| `macos-arm64` | `mach_absolute_time()`, in its own ticks | 24,000,000 (`mach_timebase_info` 125/3) | 1 tick = 41.67 ns | 14.6 ns; 65 % of consecutive readings are equal | `mrs cntvct_el0` at EL0: readable, the same 24 MHz counter (`cntfrq_el0` = 24,000,000). `pmccntr_el0`: SIGILL. `clock_gettime(CLOCK_UPTIME_RAW)`: the same counter converted to nanoseconds, smallest step 41 ns, 27.6 ns per reading |
| `windows-arm64` | `QueryPerformanceCounter()` | `QueryPerformanceFrequency` = 10,000,000 | 1 tick = 100 ns | 29.3 ns; 73 % of consecutive readings are equal | `mrs cntvct_el0` at EL0: readable (`cntfrq_el0` = 1,000,000,000). `mrs pmccntr_el0` at EL0: readable and counting |
| x86_64, all three | `rdtscp` between two `lfence` | not determined (ticks of the time-stamp counter) | 1 or 2 ticks | 49 to 87 ticks | not probed |

Why these, with the primary sources:

- **Linux.** The kernel enables reads of the virtual counter at EL0 unless it has to work
  around a counter erratum of the processor, and in that case it traps the read and
  emulates it, so the instruction works either way (`arch_counter_set_user_access` in
  `drivers/clocksource/arm_arch_timer.c`: "Enable user access to the virtual counter if it
  doesn't need to be workaround"; `cntvct_read_handler` and `cntfrq_read_handler` in
  `arch/arm64/kernel/traps.c`). The kernel's own vDSO reads the counter the same way. The
  cycle counter of the PMU would be the closer counterpart of the TSC (it counts cycles: the
  probe run as root saw about 3.4 cycles per nanosecond), but it is not available without
  privilege: direct reads are refused, user-space access to the PMU needs
  `kernel.perf_user_access=1` (`Documentation/arch/arm64/perf.rst`), and `perf_event_open`
  fails with EACCES for a normal user on the runner, whose `perf_event_paranoid` is 4 (the
  kernel documentation, `Documentation/admin-guide/sysctl/kernel.rst`, describes the values
  −1 to 2; the distribution's kernel adds stricter ones).
  A test that only works after changing system settings as root is not what a harness
  should depend on, and through `read()` every reading would cost a system call.
  `clock_gettime` adds a function call and a conversion to the same counter and gains
  nothing.
- **macOS.** `mach_absolute_time()` is the documented interface to the counter
  (Apple, "Addressing architectural differences in your macOS code": "Always apply timebase
  information to values you receive from `mach_absolute_time`"). Its implementation reads
  `cntvct_el0` in user mode behind an `isb` of its own, or a self-synchronising variant of
  the register, and adds an offset from the commpage (xnu,
  `libsyscall/wrappers/mach_absolute_time.s`: "isb // Prevent speculation on CNTVCT across
  calls"). Reading `cntvct_el0` directly works on the runner but is not a documented
  interface on macOS, and it is the same counter. The ticks are used as they come: a sample
  is an exact number of counter steps, with no conversion by 125/3 that would make the steps
  uneven (41 and 42 ns).
- **Windows.** Microsoft documents `QueryPerformanceCounter` as the interface for interval
  measurement and discourages reading processor counters directly ("Acquiring
  high-resolution time stamps"); on Arm it is based on the Generic Timer, and "when running
  under a hypervisor that implements the hypervisor version 1.0 interface (or always in some
  newer versions of Windows), the performance counter frequency is fixed to 10 MHz". That
  is what the runner shows: 100 ns per step, the coarsest of the three. The alternative is
  real and close, and it is an open choice: Microsoft's ARM64 ABI description says that
  Windows configures the cycle counter `PMCCNTR_EL0` "to be readable at any exception level,
  including user mode", the probe confirms it on the runner, and a cycle counter is what
  this test wants. Against it: the same page says "you shouldn't be using the cycle counter"
  for anything that needs a known frequency, the time-stamp page says "it is not advised to
  use this register to obtain timestamps", it is a counter per processor (the program is not
  pinned on Windows), and whether a given virtual machine exposes it is not guaranteed.
  `cntvct_el0` is readable too, but nothing in Microsoft's documentation says a program may
  rely on that.
- **Barriers.** A read of `cntvct_el0` is not ordered with respect to the instructions
  around it: without a barrier the processor may execute it early. The kernel's read is
  `isb; mrs cntvct_el0` for that reason (`__arch_counter_get_cntvct` in
  `arch/arm64/include/asm/arch_timer.h`; the vDSO source says "the isb is required to
  prevent that the counter value is speculated"). The harness uses `isb; mrs cntvct_el0;
  isb`: the first `isb` keeps the read from running ahead of the code before it, the second
  keeps the timed code from starting before the read, which is what the two `lfence` around
  `rdtscp` do. On macOS and Windows the barrier is inside the system's function. On
  processors with the ECV extension the kernel uses the self-synchronising register
  `CNTVCTSS_EL0` instead of the `isb`; the harness does not, the `isb` form works everywhere.

#### What a coarse counter does to the test, and batching

A TSC step is a fraction of a nanosecond. The arm64 steps above are tens of nanoseconds to
100 ns, as long as tens to hundreds of instructions. The shortest targets (Ascon-AEAD128
and ChaCha20-Poly1305: 0.34 to 0.60 microseconds per call) then last only a handful of
steps, and a sample is a small integer.

That does not make the statistics wrong. A sample is the difference of two readings; as
long as the start of a sample is not locked to the counter, the rounding error of that
difference has mean zero and a standard deviation of about 0.41 step, the same in both
classes. Welch's test compares means, so the rounding adds noise and no bias. Two things
are lost: sensitivity (the noise of a 4-step sample is dominated by rounding), and the
percentile crops, which have almost nothing to separate when a sample takes one of three
or four values.

On arm64 a sample is therefore the time of `batch` consecutive calls of the operation with
the same secret. `batch` is calibrated per target before the measurement, on the fixed
secret only (so it is the same number for both classes): the smallest power of two for
which the batch lasts at least 512 counter steps, which bounds the rounding error at 0.08 %
of a sample. Targets that last 512 steps on their own run with `batch = 1`, exactly as on
x86; that is the case for 43 to 56 of the 73 targets of run 50640696661, depending on the
platform (table below). `ct_dudect <target> <level> batch=1` switches batching off.

What batching does to the sensitivity, per sample of `batch` = N:

- A difference of d per call becomes N·d per sample, the timing noise of the calls grows
  with √N, and the cost of reading and rounding does not grow. A difference in the **amount
  of work** (instructions executed, loop counts) is detected at least as well as with N
  single samples.
- Calls 2 to N of a batch repeat the call before them with the same secret, so caches and
  branch predictors are already trained on that secret. A difference that exists only on
  the **first call after the secret changed** (a misprediction or a cache miss caused by
  the new value) is diluted by 1/N.
- The sum of N calls hides differences in the **shape** of the distribution (same mean,
  other spread) that the crops could otherwise pick up.
- An interrupt hits a batch N times as often as a single call, so more samples fall into
  the slow tail that the crops remove.

Because of the second point the arm64 runs are made both ways: once with batching and once
with `batch=1`, where the short targets are measured with a few steps per sample.

#### What a result from a shared runner can and cannot show

The runners are virtual machines on shared hosts. Other tenants use the same caches, memory
bandwidth and, depending on the host, the sibling hardware threads; the hypervisor moves
virtual CPUs; the processor model is not fixed (in the runs below the label `ubuntu-24.04`
got five different processor models, `windows-2022` two and `ubuntu-24.04-arm` two). The
program is pinned to one CPU on Linux only.

- **It can show a gross difference**, of the size the public-data targets have (thousands
  of nanoseconds on a 30-microsecond call, max|t| in the hundreds): those are flagged on
  every platform in every run.
- **It can show that a flag is reproducible or not**, because every run is repeated and the
  inputs are deterministic (same keys, same class sequence in every run of a target).
- **It cannot show the absence of a small difference.** A disturbance from outside lands on
  both classes alike and mostly costs sensitivity, but the sample sizes of the level
  `normal` are small to begin with (200 to 20,000).
- **A flag on such a machine is not by itself a finding**, and the null controls below show
  how large a flag these machines produce with no difference in the data at all. A flag has
  to be read against the null control of its family from the same run.
- **For these reasons the dudect jobs do not fail on a flag**, and the workflow must not be
  made a required check. The Valgrind jobs of the same workflow are deterministic and do
  fail on a finding.

A run on a quiet, dedicated machine of each architecture is still owed: there is no arm64
measurement on dedicated hardware.

#### The runs

The workflow ran on every push to the branch of this work, and the harness grew between the
runs because of what they showed, which is why the target counts differ. A pull-request run
builds the head commit merged into the base branch; the last column names that base.

| Run | Head commit | Library tree | dudect targets | What was new | State |
|---|---|---|---|---|---|
| 50629804538 | `1e4a4bb` | base `169e56f` | 66 | first arm64 run; all targets at the level `normal`, twice | complete |
| 50633281482 | `3ae72bf` | base `169e56f` | 70 | `mlkem_*_decaps_secret_rej` and `mlkem_*_decaps_ct`; two passes over the analysis targets at the level `extreme` | stopped by the next push before the `windows-arm64` and `macos-x86_64` jobs had finished |
| 50636325336 | `c8bd6c8` | base `169e56f` | 73 | the ML-KEM and UOV null controls; a third pass and a third run with the first form of priming, on arm64 only | stopped by the next push before the `windows-arm64` job had finished |
| 50640696661 | `5019d5e` | base `169e56f` | 73 | priming in its final form, on all six platforms | complete; **the tables of this section** |
| 50648117602 | `740731f` | base `364b38a` (`main` with the CPU detection module, which `nc_aead` uses) | 78 | null controls for the symmetric targets | complete; see "The repetition on the current `main`" |
| 50660430535 | `5b1ed03` | base `a35433d` | 78 | nothing in the harness; analysis passes at the level `thorough`; other arm64 processors | complete; see "A third complete run, on other arm64 processors" |
| 50953018768 | `096e04a` | base `a35433d` | 78 | nothing; the branch rebased | complete; see "The runs after the FAEST update" |
| 50958713973 | `d9c42a2` | `main` at `366fb97`, with faest-ref 3.1.0; `ct_check` has 96 targets | 78 | `ct_results.py` knows a forced implementation that the processor does not have | complete; see "The runs after the FAEST update" and section 1a |
| 50965550252 | `badce7a` | `main` at `366fb97` | 78 | nothing (documentation) | complete, the macos-arm64 job at its second attempt; see "Run 50965550252" |
| 50972937536 | `0e44a6a` | `main` at `183adc1` | 78 | the workflow also starts for changes under `src/` | complete; see "The native builds of ML-KEM and ML-DSA" |
| 50977289728 | `31f7272` | `main` at `d4206fc`, with the native ML-KEM build; 99 `ct_check` targets | 78 | `ct_results.py` knows the native ML-KEM targets | complete except for the files of the macos-x86_64 job; see there |
| 50981586864 | `36d0294` | `main` at `66758a4`, with the native ML-KEM and ML-DSA builds; 105 `ct_check` targets | 82 | the eight ML-DSA-65 signing targets in the analysis passes | complete; see there and section 1a |
| 50986576548 | `321b795` | `main` at `66758a4` | 82 | nothing (documentation) | complete; not evaluated in this document |
| 50990465621 | `a2e0dad` | `main` at `c613cbf`, with the three loops of section 1a changed | 82 | **priming is the default**; `ct_check` prints the builds of the hybrid, HPKE and `keys` targets | complete; see "The runs with priming as the default" |
| 50995693591 | `30592ac` | the same with the `memcpy` of SDitH changed | 82 | nothing | complete; see there and section 1a |
| 51015260371 | `0e51bf1` | `main` at `d7053c0` | 82 | nothing (documentation) | complete; not evaluated in this document |
| 51025598745 | `b35a4d5` | `main` at `c0bdb35`, with the Arm DIT entry wrappers (section 12) | 87 | the five two-fixed-values controls; the DIT tests | complete except for the macos-x86_64 job when this was written; see "Two fixed values per class" and section 12 |

(One more run, 50633140142, started no job: the workflow file of commit `0116b3d` had a
duplicated key and GitHub rejected it; the next commit removed it.)

The head commits are named as they were when the runs were made. The branch was rebased onto
`main` several times afterwards, to keep the history linear, so the same commits now have other
identifiers, with the same subjects in the same order; the run pages on GitHub keep the
identifiers of the table.

#### The machines of run 50640696661

All binaries: `ct_dudect` built on the runner by `tools/ct/dudect_build.sh` with zig 0.17.1
(clang 22.1.8) and the options of the release build, from the head commit `5019d5e` merged
into `169e56f`. "CPU" is what the system reported. Every runner is a virtual machine.

| Platform | Runner label and image | CPU as reported | System | Pinned |
|---|---|---|---|---|
| `linux-arm64` | `ubuntu-24.04-arm`, 20261213.212.1 | Neoverse-N2, 4 CPUs | Ubuntu 24.04.5, Linux 7.0.0-1020-azure | `taskset -c 2` |
| `macos-arm64` | `macos-15`, 20261215.0602.1 | Apple M1 (Virtual), 3 CPUs | macOS 15.8.3 | no |
| `windows-arm64` | `windows-11-arm`, 20261213.244.1 | Cobalt 100, 4 cores | Windows 11 Enterprise 10.0.26200 | no |
| `linux-x86_64` | `ubuntu-24.04`, 20261129.29.1 | Intel(R) Xeon(R) 6975P-C, 4 CPUs | Ubuntu 24.04.5, Linux 7.0.0-1018-aws | `taskset -c 2` |
| `windows-x86_64` | `windows-2022`, 20261213.394.1 | AMD EPYC 7763 64-Core Processor, 4 logical processors | Windows Server 2022 Datacenter 10.0.20348 | no |
| `macos-x86_64` | `macos-15-intel`, 20261215.0925.1 | Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz, 4 CPUs | macOS 15.8.3 | no |

#### All 73 targets at the level `normal`

max|t| of three runs per platform, in this order: run 1 with the defaults (on arm64 with
batching); run 2 on arm64 with `batch=1`, on x86_64 a repetition of run 1; run 3 with
`prime=1` (explained below). Bold: above 4.5. The samples per target are the same on every
platform. Run 50640696661.

| Target | Samples | `linux-arm64` | `macos-arm64` | `windows-arm64` | `linux-x86_64` | `windows-x86_64` | `macos-x86_64` |
|---|---|---|---|---|---|---|---|
| `aead_aes_gcm_encrypt` | 20,000 | 1.57 / 1.14 / 0.86 | 1.79 / 0.65 / 1.27 | 3.76 / 0.72 / 1.76 | 2.15 / 1.03 / 1.70 | **7.54** / **6.16** / 1.39 | 2.93 / 2.54 / 0.89 |
| `aead_aes_gcm_decrypt` | 20,000 | 1.15 / 1.36 / 0.41 | 1.04 / 2.06 / 1.35 | 1.36 / 0.55 / 1.15 | 1.48 / 1.65 / 2.21 | **5.89** / **20.35** / **9.64** | 1.08 / 1.45 / 2.18 |
| `aead_aes_gcm_reject` | 20,000 | 1.22 / 1.06 / 1.65 | 1.38 / 2.15 / 2.08 | 1.38 / 0.69 / 1.42 | 1.76 / 0.90 / 1.24 | **14.76** / **25.51** / 1.38 | 1.74 / 1.20 / 3.45 |
| `aead_chacha20_poly1305_encrypt` | 20,000 | 1.64 / 0.93 / 1.91 | 3.56 / 1.25 / 0.82 | 3.31 / 1.83 / 1.31 | 1.21 / 1.43 / 1.60 | **8.94** / **7.36** / 2.79 | 1.16 / 1.28 / 1.60 |
| `aead_chacha20_poly1305_decrypt` | 20,000 | 2.24 / 0.75 / 1.09 | 1.12 / 2.97 / 1.10 | 1.58 / 1.21 / 1.13 | 1.30 / 2.16 / 2.35 | 2.36 / 3.53 / 3.70 | 1.34 / 1.50 / 1.52 |
| `aead_aes_kw_wrap` | 20,000 | 2.24 / **5.23** / 1.57 | 2.36 / 1.94 / 1.42 | 1.55 / 1.32 / 1.75 | 1.01 / 0.77 / 1.25 | **8.96** / 1.63 / **24.13** | 1.65 / 2.55 / 0.94 |
| `aead_aes_kw_unwrap` | 20,000 | 1.68 / 1.59 / 0.86 | 2.05 / 1.45 / 0.97 | 1.80 / 2.32 / 1.66 | 1.70 / 2.33 / 2.46 | **8.20** / **12.21** / 2.83 | 2.26 / 2.22 / 0.53 |
| `aead_aes_gcm_encrypt_hw` | 20,000 | 1.28 / 0.92 / 1.22 | 1.87 / 1.30 / 1.45 | 1.21 / 1.52 / 1.61 | 2.27 / 1.86 / 1.43 | 1.20 / 0.77 / 1.51 | 1.64 / 1.55 / 1.68 |
| `aead_aes_gcm_decrypt_hw` | 20,000 | 0.96 / 0.98 / 1.32 | 0.46 / 1.82 / 2.24 | 2.12 / 0.93 / 1.88 | 3.58 / 1.14 / 0.72 | 3.29 / **4.56** / 0.84 | 1.63 / 1.79 / 1.56 |
| `aead_aes_gcm_reject_hw` | 20,000 | 1.04 / 2.00 / 1.60 | 1.93 / 2.07 / 0.84 | 0.98 / 0.97 / 1.29 | 1.22 / 1.02 / 2.26 | **5.09** / **8.06** / 1.33 | 1.82 / 0.90 / 1.20 |
| `aead_aes_kw_wrap_hw` | 20,000 | 1.97 / 1.67 / 0.96 | 1.11 / 1.38 / 2.85 | 1.07 / 0.53 / 1.12 | 1.54 / 0.61 / 1.44 | 1.37 / 0.26 / 1.40 | 1.93 / 0.63 / 1.11 |
| `aead_aes_kw_unwrap_hw` | 20,000 | 1.95 / 1.11 / 1.13 | 2.15 / 1.14 / 2.12 | 1.92 / 0.79 / 0.82 | 1.56 / 1.66 / 2.31 | 1.27 / 1.88 / 2.51 | 0.83 / 2.60 / 0.89 |
| `rijndael256` | 20,000 | 1.31 / 1.26 / 2.22 | 1.64 / 2.92 / 3.44 | 1.13 / 1.87 / 0.26 | 3.10 / 1.87 / 1.08 | 1.42 / 1.58 / 1.29 | 1.78 / 1.35 / 1.10 |
| `hctr2_aes256` | 20,000 | 1.03 / 1.55 / 0.64 | 1.87 / 1.40 / 2.58 | 1.64 / 1.85 / 2.08 | 1.79 / 0.63 / 2.32 | 4.05 / 1.25 / **4.74** | 1.39 / 1.71 / 2.15 |
| `wgcm` | 20,000 | 1.59 / 1.23 / 1.01 | 1.29 / 1.49 / 1.39 | 2.13 / 2.04 / 1.15 | 1.02 / 2.22 / 1.45 | 3.28 / 0.96 / 1.31 | 1.03 / 0.59 / 1.98 |
| `ascon_aead128` | 20,000 | 0.99 / 1.47 / 0.52 | 2.09 / 0.88 / 2.04 | 0.66 / 1.52 / 1.35 | 0.63 / 0.35 / 1.66 | 1.86 / 1.38 / 0.92 | 1.53 / 2.28 / 1.41 |
| `kdf_hmac_sha256` | 20,000 | 2.56 / 0.93 / 0.76 | 2.36 / 1.28 / 1.11 | 1.34 / 1.15 / 2.44 | 0.98 / 1.58 / 1.39 | 2.09 / 0.83 / 3.06 | 1.25 / 1.23 / 2.12 |
| `kdf_hmac_sha3_256` | 20,000 | 2.40 / 2.34 / 1.07 | 1.06 / 1.03 / 1.42 | 0.81 / 2.33 / 1.28 | 1.73 / 0.71 / 0.41 | 1.99 / 0.99 / 1.65 | 1.33 / 0.99 / 2.44 |
| `kdf_hmac_verify` | 20,000 | 2.50 / 1.37 / 1.31 | 1.40 / 1.19 / 1.62 | 1.08 / 0.77 / 1.26 | 1.84 / 1.41 / 1.57 | 1.48 / 1.68 / 2.13 | 1.62 / 1.18 / 1.62 |
| `kdf_hkdf_sha256` | 20,000 | 2.33 / 1.52 / 1.46 | 1.74 / 0.83 / 1.29 | 2.24 / 1.41 / 1.13 | 1.82 / 1.32 / 0.77 | **11.57** / 1.16 / **10.04** | 1.92 / 1.48 / 2.35 |
| `mlkem_768_decaps` | 10,000 | **148.2** / **148.5** / **147.9** | **71.17** / **89.40** / **89.77** | **117.2** / **158.1** / **117.4** | **89.96** / **86.96** / **90.85** | **127.7** / **127.0** / **125.0** | **186.5** / **56.33** / **155.9** |
| `mlkem_768_decaps_valid` | 10,000 | **146.5** / **146.7** / **146.4** | **70.40** / **85.72** / **82.10** | **112.9** / **151.8** / **112.0** | **89.47** / **89.62** / **89.28** | **124.2** / **124.7** / **125.5** | **172.6** / **54.31** / **113.7** |
| `mlkem_768_decaps_reject` | 10,000 | 0.49 / 2.01 / 1.57 | 1.62 / 1.00 / 1.27 | 2.67 / 2.84 / 1.73 | 0.90 / 1.04 / 1.18 | 1.39 / 1.46 / 2.28 | 1.67 / 1.50 / 0.97 |
| `mlkem_768_decaps_secret` | 10,000 | **6.23** / **5.65** / 1.18 | 1.65 / 0.63 / 2.09 | 2.58 / 2.81 / 0.43 | 2.71 / 2.86 / 1.00 | 0.95 / 1.34 / 1.74 | 1.71 / 1.33 / 1.09 |
| `mldsa_65_sign` | 2,000 | 1.51 / 1.55 / 1.51 | 1.08 / 1.43 / 1.54 | 1.44 / 1.56 / 1.49 | 1.53 / 1.54 / 1.51 | 1.58 / 1.66 / 1.58 | 1.23 / 1.12 / 1.05 |
| `slhdsa_sha2_128f_sign` | 200 | 1.90 / 1.52 / 2.28 | 1.19 / 1.71 / 1.52 | 0.85 / 1.48 / 1.91 | 2.40 / 0.81 / 0.47 | 1.77 / 1.10 / 1.08 | 1.45 / 1.39 / 0.79 |
| `hqc_1_decaps` | 2,000 | 2.37 / 0.91 / 1.28 | 1.11 / 1.70 / 1.40 | 1.45 / 0.97 / 1.42 | 1.58 / 2.68 / 2.23 | 1.10 / 2.38 / 0.98 | 1.95 / 1.62 / 1.49 |
| `mayo_1_sign` | 2,000 | 1.39 / 1.17 / 0.95 | 1.98 / 1.23 / 1.25 | 1.56 / 2.12 / 1.99 | 1.07 / 1.90 / 1.09 | 1.32 / 0.62 / 1.95 | 1.34 / 1.02 / 1.55 |
| `snova_i_k_sign` | 2,000 | 1.87 / 1.13 / 0.75 | 0.53 / 1.58 / 1.49 | 1.08 / 0.87 / 1.87 | 1.69 / 1.48 / 2.40 | 1.32 / 0.72 / 2.17 | 1.10 / 1.99 / 1.78 |
| `uov_ip_sign` | 1,000 | 3.88 / 4.26 / 1.52 | 2.56 / 1.16 / 2.14 | **8.04** / **8.46** / 4.42 | 2.81 / 1.51 / 0.80 | 3.83 / 0.95 / 1.32 | 1.47 / 1.93 / 1.92 |
| `qruov_sign` | 400 | **4.56** / 3.00 / 3.17 | 1.30 / 1.84 / 2.39 | 2.27 / 4.47 / 4.32 | 2.63 / 1.75 / 1.06 | 1.51 / 0.86 / 1.86 | 2.24 / 1.93 / 0.97 |
| `faest_128f_sign` | 400 | 0.96 / 0.73 / 1.42 | 0.68 / 1.33 / 1.09 | 1.02 / 0.96 / 1.71 | 1.79 / 1.18 / 1.48 | 1.73 / 2.16 / 1.65 | 1.19 / 2.99 / 0.81 |
| `mqom_sign` | 400 | 1.37 / 2.03 / 1.98 | 1.16 / 2.04 / 2.24 | 0.53 / 0.66 / 0.72 | 1.44 / 1.11 / 0.61 | 1.31 / 1.83 / 1.23 | 1.02 / 0.68 / 0.51 |
| `sdith_sign` | 400 | 1.93 / 1.13 / 0.61 | 1.58 / 1.37 / 2.08 | 1.79 / 0.99 / 1.93 | 1.53 / 0.94 / 1.02 | 0.94 / 1.34 / 2.00 | 1.46 / 1.40 / 1.29 |
| `sqisign_sign` | 200 | 0.92 / 1.85 / 0.92 | 1.67 / 0.99 / 0.97 | 1.20 / 1.97 / 1.12 | 1.86 / 1.73 / 1.75 | 1.80 / 1.80 / 1.99 | 0.90 / 1.35 / 1.34 |
| `wgcm_decrypt` | 20,000 | 1.09 / 2.78 / 1.59 | 1.97 / 0.76 / 1.25 | 1.42 / 3.47 / 2.07 | 1.54 / 1.46 / 1.63 | 1.82 / 1.02 / 1.63 | 1.33 / 2.32 / 1.02 |
| `ascon_aead128_ex_enc` | 20,000 | 0.93 / 1.74 / 1.11 | 1.33 / 1.85 / 1.57 | 1.50 / 1.37 / 1.66 | 1.61 / 1.56 / 1.42 | 0.93 / 1.33 / 1.71 | 2.86 / 0.86 / 1.66 |
| `ascon_aead128_ex_dec` | 20,000 | 1.33 / 0.99 / 2.06 | 1.33 / 1.07 / 1.58 | 1.43 / 0.27 / 2.04 | 1.46 / 0.97 / 2.09 | 1.18 / 0.96 / 1.16 | 1.87 / 1.85 / 1.86 |
| `hqc_1_keygen` | 2,000 | 1.13 / 0.56 / 1.95 | 1.25 / 1.60 / 0.87 | 1.31 / 1.72 / 0.98 | 1.73 / 1.82 / 1.78 | 0.66 / 1.03 / 2.13 | 1.62 / 1.63 / 1.62 |
| `qruov_q7_sign` | 400 | 3.51 / 1.50 / **5.98** | 1.14 / 1.73 / 1.78 | 1.56 / 1.14 / 2.42 | 1.83 / 1.36 / 1.18 | 1.33 / 1.02 / 0.87 | 0.49 / 1.46 / 2.02 |
| `mldsa_65_hash_sign_digest` | 2,000 | 1.27 / 1.50 / 1.28 | 1.82 / 1.58 / 1.26 | 1.24 / 1.63 / 1.25 | 1.57 / 1.54 / 1.48 | 1.57 / 1.45 / 1.48 | 1.49 / 1.49 / 1.51 |
| `mldsa_65_sign_extmu` | 2,000 | 1.72 / 2.40 / 1.71 | 1.77 / 2.31 / 1.70 | 1.71 / 2.38 / 1.76 | 2.39 / 2.16 / 2.25 | 2.34 / 2.25 / 2.24 | 2.28 / 1.63 / 1.21 |
| `mldsa_65_sign_ctx_det` | 2,000 | 1.37 / 0.94 / 1.25 | 1.20 / 1.04 / 1.29 | 1.18 / 0.99 / 1.17 | 1.08 / 0.91 / 0.98 | 1.14 / 1.00 / 0.88 | 0.72 / 1.19 / 1.19 |
| `x25519_shared_secret` | 2,000 | 1.56 / 1.75 / 0.78 | 1.55 / 1.89 / 0.99 | 1.84 / 1.23 / 3.43 | 1.11 / 1.26 / 1.16 | 1.29 / 1.31 / 1.43 | 0.88 / 0.81 / 1.13 |
| `x25519_public_from_private` | 2,000 | 1.42 / 2.38 / 2.60 | 2.21 / 2.35 / 1.33 | 2.12 / 0.93 / 1.58 | 1.08 / 0.85 / 2.52 | 0.63 / 1.05 / 1.46 | 1.63 / 2.71 / 1.40 |
| `ecdh_p256_shared_secret` | 1,000 | 1.84 / 1.46 / 1.14 | 2.21 / 1.75 / 2.14 | 1.42 / 1.50 / 1.96 | 1.27 / 0.78 / 1.15 | 1.52 / 2.19 / 1.65 | 0.98 / 2.31 / 1.02 |
| `ecdh_p256_public_from_private` | 1,000 | 1.46 / 0.86 / 1.04 | 1.82 / 0.89 / 1.74 | 1.51 / 1.28 / 1.19 | 1.10 / 1.04 / 1.36 | 1.25 / 1.34 / 2.12 | 3.04 / 2.23 / 1.70 |
| `ecdh_p384_shared_secret` | 400 | 1.84 / 1.07 / 1.83 | 1.89 / 1.49 / 1.93 | 1.22 / 2.48 / 2.06 | 1.82 / 1.29 / 0.81 | 2.04 / 1.87 / 1.84 | 1.94 / 2.51 / 1.68 |
| `ecdh_p384_public_from_private` | 400 | 0.55 / 1.88 / 0.92 | 1.73 / 1.52 / 1.11 | 1.34 / 0.68 / 1.39 | 0.72 / 0.71 / 2.25 | 1.42 / 2.68 / 0.97 | 1.02 / 1.70 / 0.65 |
| `hpke_x25519_open` | 1,000 | 1.54 / 1.19 / 1.08 | 0.37 / 0.73 / 1.31 | 2.05 / 0.61 / 1.82 | 1.49 / 1.48 / 1.52 | 1.24 / 1.53 / 1.23 | 2.74 / 0.81 / 3.00 |
| `hpke_mlkem_768_open` | 1,000 | **58.06** / **60.60** / **60.98** | **39.39** / **36.69** / **37.57** | **54.49** / **57.40** / **58.48** | **29.79** / **32.19** / **28.51** | **48.50** / **48.64** / **46.41** | **34.12** / **31.99** / **38.49** |
| `hybrid_xwing_decaps` | 1,000 | **54.87** / **49.80** / **60.05** | **39.10** / **34.80** / **28.67** | **54.05** / **48.86** / **51.33** | **23.66** / **25.96** / **20.74** | **45.18** / **44.09** / **45.38** | **19.58** / **25.97** / **24.60** |
| `hybrid_xwing_decaps_valid` | 1,000 | **25.46** / **53.14** / **27.23** | **15.42** / **34.17** / **15.42** | **23.43** / **51.60** / **27.03** | **26.75** / **25.22** / **21.11** | **48.18** / **45.15** / **47.89** | **31.29** / **14.54** / **34.05** |
| `hybrid_x25519mlkem768_decaps_valid` | 1,000 | **35.61** / **41.84** / **34.07** | **27.64** / **35.24** / **29.58** | **38.23** / **47.28** / **39.11** | **24.29** / **26.40** / **23.00** | **39.97** / **40.53** / **38.65** | **33.28** / **17.19** / **44.44** |
| `mlkem_768_decaps_public` | 10,000 | **140.9** / **142.9** / **138.4** | **89.74** / **94.02** / **89.71** | **113.7** / **150.7** / **113.0** | **91.44** / **90.05** / **85.07** | **128.5** / **125.3** / **128.8** | **200.1** / **106.3** / **157.1** |
| `hpke_mlkem_768_open_secret` | 1,000 | 2.54 / 2.43 / 1.83 | 0.79 / 1.59 / 1.56 | 1.10 / 1.41 / 1.43 | 1.16 / 2.17 / 2.33 | 1.72 / 1.82 / 1.29 | 1.03 / 1.72 / 1.47 |
| `hpke_mlkem_768_open_secret_z` | 1,000 | 2.45 / 2.03 / 0.62 | 1.30 / 0.66 / 1.00 | 1.71 / 1.55 / 1.68 | 1.56 / 1.42 / 1.13 | 2.41 / 1.35 / 2.04 | 2.09 / 1.47 / 1.60 |
| `hybrid_xwing_decaps_secret` | 1,000 | 0.70 / 1.77 / 1.99 | 0.64 / 1.91 / 1.74 | 2.53 / 0.99 / 1.61 | 1.89 / 1.63 / 2.38 | 1.34 / 1.72 / 0.78 | 2.05 / 2.89 / 1.92 |
| `hybrid_xwing_decaps_valid_secret` | 1,000 | 0.48 / 1.05 / 0.97 | 1.72 / 1.76 / 1.18 | 1.71 / 3.66 / 1.31 | 0.88 / 1.55 / 1.10 | 1.58 / 1.14 / 0.71 | 0.78 / 1.67 / 0.79 |
| `hybrid_x25519mlkem768_decaps_valid_secret` | 1,000 | 2.16 / 0.75 / 2.29 | 1.67 / 1.64 / 0.77 | 0.28 / 0.97 / 1.35 | 1.68 / 1.39 / 1.27 | 0.80 / 1.23 / 2.18 | 1.56 / 1.07 / 0.65 |
| `hpke_mlkem1024_p384_open` | 1,000 | **98.51** / **89.99** / **92.91** | **40.41** / **28.19** / **31.85** | **59.52** / **62.19** / **55.19** | **21.71** / **24.87** / **15.40** | **33.71** / **38.01** / **32.68** | 1.59 / **4.97** / **4.63** |
| `hpke_mlkem1024_p384_open_secret` | 1,000 | 1.96 / 1.16 / 1.94 | 1.12 / 0.73 / 2.04 | 1.97 / 2.08 / 1.88 | 2.03 / 1.92 / 1.92 | 1.40 / 0.60 / 1.82 | 1.94 / 1.74 / 0.96 |
| `hpke_mlkem1024_p384_open_public` | 1,000 | **52.73** / **50.60** / **48.72** | **26.51** / **26.20** / **17.88** | **39.98** / **40.84** / **32.94** | **13.70** / **16.65** / **10.01** | **37.30** / **32.31** / **37.39** | **4.66** / **6.08** / **5.15** |
| `mlkem_1024_decaps` | 10,000 | **202.0** / **257.6** / **197.5** | **105.5** / **145.6** / **120.7** | **194.1** / **251.3** / **190.2** | **142.8** / **140.4** / **142.2** | **202.3** / **202.7** / **205.1** | **146.8** / **150.2** / **157.2** |
| `mlkem_1024_decaps_secret` | 10,000 | **6.34** / **7.86** / 0.98 | 1.03 / 2.22 / 1.36 | **5.16** / **6.71** / 2.49 | 1.01 / 1.63 / 0.29 | 1.95 / 3.25 / 1.95 | 2.09 / 1.87 / 1.97 |
| `mlkem_1024_decaps_public` | 10,000 | **252.8** / **183.9** / **255.8** | **155.3** / **124.0** / **153.8** | **250.8** / **178.7** / **246.2** | **111.1** / **115.2** / **110.8** | **142.2** / **139.2** / **142.5** | **110.5** / **110.4** / **116.4** |
| `mlkem_768_decaps_secret_rej` | 10,000 | 3.69 / **4.92** / 1.10 | 1.94 / 1.94 / 1.29 | **7.13** / 3.28 / 1.62 | 0.88 / 2.23 / 1.53 | 1.37 / 2.42 / 1.47 | 2.11 / 0.96 / 0.77 |
| `mlkem_768_decaps_ct` | 10,000 | 1.88 / 1.76 / 1.35 | 2.43 / 1.25 / 1.73 | 2.59 / 1.93 / 2.64 | 0.55 / 0.71 / 2.02 | 1.22 / 0.86 / 1.74 | 1.36 / 1.06 / 1.69 |
| `mlkem_1024_decaps_secret_rej` | 10,000 | **5.93** / **9.23** / 1.72 | 1.80 / 1.54 / 1.65 | **6.30** / **5.30** / 2.47 | 1.18 / 1.97 / 0.96 | 1.96 / 2.91 / 1.37 | 1.46 / 1.33 / 0.56 |
| `mlkem_1024_decaps_ct` | 10,000 | 1.18 / 1.63 / 1.75 | 1.33 / 1.49 / 0.59 | 3.69 / 3.60 / 2.17 | 1.61 / 1.27 / 1.01 | 1.49 / 1.68 / 2.39 | 1.34 / 1.47 / 1.64 |
| `mlkem_768_decaps_null` | 10,000 | 3.77 / **7.01** / 1.44 | 1.73 / 2.18 / 1.59 | 3.48 / **4.91** / 0.70 | 1.16 / 1.36 / 0.86 | 2.82 / 1.11 / 1.75 | 1.34 / 1.47 / 2.41 |
| `mlkem_1024_decaps_null` | 10,000 | **7.98** / **7.70** / 2.37 | 1.87 / 1.56 / 1.51 | **7.17** / **6.06** / 1.30 | 1.98 / 1.93 / 2.24 | 1.21 / 1.47 / 1.55 | 2.87 / 1.68 / 1.57 |
| `uov_ip_sign_null` | 1,000 | **5.79** / **7.26** / 1.10 | 1.50 / 2.14 / 0.95 | **8.37** / **5.15** / 1.80 | 1.73 / 1.45 / 2.32 | 2.60 / 0.71 / 0.94 | 2.39 / 0.75 / 1.26 |

The targets that ran with a batch larger than 1 on at least one arm64 platform in run 1,
with the time of one call (the other targets ran with batch 1 on all three; batch 1 on
56 of the 73 targets on Linux, 55 on macOS, 43 on Windows, where one step is 100 ns):

| Target | `linux-arm64`: time per call, batch | `macos-arm64`: time per call, batch | `windows-arm64`: time per call, batch |
|---|---|---|---|
| `aead_aes_gcm_encrypt` | 3,324 ns, 2 | 3,052 ns, 4 | 4,050 ns, 16 |
| `aead_aes_gcm_decrypt` | 3,340 ns, 2 | 3,052 ns, 8 | 4,050 ns, 16 |
| `aead_aes_gcm_reject` | 2,348 ns, 2 | 2,117 ns, 16 | 3,016 ns, 32 |
| `aead_chacha20_poly1305_encrypt` | 469 ns, 16 | 467 ns, 32 | 598 ns, 128 |
| `aead_chacha20_poly1305_decrypt` | 472 ns, 16 | 471 ns, 64 | 603 ns, 128 |
| `aead_aes_kw_wrap` | 15,496 ns, 1 | 14,708 ns, 1 | 16,950 ns, 4 |
| `aead_aes_kw_unwrap` | 18,024 ns, 1 | 17,625 ns, 2 | 19,650 ns, 4 |
| `aead_aes_gcm_encrypt_hw` | 960 ns, 8 | 914 ns, 16 | 1,570 ns, 64 |
| `aead_aes_gcm_decrypt_hw` | 982 ns, 8 | 928 ns, 32 | 1,591 ns, 64 |
| `aead_aes_gcm_reject_hw` | 915 ns, 8 | 898 ns, 32 | 1,534 ns, 64 |
| `aead_aes_kw_wrap_hw` | 1,492 ns, 4 | 1,662 ns, 16 | 2,056 ns, 32 |
| `aead_aes_kw_unwrap_hw` | 1,416 ns, 4 | 1,617 ns, 16 | 1,969 ns, 32 |
| `rijndael256` | 31,944 ns, 1 | 33,500 ns, 1 | 32,300 ns, 2 |
| `ascon_aead128` | 344 ns, 16 | 412 ns, 64 | 350 ns, 256 |
| `kdf_hmac_sha256` | 1,312 ns, 4 | 1,789 ns, 16 | 2,484 ns, 32 |
| `kdf_hmac_sha3_256` | 3,284 ns, 2 | 2,682 ns, 8 | 3,956 ns, 16 |
| `kdf_hmac_verify` | 1,354 ns, 4 | 1,781 ns, 16 | 2,884 ns, 32 |
| `kdf_hkdf_sha256` | 3,372 ns, 2 | 4,453 ns, 8 | 6,988 ns, 8 |
| `mlkem_768_decaps` | 30,776 ns, 1 | 24,208 ns, 1 | 39,000 ns, 2 |
| `mlkem_768_decaps_valid` | 30,712 ns, 1 | 24,125 ns, 1 | 39,000 ns, 2 |
| `mlkem_768_decaps_reject` | 30,296 ns, 1 | 23,417 ns, 1 | 38,700 ns, 2 |
| `mlkem_768_decaps_secret` | 30,320 ns, 1 | 23,417 ns, 1 | 38,700 ns, 2 |
| `ascon_aead128_ex_enc` | 342 ns, 16 | 409 ns, 64 | 352 ns, 256 |
| `ascon_aead128_ex_dec` | 342 ns, 16 | 411 ns, 64 | 353 ns, 256 |
| `x25519_shared_secret` | 39,896 ns, 1 | 31,333 ns, 1 | 40,250 ns, 2 |
| `x25519_public_from_private` | 39,864 ns, 1 | 31,333 ns, 1 | 40,250 ns, 2 |
| `mlkem_768_decaps_public` | 30,648 ns, 1 | 23,375 ns, 1 | 39,000 ns, 2 |
| `mlkem_768_decaps_secret_rej` | 30,288 ns, 1 | 23,167 ns, 1 | 38,700 ns, 2 |
| `mlkem_768_decaps_ct` | 30,256 ns, 1 | 23,167 ns, 1 | 38,650 ns, 2 |
| `mlkem_768_decaps_null` | 30,256 ns, 1 | 23,125 ns, 1 | 38,650 ns, 2 |

**The eleven targets that vary public key material** (`mlkem_768_decaps`,
`mlkem_768_decaps_valid`, `mlkem_768_decaps_public`, `mlkem_1024_decaps`,
`mlkem_1024_decaps_public`, `hpke_mlkem_768_open`, `hpke_mlkem1024_p384_open`,
`hpke_mlkem1024_p384_open_public`, `hybrid_xwing_decaps`, `hybrid_xwing_decaps_valid`,
`hybrid_x25519mlkem768_decaps_valid`) are flagged on all three arm64 platforms in every
run, with max|t| from 15 to 258, and on the x86_64 platforms with one exception
(`hpke_mlkem1024_p384_open` in run 1 on `macos-x86_64`: 1.59; it reads 4.97 and 4.63 in the
other two runs, and 11.6 to 24.2 for its public-only control at 50,000 samples). This is
the public-data effect of 5a and 5d on six more machines and a second architecture: the
controls that vary nothing but the public seed ρ are flagged as strongly as the targets
with fresh key pairs, on arm64 as on x86_64. On the Neoverse-N2 the class with varying
public material is slower in the median by 1.8 to 1.9 microseconds for ML-KEM-768 and by
4.6 microseconds for ML-KEM-1024 (calls of 30 and 43 microseconds; level `extreme`).

**The other 62 targets** at this level, per platform:

| Platform | Run 1 | Run 2 | Run 3 (`prime=1`) |
|---|---|---|---|
| `linux-arm64` | 6 flagged: `mlkem_1024_decaps_null` 7.98, `mlkem_1024_decaps_secret` 6.34, `mlkem_768_decaps_secret` 6.23, `mlkem_1024_decaps_secret_rej` 5.93, `uov_ip_sign_null` 5.79, `qruov_sign` 4.56 | 8 flagged: `mlkem_1024_decaps_secret_rej` 9.23, `mlkem_1024_decaps_secret` 7.86, `mlkem_1024_decaps_null` 7.70, `uov_ip_sign_null` 7.26, `mlkem_768_decaps_null` 7.01, `mlkem_768_decaps_secret` 5.65, `aead_aes_kw_wrap` 5.23, `mlkem_768_decaps_secret_rej` 4.92 | 1 flagged: `qruov_q7_sign` 5.98; largest of the others 3.17 |
| `macos-arm64` | none; largest 3.56 | none; largest 2.97 | none; largest 3.44 |
| `windows-arm64` | 6 flagged: `uov_ip_sign_null` 8.37, `uov_ip_sign` 8.04, `mlkem_1024_decaps_null` 7.17, `mlkem_768_decaps_secret_rej` 7.13, `mlkem_1024_decaps_secret_rej` 6.30, `mlkem_1024_decaps_secret` 5.16 | 6 flagged: `uov_ip_sign` 8.46, `mlkem_1024_decaps_secret` 6.71, `mlkem_1024_decaps_null` 6.06, `mlkem_1024_decaps_secret_rej` 5.30, `uov_ip_sign_null` 5.15, `mlkem_768_decaps_null` 4.91 | none; largest 4.42 (`uov_ip_sign`) |
| `linux-x86_64` | none; largest 3.58 | none; largest 2.86 | none; largest 2.52 |
| `windows-x86_64` | 8 flagged: `aead_aes_gcm_reject` 14.76, `kdf_hkdf_sha256` 11.57, `aead_aes_kw_wrap` 8.96, `aead_chacha20_poly1305_encrypt` 8.94, `aead_aes_kw_unwrap` 8.20, `aead_aes_gcm_encrypt` 7.54, `aead_aes_gcm_decrypt` 5.89, `aead_aes_gcm_reject_hw` 5.09 | 7 flagged: `aead_aes_gcm_reject` 25.51, `aead_aes_gcm_decrypt` 20.35, `aead_aes_kw_unwrap` 12.21, `aead_aes_gcm_reject_hw` 8.06, `aead_chacha20_poly1305_encrypt` 7.36, `aead_aes_gcm_encrypt` 6.16, `aead_aes_gcm_decrypt_hw` 4.56 | 4 flagged: `aead_aes_kw_wrap` 24.13, `kdf_hkdf_sha256` 10.04, `aead_aes_gcm_decrypt` 9.64, `hctr2_aes256` 4.74 |
| `macos-x86_64` | none; largest 3.04 | none; largest 2.99 | none; largest 3.45 |

At this level three of the six machines show nothing but the public-data effect in any of
their runs: the M1, the Xeon under Linux and the Core i7 under macOS. The other three show flags on targets
that have nothing public to vary, and those flags are the subject of the rest of this
section. They fall into three groups: the ML-KEM targets and their null controls on the two
Neoverse-N2 machines, which the null controls and priming explain; the UOV and QR-UOV
signing targets on the same two machines, which are **not** resolved; and a family of
symmetric targets on the Windows x86_64 runner, which got null controls in the last run.

#### The analysis targets at the level `extreme`

The targets that take part in the analysis were measured four more times on every platform
at the level `extreme`: 500,000 samples for the ML-KEM targets, 50,000 for the others.
Passes 1 and 2 with the defaults, passes 3 and 4 with `prime=1`. All of them run with batch
1 on Linux and macOS; on Windows arm64, where 512 steps are 51 microseconds, the eight
ML-KEM-768 targets run with batch 2. Run 50640696661.

| Target | Samples | `linux-arm64` | `macos-arm64` | `windows-arm64` | `linux-x86_64` | `windows-x86_64` | `macos-x86_64` |
|---|---|---|---|---|---|---|---|
| `mlkem_768_decaps_null` | 500,000 | **27.02** / **51.22** / 3.11 / 1.25 | 2.53 / 2.20 / 1.42 / 1.52 | **27.61** / **22.64** / 1.46 / 2.26 | 3.35 / 2.27 / 1.22 / 1.84 | **9.05** / **5.00** / 1.64 / 1.36 | 1.54 / 3.92 / 0.94 / 1.92 |
| `mlkem_1024_decaps_null` | 500,000 | **64.02** / **50.78** / 2.94 / 1.35 | 2.49 / 2.22 / 1.69 / 1.88 | **47.16** / **42.34** / 1.58 / 0.52 | 1.02 / 1.30 / 2.69 / 1.02 | 3.28 / 1.55 / 4.04 / 1.97 | 2.77 / 1.54 / 1.22 / 2.32 |
| `uov_ip_sign_null` | 50,000 | **37.50** / **37.37** / **8.53** / **9.65** | 4.14 / 3.63 / 1.83 / 1.10 | **21.58** / **34.43** / **17.77** / **32.20** | **6.11** / **9.42** / 2.90 / 2.14 | 3.76 / **8.31** / 1.86 / 2.21 | 3.12 / 0.75 / 1.99 / 1.48 |
| `mlkem_768_decaps` | 500,000 | **1024.1** / **1030.6** / **1015.9** / **1034.1** | **581.4** / **567.8** / **590.5** / **614.8** | **821.6** / **820.5** / **825.3** / **826.5** | **631.4** / **630.3** / **631.9** / **621.6** | **879.1** / **907.2** / **899.0** / **900.0** | **699.4** / **795.6** / **613.2** / **481.4** |
| `mlkem_768_decaps_valid` | 500,000 | **986.6** / **981.1** / **981.8** / **977.8** | **553.6** / **573.6** / **537.3** / **558.8** | **803.0** / **805.5** / **802.5** / **805.5** | **636.5** / **634.8** / **632.6** / **625.9** | **870.8** / **871.3** / **870.0** / **868.3** | **909.2** / **841.2** / **564.8** / **673.8** |
| `mlkem_768_decaps_reject` | 500,000 | **11.59** / **17.65** / 2.71 / 2.12 | 1.43 / 1.72 / 1.25 / 1.18 | **11.78** / **15.82** / 1.57 / 3.28 | 2.17 / 2.25 / 1.27 / 1.58 | 3.65 / 2.76 / 1.75 / 1.30 | 2.14 / 2.83 / 1.70 / 1.14 |
| `mlkem_768_decaps_secret` | 500,000 | **55.59** / **29.49** / 1.05 / 1.40 | 1.14 / 2.54 / 2.37 / 1.71 | **26.89** / **29.43** / 1.73 / 2.17 | 1.25 / 0.84 / 1.12 / 2.02 | 1.62 / **7.21** / 2.35 / 1.96 | 1.69 / 1.05 / 1.14 / 1.89 |
| `mlkem_768_decaps_secret_rej` | 500,000 | **54.23** / **37.73** / 2.96 / 2.19 | 2.41 / 0.74 / 2.12 / 0.91 | **30.22** / **26.57** / 1.17 / 1.41 | 1.45 / 2.91 / 1.53 / 1.50 | 2.99 / 1.65 / 1.99 / 1.56 | 2.62 / 3.20 / 0.79 / 1.96 |
| `mlkem_768_decaps_ct` | 500,000 | **13.53** / **4.62** / 0.47 / 1.75 | 1.47 / 1.84 / 1.87 / 1.74 | **11.65** / **13.03** / 0.90 / 1.74 | 1.68 / 1.45 / 0.44 / 2.03 | 3.05 / 1.04 / 0.67 / 1.59 | 1.13 / 3.13 / 2.74 / 1.38 |
| `mlkem_768_decaps_public` | 500,000 | **1005.3** / **997.5** / **995.9** / **998.8** | **551.4** / **549.3** / **583.5** / **549.0** | **805.8** / **809.7** / **812.0** / **812.4** | **629.0** / **624.4** / **627.6** / **635.7** | **857.0** / **854.1** / **856.7** / **855.1** | **670.6** / **625.6** / **591.0** / **631.0** |
| `mlkem_1024_decaps` | 500,000 | **1748.7** / **1749.0** / **1749.3** / **1754.3** | **1024.5** / **1027.3** / **1053.1** / **983.0** | **1681.6** / **1686.6** / **1684.2** / **1682.5** | **1025.4** / **1029.7** / **1016.0** / **1014.7** | **1373.2** / **1387.2** / **1373.7** / **1377.2** | **858.8** / **676.4** / **624.2** / **305.1** |
| `mlkem_1024_decaps_secret` | 500,000 | **66.15** / **74.76** / 2.09 / 0.22 | 1.79 / 1.53 / 1.97 / 1.30 | **44.13** / **44.16** / 1.44 / 0.93 | 1.59 / 1.73 / 1.29 / 1.53 | 1.54 / 1.45 / 1.30 / 1.98 | 0.74 / 1.00 / 0.45 / 1.30 |
| `mlkem_1024_decaps_secret_rej` | 500,000 | **57.75** / **73.24** / 1.42 / 1.35 | 1.93 / 1.54 / 2.32 / 1.61 | **41.78** / **45.18** / 0.77 / 2.60 | 0.91 / 2.84 / 0.84 / 1.04 | **5.66** / 4.30 / 1.00 / 3.49 | 2.58 / 1.69 / 1.79 / 1.69 |
| `mlkem_1024_decaps_ct` | 500,000 | **22.89** / **18.92** / 0.66 / 1.60 | 1.10 / 1.17 / 1.36 / 2.18 | **16.14** / **17.04** / 0.94 / 1.17 | 2.20 / 1.55 / 0.77 / 1.66 | **5.02** / 1.52 / 1.20 / 1.13 | 1.43 / 0.87 / 2.35 / 1.76 |
| `mlkem_1024_decaps_public` | 500,000 | **1765.2** / **1761.5** / **1774.5** / **1761.8** | **972.3** / **1083.9** / **1075.2** / **1076.3** | **1708.9** / **1712.5** / **1712.5** / **1704.0** | **1034.2** / **1035.7** / **1016.4** / **1022.8** | **1369.8** / **1374.1** / **1395.9** / **1369.8** | **764.0** / **659.1** / **608.0** / **621.2** |
| `hpke_mlkem_768_open_secret` | 50,000 | **5.08** / **6.16** / 1.65 / 3.09 | 1.11 / 1.91 / 1.10 / 2.35 | 3.73 / 1.39 / 2.35 / 0.17 | 1.36 / 1.43 / 2.25 / 1.63 | 1.29 / 2.22 / 1.73 / 1.80 | 2.14 / 1.15 / 1.57 / 0.76 |
| `hpke_mlkem_768_open_secret_z` | 50,000 | **5.23** / **5.60** / 1.57 / 1.22 | 1.58 / 3.47 / 1.21 / 0.99 | 3.10 / 1.77 / 2.57 / 1.57 | 1.88 / 1.05 / 1.74 / 1.25 | 1.91 / 1.94 / 1.38 / 1.05 | 1.37 / 1.84 / 0.59 / 0.99 |
| `hybrid_xwing_decaps_secret` | 50,000 | **5.55** / 3.78 / 1.13 / 1.74 | 1.46 / 0.82 / 1.51 / 1.74 | 3.51 / **6.31** / 1.96 / 1.24 | 1.71 / 0.84 / 2.00 / 1.60 | 1.63 / 1.91 / 1.18 / 0.65 | 2.51 / 0.65 / 1.70 / 1.42 |
| `hybrid_xwing_decaps_valid_secret` | 50,000 | 3.96 / 4.40 / 0.65 / 2.31 | 1.06 / 0.56 / 1.41 / 2.47 | 3.77 / 1.91 / 1.11 / 1.07 | 1.49 / 1.52 / 1.43 / 1.49 | 2.89 / 1.51 / 1.67 / 0.93 | 1.18 / 1.06 / 1.68 / 1.10 |
| `hybrid_x25519mlkem768_decaps_valid_secret` | 50,000 | 2.07 / 3.53 / 1.93 / 1.68 | 1.26 / 2.22 / 1.04 / 1.02 | 1.05 / 1.30 / 2.83 / 1.10 | 1.06 / 1.01 / 1.42 / 1.46 | 1.84 / 2.14 / 1.41 / 1.82 | 0.85 / 1.80 / 1.22 / 0.94 |
| `hpke_mlkem1024_p384_open_secret` | 50,000 | 1.08 / 3.28 / 0.91 / 0.76 | 1.77 / 1.70 / 1.59 / 2.67 | 1.88 / 1.39 / 1.53 / 1.15 | 1.45 / 1.94 / 0.95 / 0.95 | 1.31 / 1.31 / 1.33 / 1.65 | 0.92 / 2.09 / 1.49 / 1.17 |
| `hpke_mlkem1024_p384_open_public` | 50,000 | **350.8** / **356.4** / **357.8** / **357.9** | **120.7** / **149.4** / **150.8** / **146.7** | **270.1** / **274.2** / **271.4** / **240.2** | **101.8** / **99.74** / **90.31** / **88.28** | **246.6** / **224.3** / **210.9** / **258.2** | **11.60** / **13.06** / **18.15** / **24.23** |
| `uov_ip_sign` | 50,000 | **34.77** / **15.45** / **16.89** / **12.48** | 1.77 / 1.26 / 2.03 / 1.57 | **57.72** / **48.92** / **21.60** / **30.16** | **6.07** / 3.66 / 2.00 / 0.78 | 1.92 / **5.21** / **5.79** / 2.37 | 2.37 / 2.33 / 0.88 / 1.29 |

##### What the first arm64 runs showed, and why it was not accepted as it stood

In the first run (50629804538) the two secret-only ML-KEM targets and `uov_ip_sign` were
flagged on the two arm64 runners with the same kind of processor (Linux reports
Neoverse-N2, Windows reports Cobalt 100) and on no other. max|t| of run 1 / run 2:

| Target | `linux-arm64` | `windows-arm64` | `macos-arm64` | the three x86_64 runners |
|---|---|---|---|---|
| `mlkem_768_decaps_secret` (10,000 samples) | **6.01** / **6.65** | 4.12 / 4.34 | 1.62 / 1.24 | 0.68 to 2.57 |
| `mlkem_1024_decaps_secret` (10,000) | **8.40** / **15.06** | **4.82** / **9.26** | 1.66 / 0.90 | 0.87 to 2.02 |
| `uov_ip_sign` (1,000) | **5.71** / **9.33** | **7.03** / 4.48 | 1.81 / 2.09 | 0.63 to 2.79 |

A secret-only target that is flagged reproducibly, on two operating systems, on one kind of
processor, is what a real leak on that processor would look like. It was treated as one
until shown otherwise. Two things did not fit, in the second run at 500,000 samples:

- On the `linux-arm64` runner **every** ML-KEM target of the analysis set was flagged, also
  `mlkem_768_decaps_reject` (9.6 and 9.9), whose two classes differ in one bit of the
  public ciphertext, and the new `_ct` and `_secret_rej` targets. The size of the flag
  followed the number of bytes that `prep()` copies out of the pool for class 1, not what
  those bytes mean: 10 to 16 where the 1,088-byte ciphertext of ML-KEM-768 comes from the
  pool (`_reject`, `_ct`), 25 to 27 for the 1,568-byte ciphertext of ML-KEM-1024, 27 to 60
  where a key of 2,400 or 3,168 bytes does.
- The difference between the class medians was at most one step of the counter: 0 or 8 ns
  on calls of 30,000 to 43,000 ns, at most 0.03 %, the class with the random secret being
  the slower one.

That pattern points at the measurement. The memcheck runs of section 1a had shown no branch
and no address that depends on a secret in the same code built by the same compiler.

##### The null controls

`prep(i)` copies the secret of a sample into one fixed working buffer, so that the timed
call reads the same addresses in both classes (the cache artefact of 5d was removed that
way). What it copies **from** still differs: class 0 always reads pool entry 0, class 1 one
of 16 other entries. Entry 0 is used by every second sample; each of the others once in 32
samples. The timed call can then start from different cache contents although its input is
in the same place.

A null control makes that the only difference: all 17 pool entries hold the same bytes
(one genuine ML-KEM key, or one UOV key pair), so the timed call gets identical input in
every sample of both classes. Whatever it shows is produced by the harness on that machine.
The third run (50636325336) was the first with null controls; 500,000 samples (50,000 for
UOV), passes 1 / 2, no priming:

| Target | `linux-arm64` (Neoverse-N2) | `macos-arm64` (M1) | `linux-x86_64` (EPYC 9V45) | `windows-x86_64` (EPYC 7763) | `macos-x86_64` (Core i7-8700B) |
|---|---|---|---|---|---|
| `mlkem_768_decaps_null` | **59.1** / **71.2** | 1.39 / 1.07 | 2.81 / 0.71 | 1.51 / **5.61** | 1.08 / 0.85 |
| `mlkem_768_decaps_secret` | **68.0** / **29.4** | 0.79 / 1.32 | 0.88 / 1.29 | **18.3** / **8.63** | 2.48 / 1.40 |
| `mlkem_768_decaps_reject` | **26.6** / **6.82** | 1.26 / 1.02 | 1.61 / 2.37 | **9.04** / **5.34** | 1.17 / 1.16 |
| `mlkem_1024_decaps_null` | **59.8** / **54.1** | 1.20 / 2.85 | 3.65 / 2.06 | **6.49** / 3.25 | 1.58 / 1.95 |
| `mlkem_1024_decaps_secret` | **58.6** / **80.0** | 1.18 / 0.83 | 1.65 / 1.32 | **14.3** / 1.02 | 3.14 / 1.25 |
| `uov_ip_sign_null` | **10.9** / **51.9** | 1.36 / 2.36 | 2.35 / 2.13 | **11.5** / **12.2** | 0.98 / 1.01 |
| `uov_ip_sign` | **68.2** / **30.8** | 2.22 / 1.18 | 2.37 / 0.91 | 2.90 / 3.93 | 1.21 / 2.71 |

**With identical input in both classes the Neoverse-N2 runner gives max|t| of 54 to 71 for
ML-KEM decapsulation, as much as for the secret-only targets on the same machine in the
same run.** On the EPYC 7763 Windows runner the UOV null control is flagged in both passes
and the two ML-KEM null controls in one pass each. On the M1, the EPYC 9V45 and the Core i7
runners the null controls and every secret-only target are below 4.5. The table above
(run 50640696661, passes 1 and 2) shows the same on other machines of the same labels:
null controls of 21.6 to 64.0 on both Neoverse-N2 runners; on the Linux x86_64 runner the
UOV null control (6.11 and 9.42); on the Windows x86_64 runner `mlkem_768_decaps_null`
(9.05 and 5.00) and, in one pass, the UOV null control (8.31); nothing on the M1 and the
Core i7. So:

- The flags on the secret-only ML-KEM targets on these runners are **not evidence that the
  running time depends on a secret**: the same machines produce them when nothing differs.
- They are a defect of the measurement that the earlier sections had no control for. It
  shows on some machines and not on others, and under the same runner label in one run and
  not in another.
- On a machine whose null control is flagged, the harness cannot see a real difference
  smaller than its own artefact. On the Neoverse-N2 runners that is about one counter step
  in the class medians (8 ns, 0.03 % of an ML-KEM decapsulation) at 500,000 samples.

##### Priming

`ct_dudect <target> <level> prime=1` makes the two classes read the same amount from the
pool before the timed call. It changes nothing in what the timed call computes: the working
buffers hold the same bytes as without it. A difference that is caused by the data
survives priming (the public-data targets below are flagged as strongly with it as without
it); a difference that disappears with it was caused by what happened before the call. Its first form (third run, arm64 only) copied the randomly
drawn pool entry and then the entry of the class. Pass 3 of that run on the Neoverse-N2
runner, next to the unprimed passes:

| Target | unprimed, passes 1 / 2 | first form of priming, pass 3 | class medians, random minus fixed, passes 1 / 2 / 3 |
|---|---|---|---|
| `mlkem_768_decaps_null` | **59.1** / **71.2** | 3.20 | 0 / +8 / 0 ns |
| `mlkem_1024_decaps_null` | **59.8** / **54.1** | **22.6** | +8 / +8 / −8 ns |
| `uov_ip_sign_null` | **10.9** / **51.9** | **12.0** | +160 / +384 / −56 ns |
| `mlkem_768_decaps_secret` | **68.0** / **29.4** | **19.2** | 0 / 0 / −8 ns |
| `mlkem_1024_decaps_secret` | **58.6** / **80.0** | **11.5** | +8 / +8 / −8 ns |
| `mlkem_768_decaps_reject` | **26.6** / **6.82** | 3.20 | 0 / 0 / 0 ns |
| `mlkem_1024_decaps_ct` | **41.9** / **37.1** | 2.34 | +8 / +8 / 0 ns |
| `hpke_mlkem_768_open_secret` | **18.4** / **14.6** | 0.76 | +8 / +8 / 0 ns |
| `uov_ip_sign` | **68.2** / **30.8** | **9.65** | +472 / +328 / −64 ns |

It removed most of the effect and turned the rest around: with that form class 0 read two
different pool entries (the drawn one and entry 0) and class 1 the drawn one twice, so now
the fixed class was the one with more to fetch, and the sign of the difference changed. At
the level `normal` the same job showed no flag on any secret-only or null target with
priming (largest 4.43, `mlkem_1024_decaps_null`), against 7 and 11 such flags without it in
its runs 1 and 2.

The final form copies the drawn entry, then entry 0, then the entry of the class: both
classes read the same two entries, and only the order of the last two copies differs. It
was an option and not the default when the runs of this section up to 50981586864 were made,
because every dudect number of sections 5a to 5d was measured without it; it is the default
since 2026-12-22 (section 5f). Its effect in run 50640696661, largest max|t|
over the group, passes 1 and 2 (unprimed) against passes 3 and 4 (primed):

| Platform | the two ML-KEM null controls, unprimed | primed | the 13 ML-KEM targets without a public difference, unprimed | primed | `uov_ip_sign_null`, unprimed | primed | `uov_ip_sign`, unprimed | primed |
|---|---|---|---|---|---|---|---|---|
| `linux-arm64` | **64.0** / **51.2** | 3.11 / 1.35 | **66.2** / **74.8** | 2.96 / 3.09 | **37.5** / **37.4** | **8.53** / **9.65** | **34.8** / **15.5** | **16.9** / **12.5** |
| `windows-arm64` | **47.2** / **42.3** | 1.58 / 2.26 | **44.1** / **45.2** | 2.83 / 3.28 | **21.6** / **34.4** | **17.8** / **32.2** | **57.7** / **48.9** | **21.6** / **30.2** |
| `macos-arm64` | 2.53 / 2.22 | 1.69 / 1.88 | 2.41 / 3.47 | 2.37 / 2.67 | 4.14 / 3.63 | 1.83 / 1.10 | 1.77 / 1.26 | 2.03 / 1.57 |
| `linux-x86_64` | 3.35 / 2.27 | 2.69 / 1.84 | 2.20 / 2.91 | 2.25 / 2.03 | **6.11** / **9.42** | 2.90 / 2.14 | **6.07** / 3.66 | 2.00 / 0.78 |
| `windows-x86_64` | **9.05** / **5.00** | 4.04 / 1.97 | **5.66** / **7.21** | 2.35 / 3.49 | 3.76 / **8.31** | 1.86 / 2.21 | 1.92 / **5.21** | **5.79** / 2.37 |
| `macos-x86_64` | 2.77 / 3.92 | 1.22 / 2.32 | 2.62 / 3.20 | 2.74 / 1.96 | 3.12 / 0.75 | 1.99 / 1.48 | 2.37 / 2.33 | 0.88 / 1.29 |

(The 13 targets: `mlkem_768_decaps_reject`, `_secret`, `_secret_rej`, `_ct`,
`mlkem_1024_decaps_secret`, `_secret_rej`, `_ct`, `hpke_mlkem_768_open_secret`,
`hpke_mlkem_768_open_secret_z`, `hybrid_xwing_decaps_secret`,
`hybrid_xwing_decaps_valid_secret`, `hybrid_x25519mlkem768_decaps_valid_secret`,
`hpke_mlkem1024_p384_open_secret`. The two `_ct` targets vary a ciphertext, which is
public, and the message in it; `_reject` varies one ciphertext bit.)

With priming, **on all six machines both ML-KEM null controls and all 13 targets are below
4.5 in both passes** (largest value 4.04, a null control on the Windows x86_64 runner;
largest of the 13 targets 3.49), at 500,000 samples for the ML-KEM targets and 50,000 for
the HPKE and hybrid ones. At the level `normal` no ML-KEM target without a public
difference is flagged with priming on any platform (run 3 of the table of all targets).
The public-data targets are untouched by priming: on every machine they are flagged in the
primed passes as in the unprimed ones (18 to 1,775).

Priming does not repair everything:

- **UOV.** On the two Neoverse-N2 runners `uov_ip_sign_null` stays flagged with priming
  (8.5 to 32.2), so for a key of 278,087 bytes the harness still produces a difference on
  these machines when nothing differs. `uov_ip_sign` is flagged there too, at about the
  same level as its null control on Windows (21.6 and 30.2 against 17.8 and 32.2) and above
  it on Linux (16.9 and 12.5 against 8.5 and 9.7; medians +144 and +96 ns on a call of
  309,000 ns against +88 and +24 ns). On the other four machines both are below 4.5 with
  priming, with one exception (`uov_ip_sign` 5.79 in pass 3 on the Windows x86_64 runner,
  2.37 in pass 4).
- It is a patch on the measurement loop, not a different design: the two classes still
  read from different places, only equally much. A pool in which the fixed secret is
  stored 16 times as well, so that both classes draw an entry the same way, would remove
  the asymmetry at the root. That changes every target's set-up and all earlier numbers
  with it, and was not done here.

##### What is not resolved

Reported as they are; none of these was explained away, and none was confirmed as a leak.

1. **`uov_ip_sign` on the Neoverse-N2 runners.** Flagged with and without priming, more
   strongly than its null control in the two primed passes on Linux, level with it on
   Windows. The target is a mixed one: every pool entry is a fresh key pair, so public key
   material varies with the secret (as in `mlkem_768_decaps`), and there is no secret-only
   and no public-only variant of it. On the other four machines it shows nothing with
   priming. What the runs can say: on these two machines the harness cannot measure this
   target (its null control is flagged). What they cannot say: whether UOV signing has a
   key-dependent running time on this processor. Memcheck on arm64 reports 0 contexts for
   all five UOV targets (section 1a). To settle it: a pool design whose null control is
   clean for keys of this size, variants that hold the public part fixed, and a dedicated
   machine of this kind.
2. **`qruov_q7_sign` and `qruov_sign` on the Neoverse-N2 runners.** 400 samples each. Over
   all five workflow runs, on the Linux arm64 runner (13 runs of all targets):
   `qruov_q7_sign` 4.91 and 5.98 in two runs, 1.12 to 4.05 in the others; `qruov_sign` 5.90
   and 4.56 in two runs, 1.23 to 4.40 in the others. On the Windows arm64 runner (8 runs):
   `qruov_sign` 5.29 in one run and 4.47 and 4.32 in two more, `qruov_q7_sign` at most 2.42.
   On the other four platforms neither target is above 3.96 in any run. Two of the five
   flags are from primed runs. Both targets use a fresh key pair per sample, and section 5d
   names this scheme as one where a public-data effect is possible (signing re-expands
   public matrices by rejection sampling; q = 7 has the highest rejection rate). No variant
   isolates it, and 400 samples on a shared machine do not decide it. Run 50660430535 added
   flags on two more arm64 processors (Neoverse-V3: `qruov_q7_sign` 8.99, `qruov_sign` 4.84
   and, with priming, 6.99; Cobalt 200: `qruov_sign` 5.76) and none elsewhere; see "A third
   complete run" below.
3. **Symmetric targets of `nc_aead` and `nc_kdf` on the Windows x86_64 runner.** The label
   `windows-2022` ran `ct_dudect all normal` nine times in the four workflow runs (twice in
   each of the first three, three times in the fourth, the last of them with priming). A
   family of targets was flagged in some of these runs and not in others:

   | Target | Flagged in … of 9 runs | The values above 4.5 |
   |---|---|---|
   | `aead_aes_gcm_decrypt` | 6 | 9.44, 25.5, 17.4, 5.89, 20.4, 9.64 |
   | `aead_chacha20_poly1305_encrypt` | 6 | 17.2, 16.2, 4.74, 8.99, 8.94, 7.36 |
   | `aead_aes_gcm_reject` | 4 | 8.75, 33.3, 14.8, 25.5 |
   | `aead_aes_kw_wrap` | 4 | 5.48, 25.5, 8.96, 24.1 |
   | `aead_aes_gcm_decrypt_hw` | 4 | 6.42, 16.0, 7.00, 4.56 |
   | `aead_aes_gcm_reject_hw` | 4 | 6.20, 5.80, 5.09, 8.06 |
   | `aead_aes_gcm_encrypt` | 3 | 7.57, 7.54, 6.16 |
   | `aead_chacha20_poly1305_decrypt` | 3 | 10.7, 16.1, 4.54 |
   | `aead_aes_kw_unwrap` | 3 | 8.59, 8.20, 12.2 |
   | `kdf_hkdf_sha256` | 3 | 8.31, 11.6, 10.0 |
   | `kdf_hmac_verify` | 2 | 10.2, 9.73 |
   | `kdf_hmac_sha256` | 2 | 4.57, 5.47 |
   | `hctr2_aes256` | 2 | 4.74, 4.74 |
   | `ascon_aead128_ex_dec` | 2 | 4.91, 4.89 |

   Never flagged there in the nine runs: `aead_aes_gcm_encrypt_hw`, `aead_aes_kw_wrap_hw`,
   `aead_aes_kw_unwrap_hw`, `rijndael256`, `wgcm`, `wgcm_decrypt`, `ascon_aead128`,
   `ascon_aead128_ex_enc`, `kdf_hmac_sha3_256` (largest 3.28). The processor was an EPYC
   7763 in the first, third and fourth workflow run and an EPYC 9V45 in the second, where
   the only flags were `aead_aes_gcm_decrypt_hw` (6.42 and 16.0), `aead_aes_gcm_reject_hw`
   (6.20) and `ascon_aead128_ex_dec` (4.89).

   On the other machines, over all runs at this level: `linux-x86_64`, 9 runs:
   `ascon_aead128_ex_dec` twice (11.1 and 8.60, in one job), `aead_aes_gcm_reject` once
   (10.1), `aead_chacha20_poly1305_decrypt` once (6.79). `linux-arm64`, 10 runs:
   `aead_aes_kw_wrap` once (5.23). `macos-x86_64` (7 runs), `macos-arm64` (10 runs) and
   `windows-arm64` (5 runs): none of the 23 symmetric targets, ever.

   What speaks for the machine and against the code: the same targets, built by the same
   compiler for the same platform, show nothing of the kind on the development machine
   (5a: largest 3.58 of 54 targets); the flags do not repeat on identical input (the harness
   is deterministic: same keys, same class sequence in every run, and `aead_aes_gcm_decrypt`
   gives 9.44 and 1.36, `aead_aes_gcm_reject` 33.3 and 1.86, in two runs minutes apart on
   the same machine); the null controls that exist are flagged on this machine too; and
   the Windows program is not pinned to a CPU. What speaks against dismissing it: the flags
   keep to one family of targets and return in every run on that processor, priming does
   not remove them, and these targets had no null control. They have one now. The run
   described next got another processor; run 50958713973 got the EPYC 7763 again, and
   there the targets are flagged and the null controls are not ("The runs after the
   FAEST update" below). The item is open, and the harness artefact does not explain it
   on that processor.

##### The repetition on the current `main`, with null controls for the symmetric targets

Run 50648117602 repeated everything on the tree that a merge of this work produced when it
ran: head `740731f` merged into `main` at `364b38a`, which has the shared CPU detection module
(`nc_aead` now selects its backend through it). The harness has 78 targets there: the five
null controls of the symmetric targets are new, and the analysis passes include them and
the six targets they belong to, at 1,000,000 samples each. GitHub assigned other machines:

| Platform | Runner label and image | CPU as reported | System | Pinned |
|---|---|---|---|---|
| `linux-arm64` | `ubuntu-24.04-arm`, 20261213.212.1 | Neoverse-N2, 4 CPUs | Ubuntu 24.04.5, Linux 7.0.0-1020-azure | `taskset -c 2` |
| `macos-arm64` | `macos-15`, 20261215.0602.1 | Apple M1 (Virtual), 3 CPUs | macOS 15.8.3 | no |
| `windows-arm64` | `windows-11-arm`, 20261213.244.1 | Cobalt 100, 4 cores | Windows 11 Enterprise 10.0.26200 | no |
| `linux-x86_64` | `ubuntu-24.04`, 20261129.29.1 | Intel(R) Xeon(R) 6975P-C, 4 CPUs | Ubuntu 24.04.5, Linux 7.0.0-1018-aws | `taskset -c 2` |
| `windows-x86_64` | `windows-2022`, 20261213.394.1 | AMD EPYC 9V45 96-Core Processor, 4 logical processors | Windows Server 2022 Datacenter 10.0.20348 | no |
| `macos-x86_64` | `macos-15-intel`, 20261215.0925.1 | Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz, 4 CPUs | macOS 15.8.3 | no |

The eleven public-data targets are flagged on every platform in every run at the level
`normal` (with four exceptions at 1,000 samples on the macOS runners: `hybrid_xwing_decaps_valid` 0.77 in one run on the M1, `hpke_mlkem1024_p384_open` 1.99 and its public-only control 2.49 in another, `hpke_mlkem1024_p384_open` 3.14 in one run on the Core i7; the control is flagged at 50,000 samples in every analysis pass). The other 67 targets at that level:

| Platform | Run 1 | Run 2 | Run 3 (`prime=1`) |
|---|---|---|---|
| `linux-arm64` | 8 flagged: `mlkem_1024_decaps_secret_rej` 12.50, `mlkem_1024_decaps_secret` 11.90, `uov_ip_sign` 10.14, `mlkem_1024_decaps_null` 9.19, `mlkem_768_decaps_secret` 8.22, `mlkem_768_decaps_secret_rej` 6.49, `mlkem_768_decaps_null` 5.60, `uov_ip_sign_null` 5.11 | 10 flagged: `mlkem_1024_decaps_secret_rej` 11.00, `mlkem_1024_decaps_null` 10.99, `mlkem_1024_decaps_secret` 10.46, `uov_ip_sign` 8.59, `mlkem_768_decaps_null` 7.79, `mlkem_768_decaps_secret_rej` 7.49, `mlkem_768_decaps_secret` 5.38, `hpke_mlkem_768_open_secret` 4.88, `mlkem_768_decaps_ct` 4.64, `mlkem_1024_decaps_ct` 4.61 | none; largest 3.32 |
| `macos-arm64` | none; largest 2.83 | none; largest 3.10 | none; largest 2.99 |
| `windows-arm64` | 11 flagged: `uov_ip_sign_null` 17.03, `mlkem_1024_decaps_null` 7.71, `aead_aes_kw_unwrap` 7.71, `mlkem_1024_decaps_secret_rej` 7.56, `uov_ip_sign` 6.90, `mlkem_768_decaps_secret_rej` 6.63, `mlkem_1024_decaps_secret` 6.60, `mlkem_768_decaps_secret` 6.38, `mlkem_768_decaps_null` 6.18, `mlkem_768_decaps_reject` 5.69, `mlkem_768_decaps_ct` 4.86 | 8 flagged: `uov_ip_sign` 13.87, `uov_ip_sign_null` 9.50, `mlkem_1024_decaps_secret` 7.99, `mlkem_768_decaps_secret_rej` 6.50, `mlkem_1024_decaps_null` 6.50, `mlkem_1024_decaps_secret_rej` 5.90, `mlkem_768_decaps_secret` 5.01, `mlkem_768_decaps_reject` 4.60 | 2 flagged: `qruov_sign` 5.29, `uov_ip_sign_null` 4.62 |
| `linux-x86_64` | none; largest 3.01 | none; largest 3.86 | none; largest 3.32 |
| `windows-x86_64` | 5 flagged: `aead_aes_gcm_decrypt_hw` 28.11, `aead_aes_gcm_reject_hw` 20.37, `aead_aes_gcm_decrypt` 12.54, `aead_aes_gcm_reject` 8.32, `aead_aes_gcm_decrypt_null` 6.14 | 5 flagged: `aead_aes_gcm_reject_hw` 26.61, `aead_aes_gcm_decrypt_hw` 19.65, `aead_aes_gcm_decrypt` 16.21, `aead_aes_gcm_reject` 12.23, `aead_aes_gcm_decrypt_null` 6.26 | none; largest 2.92 |
| `macos-x86_64` | none; largest 3.38 | none; largest 3.20 | none; largest 3.09 |

The analysis targets at the level `extreme`, in the form of the priming table above
(largest max|t| of the group; passes 1 / 2 unprimed, passes 3 / 4 with `prime=1`):

| Platform | the two ML-KEM null controls, unprimed | primed | the 13 ML-KEM targets without a public difference, unprimed | primed | `uov_ip_sign_null`, unprimed | primed | `uov_ip_sign`, unprimed | primed |
|---|---|---|---|---|---|---|---|---|
| `linux-arm64` | **68.03** / **74.34** | 1.99 / 1.86 | **79.90** / **82.17** | 2.96 / 2.82 | **27.33** / **14.49** | **8.43** / **20.15** | **27.24** / **39.81** | **18.85** / **12.85** |
| `macos-arm64` | 1.35 / 1.48 | 1.95 / 1.62 | 3.50 / 2.24 | 2.63 / 2.99 | 0.65 / 0.98 | 1.81 / 1.85 | 1.11 / 0.97 | 1.86 / 1.56 |
| `windows-arm64` | **47.22** / **51.84** | 1.64 / 2.07 | **60.25** / **47.08** | 2.97 / 2.44 | **71.96** / **37.08** | **30.62** / **34.10** | **86.12** / **12.32** | **38.51** / **33.38** |
| `linux-x86_64` | 2.83 / 1.41 | 1.78 / 1.85 | 2.14 / 2.98 | **4.62** / 2.22 | **11.33** / **6.72** | 2.64 / 1.82 | **4.77** / **9.16** | 1.09 / 1.71 |
| `windows-x86_64` | 2.30 / 1.17 | 0.84 / 1.23 | 2.73 / 2.46 | 2.53 / 2.65 | **18.98** / 2.78 | 2.88 / 2.41 | 1.83 / 3.34 | 1.61 / 0.59 |
| `macos-x86_64` | 3.44 / 1.75 | 1.40 / 1.77 | 3.43 / 3.56 | 2.55 / 3.86 | 1.10 / 1.55 | 2.36 / 1.74 | 2.14 / 1.37 | 2.03 / 2.79 |

The symmetric targets and their null controls, 1,000,000 samples, passes 1 / 2 / 3 / 4
(the first two with the defaults, the last two with `prime=1`):

| Target | `linux-arm64` | `macos-arm64` | `windows-arm64` | `linux-x86_64` | `windows-x86_64` | `macos-x86_64` |
|---|---|---|---|---|---|---|
| `aead_aes_gcm_encrypt_null` | 1.62 / 0.98 / 3.08 / 2.08 | 2.33 / 1.61 / 1.66 / 2.05 | **7.09** / 3.85 / 0.76 / 0.61 | 1.45 / 1.51 / 1.76 / 1.31 | 0.65 / 1.27 / 1.25 / 1.02 | 0.67 / 1.15 / 1.54 / 2.16 |
| `aead_aes_gcm_decrypt_null` | 2.96 / 1.33 / 0.80 / 1.87 | 1.46 / 2.30 / 1.33 / 0.89 | 2.55 / 2.76 / 2.34 / 0.49 | 0.67 / 1.63 / 1.91 / 1.52 | **13.80** / **28.37** / 1.80 / 2.20 | 0.69 / 0.71 / 0.88 / 1.03 |
| `aead_chacha20_poly1305_encrypt_null` | 0.69 / 1.61 / 0.98 / 1.18 | 2.03 / 1.20 / 1.47 / 1.68 | 1.91 / 2.20 / 1.35 / 0.89 | 1.60 / 1.06 / 1.22 / 1.45 | 1.47 / 1.55 / 1.88 / 4.30 | 1.48 / 1.44 / 0.68 / 1.33 |
| `aead_aes_kw_wrap_null` | **32.58** / **35.93** / 1.87 / 2.19 | 0.98 / 1.67 / 1.83 / 1.85 | 1.06 / **5.39** / 0.96 / 1.04 | 1.08 / 1.61 / 1.46 / 1.46 | 2.15 / 1.64 / 2.07 / 1.97 | 1.82 / 1.00 / 1.27 / 1.31 |
| `kdf_hkdf_sha256_null` | 0.76 / 1.38 / 1.85 / 1.32 | 1.30 / 1.71 / 2.19 / 1.24 | 0.69 / 1.83 / 1.68 / 1.60 | 0.97 / 1.60 / 0.22 / 1.42 | 2.00 / 2.37 / 0.96 / 1.32 | 1.41 / 2.06 / 2.47 / 1.02 |
| `aead_aes_gcm_encrypt` | 1.95 / 0.89 / 2.44 / 1.41 | 1.84 / 0.73 / 2.93 / 2.30 | 3.60 / 1.24 / 1.56 / 0.99 | 1.72 / 2.19 / 2.42 / 2.64 | 1.50 / 1.36 / 1.09 / 0.87 | 1.58 / 0.63 / 1.37 / 3.56 |
| `aead_aes_gcm_decrypt` | 2.42 / **6.63** / 1.32 / 1.46 | 2.88 / 1.63 / 1.21 / 1.56 | **4.70** / **8.40** / 2.59 / 1.19 | 2.35 / 1.14 / 2.34 / 0.63 | **12.39** / **32.61** / 1.22 / 2.41 | 1.59 / 1.48 / 1.93 / 1.35 |
| `aead_aes_gcm_reject` | 1.32 / 1.60 / 2.67 / 2.17 | 1.60 / 0.66 / 1.55 / 0.76 | **38.66** / **21.72** / 1.80 / 1.42 | 2.42 / 2.04 / 1.24 / 2.71 | **54.09** / **58.16** / 2.27 / 1.59 | 1.73 / 2.65 / 1.68 / 1.20 |
| `aead_chacha20_poly1305_encrypt` | 1.23 / 1.87 / 2.42 / 1.88 | 1.68 / 0.60 / 1.55 / 1.73 | 0.73 / 1.63 / 0.95 / 1.19 | 1.38 / 0.98 / 1.78 / 2.01 | 3.82 / 1.32 / 2.32 / 0.72 | 1.69 / 2.61 / 1.15 / 1.70 |
| `aead_aes_kw_wrap` | 2.77 / **32.34** / 1.35 / 1.63 | 0.95 / 1.32 / 1.08 / 1.67 | **12.95** / **9.44** / 0.46 / 2.59 | 1.04 / 0.95 / 1.72 / 0.70 | 0.85 / 1.02 / 1.30 / 1.40 | 2.45 / 1.04 / 2.07 / 0.90 |
| `kdf_hkdf_sha256` | 1.08 / 0.52 / 1.12 / 1.61 | 1.80 / 0.92 / 1.11 / 0.73 | 1.14 / 1.77 / 1.44 / 1.23 | 1.74 / 0.88 / 1.79 / 1.42 | 1.29 / 0.32 / 0.89 / 1.00 | 2.32 / 2.22 / 1.13 / 1.89 |

What the repetition adds:

- **ML-KEM, again.** Without priming the two Neoverse-N2 runners flag the null controls
  and the secret-only targets as before; with priming every one of the 13 targets and both
  null controls is below the threshold on all six machines, with one exception: 4.62 for
  `mlkem_1024_decaps_secret` in pass 3 on the Linux x86_64 runner (Xeon 6975P-C). The same
  target on identical input gives 1.59 in pass 4 and 0.63 and 2.36 unprimed, and its null
  control is at 0.81 and 1.85 in the primed passes. It is reported here and
  not counted as cleared: one value above the threshold in 180 (15 targets, six machines,
  two primed passes).
- **The symmetric null controls are flagged where their targets are, and priming removes
  both.** On the Windows x86_64 runner (an EPYC 9V45 this time) `aead_aes_gcm_decrypt_null`
  gives 13.8 and 28.4 with the defaults, next to 12.4 and 32.6 for `aead_aes_gcm_decrypt`
  and 54.1 and 58.2 for `aead_aes_gcm_reject`; with priming all three are between 1.2 and
  2.4. At the level `normal` the same job flags `aead_aes_gcm_decrypt`, `_reject`, their
  two hardware-backend variants and the null control in both unprimed runs (6.14 to 28.1)
  and nothing in the primed run (largest 2.92). On the Neoverse-N2 Linux runner
  `aead_aes_kw_wrap_null` gives 32.6 and 35.9 with the defaults and 1.87 and 2.19 with
  priming; its target gives 2.77 and 32.3, then 1.35 and 1.63 (`aead_aes_gcm_decrypt` is
  flagged once there as well, 6.63 in pass 2). So on these two machines the
  flags on the symmetric targets are the same artefact as the ML-KEM ones: the decryption
  targets copy a key, a ciphertext and a tag out of the pool, the key-wrap targets a key and
  a plaintext, and identical bytes are enough to produce the flag. The Windows arm64 runner
  fits: with the defaults `aead_aes_gcm_reject` (38.7 and 21.7), `aead_aes_kw_wrap` (13.0
  and 9.44) and `aead_aes_gcm_decrypt` (4.70 and 8.40) are flagged and two null controls
  once each (`aead_aes_gcm_encrypt_null` 7.09, `aead_aes_kw_wrap_null` 5.39); with priming
  none of the eleven is above 2.59. Nothing is flagged in this group on the M1, the Xeon and
  the Core i7.
- **Not covered by this run:** the processor on which the symmetric flags were most frequent
  and on which priming did not remove them, the EPYC 7763 under Windows (item 3 above; in
  run 3 of that job in workflow run 50640696661, with priming, `aead_aes_kw_wrap` 24.1,
  `kdf_hkdf_sha256` 10.0, `aead_aes_gcm_decrypt` 9.64). GitHub assigned an EPYC 9V45 to the
  Windows job of this run, so there is no null-control result for the EPYC 7763. Item 3
  stays open for that processor.
- **UOV is unchanged.** On the two Neoverse-N2 runners `uov_ip_sign_null` and `uov_ip_sign`
  are flagged with and without priming (Linux: null control 27.3 and 14.5, then 8.43 and
  20.2 with priming; target 27.2 and 39.8, then 18.9 and 12.9. Windows: null control 72.0
  and 37.1, then 30.6 and 34.1; target 86.1 and 12.3, then 38.5 and 33.4). On the x86_64 runners of this
  run the UOV null control is flagged without priming (11.3 and 6.72 on Linux, where
  `uov_ip_sign` reads 4.77 and 9.16; 19.0 in one pass on Windows) and not with it.
- **Level `normal` with priming.** The primed run of all 78 targets flags nothing but the
  public-data targets on five platforms. On the Windows arm64 runner it flags `qruov_sign`
  (5.29) and `uov_ip_sign_null` (4.62), which belong to the open items 1 and 2.
- **The CPU detection module changed nothing that these measurements see.** The `_hw`
  targets run the hardware backend on all six platforms, as before (no fall-back message in
  any log), and the comparison of the two runs is machine against machine of the same
  label, not tree against tree.

##### A third complete run, on other arm64 processors

Run 50660430535 (`5b1ed03` merged into `main` at `a35433d`) ran the same 78 targets once
more. Its analysis passes use the level `thorough`, as every pull-request run of the
workflow does since then: 50,000 samples for the ML-KEM targets, 5,000 for the HPKE, hybrid
and UOV targets, 100,000 for the symmetric ones, a tenth of the two runs above. GitHub
assigned other arm64 processors than before to two of the three arm64 jobs:

| Platform | Runner label and image | CPU as reported | System | Pinned |
|---|---|---|---|---|
| `linux-arm64` | `ubuntu-24.04-arm`, 20261213.212.1 | Neoverse-V3, 4 CPUs | Ubuntu 24.04.5, Linux 7.0.0-1020-azure | `taskset -c 2` |
| `macos-arm64` | `macos-15`, 20261215.0602.1 | Apple M1 (Virtual), 3 CPUs | macOS 15.8.3 | no |
| `windows-arm64` | `windows-11-arm`, 20261213.244.1 | Cobalt 200, 4 cores | Windows 11 Enterprise 10.0.26200 | no |
| `linux-x86_64` | `ubuntu-24.04`, 20261129.29.1 | INTEL(R) XEON(R) PLATINUM 8573C, 4 CPUs | Ubuntu 24.04.5, Linux 7.0.0-1020-azure | `taskset -c 2` |
| `windows-x86_64` | `windows-2022`, 20261213.394.1 | AMD EPYC 9V74 80-Core Processor, 4 logical processors | Windows Server 2022 Datacenter 10.0.20348 | no |
| `macos-x86_64` | `macos-15-intel`, 20261215.0925.1 | Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz, 4 CPUs | macOS 15.8.3 | no |

On the Neoverse-V3 `cntvct_el0` advances in steps of 4 ns (gcd of the steps of 1,000,000
reads; 39.1 ns per read), not 8 ns as on the Neoverse-N2: the step belongs to the machine,
not to the label, and the harness measures it at every start. The other time sources read
as before (`mach_absolute_time` 41.67 ns, 16.0 ns per read; `QueryPerformanceCounter`
100 ns, 38.2 ns per read on the Cobalt 200).

The targets other than the eleven public-data targets at the level `normal`:

| Platform | Run 1 | Run 2 | Run 3 (`prime=1`) |
|---|---|---|---|
| `linux-arm64` | 3 flagged: `qruov_q7_sign` 8.99, `mlkem_768_decaps_secret` 5.18, `qruov_sign` 4.84 | 2 flagged: `mlkem_1024_decaps_null` 6.39, `mlkem_1024_decaps_secret_rej` 6.26 | 1 flagged: `qruov_sign` 6.99 |
| `macos-arm64` | none; largest 3.22 | none; largest 2.91 | none; largest 3.13 |
| `windows-arm64` | 1 flagged: `qruov_sign` 5.76 | none; largest 3.80 | none; largest 3.20 |
| `linux-x86_64` | none; largest 3.20 | none; largest 3.36 | none; largest 2.82 |
| `windows-x86_64` | none; largest 3.10 | none; largest 3.33 | 1 flagged: `aead_aes_gcm_reject_hw` 8.13 |
| `macos-x86_64` | none; largest 3.19 | none; largest 2.71 | none; largest 3.00 |

The public-data targets are flagged in these runs with seven exceptions, six of them at
1,000 samples: `hpke_mlkem1024_p384_open` 2.78 (M1, run 3), 3.16 and 2.34 (Core i7, runs 1
and 2); its public-only control 4.45 (Xeon, run 3) and 4.05 (EPYC 9V74, run 2);
`hpke_mlkem_768_open` 4.37 and, at 10,000 samples, `mlkem_768_decaps` 2.60 (both EPYC 9V74,
run 3). The six of them that the analysis passes contain are flagged on all six machines
in all four passes (5.88 to 517).

The analysis targets at the level `thorough` (largest max|t| of the group; passes 1 / 2
unprimed, passes 3 / 4 with `prime=1`):

| Platform | the two ML-KEM null controls, unprimed | primed | the 13 ML-KEM targets without a public difference, unprimed | primed | `uov_ip_sign_null`, unprimed | primed | `uov_ip_sign`, unprimed | primed |
|---|---|---|---|---|---|---|---|---|
| `linux-arm64` | **9.42** / **7.81** | 2.05 / 1.93 | **9.38** / **10.20** | 2.60 / 2.30 | 2.50 / 2.81 | 1.99 / 2.88 | 2.52 / **9.28** | 1.75 / 0.98 |
| `macos-arm64` | 2.92 / 2.47 | 1.19 / 3.84 | 1.94 / 2.28 | 2.18 / 2.36 | 1.46 / 1.00 | 1.53 / 2.08 | 0.74 / 1.80 | 1.51 / 2.75 |
| `windows-arm64` | **5.17** / 3.43 | 1.96 / 0.93 | **6.83** / **4.61** | 2.78 / 2.42 | 2.03 / **6.66** | 1.40 / 1.82 | 3.64 / 4.13 | 0.85 / 3.81 |
| `linux-x86_64` | 1.32 / 1.54 | 2.17 / 1.22 | 2.50 / 2.94 | 2.64 / 3.29 | 1.41 / 2.70 | 2.01 / 1.58 | 1.47 / 2.34 | 1.19 / 1.32 |
| `windows-x86_64` | 2.30 / 2.67 | 1.39 / 1.89 | 3.07 / 2.46 | 2.59 / 2.07 | 2.07 / 1.72 | 1.33 / 1.38 | 2.06 / 2.05 | 1.06 / 1.47 |
| `macos-x86_64` | 1.39 / 1.44 | 2.41 / 1.16 | 2.73 / 3.17 | 2.83 / 2.15 | 1.81 / 1.19 | 1.54 / 2.08 | 1.66 / 1.25 | 1.30 / 2.02 |

The six symmetric targets and their five null controls, 100,000 samples, four passes on six
machines: none of the 264 values is above the threshold; the largest is 4.20
(`aead_aes_kw_wrap`, pass 1 on the Neoverse-V3), the largest of a null control 3.18.

What this run adds, and what it does not:

- **The harness artefact is not a property of the Neoverse-N2 alone.** The Neoverse-V3 and
  the Cobalt 200 flag the ML-KEM null controls without priming as well (9.42 and 7.81; 5.17
  in one pass), and the secret-only targets next to them. With priming both null controls
  and all 13 targets are below the threshold on all six machines (largest 3.84 for a null
  control, 3.29 for a target), which makes three runs in which that holds, with the one
  value of 4.62 in the second.
- **UOV with priming is below the threshold on these two arm64 processors** (null control
  at most 2.88, target at most 3.81), at 5,000 samples. Without priming the target is
  flagged once on the Neoverse-V3 (9.28) and the null control once on the Cobalt 200 (6.66).
  This is not the same test as in the two runs above, where both were flagged with priming
  on the Neoverse-N2 at 50,000 samples: the processor differs and the sample count is a
  tenth. Item 1 of "What is not resolved" stays open for the Neoverse-N2.
- **QR-UOV is flagged again, and on other processors than before.** On the Neoverse-V3:
  `qruov_q7_sign` 8.99, 3.58 and 2.67 in the three runs, `qruov_sign` 4.84, 2.71 and 6.99
  (the last with priming). On the Cobalt 200: `qruov_sign` 5.76, 3.03 and 1.34. On the M1
  and the three x86_64 machines neither is above 2.86. With this run the flags of these two
  targets come from all four arm64 server processors seen (Neoverse-N2, Cobalt 100,
  Neoverse-V3, Cobalt 200) and from no other machine; 8.99 is the largest value so far. Item 2 stays open, and this run makes it less
  likely to be chance. There is still no variant that separates a key-dependent time from
  the public-data effect section 5d expects for this scheme, and no QR-UOV null control.
- **One new flag on the Windows x86_64 runner:** `aead_aes_gcm_reject_hw` 8.13 in the primed
  run on the EPYC 9V74 (1.26 and 1.85 in the two unprimed runs of the same job;
  `aead_aes_gcm_decrypt_hw` 3.74 in the same run). The same run of the same job is the one
  in which two public-data targets were not flagged, one of them `mlkem_768_decaps` at
  10,000 samples. The target is one of those of
  item 3 (flagged in 4 of 9 runs on the EPYC 7763). It has no null control of its own and
  was not in the analysis passes; `aead_aes_gcm_reject`, the same test on the portable
  backend, is at 2.24, 1.42, 3.66 and 2.71 there. Reported, not explained.
- **Memcheck** gave the table of section 1a once more, number for number.

##### The runs after the FAEST update: memcheck on the ARM code, and null controls on the EPYC 7763

Two more complete runs followed. Run 50953018768 (`096e04a` merged into `a35433d`, the tree
of the run above) is summarised in one paragraph at the end. Run 50958713973 (`d9c42a2`, on
`main` at `366fb97`) is the first on the tree with faest-ref 3.1.0 (section 8), on which
`ct_check` lists 96 targets; its Valgrind part is in section 1a. The dudect harness is
unchanged (78 targets), the analysis passes are at the level `thorough`. The machines of
run 50958713973:

| Platform | Runner label and image | CPU as reported | System | Pinned |
|---|---|---|---|---|
| `linux-arm64` | `ubuntu-24.04-arm`, 20261213.212.1 | Neoverse-N2, 4 CPUs | Ubuntu 24.04.5, Linux 7.0.0-1020-azure | `taskset -c 2` |
| `macos-arm64` | `macos-15`, 20261215.0602.1 | Apple M1 (Virtual), 3 CPUs | macOS 15.8.3 | no |
| `windows-arm64` | `windows-11-arm`, 20261213.244.1 | Cobalt 100, 4 logical processors | Windows 11 Enterprise 10.0.26200 | no |
| `linux-x86_64` | `ubuntu-24.04`, 20261129.29.1 | Intel(R) Xeon(R) 6975P-C, 4 CPUs | Ubuntu 24.04.5, Linux 7.0.0-1018-aws | `taskset -c 2` |
| `windows-x86_64` | `windows-2022`, 20261213.394.1 | AMD EPYC 7763 64-Core Processor, 4 logical processors | Windows Server 2022 Datacenter 10.0.20348 | no |
| `macos-x86_64` | `macos-15-intel`, 20261215.0925.1 | Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz, 4 CPUs | macOS 15.8.3 | no |

The targets other than the eleven public-data targets at the level `normal` (the
public-data targets are flagged in all 18 runs, except `hpke_mlkem1024_p384_open` and its
public-only control at 1,000 samples in five of the six runs on the two macOS runners):

| Platform | Run 1 | Run 2 | Run 3 (`prime=1`) |
|---|---|---|---|
| `linux-arm64` | 7 flagged: `mlkem_1024_decaps_null` 17.26, `mlkem_1024_decaps_secret_rej` 15.74, `mlkem_1024_decaps_secret` 15.36, `mlkem_768_decaps_null` 9.44, `mlkem_768_decaps_secret` 8.59, `mlkem_768_decaps_secret_rej` 7.98, `mlkem_1024_decaps_ct` 4.85 | 11 flagged: `mlkem_1024_decaps_null` 17.35, `mlkem_1024_decaps_secret_rej` 17.25, `mlkem_1024_decaps_secret` 15.42, `mlkem_768_decaps_secret` 12.26, `mlkem_768_decaps_null` 11.43, `mlkem_768_decaps_secret_rej` 10.79, `mlkem_768_decaps_ct` 5.87, `aead_aes_kw_wrap` 5.43, `mlkem_1024_decaps_ct` 5.38, `mlkem_768_decaps_reject` 5.09, `uov_ip_sign_null` 4.64 | none; largest 4.23 |
| `macos-arm64` | none; largest 2.98 | none; largest 3.75 | none; largest 3.54 |
| `windows-arm64` | 7 flagged: `uov_ip_sign_null` 9.26, `uov_ip_sign` 7.89, `qruov_sign` 4.98, `mlkem_768_decaps_secret` 4.82, `mlkem_1024_decaps_secret_rej` 4.81, `mlkem_768_decaps_secret_rej` 4.70, `mlkem_768_decaps_reject` 4.62 | 5 flagged: `uov_ip_sign` 9.78, `uov_ip_sign_null` 8.11, `mlkem_1024_decaps_secret` 7.57, `mlkem_1024_decaps_secret_rej` 7.13, `mlkem_1024_decaps_null` 4.79 | none; largest 3.27 |
| `linux-x86_64` | none; largest 2.81 | none; largest 2.64 | none; largest 3.54 |
| `windows-x86_64` | 3 flagged: `ascon_aead128_ex_dec` 16.54, `aead_aes_kw_unwrap` 9.21, `aead_aes_kw_wrap` 6.63 | 3 flagged: `aead_aes_gcm_decrypt` 9.10, `aead_aes_gcm_reject_hw` 6.43, `kdf_hmac_verify` 5.80 | 5 flagged: `aead_chacha20_poly1305_encrypt` 15.90, `aead_aes_kw_wrap` 9.45, `aead_aes_kw_unwrap` 9.17, `ascon_aead128_ex_dec` 6.94, `aead_aes_gcm_reject_hw` 5.82 |
| `macos-x86_64` | none; largest 4.10 | none; largest 2.99 | none; largest 3.08 |

The analysis targets (largest max|t| of the group; passes 1 / 2 unprimed, passes 3 / 4 with
`prime=1`):

| Platform | the two ML-KEM null controls, unprimed | primed | the 13 ML-KEM targets without a public difference, unprimed | primed | `uov_ip_sign_null`, unprimed | primed | `uov_ip_sign`, unprimed | primed |
|---|---|---|---|---|---|---|---|---|
| `linux-arm64` | **33.47** / **28.66** | 1.59 / 1.63 | **35.80** / **29.83** | 2.44 / 2.88 | **6.10** / **5.58** | 3.63 / 1.72 | **7.96** / **5.98** | 4.04 / 2.94 |
| `macos-arm64` | 1.66 / 1.14 | 1.20 / 1.81 | 1.98 / 2.45 | 2.53 / 2.60 | 2.22 / 0.97 | 1.39 / 1.00 | 2.44 / 1.59 | 1.76 / 1.60 |
| `windows-arm64` | **11.33** / **13.44** | 1.33 / 1.90 | **14.17** / **13.38** | 2.27 / 2.37 | **23.58** / **23.53** | **9.82** / 3.25 | **7.73** / **7.28** | **8.42** / **12.37** |
| `linux-x86_64` | 1.44 / 1.70 | 1.45 / 1.98 | 2.05 / 2.51 | 2.11 / 2.48 | 1.22 / 2.14 | 1.07 / 1.46 | 2.00 / 1.97 | 1.32 / 1.74 |
| `windows-x86_64` | 1.95 / 4.31 | 3.12 / 2.30 | **5.67** / 3.87 | 2.44 / 3.20 | **6.11** / **10.37** | 2.82 / 1.91 | 4.15 / 1.84 | 1.60 / 2.37 |
| `macos-x86_64` | 1.51 / 1.45 | 1.82 / 1.22 | 3.27 / 3.31 | 3.19 / 3.27 | 1.43 / 1.38 | 1.12 / 2.20 | 2.13 / 1.08 | 1.96 / 1.73 |

The symmetric targets and their null controls, 100,000 samples, passes 1 / 2 / 3 / 4 (the
last two with `prime=1`):

| Target | `linux-arm64` | `macos-arm64` | `windows-arm64` | `linux-x86_64` | `windows-x86_64` | `macos-x86_64` |
|---|---|---|---|---|---|---|
| `aead_aes_gcm_encrypt_null` | 1.48 / 1.06 / 1.85 / 1.14 | 1.47 / 1.03 / 1.21 / 1.22 | 1.04 / 0.84 / 1.78 / 1.95 | 0.77 / 0.61 / 1.45 / 1.51 | 1.31 / 0.82 / 1.88 / 1.02 | 1.78 / 2.14 / 2.18 / 1.33 |
| `aead_aes_gcm_decrypt_null` | 1.10 / 1.59 / 1.08 / 1.76 | 1.06 / 1.48 / 1.49 / 1.44 | 1.95 / 0.95 / 1.17 / 0.67 | 0.65 / 2.70 / 2.36 / 1.29 | 2.08 / 1.23 / 1.07 / 2.31 | 1.83 / 2.38 / 1.14 / 2.03 |
| `aead_chacha20_poly1305_encrypt_null` | 1.54 / 1.13 / 1.12 / 0.59 | 0.94 / 0.68 / 1.89 / 0.65 | 0.62 / 1.59 / 0.80 / 0.66 | 0.79 / 1.52 / 0.65 / 1.29 | 0.89 / 1.10 / 1.39 / 1.49 | 1.28 / 1.19 / 1.97 / 1.35 |
| `aead_aes_kw_wrap_null` | **9.04** / 0.90 / 2.18 / 1.50 | 1.37 / 1.43 / 1.57 / 1.47 | 0.79 / 1.93 / 2.25 / 0.65 | 1.79 / 1.59 / 0.99 / 1.24 | 1.67 / 0.56 / 1.02 / 1.33 | 0.68 / 1.49 / 1.31 / 1.15 |
| `kdf_hkdf_sha256_null` | 2.11 / 1.32 / 1.17 / 1.75 | 0.89 / 1.48 / 0.66 / 1.82 | 2.75 / 1.18 / 0.54 / 2.00 | 2.17 / 1.31 / 1.69 / 1.09 | 1.28 / 1.67 / 2.23 / 1.99 | 1.19 / 1.73 / 2.07 / 1.07 |
| `aead_aes_gcm_encrypt` | 1.47 / 0.53 / 1.18 / 3.66 | 2.07 / 1.06 / 1.30 / 2.61 | 3.68 / 3.92 / 0.85 / 2.51 | 1.60 / 2.47 / 1.67 / 1.18 | **5.22** / **6.24** / **5.03** / **5.02** | 1.70 / 1.33 / 1.40 / 1.14 |
| `aead_aes_gcm_decrypt` | 1.68 / 0.77 / 1.45 / 0.69 | 1.65 / 2.15 / 2.07 / 2.95 | 1.88 / 1.47 / 0.47 / 2.24 | 1.25 / 1.96 / 0.79 / 1.47 | 2.17 / 2.21 / **5.05** / 3.91 | 1.97 / 2.22 / 3.19 / 1.54 |
| `aead_aes_gcm_reject` | 1.60 / 2.10 / 1.15 / 0.90 | 1.87 / 1.15 / 1.46 / 1.31 | 1.50 / 1.64 / 1.65 / 1.25 | 1.54 / 2.29 / 2.24 / 2.12 | 0.94 / 2.15 / 2.45 / 2.33 | 1.56 / 0.74 / 1.19 / 1.51 |
| `aead_chacha20_poly1305_encrypt` | 0.53 / 1.90 / 1.30 / 0.81 | 2.47 / 1.22 / 2.30 / 0.67 | 0.67 / 2.57 / 1.44 / 1.57 | 1.39 / 1.08 / 0.98 / 1.43 | **30.85** / **8.01** / **7.38** / **21.82** | 1.27 / 1.52 / 0.91 / 1.01 |
| `aead_aes_kw_wrap` | 1.14 / 0.83 / 1.81 / 0.97 | 1.76 / 1.65 / 0.60 / 1.57 | 2.37 / **8.16** / 2.62 / 2.83 | 1.22 / 2.44 / 1.77 / 1.80 | 3.40 / 3.81 / **5.22** / **7.18** | 1.42 / 1.35 / 2.20 / 1.61 |
| `kdf_hkdf_sha256` | 2.72 / 1.42 / 0.59 / 0.60 | 1.12 / 1.62 / 0.82 / 1.29 | 1.57 / 0.93 / 1.56 / 1.64 | 2.37 / 2.30 / 1.87 / 1.00 | 0.57 / 0.86 / 1.48 / 2.22 | 1.12 / 1.57 / 1.22 / 2.03 |

What this run shows:

- **On the EPYC 7763 under Windows, symmetric targets are flagged while their null controls
  are not. This is a finding that the harness artefact does not explain.** It is the first
  run with null controls on that processor (item 3 of "What is not resolved").
  `aead_chacha20_poly1305_encrypt` is flagged in all four passes, primed or not (30.9, 8.01,
  7.38, 21.8), and its null control is at 0.89 to 1.49 in the same four passes of the same
  job. `aead_aes_gcm_encrypt` is flagged in all four passes (5.02 to 6.24; null control 0.82
  to 1.88), `aead_aes_kw_wrap` in the two primed passes (5.22, 7.18; null control at most
  1.67) and `aead_aes_gcm_decrypt` in one (5.05; null control at most 2.31). At the level
  `normal` the same job flags `ascon_aead128_ex_dec` (16.5 and, primed, 6.94),
  `aead_aes_kw_wrap` and `aead_aes_kw_unwrap` (6.63 to 9.45), `aead_aes_gcm_decrypt` (9.10),
  `aead_aes_gcm_reject_hw` (6.43, 5.82), `kdf_hmac_verify` (5.80) and
  `aead_chacha20_poly1305_encrypt` (15.9 in the primed run; 3.88 and 1.37 before).
  What the comparison with the null controls says: with identical bytes in both classes
  the measurement is quiet on this machine, so the differences come with the *values* of
  key and plaintext, or with the fact that one class repeats one value and the other does
  not, which a null control cannot tell apart. What speaks against a property of the code:
  the same binary flags nothing of this family on the Xeon under Windows; the code of these targets has no
  secret-dependent branch or address under memcheck (section 1a, x86_64, both compilers),
  ChaCha20-Poly1305 has no table and no data-dependent instruction, and the values change
  between passes on identical input (30.9 and 8.01). What speaks for taking it seriously:
  it is the same family of targets in every run on this processor and in none of the null
  controls. **It is open and unexplained, and it is no longer covered by the explanation
  given for the EPYC 9V45.** To settle it: this processor (Zen 3) under Windows and under
  Linux on a dedicated machine, and a control whose two classes hold two different fixed
  values.
- **Where else this family was flagged, run by run** (machines other than the EPYC 7763
  under Windows; `kw` stands for `aead_aes_kw_wrap`):

  | Run | Unprimed | With `prime=1` |
  |---|---|---|
  | 50640696661 | Neoverse-N2, Linux: `kw` 5.23 | none |
  | 50648117602 | Neoverse-N2, Linux: `kw` 32.3 and its null control 32.6 and 35.9, `aead_aes_gcm_decrypt` 6.63. Cobalt 100: `aead_aes_gcm_reject` 38.7 and 21.7, `kw` 13.0 and 9.44, `aead_aes_gcm_decrypt` 4.70 and 8.40, `aead_aes_kw_unwrap` 7.71, two null controls once each (7.09, 5.39). EPYC 9V45, Windows: see "The repetition" above | none |
  | 50660430535 | none | EPYC 9V74, Windows: `aead_aes_gcm_reject_hw` 8.13 |
  | 50953018768 | Neoverse-V3: `aead_chacha20_poly1305_decrypt` 4.53. Cobalt 100: `kw` 8.10, its null control 5.93. EPYC 9V74, Linux: `aead_chacha20_poly1305_decrypt` 7.54, `kdf_hkdf_sha256` 6.70 | none |
  | 50958713973 | Neoverse-N2, Linux: `kw` 5.43, its null control 9.04. Cobalt 100: `kw` 8.16 | none |
  | 50965550252 | Cobalt 100: `kw` 10.3, its null control 7.84. EPYC 9V74, Linux and Windows: see the next subsection | EPYC 9V74, Linux: `aead_chacha20_poly1305_decrypt` 8.14, `aead_aes_gcm_decrypt_hw` 6.54, `aead_aes_gcm_reject_hw` 6.17. EPYC 9V74, Windows: `aead_aes_gcm_decrypt` 5.13, `aead_aes_gcm_decrypt_hw` 4.76, `aead_aes_gcm_decrypt_null` 4.75 |

  Nothing of this family was flagged on the M1, the Core i7 or the Xeons under Linux in
  these runs.
- **ML-KEM**: with priming, both null controls and all 13 targets below the threshold on
  all six machines once more (largest 3.27), also on the EPYC 7763.
- **UOV**: on the Cobalt 100 flagged with priming again (target 8.42 and 12.4, null control
  9.82 and 3.25); on the Neoverse-N2 under Linux not flagged with priming at these 5,000
  samples (target 4.04 and 2.94, null control 3.63 and 1.72), where 50,000 samples flagged
  both in the two runs at the level `extreme`. Item 1 is unchanged.
- **QR-UOV**: `qruov_sign` 4.98 on the Cobalt 100 in one run; 4.23 (primed) on the
  Neoverse-N2 is the largest value below the threshold of that job.
- **FAEST with the ARM code** (ARMv8 AES, NEON; the memcheck logs of section 1a show
  that selection on linux-arm64): `faest_128f_sign`, 400 samples per run, max|t| 0.98, 1.26, 1.25
  (Neoverse-N2), 1.76, 1.65, 1.39 (M1), 1.36, 1.56, 0.51 (Cobalt 100), and 1.16 to 2.13 on
  the three x86_64 machines. Median time per signature: 11.1 ms on the Neoverse-N2, 7.6 to
  10.4 ms on the M1, 11.4 ms on the Cobalt 100 (0.40 s, 0.65 s and 0.036 s with the code
  before the update). At 400 samples this can show a gross difference only.

Run 50953018768, on the earlier tree (Neoverse-V3, Cobalt 100, M1, EPYC 9V74 under Linux,
Xeon Platinum 8573C under Windows, Core i7-8700B): memcheck as in section 1a. With priming
both ML-KEM null controls and the 13 targets are below the threshold on all six machines
(largest 3.63). `uov_ip_sign` and its null control are flagged on the Cobalt 100 with
priming (9.88 and 14.4; 3.94 and 7.26). On the Neoverse-V3 `qruov_q7_sign` 8.97 and, primed,
4.96, `qruov_sign` 8.49. On the EPYC 9V74 under Linux `aead_chacha20_poly1305_decrypt` 7.54
and `kdf_hkdf_sha256` 6.70 in the two unprimed runs at the level `normal`, the first flags
of this family on an x86_64 Linux machine; nothing in the primed run and nothing of this
family in the analysis passes of that job. The Windows x86_64 job (Xeon) flagged nothing but public-data targets.

##### Run 50965550252: the same tree once more, on two EPYC 9V74

Run 50965550252 (`badce7a` on `main` at `366fb97`; the head differs from that of run
50958713973 in documentation only) repeated everything. The macos-arm64 job was started a
second time: the first attempt ended while downloading zig
(`curl: (56) Recv failure: Connection reset by peer`), before anything was built. Memcheck
gave the numbers of section 1a for the 96 targets again (arm64 on two Neoverse-N2, x86_64 on
two EPYC 9V45). The dudect machines, with the images and systems of the table above:
Neoverse-V3 (`linux-arm64`), Apple M1 (Virtual), Cobalt 100, AMD EPYC 9V74 80-Core Processor
on both `linux-x86_64` (Linux 7.0.0-1020-azure) and `windows-x86_64`, Core i7-8700B. The
EPYC 7763 was not assigned.

The targets other than the eleven public-data targets at the level `normal` (the
public-data targets are flagged except, at 1,000 samples, `hpke_mlkem_768_open` 1.94 and
`hybrid_xwing_decaps` 3.01 in run 3 on the Windows x86_64 runner and
`hpke_mlkem1024_p384_open` or its public-only control in the three runs on the Core i7):

| Platform | Run 1 | Run 2 | Run 3 (`prime=1`) |
|---|---|---|---|
| `linux-arm64` | 2 flagged: `mlkem_1024_decaps_secret_rej` 6.59, `mlkem_1024_decaps_secret` 4.81 | 3 flagged: `mlkem_1024_decaps_secret` 6.89, `mlkem_1024_decaps_secret_rej` 6.66, `mlkem_1024_decaps_null` 6.20 | 1 flagged: `qruov_q7_sign` 10.10 |
| `macos-arm64` | none; largest 3.28 | none; largest 3.32 | none; largest 2.93 |
| `windows-arm64` | 6 flagged: `uov_ip_sign_null` 12.58, `uov_ip_sign` 8.45, `mlkem_1024_decaps_secret` 5.66, `mlkem_1024_decaps_secret_rej` 5.16, `qruov_sign` 5.00, `mlkem_1024_decaps_null` 4.98 | 7 flagged: `uov_ip_sign_null` 9.09, `uov_ip_sign` 8.72, `mlkem_1024_decaps_secret_rej` 7.92, `mlkem_1024_decaps_null` 7.88, `mlkem_768_decaps_null` 6.24, `mlkem_1024_decaps_secret` 6.18, `mlkem_768_decaps_secret_rej` 4.68 | 1 flagged: `uov_ip_sign` 4.91 |
| `linux-x86_64` | 1 flagged: `aead_chacha20_poly1305_decrypt` 8.50 | 4 flagged: `aead_aes_gcm_decrypt_null` 7.39, `mlkem_1024_decaps_null` 5.39, `mlkem_1024_decaps_secret_rej` 5.20, `mlkem_1024_decaps_secret` 5.03 | 3 flagged: `aead_chacha20_poly1305_decrypt` 8.14, `aead_aes_gcm_decrypt_hw` 6.54, `aead_aes_gcm_reject_hw` 6.17 |
| `windows-x86_64` | 1 flagged: `uov_ip_sign` 5.88 | 1 flagged: `aead_aes_gcm_decrypt` 5.31 | 2 flagged: `aead_aes_gcm_decrypt` 5.13, `aead_aes_gcm_decrypt_hw` 4.76 |
| `macos-x86_64` | none; largest 3.12 | none; largest 2.76 | none; largest 2.92 |

The analysis targets (passes 1 / 2 unprimed, passes 3 / 4 with `prime=1`):

| Platform | the two ML-KEM null controls, unprimed | primed | the 13 ML-KEM targets without a public difference, unprimed | primed | `uov_ip_sign_null`, unprimed | primed | `uov_ip_sign`, unprimed | primed |
|---|---|---|---|---|---|---|---|---|
| `linux-arm64` | **13.34** / **17.90** | 1.65 / 1.90 | **20.26** / **18.77** | 2.77 / 2.74 | 1.35 / 2.41 | 2.01 / 1.97 | 1.63 / 1.96 | 1.50 / 0.95 |
| `macos-arm64` | 2.15 / 1.75 | 2.10 / 1.10 | 2.40 / 2.44 | 2.95 / 2.29 | 1.51 / 1.84 | 1.68 / 2.47 | 1.34 / 1.19 | 1.82 / 1.29 |
| `windows-arm64` | **14.72** / **14.29** | 1.64 / 1.68 | **13.83** / **13.72** | 2.72 / 2.67 | **19.27** / **19.08** | **9.98** / **13.32** | **37.98** / **13.82** | **16.31** / 4.20 |
| `linux-x86_64` | 2.37 / **7.07** | 3.57 / 2.24 | 2.96 / **5.53** | 2.39 / 2.70 | **5.17** / **5.22** | 1.54 / 1.80 | **4.78** / **6.64** | 1.98 / 1.69 |
| `windows-x86_64` | 1.67 / 3.43 | 1.06 / 2.11 | **5.16** / **4.93** | 2.93 / 3.04 | 2.80 / **9.08** | 2.51 / 2.52 | **9.67** / 3.80 | 1.39 / 1.48 |
| `macos-x86_64` | 2.32 / 0.85 | 1.23 / 1.18 | 3.18 / 2.68 | 1.85 / 2.11 | 1.38 / 2.73 | 2.63 / 1.89 | 1.07 / 1.60 | 1.32 / 2.46 |

The symmetric targets and their null controls, 100,000 samples, passes 1 / 2 / 3 / 4:

| Target | `linux-arm64` | `macos-arm64` | `windows-arm64` | `linux-x86_64` | `windows-x86_64` | `macos-x86_64` |
|---|---|---|---|---|---|---|
| `aead_aes_gcm_encrypt_null` | 2.64 / 0.91 / 1.13 / 1.90 | 1.80 / 2.32 / 1.81 / 0.90 | 1.97 / 1.39 / 1.25 / 2.13 | 1.08 / 2.13 / 0.98 / 1.48 | 1.34 / 1.09 / 1.03 / 2.27 | 1.94 / 1.96 / 1.34 / 2.15 |
| `aead_aes_gcm_decrypt_null` | 0.66 / 1.64 / 1.25 / 1.46 | 2.68 / 1.44 / 1.70 / 2.15 | 1.42 / 1.59 / 1.44 / 1.54 | 4.20 / **6.54** / 0.82 / 1.88 | **26.79** / **5.54** / **4.75** / 1.84 | 1.32 / 2.30 / 1.94 / 1.11 |
| `aead_chacha20_poly1305_encrypt_null` | 1.15 / 1.50 / 1.29 / 0.66 | 1.11 / 2.31 / 1.87 / 1.03 | 1.66 / 1.04 / 1.61 / 1.72 | 0.63 / 1.99 / 0.63 / 1.51 | 1.27 / 2.88 / 1.40 / 1.30 | 1.69 / 1.07 / 1.42 / 1.96 |
| `aead_aes_kw_wrap_null` | 1.37 / 1.29 / 1.62 / 1.09 | 1.10 / 1.40 / 1.05 / 1.41 | **7.84** / 1.96 / 0.76 / 2.25 | 1.74 / 1.30 / 1.31 / 1.19 | 2.06 / 1.39 / 2.89 / 2.70 | 1.94 / 1.27 / 1.43 / 2.24 |
| `kdf_hkdf_sha256_null` | 1.51 / 1.28 / 1.27 / 1.63 | 0.94 / 1.53 / 2.50 / 1.26 | 0.90 / 2.01 / 0.74 / 0.92 | 1.20 / 0.68 / 1.21 / 3.81 | 1.42 / 1.28 / 2.00 / 1.61 | 2.13 / 1.11 / 1.08 / 1.30 |
| `aead_aes_gcm_encrypt` | 0.81 / 0.54 / 0.97 / 1.85 | 0.84 / 1.70 / 0.94 / 1.80 | 1.76 / 0.88 / 1.88 / 1.28 | 2.58 / 1.41 / 0.67 / 0.94 | 1.84 / 2.10 / 1.38 / 1.00 | 1.39 / 2.50 / 2.28 / 1.30 |
| `aead_aes_gcm_decrypt` | 1.88 / 0.90 / 2.38 / 0.95 | 1.60 / 2.25 / 1.38 / 1.58 | 2.97 / 2.70 / 0.82 / 1.91 | **8.69** / 2.39 / 0.92 / 2.31 | **9.72** / **13.22** / 1.98 / 1.59 | 2.27 / 1.84 / 1.89 / 2.00 |
| `aead_aes_gcm_reject` | 0.82 / 0.94 / 0.29 / 1.77 | 1.31 / 1.74 / 1.44 / 0.80 | 1.55 / 2.82 / 1.76 / 0.81 | 4.08 / 0.96 / 0.68 / 0.98 | **9.98** / 1.60 / 1.69 / 1.00 | 1.64 / 1.10 / 1.77 / 2.82 |
| `aead_chacha20_poly1305_encrypt` | 1.45 / 1.82 / 0.55 / 1.60 | 2.53 / 0.90 / 1.32 / 3.77 | 0.94 / 2.01 / 1.25 / 1.87 | 2.54 / 0.42 / 1.32 / 1.93 | 1.22 / 0.69 / 1.01 / 2.26 | 1.27 / 1.28 / 1.52 / 2.29 |
| `aead_aes_kw_wrap` | 1.14 / 1.76 / 2.44 / 1.26 | 1.10 / 1.59 / 1.21 / 3.45 | **10.27** / 2.23 / 2.15 / 1.39 | 1.10 / 2.05 / 0.47 / 2.08 | 1.43 / **4.58** / 3.60 / 2.39 | 1.93 / 2.04 / 1.44 / 0.36 |
| `kdf_hkdf_sha256` | 1.79 / 1.50 / 1.47 / 1.43 | 1.59 / 1.22 / 1.06 / 2.07 | 2.28 / 0.66 / 1.20 / 0.59 | 1.28 / 1.01 / 1.18 / 1.79 | 1.24 / 1.32 / 1.18 / 2.08 | 0.77 / 1.83 / 1.64 / 1.70 |

What this run shows:

- **The symmetric family on the EPYC 9V74, under both systems, with null controls flagged
  as well.** Under Linux, level `normal`: `aead_chacha20_poly1305_decrypt` 8.50 unprimed
  and 8.14 **with priming**, `aead_aes_gcm_decrypt_hw` 6.54 and `aead_aes_gcm_reject_hw`
  6.17 with priming, and the null control `aead_aes_gcm_decrypt_null` 7.39 unprimed; in the
  analysis passes `aead_aes_gcm_decrypt` 8.69 and its null control 6.54, both unprimed, and
  nothing with priming. Under Windows, level `normal`: `aead_aes_gcm_decrypt` 5.31 and,
  primed, 5.13, `aead_aes_gcm_decrypt_hw` 4.76 primed; in the analysis passes the null
  control `aead_aes_gcm_decrypt_null` 26.8, 5.54 and, primed, 4.75, next to
  `aead_aes_gcm_decrypt` 9.72 and 13.2, `aead_aes_gcm_reject` 9.98 and `aead_aes_kw_wrap`
  4.58, all unprimed. On this processor the null control is flagged where the target is,
  which is the harness artefact; priming reduces it and, in this run, does not remove it
  everywhere (three flags at the level `normal` under Linux, two under Windows, one null
  control at 4.75). The targets flagged with priming at the level `normal`
  (`aead_chacha20_poly1305_decrypt` and the two `_hw` targets) have no null control of
  their own.
- **ML-KEM**: with priming both null controls and all 13 targets are below the threshold on
  all six machines (largest 3.57); unprimed the Neoverse-V3, the Cobalt 100 and, in one
  pass, the EPYC 9V74 under Linux flag the null controls (7.07 there).
- **UOV** on the Cobalt 100: flagged with priming again (target 16.3 and 4.20, null control
  9.98 and 13.3). On the EPYC 9V74 target and null control are flagged unprimed only.
- **QR-UOV**: `qruov_q7_sign` 10.1 in the primed run on the Neoverse-V3, the largest value
  of all runs; `qruov_sign` 5.00 on the Cobalt 100.
- **FAEST with the ARM code**: `faest_128f_sign` at most 2.75 on the three arm64 runners
  (400 samples per run; that value on the M1, 1.32 and 1.15 at most on the other two), at
  most 1.54 on the x86_64 ones.

##### The native builds of ML-KEM and ML-DSA: the first measurements of their Neon code (run 50981586864)

`main` received the native build of ML-KEM (section 9) and then that of ML-DSA (section 10)
while this work was under review. Three runs belong to this step:

- 50972937536 (`0e44a6a` on `main` at `183adc1`): the last run before the native builds.
  Memcheck as in section 1a (96 targets). dudect on a Neoverse-N2, the M1, a Cobalt 100, a
  Xeon 6973P-C under Linux, an EPYC 9V45 under Windows and the Core i7: with priming both
  ML-KEM null controls and all 13 targets are below the threshold on all six machines
  (largest 3.20); UOV is flagged with priming on the Cobalt 100 (target 6.92 and 7.65, null
  control 5.62 and 9.23); on the EPYC 9V45 `aead_chacha20_poly1305_decrypt` 6.19 and, primed,
  5.32, `aead_aes_gcm_decrypt_hw` 4.88, 6.00 and, primed, 5.24, `aead_aes_gcm_reject_hw`
  14.2, `aead_aes_gcm_reject` 6.26.
- 50977289728 (`31f7272` on `main` at `d4206fc`): the first with the native ML-KEM build
  (99 `ct_check` targets). Its macos-x86_64 job measured and then lost its files (the upload
  failed: `Failed to CreateArtifact: Unable to make request: ENOTFOUND`). Its results are
  given below where they add something.
- **50981586864 (`36d0294` on `main` at `66758a4`): both native builds; 105 `ct_check`
  targets and 82 dudect targets** (the four `mldsa_65_*_native` targets came with the ML-DSA
  build). The memcheck part is in section 1a. The tables below are from this run.

The machines of run 50981586864, each with the line the harness now prints about the CPU
features the library uses:

| Platform | Runner label and image | CPU as reported | System | `cpu features in use` |
|---|---|---|---|---|
| `linux-arm64` | `ubuntu-24.04-arm`, 20261213.212.1 | Neoverse-N2, 4 CPUs | Ubuntu 24.04.5, Linux 7.0.0-1020-azure | `asimd aes pmull sha2 sha512 sha3` |
| `macos-arm64` | `macos-15`, 20261215.0602.1 | Apple M1 (Virtual) | macOS 15.8.3 | `asimd aes pmull sha2 sha512 sha3 dit` |
| `windows-arm64` | `windows-11-arm`, 20261213.244.1 | Cobalt 100 | Windows 11 Enterprise 10.0.26200 | `asimd aes pmull sha2 sha512 sha3` |
| `linux-x86_64` | `ubuntu-24.04`, 20261129.29.1 | Intel(R) Xeon(R) 6975P-C | Ubuntu 24.04.5, Linux 7.0.0-1018-aws | `sse2 ssse3 sse4_1 aes pclmulqdq avx avx2 bmi1 bmi2 adx sha_ni vaes vpclmulqdq rdrand rdseed popcnt` |
| `windows-x86_64` | `windows-2022`, 20261213.394.1 | AMD EPYC 9V45 96-Core Processor | Windows Server 2022 Datacenter 10.0.20348 | the same |
| `macos-x86_64` | `macos-15-intel`, 20261215.0925.1 | Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz | macOS 15.8.3 | `sse2 ssse3 sse4_1 aes pclmulqdq avx avx2 bmi1 bmi2 adx rdrand rdseed popcnt` |

So on all six machines the ML-KEM, HPKE and hybrid targets ran the native ML-KEM build (Neon
on the three arm64 machines, AVX2 on the others), and the `_native` ML-DSA targets ran the
native ML-DSA build (their set-up fails where it is not selected). The running times show
it: the median of `mlkem_768_decaps_secret` on the Neoverse-N2 is 15.7 µs (about 30 µs with the
portable build in run 50640696661), of `mldsa_65_sign_native` 110 µs against 276 µs for
`mldsa_65_sign`, which forces the portable build.

**ML-DSA-65 signing, native (Neon on arm64, AVX2 on x86_64) and portable.** max|t| of the
three runs at the level `normal` (2,000 samples; the third with `prime=1`), then of the four
analysis passes (10,000 samples; the last two with `prime=1`):

| Target | `linux-arm64` | `macos-arm64` | `windows-arm64` | `linux-x86_64` | `windows-x86_64` | `macos-x86_64` |
|---|---|---|---|---|---|---|
| `mldsa_65_sign_native` | 1.24 / 1.65 / 1.24; 2.40 / 2.40 / 2.40 / 2.40 | 1.99 / 1.25 / 0.80; 2.14 / 2.46 / 2.53 / 2.31 | 1.30 / 1.90 / 1.24; 2.38 / 2.44 / 2.49 / 2.52 | 1.50 / 1.60 / 1.58; 0.88 / 0.84 / 1.10 / 0.94 | 1.70 / 1.56 / 1.84; 0.89 / 1.03 / 1.04 / 0.72 | 0.99 / 1.30 / 1.96; 0.85 / 0.99 / 0.79 / 0.77 |
| `mldsa_65_hash_sign_digest_native` | 2.36 / 1.49 / 2.70; 1.06 / 1.06 / 1.14 / 1.04 | 1.52 / 0.97 / 2.66; 1.05 / 0.99 / 0.90 / 0.86 | 2.50 / 1.52 / 2.39; 1.07 / 1.11 / 1.14 / 1.10 | 1.57 / 1.49 / 1.81; 1.33 / 1.44 / 1.12 / 1.31 | 1.53 / 1.52 / 1.54; 1.05 / 1.57 / 1.22 / 1.58 | 1.34 / 1.48 / 1.60; 1.76 / 0.98 / 1.31 / 1.23 |
| `mldsa_65_sign_extmu_native` | 0.92 / 0.48 / 0.94; 1.37 / 1.39 / 1.42 / 1.39 | 1.15 / 0.74 / 0.64; 1.51 / 1.51 / 1.31 / 1.37 | 0.84 / 0.45 / 0.95; 1.84 / 1.39 / 1.33 / 1.38 | 0.78 / 1.20 / 1.07; 2.18 / 2.22 / 2.07 / 2.13 | 0.63 / 0.75 / 0.67; 2.22 / 2.04 / 2.10 / 1.82 | 0.70 / 1.20 / 0.67; 2.01 / 1.89 / 2.08 / 2.14 |
| `mldsa_65_sign_ctx_det_native` | 1.32 / 1.23 / 1.29; 0.88 / 0.92 / 0.91 / 0.90 | 1.67 / 1.63 / 1.11; 1.03 / 0.93 / 0.94 / 0.80 | 1.47 / 1.20 / 1.27; 0.87 / 0.96 / 0.87 / 0.84 | 1.47 / 1.21 / 1.40; 1.16 / 1.11 / 1.29 / 1.15 | 1.38 / 1.34 / 1.30; 0.99 / 0.78 / 1.26 / 1.10 | 1.41 / 1.48 / 1.41; 1.07 / 1.02 / 0.72 / 0.83 |
| `mldsa_65_sign` | 1.51 / 1.54 / 1.50; 2.74 / 2.60 / 2.67 / 2.56 | 1.58 / 1.82 / 1.91; 2.62 / 1.79 / 2.37 / 2.41 | 1.51 / 1.57 / 1.54; 2.38 / 2.55 / 2.42 / 2.57 | 1.53 / 1.81 / 1.65; 1.09 / 0.84 / 1.07 / 0.94 | 1.66 / 1.57 / 1.65; 1.40 / 0.79 / 1.09 / 1.20 | 1.64 / 1.26 / 1.23; 1.24 / 0.70 / 0.97 / 1.33 |
| `mldsa_65_hash_sign_digest` | 1.27 / 1.49 / 1.28; 1.00 / 0.99 / 0.99 / 1.00 | 1.50 / 0.68 / 1.43; 0.96 / 0.83 / 0.94 / 1.59 | 1.26 / 1.47 / 1.07; 0.94 / 0.97 / 1.00 / 0.98 | 1.43 / 1.59 / 1.51; 1.28 / 1.31 / 1.32 / 1.24 | 1.48 / 1.44 / 1.48; 1.16 / 1.35 / 1.47 / 1.36 | 2.59 / 1.15 / 1.49; 1.35 / 1.49 / 1.18 / 1.20 |
| `mldsa_65_sign_extmu` | 1.71 / 2.51 / 1.72; 1.43 / 1.46 / 1.46 / 1.45 | 2.78 / 2.13 / 2.21; 1.42 / 1.41 / 1.37 / 1.49 | 1.72 / 2.38 / 1.67; 1.42 / 1.42 / 1.42 / 1.41 | 2.31 / 2.11 / 1.98; 2.26 / 2.08 / 2.32 / 2.23 | 2.14 / 1.97 / 2.21; 2.02 / 2.02 / 2.03 / 2.13 | 1.97 / 2.64 / 2.35; 2.09 / 2.09 / 2.08 / 2.15 |
| `mldsa_65_sign_ctx_det` | 1.26 / 0.95 / 1.25; 0.89 / 0.87 / 0.89 / 0.88 | 1.12 / 1.55 / 1.40; 0.94 / 0.89 / 0.81 / 0.91 | 1.14 / 0.97 / 1.14; 0.90 / 0.91 / 0.86 / 0.89 | 0.93 / 1.04 / 1.01; 1.08 / 1.09 / 0.92 / 1.12 | 0.91 / 1.08 / 1.03; 1.02 / 1.14 / 1.23 / 1.22 | 0.99 / 1.70 / 1.00; 1.41 / 2.03 / 0.87 / 1.10 |

None of the 336 values is above 2.78; the largest for a native target on arm64 is 2.70. The
values of one target repeat from pass to pass on the arm64 Linux and Windows runners (2.40
four times for `mldsa_65_sign_native` on the Neoverse-N2): the harness is deterministic, the
number of rejection rounds of a signature dominates its time, and so the statistic mostly
reflects the same sequence of rounds. These targets vary the whole key pair, like every
signature target of the harness; there is no null control and no secret-only variant for
ML-DSA. What the result says: no gross timing difference between the classes for ML-DSA-65
signing with the Neon code on three arm64 processors, at 2,000 and 10,000 samples, on
shared machines. ML-DSA-44 and ML-DSA-87, key generation and verification have no dudect
target.

**ML-KEM with the native build.** The targets other than the eleven public-data targets at
the level `normal`:

| Platform | Run 1 | Run 2 | Run 3 (`prime=1`) |
|---|---|---|---|
| `linux-arm64` | 6 flagged: `mlkem_1024_decaps_secret_rej` 7.57, `mlkem_768_decaps_secret_rej` 6.62, `mlkem_1024_decaps_null` 6.32, `mlkem_768_decaps_null` 5.38, `mlkem_1024_decaps_secret` 5.38, `mlkem_768_decaps_secret` 4.52 | 3 flagged: `mlkem_768_decaps_null` 7.07, `mlkem_1024_decaps_secret_rej` 5.30, `mlkem_768_decaps_secret` 4.84 | none; largest 4.33 |
| `macos-arm64` | none; largest 3.22 | none; largest 3.29 | none; largest 2.81 |
| `windows-arm64` | 6 flagged: `mlkem_1024_decaps_null` 10.74, `mlkem_1024_decaps_secret_rej` 9.70, `mlkem_1024_decaps_secret` 9.29, `uov_ip_sign_null` 5.88, `uov_ip_sign` 5.83, `mlkem_1024_decaps_ct` 5.39 | 3 flagged: `mlkem_1024_decaps_secret` 9.48, `mlkem_1024_decaps_secret_rej` 7.22, `mlkem_1024_decaps_null` 6.33 | 1 flagged: `qruov_sign` 5.21 |
| `linux-x86_64` | none; largest 3.11 | none; largest 3.41 | none; largest 2.72 |
| `windows-x86_64` | 3 flagged: `aead_aes_gcm_decrypt_hw` 6.00, `aead_aes_gcm_decrypt` 5.55, `ascon_aead128_ex_dec` 5.11 | 4 flagged: `aead_chacha20_poly1305_decrypt` 10.44, `aead_aes_gcm_reject` 6.84, `ascon_aead128_ex_dec` 6.81, `aead_aes_gcm_decrypt` 5.32 | 1 flagged: `aead_aes_gcm_decrypt_hw` 5.16 |
| `macos-x86_64` | none; largest 3.12 | none; largest 2.92 | none; largest 3.01 |

The analysis targets (largest max|t| of the group; passes 1 / 2 unprimed, passes 3 / 4 with
`prime=1`):

| Platform | the two ML-KEM null controls, unprimed | primed | the 13 ML-KEM targets without a public difference, unprimed | primed | `uov_ip_sign_null`, unprimed | primed | `uov_ip_sign`, unprimed | primed |
|---|---|---|---|---|---|---|---|---|
| `linux-arm64` | **12.99** / **9.13** | 1.64 / 1.95 | **12.51** / **11.74** | 3.59 / 3.78 | **6.90** / 4.37 | 4.21 / 2.79 | **4.96** / 3.21 | **7.60** / **5.69** |
| `macos-arm64` | 3.67 / 1.71 | 1.41 / 2.49 | 2.80 / 2.79 | 2.62 / 2.47 | 1.36 / 0.98 | 2.46 / 1.03 | 1.06 / 1.34 | 2.55 / 1.71 |
| `windows-arm64` | **18.47** / **22.59** | 1.61 / 2.93 | **21.26** / **22.20** | 1.96 / 1.93 | **10.21** / **7.49** | **4.64** / **4.73** | **11.06** / **4.65** | **6.66** / **5.31** |
| `linux-x86_64` | 1.92 / 3.66 | 2.14 / 1.91 | 2.16 / 1.63 | 2.87 / 2.75 | 2.22 / 2.22 | 1.75 / 1.55 | 2.86 / 2.39 | 1.88 / 1.91 |
| `windows-x86_64` | 2.52 / 1.51 | 1.95 / 2.31 | 2.76 / 3.58 | 2.44 / 3.46 | **7.44** / 1.01 | 2.05 / 1.93 | 2.20 / 1.73 | 1.83 / 1.84 |
| `macos-x86_64` | 1.96 / 2.56 | 1.43 / 1.11 | 3.52 / 3.80 | 2.30 / 3.54 | 3.02 / 1.45 | 2.59 / 1.54 | 1.46 / 1.11 | 2.05 / 1.31 |

- **With priming, both null controls and all 13 ML-KEM targets that hold the public key
  material fixed are below the threshold on all six machines in this run** (largest 3.78),
  now with the Neon and the AVX2 code. Without priming the Neoverse-N2 and the Cobalt 100
  flag the null controls and the secret-only targets as they did with the portable build.
- **In run 50977289728 that did not hold on one machine.** The Linux x86_64 job there got an
  EPYC 9V74, the processor on which run 50965550252 had flagged null controls. With priming
  it flagged both ML-KEM null controls in one pass (8.89 and 8.29) and, in the two primed
  passes, `mlkem_1024_decaps_secret_rej` 9.89, `mlkem_1024_decaps_ct` 6.28 and
  `mlkem_768_decaps_secret_rej` 9.75; unprimed `mlkem_768_decaps_secret` 12.5 and 9.06,
  `mlkem_1024_decaps_secret` 16.1 and four more targets between 5.00 and 8.17, with the
  null controls below the threshold in those two passes (at most 4.43). The unprimed passes
  also flag the symmetric null control `aead_aes_gcm_decrypt_null` (15.0, 12.8). So on that
  machine in that job the measurement produced differences with identical input, primed
  and unprimed, and the ML-KEM flags cannot be separated from it; **they are not cleared
  either.** The other four machines of that run (Neoverse-N2, M1, Cobalt 100, EPYC 9V45
  under Windows) have both null controls and all 13 targets below the threshold with
  priming (largest 2.93). No run has yet put the AVX2 ML-KEM code on an EPYC 9V74 a second
  time.
- **The public-data effect is weaker with the native build, and it is still there.** In run
  50981586864 `mlkem_1024_decaps_public` is flagged in every run and pass on every machine
  (5.6 to 318), `mlkem_768_decaps` on the three arm64 machines (16.5 to 180, once 4.1 on the
  M1), on the EPYC 9V45 and the Core i7. On the Xeon 6975P-C `mlkem_768_decaps` is not
  flagged in any of its seven runs (1.1 to 2.5) while `mlkem_768_decaps_valid` is (4.9 to
  17.9). The HPKE and hybrid targets with public variation, at 1,000 samples, are flagged
  on the Neoverse-N2 and the Cobalt 100 and mostly not on the x86_64 machines.
- **UOV**: flagged with priming on the Cobalt 100 (target 6.66 and 5.31, null control 4.64
  and 4.73) and, in this run, on the Neoverse-N2 under Linux as well (target 7.60 and 5.69,
  null control 4.21 and 2.79). Item 1 is unchanged.
- **QR-UOV**: `qruov_sign` 5.21 in the primed run on the Cobalt 100; `qruov_q7_sign` 5.26 on
  the Neoverse-N2 in run 50977289728.
- **The symmetric family**: on the EPYC 9V45 under Windows `aead_aes_gcm_decrypt` 5.55 and
  5.32, `aead_aes_gcm_decrypt_hw` 6.00 and, primed, 5.16, `ascon_aead128_ex_dec` 5.11 and
  6.81, `aead_chacha20_poly1305_decrypt` 10.4, `aead_aes_gcm_reject` 6.84 and 5.64, and the
  null control `aead_aes_gcm_decrypt_null` 10.1 in one pass; on the Cobalt 100
  `aead_aes_kw_wrap` 8.90, unprimed. The EPYC 7763 was not assigned in any of these three
  runs.

##### The runs with priming as the default (50990465621 and 50995693591)

From here on the harness primes by default and the workflow has changed its control: runs 1
and 2 of all targets and passes 1 and 2 over the analysis targets are **primed**; run 3 and
passes 3 and 4 use `prime=0`, the earlier loop. (In every table above this point it is the
other way round.) The two runs belong to the change that fixed the GCC findings of section
1a: 50990465621 (`a2e0dad` on `main` at `c613cbf`) and 50995693591 (`30592ac`, the same
with the fourth fix). The library code that dudect measures differs between them only in
the three loops and the one copy of section 1a.

| Platform | Machines of run 50990465621 | Machines of run 50995693591 |
|---|---|---|
| `linux-arm64` (`ubuntu-24.04-arm`, 20261213.212.1) | Neoverse-N2 | Neoverse-N2 |
| `macos-arm64` (`macos-15`, 20261215.0602.1) | Apple M1 (Virtual) | Apple M1 (Virtual) |
| `windows-arm64` (`windows-11-arm`, 20261213.244.1) | Cobalt 100 | Cobalt 200 |
| `linux-x86_64` (`ubuntu-24.04`, 20261129.29.1) | AMD EPYC 9V74 80-Core Processor | AMD EPYC 9V45 96-Core Processor |
| `windows-x86_64` (`windows-2022`, 20261213.394.1) | AMD EPYC 7763 64-Core Processor | AMD EPYC 9V74 80-Core Processor |
| `macos-x86_64` (`macos-15-intel`, 20261215.0925.1) | Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz | the same |

Run 50990465621, the targets other than the eleven public-data targets at the level
`normal`, then the analysis targets (level `thorough`; largest max|t| of the group):

| Platform | Run 1 (primed) | Run 2 (primed) | Run 3 (`prime=0`) |
|---|---|---|---|
| `linux-arm64` | none; largest 3.31 | none; largest 3.99 | 7 flagged: `mlkem_1024_decaps_secret_rej` 21.81, `mlkem_1024_decaps_null` 18.82, `mlkem_768_decaps_secret_rej` 18.55, `mlkem_1024_decaps_secret` 16.92, `mlkem_768_decaps_null` 15.97, `mlkem_768_decaps_secret` 13.70, `mlkem_768_decaps_reject` 5.31 |
| `macos-arm64` | none; largest 2.82 | none; largest 3.98 | none; largest 3.29 |
| `windows-arm64` | none; largest 3.81 | 1 flagged: `uov_ip_sign` 5.90 | 6 flagged: `mlkem_1024_decaps_null` 10.32, `mlkem_1024_decaps_secret` 7.95, `uov_ip_sign` 7.80, `mlkem_1024_decaps_secret_rej` 7.26, `uov_ip_sign_null` 4.84, `mlkem_1024_decaps_ct` 4.56 |
| `linux-x86_64` | 1 flagged: `aead_chacha20_poly1305_decrypt` 8.14 | 5 flagged: `aead_chacha20_poly1305_decrypt` 6.48, `mlkem_1024_decaps_secret` 5.08, `aead_aes_gcm_decrypt_null` 4.91, `qruov_sign` 4.90, `mlkem_1024_decaps_null` 4.66 | 1 flagged: `aead_aes_gcm_reject` 9.46 |
| `windows-x86_64` | 4 flagged: `aead_aes_kw_unwrap` 24.94, `aead_aes_kw_wrap` 15.51, `kdf_hmac_verify` 12.91, `aead_chacha20_poly1305_encrypt` 7.42 | 4 flagged: `aead_aes_kw_wrap` 15.55, `aead_aes_kw_unwrap` 10.11, `kdf_hmac_verify` 9.07, `aead_chacha20_poly1305_encrypt` 8.17 | 4 flagged: `aead_aes_kw_wrap` 13.60, `aead_aes_kw_unwrap` 9.30, `aead_chacha20_poly1305_encrypt` 5.95, `aead_aes_gcm_decrypt` 5.14 |
| `macos-x86_64` | none; largest 3.73 | none; largest 2.99 | none; largest 2.48 |

| Platform | the two ML-KEM null controls, primed | `prime=0` | the 13 ML-KEM targets without a public difference, primed | `prime=0` | `uov_ip_sign_null`, primed | `prime=0` | `uov_ip_sign`, primed | `prime=0` |
|---|---|---|---|---|---|---|---|---|
| `linux-arm64` | 1.48 / 1.14 | **53.76** / **45.07** | 2.62 / 2.58 | **45.52** / **56.34** | **7.97** / 2.44 | **6.74** / **5.56** | **5.62** / 2.09 | **7.18** / **14.28** |
| `macos-arm64` | 2.33 / 2.69 | 1.42 / 1.53 | 2.71 / 2.98 | 2.94 / 2.63 | 1.06 / 2.10 | 1.70 / 1.16 | 1.34 / 1.46 | 1.68 / 1.67 |
| `windows-arm64` | 2.63 / 1.27 | **18.29** / **19.74** | 2.83 / 3.04 | **18.37** / **19.88** | **8.42** / **8.29** | **19.79** / **23.75** | **11.30** / **7.12** | **27.02** / **18.96** |
| `linux-x86_64` | **5.54** / 2.13 | **5.73** / 2.56 | 3.21 / **5.44** | **8.17** / **5.29** | 1.67 / 1.67 | 2.85 / 2.35 | 2.67 / 1.65 | 1.93 / 1.88 |
| `windows-x86_64` | 3.04 / 1.91 | 2.33 / 3.26 | 3.84 / 2.78 | **5.42** / 3.14 | 2.14 / 1.32 | 3.65 / 4.21 | 2.26 / 2.23 | 3.60 / 1.50 |
| `macos-x86_64` | 1.99 / 2.19 | 3.03 / 3.20 | 3.33 / 2.24 | 2.93 / 3.14 | 0.68 / 2.62 | 0.80 / 1.49 | 1.52 / 3.41 | 1.47 / 2.27 |

Run 50995693591, the same two tables:

| Platform | Run 1 (primed) | Run 2 (primed) | Run 3 (`prime=0`) |
|---|---|---|---|
| `linux-arm64` | 1 flagged: `uov_ip_sign` 6.20 | none; largest 3.15 | 10 flagged: `mlkem_1024_decaps_secret_rej` 22.62, `mlkem_1024_decaps_null` 19.92, `mlkem_1024_decaps_secret` 19.70, `mlkem_768_decaps_secret` 17.77, `mlkem_768_decaps_secret_rej` 13.56, `mlkem_768_decaps_null` 11.76, `uov_ip_sign` 10.37, `uov_ip_sign_null` 7.50, `hybrid_x25519mlkem768_decaps_valid_secret` 6.74, `mlkem_1024_decaps_ct` 4.73 |
| `macos-arm64` | none; largest 3.05 | none; largest 2.96 | none; largest 2.61 |
| `windows-arm64` | 1 flagged: `uov_ip_sign_null` 9.62 | 1 flagged: `uov_ip_sign_null` 14.63 | 1 flagged: `qruov_sign` 4.84 |
| `linux-x86_64` | none; largest 2.55 | 1 flagged: `aead_aes_gcm_decrypt_hw` 6.03 | 2 flagged: `aead_chacha20_poly1305_decrypt` 6.49, `aead_aes_gcm_decrypt_hw` 4.76 |
| `windows-x86_64` | 1 flagged: `aead_aes_gcm_reject_hw` 11.64 | 1 flagged: `aead_aes_gcm_reject_hw` 8.80 | 3 flagged: `hpke_x25519_open` 9.32, `aead_aes_gcm_decrypt` 5.12, `mlkem_1024_decaps_null` 4.60 |
| `macos-x86_64` | none; largest 2.79 | none; largest 3.21 | none; largest 2.76 |

| Platform | the two ML-KEM null controls, primed | `prime=0` | the 13 ML-KEM targets without a public difference, primed | `prime=0` | `uov_ip_sign_null`, primed | `prime=0` | `uov_ip_sign`, primed | `prime=0` |
|---|---|---|---|---|---|---|---|---|
| `linux-arm64` | 1.17 / 1.76 | **33.64** / **38.09** | 2.70 / 2.31 | **31.87** / **43.06** | 2.86 / **4.86** | 4.29 / **14.74** | 1.71 / 2.13 | **10.41** / **14.62** |
| `macos-arm64` | 0.85 / 2.80 | 1.89 / 1.48 | 3.24 / 2.16 | 2.14 / 2.81 | 1.20 / 1.34 | 2.23 / 1.80 | 0.85 / 1.27 | 2.12 / 0.73 |
| `windows-arm64` | 2.27 / 1.90 | **7.35** / 3.37 | 2.54 / 3.07 | **7.48** / **7.89** | 2.84 / 0.84 | 1.37 / 3.96 | 1.60 / 1.06 | 2.68 / 3.31 |
| `linux-x86_64` | 1.81 / 2.09 | 2.62 / 2.36 | 2.30 / 2.88 | 2.84 / 2.05 | 1.53 / 1.65 | 1.37 / 1.53 | 2.07 / 2.13 | 2.08 / 2.13 |
| `windows-x86_64` | 2.12 / 4.34 | **19.07** / **5.15** | 3.03 / **9.82** | **10.84** / **8.27** | 1.93 / 2.15 | 4.28 / **4.96** | 1.55 / 2.21 | **12.34** / **8.69** |
| `macos-x86_64` | 1.60 / 1.73 | 2.29 / 2.74 | 3.16 / 3.18 | 2.20 / 2.77 | 1.10 / 2.00 | 1.72 / 1.79 | 3.17 / 1.76 | 1.23 / 1.59 |

What the two runs show about the new default:

- **Where the earlier runs needed `prime=1`, the default now gives it.** On the Neoverse-N2
  the two ML-KEM null controls and the 13 targets are at most 2.70 in the four primed passes
  of the two runs and up to 56.3 with `prime=0`; on the Cobalt 100 at most 3.04 against
  19.9; on the Cobalt 200 at most 3.07 against 7.89. At the level `normal` the primed runs
  of the three arm64 machines flag nothing of ML-KEM, the `prime=0` run of the Linux job
  flags seven and eight such targets.
- **On the EPYC 9V74 priming is not enough, in a second and a third job.** Under Linux (run
  50990465621) the primed passes flag `mlkem_1024_decaps_null` (5.54), `mlkem_1024_decaps_ct`
  (5.44), `mlkem_768_decaps_reject` (4.54), `aead_aes_gcm_decrypt_null` (4.92) and
  `aead_aes_gcm_reject` (6.48, 5.49). Under Windows (run 50995693591) they flag
  `mlkem_1024_decaps_secret` (9.82; its null control 4.34 in that pass), `mlkem_768_decaps_ct`
  (5.08), `aead_aes_gcm_decrypt` (7.98), `aead_aes_gcm_decrypt_null` (5.30) and
  `aead_aes_kw_wrap` (6.38); with `prime=0` the null controls go to 19.1 and 8.44. A null
  control is flagged with priming in each of the three dudect jobs that have run on this
  processor since the native ML-KEM build (the first in run 50977289728), so a flag there, primed or not, says nothing
  about the code, and neither does the absence of one. **The ML-KEM targets are not cleared
  on this processor.** They are below the threshold with priming on every other machine of
  these runs, among them the EPYC 9V45 and the EPYC 7763.
- **The EPYC 7763 under Windows again: targets flagged, their null controls not.** Run
  50990465621 is the second with null controls on that processor. The symmetric targets
  and their controls there, 100,000 samples, passes 1 / 2 (primed) / 3 / 4 (`prime=0`):

  | Target | `windows-x86_64` |
  |---|---|
  | `aead_aes_gcm_encrypt_null` | 0.53 / 1.16 / 1.66 / 1.98 |
  | `aead_aes_gcm_decrypt_null` | 1.62 / 2.39 / **12.55** / 0.89 |
  | `aead_chacha20_poly1305_encrypt_null` | 1.42 / 1.98 / 1.31 / **51.59** |
  | `aead_aes_kw_wrap_null` | 2.88 / 1.83 / 1.50 / 0.91 |
  | `kdf_hkdf_sha256_null` | 1.39 / 1.18 / 2.21 / 3.00 |
  | `aead_aes_gcm_encrypt` | 3.83 / 3.20 / **5.24** / **7.22** |
  | `aead_aes_gcm_decrypt` | **5.77** / 3.50 / **10.23** / 3.84 |
  | `aead_aes_gcm_reject` | 1.86 / 1.60 / 1.38 / 1.07 |
  | `aead_chacha20_poly1305_encrypt` | 2.99 / **7.07** / 4.41 / **15.19** |
  | `aead_aes_kw_wrap` | **6.43** / **11.14** / **24.82** / 2.85 |
  | `kdf_hkdf_sha256` | 2.09 / 1.24 / 0.66 / 2.06 |

  In the two primed passes `aead_aes_kw_wrap` (6.43, 11.1), `aead_chacha20_poly1305_encrypt`
  (7.07) and `aead_aes_gcm_decrypt` (5.77) are flagged and no null control is above 2.88,
  which is what run 50958713973 showed. The primed runs at the level `normal` flag
  `aead_aes_kw_unwrap` (24.9, 10.1), `aead_aes_kw_wrap` (15.5, 15.6), `kdf_hmac_verify`
  (12.9, 9.07) and `aead_chacha20_poly1305_encrypt` (7.42, 8.17). New in this run: with
  `prime=0` two null controls are flagged there too, strongly and once each
  (`aead_chacha20_poly1305_encrypt_null` 51.6, `aead_aes_gcm_decrypt_null` 12.6). So this
  machine shows both things: the harness artefact without priming, and with priming a
  difference that the null controls do not show. The second stays **open and
  unexplained**; it has now been seen in two jobs on this processor and on no other. The
  ML-KEM null controls and targets are clean there with priming (at most 3.84).
- **UOV**: with priming flagged on the Cobalt 100 (target 11.3 and 7.12, null control 8.42
  and 8.29) and on the Neoverse-N2 (null control 7.97 and target 5.62 in one pass of the
  first run, null control 4.86 in one of the second, target 6.20 at the level `normal`). On
  the Cobalt 200 the null control is flagged in both primed runs at the level `normal`
  (9.62, 14.6; 1,000 samples) and nothing in the analysis passes.
- **QR-UOV**: `qruov_sign` 4.90 in one primed run on the EPYC 9V74 under Linux, the first
  flag of this target on a machine that is not an arm64 server processor, and 4.84 in the
  `prime=0` run on the Cobalt 200.
- **ML-DSA-65 signing**, native and portable, eight targets on six machines: largest of
  the 336 values 2.69 in the first run and 2.95 in the second.
- **One more flag without a pattern:** `hpke_x25519_open` 9.32 in the `prime=0` run on the
  EPYC 9V74 under Windows (1,000 samples).

##### Two fixed values per class, and the EPYC 7763 a third time (run 51025598745)

Five targets were added on 2026-12-22 for the question the EPYC 7763 left open: a target
flagged while its null control is clean. A two-fixed-values control (`_fix2`) holds one
value A in pool entry 0 and one other value B in all 16 other entries, so class 0 always
computes on A and class 1 always on B:

| Measurement | Class 0 against class 1 | The classes differ in |
|---|---|---|
| target | A against 16 changing values | the value, and whether it repeats |
| `_null` | A against A | nothing |
| `_fix2` | A against B | the value only: both classes repeat |

The harness had 87 targets with them when that run was made (82 since the native ML-DSA
targets); with the six that `main` received in the meantime it has 93. Run 51025598745
(`b35a4d5` on `main` at `c0bdb35`; the library is that of run 50995693591 with the entry
wrappers of section 12 on the three arm64 platforms) had them in its analysis passes,
100,000 samples, passes 1 / 2 primed and 3 / 4 with `prime=0`. Machines: Neoverse-N2, Apple
M1 (Virtual), Cobalt 100, AMD EPYC 9V45 (Linux), **AMD EPYC 7763 (Windows)**; the
macos-x86_64 job had not finished when this was written.

| Target | `linux-arm64` | `macos-arm64` | `windows-arm64` | `linux-x86_64` | `windows-x86_64` |
|---|---|---|---|---|---|
| `aead_aes_gcm_encrypt` | 1.77 / 1.79 / 4.26 / 2.96 | 1.94 / 3.15 / 2.60 / 1.97 | 0.75 / 2.10 / 1.66 / **10.68** | 1.76 / 1.31 / 1.20 / 1.46 | **5.29** / 2.16 / 3.62 / **6.09** |
| `aead_aes_gcm_encrypt_null` | 1.29 / 0.47 / **5.55** / **6.34** | 1.72 / 0.81 / 2.03 / 2.10 | 1.85 / 1.15 / 2.01 / 1.67 | 1.81 / 1.94 / 1.35 / 1.29 | 1.38 / 2.07 / 1.19 / 1.40 |
| `aead_aes_gcm_encrypt_fix2` | 1.80 / 1.45 / 1.63 / 1.79 | 1.30 / 1.06 / 1.13 / 2.14 | 1.89 / 1.64 / **9.55** / **6.06** | 1.29 / 1.07 / 0.63 / 2.96 | **9.58** / **4.53** / 3.80 / 4.35 |
| `aead_aes_gcm_decrypt` | 1.28 / 1.67 / 1.86 / 1.37 | 2.87 / 2.19 / 2.19 / 1.77 | 1.18 / 0.77 / 2.33 / **9.67** | 2.35 / 1.18 / 1.44 / 1.06 | **4.54** / **4.79** / 2.58 / 1.20 |
| `aead_aes_gcm_decrypt_null` | 2.73 / 1.58 / 0.75 / 1.34 | 1.91 / 1.40 / 1.31 / 2.70 | 1.52 / 1.81 / **8.50** / 3.39 | 1.16 / 1.24 / 2.16 / 1.48 | 1.52 / 1.43 / 2.07 / 1.54 |
| `aead_aes_gcm_decrypt_fix2` | 2.62 / 1.53 / 1.47 / 1.55 | 0.70 / 1.59 / 2.18 / 3.74 | 0.59 / 2.04 / 2.29 / **8.24** | 4.43 / 1.32 / 0.97 / 1.56 | **4.83** / **8.19** / **4.88** / **10.06** |
| `aead_chacha20_poly1305_encrypt` | 1.37 / 1.68 / 0.85 / 1.68 | 1.19 / 2.28 / 1.86 / 2.14 | 1.65 / 0.92 / 0.92 / 1.31 | 2.86 / 1.70 / 1.68 / 0.98 | **9.04** / **8.65** / **91.12** / **6.08** |
| `aead_chacha20_poly1305_encrypt_null` | 1.01 / 1.45 / 0.90 / 2.08 | 0.70 / 2.16 / 1.43 / 2.12 | 1.03 / 1.38 / 1.99 / 1.02 | 1.58 / 1.86 / 2.50 / 1.17 | 1.78 / 2.14 / 1.94 / 1.56 |
| `aead_chacha20_poly1305_encrypt_fix2` | 1.19 / 0.58 / 3.00 / 0.88 | 1.82 / 1.51 / 1.22 / 1.39 | 1.37 / 1.39 / 2.11 / 1.63 | 2.19 / 0.99 / 1.82 / 1.63 | **6.90** / **47.77** / **15.90** / **227.3** |
| `aead_aes_kw_wrap` | 0.73 / 1.47 / **10.05** / **9.01** | 1.09 / 1.14 / 1.11 / 1.61 | 1.47 / 0.84 / 1.21 / **6.55** | 1.25 / 0.95 / 0.91 / 0.91 | **8.05** / **6.04** / 2.35 / **8.36** |
| `aead_aes_kw_wrap_null` | 1.83 / 2.05 / 0.91 / **9.81** | 1.44 / 1.31 / 1.40 / 2.20 | 1.43 / 1.15 / 1.46 / 1.64 | 1.64 / 0.88 / 2.00 / 3.80 | 1.12 / 2.00 / 1.94 / 2.10 |
| `aead_aes_kw_wrap_fix2` | 1.42 / 0.80 / **10.53** / 1.75 | 2.10 / 1.95 / 2.20 / 1.87 | 2.17 / 1.10 / **7.07** / **10.13** | 1.69 / 2.23 / 2.13 / 1.06 | 1.43 / **64.16** / 3.26 / **52.39** |
| `kdf_hkdf_sha256` | 1.55 / 0.92 / 1.02 / 1.73 | 1.66 / 1.77 / 1.15 / 2.13 | 0.68 / 2.85 / 1.53 / 1.66 | 0.39 / 0.63 / 1.23 / 2.63 | 1.15 / 3.11 / 2.29 / 1.94 |
| `kdf_hkdf_sha256_null` | 1.56 / 0.93 / 1.75 / 1.27 | 1.48 / 1.48 / 2.17 / 0.38 | 0.88 / 0.76 / 1.49 / 1.96 | 1.53 / 1.59 / 1.55 / 1.05 | 0.40 / 1.31 / 2.33 / 1.33 |
| `kdf_hkdf_sha256_fix2` | 0.93 / 1.86 / 1.06 / 1.61 | 1.73 / 2.06 / 1.93 / 2.13 | 1.23 / 1.16 / 1.01 / 1.26 | 0.89 / 2.95 / 1.20 / 0.45 | 1.32 / 1.05 / 2.43 / **6.70** |

- **On the EPYC 7763 the two-fixed-values controls are flagged where the null controls are
  clean.** All 20 null values of that job are at most 2.33. `aead_chacha20_poly1305_encrypt_fix2`
  is flagged in all four passes (6.90, 47.8, 15.9, 227), `aead_aes_gcm_decrypt_fix2` in all
  four (4.83 to 10.1), `aead_aes_kw_wrap_fix2` in two (64.2, 52.4), `aead_aes_gcm_encrypt_fix2`
  in two (9.58, 4.53) and `kdf_hkdf_sha256_fix2` in one (6.70); the targets themselves are
  flagged as in the two earlier runs on this processor (`aead_chacha20_poly1305_encrypt` 9.04,
  8.65, 91.1, 6.08). So two classes that each repeat one value differ as soon as the two
  values differ: **the difference comes with the content of key and plaintext, not with one
  class repeating and the other changing.** That rules out the second of the two explanations
  given above for this machine.
- **It does not show a fixed data-dependent running time of the code either.** The values A
  and B are the same in every pass (the harness is deterministic), and a time that is a
  function of the value would give about the same statistic each time. It does not:
  `aead_aes_kw_wrap_fix2` reads 1.43, 64.2, 3.26, 52.4 and
  `aead_chacha20_poly1305_encrypt_fix2` 6.90 to 227 on identical input, and the medians
  of the ChaCha20-Poly1305 measurements are within one tick of each other (1,935 or 1,936
  ticks for target, null control and `_fix2`, with one target median of 1,960). At the level `normal` (20,000 samples) the
  same controls are flagged in 3 of 15 values. Whatever it is, it needs different content
  in the two classes, it is not stable from process to process, and it sits in the tails of
  the distribution, not in the median.
- **Where it is, and where it is not.** In this job: ChaCha20-Poly1305 and the portable AES
  code (`aead_aes_gcm_*`, `aead_aes_kw_wrap`), once HKDF. Not the hardware AES backend
  (`aead_aes_gcm_encrypt_hw`, `aead_aes_kw_wrap_hw` at most 2.20 in the three runs at the
  level `normal`). On the EPYC 9V45 under Linux nothing in this group is flagged with either
  loop; on the M1 nothing; on the Neoverse-N2 and the Cobalt 100 the flags are those of
  `prime=0` (passes 3 and 4), null controls included, as before.
- **State of the finding: open.** Three jobs on this processor under Windows agree. Memcheck
  reports no secret-dependent branch or address in this code with any compiler (section 1a).
  Not known: whether Linux on the same processor shows it (no dudect job with these controls
  has run there), which instruction or which part of the machine carries it, and whether an
  attacker could use it. To be done on a dedicated Zen 3 machine: the same binary under
  Windows and Linux, per-function variants (ChaCha20 alone, Poly1305 alone, the AES rounds
  alone), and performance counters next to the time.
- The other results of this run are those of the two runs before: with priming the ML-KEM
  null controls and the 13 secret-only targets are below the threshold on all five machines
  (largest 3.95; with `prime=0` up to 50.1 on the Neoverse-N2); UOV is flagged on the Cobalt
  100 with priming (target 6.69 and 8.90, null control 4.74 in one pass); memcheck gives the
  table of section 1a (96 of 105 with both compilers on arm64) with the entry wrappers in
  the build.

##### What this says about the library, and what it does not

What it says:

- **ML-KEM-768 and ML-KEM-1024 decapsulation**, alone and inside HPKE, X-Wing and
  X25519MLKEM768, with the public key material held fixed: no evidence of a running time
  that depends on the secret key, the implicit-rejection decision or the message, on any of
  the six machines, at 500,000 samples (50,000 for the HPKE and hybrid targets) with a
  measurement whose null control is clean on the same machine in the same run. On the M1,
  the Core i7 and the Xeon that holds with and without priming; on the two Neoverse-N2
  runners and the EPYC 7763 runner under Windows it holds with priming. In the repetition
  one of 180 primed values was above the threshold (4.62, see above). This is the first such
  result on arm64, and it agrees with the x86_64 results of 5a and 5d and with memcheck
  (section 1a).
- **The public-data effect** of ML-KEM decapsulation exists on arm64 as on x86_64 and is
  reproduced there by the controls that vary nothing but ρ.
- **The other targets**, at the level `normal` (200 to 20,000 samples, enough for a large
  effect only): nothing but the public-data effect on the M1, on the Xeon under Linux and on
  the Core i7 under macOS in any run. That includes the arm64 code that no earlier
  measurement had run: the AES and PMULL backend of `nc_aead` (the five `_hw` targets: at
  most 2.85 on the three arm64 platforms) and FAEST's generic AES (`faest_128f_sign`).
- **One group of flags is not explained by the measurement:** symmetric targets on the EPYC
  7763 under Windows, flagged with clean null controls in run 50958713973 (above). No other
  machine shows it, memcheck shows nothing in that code, and it is not resolved.
- **The measurement itself**: the harness as it was produces class-dependent times on some
  machines with identical input, and a null control is needed next to every secret-only
  target before a flag, or the absence of one, means anything.

What it does not say:

- Nothing about a quiet machine. Every number of this section is from a shared virtual
  machine; no arm64 run on dedicated hardware exists, and the three open items above can
  only be settled on one.
- Nothing about small effects. On the Neoverse-N2 runners the harness has an artefact of
  its own of about one counter step; on arm64 in general the counter has steps of 4 to
  100 ns; and the sample counts of the level `normal` are small.
- Nothing about the dudect numbers of sections 5a to 5d beyond what they said: they were
  measured without null controls. On the development machine the secret-only targets were
  not flagged, so the artefact did not show there; whether a null control would have been
  clean was not measured.
- Nothing about the expansion of a private seed (5a), which cannot be measured with the
  public part fixed, on any architecture.
- Nothing about instruction latency under other operating conditions. The library does not
  set the DIT bit; on the arm64 Linux runners the processor executes `msr dit` but the
  system does not advertise the feature (section 1a).
- The batched arm64 measurement dilutes a difference that exists only on the first call
  after the secret changed; the `batch=1` runs do not, and they are the ones with few
  counter steps per sample for the short targets.

### 5f. Priming as the default: the measurements of 5a to 5d again, with both loops (2026-12-22)

Since 2026-12-22 `ct_dudect` primes the key pool by default (section 5e, "Priming"); the
argument `prime=0` selects the loop that every number of sections 5a to 5d was measured
with. This section measures both loops side by side on the machine those sections come
from, with the null controls they did not have.

**What was measured.** Core i9-13905H, Windows 11 Pro 10.0.26300 and WSL2 (kernel
6.6.114.1), source tree of commit `30592ac` (the current `main` with the changes of section
1a). Three binaries of `tests/ct/dudect.c` (82 targets):

| Binary | Built with | Run |
|---|---|---|
| zig, `linux-x86_64` | `tools/ct/dudect_build.sh linux-x86_64`: zig 0.17.1 (clang 22.1.8), release options | in WSL, `taskset -c 2` |
| zig, `windows-x86_64` | `tools/ct/dudect_build.sh windows-x86_64`: the same | one logical processor (affinity mask 4), priority class High |
| MinGW GCC 13.2 | CMake, `Release` (`-O3 -DNDEBUG`), the compiler of sections 5c and 5d | the same as the line above |

For each binary: `all normal` four times in the order primed, `prime=0`, primed, `prime=0`;
then 28 targets at the level `extreme` and 10 at the level `thorough`, each as a process of
its own, again twice per loop in that order. The three binaries were measured one after the
other, with no build of this work running. The machine was not otherwise idle: the average
processor load was 7 % before and 15 % after the first Windows series, 13 % and 1 % around
the second, and the load average in WSL was 1.1 to 1.2 (the measuring process itself is 1).

**This is not the code of 5a to 5d.** The library has changed since those sections were
measured: ML-KEM and ML-DSA run their native AVX2 builds on this processor, FAEST is
faest-ref 3.1.0, and the audit and later changes are in. The two loops are compared on one
binary; the columns "5a" and "5c" below are the old numbers of the old code, repeated for
orientation, not a second measurement of the same thing.

**Result in one paragraph.** On this machine the two loops give the same picture, and it is
the picture of 5a to 5d. At the level `normal` no target other than the eleven that vary
public key data is flagged in any of the twelve runs (three binaries, two runs per loop;
largest value 3.77, a null control with `prime=0`). At the levels `extreme` and
`thorough` every null control and every target that holds public data fixed is below 3.5
with either loop on all three binaries. The public-data targets are flagged with both
loops. The class-dependent pool reads that the runners of section 5e punish do not show on
this processor: its null controls are at most 2.80 with priming and 2.95 without.

**The table of 5a again** (level `normal`; primed runs 1 / 2, then `prime=0` runs 1 / 2):

| Target | Samples | 5a, `windows-x86_64` | now, `windows-x86_64`: primed; `prime=0` | 5a, `linux-x86_64` | now, `linux-x86_64`: primed; `prime=0` |
|---|---|---|---|---|---|
| `mlkem_768_decaps` | 10,000 | 55.0 | **5.01** / **20.16**; 1.97 / **8.31** | 82.0 | **22.94** / **6.88**; 2.70 / **16.19** |
| `mlkem_768_decaps_valid` | 10,000 | 79.6 | **8.06** / **5.36**; **6.53** / **5.73** | 84.0 | **9.46** / **6.29**; **5.59** / **6.43** |
| `mlkem_768_decaps_public` | 10,000 | 90.7 | 3.90 / **8.73**; 4.28 / **8.92** | 68.9 | **5.96** / **7.29**; 3.92 / **9.24** |
| `hpke_mlkem_768_open` | 1,000 | 32.6 | 1.32 / 1.60; 1.44 / 2.47 | 28.1 | 3.09 / 1.85; 1.95 / 1.57 |
| `hybrid_xwing_decaps` | 1,000 | 31.9 | 1.28 / 1.78; 1.53 / 1.62 | 18.8 | 1.14 / 1.89; 1.24 / 2.90 |
| `hybrid_xwing_decaps_valid` | 1,000 | 26.4 | 1.47 / 1.86; 1.37 / 1.63 | 25.4 | 1.41 / 2.18; 1.59 / 1.50 |
| `hybrid_x25519mlkem768_decaps_valid` | 1,000 | 23.5 | 0.66 / 2.81; 1.50 / 2.83 | 26.6 | 4.19 / 2.43; 2.87 / 4.20 |
| `hpke_mlkem1024_p384_open` | 1,000 | 4.87 | 1.76 / 0.92; 0.72 / 1.04 | 2.57 | 1.34 / 0.58; 1.84 / 1.05 |
| `mlkem_768_decaps_secret` | 10,000 | 1.23 | 1.98 / 2.05; 1.04 / 1.51 | 1.72 | 2.20 / 1.47; 2.53 / 1.62 |
| `mlkem_768_decaps_reject` | 10,000 | 2.18 | 1.17 / 1.49; 3.15 / 2.64 | 1.02 | 1.47 / 0.80; 1.07 / 0.67 |
| `hpke_mlkem_768_open_secret` | 1,000 | 2.35 | 1.14 / 1.57; 1.18 / 2.89 | 0.99 | 3.33 / 1.56; 1.37 / 1.33 |
| `hpke_mlkem_768_open_secret_z` | 1,000 | 2.10 | 1.40 / 1.63; 1.21 / 2.71 | 1.05 | 2.54 / 1.51; 1.63 / 1.85 |
| `hybrid_xwing_decaps_secret` | 1,000 | 0.88 | 1.86 / 1.82; 1.98 / 1.07 | 2.97 | 1.33 / 2.24; 1.10 / 1.79 |
| `hybrid_xwing_decaps_valid_secret` | 1,000 | 1.08 | 1.99 / 1.54; 1.69 / 1.89 | 1.86 | 0.82 / 1.76; 0.78 / 1.09 |
| `hybrid_x25519mlkem768_decaps_valid_secret` | 1,000 | 1.58 | 1.49 / 2.31; 0.85 / 1.41 | 1.36 | 1.06 / 1.89; 1.28 / 1.75 |
| `hpke_mlkem1024_p384_open_secret` | 1,000 | 1.13 | 1.99 / 2.21; 0.94 / 1.74 | 1.37 | 2.13 / 1.50; 1.21 / 1.29 |

The public-data effect is weaker than in 5a (decapsulation now runs the AVX2 build): at
1,000 samples the HPKE and hybrid targets no longer reach the
threshold on this machine. It has not gone: `mlkem_1024_decaps_public` is flagged in every
one of the twelve runs (23.6 to 168), and at 500,000 samples `mlkem_768_decaps_valid` and
`mlkem_768_decaps_public` are flagged in every pass on every binary (table below). Every
counterpart with the public data fixed is below the threshold with both loops, as in 5a.

**The targets of 5c on the MinGW binary** (level `normal`):

| Target | Samples | 5c (2026-12-19) | now: primed; `prime=0` |
|---|---|---|---|
| `wgcm` | 20,000 | 1.07 | 1.43 / 1.11; 1.42 / 2.76 |
| `wgcm_decrypt` | 20,000 | 1.47 | 2.35 / 1.89; 1.32 / 2.98 |
| `ascon_aead128` | 20,000 | 1.27 | 1.33 / 1.00; 0.81 / 1.11 |
| `ascon_aead128_ex_enc` | 20,000 | 0.51 | 1.60 / 1.22; 1.09 / 0.84 |
| `ascon_aead128_ex_dec` | 20,000 | 0.57 | 1.87 / 1.96; 1.18 / 1.51 |
| `rijndael256` | 20,000 | 1.67 | 2.01 / 1.97; 1.49 / 0.86 |
| `hqc_1_decaps` | 2,000 | 2.66 | 0.94 / 0.84; 1.33 / 1.07 |
| `hqc_1_keygen` | 2,000 | 0.59 | 1.27 / 1.53; 1.34 / 2.26 |
| `mldsa_65_sign` | 2,000 | 1.03 | 1.62 / 1.50; 1.61 / 1.52 |
| `mldsa_65_hash_sign_digest` | 2,000 | 1.53 | 1.35 / 1.48; 1.55 / 1.46 |
| `mldsa_65_sign_extmu` | 2,000 | 1.29 | 2.14 / 2.37; 1.99 / 2.21 |
| `mldsa_65_sign_ctx_det` | 2,000 | 1.26 | 1.07 / 0.89; 1.00 / 1.67 |
| `qruov_sign` | 400 | 0.80 | 1.12 / 0.92; 1.12 / 1.19 |
| `qruov_q7_sign` | 400 | 0.92 | 1.02 / 1.07; 1.77 / 1.25 |

**The analysis targets**, 500,000 samples for ML-KEM, 1,000,000 for the symmetric targets
(level `extreme`), 5,000 and 10,000 for the last ten (level `thorough`); primed passes
1 / 2, then `prime=0` passes 1 / 2:

| Target | Samples | zig, `linux-x86_64`: primed; `prime=0` | zig, `windows-x86_64`: primed; `prime=0` | MinGW GCC 13.2: primed; `prime=0` |
|---|---|---|---|---|
| `mlkem_768_decaps_null` | 500,000 | 1.71 / 2.37; 1.36 / 2.62 | 1.54 / 1.30; 1.23 / 2.20 | 2.31 / 1.15; 1.06 / 1.43 |
| `mlkem_1024_decaps_null` | 500,000 | 1.69 / 1.51; 2.95 / 1.89 | 1.25 / 2.80; 2.29 / 2.33 | 2.21 / 2.31; 2.64 / 1.52 |
| `mlkem_768_decaps_secret` | 500,000 | 1.65 / 1.89; 2.11 / 1.83 | 1.63 / 2.63; 1.55 / 3.43 | 1.29 / 2.49; 1.53 / 0.79 |
| `mlkem_768_decaps_reject` | 500,000 | 1.49 / 0.74; 0.81 / 1.38 | 1.15 / 2.29; 1.03 / 1.10 | 1.62 / 1.57; 1.19 / 1.68 |
| `mlkem_768_decaps_secret_rej` | 500,000 | 1.22 / 0.67; 1.45 / 2.68 | 1.60 / 0.78; 1.12 / 2.96 | 2.74 / 0.69; 2.03 / 0.59 |
| `mlkem_768_decaps_ct` | 500,000 | 1.91 / 1.05; 2.41 / 0.79 | 1.28 / 1.93; 0.92 / 1.21 | 1.97 / 1.81; 1.03 / 2.27 |
| `mlkem_1024_decaps_secret` | 500,000 | 1.16 / 1.90; 1.46 / 2.22 | 1.28 / 2.07; 1.29 / 2.70 | 2.06 / 1.88; 1.21 / 2.35 |
| `mlkem_1024_decaps_secret_rej` | 500,000 | 0.50 / 2.34; 1.49 / 2.73 | 1.00 / 3.16; 1.08 / 1.88 | 2.29 / 1.25; 2.95 / 2.39 |
| `mlkem_1024_decaps_ct` | 500,000 | 0.72 / 1.42; 1.85 / 0.45 | 1.70 / 1.05; 1.25 / 1.63 | 0.43 / 0.82; 1.23 / 3.09 |
| `mlkem_768_decaps` | 500,000 | **12.35** / **13.40**; **6.44** / **12.41** | **9.16** / 3.17; **5.34** / **8.75** | **14.01** / **15.93**; **21.56** / **13.46** |
| `mlkem_768_decaps_valid` | 500,000 | **45.75** / **32.81**; **25.64** / **28.71** | **41.67** / **41.37**; **32.45** / **44.69** | **40.74** / **44.81**; **37.48** / **36.65** |
| `mlkem_768_decaps_public` | 500,000 | **19.66** / **16.97**; **12.02** / **17.98** | **16.92** / **25.24**; **26.54** / **16.13** | **27.54** / **19.91**; **20.69** / **27.05** |
| `aead_aes_gcm_encrypt_null` | 1,000,000 | 1.38 / 0.74; 2.29 / 1.71 | 0.53 / 2.04; 0.82 / 1.65 | 1.14 / 0.97; 1.04 / 1.80 |
| `aead_aes_gcm_decrypt_null` | 1,000,000 | 1.22 / 0.75; 2.71 / 1.53 | 1.78 / 2.01; 1.66 / 1.10 | 2.27 / 1.32; 1.34 / 0.94 |
| `aead_chacha20_poly1305_encrypt_null` | 1,000,000 | 0.96 / 1.71; 0.78 / 0.62 | 1.71 / 1.40; 1.27 / 0.97 | 1.93 / 1.07; 1.24 / 1.07 |
| `aead_aes_kw_wrap_null` | 1,000,000 | 2.01 / 0.64; 0.87 / 1.18 | 1.39 / 0.79; 0.65 / 1.15 | 2.18 / 1.72; 0.79 / 1.37 |
| `kdf_hkdf_sha256_null` | 1,000,000 | 1.23 / 0.95; 1.45 / 1.55 | 0.75 / 0.72; 1.35 / 1.20 | 1.50 / 1.14; 1.42 / 0.61 |
| `aead_aes_gcm_encrypt` | 1,000,000 | 1.36 / 1.10; 1.61 / 1.32 | 1.27 / 1.98; 0.77 / 1.20 | 1.19 / 2.77; 1.73 / 0.79 |
| `aead_aes_gcm_decrypt` | 1,000,000 | 1.11 / 1.20; 2.00 / 0.85 | 1.90 / 1.67; 1.62 / 1.19 | 1.30 / 0.76; 1.07 / 1.16 |
| `aead_aes_gcm_reject` | 1,000,000 | 1.36 / 0.84; 1.14 / 1.51 | 1.82 / 0.93; 1.29 / 0.19 | 1.10 / 1.02; 1.92 / 0.66 |
| `aead_chacha20_poly1305_encrypt` | 1,000,000 | 2.21 / 1.10; 1.80 / 1.63 | 1.68 / 1.29; 1.34 / 1.97 | 1.14 / 1.09; 1.21 / 0.60 |
| `aead_aes_kw_wrap` | 1,000,000 | 1.75 / 0.77; 1.65 / 1.42 | 1.30 / 1.29; 1.45 / 0.88 | 1.84 / 0.99; 1.56 / 2.81 |
| `kdf_hkdf_sha256` | 1,000,000 | 0.71 / 1.06; 1.91 / 1.80 | 1.25 / 0.64; 0.52 / 0.93 | 1.40 / 1.15; 0.87 / 1.49 |
| `hctr2_aes256` | 1,000,000 | 1.91 / 2.64; 1.30 / 2.06 | 1.99 / 1.60; 1.37 / 1.08 | 1.17 / 2.24; 1.99 / 2.40 |
| `ascon_aead128` | 1,000,000 | 1.14 / 1.24; 0.69 / 1.44 | 0.94 / 1.81; 0.90 / 1.69 | 1.00 / 0.91; 1.30 / 1.29 |
| `rijndael256` | 1,000,000 | 0.89 / 1.29; 1.97 / 1.35 | 2.10 / 0.99; 0.90 / 1.95 | 1.19 / 0.81; 1.03 / 0.66 |
| `wgcm` | 1,000,000 | 0.90 / 0.66; 2.27 / 1.38 | 0.85 / 2.46; 2.14 / 1.20 | 1.32 / 0.95; 1.29 / 1.39 |
| `wgcm_decrypt` | 1,000,000 | 2.81 / 1.80; 1.26 / 1.79 | 1.19 / 1.51; 2.30 / 0.76 | 1.28 / 0.90; 1.79 / 1.30 |
| `uov_ip_sign_null` | 5,000 | 1.75 / 1.29; 1.28 / 2.34 | 2.58 / 1.80; 2.02 / 1.40 | 1.67 / 1.51; 1.67 / 2.37 |
| `uov_ip_sign` | 5,000 | 2.55 / 1.20; 1.28 / 1.85 | 2.25 / 1.86; 1.24 / 2.22 | 1.40 / 1.90; 1.22 / 2.28 |
| `hpke_mlkem_768_open_secret` | 5,000 | 1.46 / 1.49; 2.02 / 1.65 | 1.61 / 1.49; 2.46 / 2.16 | 0.69 / 1.68; 1.66 / 1.52 |
| `hybrid_xwing_decaps_secret` | 5,000 | 1.59 / 2.19; 2.05 / 0.78 | 1.62 / 1.27; 1.15 / 0.80 | 1.41 / 1.72; 1.38 / 1.86 |
| `hpke_mlkem1024_p384_open` | 5,000 | 0.79 / 1.29; 2.42 / 2.28 | 2.81 / 1.09; 1.15 / 1.14 | 0.75 / 1.55; 1.15 / 0.73 |
| `hpke_mlkem1024_p384_open_secret` | 5,000 | 2.38 / 0.75; 2.61 / 3.09 | 1.14 / 2.53; 2.15 / 0.88 | 1.05 / 1.91; 2.10 / 1.77 |
| `hpke_mlkem1024_p384_open_public` | 5,000 | 1.77 / 2.51; 1.94 / 1.49 | 1.68 / 1.00; 1.62 / 1.31 | **4.77** / 2.67; 1.55 / 3.44 |
| `mldsa_65_sign` | 10,000 | 0.70 / 0.89; 0.73 / 0.89 | 0.85 / 1.17; 0.92 / 1.11 | 0.97 / 0.85; 0.64 / 1.13 |
| `mldsa_65_sign_native` | 10,000 | 0.93 / 0.78; 0.92 / 1.04 | 1.06 / 0.91; 1.04 / 1.00 | 1.39 / 1.14; 1.14 / 0.75 |
| `hqc_1_decaps` | 10,000 | 1.29 / 1.00; 0.68 / 1.79 | 1.37 / 1.04; 1.34 / 1.02 | 3.15 / 1.12; 2.02 / 1.16 |

Against 5d (MinGW, old code, old loop): `mlkem_768_decaps_secret` 1.78 and
`mlkem_768_decaps_reject` 1.56 at 500,000 samples then, 1.29 / 2.49 and 1.62 / 1.57 with
priming and 1.53 / 0.79 and 1.19 / 1.68 without now; `mlkem_768_decaps_valid` 136 then, 36.6
to 44.8 now (native build); HCTR2 1.76 at 100,000 samples then, at most 2.40 at 1,000,000
now; UOV-Ip 3.40 at 5,000 samples then, at most 2.28 now, with its null control at most
2.37. One value above the threshold on a target that holds every secret fixed:
`hpke_mlkem1024_p384_open_public` 4.77 in one primed pass on the MinGW binary (2.67, 1.55,
3.44 in the other three); it is the public-only control of its group and is expected to be
flagged where the effect is large enough.

**What follows, and what does not.**

- The numbers of 5a to 5d were measured without priming and without null controls. On the
  machine they come from, neither would have changed them: the null controls are clean
  there with both loops, and both loops agree on every target measured here.
- This does not transfer to other machines. Section 5e has processors on which the
  unprimed loop flags null controls at 71, and one (EPYC 9V74) on which the primed loop
  flags them as well. A dudect result of this harness is to be read next to its null
  control, on the machine and in the run it was made.
- Not repeated here: the 13 targets of 5d that were "owed" at higher sample counts remain
  measured at the level `normal` only (SLH-DSA 200 samples, SQIsign 200, FAEST, MQOM, SDitH
  and QR-UOV 400, MAYO and SNOVA 2,000; all below 3.5 in the twelve runs); the machine was
  not quiet in the sense of a dedicated measurement machine; one machine.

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
  (Done on 2026-12-20 on shared runners: sections 1a and 5e. Still not done: the strict mode
  and the marking audit on arm64, and any arm64 run on dedicated hardware.)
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
`_portable`) have no dudect target. When this section was written there was no measurement
on ARM; run 50958713973 of the workflow `ct-evidence` has one since (section 5e, "The runs
after the FAEST update": `faest_128f_sign` with the ARM code on three arm64 runners, 400
samples per run, max|t| at most 1.76).

### 8e. Not measured for the new FAEST code

- **ARM.** When this section was written the ARMv8 AES code and the NEON helpers and field
  arithmetic had no Valgrind run and no timing measurement. Since run 50958713973 they
  have both, from shared runners: Valgrind 3.28.1 in normal mode on a Neoverse-N2 with zig
  0.17.1 and GCC 13.3 (15 FAEST targets, 0 contexts; section 1a) and `faest_128f_sign` in
  dudect at 400 samples (section 5e). Still missing on ARM: strict mode, the audit mode,
  more than 400 samples, a dedicated machine, and memcheck on macOS and Windows.
- **VAES** (opt-in) and upstream's AVX-512 and GFNI code (not compiled): nothing.
- **Windows CNG** as the AES fallback: Valgrind runs on Linux only. Known answers only.
- **Parameter sets:** `192s`, `256s`, `em_192s`, `em_256s` under Valgrind (same code as the
  `f` sets, other parameters and tables).
- **Compilers:** clang 22.1 of the distribution, GCC 15, MinGW GCC under Valgrind: not run
  for the new code. GCC 13.3 and the two zig-built targets named in 8b were run in normal
  mode by run 50958713973 with Valgrind 3.28.1 (all 23 targets clean on x86_64, section
  1a). With zig: no strict mode.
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
The AArch64 kernels had **no timing evidence of their own** in this repository when this
section was written (see the end of this section); run 50981586864 of the workflow
`ct-evidence` has since run them under Valgrind and in dudect on arm64 (sections 1a and 5e).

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
- **AArch64 (the Neon kernels): no timing evidence of their own when this was written; since
  run 50981586864 of the workflow `ct-evidence` there is some, from shared runners.** That
  run executed `mlkem512_native`, `mlkem768_native` and `mlkem1024_native` under Valgrind
  3.28.1 on a Neoverse-N2 with zig 0.17.1 and GCC 13.3 (0 contexts, normal mode; section 1a)
  and the ML-KEM targets of dudect on three arm64 processors with the Neon build selected
  (section 5e). No strict mode, no audit and no dedicated machine. The rest of this item
  describes the state before that run. No Valgrind run and no dudect
  run on an ARM processor existed in this repository; the arm64 evidence workflow is still an open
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

## 11. Hardware SHA-224 / SHA-256 compression (SHA-NI, ARMv8 SHA-256; 2026-12-22)

Since this change `nc_hash` computes the SHA-256 compression with SHA-NI on x86-64 and the
ARMv8 SHA-256 instructions on AArch64 where the processor has them (`src/hash/README.md`,
"Hardware SHA-224 / SHA-256 compression"). The `ct_check` targets `hash`, `kdf_hmac` and
`kdf_hkdf` now force the portable compression with the CPU test mask, so they keep measuring
the code of sections 1 and 6; `hash_hw`, `kdf_hmac_hw` and `kdf_hkdf_hw` run the same steps on
the hardware compression and print `[ct] nc_hash SHA-256 compression: hardware`, or end with
exit code 2 and "no nc_hash hardware SHA-256 compression on this machine" (counted as "not
available here" by `tools/ct/ct_results.py`). In dudect, `kdf_hmac_sha256`, `kdf_hkdf_sha256`
and `kdf_hkdf_sha256_null` force the portable compression, and four targets were added:
`hash_sha256` (SHA-256 of a secret 128-byte message, portable), `hash_sha256_hw`,
`kdf_hmac_sha256_hw` and `kdf_hkdf_sha256_hw` (hardware; where there is none they say so and
measure the portable code again). Other targets that hash with SHA-256 (`hpke_*`, `keys`,
`hybrid_*`) run whatever the library selects.

Run: `ct-evidence` [51071917399](https://github.com/dcasota/libnewciphers/actions/runs/51071917399)
(pull request run on commit `6bb0bf6`, this change rebased onto `main` `93de135`; levels
`normal` and, for the four analysis passes, `thorough`; runs 1 and 2 and passes 1 and 2 prime
the pool, run 3 and passes 3 and 4 use the unprimed loop of the evidence before 2026-12-22,
the control of section 5). The change was then rebased onto `bcde110` (Rust and CI changes of
`main`, nothing in the C library, its tests or the harness) and given a documentation commit.
Earlier runs on earlier bases found the same for the SHA-256 targets (50998368515 on
`7b5f919`, 51044071700 on `3e46bb8`, 51061544721 on `b5780ab`).

**Valgrind 3.28.1, normal mode, `-O2 -g`** (108 targets in each job):

| Job | `hash` | `hash_hw` | `kdf_hmac` | `kdf_hmac_hw` | `kdf_hkdf` | `kdf_hkdf_hw` | whole job |
|---|---|---|---|---|---|---|---|
| linux-arm64, zig 0.17.1 | 0 | 0 | 0 | 0 | 0 | 0 | 99 with 0 contexts, 1 known residual (SQIsign), 8 not available (FAEST x86 targets), 0 not acceptable |
| linux-arm64, GCC 13.3 | 0 | 0 | 0 | 0 | 0 | 0 | the same |
| linux-x86_64, zig 0.17.1 | 0 | not available | 0 | not available | 0 | not available | 104 with 0 contexts, 1 known residual, 3 not available |
| linux-x86_64, GCC 13.3 | 0 | not available | 0 | not available | 0 | not available | the same |

(numbers: contexts, every one with exit code 0.) On arm64 the hardware compression ran under
memcheck: Valgrind executes `SHA256H`, `SHA256H2`, `SHA256SU0` and `SHA256SU1` and shows
`HWCAP_SHA2` (section 1a). **On x86-64 the SHA-NI code cannot be checked with Valgrind**: the
runners have SHA-NI (`sha_ni` in the job's `lscpu`), but under memcheck the program does not
see it (the CPUID that Valgrind presents does not report it), so the library selects the
portable compression and the `_hw` targets end with "not available here". For the SHA-NI code
the machine-code audit below takes the place of memcheck, and dudect measures it.

**dudect, binaries of the release compiler (zig 0.17.1), level `normal`, three runs per
platform** (max|t| of runs 1 / 2 / 3; threshold 4.5). Processors: Intel Xeon Platinum 8573C
(linux-x86_64), AMD EPYC 9V74 (windows-x86_64), Intel Core i7-8700B (macos-x86_64, no
SHA-NI), Neoverse-N2 (linux-arm64), the Windows and macOS arm64 runners as in section 1a.

| Platform | `hash_sha256` | `hash_sha256_hw` | `kdf_hmac_sha256` | `kdf_hmac_sha256_hw` | `kdf_hkdf_sha256` | `kdf_hkdf_sha256_hw` |
|---|---|---|---|---|---|---|
| linux-x86_64 | 1.22 / 1.11 / 0.74 | 0.65 / 2.83 / 2.04 | 1.57 / 1.29 / 1.92 | 0.91 / 0.89 / 2.59 | 1.93 / 2.72 / 0.74 | 1.68 / 1.35 / 1.47 |
| windows-x86_64 | 0.67 / 1.04 / 1.18 | 0.34 / 0.93 / 1.55 | 1.76 / 2.35 / 1.94 | 0.92 / 2.85 / 1.29 | 3.61 / 1.29 / 1.50 | 0.30 / 1.64 / 2.32 |
| macos-x86_64 (no SHA-NI: portable in both) | 1.30 / 1.95 / 1.04 | 2.11 / 2.43 / 1.92 | 1.92 / 1.86 / 1.75 | 1.49 / 1.18 / 1.26 | 2.17 / 1.28 / 1.49 | 1.08 / 0.96 / 2.03 |
| linux-arm64 | 1.60 / 0.68 / 2.27 | 1.34 / 2.24 / 0.95 | 0.68 / 1.36 / 1.53 | 0.95 / 1.32 / 1.94 | 0.93 / 0.76 / 0.73 | 1.17 / 1.71 / 1.79 |
| windows-arm64 | 2.10 / 1.23 / 0.91 | 0.99 / 0.41 / 1.95 | 1.18 / 1.08 / 1.94 | 0.73 / 0.67 / 1.66 | 0.75 / 2.84 / 2.90 | 1.37 / 2.30 / 0.57 |
| macos-arm64 | 0.90 / 0.99 / 1.71 | 1.48 / 0.81 / 1.66 | 1.34 / 0.56 / 2.10 | 2.46 / 1.28 / 1.18 | 1.08 / 2.65 / 1.27 | 1.36 / 1.29 / 2.54 |

**Analysis passes** (four passes with 100,000 samples, level `thorough`; max|t| of passes
1 / 2 / 3 / 4; the SHA-256 targets except `kdf_hkdf_sha256` were added to the pass list by this
change, after `hash_sha256` (6.35) and `kdf_hmac_sha256_hw` (6.09) were above the threshold
once each, in the unprimed run 3 on windows-x86_64 of run 51061544721, together with public-only
controls such as `mlkem_768_decaps_public` at 15.37):

| Platform | `hash_sha256` | `hash_sha256_hw` | `kdf_hmac_sha256` | `kdf_hmac_sha256_hw` | `kdf_hkdf_sha256` | `kdf_hkdf_sha256_hw` | `kdf_hkdf_sha256_null` |
|---|---|---|---|---|---|---|---|
| linux-x86_64 | 1.83 / 1.52 / 1.24 / 1.35 | 1.08 / 0.79 / 3.05 / 1.81 | 1.28 / 0.47 / 2.07 / 0.79 | 1.66 / 1.42 / 0.63 / 1.92 | 0.34 / 1.29 / 0.75 / 1.70 | 1.01 / 1.78 / 1.77 / 1.82 | 2.03 / 1.03 / 2.84 / 1.99 |
| windows-x86_64 | 1.64 / 1.07 / 2.47 / 1.37 | 2.30 / 1.05 / 2.89 / 1.32 | 3.89 / 1.45 / 0.90 / 0.81 | 1.47 / 1.09 / 2.24 / 1.49 | 1.92 / **4.52** / 1.63 / 1.36 | 0.36 / 2.56 / 1.58 / 3.31 | 2.93 / 1.42 / 1.79 / 1.60 |
| macos-x86_64 | 2.58 / 2.05 / 1.32 / 1.25 | 2.17 / 2.07 / 0.93 / 1.86 | 1.50 / 0.81 / 1.22 / 1.50 | 1.62 / 2.17 / 1.32 / 2.00 | 1.06 / 2.38 / 1.65 / 2.36 | 0.56 / 0.49 / 1.53 / 1.77 | 2.64 / 0.82 / 0.70 / 3.03 |
| linux-arm64 | 0.80 / 1.25 / 1.86 / 2.18 | 3.64 / 1.40 / 2.10 / 1.06 | 0.72 / 2.25 / 1.43 / 1.61 | 2.77 / 0.91 / 1.04 / 2.14 | 2.91 / 2.43 / 2.43 / 0.77 | 1.81 / 2.08 / 2.20 / 1.44 | 1.34 / 0.76 / 1.24 / 1.57 |
| windows-arm64 | 1.58 / 1.77 / 2.96 / 4.18 | 2.14 / 0.71 / 1.60 / 0.85 | 2.42 / 2.17 / **7.89** / 1.59 | 1.39 / 2.34 / 1.64 / 1.92 | 1.07 / 1.69 / 1.22 / 1.20 | 1.66 / 1.08 / 1.03 / 1.61 | 1.01 / 1.69 / 1.14 / 3.11 |
| macos-arm64 | 1.58 / 1.56 / 2.51 / 0.96 | 1.34 / 1.28 / 1.89 / 1.88 | 1.27 / 1.78 / 1.21 / 2.08 | 1.30 / 0.59 / 1.00 / 0.70 | 2.72 / 0.98 / 1.91 / 1.06 | 3.35 / 1.53 / 1.70 / 0.38 | 1.56 / 1.51 / 1.26 / 0.61 |

No hardware (`_hw`) target was above the threshold in any run or pass (largest 3.64,
`hash_sha256_hw`, pass 1 on linux-arm64). Two values of portable targets, whose code this change
does not alter, were above it once each: `kdf_hkdf_sha256` 4.52 in pass 2 on windows-x86_64 and
`kdf_hmac_sha256` 7.89 in the unprimed pass 3 on windows-arm64. Each is one pass of four (the other
three at most 3.89 and 2.42), and in the same pass of the same job targets that handle no secret
were flagged too (pass 2 on windows-x86_64: `mlkem_768_decaps_public` 34.48 and the null control
`mlkem_1024_decaps_null` 5.85; pass 3 on windows-arm64: `uov_ip_sign_null`,
`mlkem_768_decaps_public`, `hpke_mlkem1024_p384_open_public`), the pattern that section 5e shows to come from the
machine and the measurement, not from a secret. On macos-x86_64 the runner has no SHA-NI, so
its `_hw` rows measured the portable code a second time (the program printed so).

**Machine-code audit (ctest `hash_hw_disasm`, `tools/ct/disasm_audit.py`).** Because the SHA-NI
code cannot run under memcheck, its constant-time property is checked on the machine code
instead, on every build that contains it. `sha256_hw_blocks` is kept out of line
(`noinline`, with GCC also `noclone`) so that it is a function of its own in `libnc_hash.a`; the
script disassembles it with llvm-objdump or objdump and fails unless both of these hold:

- no conditional branch (`Jcc`, `JRCXZ`, `LOOP`; `B.cond`, `CBZ`, `CBNZ`, `TBZ`, `TBNZ`), no
  conditional move or select (`CMOVcc`, `SETcc`; `CSEL` and the like, `CCMP`) depends on data;
- no memory access has an address that depends on data.

"Data" is every value loaded from memory into a general-purpose register and every value moved
from a vector register into one; the analysis follows it through general-purpose registers and
stack slots (and through the implicit operands of `CDQ`/`CQO`, `XCHG`) until nothing changes, with all instructions of the function taken together, so a
value counts as data if any path could make it so. Public are the three arguments (state
pointer, input pointer, block count), constants, addresses of the code's own tables and a stack
slot that only ever receives public values. A conditional branch is judged by the instruction
that set its flags or by the register it tests. It also fails on an indirect branch or call, a
call to anything but the stack-protector handler, an instruction it does not decode, and a
general-purpose-register-writing instruction that is not on its list of understood ones, so
code it cannot judge does not pass (this includes every instruction with implicit
general-purpose register operands other than `CDQE`, `CDQ` and the like, for example `MUL`,
`DIV`, the string instructions, `CPUID` and `RDTSC`). Before every audit the script runs its built-in examples:
two clean functions must be accepted and eleven negative controls (branch on a vector lane,
table lookup indexed by data, data through a stack slot, `PTEST` + `Jcc`, `CMOVcc` and `CSEL` on
data, indirect branch) must be rejected. A compiled negative control (SHA-256 instructions with
a data-dependent `if` and a table lookup indexed by a state word) was rejected with GCC 13.2 on
x86-64 and with clang 16 for AArch64 ELF and Mach-O; on AArch64 clang turned the `if` into a
vector select, which is constant time, and the audit flagged the table lookup.

What it found: in every build checked, the conditional branches of `sha256_hw_blocks` are the
loop on the block count (`test`/`cmp` and `sub`/`subs` on the count or on the input pointer
against its end) and, where the compiler keeps a loop over the round groups, its counter; every
memory operand is the input pointer, the state pointer, the address of `K256` or the stack
pointer plus a constant or a counter. Checked locally (MinGW GCC 13.2, clang 16; `-O0`, `-O1`,
`-O2`, `-O3`, `-Os`): x86-64 COFF and Mach-O, AArch64 ELF, Mach-O and COFF. The ctest is
registered wherever the hardware compression is compiled (GCC or clang, x86-64 or AArch64) and
Python 3 and a disassembler are found, except in sanitizer builds (`-fsanitize=` in `CMAKE_C_FLAGS`:
AddressSanitizer adds a shadow-memory load and a branch to every access, so the code would not
be that of a normal build; the first CI run of the audit flagged exactly these in the ASan job);
`NC_HASH_REQUIRE_DISASM_AUDIT=ON` makes their absence a configuration error. The C jobs of `ci` (GCC and clang on linux-x86_64, GCC on linux-arm64,
MinGW GCC on windows-x86_64) and the six zig builds of the release workflow
(`tools/release/build.sh`, `NC_REQUIRE_DISASM_AUDIT`, default `ON`) set it, so there the
audit always runs. Each build audits the code of its own instruction set, also on
macos-x86_64, whose runner has no SHA-NI and never executes it. On commit `6bb0bf6` it passed
in the four C jobs of `ci` run 51071917310 (llvm-objdump 18 on Linux, llvm-objdump of the LLVM
installation on Windows) and in the six builds of the release dry run 51071896829: x86-64 ELF
(189 instructions), COFF (211) and Mach-O (189), AArch64 ELF and COFF (140 each) and Mach-O
(138), each with two conditional branches, the test of the block count before the loop and the
loop branch on it.

What the audit cannot show: how long each instruction takes. It reads the instructions the
processor runs, not their timing. Intel lists `SHA256RNDS2`, `SHA256MSG1` and `SHA256MSG2`, the vector
instructions of this code (`PSHUFB`, `PALIGNR`, `PBLENDW`, `PADDD`, `PSHUFD`, `MOVDQA`, `MOVDQU`,
`MOVAPS`, `MOVUPS`) and its integer instructions (`MOV`, `LEA`, `ADD`, `SUB`, `CMP`, `TEST`) as
instructions with data operand independent timing; conditional jumps are not on the list, and
here they depend on the block count only ("Data Operand Independent Timing
Instructions", Intel, ID 768547, updated 2026-02-23). Per Intel's "Data Operand Independent
Timing ISA Guidance" (ID 768873, updated 2026-11-13), on processors that enumerate DOITM (Intel
Core from Ice Lake, Intel Atom from Gracemont) this holds when the bit
`IA32_UARCH_MISC_CTL[DOITM]` is set; processors that do not enumerate it behave as if it were
set. Setting the bit is a privileged operation of the operating system; the library does not
set it and cannot see whether it is set. The Intel runner that executed the SHA-NI code in dudect
(Xeon Platinum 8573C, linux-x86_64) is a server processor of an Ice Lake or later generation.
The dudect job of windows-x86_64 and both x86-64 jobs of the release dry run ran on an AMD EPYC
9V74 (it has SHA-NI): Intel's list does not apply to it, and this document cites no statement of
AMD on the timing of these instructions. For AArch64, Arm defines
`PSTATE.DIT`; the library does not set it, and this document does not establish which
instructions Arm's DIT guarantee covers. Intel also says that the list does not cover power,
thermal or frequency side channels.

What this section does not show: memcheck does not see instruction latency; the
SHA-NI code has the audit above instead of a memcheck run (the audit, like memcheck, checks
branches and addresses, not instruction timing). dudect on shared runners can only fail to find a
difference; the SHA-NI code was measured on two x86-64 processors (Intel Xeon Platinum 8573C,
linux-x86_64; AMD EPYC 9V74, windows-x86_64) and the ARMv8 code on the arm64 runners of
linux, windows and macOS. Strict and audit modes were not run for the new targets.
## 12. Arm DIT around the public functions (2026-12-22)

Since 2026-12-22 every public function of a scheme header runs with PSTATE.DIT set on
AArch64, where the system reports the feature (`src/common/nc_dit.h` says what DIT promises
and how the bit is read and written). This section records what was checked and measured.
It is not a timing proof: DIT is a promise of the processor about the instructions it
lists, and nothing here measures whether a processor keeps it.

**How it is built in.** The build does not edit the functions. `gen_bindings.py` writes,
from the same parse of the public headers that gives the export list of the shared
library, a header that renames the 757 public functions of the scheme headers inside the
library (suffix `_nodit`) and one entry wrapper per function under the public name:
read the caller's bit, set it, call the function, restore the caller's bit. Every return
path of the function, error paths included, comes back through the wrapper. The four
functions of `nc_common.h` are not wrapped, each for a stated reason
(`src_python/native/rules.py`, `DIT_NOT_WRAPPED`). The wrappers exist on AArch64 only; an
x86 build compiles what it compiled before.

**What the test checks** (`tests/test_dit.c`, two programs):

- every generated wrapper, with a probe in place of the library function: the probe runs
  once under the wrapper's name, its return value comes back, and on a machine with DIT the
  bit is set inside and afterwards is what the caller had, for a caller with the bit clear
  and for one with it set; with the feature removed by the test mask the wrapper leaves the
  bit alone;
- the libraries as built: the program refers to every public function and to the library
  function behind it and links only if each library defines both; a real call
  (`nc_mlkem_768_keypair`, whose random-number hook reads the bit from inside the library)
  and an error return (`nc_aead_aes_gcm_encrypt` with a key length that does not exist) in
  the same four situations.

**Where it ran** (workflow `ct-evidence`, run 51025598745, binaries of the release compiler
zig 0.17.1 with the release options):

| Platform | Machine | DIT reported | Wrappers checked | Bit checked inside every wrapper | Libraries: link check, real call, error path |
|---|---|---|---|---|---|
| `macos-arm64` (`macos-15`, 20261215.0602.1, macOS 15.8.3) | Apple M1 (Virtual) | **yes** | 757, 0 failures in each of the four situations | **yes** | 757 functions with a wrapper each; bit set inside the call, restored after it and after the error |
| `linux-arm64` (`ubuntu-24.04-arm`, 20261213.212.1) | Neoverse-N2 | no (`AT_HWCAP` without DIT, section 1a) | 757, 0 failures | not possible | 757 functions; call and error path run, bit not read |
| `windows-arm64` (`windows-11-arm`, 20261213.244.1) | Cobalt 100 | no (never reported on Windows) | 757, 0 failures | not possible | the same |

So the instructions that read and write the bit have been executed on one machine, the
macOS arm64 runner, and on the other two arm64 systems the wrappers call their functions
without touching the bit. On Linux arm64 the bit is used where the kernel reports
`HWCAP_DIT`; no such machine was available, so that path has run only as far as the test
on macOS covers the same code. Under Valgrind the feature is hidden and the wrappers are
passive: memcheck gives the table of section 1a with them in the build (96 of 105 clean
with both compilers on arm64, run 51025598745).

**Cost**, measured in the same run by the test: one call of `nc_x25519_check_nonzero` (32
bytes ORed together), best of 15 batches of 2,000,000 calls:

| Call | `macos-arm64` (M1) | `linux-arm64` (Neoverse-N2) | `windows-arm64` (Cobalt 100) |
|---|---|---|---|
| the library function directly | 2.44 ns | 1.80 ns | 1.79 ns |
| through the wrapper, DIT not reported or masked | 3.11 ns (masked) | 2.91 ns | 2.95 ns |
| through the wrapper, caller already has DIT set | 2.89 ns | - | - |
| through the wrapper, caller has DIT clear (set and clear) | **42.11 ns** | - | - |

Setting and clearing the bit costs about 40 ns per call on the M1 runner (a virtual
machine); where the bit is not used a wrapper costs about 1 ns. In the dudect medians of
the macOS arm64 job the one-call operations are slower by that amount against run
51015260371, the last without wrappers on the same kind of runner: `ascon_aead128` 412 to
441 ns, `aead_chacha20_poly1305_encrypt` 466 to 513 ns, `aead_aes_gcm_encrypt_hw` 925 to
967 ns, `kdf_hkdf_sha256` 4,438 to 4,557 ns, `mlkem_768_decaps_secret` 16,813 to 17,063 ns
(different machines of one label, one run each). On the Neoverse-N2 the same five differ by
at most 24 ns, in both directions. A caller that makes many short calls can set the bit once itself: the
wrappers then only read it (2.89 ns).

**Not covered.** A Linux or Windows machine on which DIT is active; a processor other than
the M1; whether timing differs with the bit set (no dudect run compares DIT on and off);
a build with a compiler other than GCC or clang for AArch64 (not built there). On x86
nothing is done: Intel's DOITM and its counterparts are controls of the operating system.

## 13. SLH-DSA SHA2 sets on the hardware SHA-256 compression (2026-12-22)

Since this change the SHA-256 of slhdsa-c (`src/slhdsa/upstream/sha2_256.c`, every SHA-256
compression of the SHA2 sets, the WOTS+ chains included) calls the hardware compression of
`nc_hash` where `nc_hash` selects it: `nc_hash_internal_sha256_hw_compress()` runs
`sha256_hw_blocks`, the function of section 11, and returns 0 where there is no hardware
compression; then slhdsa-c's portable code runs (`src/slhdsa/README.md`, "Hardware SHA-256
compression"). Around the call slhdsa-c's state (big-endian words) is turned into native words
in place and back; the only branch is on the CPU feature set. The SHA-512 of the 192 and 256 sets
and the SHAKE sets are unchanged.

`ct_check`: `slhdsa_sha2_128f` now forces the portable compression with the CPU test mask, so it
keeps measuring the code of sections 1 and 1a; `slhdsa_sha2_128f_hw` runs the same steps (keygen,
sign, verify) on the hardware compression and prints `[ct] nc_hash SHA-256 compression: hardware
(slhdsa-c's SHA-256)`, or ends with exit code 2 and "no nc_hash hardware SHA-256 compression on
this machine" (counted as "not available here"). dudect: `slhdsa_sha2_128f_sign` forces the
portable compression, `slhdsa_sha2_128f_sign_hw` keeps the selection (where there is none it says
so and measures the portable code again); both were added to the analysis passes.

Run: `ct-evidence` [51093547093](https://github.com/dcasota/libnewciphers/actions/runs/51093547093)
(pull request run on commit `474405e`, this change on `main` `06da4da`; level `normal`, analysis
passes at `thorough`; runs 1 and 2 and passes 1 and 2 prime the pool, run 3 and passes 3 and 4 do
not).

**Valgrind 3.28.1, normal mode, `-O2 -g`** (109 targets in each job):

| Job | `slhdsa_sha2_128f` | `slhdsa_sha2_128f_hw` | whole job |
|---|---|---|---|
| linux-arm64, zig 0.17.1 | 0 | 0 | 100 with 0 contexts, 1 known residual (SQIsign), 8 not available (FAEST x86 targets), 0 not acceptable |
| linux-arm64, GCC 13.3 | 0 | 0 | the same |
| linux-x86_64, zig 0.17.1 | 0 | not available | 104 with 0 contexts, 1 known residual, 4 not available, 0 not acceptable |
| linux-x86_64, GCC 13.3 | 0 | not available | the same |

(numbers: contexts, with exit code 0.) On arm64 SLH-DSA-SHA2-128f ran under memcheck on the
ARMv8 SHA-256 instructions (the log says `hardware (slhdsa-c's SHA-256)`), with 0 contexts. On
x86-64 memcheck does not see SHA-NI (section 11), so the `_hw` target is "not available here";
the SHA-NI code has the machine-code audit of section 11 instead, and the ctest
`slhdsa_hw_disasm` (below) shows that slhdsa-c has no SHA-256 instruction of its own.

**dudect, binaries of the release compiler (zig 0.17.1)**: max|t| of runs 1 / 2 / 3 at the level
`normal` (200 samples each: the target divisor is 200) and of the analysis passes 1 / 2 / 3 / 4 at
`thorough` (500 samples each); threshold 4.5. Processors as the jobs printed them: Intel Xeon
6975P-C (linux-x86_64), Intel Xeon Platinum 8370C (windows-x86_64), Intel Core i7-8700B
(macos-x86_64, no SHA-NI), Neoverse-V3 (linux-arm64), Apple M1 (Virtual) (macos-arm64); the
windows-arm64 job named only a virtual machine.

| Platform | `slhdsa_sha2_128f_sign` runs | passes | `slhdsa_sha2_128f_sign_hw` runs | passes |
|---|---|---|---|---|
| linux-x86_64 | 2.03 / 3.30 / 0.65 | 1.27 / 1.46 / 0.69 / 1.41 | 1.68 / 0.68 / 1.65 | 0.89 / 1.17 / 0.78 / 2.12 |
| windows-x86_64 | 1.30 / 1.63 / 2.26 | 2.06 / 2.18 / 1.37 / 1.10 | 0.89 / 1.10 / 0.83 | 1.76 / 1.96 / 1.13 / 2.03 |
| macos-x86_64 (no SHA-NI: portable in both) | 2.00 / 1.62 / 0.78 | 1.13 / 2.17 / 1.87 / 1.91 | 0.47 / 0.93 / 1.69 | 2.19 / 1.16 / 1.91 / 2.40 |
| linux-arm64 | 0.69 / 1.48 / 1.85 | 3.20 / 3.95 / 2.90 / 4.13 | 1.72 / 1.18 / 1.05 | 2.77 / 2.89 / **4.71** / 3.01 |
| windows-arm64 | 2.39 / 1.64 / 1.91 | 1.35 / 2.29 / 1.93 / 3.13 | 1.31 / 2.44 / 1.52 | 1.26 / 1.50 / 1.83 / 2.44 |
| macos-arm64 | 1.15 / 1.21 / 0.60 | 1.66 / 0.94 / 1.79 / 1.51 | 0.66 / 2.50 / 1.34 | 1.84 / 1.08 / 1.12 / 1.97 |

**The flag of this run:** `slhdsa_sha2_128f_sign_hw` on linux-arm64 in pass 3 (500 samples, the
unprimed loop) with max|t| = 4.71, "suspicious - rerun with more samples". In its other three
passes and its three runs the target stayed at 1.05 to 3.01; its portable counterpart reached 3.95
and 4.13 (passes 2 and 4). The two null controls of ML-KEM were flagged in every unprimed
measurement of this job and in none of the primed ones (`mlkem_768_decaps_null` 6.29, 8.07, 9.14;
`mlkem_1024_decaps_null` 9.26, 15.63, 18.62; primed at most 2.47).

**More samples: both SLH-DSA targets flagged on a Neoverse-N2.** Run
[51101331169](https://github.com/dcasota/libnewciphers/actions/runs/51101331169) ("Run workflow"
on `474405e`, analysis passes at `extreme`: 5,000 samples per SLH-DSA target per pass). Its jobs for
linux-x86_64 (AMD EPYC 9V45), windows-x86_64 (Intel Xeon Platinum 8573C) and linux-arm64
(Neoverse-N2) finished; the other three were cancelled to free the runner group for the run below.
On both x86-64 runners both targets stayed at or below 2.60. On the Neoverse-N2:

| Target | runs 1 / 2 / 3 (200 samples) | passes 1 / 2 (primed) | passes 3 / 4 (unprimed) |
|---|---|---|---|
| `slhdsa_sha2_128f_sign` | 1.40 / 0.98 / 3.30 | **20.14** / **12.01** | **19.34** / **21.39** |
| `slhdsa_sha2_128f_sign_hw` | 1.30 / 1.10 / 1.60 | **9.57** / **8.17** | **9.29** / **9.03** |
| `mlkem_768_decaps_null` | 0.90 / 1.43 / **13.48** | 2.29 / 1.01 | **78.24** / **88.62** |
| `mlkem_1024_decaps_null` | 1.38 / 0.47 / **10.83** | 1.41 / 3.22 | **69.88** / **121.99** |

So both SLH-DSA targets were flagged in the primed passes too, where the null controls were clean:
not the pattern of the measurement loop. The portable code (unchanged slhdsa-c code, which no
earlier run had measured with more than 200 samples) more than the hardware compression.

The pull-request run on the rebased commit `10a9483`,
[51107136523](https://github.com/dcasota/libnewciphers/actions/runs/51107136523) (passes at
`thorough`), had a Neoverse-V3 as linux-arm64: there both targets stayed below the threshold
(portable at most 4.17, hardware at most 3.79), and on the other five platforms at most 3.39
(windows-arm64, portable, pass 2).

**Controls added, and what they show.** Commit `e5c327b` adds four controls
(`tests/ct/dudect.c`, above `slhdsa_pool_from`), built as those of section 5e: `_null` signs with
one key in both classes, `_fix2` with key A in class 0 and one other key B in class 1 (both repeat
one key); `slhdsa_sha2_128f_sign_null`, `_fix2`, `_hw_null`, `_hw_fix2`. Pull-request run
[51116837741](https://github.com/dcasota/libnewciphers/actions/runs/51116837741) (commit
`e5c327b` on `main` `92137a1`; level `normal`, passes at `thorough`, 500 samples), max|t| of
passes 1 / 2 / 3 / 4:

| Platform (processor) | `_sign` | `_sign_null` | `_sign_fix2` | `_sign_hw` | `_sign_hw_null` | `_sign_hw_fix2` |
|---|---|---|---|---|---|---|
| linux-x86_64 (AMD EPYC 7763) | 1.85 / 2.11 / 2.17 / 3.26 | 1.63 / 2.83 / 1.31 / 1.57 | 3.16 / 3.42 / 3.10 / 3.84 | 0.73 / 2.80 / 3.12 / 2.93 | 1.82 / 1.64 / 0.63 / 1.15 | 1.90 / 2.08 / 3.34 / 2.17 |
| windows-x86_64 (AMD EPYC 7763) | 4.20 / 0.70 / 1.66 / 1.72 | 2.12 / 2.19 / 2.82 / 1.87 | 1.80 / 1.97 / 1.34 / 2.62 | 2.77 / 3.48 / 1.77 / 0.88 | 0.77 / 1.73 / 1.41 / 1.53 | 1.10 / 1.75 / **4.61** / 2.09 |
| macos-x86_64 (Intel Core i7-8700B, portable in all) | 1.52 / 2.61 / 2.00 / 1.77 | 1.76 / 1.01 / 0.95 / 1.22 | 1.13 / 0.85 / 0.68 / 0.83 | 1.17 / 0.92 / 2.25 / 1.57 | 0.89 / 1.70 / 1.26 / 1.83 | 1.08 / 2.06 / 1.38 / 1.87 |
| linux-arm64 (Neoverse-N2) | **5.98** / **4.76** / **5.68** / **6.97** | 2.93 / 1.55 / 2.12 / 1.15 | **6.45** / **5.25** / 4.46 / **6.49** | 2.99 / 1.70 / 2.79 / 2.90 | 1.04 / 0.51 / 1.61 / 1.82 | 3.39 / 4.03 / **4.90** / 3.26 |
| windows-arm64 (Cobalt 100) | 4.19 / **4.74** / 2.81 / 4.05 | 2.18 / 1.83 / 2.27 / 1.21 | 4.14 / **5.62** / **7.12** / **5.46** | 1.85 / 1.52 / 1.91 / 1.70 | 1.24 / 0.98 / 2.54 / 2.30 | 2.98 / 2.44 / 2.72 / 2.69 |
| macos-arm64 (Apple M1 (Virtual)) | 1.02 / 2.50 / 2.36 / 1.30 | 2.29 / 0.83 / 0.75 / 1.38 | 1.78 / 2.01 / 2.14 / 1.53 | 1.22 / 1.15 / 0.49 / 0.99 | 1.83 / 1.39 / 1.20 / 1.06 | 1.67 / 1.33 / 2.05 / 1.14 |

In the runs at `normal` (200 samples) one value was above 4.5: `_sign_fix2` 5.28 (run 2,
windows-arm64). The SLH-DSA null controls are clean everywhere; `_fix2` is flagged where the target is
(the two Neoverse-N2 processors, linux-arm64 and the Cobalt 100 of windows-arm64), and the
hardware `_fix2` in two single unprimed passes (4.90, 4.61). By the rule of section 5e (`_fix2`
flagged as well) this indicates that the time of SLH-DSA-SHA2-128f signing depends on the key, on
the portable as on the hardware compression.

**A cause, checked by counting.** WOTS+ signing (FIPS 205, Algorithm 7) runs each of the 35
chains of a layer for as many F steps as the base-16 digit of the value signed there (the FORS
public key at layer 0, the root of the tree below at the others), plus the checksum digits; so the
number of SHA-256 compressions of one signature depends on these values. With one key, the upper
layers of the hypertree have few trees and so few values, and their contribution differs from key
to key. Counted with a copy of slhdsa-c whose `sha2_256_compress` increments a counter (MinGW-w64
GCC 13.2, development machine, not in the tree; hedged signing of one fixed 32-byte message,
SLH-DSA-SHA2-128f), the mean number of compressions per signature and the Welch t of the counts
between the groups, 250 signatures per group (2,500 in brackets):

| Classes, as in the dudect targets | means | t |
|---|---|---|
| key A against key A, other randomness (`_null`) | 106,530.4 / 106,530.9 | -0.39 (0.59) |
| key A against key B (`_fix2`) | 106,531.9 / 106,510.5 | 13.14 (38.22) |
| key A against a third key | 106,529.7 / 106,498.2 | 13.69 (50.02) |
| key A against a pool of 16 keys (the target) | 106,530.8 / 106,519.2 | 5.38 (17.74) |

The count, which involves no time measurement, separates the classes as dudect did: not at all
for `_null`, clearly for `_fix2` and the target. The difference is 10 to 35 of about 106,500
compressions (0.01 % to 0.03 %). Every value that sets a chain length is public: verification
recomputes each of them from the signature and the public key (Algorithm 8, `wots_pk_from_sig`),
so a time that depends only on them tells nothing that the signature does not. What this does not
show: that the measured time differences consist of this effect alone (their size was not
compared with the count); why only the Neoverse-N2 runners show it (a quieter time source there
is a guess, not a measurement).

**The controls with 5,000 samples.** Run
[51116814208](https://github.com/dcasota/libnewciphers/actions/runs/51116814208) ("Run workflow"
on `e5c327b`, analysis passes at `extreme`), linux-arm64 again on a Neoverse-N2, max|t| of
passes 1 / 2 (primed) / 3 / 4 (unprimed):

| Target | portable compression | hardware compression |
|---|---|---|
| `_sign` | **15.66** / **16.41** / **15.74** / **18.73** | **9.13** / **6.36** / **7.16** / **8.19** |
| `_sign_null` (one key) | 1.30 / 2.13 / 1.10 / 1.09 | 2.45 / 2.17 / 1.44 / 1.61 |
| `_sign_fix2` (key A, key B) | **22.14** / **19.09** / **21.56** / **17.14** | **11.49** / **12.14** / **11.12** / **8.51** |

(runs 1 to 3 at 200 samples: at most 3.73; the ML-KEM null controls of the same job: primed at
most 1.75, unprimed 19.28 to 32.11.) With one key there is nothing to detect in 5,000 samples;
with two keys the difference is larger than with the pool of 16. This is what the count predicts
(a fixed key against another fixed key differs more than a fixed key against the mean of 16), and
the opposite of a harness effect, which `_null` would show. Valgrind in the same run: 109 targets
per job, 0 not acceptable, `slhdsa_sha2_128f` and `slhdsa_sha2_128f_hw` 0 contexts where they
ran (as above).

The windows-arm64 job of the same run (job 157866607268; processor "Cobalt 200", the name the
Windows registry gives in its "Machine" step, line 224 of `gh run view --log` of that job; the
run of the table above had a Cobalt 100 behind that label), passes 1 / 2 (primed) / 3 / 4
(unprimed):

| Target | portable compression | hardware compression |
|---|---|---|
| `_sign` | **7.11** / **6.63** / **5.86** / 3.40 | **6.35** / **6.59** / **6.27** / **6.42** |
| `_sign_null` (one key) | 0.90 / 1.05 / 1.31 / 1.05 | 2.03 / 1.97 / 1.87 / 1.49 |
| `_sign_fix2` (key A, key B) | **10.65** / **8.46** / **8.57** / **7.32** | **8.05** / **9.01** / **8.80** / **5.70** |

(runs 1 to 3 at 200 samples: at most 3.40; the ML-KEM null controls of the same job: primed at
most 3.33, unprimed 8.77 to 16.69.) The same picture as on the Neoverse-N2: the control with one
key is clean, the control with two keys is flagged on both compressions, primed passes included,
which is the key-dependent signing time counted above (WOTS+ chain lengths that verification
recomputes from the signature).

Two x86-64 jobs of the same run had finished when this was written (the two macOS jobs had not
and are not reported here; windows-arm64 is above), passes 1 / 2 / 3 / 4:

| Platform (processor) | `_sign` | `_sign_null` | `_sign_fix2` | `_sign_hw` | `_sign_hw_null` | `_sign_hw_fix2` |
|---|---|---|---|---|---|---|
| linux-x86_64 (Intel Xeon Platinum 8573C) | 1.41 / 0.48 / 1.72 / 2.04 | 1.57 / 1.19 / 1.63 / 2.20 | 2.30 / 1.17 / 0.95 / 1.60 | 1.47 / 1.04 / 1.79 / 1.15 | 1.55 / 1.68 / 1.50 / 1.96 | 1.00 / 1.52 / 2.86 / 1.72 |
| windows-x86_64 (AMD EPYC 7763) | 1.53 / 4.29 / 2.74 / 2.94 | 1.11 / 1.39 / 1.06 / 1.61 | **4.92** / 4.35 / 4.21 / **4.80** | 3.50 / 1.53 / 0.88 / 2.11 | 0.97 / 1.72 / 1.90 / 1.82 | 2.86 / **18.89** / 2.27 / 3.46 |

On the Xeon nothing is near the threshold with 5,000 samples, although the counted effect is a
property of the algorithm and so present there too: dudect does not resolve it on that runner.
On the EPYC 7763 under Windows `_fix2` is just above the threshold in two passes and near it in
the other two, the null control clean; `_sign_hw_fix2` has one value of 18.89 in a primed pass
between 2.27 and 3.46 in the others, unexplained. On that runner the null control of ML-KEM was
flagged in a primed pass as well (`mlkem_768_decaps_null` 6.07; unprimed up to 22.88).

**Machine-code checks.** `hash_hw_disasm` (section 11) audits `sha256_hw_blocks`, which is now
also the hardware compression of SLH-DSA; it passed in the six builds of the release dry runs
[51093572674](https://github.com/dcasota/libnewciphers/actions/runs/51093572674) (commit
`474405e`) and [51107119165](https://github.com/dcasota/libnewciphers/actions/runs/51107119165)
(commit `10a9483`), with the same counts in both (x86-64 ELF and Mach-O 190 instructions, COFF
213, AArch64 ELF and COFF 140, Mach-O 138, each with two conditional branches on the block count). The new ctest
`slhdsa_hw_disasm` (`tools/ct/disasm_audit.py --absent`) disassembles `libnc_slhdsa.a` and fails
if any SHA-256 instruction (SHA256RNDS2 / MSG1 / MSG2, SHA256H / H2 / SU0 / SU1) occurs in it,
if an instruction is not decoded, or if `nc_slhdsa_sha2_256_compress` is not found; so there is
no second, unaudited hardware compression. It passed in the same builds and in the four C jobs of
`ci` run [51093546830](https://github.com/dcasota/libnewciphers/actions/runs/51093546830). Run
with `libnc_hash.a` as the file, it fails as it should (checked locally, MinGW GCC 13.2).

What this section does not show: the timing of the SHA instructions themselves (section 11); a
Valgrind run of the SHA-NI path (not possible); strict and audit modes for the new targets (not
run); the SHA2 sets other than 128f under Valgrind or dudect (they run the same compression
function, with SHA-512 portable as before); that the key dependence of the signing time found
above consists only of the counted cause.

## 14. BINSEC on the machine code of the Rust ML-DSA port (2026-12-26 / 27)

**Tool.** BINSEC 0.11.3 (CEA, LGPL-2.1), its `-checkct` mode, called by `cargo-checkct`
(Ledger-Donjon, Apache-2.0 OR MIT, commit `07b8c87a650aaa132278ec3d78f5738177719233`).
The workflow is `.github/workflows/ct-binsec.yml` (described in [`CI.md`](CI.md), section "The
workflow ct-binsec"). It is not a required check. BINSEC starts at an entry point of a driver
(`src_rust/ct_binsec/checkct/nc_mldsa_ct`), a static musl binary that calls the library. It
executes the machine code symbolically, with every input marked secret as a free value in two
copies. For each conditional branch, memory address and operand of a division it asks the
solver whether the two copies can differ. Checks: `control-flow,memory-access,dividend,divisor`.
Time limit: 900 s per entry point. Memory limit: 12 GiB for the whole analysis, with one
analysis at a time.

**What a result means.** SECURE means that no branch, address or division operand depends on
the secret inputs, for every value they can take, on every path from the entry point. This
holds for the binary analysed: rustc 1.100.1, `opt-level 3`, `codegen-units 1`, target
`x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`. Another compiler, other flags or
other inlining make a different binary, and the result does not carry over to it. INSECURE
gives the first finding only, because the analysis stops there (halt mode). UNKNOWN means a
path was cut (the time limit ran out, or BINSEC met an instruction it does not decode). The
part analysed before the cut has no finding, and the rest of the path was not analysed.

**Entry points** (`expected.txt` next to the drivers holds the expected results):

| entry point | secret | public | what runs |
|---|---|---|---|
| `whole_keygen_44/65` | seed | - | `nc_mldsa::keypair_internal` |
| `whole_sign_det_44/65/87` | s1, s2, K, t0 | rho, tr, message | `sign_ctx_deterministic` (rnd = 0) |
| `whole_sign_rnd_44/65/87` | s1, s2, K, t0, rnd | rho, tr, M' | `sign_internal` |
| `keygen_t_44/65/87` | s1, s2 | rho | key generation after ExpandA (copy of `sign.rs` lines 120-166) |
| `sign_response_44/65/87` | s1, s2, t0, y, w | c | signing after SampleInBall: Decompose, z, r0, c*t0, MakeHint (copy of `sign_mu`, lines 335-405, up to the rejection branches) |
| `verify_control_44` | - | pk, signature, M' | `verify_internal` (a control: there is nothing secret) |

The whole functions cannot end SECURE. They run into declassifications that the library makes
on purpose, which BINSEC cannot model:
- RejNTTPoly on rho in ExpandA (`poly_uniform`). rho is derived from the secret seed, but it is
  the public first field of the public key.
- SampleInBall on c~ (`poly_challenge`). c~ is published in the signature, or it belongs to a
  rejected attempt and depends only on the discarded mask.

The component entry points start after those points. They take the values that follow from
them (A from a public rho, c public) as inputs, so the code after a declassification is
analysed too.

**Results before the fix of PR #40** (run [52027353998](https://github.com/dcasota/libnewciphers/actions/runs/52027353998),
commit `56cf094`; the current results follow the finding below):

| entry point | x86-64 | aarch64 |
|---|---|---|
| `keygen_t_44/65/87` | SECURE | UNKNOWN (`fmov d6, d11`, `poly_invntt_tomont`) |
| `sign_response_65/87` | SECURE | UNKNOWN (`fmov`) |
| `sign_response_44` | **INSECURE: `decompose`, `poly.rs:170`** (below) | UNKNOWN (`fmov`) |
| `whole_keygen_44/65` | INSECURE at `poly_uniform` (expected, rho) | INSECURE at `poly_uniform` (expected) |
| `whole_sign_det/rnd_65/87` | INSECURE at `poly_challenge` (expected, c~) | UNKNOWN (`tbl`, `check_sk_range`) |
| `whole_sign_det/rnd_44` | ERROR: killed at the memory limit (in earlier runs, INSECURE at `poly_challenge`) | UNKNOWN (`tbl`) |
| `verify_control_44` | UNKNOWN (`movmskps`, `verify_mu`, `sign.rs:764`) | UNKNOWN (an AArch64 instruction above) |

So on x86-64 the following are verified for all secret values. Key generation from the
secret seed up to ExpandA, and from ExpandA on for every set. Signing (deterministic and with
rnd) from the secret key through skDecode, the range check, ExpandMask, the product A*y,
Decompose and the hash to SampleInBall, for ML-DSA-65 and -87. The response for ML-DSA-65 and
-87, for the code as the driver compiles it.

In whole key generation, ML-DSA-87 is not an entry point: the solver did not finish within
900 s in run [52009991211](https://github.com/dcasota/libnewciphers/actions/runs/52009991211),
whose result was UNKNOWN. The query that decides the branch in `poly_challenge` sometimes takes
more than 12 GiB, because it goes through SHAKE256 of the secret K (and rnd) and the matrix
product. When it does, the result is "error", and `expected.txt` allows it.

**Finding: Decompose for ML-DSA-44 compiled to a secret-dependent branch (fixed in PR #40).**
`src_rust/nc_mldsa/src/poly.rs:170`, in `decompose`, branch `gamma2 == (Q - 1) / 88`:

```rust
a1 = (a1 * 11275 + (1 << 23)) >> 24;
a1 ^= ((43 - a1) >> 31) & a1;     // line 170
```

rustc 1.100.1 (LLVM) recognises the mask as "a1 = 0 if a1 > 43" and emits a compare and a
conditional jump on a1, which is derived from the secret w = A*y. In the driver
(`sign_response_44`, where gamma2 is a constant):

```
4090ed: imul $0x2c0b,%edi,%edi
4090f3: add  $0x800000,%edi
4090f9: sar  $0x18,%edi
4090fc: xor  %r10d,%r10d
4090ff: cmp  $0x2c,%edi
409102: jge  409107        <- control-flow leak reported by BINSEC
409104: mov  %edi,%r10d
```

The library's own `nc_mldsa::sign::sign_mu` (sign.rs:345, the only call of `decompose` in
signing) contains the same pattern, in the same binary (`objdump` of the artifact of the run):

```
41911b: imul $0x2c0b,%edx,%esi
419121: add  $0x800000,%esi
419127: sar  $0x18,%esi
41912a: xor  %edx,%edx
41912c: cmp  $0x2c,%esi
41912f: jge  4190d3
```

There it is the scalar fallback of a vectorised loop. The loop is selected at `41904a` by a
run-time overlap check of the w1 and w0 buffers (computed at `4189a7`-`4189b7`). For separate
allocations the check selects the SSE2 loop (`pmuludq`, `pcmpgtd`, `pandn`), which has no
branch on the data. That is why `whole_sign_*_44` got past Decompose in run
[52009991211](https://github.com/dcasota/libnewciphers/actions/runs/52009991211) and stopped
at `poly_challenge`.

The binary that runs is therefore not affected in this build. The source, however, is
constant-time only if the loop is vectorised. A build that does not vectorise it would branch
on a secret coefficient of w, once for each of the k * 256 coefficients of every attempt:
another target, `opt-level` 1 or "s", `-C target-cpu` choices, other inlining, or a future
LLVM. ML-DSA-65 and -87 (gamma2 = (q-1)/32, `a1 &= 15`) are not affected. In verification,
`use_hint` calls `decompose` on public data, which does not matter. This was a constant-time
defect of the Rust port.

**The fix (PR #40).** Every sign mask of a secret value that selects something now passes
through `poly::mask`, which is `nc_common::ct::value_barrier_u32` (`std::hint::black_box`, a
best-effort barrier): the wrap and the a0 correction in `decompose`, `poly_caddq`, the
absolute value in `poly_chknorm` and the four masks of MakeHint. The outputs are unchanged
(KATs, ACVP, Wycheproof, and an exhaustive test of `decompose` against FIPS 204 Algorithm 36).
With the fix, `sign_response_44/65/87` and `keygen_t_44/65/87` are SECURE on x86-64 at
opt-level 3, 1 and "s" (run
[52032222259](https://github.com/dcasota/libnewciphers/actions/runs/52032222259), component
entry points only, one job per opt-level).

**Cost of the barriers.** Measured on GitHub-hosted runners, commit `3734992` (before PR #40)
against `739439c` (PR #40), rustc 1.100.1 (LLVM 23.1.5) of the runner image, `--release`
with the workspace profile. One job per runner built both commits and ran them alternately
(order swapped every round); each round times key generation from 16 fixed seeds,
deterministic signing of 16 fixed 64-byte messages and verification of those signatures, 20
times each. Both commits produced byte-identical keys and signatures. The table gives the
median over the rounds of the time per operation in microseconds, before / after, and the
ratio after / before. Runs
[52077929055](https://github.com/dcasota/libnewciphers/actions/runs/52077929055) (Linux,
11 rounds) and [52078100932](https://github.com/dcasota/libnewciphers/actions/runs/52078100932)
(macOS, 31 rounds); the benchmark lived on a throwaway branch and is not in the repository.

| Set | Operation | linux-x86_64, AMD EPYC 7763 | linux-arm64, Neoverse-N2 | macos-arm64, Apple M1 (Virtual) |
|---|---|---|---|---|
| ML-DSA-44 | keygen | 93.7 / 88.9 (0.949) | 59.9 / 60.2 (1.004) | 51.7 / 50.9 (0.984) |
| ML-DSA-44 | sign | 345.9 / 359.5 (1.039) | 221.3 / 231.5 (1.046) | 173.1 / 182.1 (1.052) |
| ML-DSA-44 | verify | 95.3 / 93.9 (0.986) | 61.3 / 63.1 (1.029) | 52.1 / 52.1 (1.001) |
| ML-DSA-65 | keygen | 177.1 / 167.7 (0.947) | 109.6 / 110.0 (1.004) | 104.3 / 100.4 (0.963) |
| ML-DSA-65 | sign | 495.9 / 512.3 (1.033) | 317.1 / 330.5 (1.042) | 245.0 / 251.1 (1.025) |
| ML-DSA-65 | verify | 158.4 / 153.5 (0.969) | 101.4 / 102.9 (1.015) | 86.3 / 84.9 (0.984) |
| ML-DSA-87 | keygen | 267.1 / 251.2 (0.940) | 171.0 / 170.8 (0.999) | 145.0 / 141.9 (0.979) |
| ML-DSA-87 | sign | 679.2 / 693.6 (1.021) | 432.5 / 448.0 (1.036) | 334.7 / 352.2 (1.052) |
| ML-DSA-87 | verify | 267.1 / 256.7 (0.961) | 170.1 / 172.0 (1.011) | 145.3 / 144.6 (0.996) |

Signing, where `decompose`, `poly_chknorm` and MakeHint run on every attempt, is 2 to 5 %
slower; on macOS arm64 ML-DSA-44 and -87 signing are 5.2 % slower. The Linux runs are steady
(the rounds of one commit differ by about 1 %, the shift in signing is the same in every
round). The macOS runner is not: a first run there with 11 rounds (same run as Linux,
52077929055) spread from 88 to 148 us within one commit and gave ratios from 0.89 to 1.08,
which is why it was repeated with 31 rounds. Key generation and verification change by less
than the noise of the runner; key generation on x86-64 became 5 to 6 % faster, which the
barriers do not explain (not investigated; probably a change of code generation around them).

**Results after the fix** (run [52035298766](https://github.com/dcasota/libnewciphers/actions/runs/52035298766), commit `126bd75`, rebased on PR #40):

| entry point | x86-64 | aarch64 |
|---|---|---|
| `keygen_t_44/65/87` | **SECURE** | UNKNOWN (`fmov d6, d11`, `poly_invntt_tomont`) |
| `sign_response_44/65/87` | **SECURE** (`sign_response_44` was INSECURE before the fix) | UNKNOWN (`fmov`) |
| `verify_control_44` | **SECURE** (the control: nothing secret) | UNKNOWN (`fmov`) |
| `whole_keygen_44/65` | INSECURE at `poly_uniform` (expected, rho) | INSECURE at `poly_uniform` (expected) |
| `whole_sign_det_44/65/87`, `whole_sign_rnd_65/87` | INSECURE at `poly_challenge` (expected, c~) | UNKNOWN (`tbl` in `check_sk_range`, or `fmov`) |
| `whole_sign_rnd_44` | ERROR: killed at the 12 GiB memory limit (allowed) | UNKNOWN (`tbl`) |

So on x86-64 the following are verified for all secret values, on the binary of this build.
Key generation from the secret seed up to ExpandA, and from ExpandA on, for every set.
Signing, deterministic and with rnd, from the secret key up to SampleInBall: skDecode, the
range check, ExpandMask, A*y, Decompose and the hash. This holds for every set, except that
`whole_sign_rnd_44` (memory limit) is covered by `whole_sign_det_44`, the same code with rnd = 0. The signing
response after SampleInBall up to the rejection decisions, for every set. Both jobs are green,
with 0 unexpected results.

**The job detects a planted leak.** A throwaway commit (`7b8c30d`, not part of the history)
added a lookup in a 16-byte table at an index taken from the secret K in `keygen_t`. Run
[52033824959](https://github.com/dcasota/libnewciphers/actions/runs/52033824959) failed on it:
on AArch64 `keygen_t_44/65/87` ended INSECURE, "memory access leak" at `0x408a38`, which
addr2line places at the planted line (`components.rs:57`), in place of the expected
"unknown". The commit was removed before the final run.

**Finding in the driver, fixed in the driver.** The driver's own generator of secret
coefficients in [-4, 4] (`secrets.rs`) was compiled to a branch as well. It now uses
`black_box` masks. This was not library code.

**Instructions BINSEC does not decode** (the path is cut, and the result is "unknown"):
`fmov d<n>, d<m>` (`1e604166`, AArch64, rustc uses an FP register as a spare register),
`tbl v<n>.16b` (`4e020135`, AArch64 NEON permutation, in `check_sk_range`). Before the
rebase onto PR #40, x86-64 also cut the verification control at `movmskps` in `verify_mu`; in the rebased build that instruction is no longer on the path, and the control is SECURE.
On AArch64 this cuts every entry point except whole key generation, so
AArch64 gives no SECURE result yet. It does give no finding before the cut, and the expected
finding in key generation.

**Not covered.** The C library (sections 1 to 13). The other Rust crates (section 15). ML-DSA
sign beyond the first rejection decision (the rejection branches are declassifications of
the library, as in the C code). The pre-hash variants. Cortex-M and other targets. Power,
electromagnetic and fault attacks. Timing differences of instructions whose operands are
constant-time in this model (multiplication is not checked).

## 15. BINSEC on the other Rust crates (2026-12-27)

**Scope.** The same tool, pin, checks and limits as section 14, extended from ML-DSA to the
Rust crates that handle secrets. Each crate group has its own driver in the unpublished
workspace `src_rust/ct_binsec/checkct/`: `nc_mlkem_ct`, `nc_slhdsa_ct`, `nc_hqc_ct`,
`nc_sym_ct` (AEAD, Ascon, KDF, Rijndael-256) and `nc_kex_ct` (X25519, X-Wing, HPKE). The
workflow runs one job per driver and platform, 12 jobs. A `tools` job per platform builds
BINSEC once and caches it. Each job still runs one analysis at a time under the 12 GiB
limit. The expectations are in `src_rust/ct_binsec/expected.txt`, one section per driver.
The checker (`binsec_results.py --driver`) fails a job on any result that is not listed.
No library file was changed. Private functions of a crate are reached by compiling the
crate's own source files into the driver (`#[path]`, or `include!` of a copy made by the
build script, `common/include_private.rs`), the way the ML-DSA driver does it.

**Inputs.** Secret: seeds and coins (keygen), the encapsulation message, secret keys, the
implicit-rejection value z, plaintexts, AEAD and KDF keys, X25519 scalars. Public, and
mostly concrete so that public branches do not multiply paths: rho and the matrix seed,
public keys (the build scripts write the key of a fixed seed), ciphertexts, nonces,
associated data, messages to sign. BINSEC has no declassification. A whole function
therefore stops at its first deliberately public branch, and component probes start after
that branch, with its result as their input.

**Results (run [52088395165](https://github.com/dcasota/libnewciphers/actions/runs/52088395165), on the tree of commit `dbec492`, before the last expectation update; x86-64 / AArch64).**

| Crate | Entry points | x86-64 | AArch64 |
|---|---|---|---|
| nc_mlkem | whole keygen 512/768/1024 | expected finding (rho) | same |
| | keygen after the matrix (keygen_pke) 512/768/1024 | SECURE | unknown (`tbl`) |
| | whole encaps (m secret, fixed pk) 512/768/1024 | SECURE | unknown (`tbl`) |
| | whole decaps (dk, z secret; ct public, any value, so both the accept and the implicit-rejection path) 512/768/1024 | SECURE | unknown (`tbl`) |
| nc_slhdsa | whole keygen SHA2/SHAKE-128f | SECURE | SECURE |
| | WOTS+ sign of a public message, FORS sign + pk_from_sig | SECURE | SECURE |
| | WOTS+ sign of a root, hypertree sign (layer 0 and 1) | expected finding (chain length) | same |
| | whole sign SHA2/SHAKE-128f | expected finding (FORS indices) | same |
| nc_hqc | keygen after the sampler (short n = 2053), fixed-weight sampler (full), code encode, Reed-Muller decode, Reed-Solomon decode, code decode | SECURE | SECURE, or unknown (`tbl`, `ldaxr`) for encode / RS decode / code decode |
| | whole keygen, whole decaps (HQC-1) | memory limit | memory limit |
| nc_aead | ChaCha20-Poly1305 seal, AES-256-GCM seal | SECURE | SECURE |
| | ChaCha20-Poly1305 open, AES-256-GCM open | expected finding (tag verdict) or time limit | same |
| nc_ascon | Ascon-AEAD128 encrypt | SECURE | SECURE |
| | Ascon-AEAD128 decrypt | expected finding (tag verdict) | same, or time limit |
| nc_kdf | HMAC-SHA-256, HMAC-SHA3-256, HKDF-SHA-256, HKDF-SHA-512 | SECURE | SECURE |
| nc_rijndael256 | encrypt, decrypt | SECURE | SECURE |
| nc_x25519 | scalarmult, public_from_private, scalarmult on a field element | SECURE | SECURE |
| nc_hybrid | X-Wing encaps (fixed pk) | SECURE | unknown (`tbl`) |
| | X-Wing decaps | expected finding (rho, in the ML-KEM-768 re-encryption) | same |
| nc_hpke | key schedule (base mode, X-Wing, HKDF-SHA-256) + seal, ChaCha20-Poly1305 and AES-256-GCM | SECURE | SECURE |

No result is a leak of a secret. The ML-DSA rows of section 14 are unchanged, except that
`whole_keygen_65` on x86-64 may also end at the time limit (it needed 843 s of the 900 s in
earlier runs).

**Expected findings (deliberately public values).**

- ML-KEM key generation and X-Wing decapsulation: the rejection sampling of the matrix A,
  `poly_rej_uniform` (`nc_mlkem/src/poly.rs:278`, "public: rejection sampling of the public
  matrix A"). rho is the first half of G(d || k). It is part of the public key. BINSEC sees
  it as derived from the secret seed. The decapsulation of X-Wing expands the ML-KEM key from
  its seed, which is why it meets the same branch. `keygen_pke` covers the rest of key
  generation, with a fixed public rho.
- SLH-DSA signing: the FORS indices, `fors_pk_from_sig` (`nc_slhdsa/src/slh.rs:288`,
  "public: the FORS indices come from the message digest"). They are digits of the message
  digest, which the signature reveals.
- **The WOTS+ chain length of section 13.** It shows up as the loop bound of `chain`
  (`nc_slhdsa/src/slh.rs:47`, `for j in start..start + steps`; the branch is the compiled
  `Range::next`). The number of steps is a base-16 digit of the message WOTS+ signs, or of
  its checksum. In the hypertree, that message is the root of the tree below. BINSEC sees
  that root as derived from sk_seed, so `slhdsa_wots_sign_root_*` (the root secret) ends
  INSECURE at once (0.4 s). `slhdsa_ht_sign_sha2_128f` ends INSECURE at the first chain of
  layer 1, after it has signed the public message on layer 0 (163 s to 213 s). The value is
  public: the root is in the signature path, and verification recomputes every chain length
  from the signature and the public key (FIPS 205 Algorithm 8, `wots_pk_from_sig`). This is
  the same key-dependent but public signing time that section 13 measured. With a public,
  concrete message, WOTS+ signing (`slhdsa_wots_sign_*`) is SECURE: the chain values,
  derived from sk_seed, never decide a branch or an address. A symbolic public message
  could not be used: its 35 digits gave 16^35 paths.
- HQC key generation and decapsulation: the exit test of the rejection sampler,
  `vect_generate_random_supports1` (`nc_hqc/src/vector.rs:128`, "public: 1 except with
  probability < 2^-256"). In practice these entry points end at the memory limit before
  that point, and the component probes are the result.
- ChaCha20-Poly1305 open, AES-256-GCM open and Ascon-AEAD128 decrypt: the tag verdict
  (`nc_ascon/src/lib.rs:389`, "public: only the final verdict (accept/reject) is
  declassified"; in nc_aead `chacha.rs:335` and `gcm.rs:247`). The caller learns the verdict
  from the return value. On x86-64, Ascon reaches it within seconds. On AArch64 the solver needed
  515 s in one run and did not finish within 900 s in another. For ChaCha20-Poly1305 and GCM,
  the solver query on that branch does not finish within 900 s. In those cases the result is
  "unknown". The seal
  probes cover the same keystream and MAC code, SECURE.

**Tool limits.**

- AArch64: `tbl` (NEON permutation, binsec#74) is not decoded. rustc uses it for byte
  shuffles in ML-KEM (`poly_getnoise`, `poly_invntt_tomont`), for `u32::from_le_bytes` in
  the X-Wing SHA-3 path, and in the HQC Reed-Muller encoder. Also not decoded is `ldaxr`
  (load-acquire exclusive), in compiler-rt's `__aarch64_cas4_acq`. That is the
  compare-and-swap of the `OnceLock` holding the HQC Reed-Solomon tables
  (`nc_hqc/src/reed_solomon.rs:71`), which are public. In both cases the path is cut and
  the result is "unknown". On these entry points x86-64 gives the result.
- Memory: whole HQC keygen and decaps grow beyond 12 GiB (killed, "error"). Time: HQC
  encapsulation, keygen after the sampler and decapsulation after the sampler did not finish
  within 900 s at the full length n = 17669: one path, 8 to 9 million instructions. They were
  replaced by the component probes above. The polynomial product is checked at n = 2053
  (same code, branches depend only on the public length). The re-encryption and comparison
  in HQC decapsulation are not checked at the full length.
- Not probed on purpose: the all-zero check of `nc_x25519::shared_secret` and of the
  DHKEM. The verdict does not depend on the scalar for honest points, and the solver cannot
  decide that within the limit. `x25519_scalarmult` covers the ladder.

**Peak memory and time.** Peak BINSEC RSS per job: HQC 10.5 to 11.7 GiB (whole functions
killed at 12 GiB), SLH-DSA 8.8 GiB, AEAD/KDF 3.3 to 3.8 GiB, ML-DSA 1.7 to 2.7 GiB, ML-KEM
2.6 GiB. Wall time of a whole run, with the jobs in parallel and BINSEC from the cache: 40
minutes. The longest job is nc_sym_ct on AArch64, at 39 minutes, most of it the two AEAD
open probes at the time limit. On a cache miss the tools job adds about 12 minutes. The first
run, with whole HQC encapsulation at the full length, took 66 minutes.

**The job detects a planted leak, on x86-64.** A throwaway commit (`5dcec38`, not part of the
history) added a lookup in a 16-byte table to `mlkem_whole_encaps_768`, at an index taken
from the shared secret that the library returns. It also restricted the matrix to
nc_mlkem_ct on linux-x86_64. Run
[52093026682](https://github.com/dcasota/libnewciphers/actions/runs/52093026682) failed on it.
`mlkem_whole_encaps_768` ended INSECURE, "memory access leak" at `0x40c0ec` after 3.2 s,
which addr2line places at the planted line (`whole.rs:71`), in place of the expected
SECURE. The commit was removed before the final run.

**Coverage of the Rust crates.**

| Crate | Status |
|---|---|
| nc_mldsa | covered (section 14) |
| nc_mlkem | covered |
| nc_slhdsa | covered (128f sets: SHA2 and SHAKE; the other sets run the same code with other lengths) |
| nc_hqc | covered by components (HQC-1); whole functions exceed the memory limit |
| nc_aead | covered: ChaCha20-Poly1305 and AES-256-GCM; deferred: key wrap |
| nc_ascon | covered: Ascon-AEAD128 |
| nc_kdf | covered: HMAC and HKDF |
| nc_rijndael256 | covered |
| nc_x25519 | covered (ladder); the all-zero check is not probed (above) |
| nc_hybrid | covered: X-Wing |
| nc_hpke | covered: key schedule and seal (base mode) |
| nc_common, nc_hash | covered indirectly (wiping, barriers, SHA-2, SHA-3 inside the probes above) |
| nc_ecdh | deferred: P-256 / P-384, a separate driver (follow-up) |
| nc_wgcm, nc_accordion | deferred: follow-up driver for nc_sym_ct |
| nc_keys | deferred: key encoding and parsing (follow-up) |
| nc_faest, nc_mayo, nc_uov, nc_qruov, nc_snova, nc_sdith, nc_mqom, nc_sqisign | deferred: large keys and signing loops; each needs component drivers, expected to exceed the limits as whole functions (follow-up) |

**Not covered.** As in section 14: other compilers, flags and targets, Cortex-M, power,
electromagnetic and fault attacks, timing of operations BINSEC treats as constant time.

## 16. FrodoKEM (2026-12-30)

`nc_frodokem` (PQCrypto-LWEKE v1.1, `src/frodokem/README.md`), measured in the CI of PR #46,
ct-evidence run 52788727233 on commit `c90209e` (the branch before its rebase onto `dbf56f9`; the FrodoKEM code is unchanged by the rebase). One marking site: `seed_A` after key generation
(`docs/CT_DECLASSIFICATIONS.md`, section "FrodoKEM").

**Valgrind, normal mode** (`ct_check`, targets `frodokem_<n>_<aes|shake>`: key generation,
encapsulation, decapsulation of a valid ciphertext and of a modified one; the public key, its
copy in the secret key and `H(pk)` marked public by the harness):

| Configuration | 640-AES | 640-SHAKE | 976-AES | 976-SHAKE | 1344-AES | 1344-SHAKE |
|---|---|---|---|---|---|---|
| linux-x86_64, GCC 13.3, -O2 | 0 | 0 | 0 | 0 | 0 | 0 |
| linux-x86_64, zig (clang 22.1.8), -O2 | 0 | 0 | 0 | 0 | 0 | 0 |
| linux-arm64, GCC 13.3, -O2 | 0 | 0 | 0 | 0 | 0 | 0 |
| linux-arm64, zig (clang 22.1.8), -O2 | 0 | 0 | 0 | 0 | 0 | 0 |

(contexts reported by memcheck; all four jobs: "0 not acceptable" of 115 targets.)

**dudect** (`frodokem_640_shake_decaps`: one fixed ciphertext, valid for key 0 of the pool and
implicitly rejected under the other keys, so the classes differ in the secret key and in the
outcome of the comparison; level `normal`, 1,000 measurements, three passes, priming on):

| Platform | max\|t\| of the three passes |
|---|---|
| linux-x86_64 | 0.78, 0.86, 1.90 |
| linux-arm64 | 1.69, 1.67, 1.89 |
| macos-x86_64 | 2.41, 1.03, 2.84 |
| macos-arm64 | 1.03, 1.37, 1.06 |
| windows-x86_64 | 1.43, 0.80, 1.46 |
| windows-arm64 | 1.75, 1.60, 0.73 |

All below the 4.5 of "suspicious". At 1,000 measurements this detects only large differences.

**Not done.** Strict mode, `ct_audit` (targets `frodokem_640_aes`, `frodokem_640_shake` exist in
`tests/ct/ct_audit.c`, not run), an independent review of the marking, dudect for other sets,
for key generation or encapsulation, or with more measurements, BINSEC (no driver), dedicated
hardware. The Rust and Python ports are not covered by these runs.

## 17. Classic McEliece (2026-12-30)

New code: `nc_mceliece`, the vec implementation of libmceliece-20260622 for ten parameter sets
(`src/mceliece/README.md`). Measured in the workflow `ct-evidence` of pull request #49, run
52820577505 (commit `fa1dd3b`, the branch after its rebase onto `390bef4`, which contains
FrodoKEM and LMS). An earlier run, 52794303912 on `efe17f2` before the rebase, gave the same
Valgrind result; its dudect figures are not used, see below.

**Valgrind.** The `ct_check` targets `mceliece348864`, `mceliece348864f`, `mceliece460896`,
`mceliece460896f`, `mceliece6688128`, `mceliece6688128f`, `mceliece6960119`, `mceliece6960119f`,
`mceliece8192128`, `mceliece8192128f`: key generation, encapsulation, decapsulation of the
valid ciphertext and of a modified one (implicit rejection). Secret: all RNG output and the
whole secret key; public: pk, ct and the return values. Normal mode, so upstream's 58
declassifications (`docs/CT_DECLASSIFICATIONS.md`, "Classic McEliece") apply.

| Entry | Runner | Compiler | Result for the ten targets |
|---|---|---|---|
| linux-x86_64, gcc, O2 | ubuntu24 20261129.29.1, AMD EPYC 9V74 | GCC 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.1) | 0 errors from 0 contexts each |
| linux-x86_64, zig, O2 | ubuntu24 20261129.29.1, AMD EPYC 9V74 | zig cc (clang 22.1.8) | 0 errors from 0 contexts each |
| linux-arm64, gcc, O2 | ubuntu24-arm64 20261213.212.1, Neoverse-N2 | GCC 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.2) | 0 errors from 0 contexts each |
| linux-arm64, zig, O2 | ubuntu24-arm64 20261213.212.1, Neoverse-N2 | zig cc (clang 22.1.8) | 0 errors from 0 contexts each |

Valgrind 3.28.1 (the pinned build). Over all 125 targets, the step Results of each entry
reported 0 not acceptable.

**dudect.** Target `mceliece348864_decaps`: decapsulation of one ciphertext, encapsulated to
key 0, with key 0 (class 0, the valid path) or one of 16 other keys (class 1, the implicit-
rejection path); 2,000 measurements per run, three runs per platform (the default of the
workflow), max|t| per run. The setup of the target draws its 17 keys from the system RNG
(`nc_randombytes_set_hook(NULL)`); before commit `4c0f2b4` it did not reset the RNG hook, so
in a run of all targets the replay hook left by `hqc_1_keygen` could have made the keys equal,
which is why the figures of run 52794303912 are not used.

| Platform | Time per call or median ticks, run 1 | max\|t\| of the three runs |
|---|---|---|
| linux-x86_64 | 444,568 ticks | 2.53, 0.89, 1.59 |
| linux-arm64 | 106,152 ns | 1.02, 1.07, 1.37 |
| windows-x86_64 | 312,026 ticks | 2.16, 2.31, 1.50 |
| windows-arm64 | 106,700 ns | 1.38, 3.01, **4.75** |
| macos-x86_64 | 510,409 ticks | 1.99, 2.74, 2.46 |
| macos-arm64 | 132,458 ns | 1.91, 1.01, 1.61 |

17 of the 18 runs are below 4.5 (no evidence of a leak at this sample size). The third run on
windows-arm64 reached 4.75, above 4.5 and below the failure threshold 10 of the workflow. That
run's median was 112,500 ns against 106,700 and 106,800 ns in the first two, so the machine was
slower during it, and the same job had runs above 4.5 for 23 other targets of the library; it was not repeated.
It is recorded here as unresolved, not as a pass: a run with more measurements on windows-arm64
is a follow-up.

**Not done.** BINSEC; Valgrind in strict mode (all markings ignored) and `ct_audit` (the
targets exist in `tests/ct/ct_audit.c`); dudect of key generation, of encapsulation and of the
sets other than 348864; the AVX2 implementation of libmceliece, which is not imported.

## Residual leakage (known, documented)

| Item | Status |
|---|---|
| SQIsign big-integer / quaternion / id2iso layers | not constant-time (14,221 contexts with GCC 12.5 in this session; first frame in `mp.c` 11,024, `modqx.c` 1,824, `primality_test.h` 389, the rest in `memmove` and 128-bit division helpers called from those files and in `ideal.c`, `qlapoty.c`, `dim2.c`, `lattice.c` and a few others); upstream states this; field and curve arithmetic is clean. Treat signing as not side-channel hardened. |
| SQIsign secret-key validation in signing (`secret_key_from_bytes_checked`, new) | runs the same variable-time big-integer code on the secret ideal and branches between its individual checks (8 contexts in `encode_secret.c` / `ec.c:181`); every check is true for an honestly generated key. Part of the count above. Not fixed. |
| SQIsign `ideal.c:825/835` rejection flags | **accepted with argument** (was: reviewer UNSURE). Both flags are functions of a freshly drawn candidate that is discarded on rejection, so only the acceptance *rate* can leak. At `:825` the rate depends on the secret basis only through the slight non-uniformity of [−m, m] modulo 2; at `:835` only through the logarithm of the size of the norm (about 1 % relative variation). The audit statistic shows no key dependence (z between −0.36 and 1.10). This is an argument, not a proof; there is no published analysis. |
| QR-UOV secret-key re-expansion rejection count | **removed.** Secret seeds are expanded by a constant-time sampler; Valgrind 0 and, with the remaining marking removed, findings only in the message hash (section 1). |
| FrodoKEM (`nc_frodokem`) | Valgrind normal mode on all six sets with two compilers on two architectures, dudect on one target; no strict mode, no audit run, no independent review, no BINSEC (section 16) |
| HQC draw count of the secret-key re-expansion (`vector.c:120`) | **removed.** Fixed number of draws; the only marking is the completion flag at `vector.c:173/177`, which is 1 except with probability below 2^-256 per call (argument in the code and in `src/hqc/README.md`; observed: always 1). |
| QR-UOV rank bit `qruov_common.c:131`, q = 127 and q = 31 parameter sets | too rare to test statistically (1 to 4 events in 120–360 signatures); covered by argument and review only |
| Eight marking values added after the independent review | written argument and mechanical checks only (section 4) |
| The marking of the ML-DSA secret-key range check (`nc_mldsa.c:98`, 2026-12-20) | written argument and Valgrind in normal and strict mode with GCC 12.5 only; no `ct_audit`, no dudect, no independent review (section 7) |
| The 16 marking sites of the libraries added after the audit | written argument and Valgrind in normal mode only; no strict mode, no `ct_audit`, no independent review (section 6) |
| The libraries added after the audit: dudect | level `normal` only, on zig-built binaries of commit `cc7e61f`, with busy background services on the Windows machine (section 5a); since 2026-12-20 also at the level `normal` on shared runners of all six platforms (section 5e) |
| `hpke_mlkem_768_open`, `hybrid_xwing_decaps`, `hybrid_xwing_decaps_valid`, `hybrid_x25519mlkem768_decaps_valid`, `hpke_mlkem1024_p384_open` in dudect | flagged (max\|t\| 19 to 132 at 50,000 measurements); their secret-only variants show nothing (max\|t\| at most 3.1) and the ρ-only control `mlkem_768_decaps_public` is flagged (415 / 426): effect of public data. Seed expansion cannot be isolated (section 5a) |
| The libraries added after the audit: Valgrind with other compilers than GCC 12.5, clang 22.1 and zig 0.17.1 | not measured |
| The 55 targets of the sixteen schemes on the tree with the new libraries | not run again with GCC 12.5 or clang 22.1; the numbers of sections 1–3 describe the tree before the libraries were added. All 77 targets were run with zig 0.17.1 in normal mode on commit `cc7e61f` (section 5a) |
| Multiplier timing in portable GHASH, Poly1305, X25519, ECDH | assumed constant-time; true for the x86-64 and ARMv8-A processors whose vendors say so, not for some small or old cores; `-DNC_AEAD_GHASH_BITWISE=ON` removes the assumption for GHASH only |
| GCC 13.3 on arm64: `aead_aes_gcm`, `hqc_1`, `hqc_3`, `hqc_5`, `sdith_cat1_fast`, `sdith_cat1_short` under Valgrind | **resolved on 2026-12-22** (run 50995693591: 0 contexts on all six, section 1a). What it was: 2, 50, 50, 50, 5 and 5 contexts (of the 5, one was a `memcpy` onto itself and not a timing finding): loops that GCC runs on a secret-derived variable and ends by comparing two secret-derived values (and, in SDitH, three stores addressed through it). Outcome and addresses do not depend on the secret; memcheck cannot see that. Changed in `src/aead/nc_aead.c`, `src/hqc/upstream/ref/gf.c`, `src/sdith/ct/ct_rijndael.c` and `src/sdith/upstream/src/vole_expansion.c`. zig on arm64 and both compilers on x86_64 are clean (section 1a) |
| arm64: strict mode, marking audit, compilers other than zig 0.17.1 and GCC 13.3 | not run |
| arm64: any measurement on a dedicated machine | not done. Valgrind and dudect ran on shared GitHub-hosted runners only (sections 1a, 5e) |
| Instructions Valgrind 3.28.1 cannot execute on arm64 | RAX1, XAR, BCAX (SHA-3 extension) and reads and writes of the DIT bit raise SIGILL; `HWCAP_SHA3` and `HWCAP_DIT` are hidden from the program. Code that uses them cannot get memcheck evidence (section 1a) |
| dudect: class-dependent pool reads in the harness | **open, with a workaround.** `prep()` reads pool entry 0 for class 0 and one of 16 others for class 1. Null controls (identical input in both classes) are flagged on some machines: up to 71 on a Neoverse-N2 at 500,000 samples. Priming (`prime=1`, the default since 2026-12-22) removes the effect for the ML-KEM targets on most machines measured; not for UOV on the Neoverse-N2 and the Cobalt 100, and not reliably on the EPYC 9V74, where null controls are flagged with priming as well. No number of sections 5a to 5d was measured with a null control; section 5f repeats them with both loops and with null controls on the machine they came from |
| `uov_ip_sign` in dudect on the Neoverse-N2 runners | **not resolved.** Flagged with and without priming; its null control is flagged as well. Mixed target (fresh key pair per sample), no secret-only variant. Not flagged with priming on the other four machines, nor on a Neoverse-V3 and a Cobalt 200 at a tenth of the samples (section 5e) |
| `qruov_q7_sign`, `qruov_sign` in dudect on the arm64 server processors | **not resolved.** Flagged in a minority of the runs at 400 samples on the Neoverse-N2, Cobalt 100, Neoverse-V3 and Cobalt 200 runners (4.56 to 10.1, with and without priming) and on no other machine; mixed targets of a scheme with a possible public-data effect; no isolating variant (section 5e) |
| Symmetric targets of `nc_aead` and `nc_kdf` (and `ascon_aead128_ex_dec`) in dudect on the Windows x86_64 runner | **not resolved; on the EPYC 7763 not explained by the harness.** Third run there (51025598745): the two-fixed-values controls are flagged (ChaCha20-Poly1305 6.90 to 227) with all null controls at most 2.33, so the difference comes with the content of key and plaintext, not with repetition; it is not stable between passes on identical input and not in the medians (section 5e, "Two fixed values per class"). In run 50958713973, the first with null controls on that processor, `aead_chacha20_poly1305_encrypt` (7.38 to 30.9 in four passes of 100,000 samples, two of them primed), `aead_aes_gcm_encrypt` (5.02 to 6.24) and `aead_aes_kw_wrap` are flagged while their null controls are at 0.56 to 1.88 (section 5e, "The runs after the FAEST update"). Open and unexplained; it needs a dedicated Zen 3 machine and a control with two different fixed values. On the EPYC 9V74, under Linux and Windows, targets of the family and the null control `aead_aes_gcm_decrypt_null` are flagged, some of them also with priming (run 50965550252). Earlier: flagged in some of the runs on the label `windows-2022` and not in others (table in section 5e). On the EPYC 9V45 machine of run 50648117602 the null control `aead_aes_gcm_decrypt_null` is flagged as strongly as the decryption targets and priming removes both: the harness artefact of the row above. On the EPYC 7763 machines of the other runs the flags also hit encryption targets and stayed with priming, and no null control has run on that processor |
| Parameter sets not run under Valgrind | FAEST 192s / 256s / EM-192s / EM-256s (the level-3 and level-5 "f" sets were added on 2026-12-20, section 8), SDitH cat 3/5, SQIsign lvl3/5, most SLH-DSA sets, and the variants of UOV / SNOVA / MQOM / QR-UOV / MAYO not listed in section 1: same source, other parameters |
| Valgrind does not model variable-latency instructions | division/modulo on secrets reviewed per scheme |
| ML-DSA native build, AArch64 Neon code | Valgrind 3.28.1 in normal mode on one Neoverse-N2 with zig 0.17.1 and GCC 13.3: 0 contexts on the six `_native` targets (section 1a). dudect: ML-DSA-65 signing on three arm64 runners, 2,000 and 10,000 samples, nothing flagged (section 5e). No strict mode, no audit, no dedicated machine, no dudect target for ML-DSA-44/87, key generation or verification |
| ML-DSA native build, `rej_uniform_eta2` / `_eta4` assembly | not checked by Valgrind in normal mode (input marked public by upstream); upstream's proof claim; strict mode shows the expected reject-pattern-dependent branches and loads (section 10) |
| Power / EM side channels | out of scope |
