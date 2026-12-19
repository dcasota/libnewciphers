# Register of "this value is public" markings

Every `NC_CT_DECLASSIFY` (and every upstream hook routed through it, see `include/nc_ct.h`) is listed
and independently reviewed in:

- `docs/ct_review/group_A.md` – FAEST, MQOM, SDitH, SNOVA, MAYO
- `docs/ct_review/group_B.md` – SQIsign, HQC, QR-UOV, UOV, Ascon, wGCM, Accordion, Rijndael-256
- ML-KEM / ML-DSA / SLH-DSA – listed with justification in `src/mlkem/README.md`,
  `src/mldsa/README.md`, `src/slhdsa/README.md` (upstream CT hooks, FIPS 203/204/205 references)

Mechanical checks of the markings (public-output containment, key independence) and the overall
evidence are described in `docs/CT_EVIDENCE.md`.

## Totals (counted in the source tree on 2026-12-18, after the production-readiness audit)

Counted with a search for the marking macros (`NC_CT_DECLASSIFY`, `faest_declassify`,
`CT_TESTING_MAKE_PUBLIC`, `MLK_/MLD_/SLH_CT_TESTING_DECLASSIFY`) over `src/`, macro definitions
excluded. "Active" = compiled into the default build with `NC_CT_TESTING`.

| Group | Scheme | Active sites | Where |
|---|---|---|---|
| A | FAEST | 73 | 12 parameter files × 6 (`:42`, `:46`, `:51`, `:65`, `:84`, `:98`) + `faest_impl.c:469` |
| A | MQOM | 6 | `crypto_sign.c:70/73`, `keygen.c:178`, `sign.c:189`, `sign_memopt.c:360`, `sign_pre.c:326` |
| A | SDitH | 5 | `rsd.c:69`, `sdith_signature.c:355/382/428/492` |
| A | SNOVA | 5 | `nc_snova_api.c:29/55/56/64`, `upstream/snova_opt.c:1276` |
| A | MAYO | 4 | `arithmetic.c:83`, `mayo.c:380/477/677` |
| B | SQIsign | 30 | `basis.c` 7, `biextension.c` 1, `ec.c` 5, `normalize.c` 1, `gluing.c` 3, `splitting.c` 2, `ideal.c` 4, `keygen.c:47/78`, `sign.c:41/47`, `sqisign.c:67/84/85` |
| B | HQC | 2 | `upstream/ref/vector.c:173/177` |
| B | QR-UOV | 4 | `linsys.c:181`, `qrop.c:187`, `qruov_common.c:131`, `ref/fastop.h:29` |
| B | UOV | 2 | `pqov/src/ov.c:158/170` |
| B | Ascon | 2 | `nc_ascon.c:57`, `nc_ascon.c:247` |
| B | wGCM | 1 | `nc_wgcm.c:255` |
| B | Accordion, Rijndael-256 | 0 | no markings |
| – | ML-KEM | 6 | `indcpa.c:495/573`, `kem.c:98/100/184/253` |
| – | ML-DSA | 18 | `poly.c:1003`, `poly_kl.c:242/250/259/266`, `sign.c` 13 |
| – | SLH-DSA | 7 | `nc_slhdsa_api.c:107`, `upstream/slh_dsa.c:323/531/566/630/675/727` |

**Group A + B: 134 active sites** (A 93, B 41). **With the three FIPS schemes: 165.**
Counted per distinct value rather than per line, FAEST's 72 per-file sites are 6 values (the same
six lines in each of the 12 generated parameter files), which gives 68 distinct markings in
groups A + B.

Not active in the default build: QR-UOV `linsys.c:118` (the rank; only with
`-DNC_QRUOV_SPEC_COMPAT=ON`, where it replaces `qruov_common.c:131`), UOV `ov.c:247`,
`ov_keypair.c:49/134/193`, `sign.c:51/52` (pqov `_VALGRIND_` blocks), the SQIsign test DRBG
`randombytes_ctrdrbg.c:153`, and MQOM's `crypto_declassify` calls (`SUPERCOP` only; the 13 sites are listed in `group_A.md`).

### What changed against the reviewed state

The reviews were written for 103 sites (group A 69, group B "34"). Counting the group-B table gives
35, so the reviewed state had 104 active sites; the number 103 in older documents was a counting
error, not a missing review. The production-readiness audit then added six sites and removed none,
and the constant-time re-measurement that followed it added two more values in FAEST (24 lines):

| New site | Value | Covered by |
|---|---|---|
| `src/faest/upstream/faest_<ps>.c:84` (12 files) | `malformed`: the OWF key violates the key-generation rule (result 1 of `validate_keypair`) | `group_A.md` addendum 2 |
| `src/faest/upstream/faest_<ps>.c:98` (12 files) | `differ`: 1-bit result of the constant-time comparison of the recomputed public key with `pk` (result 2 of `validate_keypair`) | `group_A.md` addendum 2 |
| `src/ascon/nc_ascon.c:247` | 1-bit tag verdict of `nc_ascon_aead128_decrypt_ex` | `group_B.md` addendum 2, #48 |
| `src/hqc/upstream/ref/vector.c:177` | exit flag of the sampler's completion loop | `group_B.md` addendum 2, #47 |
| `src/sqisign/.../signature/ref/lvlx/keygen.c:47` | `found` after the bounded keygen loop | `group_B.md` addendum 2, #43 |
| `src/sqisign/upstream/src/sqisign.c:67` | result of the secret-key validation in signing | `group_B.md` addendum 2, #44 |
| `src/sqisign/upstream/src/sqisign.c:84` | the encoded signature | `group_B.md` addendum 2, #45 |
| `src/sqisign/upstream/src/sqisign.c:85` | public-key part of the secret key | `group_B.md` addendum 2, #46 |

These eight values carry a written argument and were checked mechanically (`docs/CT_EVIDENCE.md`,
sections 1–3), but they were **not** seen by the independent reviewers of the first round.

Sites whose meaning changed without a new line (details in the addenda of the review files):
- HQC `vector.c:173` (was `:120`): now the flag "sampling complete after the fixed number of draws",
  constant for every real key, instead of the loop-exit flag of a seed-dependent number of draws.
- QR-UOV `fastop.h:29` (was `:22`): the branching sampler behind it now only sees public data; secret
  seeds are expanded by the constant-time sampler, which has no marking.
- wGCM `nc_wgcm.c:255` (was `:260`): same verdict bit; the tag is now checked before any plaintext
  is produced.
- MAYO `mayo.c:477`: the salt marking uses the exact length `param_salt_bytes`.

ML-DSA: the audit exposed `nc_mldsa_<ps>_pk_from_sk`, which makes two existing upstream markings
reachable: `sign.c:1764` (the Boolean result of the key-validity check) and `sign.c:1776` (the
recomputed public key). The marking lines themselves were not changed by the audit. They are
exercised by the `mldsa<nn>_ext` targets of `ct_check` and by `ct_audit mldsa_65_pk_from_sk`.
