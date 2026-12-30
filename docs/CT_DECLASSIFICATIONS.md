# Register of "this value is public" markings

Every `NC_CT_DECLASSIFY` (and every upstream hook routed through it, see `include/nc_ct.h`) is listed
and independently reviewed in:

- `docs/ct_review/group_A.md` – FAEST, MQOM, SDitH, SNOVA, MAYO
- `docs/ct_review/group_B.md` – SQIsign, HQC, QR-UOV, UOV, Ascon, wGCM, Accordion, Rijndael-256
- ML-KEM / ML-DSA / SLH-DSA – listed with justification in `src/mlkem/README.md`,
  `src/mldsa/README.md`, `src/slhdsa/README.md` (upstream CT hooks, FIPS 203/204/205 references)

The markings of the libraries added after the audit (`nc_aead`, `nc_ecdh`, `nc_hpke`, `nc_keys`)
are listed with their justification in this file, in the section "Markings of the libraries added
after the audit". They have **not** been through the independent review.

Mechanical checks of the markings (public-output containment, key independence) and the overall
evidence are described in `docs/CT_EVIDENCE.md`.

## Totals (counted in the source tree on 2026-12-19; the sixteen schemes as after the production-readiness audit, plus the libraries added since)

Counted with a search for the marking macros (`NC_CT_DECLASSIFY`, `faest_declassify`,
`CT_TESTING_MAKE_PUBLIC`, `MLK_/MLD_/SLH_CT_TESTING_DECLASSIFY`) over `src/`, macro definitions
excluded. "Active" = compiled into the default build with `NC_CT_TESTING`.

| Group | Scheme | Active sites | Where |
|---|---|---|---|
| A | FAEST | 85 | 12 parameter files × 7 (`:64`, `:74`, `:99`, `:108`, `:118`, `:134`, `:151`) + `faest_impl.c:484`; recounted on 2026-12-20 after the update to faest-ref 3.1.0, see below |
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
| – | ML-KEM | 6 | `indcpa.c:495/573`, `kem.c:98/100/184/253`. Since 2026-12-20 the same six lines are compiled twice, in the portable and in the native build of `nc_mlkem` (`src/mlkem/README.md`, "Native backends"); the imported assembly backends contain no marking |
| – | ML-DSA | 19 (+2 in the native build) | `poly.c:1003`, `poly_kl.c:242/250/259/266`, `sign.c` 13, `nc_mldsa.c:98` (added 2026-12-20, see "ML-DSA" below); native build (since 2026-12-20, see below): `native/x86_64/meta.h:109/140` on x86-64, `native/aarch64/meta.h:101/132` on AArch64 |
| – | SLH-DSA | 7 | `nc_slhdsa_api.c:107`, `upstream/slh_dsa.c:323/531/566/630/675/727` |
| new | `nc_aead` | 5 | `nc_aead.c:489/840/953/1041/1049` |
| new | `nc_ecdh` | 6 | `ecdh_curve.inc:304/308/344/379/421/434` (one template, compiled once per curve, P-256 and P-384: 12 in the object code) |
| new | `nc_hpke` | 1 | `nc_hpke.c:450` |
| new | `nc_keys` | 4 | `nc_keys_pem.c:63/243`, `nc_keys_check_util.h:19`, `nc_keys_envelope.c:49` |
| new | `nc_hash`, `nc_kdf`, `nc_x25519`, `nc_hybrid` | 0 | no markings |

**Group A + B: 146 active sites** (A 105, B 41). **With the three FIPS schemes: 178.**
**With the 16 sites of the libraries added after the audit: 194.**
(134, 93, 165 and 181 until 2026-12-20. On that day the one site `nc_mldsa.c:98` was added,
and the update of FAEST to faest-ref 3.1.0 added 12 sites.)
Counted per distinct value rather than per line, FAEST's 84 per-file sites are 7 values (the same
seven lines in each of the 12 generated parameter files), which gives 69 distinct markings in
groups A + B (72 sites as 6 values, and 68, before the FAEST update). The 16 new sites are 14 distinct values: in `ecdh_curve.inc` the bits `valid` and
`finite` are each marked in two functions.

**ML-DSA native build (added 2026-12-20, not in the totals above).** The native backends of
mldsa-native (`src/mldsa/README.md`) bring two upstream markings per architecture, compiled
only into the native build of that architecture: in `upstream/src/native/x86_64/meta.h` and
`upstream/src/native/aarch64/meta.h`, `rej_uniform_eta2_native` and `rej_uniform_eta4_native`
mark the whole SHAKE256 output block of RejBoundedPoly (FIPS 204 Algorithm 31 / 15; 136 or 272
bytes on x86-64) public before the assembly samples s1 / s2 from it, and mark the accepted
coefficients secret again afterwards. The value marked public is secret: what the marking
expresses is upstream's statement that the assembly's timing depends only on the
accept/reject pattern, which its HOL Light proof is about (upstream `SOUNDNESS.md`, section
"Rejection sampling"); the pattern itself is the same information the portable build releases
with its per-nibble marking `t_valid`. memcheck therefore cannot check these two routines; each
site has a `/* libnewciphers: ... */` comment saying so. Not reviewed independently.

The numbers of the sixteen schemes were counted on 2026-12-18. The search was repeated on
2026-12-19 on the tree with the new libraries: the same counts (after the inactive sites listed
below) and, where spot-checked (Ascon, wGCM, HQC, ML-KEM, ML-DSA), the same lines. The sites of the new libraries were counted on
2026-12-19 with the same search over `src/aead`, `src/ecdh`, `src/hpke`, `src/keys`, `src/hash`,
`src/kdf`, `src/x25519` and `src/hybrid`. After P-521 was removed from `src/ecdh` and `src/hpke`
the search was repeated on these two directories: the same six lines in `ecdh_curve.inc`,
and the one site of `nc_hpke.c` four lines higher, at line 450.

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
| `src/faest/upstream/faest_<ps>.c:84` (12 files; `:134` since faest-ref 3.1.0) | `malformed`: the OWF key violates the key-generation rule (first verdict of `validate_keypair`) | `group_A.md` addendum 2 |
| `src/faest/upstream/faest_<ps>.c:98` (12 files; `:151` since faest-ref 3.1.0) | `differ`: 1-bit result of the constant-time comparison of the recomputed public key with `pk` (second verdict of `validate_keypair`) | `group_A.md` addendum 2 |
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

ML-DSA, added on 2026-12-20, not through the independent review: `nc_mldsa.c:98`
(`nc_mldsa_sk_range_ok`), the first marking in the wrapper; all other ML-DSA markings are
upstream hooks.

| Site | Value | Why it is public |
|---|---|---|
| `nc_mldsa.c:98` (`nc_mldsa_sk_range_ok`, called first by every signing function: `sign`, `sign_ctx`, `sign_ctx_deterministic`, `sign_internal`, `hash_sign_digest*`, `sign_extmu*`) | `bad`: 1 bit, "a coefficient of s1 or s2 in the secret key is outside [-eta, eta]" | It is the outcome of the call: signing fails for such a key and for no other reason at this point, and whether a signing call fails is visible to everybody. Every key made by key generation, and every key accepted by `pk_from_sk`, has the bit 0, so for a well-formed key it is a constant and carries nothing about the key. For a malformed key it tells only that some coefficient is out of range, not which one or how many: all stored values are examined, `2*eta - value` is OR-ed into one word without a branch or a key-dependent index, and only the top bit of that word is marked. |

Checked with Valgrind in normal mode on the six ML-DSA targets (`mldsa44`, `mldsa65`,
`mldsa87` and their `_ext` targets, which cover every signing function): see
`docs/CT_EVIDENCE.md`, section 7; in strict mode the only report in the wrapper is the branch
on this bit, once per signing call.

## Markings of the libraries added after the audit

Sixteen sites in `nc_aead`, `nc_ecdh`, `nc_hpke` and `nc_keys`. `nc_hash`, `nc_kdf`, `nc_x25519`
and `nc_hybrid` have none: they handle their verdicts without a branch and leave the marking of
return values to the caller or the test harness.

Status of these sites: each has a written argument in a comment at the site, repeated below, and
all of them were exercised by the Valgrind run of 2026-12-19 in normal mode (`docs/CT_EVIDENCE.md`,
section 6: 0 reports with GCC 12.5 and clang 22.1). They were **not** seen by the independent
reviewers, the strict mode was not run on the new targets as a whole, and `ct_audit` (public-output
containment, key independence) was not run on them.

### `src/aead/nc_aead.c` (5)

| Site | Value | Why it is public |
|---|---|---|
| `:368` (AES-GCM decryption) | `ok`: 1-bit result of the constant-time comparison of the computed tag with the received tag | Accept or reject is public by design: it is the return value. The comparison accumulates the differences over the whole tag and is reduced to one bit without a branch; the tag is checked before any keystream is applied. |
| `:719` (`nc_aead_chacha20_poly1305_decrypt`) | `ok`: 1-bit tag verdict | The same: only the verdict is marked, and it is the return value. Nothing is decrypted before it. |
| `:832` (`nc_aead_aes_kw_unwrap`) | `ok`: 1-bit result of the constant-time comparison of the recovered initial value with the constant of SP 800-38F | Accept or reject of the unwrapping is the return value. On reject the output is zeroed. |
| `:920` (`nc_aead_aes_kwp_unwrap`) | `ok`: 1-bit verdict of the three KWP checks together (initial value, range of the length field, zero padding) | Accept or reject is the return value. The three checks are computed in constant time and combined before anything is revealed; the length field is secret until then, so the padding is tested under a mask `index >= length` over the last eight bytes, not in a loop bounded by the length. |
| `:928` (`nc_aead_aes_kwp_unwrap`, after acceptance) | `mli`: the plaintext length from the KWP length field | It is an output of the function (`*ptlen`), and it is marked only after the verdict is "accept". On reject it is never marked. |

### `src/ecdh/ecdh_curve.inc` (6 lines, 4 values; the template is compiled once per curve)

| Site | Value | Why it is public |
|---|---|---|
| `:379` (`keypair`) | `accept`: 1 bit, "the candidate c is at most n - 2" | The comparison is constant-time; only its result is revealed. A rejected candidate is discarded and wiped and never becomes part of a key, so the bit describes a value that is not used. For the accepted candidate the bit says c <= n - 2, which holds for every private key by definition of the key space. Candidates are independent draws, so the number of rejections says nothing about the accepted one. It is the rejection flag that FIPS 186-5 A.4.2 and SP 800-56A 5.6.1.2.2 make visible anyway. Rejection probability: below 2^-32 (P-256), 2^-190 (P-384). |
| `:344` (`public_from_private`), `:421` (`shared_secret`) | `valid`: 1 bit, "the private key is in [1, n - 1]" | Constant-time comparison. The bit is 1 for every key that `keypair` produces. A 0 says only that the caller passed a value that is not a private key (0 or at least n); the function then stops with an error, which the caller sees in any case. |
| `:308` (`ec_base_mult`), `:434` (`shared_secret`) | `finite`: 1 bit, "the result is not the point at infinity" | For d in [1, n - 1] and a point of prime order n (the base point, or a peer key that passed the full validation) d·Q is never the point at infinity, so the bit is the constant 1 for all valid inputs. It implements the error exit of SP 800-56A 5.7.1.2 step 2 and is kept as a defence against a fault or a bug. |
| `:304` (`ec_base_mult`) | `out`: the public key 0x04 ‖ X ‖ Y | It is the public output of `keypair` and `public_from_private`. |

### `src/hpke/nc_hpke.c` (1)

| Site | Value | Why it is public |
|---|---|---|
| `:450` (`grp_dh`, X25519 with the all-zero check) | `r`: the return code of `nc_x25519_shared_secret`, that is the verdict "the X25519 result is all zero" | The verdict is a function of the peer's public value alone. `nc_x25519` clamps the scalar to k = 8·m with 2^251 <= m < 2^252. The result is zero exactly when [k]P is the neutral element. The curve has order 8·l and its twist 4·l' with primes l, l' > 2^252 > m, so neither divides k: [k]P is neutral exactly when the order of P divides 8, for every clamped scalar. The verdict therefore says "the peer's value is one of the low-order points" and nothing about the private key. RFC 9180 section 7.1.4 requires this check and an error, which the caller sees in any case. The bytes of the shared secret stay secret: `nc_x25519` computes the verdict and masks the output without a branch; only the return code is marked, at the place where it is first branched on. |

This marking was added as a result of the Valgrind check, which reported the branch on that
return code (`dhkem_encap`; an earlier stand-alone run of the wrapped-key target had shown it in
`dhkem_encap` and `nc_hpke_kem_decap`). Negative control: without the marking memcheck reports
`dhkem_encap` again. `nc_hybrid`, which uses the same X25519 check for the TLS group
X25519MLKEM768, needs no marking, because it handles the verdict without a branch.

### `src/keys` (4)

| Site | Value | Why it is public |
|---|---|---|
| `nc_keys_pem.c:63` (`char_class`) | `cls`: the class of one character of a PEM text (base64 alphabet, white space, `=`, `-`, other) | The class describes the layout of the PEM text: where the base64 characters, the line ends and the padding are. That layout is fixed by the length of the encoded structure. The class says nothing about which base64 character it is; the values are mapped by arithmetic and masks, without a table indexed by secret data. |
| `nc_keys_pem.c:243` (PEM decoding) | `tail_ok`: 1 bit, "the unused low bits of the last base64 group are zero" | These 2 or 4 bits are not part of the encoded data. In a valid file they are zero by definition, and whether a file is valid is public. |
| `nc_keys_check_util.h:19` (`nc_keys_differ`, used by the import checks of ML-KEM, ML-DSA and SLH-DSA) | `r`: 1-bit result of the constant-time comparison in a consistency check (seed against expanded key, embedded against derived public key) | It is the outcome of the check: a key that fails it is rejected, and whether an imported key is accepted is visible to everybody. |
| `nc_keys_envelope.c:49` (`differ`) | `r`: 1-bit result of the constant-time comparison of the SHA-384 of the received container header with the value that was unwrapped | It is the accept or reject of a KWP container (its header binding), which is the return value of unwrapping. Nothing is released before it. |

Remark on `nc_keys_pem.c:63`: this is the broadest of the new markings, one value per input
character and not one verdict per call. The argument rests on the statement that all lengths
are fixed by algorithm and form (`src/keys/README.md`, "Constant time and secrets"). During
development the body of the `keys` target was also run with the markings ignored; the only
reports were at the two sites of `nc_keys_pem.c`, as documented there.

## FAEST after the update to faest-ref 3.1.0 (2026-12-20)

The vendored FAEST sources were replaced (`src/faest/README.md`). The markings are the same
values as before plus one; their places and their authors changed. The reviews in
`docs/ct_review/group_A.md` were written for the 3.0.0 sources; the table below maps them. The
mapping and the one new value were written by the agent that made the update and are **not
independently reviewed**.

| Site now (12 files each) | Value | In 3.0.0 | Marked by | Change |
|---|---|---|---|---|
| `faest_<ps>.c:64` | `status`: the OWF key of the secret key breaks the key-generation rule (both low bits set), in `internal_unpack_private_key()`, i.e. in every signature | - | upstream 3.1.0 | **new value.** Signing now refuses such a key and returns an error instead of a signature that does not verify (upstream issue 41). The bit is the same rule that key generation and `validate_keypair` already reveal: constant "valid" for every generated key, so it says nothing about a key that key generation produced. For a key from elsewhere it reveals, through the error return, that the key is malformed, which is the purpose of the check |
| `faest_<ps>.c:74` | OWF output recomputed from the secret key (= second half of the public key) | `:65` | upstream | unchanged |
| `faest_<ps>.c:99` | restart flag of key generation: the candidate OWF key that is thrown away had both low bits set | `:42` (`done`) | **libnewciphers** (was upstream) | upstream 3.1.0 computes the flag in `faest_validate_owf_key()` and branches on it in the key-generation loop without a marking; the marking was put back. The flag is computed with `faest_timingsafe_bcmp()` on one masked byte and a logical NOT |
| `faest_<ps>.c:108` | OWF input (= first half of the public key) | `:46` | upstream | unchanged |
| `faest_<ps>.c:118` | the public key | `:51` | upstream | unchanged |
| `faest_<ps>.c:134` | `malformed`, first verdict of `validate_keypair` | `:84` | libnewciphers | now the return value of `faest_validate_owf_key()` instead of two `ptr_get_bit()` calls; same bit |
| `faest_<ps>.c:151` | `differ`, second verdict of `validate_keypair` | `:98` | libnewciphers | unchanged |
| `faest_impl.c:484` (one site) | `chall_3` for each grinding counter | `:469` | upstream | unchanged |

`faest_declassify()` is still routed through `NC_CT_DECLASSIFY` (`upstream/macros.h`, marked
change), so strict mode and audit mode see all of these. What was run under Valgrind after the
update is in `docs/CT_EVIDENCE.md`, section "FAEST after the update to faest-ref 3.1.0".

## FrodoKEM (added 2026-12-30)

One site, in the vendored upstream code (`src/frodokem/upstream/FrodoKEM/src/kem.c:65`, marked
`libnewciphers`), compiled once per parameter set (six sets: six copies in the object code). Not in
the totals above, not seen by the independent reviewers.

| Site | Value | Why it is public |
|---|---|---|
| `src/frodokem/upstream/FrodoKEM/src/kem.c:65` (`crypto_kem_keypair`) | `seed_A` (16 bytes) = SHAKE(z), z drawn from the RNG | It is the first part of the public key: key generation writes it to `pk[0..16)` and nothing secret is derived from it. The matrix A is expanded from it by the table-based AES-128 of `common/aes/aes_c.c` (key `seed_A`, plaintexts the public row and column indices) or by SHAKE128; upstream states that this AES is only safe with public keys and data (comment at the top of `aes_c.c`). z itself is not used again. Upstream's own Valgrind annotations (`DO_VALGRIND_CHECK`, not compiled here) leave `seed_A` defined for the same reason. |

The harness side: `tests/ct/ct_check.c` (`frodokem_<n>_<aes|shake>`) marks the public key, the
copy of the public key inside the secret key and `H(pk)` (the last bytes of the secret key)
public; the secret value `s`, the secret matrix `S`, all randomness, `mu`, the shared secret and
the comparison result of decapsulation stay secret. `tests/ct/ct_audit.c` (`frodokem_640_aes`,
`frodokem_640_shake`) checks that the marked bytes appear in the public key.

## Classic McEliece (`src/mceliece`, added 2026-12-30)

58 sites: upstream's `crypto_declassify()` (libmceliece-20260622, vec implementation),
routed through `NC_CT_DECLASSIFY` by `src/mceliece/shim/crypto_declassify.h`. The code of the
sites is upstream's, unchanged; the line numbers below are those of `src/mceliece/upstream/
crypto_kem/<set>/vec/`. Every value is the outcome of a rejection step: the rejected
candidate is discarded, and the accepted one is independent of the number of rejections.
Decapsulation has no marking.

| Site (per parameter set) | Sets | Value | Why it is public |
|---|---|---|---|
| `sk_gen.c:22` (`genpoly_gen`) | all ten | 1 bit: "the pivot of the current column is zero", the linear system for the minimal polynomial of the random field element has no unique solution | Key generation then draws a new seed (spec, "Irreducible-polynomial generation": FAIL means restart). The rejected element is wiped and never used. |
| `pk_gen.c:29/36` (348864, 460896), `:28/35` (6688128, 6960119, 8192128), `:34/41` (348864f, 460896f, 6960119f, 8192128f), `:33/40` (6688128f) | all ten | `uint64_is_equal_declassify`: 1 bit "two sorted permutation values agree in their top 32 bits" (repeated value, spec "Field-ordering generation"); `uint64_is_zero_declassify`: 1 bit "the matrix has no systematic form" (all sets) and, in the f sets also, "the 32 x 64 block in which the semi-systematic form looks for its pivots is not of full rank" (`mov_columns`) | Both are restarts of key generation with a new seed (spec, "Key generation": FAIL). The bits describe a rejected attempt; an accepted key pair is not marked. For the f sets the positions of the pivots are part of the secret key (`c`, 8 bytes) but they are not declassified: only the 1-bit failure is. |
| `encrypt.c:37` (348864, 6960119 and f), `:38` (460896, 6688128 and f) (`gen_e`) | the eight sets with n < 2^m | 1 bit per candidate: "the 2^m-bit draw is smaller than n" | A draw that is not smaller than n is skipped; which draws of a fresh random buffer are skipped says nothing about the kept ones, which stay secret. The same filter is in the spec, "FixedWeight", step 2. |
| `encrypt.c:85` (348864, 6960119 and f), `:86` (460896, 6688128 and f), `:61` (8192128 and f) (`gen_e`) | all ten | 1 bit: "two of the t error positions are equal" after sorting | FixedWeight restarts with a new random buffer (spec step 3); the colliding draw is discarded. |
| `controlbits.c:221` (`controlbitsfrompermutation`) | all ten | 1 bit: "the computed control bits do not reproduce the permutation" Upstream's check of its own computation (comment "check for correctness"): for the permutation of a key pair the recursion always reproduces it, so the bit is 0 for every key. |

Status: the sites are upstream's markings; libnewciphers did not add or move any. They are
exercised by the `ct_check` targets `mceliece348864` to `mceliece8192128f` under Valgrind
(`docs/CT_EVIDENCE.md`, section 17). `tests/ct/ct_audit.c` has targets of the same names
(containment and key independence of the marked values), which have not been run yet. The sites
have not been through the independent review of `docs/ct_review/`.
