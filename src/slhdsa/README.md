# SLH-DSA (FIPS 205) — libnewciphers integration

- **Standard:** FIPS 205 *Stateless Hash-Based Digital Signature Standard* (final, August 2024).
  This is **not** round-3 SPHINCS+ (which is incompatible: different domain separation / message encoding).
- **Upstream:** https://github.com/pq-code-package/slhdsa-c (M.-J. Saarinen; derived from SLotH)
- **Version:** `main` at commit `4d41884ab277ad7511fdc54123744a565b79b9a1` (2026-12-06,
  "Zeroize sensitive intermediate values"). The repository has no release tags. On 2026-12-22
  this commit was still the head of `main`.
- **To re-check at the next import** (from the review of OpenSSL's commits of 2024-12-20 to
  2026-12-18, item L1): OpenSSL's own SLH-DSA got more wiping of secret temporaries
  (`ce3acbd07e`, `8780b5bcff`, `7970e288ee`), two fixes of its heap handling (`066bfdc946`,
  `dd59758d07`), an exact length for the key-generation seed (`6e770d38c7`) and a speed-up
  that keeps the hash state of the public seed (`9f01bfa158`). The review found nothing to
  change here: the pinned commit is the one that adds the wiping, the code allocates nothing on
  the heap, and the API takes fixed lengths. Not determined: whether slhdsa-c keeps that hash
  state as well (performance only). A new commit has to be checked for the wiping before it is
  imported.
- **License:** Apache-2.0 OR ISC OR MIT (`LICENSE`, copied verbatim from upstream).

## Parameter sets (all 12)

| Set                | Cat | pk (B) | sk (B) | sig (B) | API prefix               |
|--------------------|-----|--------|--------|---------|--------------------------|
| SLH-DSA-SHA2-128s  | 1   | 32     | 64     | 7856    | `nc_slhdsa_sha2_128s_`   |
| SLH-DSA-SHA2-128f  | 1   | 32     | 64     | 17088   | `nc_slhdsa_sha2_128f_`   |
| SLH-DSA-SHA2-192s  | 3   | 48     | 96     | 16224   | `nc_slhdsa_sha2_192s_`   |
| SLH-DSA-SHA2-192f  | 3   | 48     | 96     | 35664   | `nc_slhdsa_sha2_192f_`   |
| SLH-DSA-SHA2-256s  | 5   | 64     | 128    | 29792   | `nc_slhdsa_sha2_256s_`   |
| SLH-DSA-SHA2-256f  | 5   | 64     | 128    | 49856   | `nc_slhdsa_sha2_256f_`   |
| SLH-DSA-SHAKE-128s | 1   | 32     | 64     | 7856    | `nc_slhdsa_shake_128s_`  |
| SLH-DSA-SHAKE-128f | 1   | 32     | 64     | 17088   | `nc_slhdsa_shake_128f_`  |
| SLH-DSA-SHAKE-192s | 3   | 48     | 96     | 16224   | `nc_slhdsa_shake_192s_`  |
| SLH-DSA-SHAKE-192f | 3   | 48     | 96     | 35664   | `nc_slhdsa_shake_192f_`  |
| SLH-DSA-SHAKE-256s | 5   | 64     | 128    | 29792   | `nc_slhdsa_shake_256s_`  |
| SLH-DSA-SHAKE-256f | 5   | 64     | 128    | 49856   | `nc_slhdsa_shake_256f_`  |

## API (include/nc_slhdsa.h)

Per set: `keypair`, `sign`/`verify` (pure SLH-DSA, empty context, hedged), `sign_ctx` /
`sign_ctx_deterministic` / `verify_ctx` (context string ≤ 255 bytes), `hash_sign` /
`hash_sign_deterministic` / `hash_verify` (HashSLH-DSA with 12 pre-hash functions, `nc_slhdsa_prehash`),
and for ACVP testing `keypair_internal` (Alg. 18, from SK.seed/SK.prf/PK.seed), `sign_internal`
(Alg. 19, explicit addrnd or NULL = deterministic), `verify_internal` (Alg. 20).
Hedged signing draws `opt_rand` (n bytes) from `nc_randombytes()`; deterministic signing uses
`opt_rand = PK.seed`. RNG failure is returned as an error (keygen zeroes sk and pk, sign zeroes the
signature). Signatures are fixed-length; verify rejects any other length.
`keypair_internal` is also the way to regenerate a key pair from stored seeds (3n bytes from an
approved RBG). FIPS 205 defines no key-format check beyond the lengths (pk = 2n, sk = 4n bytes),
which the fixed-size API implies; there is consequently no `check_sk` function.

## What was vendored / changed

- Vendored (`upstream/`): `sha2_256.c sha2_512.c sha2_api.h sha3_api.c sha3_api.h sha3_f1600.c
  slh_dsa.c slh_dsa.h slh_prehash.c slh_prehash.h slh_sha2.c slh_shake.c slh_adrs.h slh_param.h
  slh_var.h slh_sys.h plat_local.h cbmc.h`. Not vendored: tests, ACVP client, proofs, nix, Makefiles.
- Upstream is parameter-struct based (`const slh_param_t *`), so the sources are compiled once; the
  wrapper `nc_slhdsa_api.c` generates the per-set functions and checks at run time that the sizes in
  the public header match upstream (`slh_pk_sz/slh_sk_sz/slh_sig_sz`).
- `nc_slhdsa_namespace.h` (force-included) renames every upstream global — including upstream's own
  portable SHA-256/SHA-512 and SHA-3/Keccak — to `nc_slhdsa_*`, and maps `slh_zeroize` to
  `nc_memzero` (built with upstream's `SLH_CONFIG_CUSTOM_ZEROIZE`). `nm` shows only `nc_slhdsa_*`.
- The only edit to upstream code: `upstream/slh_sys.h` routes `SLH_CT_TESTING_SECRET/DECLASSIFY`
  to `NC_CT_SECRET/NC_CT_DECLASSIFY` (include/nc_ct.h) when `NC_CT_TESTING` is defined.
- MinGW: `-mcmodel=small` (avoids global `.refptr.*` stubs).

## Tests (tests/test_slhdsa.c, 2 to 3 min)

- Round trips for all 12 sets: pure signing, tampered message, R, signature body, PK.root, wrong
  length, pure-vs-internal domain separation, empty message, ctxlen 256 / invalid pre-hash /
  NULL-with-length rejected, RNG failure in `keypair`, `sign`, `sign_ctx` and `hash_sign` (outputs
  wiped). The six `f` sets additionally run random round trips of the context, deterministic,
  pre-hash and internal interfaces (7 more signatures). **For the six `s` sets this second half is
  left out** (an `s` signature is 10 to 20 times slower): it exercises only the parameter-independent
  wrapper code (formatting of M', choice of opt_rand), and every one of these interfaces is checked
  bit-exactly for every `s` set by the ACVP sigGen vectors below, so no `s`-set code path is
  without a known-answer check.
- NIST ACVP vectors from https://github.com/usnistgov/ACVP-Server tag `v1.1.0.44`,
  `gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205` (prompt + expectedResults, sigVer reasons
  from internalProjection), trimmed to 1.8 MB in `tests/kat/slhdsa/` by a Python converter
  (`python -I`, fixed paths; kept outside the repo):
  - `slhdsa_keygen.txt`: first 4 vectors of each of the 12 sets (48).
  - `slhdsa_siggen.txt`: 60 vectors; every `f` set: pure det ×2, pure hedged ×2, internal det/hedged,
    pre-hash det/hedged; SHA2-128s and SHAKE-128s: pure det/hedged, internal det, pre-hash hedged;
    192s/256s: one pure deterministic each. Expected signatures are stored as length + SHA-256 digest;
    every produced signature is also verified. Hedged external vectors inject `additionalRandomness`
    through `nc_randombytes_set_hook()`.
  - `slhdsa_sigver.txt`: 38 cases, all 12 sets; SHA2-128s / SHAKE-128s cover valid pure/pre-hash/internal
    plus all 6 negative reasons (modified message, modified R / SIGFORS / SIGHT, too small, too large);
    the other sets one valid and one negative case each.
  - `slhdsa_siggen_ext.txt` (0.3 MB, 46 further vectors from the same ACVP file, no overlap):
    HashSLH-DSA with **all 12 pre-hash functions** (SHA2-128f deterministic, SHAKE-128f hedged; the
    first file lacked SHA2-224, SHA3-224 and SHA3-384 entirely), and for each of SHA2-192s, SHA2-256s,
    SHAKE-192s, SHAKE-256s: pure hedged, internal deterministic, internal hedged, pre-hash
    deterministic, pre-hash hedged; for the two 128s sets internal hedged and pre-hash deterministic.
    With both files every `s` set has bit-exact vectors for pure (det + hedged), internal (det +
    hedged) and pre-hash signing; the test fails if a pre-hash function or an interface is missing.
  - `slhdsa_sigver_ext.txt` (0.2 MB, 7 vectors, 128s sets): HashSLH-DSA sigVer cases for SHA2-224,
    SHA3-224 and SHA3-384 (1 valid, 6 invalid).
  - Status: all 199 vectors pass.

## Constant time

SLH-DSA needs no declassification of secret values. The markings that exist (upstream's
`SLH_CT_TESTING_DECLASSIFY` and one in the wrapper) all concern public values:
the randomizer R (first n bytes of the signature), the FORS public key and the intermediate XMSS
roots (recomputed by every verifier from the signature), PK.root during keygen, and the public half
`PK.seed || PK.root` of the secret-key encoding (`nc_slhdsa_api.c`). `ct_check` targets:
`slhdsa_sha2_128f`, `slhdsa_shake_128f` (keygen + sign + verify).

Results (WSL Ubuntu, gcc 15.2, Valgrind memcheck, `-O2 -g`):
- `NC_CT_MODE=normal`: `slhdsa_sha2_128f` and `slhdsa_shake_128f` — **0 errors**.
- `NC_CT_MODE=strict` (all markings ignored): keygen clean; signing reports only branches in
  `sha2_256_chain`/`shake_chain` (WOTS+ chain lengths), `fors_pk_from_sig` (FORS index bits) and
  `xmss_pk_from_sig` (auth-path order). All are functions of the message digest (from the public R) and
  of the FORS / XMSS roots that every verifier recomputes from the signature, i.e. exactly the
  declassified public values; no finding depends on SK.seed / SK.prf alone.
