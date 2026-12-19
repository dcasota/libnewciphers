# MAYO (libnewciphers integration)

- **Upstream:** https://github.com/PQCMayo/MAYO-C (spec: https://pqmayo.org)
- **Version:** NIST Additional Signatures **round 3** — `main` at commit
  `eb67d6afa1fa58c1f1cd56de39782531831a60d4` (2026-11-18). Round-3 parameters/KATs were introduced
  in commit `fef05b5` ("NIST Round 3", 2026-08-31); later commits are optimizations, a constant-time
  fix in generic EF() (`412cb8a`) and namespace/cleanup changes. (Tag `round2` = old parameters, not used.)
- **License:** Apache-2.0 (`LICENSE`, `NOTICE`). `aes_c.c` is MIT/Apache-2.0 (PQClean/BearSSL-derived),
  `fips202.c` public domain/Apache-2.0, `randombytes_ctrdrbg.c` (test only) NIST notice.

## Parameter sets (all four, compile-time parameters, one object set each)

| Set    | Level | pk (B) | sk (B, compact) | sig (B) | API prefix          |
|--------|-------|--------|-----------------|---------|---------------------|
| MAYO-1 | 1     | 1456   | 24              | 464     | `nc_mayo_mayo_1_`   |
| MAYO-2 | 1     | 2928   | 24              | 239     | `nc_mayo_mayo_2_`   |
| MAYO-3 | 3     | 2986   | 32              | 681     | `nc_mayo_mayo_3_`   |
| MAYO-5 | 5     | 5554   | 40              | 964     | `nc_mayo_mayo_5_`   |

These are all four parameter sets of the round-3 specification.
Signatures are detached and fixed-length; `verify` rejects any other length.

Return values: every function returns `NC_ERR` (never aborts) on a NULL argument or when the system RNG
fails (upstream MAYO-C already propagates the RNG result; the wrapper adds the NULL checks and sets
`*siglen = 0` on failure) and when an internal allocation fails.
Stack / heap: upstream MAYO-C keeps the expanded keys in automatic arrays: the expanded secret key
`sk_t` in `mayo_sign_signature()`, `P1 || P2` in `mayo_keypair_compact()`, the expanded public key in
`mayo_verify()` / `mayo_open()`. That is 0.12 MB (MAYO-2), 0.16 MB (MAYO-1), 0.39 MB (MAYO-3) and
**0.85 MB (MAYO-5)** of stack, so MAYO-5 could not be called from a thread with the 1 MB default stack
of Windows. In the vendored `upstream/src/mayo.c` (marked `libnewciphers`) these four buffers come from
`malloc()` (64-byte aligned, wiped before `free()`, error return when the allocation fails). The working
storage of signing and verification stays on the stack. Largest remaining frames (gcc 13 -O3,
`-fstack-usage`), verify / sign: MAYO-1 103 KB / 81 KB, MAYO-2 31 KB / 34 KB, MAYO-3 196 KB / 163 KB,
MAYO-5 323 KB / 294 KB. MAYO-5 therefore still needs about a third of a 1 MB thread stack; do not call
it from a thread with less than 512 KB. The test runs every set on a 512 KB thread stack.

## Build / what was changed

- Only the portable C path is vendored: `mayo.c`, `params.c`, `arithmetic.c`, `generic/*` headers,
  `common/{aes_c.c,fips202.c,mem.c}`, compiled with `MAYO_BUILD_TYPE_OPT` (upstream "opt" code) but
  **without** `-march=native`, AES-NI, AVX2/GFNI or NEON. Not vendored: AVX2/NEON backends, `aes128ctr.c` (AES-NI),
  `aes_neon.c`, upstream `api.c`, apps, tests, CMake.
- `upstream/include/mayo_constants.h`: edit to upstream code — `PARAM_JOIN3_` prefix `pqmayo_` → `nc_mayo_`,
  so per-set symbols become `nc_mayo_MAYO_<x>_opt_*`.
- `nc_mayo_namespace.h` (force-included, private) renames shared AES/SHA-3/SHAKE/mem/randombytes symbols to `nc_mayo_*`.
- `nc_mayo_randombytes.c` replaces upstream `randombytes_system.c` and calls `nc_randombytes()`.
- `upstream/src/mayo.c`: expanded keys on the heap, see "Stack / heap" above (second edit to upstream code).
- `nc_mayo_api.c` is the public wrapper (`keypair` / detached `sign` / `verify`), compiled per set; it statically checks
  the sizes in `include/nc_mayo.h` against upstream constants.

## Constant-time
`tests/ct/ct_check mayo_1|mayo_2` is clean. With `-DNC_CT_TESTING=ON` the CMake file defines upstream's
own `ENABLE_CT_TESTING`, which turns on upstream's `VALGRIND_MAKE_MEM_DEFINED` hooks for values that
are public by design: `seed_pk` (part of the public key), the salt (part of the signature) and the
`sample_solution` restart flag (whether the linear system has full rank; leaking the number of
retries with fresh vinegar values is covered by the MAYO security argument and does not depend on
the secret oil space beyond what the public key gives). No other declassification; no division or
modulo on secrets (all `/`, `%` are on public sizes/parameters). The portable AES (`aes_c.c`,
BearSSL ct64 bitsliced) is only used to expand the public `seed_pk`.
On MinGW the objects are built with `-mcmodel=small` so no global `.refptr.*` stubs appear in `nm`.

## Tests / KAT status

`tests/test_mayo.c`: round-trip x5 per set with tampered message/signature/length rejection, error paths
(failing RNG hook -> error return from `keypair` and `sign`, NULL arguments, empty message), one round
trip per set on a small-stack thread, and KAT.
The test takes no command-line arguments: CTest runs it in `tests/kat/mayo/` and it opens the four
`.rsp` files by fixed basename. Record numbers and `mlen` are parsed with `strtoul` and range checks,
hex decoding is bounded, and every allocation is checked.
KAT, with upstream's NIST AES-256 CTR_DRBG (`randombytes_ctrdrbg.c`, test-only, uses MAYO's portable AES;
no OpenSSL) installed through `nc_randombytes_set_hook()`:
- first 3 vectors (count 0..2) of upstream `KAT/PQCsignKAT_{24_MAYO_1,24_MAYO_2,32_MAYO_3,40_MAYO_5}.rsp`
  (trimmed copies in `tests/kat/mayo/`) are compared field by field (pk, sk, sm = sig||msg);
- **all 100 vectors**: the complete `.rsp` text is regenerated in memory and its SHA-256 is compared with
  the SHA-256 of upstream's file at the vendored commit (`tests/kat/mayo/SHA256SUMS`; upstream publishes
  the files, the digests were computed from them: 1.07 / 1.32 / 1.42 / 1.99 MB, too large to vendor).
**Status: all 4 sets pass (400 vectors).**
