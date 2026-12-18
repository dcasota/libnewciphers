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

Signatures are detached and fixed-length; `verify` rejects any other length.

## Build / what was changed

- Only the portable C path is vendored: `mayo.c`, `params.c`, `arithmetic.c`, `generic/*` headers,
  `common/{aes_c.c,fips202.c,mem.c}`, compiled with `MAYO_BUILD_TYPE_OPT` (upstream "opt" code) but
  **without** `-march=native`, AES-NI, AVX2/GFNI or NEON. Not vendored: AVX2/NEON backends, `aes128ctr.c` (AES-NI),
  `aes_neon.c`, upstream `api.c`, apps, tests, CMake.
- `upstream/include/mayo_constants.h`: the only edit to upstream code — `PARAM_JOIN3_` prefix `pqmayo_` → `nc_mayo_`,
  so per-set symbols become `nc_mayo_MAYO_<x>_opt_*`.
- `nc_mayo_namespace.h` (force-included, private) renames shared AES/SHA-3/SHAKE/mem/randombytes symbols to `nc_mayo_*`.
- `nc_mayo_randombytes.c` replaces upstream `randombytes_system.c` and calls `nc_randombytes()`.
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

`tests/test_mayo.c`: round-trip x5 per set with tampered message/signature/length rejection, and KAT.
The test takes no command-line arguments: CTest runs it in `tests/kat/mayo/` and it opens the four
`.rsp` files by fixed basename. Record numbers and `mlen` are parsed with `strtoul` and range checks,
hex decoding is bounded, and every allocation is checked.
KAT: first 3 vectors (count 0..2) of upstream `KAT/PQCsignKAT_{24_MAYO_1,24_MAYO_2,32_MAYO_3,40_MAYO_5}.rsp`
(trimmed copies in `tests/kat/mayo/`) are reproduced byte-exactly (pk, sk, sm = sig||msg) using upstream's
NIST AES-256 CTR_DRBG (`randombytes_ctrdrbg.c`, test-only, uses MAYO's portable AES; no OpenSSL) installed through
`nc_randombytes_set_hook()`. **Status: all 4 sets pass.**
