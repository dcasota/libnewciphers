# UOV (Unbalanced Oil and Vinegar) in libnewciphers

- **Upstream:** https://github.com/pqov/pqov (project page https://www.uovsig.org)
- **Version:** branch `main`, commit `7409e038d2bee2e92fed54f2566a0feb93a2cb25` (2026-11-30).
  This is the NIST **round 3** code: tag `round3` (`fac2ec1f`, 2026-09-07) plus 3 later hardening
  commits (gf16.h/blas_u32.h value barriers against compiler-introduced branches; no test-vector change).
- **License:** CC0-1.0 OR Apache-2.0 (`LICENSE`, copied from upstream). The fixsliced AES
  (`pqov/utils/aes128_4r_ffs.c`, A. Adomnicai) and `fips202.c` (public-domain Keccak) ship in upstream
  under the same terms.
- **Implementation:** portable `ref` build only (`src/ref`, no AVX2/NEON/AES-NI/GFNI).

## Parameter sets (all twelve of the round-3 specification)

| suffix        | upstream name   | (n, m, GF(q))   | pk bytes | sk bytes | sig bytes |
|---------------|-----------------|-----------------|---------:|---------:|----------:|
| `ip`          | uov-Ip          | 119, 45, GF(256)|  321,300 |  278,087 |   135 |
| `ip_pkc`      | uov-Ip-pkc      | 119, 45, GF(256)|   46,591 |  278,087 |   135 |
| `ip_pkc_skc`  | uov-Ip-pkc-skc  | 119, 45, GF(256)|   46,591 |       32 |   135 |
| `is`          | uov-Is          | 160, 64, GF(16) |  412,160 |  348,704 |    96 |
| `is_pkc`      | uov-Is-pkc      | 160, 64, GF(16) |   66,576 |  348,704 |    96 |
| `is_pkc_skc`  | uov-Is-pkc-skc  | 160, 64, GF(16) |   66,576 |       32 |    96 |
| `iii`         | uov-III         | 193, 72, GF(256)| 1,347,912 | 1,167,440 |  209 |
| `iii_pkc`     | uov-III-pkc     | 193, 72, GF(256)|  189,232 | 1,167,440 |   209 |
| `iii_pkc_skc` | uov-III-pkc-skc | 193, 72, GF(256)|  189,232 |       32 |   209 |
| `v`           | uov-V           | 259, 96, GF(256)| 3,232,320 | 2,801,024 |  275 |
| `v_pkc`       | uov-V-pkc       | 259, 96, GF(256)|  446,992 | 2,801,024 |   275 |
| `v_pkc_skc`   | uov-V-pkc-skc   | 259, 96, GF(256)|  446,992 |       32 |   275 |

Levels: `ip`/`is` = NIST level 1, `iii` = level 3, `v` = level 5. Key formats: classic (expanded pk and
sk), `_pkc` (compressed pk = 16-byte seed + P3), `_pkc_skc` (compressed pk and 32-byte secret seed). The
compressed formats are the ones to deploy when key size matters.

API: `nc_uov_<suffix>_{keypair,sign,verify}` in `include/nc_uov.h` (detached signatures).
Large keys: allocate pk/sk on the heap. Not built: the upstream "4-round AES" variants (`_4ROUND_AES_`,
a non-standard speed option that changes the public-key expansion and has no official test vectors).

Return values: every function returns `NC_ERR` (never aborts) on a NULL argument, when the system RNG
fails, or when the internal allocation of an expanded key fails (`_pkc` verify, `_pkc_skc` keypair, sign
and verify allocate one `sk_t`/`pk_t`, up to 3.2 MB for uov-V, and wipe it before freeing).
Stack (gcc 13 -O3, `-fstack-usage`): the largest frame on the public call path is 27 KB (`ov_sign_core`,
uov-V; 7 KB for uov-Ip), the deepest call chain stays below 64 KB; the test runs every set on a 256 KB
thread stack.

## Files copied

`pqov/src/*.{c,h}`, `pqov/src/ref/*`, and from `pqov/utils/`: `fips202.*`, `aes128_4r_ffs.*`,
`utils_hash.*`, `utils_prng.*`, `utils_randombytes.*`, `utils_malloc.h`, `utils.h`.
Upstream `SHA256SUMS` (KAT digests) is in `tests/kat/uov/`.

## Changes vs upstream (all marked `libnewciphers` in the source)

1. `src/params.h`: `PQOV_NAMESPACE` prefix `pqov_uov` -> `nc_uov` (symbols become `nc_uov_Ip_pkc_ref_*` etc.).
2. `src/config.h`: new selector `_UTILS_PORTABLE_` prevents the OpenSSL default; upstream's portable
   fallbacks are then used (SHAKE256 from `fips202.c`, AES-128-CTR PRNG from the fixsliced `aes128_4r_ffs.c`).
3. `utils/fips202.h`: `FIPS202_NAMESPACE` made overridable (`#ifndef`).
4. `utils/utils_randombytes.[ch]`: the `_UTILS_PORTABLE_` branch calls `nc_randombytes()` and **returns
   its result** (`int randombytes()`, 0 = ok; upstream: `void`). `crypto_sign_keypair()` (`src/sign.c`) and
   `ov_sign_core()` (`src/ov.c`) check it and return -1, so a failing system RNG is an error return of
   `keypair`/`sign` and no longer an `abort()` of the host process.
5. New: `nc_uov_namespace.h` (force-included; enables `_UTILS_PORTABLE_`, prefixes SHAKE/AES helpers with
   `nc_uov_`), `nc_uov_api.c` (public wrappers, compiled once per parameter set, sizes `_Static_assert`ed
   against upstream `api.h`).

6. `utils/aes128_4r_ffs.c`: key-schedule S-box LUT replaced by an arithmetic constant-time S-box;
   `src/ov.c`: the "vinegar system singular" flag is declassified via `NC_CT_DECLASSIFY` (see below).

7. Secret wiping (`nc_memzero`): `ov_free()` (`utils/utils_malloc.h`) wipes the expanded key before
   `free()` (upstream ignored its length argument, so the expanded secret key of every `_pkc_skc`
   signature went back to the allocator intact); `ov_sign_core()` wipes the vinegar, the solver
   workspace, the oil solution and the SHAKE states that absorbed `sk_seed`; key generation wipes the
   buffer holding `O` and the seed.
8. `src/ov.c`: the retry loop tracks success explicitly. Upstream tested `MAX_ATTEMPT_VINEGAR <= n_attempt`
   after the loop, which reports failure when the 256th (last permitted) attempt succeeds. No effect on
   test vectors.
9. `src/ov_keypair_computation.c`: `calculate_P3()` / `ov_pkc_calculate_Q_from_F()` are compiled only for
   upstream's Cortex-M4 build (`_BLAS_M4F_`). They are not used by the portable key generation, and
   `calculate_P3()` keeps `_PK_P2_BYTE` bytes on the stack (1.5 MB for uov-V).
10. `nc_uov_api.c`: NULL checks in `keypair` and `sign`; `*siglen` is 0 after a failed `sign`.
11. `utils/utils_hash.c`, `hash_final_digest()` (portable SHAKE branch): `src/ov.c` calls it with
    `(NULL, 0)` to release a hash context, and `out += nblocks * RATE` then added 0 to a null
    pointer, undefined behaviour in C (found by UndefinedBehaviorSanitizer, `docs/CI.md`). The
    addition is skipped when `nblocks` is 0. Same output; no effect on test vectors.

## Constant-time

Checked with Valgrind memcheck ("ctgrind", `tools/ct/`, RNG output and secret key poisoned), targets
`uov_ip`, `uov_is`, `uov_ip_pkc_skc`. Before: 41 / 41 / 81 errors (5 / 5 / 9 contexts); after: 0 / 0 / 0.
KATs unchanged.
- The AES-128 key schedule (`aes128_keyschedule_ffs_lut`, used for the public-seed PRNG) indexed a 256-byte
  S-box table with key bytes. UOV only keys it with the public seed, but for defence in depth the S-box is
  now computed arithmetically (GF(2^8) inversion `x^254` with branch-free multiplication + affine map),
  identical output. The fixsliced AES rounds were already constant time.
- `ov_sign_core` branches on whether the vinegar-induced linear system is singular. This is declassified
  (public by design): the rejected vinegar is discarded and never output, the accepted one is independent of
  the rejected attempts, so only the number of attempts leaks (pqov annotates the same spot for Valgrind).
- Gaussian elimination, back substitution and GF arithmetic in pqov's ref code are already branch-free and
  table-free.

## Tests / KAT status

`tests/test_uov.c`, per parameter set:
- 5x keygen/sign/verify with tampered message / signature / length rejection;
- error paths: the RNG hook fails -> `keypair` and `sign` return an error; NULL arguments are rejected;
  empty message; wrong signature lengths;
- one round trip on a thread with a 256 KB stack;
- **full KAT**: all 100 vectors of `PQCsignKAT_*.rsp` are regenerated in memory with the NIST AES-256
  CTR_DRBG (portable test-only AES in `tests/kat/uov/nc_test_kat.h`, installed via
  `nc_randombytes_set_hook()`), the .rsp text is SHA-256 hashed and compared with upstream `SHA256SUMS`
  (upstream's own `check-vector.sh` mechanism). **All 12 parameter sets match** (1200 vectors).
- `tests/kat/uov/nc_uov_first_vectors.h` holds the SHA-256 of pk, sk and sm of the first three official
  vectors of every set. The C test checks it in the same run that reproduces the official whole-file
  digest; the Python port uses it for a bit-exact check of the level III/V sets without running all 100
  vectors. Regenerate with `test_uov --emit-first-vectors`.

Runtime about 6.5 minutes (Release, portable ref code, loaded machine); uov-V alone needs about 4 of them.
