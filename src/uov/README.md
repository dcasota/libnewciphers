# UOV (Unbalanced Oil and Vinegar) in libnewciphers

- **Upstream:** https://github.com/pqov/pqov (project page https://www.uovsig.org)
- **Version:** branch `main`, commit `7409e038d2bee2e92fed54f2566a0feb93a2cb25` (2026-11-30).
  This is the NIST **round 3** code: tag `round3` (`fac2ec1f`, 2026-09-07) plus 3 later hardening
  commits (gf16.h/blas_u32.h value barriers against compiler-introduced branches; no test-vector change).
- **License:** CC0-1.0 OR Apache-2.0 (`LICENSE`, copied from upstream). The fixsliced AES
  (`pqov/utils/aes128_4r_ffs.c`, A. Adomnicai) and `fips202.c` (public-domain Keccak) ship in upstream
  under the same terms.
- **Implementation:** portable `ref` build only (`src/ref`, no AVX2/NEON/AES-NI/GFNI).

## Parameter sets (all NIST level 1)

| suffix        | upstream name   | (n, m, GF(q))   | pk bytes | sk bytes | sig bytes |
|---------------|-----------------|-----------------|---------:|---------:|----------:|
| `ip`          | uov-Ip          | 119, 45, GF(256)|  321,300 |  278,087 |   135 |
| `ip_pkc`      | uov-Ip-pkc      | 119, 45, GF(256)|   46,591 |  278,087 |   135 |
| `ip_pkc_skc`  | uov-Ip-pkc-skc  | 119, 45, GF(256)|   46,591 |       32 |   135 |
| `is`          | uov-Is          | 160, 64, GF(16) |  412,160 |  348,704 |    96 |
| `is_pkc`      | uov-Is-pkc      | 160, 64, GF(16) |   66,576 |  348,704 |    96 |
| `is_pkc_skc`  | uov-Is-pkc-skc  | 160, 64, GF(16) |   66,576 |       32 |    96 |

API: `nc_uov_<suffix>_{keypair,sign,verify}` in `include/nc_uov.h` (detached signatures).
Large keys: allocate pk/sk on the heap. The upstream "4-round AES" variants and levels III/V are not built
(III/V would come for free by adding rows to `NC_UOV_VARIANTS` in `CMakeLists.txt` with `_OV256_193_72` /
`_OV256_259_96`).

## Files copied

`pqov/src/*.{c,h}`, `pqov/src/ref/*`, and from `pqov/utils/`: `fips202.*`, `aes128_4r_ffs.*`,
`utils_hash.*`, `utils_prng.*`, `utils_randombytes.*`, `utils_malloc.h`, `utils.h`.
Upstream `SHA256SUMS` (KAT digests) is in `tests/kat/uov/`.

## Changes vs upstream (all marked `libnewciphers` in the source)

1. `src/params.h`: `PQOV_NAMESPACE` prefix `pqov_uov` -> `nc_uov` (symbols become `nc_uov_Ip_pkc_ref_*` etc.).
2. `src/config.h`: new selector `_UTILS_PORTABLE_` prevents the OpenSSL default; upstream's portable
   fallbacks are then used (SHAKE256 from `fips202.c`, AES-128-CTR PRNG from the fixsliced `aes128_4r_ffs.c`).
3. `utils/fips202.h`: `FIPS202_NAMESPACE` made overridable (`#ifndef`).
4. `utils/utils_randombytes.c`: `_UTILS_PORTABLE_` branch calls `nc_randombytes()` (aborts on RNG failure).
5. New: `nc_uov_namespace.h` (force-included; enables `_UTILS_PORTABLE_`, prefixes SHAKE/AES helpers with
   `nc_uov_`), `nc_uov_api.c` (public wrappers, compiled once per parameter set, sizes `_Static_assert`ed
   against upstream `api.h`).

6. `utils/aes128_4r_ffs.c`: key-schedule S-box LUT replaced by an arithmetic constant-time S-box;
   `src/ov.c`: the "vinegar system singular" flag is declassified via `NC_CT_DECLASSIFY` (see below).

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

`tests/test_uov.c`: 5x keygen/sign/verify per set with tampered message / signature / length rejection, and a
**full KAT**: all 100 vectors of `PQCsignKAT_*.rsp` are regenerated in memory with the NIST AES-256 CTR_DRBG
(portable test-only AES in `tests/kat/uov/nc_test_kat.h`, installed via `nc_randombytes_set_hook()`), the
.rsp text is SHA-256 hashed and compared with upstream `SHA256SUMS` (upstream's own `check-vector.sh`
mechanism). **All 6 parameter sets match** (Ip, Ip-pkc, Ip-pkc-skc, Is, Is-pkc, Is-pkc-skc).
Runtime ~40 s (Release, ref code).
