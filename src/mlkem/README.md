# ML-KEM (FIPS 203) in libnewciphers

Module-Lattice-Based Key-Encapsulation Mechanism, FIPS 203 (final, August 2024).

## Upstream
- mlkem-native, pq-code-package (Linux Foundation PQCA): https://github.com/pq-code-package/mlkem-native
- Tag `v2.1.0` (latest release at import, published 2026-11-26), commit
  `4d69d6b0358e678e3a694ea1bb8404a41770f68e` ("Add release notes for v2.1.0").
- License: Apache-2.0 OR ISC OR MIT (your choice) for everything under `mlkem/`; `LICENSE`
  copied from upstream.
- Implementation: FIPS 203 final; C core with CBMC-proven memory safety / type safety and
  upstream constant-time (Valgrind) testing. **Portable C backend only**: the native
  arithmetic / FIPS 202 backends (`mlkem/src/native/`, `mlkem/src/fips202/native/`, AArch64 /
  x86_64 AVX2 / RISC-V / PPC64 assembly) and `mlkem_native_asm.S` were not imported.

## Parameter sets (API in `include/nc_mlkem.h`)
| set | NIST cat. | pk (ek) | sk (dk) | ct | ss | functions |
|---|---|---|---|---|---|---|
| ML-KEM-512 | 1 | 800 | 1632 | 768 | 32 | `nc_mlkem_512_*` |
| ML-KEM-768 | 3 | 1184 | 2400 | 1088 | 32 | `nc_mlkem_768_*` |
| ML-KEM-1024 | 5 | 1568 | 3168 | 1568 | 32 | `nc_mlkem_1024_*` |

Per set: `keypair`, `encaps`, `decaps` (library convention), `keypair_derand(pk, sk, d||z)`
(ML-KEM.KeyGen_internal: the key pair determined by the 64-byte seed — the supported way to store
only the seed (d, z) as private key and re-expand it; the seed must come from an approved RBG),
`encaps_derand(ct, ss, pk, m)` (ML-KEM.Encaps_internal, for known-answer tests or a caller-supplied
RBG; m must be fresh and secret for every call), `check_pk`, `check_sk`.
Return 0 on success, otherwise a negative `NC_MLKEM_ERR_*` code (= upstream `MLK_ERR_*`):
- RNG failure from `nc_randombytes()` -> `NC_MLKEM_ERR_RNG_FAIL` (-3) from keypair/encaps.
- FIPS 203 §7.2 encapsulation-key modulus check (ByteEncode12(ByteDecode12(ek)) == ek) is run by
  upstream inside every `encaps`/`encaps_derand` -> `NC_MLKEM_ERR_INVALID_PK` (-4).
- FIPS 203 §7.3 decapsulation-key hash check (H(ek) stored in dk matches) is run by upstream
  inside every `decaps` -> `NC_MLKEM_ERR_INVALID_SK` (-5).
- `decaps` uses implicit rejection: a modified ciphertext returns 0 and K' = J(z || c).
- The §7.1/7.3 length ("type") checks are implied by the fixed-size C API.
- Pairwise consistency test (PCT): **off by default**. FIPS 203 itself does not require one; it
  is a FIPS 140-3 IG 10.3.A requirement on validated modules, it more than doubles the cost of
  key generation, and the Python and Rust ports do not have it. A deployment that wants the
  self-check configures with `-DNC_MLKEM_KEYGEN_PCT=ON`: upstream's `MLK_CONFIG_KEYGEN_PCT` then
  runs encaps + decaps with every fresh key in `keypair` / `keypair_derand` and returns
  `NC_MLKEM_ERR_PCT_FAIL` (-6, keys zeroized) on a mismatch. The test suite passes in both
  configurations.

## Layout / changes
- `upstream/mlkem/` = upstream `mlkem/mlkem_native.{c,h}` + `mlkem/src/` without `native/` dirs.
- `nc_mlkem.c`: monolithic multi-level build (upstream's documented pattern): includes
  `mlkem_native.c` three times (512 with shared code, 768/1024 without), then defines the
  `nc_mlkem_<ps>_*` wrappers and static-asserts sizes / error codes against upstream.
- `nc_mlkem_config.h` (selected with `-DMLK_CONFIG_FILE`) replaces upstream's config:
  `MLK_CONFIG_MULTILEVEL_BUILD`, `MLK_CONFIG_NAMESPACE_PREFIX=nc_mlkem_mlk` (-> `nc_mlkem_mlk512_*`
  etc.), `MLK_CONFIG_INTERNAL_API_QUALIFIER=static` and `MLK_CONFIG_EXTERNAL_API_QUALIFIER=static`
  (so the only exported symbols are the 21 `nc_mlkem_*` wrappers; checked with
  `nm -g --defined-only libnc_mlkem.a | grep -v ' nc_mlkem_'` -> nothing),
  `MLK_CONFIG_CUSTOM_RANDOMBYTES` -> `nc_randombytes()` (failure propagated),
  `MLK_CONFIG_CUSTOM_ZEROIZE` -> `nc_memzero()`. Keygen PCT (FIPS 140-3 IG): CMake option
  `NC_MLKEM_KEYGEN_PCT`, default OFF (see above).
- Only upstream source change: `upstream/mlkem/src/common.h`, `MLK_CT_TESTING_SECRET/DECLASSIFY`
  are routed through `NC_CT_SECRET/NC_CT_DECLASSIFY` (include/nc_ct.h) instead of calling
  Valgrind directly, so the library-wide normal/strict/audit modes apply. Enabled when
  `NC_CT_TESTING` is defined.
- `CMakeLists.txt` links `nc_mlkem` into the root's `ct_check`/`ct_audit` targets via
  `cmake_language(DEFER ...)` (CMake >= 3.19), because the root target list
  (`NC_ALL_TEST_NEEDS`) does not contain `nc_mlkem`.

## Tests (`tests/test_mlkem.c`, ctest `mlkem`)
- NIST ACVP vectors from https://github.com/usnistgov/ACVP-Server, `gen-val/json-files`
  (commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`), files
  `ML-KEM-keyGen-FIPS203/internalProjection.json` and
  `ML-KEM-encapDecap-FIPS203/internalProjection.json`, converted (offline Python script; SHA-256 of
  the sources recorded in the file header) to the line format of
  `tests/kat/mlkem/acvp_mlkem.txt` (1.3 MB). All 240 test cases of both files:
  keyGen 3x25 (d, z -> ek, dk), encapsulation 3x25 (ek, m -> c, K), decapsulation 3x10
  (5 valid + 5 "modified ciphertext" -> implicit-rejection K), decapsulationKeyCheck 3x10
  ("modified H"), encapsulationKeyCheck 3x10 ("noisy linear system values too large").
  Encaps vectors omit the unused `dk` field. All pass.
- Project Wycheproof, https://github.com/C2SP/wycheproof `testvectors_v1/`, commit
  `cb2308fa39a7451e03405ef4796d62dc9924d82d`: all twelve ML-KEM files
  (`mlkem_{512,768,1024}_{keygen_seed_,encaps_,,semi_expanded_decaps_}test.json`, 1725 tests),
  converted by `tools/wycheproof/convert_mlkem_mldsa.py` to
  `tests/kat/mlkem/wycheproof_*.txt` (8.2 MB; licence Apache-2.0, `LICENSE.wycheproof` there;
  source files, SHA-256 and format in `tests/kat/mlkem/README.md`). Per parameter set:
  key generation from the seed d || z (100 tests, ek and dk byte-exact); encapsulation with a
  given m (133 valid; 108 / 112 / 116 encapsulation keys with a coefficient that is not reduced
  must fail in `check_pk`, `encaps_derand` and `encaps` with `NC_MLKEM_ERR_INVALID_PK`, without
  output); key generation plus decapsulation (160 / 161 / 162 valid, of which 29 / 30 / 31
  expect the implicit-rejection key, among them the `Strcmp` and `MalleableCiphertext` cases);
  decapsulation with a given dk (3 valid; 2 with a corrupted H(ek) or embedded ek must fail in
  `check_sk` and `decaps` with `NC_MLKEM_ERR_INVALID_SK`). 1533 tests are run and pass. The
  other 192 have a key, seed or ciphertext of a wrong length (per set 20 ek, 20 seeds, 22 c,
  2 dk); the C functions have no length arguments, so these are counted as not applicable
  (the Rust and Python tests run them). The test fails unless run + not applicable equals
  `numberOfTests` of each file.
- Per set 10 random round trips; tampered ciphertext (implicit rejection), tampered dk_PKE,
  tampered ek copy / H(ek) in dk (-> INVALID_SK), tampered z, ek coefficient >= q (-> INVALID_PK),
  coefficient q-1 accepted; randomized keypair/encaps equal the derand variants on the same
  RNG bytes; RNG failure -> `NC_MLKEM_ERR_RNG_FAIL` from keypair and encaps.
- The vector parser validates every token length against the parameter set before decoding.

## Constant-time
`tests/ct/ct_check mlkem512|mlkem768|mlkem1024`: keypair, encaps, decaps of the valid
ciphertext and decaps of a modified ciphertext (implicit-rejection path). The harness marks
the RNG output secret and pk, ct, return codes and the ek || H(ek) slice embedded in dk public.
No NC_CT_DECLASSIFY was added by libnewciphers; upstream's own markings (now routed through
NC_CT_DECLASSIFY) are: rho in keygen (`indcpa.c`, public seed of A, part of ek; needed for the
rejection sampling of A), rho in (re-)encryption (`indcpa.c`, from ek), ek in keygen (`kem.c`),
ek || H(ek) in the hash check (`kem.c`), PCT result (`kem.c`, PCT disabled).

Results (WSL Ubuntu, gcc 15.2, -O2 -g, `tools/ct/ct_build.sh` + `ct_run.sh`, CT_JOBS=1):
- normal mode: mlkem512 / mlkem768 / mlkem1024: 0 errors.
- strict mode (all declassifications ignored): encaps, decaps and decaps-with-rejection: 0
  errors. Keygen only: branches in `mlk_rej_uniform_c` (sampling.c:71/75) called from
  `mlk_gen_matrix` in `indcpa_keypair_derand` (12 / 27 / 13 contexts). These are the rejection
  sampling of the public matrix A from rho, which is derived from the secret d by G but is
  published as part of ek; they disappear exactly through upstream's rho declassification
  (`indcpa.c`, keygen). Expected and public by design.
