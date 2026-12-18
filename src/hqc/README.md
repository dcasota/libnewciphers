# HQC (Hamming Quasi-Cyclic) KEM in libnewciphers

Code-based KEM selected by NIST in March 2025 (after round 4) as a backup to ML-KEM;
draft FIPS 207 in progress.

## Upstream
- Project page: https://pqc-hqc.org (Resources -> "HQC code repository"; specification
  `hqc_specifications_v5.1.pdf`, dated 2026-11-09 on the site)
- Repository: https://gitlab.com/pqc-hqc/hqc
- Tag `v5.1.1`, commit `0b97cb0c70eed06fe1763eeb9b9ef301574b9e8f` (2026-12-16, "Release v5.1.1",
  = head of `main` at import time). v5.1.x implements the 2025+ spec (compressed 32-byte
  dk_kem seed, updated w/w_r/w_e, sampling, GF(2^8) polynomial, XOF domain separators).
- Implementation: portable reference (`src/common`, `src/ref`, `lib/fips202`); the AVX2
  implementation was not imported.
- License: public domain (`LICENSE`, copied from upstream; FIPS 202 code from PQClean /
  TweetFips202, also public domain).

## Parameter sets (API in `include/nc_hqc.h`)
| set | NIST level | pk | sk | ct | ss | functions |
|---|---|---|---|---|---|---|
| HQC-1 | 1 | 2241 | 32 | 4433 | 32 | `nc_hqc_1_keypair/encaps/decaps` |
| HQC-3 | 3 | 4514 | 32 | 8978 | 32 | `nc_hqc_3_*` |
| HQC-5 | 5 | 7237 | 32 | 14421 | 32 | `nc_hqc_5_*` |

`decaps` uses implicit rejection (returns 0 and a pseudorandom key for invalid ciphertexts).

## Layout / changes
- `upstream/` mirrors the upstream tree (`common/`, `ref/`, `lib/fips202/`); the only upstream
  source change is the constant-time sampler in `ref/vector.c` (see Constant-time).
- The parameter-dependent sources are compiled three times (OBJECT libraries
  `nc_hqc_obj_{1,3,5}`) with `-DNC_HQC_LEVEL=<n>` and that level's `hqc-kem.h`,
  `parameters.h`, `reed_solomon.h` on the include path. FIPS 202 and `crypto_memset.c`
  are compiled once.
- Symbol namespacing via force-included `nc_hqc_namespace.h`: level-specific symbols ->
  `nc_hqc_<n>_*`, shared ones -> `nc_hqc_*`; `randombytes()` -> `nc_randombytes()`.
- On MinGW the HQC objects are built with `-mcmodel=small` so GCC does not emit global
  `.refptr.*` stubs (which would break the nm prefix check).
- `nc_hqc_api.c` maps upstream `hqc_kem_keygen/encaps/decaps` (note upstream argument
  order `encaps(K, c, ek)`, `decaps(K, dk, c)`) to the library API and statically
  asserts the sizes against the public header.

## Constant-time
`tests/ct/ct_check hqc_1` (keygen, encaps, decaps) is clean after one change to upstream:
- `ref/vector.c` `vect_generate_random_support1` (rejection sampler for the secret `x`, `y`; runs in
  keygen and, because `dk` is a compressed seed, again in decaps via `parsing.c`) branched and indexed
  on the secret count `i` of accepted positions (`j < i`, `support[i] = ...`, `i += accept`). It now
  scans all `weight` slots with masks per draw (loop index passed through `CT_OPAQUE` so GCC
  cannot split the loops at the secret `i`) and declassifies only the loop-exit flag. XOF
  consumption and output are unchanged (KATs identical). Residual leakage: the total number of draws
  (= weight + rejected + duplicate draws). For i.i.d. uniform draws this count is independent of the
  resulting support, it is fixed per key, and no attacker input influences it.
- The message-derived sampling of `r1`, `r2`, `e` in encrypt (also the re-encryption in decaps, the
  target of the Guo-Hlauschek-Johansson-Lahr-Nilsson-Schroeder 2022 "Don't Reject This" timing
  attack on HQC round 3) uses `vect_generate_random_support2`, the fixed-iteration (Sendrier 2021,
  Alg. 5) constant-time sampler specified by HQC v5. No change needed there.
- No division/modulo on secrets (reduction mod n is Barrett, `barrett_reduce`).

## KAT status
`tests/test_hqc.c` (ctest `hqc`) regenerates upstream `kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp`
using the NIST AES-256 CTR_DRBG (portable AES-256, test-only, since upstream `rng.c`
needs OpenSSL), installed via `nc_randombytes_set_hook()`:
- first 5 vectors per set compared field-by-field (seed/pk/sk/ct/ss) against
  `tests/kat/hqc/PQCkemKAT_32_hqc-<n>.rsp` (trimmed copies of the upstream files);
- all 100 vectors per set compared via SHA-256 of the regenerated .rsp text against the
  SHA-256 of the upstream file (LF line endings as stored in git).
All pass for HQC-1, HQC-3 and HQC-5. Also 5 random round trips per set, with
tampered-ciphertext and wrong-key implicit-rejection checks.
