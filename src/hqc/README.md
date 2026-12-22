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
- `upstream/` mirrors the upstream tree (`common/`, `ref/`, `lib/fips202/`). Upstream source
  changes: the constant-time, fixed-draw-count sampler for the secret vectors in `ref/vector.c`
  with its call in `ref/hqc.c` (see Constant-time), and `common/hqc-kem.c` wipes the
  re-encrypted ciphertext at the end of decapsulation.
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
`tests/ct/ct_check hqc_1` (keygen, encaps, decaps) was clean after the first of the two changes
below (the second one was made later on Windows and has not been re-run under Valgrind; it only
adds masked operations and moves the one declassification):
- `ref/vector.c` `vect_generate_random_support1` (rejection sampler for the secret `x`, `y`; runs in
  keygen and, because `dk` is a compressed seed, again in decaps via `parsing.c`) branched and indexed
  on the secret count `i` of accepted positions (`j < i`, `support[i] = ...`, `i += accept`). It
  scans all slots with masks per draw (loop index passed through `CT_OPAQUE` so GCC cannot split
  the loops at the secret `i`).
- The number of draws of that sampler (accepted positions + rejected + duplicate candidates, i.e.
  the number of loop iterations and of 3-byte XOF reads) is a function of the secret seed. It used
  to be the loop count, so it leaked through timing in keygen and in every decapsulation. Now
  `vect_generate_random_supports1` always performs `count * weight + 64` draws
  (`SUPPORT1_EXTRA_DRAWS`); draws after the last accepted position change nothing. Key generation
  samples `y` and `x`, which come from one XOF stream, with a single call
  (`vect_sample_fixed_weight1_pair`), because the extra XOF reads must not shift the stream of a
  later vector; nothing reads that XOF afterwards. Accepted positions and their order are those of
  the upstream sampler, so keys and KATs are bit-identical.
  A completion loop behind the fixed draws keeps the function correct for every seed. Its exit flag
  is the only declassified value. From the exact distribution of the number of extra draws (sum of
  independent geometric variables), more than 64 extra draws happen with probability below 2^-256
  for all three parameter sets (HQC-1: 41 extra draws for one vector / 46 for two are enough for
  2^-256; HQC-3: 47 / 54; HQC-5: 41 / 46), so the loop does not run in practice and timing and XOF
  consumption are the same for every key. Verified: the sampler against a model of the upstream
  loop on random seeds with `SUPPORT1_EXTRA_DRAWS` = 64 and = 0 (0 forces the completion loop),
  and all 300 KAT vectors with both values.
- `ref/gf.c` `gf_carryless_mul` (**local change to an upstream file**, 2026-12-22): the two loops
  that select one of four table entries with masks run `i` from 0 to 3 and compare it with two
  secret bits of the multiplicand. GCC 13.3 at `-O2` for AArch64 ran these loops on the
  secret-derived value `tmp - i` instead and ended them by comparing it with `tmp - 4`: four
  iterations as before, but a jump on secret-derived operands (memcheck on linux-arm64: `hqc_1`,
  `hqc_3`, `hqc_5`, 50 contexts each, at `gf.c:117` and `:130`; not with GCC 13.3 on x86-64, not
  with clang). The secret bits now pass `CT_OPAQUE` in every iteration (`s1`, `s3`), so the
  compiler keeps the public counter. No instruction is added and the result is unchanged (all
  KATs). After the change: 0 contexts for the three targets with GCC 13.3 and with zig 0.17.1 on
  linux-arm64 and linux-x86_64 (run [50995693591](https://github.com/dcasota/libnewciphers/actions/runs/50995693591); `docs/CT_EVIDENCE.md`, section 1a).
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
tampered-ciphertext and wrong-key implicit-rejection checks, and RNG-failure checks (keypair and
both RNG calls of encaps must fail without writing output).

## Notes for callers
- No input validation exists or is specified: HQC keys and ciphertexts are plain bit strings of
  fixed length, every byte string of the right length is processed, and an invalid ciphertext is
  answered by implicit rejection (`decaps` returns 0 and K = J(H(ek), sigma, c)). The C functions
  take no lengths; the buffers must have the sizes of `nc_hqc.h`.
- Stack: the reference code keeps its vectors in local arrays. Measured with `-fstack-usage`
  (GCC 13, `-O3`), the deepest path (`decaps` -> PKE keygen/encrypt -> `vect_mul`) needs about
  66 kB (HQC-1), 131 kB (HQC-3) and 210 kB (HQC-5); the largest single frame is `vect_mul` with
  40 / 81 / 130 kB. This fits the 1 MB default stack of a Windows thread, but not a thread created
  with a 64 kB or 128 kB stack.
- HQC is selected for standardization, but FIPS 207 is not published; this is the v5.1.1
  reference implementation of the 2025 specification, and the final standard may differ.
tampered-ciphertext and wrong-key implicit-rejection checks.
