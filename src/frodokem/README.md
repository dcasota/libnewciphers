# FrodoKEM in libnewciphers

Lattice-based KEM on the plain (unstructured) Learning With Errors problem. Standardised by ISO
as part of ISO/IEC 18033-2:2006/Amd 2:2026 (frodokem.org, "Specification"); described for the
IETF in the individual Internet-Draft draft-longa-cfrg-frodokem-04 (2026-12-05, no IETF
standing). Recommended by BSI (FrodoKEM-976 and -1344) and ENISA. Not selected by NIST (round 3
alternate).

## Upstream
- Project page: https://frodokem.org (FrodoKEM team, Microsoft Research)
- Repository: https://github.com/microsoft/PQCrypto-LWEKE (default branch `master`)
- Tag `v1.1`, commit `c62e52498779ef52d567e0d65f9fa5cf808c7c8c` (2026-12-16, "Zeroize remaining
  secret-dependent buffers", = head of `master` at import time; release v1.1 published
  2026-12-17: thread-safe standalone AES and randombytes, more zeroisation, per-set symbol names;
  "The public API and all KAT outputs are unchanged").
- Archive `https://codeload.github.com/microsoft/PQCrypto-LWEKE/tar.gz/c62e52498779ef52d567e0d65f9fa5cf808c7c8c`,
  SHA-256 `bf00d05f3762338e63d629ad03d8481b9280093a222accf7a4baea70358d98a9` (as downloaded on
  2026-12-30).
- License: MIT (`LICENSE`, copied from upstream). `common/aes/aes_c.c` (tiny-AES) and
  `common/sha3/fips202.c` are public domain (upstream `README.md`, "License").

## Variant and parameter sets (API in `include/nc_frodokem.h`)
Only the **standard** FrodoKEM (upstream directory `FrodoKEM/`): enlarged seed `seedSE` and a salt
in the ciphertext, which protect against multi-ciphertext attacks; the Internet-Draft (section 8)
says it "MAY be used in any application, regardless of the number of ciphertexts produced for a
single public key".

| set | level | pk | sk | ct | ss | functions |
|---|---|---|---|---|---|---|
| FrodoKEM-640-AES | 1 | 9616 | 19888 | 9752 | 16 | `nc_frodokem_640_aes_keypair/encaps/decaps` |
| FrodoKEM-640-SHAKE | 1 | 9616 | 19888 | 9752 | 16 | `nc_frodokem_640_shake_*` |
| FrodoKEM-976-AES | 3 | 15632 | 31296 | 15792 | 24 | `nc_frodokem_976_aes_*` |
| FrodoKEM-976-SHAKE | 3 | 15632 | 31296 | 15792 | 24 | `nc_frodokem_976_shake_*` |
| FrodoKEM-1344-AES | 5 | 21520 | 43088 | 21696 | 32 | `nc_frodokem_1344_aes_*` |
| FrodoKEM-1344-SHAKE | 5 | 21520 | 43088 | 21696 | 32 | `nc_frodokem_1344_shake_*` |

"AES" and "SHAKE" name the generator of the public matrix A (AES-128 or SHAKE128); the rest of the
scheme is the same. The Internet-Draft recommends FrodoKEM-976 or -1344 for most applications and
FrodoKEM-640 for short-term security, and recommends using FrodoKEM together with a classical
scheme (section 10).

**Not included: eFrodoKEM** (upstream `eFrodoKEM/`, the "ephemeral" variant without salt and with
the shorter `seedSE`, 32 to 64 bytes shorter ciphertexts). The draft allows it only under a
condition on the application: it "MUST NOT be used in applications in which a single public key
may produce 2^8 ciphertexts or more". A library cannot see or enforce how many ciphertexts are
made for one public key (any holder of the public key can encapsulate), so offering both variants
side by side would put a security condition on callers that nothing checks, for a saving of
under 0.4 % of the ciphertext. It would be a separate set of six parameter sets with its own
KAT files (upstream `eFrodoKEM/KAT`), and can be added later if a protocol needs it.

`decaps` uses implicit rejection: an invalid ciphertext gives `F(ct || s)` (s = the first `ss`
bytes of the secret key) and returns 0.

## Layout / changes
- `upstream/` holds the files of the pinned upstream commit that the build compiles, in upstream's
  layout: `FrodoKEM/src/` (`frodo{640,976,1344}.c`, which include `kem.c`, `noise.c` and
  `frodo_macrify.c`; `util.c`; `frodo_macrify.h`, `config.h`, `api_frodo*.h`), `common/aes/`
  (`aes.h`, `aes_c.c`), `common/sha3/` (`fips202.[ch]`), `common/random/random.h`. Not vendored:
  `frodo_macrify_reference.c` (the REFERENCE build keeps the whole N x N matrix on the stack),
  the AVX2/AES-NI code (`fips202x4`, `keccak4x`, `aes_ni.c`), the OpenSSL AES, upstream's
  `random.c`, the tests, the Python reference, eFrodoKEM.
- The vendored files were committed unchanged first (commit "frodokem: vendor PQCrypto-LWEKE v1.1
  (c62e5249), unchanged"); SHA-256 of the upstream files:

  | file | SHA-256 |
  |---|---|
  | `FrodoKEM/src/api_frodo640.h` | `a4bab5b05d0ae92c785a0e9da4e8ba2df098306c99410eb9e74c19029fe20f02` |
  | `FrodoKEM/src/api_frodo976.h` | `4f7cb4e0f17efbbc862560855dc676220dac08b6b891f9aca79450d2e451b54c` |
  | `FrodoKEM/src/api_frodo1344.h` | `277f55110865fdaba891fcfea8169fa331ba2e2bff06a0b80f55669fc965841d` |
  | `FrodoKEM/src/config.h` | `2a75fb92d1c0c320b616176b8db050cc015b124c943111a5830cea6cd6f74f06` |
  | `FrodoKEM/src/frodo640.c` | `3edc8373a40bd9b745035da46df75d8f7d21976d4b2d3b77cd7bb3b7dab6a07e` |
  | `FrodoKEM/src/frodo976.c` | `ca02ecac6b6a1da6f8d54e9fbf65ee3711406aaa4e8036d5822201be71327735` |
  | `FrodoKEM/src/frodo1344.c` | `49c9ede854f789f5cdecc43ede1ff4f8d51dd418b623c2c09d5f29ac33d1ffb5` |
  | `FrodoKEM/src/frodo_macrify.c` | `f45ac35e1df866feb2200c07d982cf8f61d8bbc3747c5cefe9e59b18f7532001` |
  | `FrodoKEM/src/frodo_macrify.h` | `299841e87d8c36257b437f0b4a03984b55b2a6aae82d82e5d55e41abb6029114` |
  | `FrodoKEM/src/kem.c` (changed, see below) | `cf3500497598cc60eda184378c9a4197e8634cfa99a5b0f22212a689eb18f093` |
  | `FrodoKEM/src/noise.c` | `d29f0d3133ee1d2bf86953b2d102ffdecfbe2f40bdc387c0d196c1b16ba014ac` |
  | `FrodoKEM/src/util.c` | `8ebaaf84b42224bf3c6cfeab87fa4b56578ea1cdb22bada7df66dfdde7777985` |
  | `common/aes/aes.h` | `357faa769dd9c218ba30b34461e2cfbdd378a0e9164297ea42638736702d543d` |
  | `common/aes/aes_c.c` | `e5b49f6cac52fee41950d30609caef035d5c35bd3623d3d572a5c4111492a0f2` |
  | `common/random/random.h` | `1a468c68f8f208ec41de071c67678db59808656a0e8c89d916b0f135320b7282` |
  | `common/sha3/fips202.c` | `c389d5f8264b014cde196d55396d7307f7b7c2c7ccab9aab808b63926224e69e` |
  | `common/sha3/fips202.h` | `4c7baf0ccc2bddc17b359b78016ecedf7709c874f9f0afdc1774a60731f550d7` |

- **The one changed upstream file is `FrodoKEM/src/kem.c`** (every change carries a
  `libnewciphers` comment):
  1. Heap workspace. Upstream keeps the matrices of key generation, encapsulation and
     decapsulation in automatic arrays (`B`, `S`; `B`, `Bp`, `Sp`, `Fin`; `B`, `Bp`, `BBp`,
     `Sp`, `S`, `Fin`): about 150 KB of stack in FrodoKEM-1344 decapsulation, before the frames
     of the matrix functions. These arrays are now the members of one `calloc()`ed structure per
     call (same names, same zero initialisation, the arithmetic is untouched; every former array
     is a pointer of the same name into the workspace). The whole workspace is wiped with
     `nc_memzero()` before `free()`. A failed allocation returns an error before any output is
     written. The 32-byte alignment of `Bp`, `Sp`, `BBp` was for the AVX2 code only, which is
     not compiled.
  2. `NC_CT_DECLASSIFY(pk_seedA, 16)` in key generation: `seed_A` is the first part of the public
     key (`docs/CT_DECLASSIFICATIONS.md`, section "FrodoKEM").
- Build (`CMakeLists.txt`): portable `FAST_GENERIC` code, standalone AES (`aes_c.c`, no
  OpenSSL), `NIX` alignment macros, architecture macro only for the byte-order fallback (GCC and
  Clang define `__BYTE_ORDER__`). The parameter-set code is compiled six times (OBJECT libraries
  `nc_frodokem_obj_<n>_<aes|shake>`, with `_AES128_FOR_A_` or `_SHAKE128_FOR_A_`); `util.c`,
  FIPS 202, AES and the RNG shim once.
- Symbol namespacing via the force-included `nc_frodokem_namespace.h`: upstream's per-set names
  (suffix `_Frodo<n>`) become `nc_frodokem_<n>_<aes|shake>_*`, the shared ones `nc_frodokem_*`.
  `randombytes()` is `nc_frodokem_randombytes()` in `nc_frodokem_rng.c`, which calls
  `nc_randombytes()`.
- `nc_frodokem_api.c` maps `crypto_kem_keypair/enc/dec_Frodo<n>` to the library API, checks the
  sizes of `include/nc_frodokem.h` against upstream's `api_frodo<n>.h` at compile time, and wipes
  the outputs when an upstream function fails.

## Constant-time
- What is secret: the RNG output, `s`, `seedSE`, the matrices `S`, `E`, `S'`, `E'`, `E''`, `mu`,
  `k`, the shared secret and the comparison result of decapsulation. Public: `seed_A`, `pk`,
  `pkh`, the ciphertext with its salt.
- Upstream code: noise sampling compares with the CDF table by subtraction and shift, without a
  branch or a secret index (`noise.c`); the matrix products are plain 16-bit arithmetic; packing
  loops only on public lengths; decapsulation always re-encrypts, compares `B'`/`C` with the
  recomputed ones by OR-ing differences (`ct_verify`) and selects `k'` or `s` with a mask
  (`ct_select`). The table-based AES only ever runs with the public `seed_A` as key and public
  indices as plaintext.
- Harness targets: `tests/ct/ct_check.c` `frodokem_<n>_<aes|shake>` (all six sets: keygen,
  encaps, decaps of a valid and of a modified ciphertext, under Valgrind memcheck in
  `.github/workflows/ct-evidence.yml`); `tests/ct/dudect.c` `frodokem_640_shake_decaps` (fixed
  ciphertext, valid for key 0, implicitly rejected for the others); `tests/ct/ct_audit.c`
  `frodokem_640_aes`, `frodokem_640_shake`. Results: `docs/CT_EVIDENCE.md`, section "FrodoKEM".
- No BINSEC driver (follow-up; `src_rust/ct_binsec`).

## Stack / heap
Measured with `-fstack-usage` (MinGW-w64 GCC 13.2, `-O3`, x86-64) after the change above: the
largest frames are `frodo_mul_add_sa_plus_e` with 43,440 bytes (FrodoKEM-1344-AES; it holds 8 rows
of A and their AES input), 31,664 (976-AES), 21,792 (1344-SHAKE), 20,912 (640-AES); the KEM
functions themselves need at most 1,088 bytes (1344 decapsulation), SHAKE about 700. The deepest
path, `decaps` -> `frodo_mul_add_sa_plus_e` -> AES, therefore needs below 50 KB. Heap per call:
FrodoKEM-1344 key generation 64,512 bytes, encapsulation 107,872, decapsulation 150,880
(the workspace structures; FrodoKEM-640: 30,720 / 50,856 / 71,336).

## KAT status
`tests/test_frodokem.c` (ctest `frodokem`) regenerates the upstream files
`FrodoKEM/KAT/PQCkemKAT_{19888,31296,43088}[_shake].rsp` with the NIST AES-256 CTR_DRBG (portable
AES-256, test-only) installed via `nc_randombytes_set_hook()`, as upstream's
`PQCtestKAT_kem<n>[_shake].c`:
- the first 2 vectors per set are compared field by field (seed/pk/sk/ct/ss) against
  `tests/kat/frodokem/PQCkemKAT_<sk>[_shake].rsp`, trimmed copies (first 16 lines) of the upstream
  files, which are 7.9 to 17.3 MB each;
- all 100 vectors per set are compared through the SHA-256 of the regenerated .rsp text with the
  SHA-256 of the upstream file (LF line endings, as in the upstream repository):

  | upstream file | SHA-256 |
  |---|---|
  | `PQCkemKAT_19888.rsp` (640-AES) | `ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4` |
  | `PQCkemKAT_19888_shake.rsp` | `712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d` |
  | `PQCkemKAT_31296.rsp` (976-AES) | `d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd` |
  | `PQCkemKAT_31296_shake.rsp` | `e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0` |
  | `PQCkemKAT_43088.rsp` (1344-AES) | `1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34` |
  | `PQCkemKAT_43088_shake.rsp` | `05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd` |

  The trimmed copies: `PQCkemKAT_19888.rsp` `1b89dcd9517c842e7c30b90e59dc07b27c67adb589b5fcdbf4fe9ce5e72562e7`,
  `PQCkemKAT_19888_shake.rsp` `996519820faa2c47c0b0e30588f01a4a3f2eb7f37f984f1a28dab37dddadedbc`,
  `PQCkemKAT_31296.rsp` `54bdcb155d6f7b45dd462072b8a7404ea5c4d7d0ec20c2390b00b6d6a51a00c2`,
  `PQCkemKAT_31296_shake.rsp` `542d09280cdcbe10251c6c47426e1b6a7b7b7181a035a77ede740c0bdd0c5722`,
  `PQCkemKAT_43088.rsp` `fc1e48bb56b6db6b95fa3fc20d3127666a865adbea1f78a9f100765cce736507`,
  `PQCkemKAT_43088_shake.rsp` `74b77cae1d00d3b9f549885b4308371ca36f0ab71b8d2db521d9cd68734bfa28`.
- Also 3 round trips per set; implicit rejection for a modified ciphertext body and a modified
  salt, each compared with `F(ct || s)` computed in the test; a modified secret matrix; RNG
  failure (keypair and encaps draw exactly once; on failure they return an error and zeroed
  outputs).

## Notes for callers
- There is no input validation to do: keys and ciphertexts are fixed-length byte strings, the C
  functions take no lengths, and the buffers must have the sizes of `nc_frodokem.h`.
- The secret key contains the public key (`s || pk || S || H(pk)`).
- FrodoKEM is slow and large compared with ML-KEM: keys and ciphertexts of 10 to 43 KB, and the
  matrix A (N x N, N = 640/976/1344) is regenerated in every operation. The AES sets use the
  portable byte-wise AES of upstream (no AES-NI in this build); on processors without SHAKE
  acceleration the SHAKE sets are usually as fast or faster.
- No TLS or other protocol code points for FrodoKEM are standardised; the OpenSSL provider and the
  rustls integration do not offer it.
