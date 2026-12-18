# FAEST in libnewciphers

FAEST is a VOLE-in-the-head signature scheme whose security rests on AES (or Even-Mansour
built from AES). NIST advanced it to round 3 of the Additional PQC Signatures process
(NIST IR 8610).

## Upstream

- Source: the NIST round-3 ("tweaked") submission package `FAEST_round3.zip`,
  https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/FAEST_round3.zip
  (SHA-256 `cd3d2228db4244a825e8931daf90c1ca6f795184339358f1b32c4f14fd64bc48`). This repo copies
  `Reference_Implementation/faest_<ps>/`.
- The package matches faest-ref tag `v3.0.0` (commit `ebefcbd8adda5faf447ef3dba5103794d17b4281`,
  2026-08-31, FAEST specification v3.0) at https://github.com/faest-sign/faest-ref. The package
  ships the files that faest-ref generates at build time (`parameters.h`, `faest_aes_*.c`,
  `faest_<ps>.c/.h`, `tables/`), so you don't need meson or the table generator to build it.
- Homepage: https://faest.info
- License: MIT (`LICENSE` and `AUTHORS` are copied from faest-ref). The NIST `rng.c` is not used.
  `tests/test_faest.c` has its own CTR_DRBG.
- faest-ref has newer releases on the same v3.0 spec (v3.0.1 to v3.0.4, up to 2026-12-10). They add
  speed-ups, extra clearing of secrets and bug fixes. This repo has not taken them, because they
  only build through meson-generated files. It uses the frozen round-3 package, which matches the
  official KATs.

## Parameter sets

Every set is built from the same shared core, which selects parameters at runtime through
`instances.c`.

| API suffix | Name | Level | pk | sk | sig |
|---|---|---|---|---|---|
| `128s` | FAEST-128s | L1 | 32 | 32 | 4066 |
| `128f` | FAEST-128f | L1 | 32 | 32 | 5170 |
| `192s` | FAEST-192s | L3 | 48 | 40 | 9410 |
| `192f` | FAEST-192f | L3 | 48 | 40 | 11738 |
| `256s` | FAEST-256s | L5 | 48 | 48 | 16626 |
| `256f` | FAEST-256f | L5 | 48 | 48 | 20856 |
| `em_128s` | FAEST-EM-128s | L1 | 32 | 32 | 3466 |
| `em_128f` | FAEST-EM-128f | L1 | 32 | 32 | 4170 |
| `em_192s` | FAEST-EM-192s | L3 | 48 | 48 | 7874 |
| `em_192f` | FAEST-EM-192f | L3 | 48 | 48 | 9818 |
| `em_256s` | FAEST-EM-256s | L5 | 64 | 64 | 14554 |
| `em_256f` | FAEST-EM-256f | L5 | 64 | 64 | 18084 |

The API lives in `include/nc_faest.h`. Each set has `nc_faest_<ps>_keypair`, `nc_faest_<ps>_sign`
(detached) and `nc_faest_<ps>_verify`. Signatures have a fixed length.

## Changes from upstream

- `upstream/` holds the shared reference sources, `sha3/` (XKCP opt64 Keccak in plain C),
  `tables/` and `faest_<ps>.c/.h` for all 12 sets. These files are unmodified except `aes.c` /
  `aes.h`: upstream's optional OpenSSL (`HAVE_OPENSSL`, EVP AES-ECB) backend for the seed-expansion
  PRG was removed. This library never builds it (no OpenSSL dependency); the AES-128/192/256 key
  sizes there are fixed by the FAEST parameter sets. The Windows CNG and portable C paths are
  untouched, so outputs and KATs are identical.
- Dropped: `randomness.c`, `crypto_sign.c/.h`, `api.h`, the `Makefile`, `NIST-KATs/` and `tests/`.
  `nc_faest.c` provides `rand_bytes()` on top of `nc_randombytes()`, plus the libnewciphers API.
- Namespacing: `nc_faest_namespace.h` is force-included into every object (`-include`). It renames
  every non-static upstream symbol to `nc_faest_<name>`. Examples: `faest_128s_sign` becomes
  `nc_faest_faest_128s_sign`, and Keccak/AES/field helpers become `nc_faest_KeccakP1600_*`,
  `nc_faest_aes128_init_round_keys` and so on. The header was generated from `nm` output.
- Portable build: no `HAVE_CONFIG_H`, `HAVE_AESNI`, `HAVE_AVX2`, `HAVE_SSE2` or `HAVE_OPENSSL`.
  On `_WIN32`, upstream `aes.c` uses Windows CNG (BCrypt) AES-ECB for its seed-expansion PRG,
  which is upstream's own default. Every other platform uses the built-in C AES. `bcrypt` is
  linked on Windows. Field arithmetic uses GCC vector extensions, so `-Wno-psabi` is set.

## KAT status

`tests/test_faest.c` runs the NIST AES-256 CTR_DRBG, with a portable AES in the test only. It
regenerates the first 2 records of `KAT/faest_<ps>/PQCsignKAT_faest_<ps>.rsp` from the round-3
package for all 12 parameter sets, and compares their SHA-256 with that of the same prefix of the
official files. **All 12 match.** Round-trip and tamper tests pass: altered message, altered
signature, truncated signature and wrong public key are all rejected.

## Caveats

- This is the reference implementation, and it is slow: the test takes about 60 to 80 s for all
  12 sets on x86-64 with `-O2`.
- Upstream `faest_<ps>_keygen` ignores the return value of `rand_bytes()`. If the RNG fails,
  keygen still returns success.
- See "Constant-time" below.

## Constant-time

`tests/ct/ct_check faest_128s|faest_128f|faest_em_128s` (Valgrind/ctgrind, RNG output and secret
key poisoned) is clean. With `-DNC_CT_TESTING=ON` the CMake file defines upstream's `WITH_VALGRIND`,
which maps upstream's own `faest_declassify()` (`macros.h`) to `VALGRIND_MAKE_MEM_DEFINED`. No new
declassification was added; upstream's are all public by design:
- keygen restart flag `done` (rejects AES keys whose first two bits are both 1; only reveals that a
  discarded key was rejected);
- OWF input and OWF output (together = the public key);
- `chall_3`, the Fiat-Shamir challenge that is written into the signature. Grinding
  (`check_challenge_3`), `decode_all_chall_3`, and every index used by `bavc_open` (`pos_in_tree`,
  the tree walk, the `faest_mempcpy` offsets) are functions of `chall_3`, so the signing loop and
  the BAVC opening only branch/index on public data.

AES: the portable C AES in `aes.c` (used for the OWF and, on non-Windows platforms, also for the
seed-expansion PRG) computes the S-box arithmetically (`bf8_inv` = x^254 via masked shift-and-add
GF(2^8) multiplications) without tables or secret branches, so non-Windows builds are constant time
too; no replacement was needed. On Windows the PRG uses BCrypt AES (CNG, AES-NI backed). Division
and modulo in the core only appear on public loop indices and sizes.
