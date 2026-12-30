# nc_frodokem

Native Rust port of `../../src/frodokem`: FrodoKEM, the KEM built on the plain (unstructured)
Learning With Errors problem, in its standard (salted) form of ISO/IEC 18033-2:2006/Amd 2:2026 and
draft-longa-cfrg-frodokem. The C library vendors the official FrodoKEM implementation
PQCrypto-LWEKE v1.1 (commit `c62e52498779ef52d567e0d65f9fa5cf808c7c8c`); this crate ports its
portable FAST_GENERIC code (`kem.c`, `frodo_macrify.c` without AVX2, `noise.c`, `util.c`). No FFI,
`#![forbid(unsafe_code)]`, depends only on `nc_common` (SHAKE128/256, AES-128, `randombytes`).

## Ported (all parameter sets of `include/nc_frodokem.h`)

| Module | NIST level | A from | `PUBLICKEYBYTES` | `SECRETKEYBYTES` | `CIPHERTEXTBYTES` | `BYTES` |
|---|---|---|---|---|---|---|
| `nc_frodokem::frodokem_640_aes` | 1 | AES-128 | 9616 | 19888 | 9752 | 16 |
| `nc_frodokem::frodokem_640_shake` | 1 | SHAKE128 | 9616 | 19888 | 9752 | 16 |
| `nc_frodokem::frodokem_976_aes` | 3 | AES-128 | 15632 | 31296 | 15792 | 24 |
| `nc_frodokem::frodokem_976_shake` | 3 | SHAKE128 | 15632 | 31296 | 15792 | 24 |
| `nc_frodokem::frodokem_1344_aes` | 5 | AES-128 | 21520 | 43088 | 21696 | 32 |
| `nc_frodokem::frodokem_1344_shake` | 5 | SHAKE128 | 21520 | 43088 | 21696 | 32 |

Each module has `keypair() -> Result<(pk, sk), NcError>`, `encaps(pk) -> Result<(ct, ss), NcError>`
and `decaps(ct, sk) -> Result<ss, NcError>`. `keypair` asks `nc_common::randombytes` once for
s || seed_SE || z, `encaps` once for mu || salt, like the C code, so the outputs match for the same
random bytes. `decaps` uses implicit rejection: an invalid ciphertext of the right length gives
F(ct || s), not an error. A public key, ciphertext or secret key of the wrong length gives
`NcError::InvalidLength` (the C API has no lengths). The ephemeral eFrodoKEM variants are not
part of libnewciphers (`../../src/frodokem/README.md`).

## Layout

`params.rs` (the six parameter sets and the CDF tables), `kem.rs` (generation of A, the matrix
products, the error sampler, packing, encoding, key generation, encapsulation, decapsulation).
One generic implementation takes the parameter set as a value (C compiles the sources six times).
The matrices are on the heap; the A matrix is generated one row at a time.

Generation of A: AES-128 with key seed_A over the blocks (i, j, 0, ..., 0) for the `-AES` sets,
SHAKE128(i || seed_A) per row for the `-SHAKE` sets. seed_A and A are public. The AES is
`nc_common::aes::Aes`, the bitsliced constant-time AES of the port (the C library uses upstream's
table-based AES, which is correct there because the key and the inputs are public).

## Constant time

The port keeps the constant-time structure of the C code: the error sampler compares a 15-bit
value with the CDF table by the sign bit of a difference (no branch, no index by a secret), the
matrix products and the packing have loops whose bounds depend only on the parameter set, the
comparison of the re-encrypted B'', C' with the ciphertext folds every difference into one word,
and the choice between k' and s is `nc_common::ct::ct_cmov` under a mask from
`ct_is_zero_u64` behind `value_barrier_u64`. Secret temporaries are wiped with the best-effort
`nc_common::ct::memzero` / `wipe`. The Rust port has NOT been checked with Valgrind or dudect
(the C code is, with `tests/ct/ct_check`).

## Tests (`cargo test --release -p nc_frodokem`)

Known-answer test as in `../../tests/test_frodokem.c`: the NIST AES-256 CTR_DRBG seeded with
00..2F gives 100 seeds; for each seed `keypair`, `encaps` and `decaps` run under the DRBG. The
first 2 vectors of each set are compared field by field with
`../../tests/kat/frodokem/PQCkemKAT_<sk>[_shake].rsp` (trimmed copies of the upstream files), all
100 through the SHA-256 of the regenerated `.rsp` text; the test reads that reference digest
from `tests/test_frodokem.c` and does not contain it.

Also: round trips; tampered ciphertexts (in c1, c2 and the salt) give exactly F(ct || s); a
wrong secret matrix gives a different key; length checks; the `randombytes` request pattern; RNG
failure; all six sets on a thread with a 128 KiB stack.

## Not ported

The AVX2 / AES-NI code and the reference matrix code of upstream (not in the C library either),
and eFrodoKEM.
