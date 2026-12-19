# nc_mayo: MAYO in Rust

Native Rust port of `../../src/mayo` (MAYO-C, NIST additional signatures round 3, portable "opt"
build with the generic arithmetic backend). Safe Rust only (`#![forbid(unsafe_code)]`), no FFI,
depends only on `nc_common`.

## What is ported

| Module | Set | Level | pk | sk | sig |
|---|---|---|---:|---:|---:|
| `mayo_1` | MAYO-1 | 1 | 1456 | 24 | 464 |
| `mayo_2` | MAYO-2 | 1 | 2928 | 24 | 239 |
| `mayo_3` | MAYO-3 | 3 | 2986 | 32 | 681 |
| `mayo_5` | MAYO-5 | 5 | 5554 | 40 | 964 |

Every module offers the API of `include/nc_mayo.h`: `keypair()`, `sign(msg, sk)`,
`verify(sig, msg, pk)`, and the constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`.
Signatures are detached and of fixed length. All four sets share one implementation driven by
a parameter struct (`params::Params`); `generic::{keypair, sign, verify}` take it as an argument.

This is the round-3 MAYO of the vendored upstream commit: the whipping schedules (`whip_pos`),
the reduction tails `f_tail` and the hash-derived linear term `lambda` (AES-128 over explicit
counter blocks) are all ported. `P1`/`P2` are expanded from the public seed with AES-128-CTR
(`nc_common::aes`, 32-bit big-endian counter, zero nonce). Signing follows the fused
"expand without L, sign implicitly" path that `nc_mayo_<ps>_sign` uses.

## Differences from the C library

- Buffers are `Vec<u8>` / slices; a secret key, public key or signature of the wrong length is
  reported (`NcError::InvalidLength` from `sign`, `false` from `verify`).
- The expanded-key API of upstream (`mayo_expand_sk`, `mayo_sign_signature_esk`,
  `mayo_verify_epk`, attached `sign`/`open`) is not part of `include/nc_mayo.h` and is not ported.
- Heap buffers instead of the large stack arrays; the C code reuses the matrix `A` as scratch
  for `vPv`, here they are separate buffers. Outputs are identical.
- Big-endian handling of the C code is not needed: limbs are converted with `from_le_bytes`.

## Constant time

Same structure as the C code: nibble-sliced GF(16) arithmetic without tables (`mul_table`
packs the four multiples into a word, no memory lookup), the constant-time echelon form `EF`
with masked pivot search / row copy / elimination, and the masked back substitution of
`sample_solution`. The only secret-derived value that is made public is the one-bit
`rank_ok` verdict of `sample_solution` (restart with the next counter), marked
`// public: ...`. `seed_pk` and the salt are public by design. The bins of `calculate_ps_sps`
are indexed by the signature and are used in verification only. Secret temporaries are wiped
with `nc_common::ct`.

**The Rust port has NOT been checked with Valgrind or dudect.** Wiping and value barriers rely
on `std::hint::black_box`, which is best effort.

## Tests

`CARGO_TARGET_DIR=target-mv cargo test -j 2 --release -p nc_mayo` (from `src_rust/`), about 12 s.

- KAT: `tests/kat/mayo/PQCsignKAT_{24_MAYO_1,24_MAYO_2,32_MAYO_3,40_MAYO_5}.rsp` (3 vectors each,
  the same files as `tests/test_mayo.c`): the NIST CTR_DRBG is seeded, the key pair and the
  signature are generated, and pk, sk and `sm = sig || msg` are compared byte for byte; the
  signature is verified. **All 4 sets pass, 3/3 vectors each.**
- **Full KAT, all 4 sets, 100 vectors each**: the complete `.rsp` text is regenerated in memory and
  its SHA-256 is compared with the SHA-256 of upstream's KAT file (`tests/kat/mayo/SHA256SUMS`).
  **All 4 digests match.**
- All sets on a thread with a 256 KB stack.
- Round trip x5 per set with modified message, modified signature, short and long signature,
  wrong key lengths, wrong public key.
- 48 signatures with one key per set (exercises the restart of the solver).
- `rng_failure`, all 4 sets: a failing RNG (`nc_common::set_randombytes_try_hook`) makes `keypair` and
  `sign` return `NcError::Rng` on their single request; `verify` never asks for randomness.
