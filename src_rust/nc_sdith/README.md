# nc_sdith

Native Rust port of **SDitH** (Syndrome Decoding in the Head), round-3 "v3" (VOLE-in-the-head)
signature scheme, as integrated in the C library (`../../src/sdith`, upstream tag v3.0.0,
portable reference path plus the library's constant-time changes). No FFI,
`#![forbid(unsafe_code)]`, the only dependency is `nc_common`.

## What is ported

All twelve parameter sets of `include/nc_sdith.h`, one module each, with `keypair()`,
`sign(msg, sk)`, `verify(sig, msg, pk)` and `PUBLICKEYBYTES` / `SECRETKEYBYTES` / `BYTES`:

| module | pk | sk | sig | cipher | XOF | proof of work |
|---|---|---|---|---|---|---|
| `cat1_short` / `cat1_short_cipherpow` | 70 | 147 | 3721 / 3721 | AES-128 | SHAKE128 | SHAKE / AES-128 |
| `cat1_fast` / `cat1_fast_cipherpow`   | 70 | 147 | 4914 / 4643 | AES-128 | SHAKE128 | SHAKE / AES-128 |
| `cat3_short` / `cat3_short_cipherpow` | 98 | 208 | 8484 / 8484 | Rijndael-256 | SHAKE256 | SHAKE / Rijndael-256 |
| `cat3_fast` / `cat3_fast_cipherpow`   | 98 | 208 | 10852 / 10452 | Rijndael-256 | SHAKE256 | SHAKE / Rijndael-256 |
| `cat5_short` / `cat5_short_cipherpow` | 132 | 275 | 15147 / 15147 | Rijndael-256 | SHAKE256 | SHAKE / Rijndael-256 |
| `cat5_fast` / `cat5_fast_cipherpow`   | 132 | 275 | 19144 / 19144 | Rijndael-256 | SHAKE256 | SHAKE / Rijndael-256 |

"Rijndael-256" is Rijndael with a 256-bit block and a 256-bit key (14 rounds); category 3
pads its 192-bit seeds and salts with 64 zero bits. The cipher is used for the GGM tree, the
leaf commitments, the VOLE PRG, the public-matrix PRG, the key-generation PRG and (in the
`_cipherpow` sets) the proof of work.

Randomness: `keypair` and `sign` each draw `2 * lambda / 8` bytes from
`nc_common::randombytes` in a single call, in the order of the C wrapper
(`pk seed | sk seed`, `salt | GGM root seed`), so the NIST KATs are reproduced.

Source layout: `params.rs` (parameter sets, derived sizes), `cipher.rs` (AES-128 and
Rijndael-256), `field.rs` (GF(2^128), GF(2^192), GF(2^256)), `rsd.rs` (key generation, public
matrix), `vole.rs` (GGM tree, VOLE, consistency check, proof of work), `piop.rs` (mux
circuits), `sign.rs` (keygen / sign / verify).

## Differences from the C code (outputs are identical)

- The block ciphers are implemented in this crate (`nc_common::aes` has no Rijndael-256 and
  no multi-key batch interface). Same technique as `src/sdith/ct/ct_rijndael.c`: 64 state
  bytes per batch, BearSSL `ortho` + Boyar-Peralta bitsliced S-box, ShiftRows as a public
  byte permutation, SWAR MixColumns; no tables. Key schedules of up to 16 keys share one
  S-box evaluation per step.
- No scratch-space arithmetic: buffers are `Vec`s. Tree nodes and leaves are processed in
  batches of 16 instead of 4; the order of every hash input is unchanged.
- Field multiplication is the word-level carry-less product for all three fields (the C
  reference uses a bit loop for GF(2^128)); `sum_pow2` / `echelon_pow2` accumulate the shifted
  operands and reduce once. The field inverse (verifier only, public input) is computed as
  `a^(2^lambda - 2)` instead of the extended Euclid of the C code.
- The bit-matrix transposition uses the naive definition (fixed access pattern).
- If the 32-bit proof-of-work counter space is exhausted, `sign` returns `NcError::Internal`
  (the C library returns an error as well; upstream aborted the process). An all-zero
  `delta0` advances the counter, as in the C library. Neither is reached in practice.
- The 4-way Keccak of upstream is not needed: the per-repetition commitment hashes are
  independent SHAKE instances.

## Constant time

The structure of the C code is kept: the cipher is bitsliced (GGM seeds are cipher keys),
`mask_lt` / `mask_eq` / `div_rem_u32` are the branch-free versions with
`nc_common::ct::value_barrier_u64`, the syndrome is computed with both arms and masks, the
solution is encoded with public offsets, and the prover's mux circuit uses mask products for
the secret control bits. The declassification points are those of the C code and are marked
`// public: ...` in the source: the rejection flag of the position sampler, the salt,
`hash_aux`, `hash_lines`, `hash_piop` and everything derived from `hash_piop` (proof-of-work
counter, `delta0`, hidden-leaf indexes, GGM opening). Secret temporaries are wiped with
`nc_common::ct::memzero` / `wipe` (best effort in safe Rust). Verification handles public
data only and is not constant time.

**The Rust port has NOT been checked with Valgrind or dudect.** Shifts by secret amounts
(solution encoding) and 64-bit multiplications (carry-less products, MixColumns) are assumed
to be constant time on the target, as in the C library.

## Tests

`tests/kat.rs`, run with `cargo test --release -p nc_sdith`:

- KAT: the vectors of `../../tests/kat/sdith/*.rsp` (first 10 records of the NIST KAT files
  for category 1, first 5 records for categories 3 and 5), with the NIST AES-256 CTR_DRBG:
  pk, sk and signature are compared byte for byte and the KAT signature is verified.
  Status: all 12 parameter sets match (4 x 10 + 8 x 5 = 80 vectors).
- Per set: round trip, empty message, tampered message / signature / public key, wrong
  lengths (truncated, halved, empty, extended), foreign key; malformed signatures (all-zero,
  all-ones, pseudo-random, valid proof-of-work trailer with a pseudo-random body) are
  rejected without a panic; a failing RNG gives `NcError::Rng`; keypair / sign / verify run
  on a thread with a 1 MB stack (all buffers of the scheme are heap `Vec`s; no global state).
- Unit tests: AES-128 against FIPS-197 and `nc_common::aes`, batch consistency of
  Rijndael-256, field arithmetic against a bit-serial reference.
