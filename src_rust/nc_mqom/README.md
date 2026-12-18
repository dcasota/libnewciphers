# nc_mqom

Native Rust port of **MQOM v3.0.0** ("MQ on my Mind", NIST additional-signatures round 3), the
MPC-in-the-head / VOLE-in-the-head signature scheme based on the multivariate quadratic problem,
as integrated in libnewciphers (`../../src/mqom`, public API `../../include/nc_mqom.h`).

No FFI, `#![forbid(unsafe_code)]`, depends only on `nc_common`.

## Parameter sets

All six sets of the C header are ported, one module each:

| module                | field  | trade-off | BLC              | pk | sk | sig  |
|-----------------------|--------|-----------|------------------|----|----|------|
| `cat1_gf16_fast_ct`   | GF(16) | fast      | correlated trees | 64 | 96 | 3316 |
| `cat1_gf16_fast_ot`   | GF(16) | fast      | one tree         | 64 | 96 | 3316 |
| `cat1_gf16_short_ct`  | GF(16) | short     | correlated trees | 64 | 96 | 2932 |
| `cat1_gf16_short_ot`  | GF(16) | short     | one tree         | 64 | 96 | 2932 |
| `cat1_gf2_shorter_ct` | GF(2)  | shorter   | correlated trees | 52 | 72 | 2492 |
| `cat1_gf2_shorter_ot` | GF(2)  | shorter   | one tree         | 52 | 72 | 2492 |

API per module: `keypair() -> Result<(pk, sk), NcError>`, `sign(msg, sk) -> Result<Vec<u8>, NcError>`
(detached, fixed size), `verify(sig, msg, pk) -> bool`, constants `PUBLICKEYBYTES`,
`SECRETKEYBYTES`, `BYTES`.

## What is ported

- KeyGen, Sign and Verify of the C default code path (`Sign_default` / `Verify_default`,
  `BLC_KEEP_ALL_TREES_IN_MEMORY`, `piop_default`), with the same order of `randombytes` calls
  (keypair: `seed_x`, `mseed_eq`; sign: `mseed`, `salt`).
- Both BLC variants: correlated small GGM trees (CT) and the single large GGM tree with
  `T_open`-bounded openings (OT), including the challenge grinding (AES proof of work and, for
  OT, the opening-size rejection).
- Symmetric primitives: SHAKE128 as XOF, and **AES-128** for everything block-cipher based
  (GGM `SeedDerive`, `SeedCommit`, `SeedExpand`, the `ExpandEquations` PRG, the grinding). All
  category-1 sets have a 16-byte seed, so only AES-128 is needed; it comes from
  `nc_common::aes` (bitsliced, table-free). Rijndael-256 is only used by the category 3/5 sets,
  which the C library does not build, so it is not part of this crate.
- Fields: GF(2) and GF(16) base fields, GF(256) and GF(256^2) extension fields, mask-based
  like the C `FIELDS_REF` backend. Extension elements are held as `u16`; GF(256) is treated as
  the subfield of GF(256^2), so one multiplication routine serves both.

Parameters are a run-time `Params` struct (the C code compiles each set separately).

## What is not ported

- The alternative C code paths that give the same output: `Sign_memopt` / `Verify_memopt`,
  the memory-optimised BLC / PIOP / tree walks, the bitsliced PIOP, the pre-signature API
  (`sign_pre.c`), the streaming verifier (`verify_stream_*.c`). The public C API
  (`nc_mqom.h`) does not expose them.
- The x2/x4/x8 batched AES and Keccak variants: they are speed optimisations with identical
  output. The port batches AES calls that share a key through `Aes::encrypt_blocks`.
- `crypto_sign` / `crypto_sign_open` (attached signatures): not in `nc_mqom.h`.

## Constant time

The structure of the C `_ct`-clean build is kept: field arithmetic uses masks (no tables, no
secret-dependent branches or indices), secret seeds only pass through the bitsliced AES as
plaintext (all AES keys are public tweaked salts, public seeds or Fiat-Shamir output), and
secret buffers (trees, leaf seeds, shares, the lifted secret) are wiped on drop.
Declassification points are the ones of the C code, commented `// public:` in the source: the
salt, `mseed_eq` / the public-key prefix of `sk`, the Fiat-Shamir digest `sig_id` and what is
derived from it (grinding nonce, challenge `i_star`, the opened paths), and the published
`delta_x` / `alpha1`. Verification only handles public data.

The Rust port has **not** been checked with Valgrind or dudect, and safe Rust only offers
best-effort barriers against optimizer-introduced leaks and for wiping memory.

## Tests

`tests/kat.rs` (run in `--release`): for every parameter set
- `kat`: all 3 vectors of `../../tests/kat/mqom/PQCsignKAT_<ps>.rsp` (NIST AES-256 CTR_DRBG
  seeded as in `tests/test_mqom.c`): `pk`, `sk` and the signature match byte for byte and the
  signature verifies;
- `roundtrip_and_tamper`: sign/verify, empty message, modified message, modified signature
  (digest, salt, nonce, opening), wrong public key, wrong lengths;
- `sizes`: the constants equal those of `nc_mqom.h`.

Status: **all 18 tests pass; 18/18 KAT vectors (3 per set) reproduced bit-exactly.**

    CARGO_TARGET_DIR=target-mpc cargo test -j 2 --release -p nc_mqom
