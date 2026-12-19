# nc_mqom

Native Rust port of **MQOM v3.0.0** ("MQ on my Mind", NIST additional-signatures round 3), the
MPC-in-the-head / VOLE-in-the-head signature scheme based on the multivariate quadratic problem,
as integrated in libnewciphers (`../../src/mqom`, public API `../../include/nc_mqom.h`).

No FFI, `#![forbid(unsafe_code)]`, depends only on `nc_common` (`nc_rijndael256` is a
dev-dependency, used as the reference in a unit test).

## Parameter sets

All 18 sets of the C header (= all instances of the specification) are ported, one module
each:

| module (`_ct` / `_ot`)     | cat | field  | trade-off | cipher / XOF             | pk  | sk  | sig `_ct` / `_ot` |
|----------------------------|-----|--------|-----------|--------------------------|-----|-----|-------------------|
| `cat1_gf16_fast_{ct,ot}`   | 1   | GF(16) | fast      | AES-128 / SHAKE128       | 64  | 96  | 3316 / 3316       |
| `cat1_gf16_short_{ct,ot}`  | 1   | GF(16) | short     | AES-128 / SHAKE128       | 64  | 96  | 2932 / 2932       |
| `cat1_gf2_shorter_{ct,ot}` | 1   | GF(2)  | shorter   | AES-128 / SHAKE128       | 52  | 72  | 2492 / 2492       |
| `cat3_gf16_fast_{ct,ot}`   | 3   | GF(16) | fast      | Rijndael-256* / SHAKE256 | 96  | 144 | 7564 / 7660       |
| `cat3_gf16_short_{ct,ot}`  | 3   | GF(16) | short     | Rijndael-256* / SHAKE256 | 96  | 144 | 6556 / 6556       |
| `cat3_gf2_shorter_{ct,ot}` | 3   | GF(2)  | shorter   | Rijndael-256* / SHAKE256 | 78  | 108 | 5932 / 5890       |
| `cat5_gf16_fast_{ct,ot}`   | 5   | GF(16) | fast      | Rijndael-256 / SHAKE256  | 128 | 192 | 13540 / 13380     |
| `cat5_gf16_short_{ct,ot}`  | 5   | GF(16) | short     | Rijndael-256 / SHAKE256  | 128 | 192 | 12100 / 11716     |
| `cat5_gf2_shorter_{ct,ot}` | 5   | GF(2)  | shorter   | Rijndael-256 / SHAKE256  | 104 | 144 | 10836 / 10804     |

`_ct` = correlated trees, `_ot` = one tree. Rijndael-256 = 256-bit block and key; (*) category 3
pads its 192-bit keys and plaintexts with 64 zero bits and truncates the ciphertext.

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
- Symmetric primitives (`sym.rs`): SHAKE128 (category 1) or SHAKE256 (categories 3 and 5) as
  XOF, and one lambda-bit block cipher for everything block-cipher based (GGM `SeedDerive`,
  `SeedCommit`, `SeedExpand`, the `ExpandEquations` PRG, the grinding): **AES-128** from
  `nc_common::aes` for category 1, **Rijndael-256-256** for category 5, and Rijndael-256-256
  with zero-padded 192-bit keys / plaintexts and truncated ciphertexts for category 3 (as
  `enc_local.h`). Rijndael-256 is `rijndael.rs`, the bitsliced implementation of `nc_sdith`
  (BearSSL `ortho` + Boyar-Peralta S-box, 64 state bytes per batch), checked against
  `nc_rijndael256` in a unit test. Both ciphers are bitsliced and table-free.
- Fields: GF(2) and GF(16) base fields, GF(256) and GF(256^2) extension fields, mask-based
  like the C `FIELDS_REF` backend. Extension elements are held as `u16`; GF(256) is treated as
  the subfield of GF(256^2), so one multiplication routine serves both.

Parameters are a run-time `Params` struct (the C code compiles each set separately); seed,
salt and digest sizes are derived from the security parameter.

Large buffers (GGM trees, leaf commitments, expanded leaves, the MQ system) are `Vec`s on the
heap; the public functions run on a thread with a 1 MB stack (tested for all 18 sets). There is
no global state. A failing random number generator is reported as `NcError::Rng`.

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
secret-dependent branches or indices), secret seeds only pass through the bitsliced AES /
Rijndael-256 as plaintext (all cipher keys are public tweaked salts, public seeds or
Fiat-Shamir output), and
secret buffers (trees, leaf seeds, shares, the lifted secret) are wiped on drop.
Declassification points are the ones of the C code, commented `// public:` in the source: the
salt, `mseed_eq` / the public-key prefix of `sk`, the Fiat-Shamir digest `sig_id` and what is
derived from it (grinding nonce, challenge `i_star`, the opened paths), and the published
`delta_x` / `alpha1`. Verification only handles public data.

The Rust port has **not** been checked with Valgrind or dudect, and safe Rust only offers
best-effort barriers against optimizer-introduced leaks and for wiping memory.

## Tests

`tests/kat.rs` (run in `--release`): for every parameter set
- `kat`: the 10 vectors of `../../tests/kat/mqom/PQCsignKAT_<ps>.rsp` (the first 10 official
  round-3 vectors; NIST AES-256 CTR_DRBG seeded as in `tests/test_mqom.c`): `pk`, `sk` and the
  signature match byte for byte and the signature verifies;
- `roundtrip_and_tamper`: sign/verify, empty message, modified message, one modified bit in
  every signature field (digest, salt, nonce, opening), wrong public key, wrong lengths
  (truncated, halved, empty, extended signature; short or empty keys);
- `garbage_signatures`: all-zero, all-ones and pseudo-random signatures, and a valid header
  followed by a pseudo-random opening or tail, are rejected without a panic;
- `rng_failure`: a failing RNG makes `keypair` and `sign` return `NcError::Rng`;
- `rng_failure_each_request`: the same when the first or the second of the two `randombytes`
  requests of `keypair` (seed_x, mseed_eq) and of `sign` (mseed, salt) fails; `verify` never asks
  for randomness;
- `small_stack`: keypair / sign / verify on a thread with a 1 MB stack;
- `sizes`: the constants equal those of `nc_mqom.h`.

Status: **all 108 integration tests and the unit test pass; 180/180 KAT vectors (10 per set,
18 sets) reproduced bit-exactly.** The whole suite takes 1.5 to 2.5 minutes in `--release` on
a loaded 14-core machine.

    CARGO_TARGET_DIR=target-mpc cargo test -j 2 --release -p nc_mqom
