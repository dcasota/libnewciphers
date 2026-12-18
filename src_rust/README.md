# libnewciphers in Rust

This directory holds a native Rust port of the C library in `../src`: the same schemes, written
again in safe Rust. It does not call the C code (no FFI), every crate is built with
`#![forbid(unsafe_code)]`, and the only third-party dependency is the `getrandom` crate, which
gives access to the random number generator of the operating system.

The port is meant to be bit-compatible with the C library: for the same random bytes it produces
the same keys, ciphertexts and signatures. Each crate proves this with the known-answer vectors in
`../tests/kat/`.

## Build and test

You need a recent stable Rust toolchain (edition 2021). From this directory:

```
cargo test --release
```

To work on one crate only:

```
cargo test --release -p nc_mlkem
```

Always test with `--release`: several schemes run large vector sets that are slow in debug builds.

## Layout

| Path | Content |
|---|---|
| `Cargo.toml` | The workspace (all `nc_*` directories are members) |
| `PORTING.md` | The conventions every port follows |
| `nc_common/` | Shared foundation: `randombytes`, the NIST CTR_DRBG of the KAT files, SHA-3/SHAKE, SHA-2, AES, constant-time helpers, the error type, hex |
| `nc_<scheme>/` | One crate per scheme, named like `../src/<scheme>` |
| `nc_<scheme>/tests/kat.rs` | Known-answer and behaviour tests of the scheme |
| `nc_<scheme>/README.md` | What is ported, what is not, and the test status |

The known-answer files are not copied; the tests read them from `../tests/kat/<scheme>/`.

## Using a scheme

Every parameter set is a module named like the suffix of the C functions:

```rust
use nc_mlkem::mlkem_768;

let (pk, sk) = mlkem_768::keypair()?;
let (ct, ss_sender) = mlkem_768::encaps(&pk)?;
let ss_receiver = mlkem_768::decaps(&ct, &sk)?;
assert_eq!(ss_sender, ss_receiver);
```

Signature schemes offer `keypair()`, `sign(msg, sk)` and `verify(sig, msg, pk)`. Functions that can
fail return `Result<_, nc_common::NcError>`.

## Constant time

The port keeps the constant-time structure of the C code: no branches or table indices that depend
on secrets, masks instead of `if`, and the same declassification points. Secret temporaries are
wiped with `nc_common::ct::memzero`. AES in `nc_common` is bitsliced and uses no lookup tables.

**The Rust port has NOT been checked with Valgrind or dudect.** Safe Rust also has no volatile
writes, so wiping memory and hiding values from the optimizer rely on `std::hint::black_box`, which
is a best-effort barrier. SQIsign is not constant-time in the C library either.

## Status

| Crate | Status |
|---|---|
| `nc_common` | done |
| `nc_mlkem` | complete: 512/768/1024, 240 ACVP vectors |
| `nc_mldsa` | complete: 44/65/87, 84 ACVP vectors |
| `nc_slhdsa` | complete: all 12 sets, 146 ACVP vectors |
| `nc_ascon` | complete: all official vectors |
| `nc_hqc` | complete: HQC-1/3/5, 100 vectors per set (5 field by field, the rest by checksum) |
| `nc_rijndael256` | complete: 576 vectors |
| `nc_wgcm` | complete: 3 profiles, 45 AEAD and 32 hash vectors |
| `nc_accordion` | complete: 6 modes, 780 vectors |
| `nc_faest` | complete: all 12 sets, 2 official records per set by checksum |
| `nc_mayo` | complete: 4 sets, 3 vectors per set |
| `nc_uov` | complete: 6 sets, 100 vectors per set by checksum |
| `nc_qruov` | complete: 10 sets, leak-free signing by default, spec-exact via `sign_spec_compat` or the `spec-compat` feature; 100 vectors per set by checksum |
| `nc_snova` | complete: 3 sets, 3 vectors per set |
| `nc_mqom` | complete: 6 sets, 3 vectors per set |
| `nc_sdith` | complete: 12 sets, 20 vectors |
| `nc_sqisign` | complete: levels 1/3/5 (keygen, sign, verify), 3 vectors per level, plus layer-by-layer comparison with C |
