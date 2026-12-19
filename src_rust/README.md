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
is a best-effort barrier. SQIsign is not constant-time in the C library either. The complete
list of limitations of all three languages is in `../LIMITATIONS.md`.

## Random numbers and errors

`nc_common::randombytes` uses the operating system. Two things can replace it:
`set_global_randombytes` installs a generator for the whole process (for example a hardware
generator; it must be `Send + Sync`), and `set_randombytes_try_hook` installs one for the current
thread, which is what the tests use. Both can report failure. When the generator fails, every
scheme returns `Err(NcError::Rng)`; there is no fall-back to another source, and every crate has a
test for this.

Verification functions return "not valid" for malformed or wrong-length signatures. If memory
allocation fails, safe Rust aborts the process, where the C library returns an error.

## Status

| Crate | Status |
|---|---|
| `nc_common` | done; hashes checked for every length 0 to 600 and for long messages, 6000 AES key schedules |
| `nc_mlkem` | complete: 512/768/1024, 240 ACVP vectors |
| `nc_mldsa` | complete: 44/65/87 with HashML-DSA, external mu and secret-key validation, 228 ACVP vectors |
| `nc_slhdsa` | complete: all 12 sets and all 12 pre-hash functions, 199 ACVP vectors |
| `nc_ascon` | complete: all official vectors, incremental hashing, truncated tags and nonce masking |
| `nc_hqc` | complete: HQC-1/3/5, 100 vectors per set (5 field by field, the rest by checksum) |
| `nc_rijndael256` | complete: 576 vectors |
| `nc_wgcm` | complete: 3 profiles, 45 AEAD and 32 hash vectors |
| `nc_accordion` | complete: 6 modes, 780 vectors plus 3 third-party CHCTR2 vectors |
| `nc_faest` | complete: all 12 sets, 5 official records per set field by field; all 100 per set with `cargo test -- --ignored` |
| `nc_mayo` | complete: 4 sets, 100 vectors per set by checksum |
| `nc_uov` | complete: 12 sets, 100 vectors per set by checksum |
| `nc_qruov` | complete: 30 sets, leak-free signing by default, spec-exact via `sign_spec_compat` or the `spec-compat` feature; 100 vectors per level-1 set by default, all 3000 with `NC_FULL_KAT=1` |
| `nc_snova` | complete: the 9 SHAKE sets, 100 vectors per set by checksum |
| `nc_mqom` | complete: 18 sets, 10 vectors per set |
| `nc_sdith` | complete: 12 sets, 80 vectors (10 per category-1 set, 5 per category-3/5 set) |
| `nc_sqisign` | complete: levels 1/3/5; 300 stored signatures verified, key generation and signing for 100/50/30 vectors by default and all with `NC_FULL_KAT=1`; layer-by-layer comparison with C |
