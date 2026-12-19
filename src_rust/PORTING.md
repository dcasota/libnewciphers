# Rust port of libnewciphers: conventions (every port follows these)

Goal: a native Rust port of the C library in `../src`, one crate per scheme, in one Cargo workspace.
No FFI to the C code. `#![forbid(unsafe_code)]` in every crate. No third-party crates except the ones
re-exported or used by `nc_common` (see below); scheme crates depend only on `nc_common` and on each other
where the C code does (for example wgcm -> rijndael256). Edition 2021. All text in English.

## Layout
- `src_rust/Cargo.toml`              workspace, `members = ["nc_*"]` (already present; do not edit)
- `src_rust/nc_common/`              shared crate (owner: the "common" port; nobody else edits it)
- `src_rust/nc_<scheme>/`            one crate per scheme, same names as `../src/<scheme>`
- `src_rust/nc_<scheme>/tests/kat.rs` integration tests
- `src_rust/nc_<scheme>/README.md`   what is ported, what is not, test status
- Known-answer files are read from `../tests/kat/<scheme>/` at test time via
  `concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/<scheme>/...")` (do not copy them).
Only touch your own crates.

## Building while other ports run in parallel
Several ports build at the same time on a heavily loaded machine. Always use your own target directory and
at most 2 jobs:  `CARGO_TARGET_DIR=target-<yourgroup> cargo test -j 2 --release -p nc_<scheme>`
(run from `src_rust/`). The workspace sets `codegen-units = 1`; keep it, the MinGW linker otherwise fails when
the repository path contains non-ASCII characters. If another crate in the workspace is temporarily broken, build with
`--manifest-path nc_<scheme>/Cargo.toml` instead. Do not delete other target directories.

## Common API (crate `nc_common`)
- `randombytes(buf: &mut [u8]) -> Result<(), NcError>`   system RNG unless a hook is set
- `set_randombytes_hook(Option<Box<dyn FnMut(&mut [u8]) + Send>>)`   thread-local; tests use it for KATs
- `set_randombytes_try_hook(..)`   thread-local hook that can fail; tests use it for RNG-failure tests
- `set_global_randombytes(Option<Arc<dyn Fn(&mut [u8]) -> Result<(), NcError> + Send + Sync>>)`   process-wide replacement for production use
- `NistCtrDrbg::new(seed: &[u8; 48])`, `.fill(&mut [u8])`           the NIST AES-256 CTR_DRBG of the KAT files
- `keccak`: `Shake128`, `Shake256` (`new()`, `absorb(&[u8])`, `finalize()`, `squeeze(&mut [u8])`, incremental),
  `sha3_256`, `sha3_384`, `sha3_512`, `keccak_f1600(&mut [u64; 25])`
- `sha2`: `sha256`, `sha512` (one-shot and incremental)
- `aes`: `Aes::new(key)` for 128/192/256, `encrypt_block`, `decrypt_block`; constant-time (bitsliced or
  fixsliced, no secret-indexed tables)
- `ct`: `ct_eq(&[u8], &[u8]) -> bool`, `ct_select_u8/u32/u64`, `memzero(&mut [u8])`, `value_barrier_*`
- `NcError` (enum, implements `std::error::Error`)
- `hex`: `decode(&str) -> Vec<u8>`, `encode(&[u8]) -> String` (for KAT parsing)

## Public API of a scheme (mirror the C API in `../include/nc_<scheme>.h`)
One module per parameter set, named like the C suffix, for example `nc_mlkem::mlkem_768`:
- KEM:        `keypair() -> Result<(Vec<u8>, Vec<u8>), NcError>`, `encaps(pk) -> Result<(ct, ss), NcError>`,
              `decaps(ct, sk) -> Result<ss, NcError>`
- Signature:  `keypair()`, `sign(msg, sk) -> Result<Vec<u8>, NcError>`, `verify(sig, msg, pk) -> bool`
- Size constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `CIPHERTEXTBYTES`, `BYTES`
- Symmetric schemes: functions named like the C ones without the `nc_` prefix, returning `Result`.

## Correctness (the acceptance criterion)
- Bit-compatible with the C library: same keys, ciphertexts and signatures for the same random bytes.
  Prove it with the vectors in `../tests/kat/<scheme>/` (see `../tests/test_<scheme>.c` for how the C test
  reads them and seeds the DRBG). Run the full vector sets in `--release`.
- Also test: round trip, a modified ciphertext/signature/tag is rejected, wrong key lengths give an error.
  A signature of the wrong length is simply invalid: `verify` returns `false`.
- Port every parameter set the C header exposes. If one cannot be finished, say so in the README and in
  your final report. Never fake a result, never hard-code expected outputs, never `#[ignore]` a failing test.
- `cargo build` must be free of errors; fix warnings where reasonable.
- QR-UOV: port the default leak-free signing behaviour of the C library (see `../src/qruov/README.md`).

## Constant time
Keep the constant-time structure of the C code: no branches or table indices that depend on secrets, masks
instead of `if`, and the same declassification points (comment them `// public: <reason>`). Wipe secret
temporaries with `nc_common::ct::memzero`. The Rust port has NOT been checked with Valgrind or dudect; say so
in the README. SQIsign is not constant-time in C either.
