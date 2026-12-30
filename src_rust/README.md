# libnewciphers in Rust

This directory holds a native Rust port of the C library in `../src`: the same schemes, written
again in safe Rust. It does not call the C code (no FFI), every crate is built with
`#![forbid(unsafe_code)]`, and the only third-party dependency is the `getrandom` crate, which
gives access to the random number generator of the operating system.

The port is meant to be bit-compatible with the C library: for the same random bytes it produces
the same keys, ciphertexts and signatures. Each crate proves this with the known-answer vectors in
`../tests/kat/`.

## Build and test

You need a stable Rust toolchain, version 1.83 or newer (edition 2021).
`cargo +1.83 check --workspace --all-targets` in this directory succeeds; Rust 1.78 is refused,
because `nc_ecdh`, `nc_hybrid` and `nc_x25519` declare `rust-version = "1.83"`. The workspace and
the other crates declare no minimum. The rustls integration, `../integrations/rustls`, needs
more: it does not build with 1.83 (one of its dependencies needs edition 2024) and builds with
1.85, which its `Cargo.toml` declares; versions between were not tried. From this directory:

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
| `nc_<scheme>/tests/kat.rs` | Known-answer and behaviour tests of the scheme (some crates have further files there, such as `wycheproof.rs`, `external.rs` or `acvp.rs` for the external conformance suites) |
| `nc_<scheme>/README.md` | What is ported, what is not, and the test status |

The known-answer files are not copied; the tests read them from `../tests/kat/<scheme>/`.

The rustls integration, `../integrations/rustls` (crate `nc_rustls`), is built on these crates
but is **not** a member of this workspace: it depends on rustls and has its own lock file.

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
is a best-effort barrier. SQIsign is not constant-time in the C library either. `nc_aead` has no
hardware backend in Rust (AES-NI and the ARMv8 extensions need `unsafe`); AES-GCM and AES key
wrap always run the portable code. The complete list of limitations of all three languages is
in `../LIMITATIONS.md`.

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
| `nc_mlkem` | complete: 512/768/1024, 240 ACVP vectors, 1725 Wycheproof tests (1665 run; 60 seeds of a wrong length cannot be passed to `&[u8; 64]`) |
| `nc_mldsa` | complete: 44/65/87 with HashML-DSA, external mu and secret-key validation, 228 ACVP vectors, 1138 Wycheproof tests (1129 run; 9 seeds of a wrong length cannot be passed to `&[u8; 32]`) |
| `nc_slhdsa` | complete: all 12 sets and all 12 pre-hash functions, 199 ACVP vectors |
| `nc_lms` | complete (verification only, like the C library): LMS and HSS, all 20 LMS and 16 LM-OTS sets; 6 IETF and 78 ACVP vectors, negative tests, mutation fuzzer |
| `nc_ascon` | complete: all official vectors, incremental hashing, truncated tags and nonce masking |
| `nc_hqc` | complete: HQC-1/3/5, 100 vectors per set (5 field by field, the rest by checksum) |
| `nc_frodokem` | complete: FrodoKEM-640/976/1344 with AES and SHAKE (standard variant), 100 vectors per set (2 field by field, the rest by checksum); results are those of CI |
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
| `nc_hash` | complete: SHA-2, SHA-3, SHAKE; all NIST CAVP files including the Monte Carlo tests |
| `nc_kdf` | complete: HMAC and HKDF; RFC 4231, NIST CAVP (1275 vectors), RFC 5869, Wycheproof |
| `nc_aead` | complete: AES-GCM, ChaCha20-Poly1305, AES key wrap KW and KWP, nonce generator; NIST CAVP, RFC and Wycheproof vectors; portable code only, bit-by-bit GHASH with the feature `ghash-bitwise` |
| `nc_x25519` | complete: RFC 7748 vectors (1,000,000 iterations with `NC_FULL_KAT=1`), 518 Wycheproof cases, both field implementations |
| `nc_ecdh` | complete: P-256 and P-384, the curves of the hybrids (no P-521); NIST CAVP, RFC 5903, 1,145 Wycheproof tests, both field implementations |
| `nc_hybrid` | complete: X-Wing (**provisional**, draft -11; the three draft vectors) and the three TLS groups of RFC 10024 (36 OpenSSL interoperability samples; the RFC has no vectors) |
| `nc_hpke` | complete: RFC 9180 with the DHKEMs over P-256, P-384 and X25519 (64 official vectors; DHKEM(P-521) and DHKEM(X448) are not implemented) and the **provisional** post-quantum part (12 vectors of draft-ietf-hpke-pq-05, 19 TurboSHAKE vectors) |
| `nc_keys` | complete: DER, SubjectPublicKeyInfo, PKCS#8, PEM and raw container (172 vector files; an Ed25519 key is refused as unsupported); import checks with the features `mlkem`, `mldsa`, `slhdsa`; wrapped keys, key hierarchy and re-wrap with the feature `envelope` |

Whole workspace on 2026-12-19 (Windows 11, `cargo test --workspace --release`): all 77 test
binaries and doc-test groups ok (717 tests passed, 12 ignored), 0 failed, no compiler warnings.
Repeated on 2026-12-20 after the Project Wycheproof tests of `nc_mlkem` and `nc_mldsa` were
added (two test binaries, seven test functions; `cargo test --workspace --release -j 1 --
--test-threads=1`): all 79 test binaries and doc-test groups ok (724 tests passed, 12 ignored),
0 failed, no compiler warnings.
The same result after the range check of s1 and s2 was added to ML-DSA signing (same day,
tree rebased on `1c3af85`), and on Linux x86_64 in the pull-request checks (run 50645504726,
Rust 1.83.0 and 1.100.1): 79 groups, 724 tests passed, 12 ignored.

Linux x86_64 on 2026-12-20 (Ubuntu 24.04 runner of GitHub, `cargo test --workspace --release
--locked`, run 50639150601 of the pull-request checks, see [`../docs/CI.md`](../docs/CI.md)):
the same 77 groups and 717 tests passed, 12 ignored, 0 failed, no compiler warnings, with
Rust 1.83.0 and with Rust 1.100.1.

Until that day the port had been compiled on Windows only. **The crate `nc_sqisign` as
published in v0.1.0 does not compile on Linux** (and, by the same rule, not on macOS, where
it was not run): its `lib.rs` reached the files of each level through `#[path = "../..."]`
inside an inline module, which only Windows resolves. The other crates of v0.1.0 are not
affected. The fix came after v0.1.0; see [`nc_sqisign/README.md`](nc_sqisign/README.md),
"Notes". Not run at all: macOS, arm64, 32-bit targets.
