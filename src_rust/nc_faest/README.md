# nc_faest

Native Rust port of the FAEST part of libnewciphers (`../../src/faest`): the NIST round-3
submission of FAEST (specification v3.0), a VOLE-in-the-head signature scheme based on AES.
No FFI, `#![forbid(unsafe_code)]`, and the only dependency is `nc_common`.

The port is bit-compatible with the C library: for the same random bytes it gives the same keys
and signatures.

## API

One module per parameter set, all with the same functions:

```rust
use nc_faest::faest_128f as faest;

let (pk, sk) = faest::keypair()?;               // Result<(Vec<u8>, Vec<u8>), NcError>
let sig = faest::sign(b"message", &sk)?;        // Result<Vec<u8>, NcError>, detached, fixed length
assert!(faest::verify(&sig, b"message", &pk));  // bool
```

Each module has the constants `PUBLICKEYBYTES`, `SECRETKEYBYTES` and `BYTES` (signature size).

| Module | C suffix | Level | pk | sk | sig |
|---|---|---|---|---|---|
| `faest_128s` | `128s` | L1 | 32 | 32 | 4066 |
| `faest_128f` | `128f` | L1 | 32 | 32 | 5170 |
| `faest_192s` | `192s` | L3 | 48 | 40 | 9410 |
| `faest_192f` | `192f` | L3 | 48 | 40 | 11738 |
| `faest_256s` | `256s` | L5 | 48 | 48 | 16626 |
| `faest_256f` | `256f` | L5 | 48 | 48 | 20856 |
| `faest_em_128s` | `em_128s` | L1 | 32 | 32 | 3466 |
| `faest_em_128f` | `em_128f` | L1 | 32 | 32 | 4170 |
| `faest_em_192s` | `em_192s` | L3 | 48 | 48 | 7874 |
| `faest_em_192f` | `em_192f` | L3 | 48 | 48 | 9818 |
| `faest_em_256s` | `em_256s` | L5 | 64 | 64 | 14554 |
| `faest_em_256f` | `em_256f` | L5 | 64 | 64 | 18084 |

Errors: `sign` returns `NcError::InvalidLength` for a secret key of the wrong size; `keypair` and
`sign` return `NcError::Rng` if the random number generator fails (the C wrapper turns this into
an error and wipes the output; here no output is returned at all). `verify` returns `false` for a
signature or public key of the wrong size.

## What is ported

All 12 parameter sets of `include/nc_faest.h`, from one shared core that takes a parameter
struct (like `instances.c`):

| File | C source | Content |
|---|---|---|
| `params.rs` | `parameters.h`, `instances.c` | the parameter sets |
| `tables/` | `tables/tables_*.h` | the public VOLE-multiplication tables (generated, not edited by hand) |
| `consts.rs` | `fields.c`, `faest_aes_*.c` | field constants (generated) |
| `fields.rs` | `fields.c` | GF(2^8), GF(2^128/192/256), GF(2^384/576/768), F_2 matrix and polynomial helpers |
| `rijndael.rs` | `aes.c`, `owf.c` | AES and Rijndael with 192- and 256-bit blocks, the OWF, the witness extension |
| `prg.rs` | `aes.c` | the AES-CTR seed-expansion PRG |
| `ro.rs` | `random_oracle.c` | the random oracles H0 to H5 (SHAKE) |
| `bavc.rs` | `bavc.c` | the batch all-but-one vector commitment |
| `vole.rs` | `vole.c` | VOLE commit and reconstruct with the round-3 grinding and masking layer |
| `uhash.rs` | `universal_hashing.c` | VOLE hash, ZK hash, leaf hash |
| `owf_proof.rs` | `faest_aes_128/192/256.c` | the AES / EM constraint prover and verifier |
| `faest.rs` | `faest_impl.c`, `faest_<ps>.c`, `nc_faest.c` | key generation, signing, verification |

Not ported, because the libnewciphers C API does not expose them: the unpacked-key functions,
`sign_with_randomness` as a public function, `validate_keypair`, and the AES-NI / AVX2 code paths
(the port is portable Rust only).

## Differences from the C code (none changes an output)

- The three per-security-level copies of the C template (`faest_aes_128/192/256.c`, the
  `*_128/192/256` functions) are one piece of code with the field selected at run time.
- Field squaring uses the multiplication routine. Field multiplication is the same masked
  shift-and-add loop as in C.
- The C code transposes the VOLE matrix `V` twice (in `vole_commit` and again in `faest_sign`);
  the port writes the row-major form directly.
- The PRG uses the bitsliced AES of `nc_common` instead of the byte-oriented AES of `aes.c` (on
  Windows the C library uses BCrypt there). The OWF, the witness extension and Rijndael-192/256
  use a byte-oriented implementation inside this crate, with the S-box computed as an inversion in
  GF(2^8) (x^254) followed by the affine map, like `aes.c`: no tables.

## Constant time

The port keeps the constant-time structure of the C code: masks instead of branches in the field
arithmetic and in the prover, no secret-indexed table lookups, and the same declassification
points, marked `// public:` in the source:

- the key-generation restart (a key whose first two bits are both 1 is rejected);
- the OWF input and output (the public key);
- the challenge `chall_3`, which is part of the signature, and everything that depends only on
  it: the grinding loop, the decoded leaf indices, and all branches and indices of the opening of
  the vector commitment.

Loops over the public tables (`F`, `G`, `W_*`) and over round constants are data-independent of
secrets. Secret temporaries are wiped with `nc_common::ct::memzero` / `wipe`.

**The Rust port has NOT been checked with Valgrind or dudect.** Safe Rust has no volatile writes,
so wiping relies on `std::hint::black_box`, a best-effort barrier.

## Tests

```
cd src_rust
CARGO_TARGET_DIR=target-faest cargo test -j 2 --release -p nc_faest
```

`tests/kat.rs` does what `../../tests/test_faest.c` does:

- **KAT**, all 12 parameter sets: regenerates the first 2 records of the official round-3
  `PQCsignKAT_faest_<ps>.rsp` (NIST AES-256 CTR_DRBG seeded as in `PQCgenKAT_sign`; key pair and
  signature per record) and compares the SHA-256 of the regenerated text with the SHA-256 of the
  same prefix of the official file. The repository does not ship the `.rsp` files
  (`tests/kat/faest/` is empty). The reference digests are in the C test; the Rust test reads them
  from `tests/test_faest.c` at compile time, so no expected value is copied into the Rust code.
  Every regenerated signature is also verified.
- **Round trip**, all 12 sets: fresh keys, messages of 0 and 21 bytes; a changed message, a
  changed signature (several positions, so that every field is hit), a truncated and an extended
  signature, a short and a wrong public key are rejected; a secret key of the wrong length gives
  `InvalidLength`.
- Key structure, randomized signing, and no cross-acceptance between parameter sets.
- Unit tests: GF(2^8) inversion, field axioms and `ByteCombine` for the three fields, the
  byte-oriented AES against `nc_common::aes`, key and signature sizes.

Status: **all 12 parameter sets pass** (KAT 2 of 2 records each, like the C test).
The whole test run takes about 75 s in `--release` on a loaded machine; the `s` sets are the slow
ones (the 256s sets need a few seconds per signature).
