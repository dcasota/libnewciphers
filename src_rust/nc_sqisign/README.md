# nc_sqisign

Native Rust port of **SQIsign** (isogeny-based signatures, NIST additional signatures round 3, upstream tag
`nist-v3`) from the C library in `../../src/sqisign`. No FFI, `#![forbid(unsafe_code)]`, the only dependency
is `nc_common`.

| Module | Upstream variant | NIST level | pk | sk | signature |
|---|---|---|---|---|---|
| `nc_sqisign::lvl1` | SQIsign_p324_3 | I | 83 | 270 | 200 |
| `nc_sqisign::lvl3` | SQIsign_p500_27 | III | 129 | 417 | 306 |
| `nc_sqisign::lvl5` | SQIsign_p664_17 | V | 169 | 549 | 406 |

```rust
use nc_sqisign::lvl1;

let (pk, sk) = lvl1::keypair()?;
let sig = lvl1::sign(b"message", &sk)?;        // detached, lvl1::BYTES bytes
assert!(lvl1::verify(&sig, b"message", &pk));
```

Each module has `keypair()`, `sign(msg, sk)`, `verify(sig, msg, pk) -> bool` and the constants
`PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`. Randomness comes from `nc_common::randombytes` (one 48-byte
seed per key generation and per signature, expanded with SHAKE-256 as in C).

## What is ported

Everything the C header `include/nc_sqisign.h` exposes, for all three levels: key generation, signing and
verification. The port is bit-compatible with the C library: for the same random bytes it produces the same
public key, secret key and signature.

| Layer (C directory) | Rust | Notes |
|---|---|---|
| `common/generic/prng.c` | `src/prng.rs` | thread-local root seed and default domain, `key`/`com`/`res` domains |
| `mp` (big integers, Montgomery mod-q, BPSW) | `src/lvlx/mp/` | own fixed-capacity signed integers with the C `bitlen` bound; no bignum crate |
| `gf` (GF(p), GF(p^2)) | `src/lvlx/gf/`, `src/gf/fp_*.rs` | one generic implementation of the modarith code in the C internal representation (Montgomery, unsaturated radix) |
| `ec`, `hd` (curves, pairings, (2,2)-isogeny chains) | `src/lvlx/ec/`, `src/lvlx/hd/` | |
| `quaternion` (algebra, lattices, LLL, ideals, Qlapoty) | `src/lvlx/quaternion/` | |
| `id2iso`, `signature`, `verification`, `sqisign.c` | `src/lvlx/{id2iso,signature,verification}/` | |
| `precomp` (constants per level) | `src/precomp/*.rs` | generated, see below |

`src/lvlx` is level-generic and is compiled once per level (like the C `lvlx` sources), with the constants of
the level in `params`. `src/lvl1.rs`, `src/lvl3.rs` and `src/lvl5.rs` are the three level modules: each
loads its constants (`precomp/<variant>.rs`, `gf/fp_<variant>.rs`) and `lvlx/mod.rs` with `#[path]` and
gets its public items from the macro `level_api!` in `lib.rs`.

**Precomputed constants** are not typed by hand: `python tools/gen_precomp.py` (run from the crate
directory) converts the C tables in `src/sqisign/upstream/src/precomp/ref/<variant>` and the modarith
parameters of `gf/ref/<variant>/fp_<variant>_64.inc` into `src/precomp/<variant>.rs` and
`src/gf/fp_<variant>.rs`.

Every algorithm that draws randomness or makes a choice follows the C code step for step (random sampling of
integers including the number of PRNG bytes, the `bitlen` bound of every integer, Lehmer gcd, Knuth division,
BPSW with its sieve and iteration counts, the lattice reduction variant, the ideal and norm-equation search
order, basis canonicalisation and hints, encodings).

Not ported: printing and debug helpers, test-only code (`random_input_generation.c`), the 32-bit radix and
big-endian branches, `#ifndef NDEBUG` blocks, the `NC_SQISIGN_VT_MODEXP` variant, and `sqisign_sign` (the
signed-message form; `sqisign_open` exists internally but is not part of the public API, as in the C header).

## Tests

`cargo test -p nc_sqisign` (the workspace builds tests with `opt-level = 2`; about 5 minutes of test run
time on the development machine under load)

- `tests/kat.rs` (public API, vectors read from `../../tests/kat/sqisign/`, complete copies of the upstream
  files with 100 vectors per level): all 300 stored signatures verify; with the NIST AES-256 CTR_DRBG seeded
  from the vector, `keypair()` and `sign()` reproduce **pk, sk and the signature bit for bit** for the first
  100 / 50 / 30 vectors of lvl1 / lvl3 / lvl5 (all 100 per level with `NC_FULL_KAT=1`). It also checks
  rejection of modified and malformed signatures and public keys (a flipped bit in every byte at lvl1, every
  2nd / 3rd byte at lvl3 / lvl5, hint values, constant fillings, non-canonical coordinates, singular curves),
  wrong lengths, signing with malformed or corrupted secret keys (`Err`, no panic), a failing randomness
  source (`NcError::Rng`), three concurrent workers on 512 KiB stacks, and round trips with the system RNG.
- Unit tests inside the layers compare the Rust code with the C library on deterministic inputs: vector
  files in `tests/data/` were produced by C harnesses linked against the C code (the harness sources are
  stored next to them as `*_harness*.txt`). They cover the big-integer layer (every public function,
  values and `bitlen` bounds, random sampling), the quaternion layer (base functions, lattice reduction, and
  the complete quaternion part of key generation and signing for several seeds), field, curve, pairing and
  theta-chain functions, and the accept/reject decision of the verifier for single-bit modifications of a
  signature. All of them run for all three levels. `mp::tests::fault_flag` exercises every fail-closed check
  of the big-integer layer.

Like the C verifier (and the specification), the verifier accepts a few modifications of a valid signature
that only touch the top two bits of entries of the response matrix (they add a point of order <= 4 that the
isogeny kernel does not see); see "Verification strictness" in `../../src/sqisign/README.md`.

## Robustness (same fixes as in the C library, see `../../src/sqisign/README.md`, "Robustness")

- No panic on caller-controlled input: the one `panic!` of the first port (where upstream C calls `abort()`
  on a failed Qlapoty step) and three `eprintln!` diagnostics are gone; the failure is returned.
- `sign` validates the secret key (`secret_key_from_bytes_checked`, `NcError::InvalidInput`), fails if the
  big-integer layer saw a violated precondition (`ibz_fault_*`: overflow of the fixed capacity, division by
  zero, modulus or sampling range out of the domain - in Rust these would otherwise be index panics, wrapped
  values or endless loops), and verifies the signature before returning it (`NcError::Internal` otherwise).
- `verify` decodes strictly (non-canonical field coordinates are rejected).
- Key generation makes at most 64 attempts; a failing randomness source gives `NcError::Rng`.
- The PRNG state and the fault flag are thread-local. Key generation, signing and verification of every level
  run on a 512 KiB stack (tested).

## Constant time

- **Key generation and signing are NOT constant-time**, exactly like the C library: the big-integer,
  quaternion and ideal-to-isogeny layers branch on secret values, use variable-time algorithms (division,
  gcd, Jacobi symbols, Cornacchia, lattice enumeration) and have secret-dependent operand sizes. See the
  section "Constant-time" of `../../src/sqisign/README.md` for the analysis of the C code; it applies to this
  port in the same way. Do not sign on machines where an attacker can run code or measure precise timings.
- The field, curve and theta-isogeny layers keep the constant-time structure of the C code (masks instead of
  branches, the same declassification points). Verification only handles public data.
- The port has **not** been checked with Valgrind or dudect. Safe Rust has no volatile writes; wiping of the
  expanded secret key and of the PRNG seed is best effort (`std::hint::black_box`, `nc_common::ct::memzero`).
  Intermediate big integers of signing are not wiped (the C code wipes only the secret key structure and the
  PRNG state as well).

## Notes

- The Cargo features (`lvl1`, `lvl3`, `lvl5`, `mp`, `ec`, `quat`, `quat2`, `sign`; all on by default) exist
  only to build single layers or levels while developing. The public API needs all of them.
- Internal failures that the upstream C code treats as "should never happen" (for example a failed Qlapoty
  search, where upstream calls `abort()`) are returned as errors; nothing in the library panics on them.
- A dependent crate must keep the default features: with `default-features = false` only the selected
  layers are compiled and the level modules lack `keypair` / `sign` / `verify`.
- The crate as published in v0.1.0 compiles on Windows only. Its `lib.rs` declared the level modules as
  inline blocks (`pub mod lvl1 { #[path = "../precomp/p324_3.rs"] mod params; ... }`). A `#[path]` inside
  an inline block of `lib.rs` is relative to `src/lvl1/` (The Rust Reference, "Modules", "The `path`
  attribute"), a directory that does not exist; Windows removes `lvl1/..` from the path before it opens
  the file, Linux and macOS do not and report "No such file or directory". Since the fix each level is a
  file of its own, where `#[path]` is relative to `src/`, and no path contains `..`. Keep it that way: a
  `#[path]` must not go through a directory that does not exist. Tested since then on Linux x86_64 with
  Rust 1.83.0 and 1.100.1 by the pull-request checks (`../../docs/CI.md`); macOS was not run.
- On Windows with the GNU toolchain (`x86_64-pc-windows-gnu`) the test binary fails to link when the path
  of the target directory contains non-ASCII characters (MinGW `ld` cannot open the object files listed in
  the linker response file). Either set `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1` or use a `CARGO_TARGET_DIR`
  with an ASCII path. The library itself builds either way.
