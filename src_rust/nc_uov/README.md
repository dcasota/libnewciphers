# nc_uov: UOV in Rust

Native Rust port of `../../src/uov` (pqov, NIST additional signatures round 3, portable `ref`
build). Safe Rust only (`#![forbid(unsafe_code)]`), no FFI, depends only on `nc_common`.

## What is ported

| Module | Upstream name | (n, m, field) | pk | sk | sig |
|---|---|---|---:|---:|---:|
| `ip` | uov-Ip | 119, 45, GF(256) | 321,300 | 278,087 | 135 |
| `ip_pkc` | uov-Ip-pkc | 119, 45, GF(256) | 46,591 | 278,087 | 135 |
| `ip_pkc_skc` | uov-Ip-pkc-skc | 119, 45, GF(256) | 46,591 | 32 | 135 |
| `is` | uov-Is | 160, 64, GF(16) | 412,160 | 348,704 | 96 |
| `is_pkc` | uov-Is-pkc | 160, 64, GF(16) | 66,576 | 348,704 | 96 |
| `is_pkc_skc` | uov-Is-pkc-skc | 160, 64, GF(16) | 66,576 | 32 | 96 |

Every module offers the API of `include/nc_uov.h`: `keypair()`, `sign(msg, sk)`,
`verify(sig, msg, pk)`, and the constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES` (plus
`ALGNAME`, the name printed in the KAT header). All six sets share one implementation:
`Uov<F>` is generic over the field (`field::Gf16`, `field::Gf256`) and takes `(n, m)` and the
key format (`Variant::{Classic, Pkc, PkcSkc}`), so the level III/V sets of upstream would only
need one more macro line each (they are not exposed by the C header and not tested here).

Key and signature formats are those of the C library: `sk = sk_seed || O || P1 || S`,
`pk = P1 || P2 || P3` (classic) or `pk_seed || P3` (pkc), `sig = w || salt`. `P1`/`P2` come from
AES-128-CTR keyed with the public seed (`nc_common::aes`), hashing is SHAKE256.

## Differences from the C library

- The C code has optimized batched matrix kernels and transposes the system into padded
  buffers for the Gaussian elimination. The port computes the same quantities with plain loops
  over `madd` (scalar times packed vector); the elimination runs on unpadded packed rows. The
  results are mathematically determined (unique solution of a nonsingular system, "singular"
  flag = some pivot column is zero), so keys and signatures are identical.
- `uov-*-pkc-skc` signing keeps `S = (P1 + P1^t) O + P2` implicit, as the C code does.
- GF(256) inversion is the addition chain `a^254` instead of the constant-time extended GCD of
  `gf16.h` (same values, both branch-free).
- Buffers are `Vec<u8>` / slices; wrong lengths are reported.

## Constant time

Same structure as the C code: field multiplication by bit masks (no tables, no secret index),
Gaussian elimination with conditional row additions under masks, a branch-free pivot test and
inversion, and a back substitution without data-dependent branches. The AES of `nc_common` is
bitsliced, so the table-based key schedule that the C library had to replace does not exist
here. The only secret-derived value that is made public is the one-bit flag "the vinegar
system is singular, retry" (`// public: ...` in `sign_core`). Secret temporaries are wiped with
`nc_common::ct`.

**The Rust port has NOT been checked with Valgrind or dudect.** Wiping and value barriers rely
on `std::hint::black_box`, which is best effort.

## Tests

`CARGO_TARGET_DIR=target-mv cargo test -j 2 --release -p nc_uov` (from `src_rust/`), about 13 s.

- **Full KAT, all 6 sets, 100 vectors each (600 vectors)**: same procedure as `tests/test_uov.c`.
  The complete `PQCsignKAT_*.rsp` is regenerated in memory (NIST CTR_DRBG for the `.req` pass and
  per vector, key generation, signing, `sm = msg || sig`, verification), hashed with SHA-256 and
  compared with the digest in upstream's `tests/kat/uov/SHA256SUMS` (read from that file at test
  time). **All 6 digests match.**
- Round trip x5 per set with modified message, modified signature, modified salt, short
  signature, wrong key lengths.
- Unit tests of both fields against a bit-by-bit reference multiplication.
