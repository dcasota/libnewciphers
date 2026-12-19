# fiat-crypto field arithmetic for P-256, P-384, P-521 (third-party code, unchanged)

Source: https://github.com/mit-plv/fiat-crypto, commit
`88d4884b1206953d47654a6d91b0fab7849a4866` (2026-12-18), directory `fiat-rust/src/` (the
sources of the `fiat-crypto` crate at that commit). Fetched 2026-12-19. The files are
byte-identical copies; do not edit them. They are safe Rust without dependencies and need
Rust 1.83 or later (`const fn` with `&mut` parameters).

Licence: "MIT OR Apache-2.0 OR BSD-1-Clause", at the user's option (`COPYRIGHT`). libnewciphers
uses the code under the MIT licence (`LICENSE-MIT`). Copyright: the fiat-crypto authors
(`AUTHORS`). The licence files are the same as in `../../../../src/ecdh/fiat/`.

| File | Upstream path | SHA-256 |
|---|---|---|
| `p256_64.rs` | `fiat-rust/src/p256_64.rs` | `b27539c767e4f1eb30eafef9353f3f69f2713476ced497c08602ab1a31a61f5c` |
| `p256_32.rs` | `fiat-rust/src/p256_32.rs` | `8989f42c2f0dc7a46cb5331dcdf37ddf5ead6af97b30f9d057aff6f35437dd93` |
| `p384_64.rs` | `fiat-rust/src/p384_64.rs` | `f52d2dc1312383cfe9436c24d10301be4a968826102183d5ed9055edf07d0c4b` |
| `p384_32.rs` | `fiat-rust/src/p384_32.rs` | `f31821f32fc9354018238766d86096cdf4acd9b3207b3bc28a070d7b31cd794b` |
| `p521_64.rs` | `fiat-rust/src/p521_64.rs` | `f50f5c2010df6185b80a410455a63473d4edbd25454b42b8c2f6bbb6b8f0b40d` |
| `p521_32.rs` | `fiat-rust/src/p521_32.rs` | `8e57b625a669016808e73d4651b125102a9dc82b0b08da6a43959d27959e5234` |

They are compiled as the private modules `fiat::p256_64` ... `fiat::p521_32` of the crate; the
wrappers are in `../field.rs`. Unlike the C files they were generated without
`--use-value-barrier`; libnewciphers does not use their `selectznz` / `cmovznz` and does its own
table selection with `nc_common::ct` masks.
