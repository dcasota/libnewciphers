# fiat-crypto field arithmetic for Curve25519 (third-party code, unchanged)

Source: https://github.com/mit-plv/fiat-crypto, commit
`88d4884b1206953d47654a6d91b0fab7849a4866` (2026-12-18), directory `fiat-rust/src/` (the
sources of the `fiat-crypto` crate, version 0.3.0 at that commit). Fetched 2026-12-19. The files
are byte-identical copies; do not edit them. They are safe Rust without dependencies and need
Rust 1.83 or later (`const fn` with `&mut` parameters).

Licence: "MIT OR Apache-2.0 OR BSD-1-Clause", at the user's option (`COPYRIGHT`). libnewciphers
uses the code under the MIT licence (`LICENSE-MIT`). Copyright: the fiat-crypto authors
(`AUTHORS`). The licence files are the same as in `../../../../src/x25519/fiat/`.

| File | Upstream path | SHA-256 |
|---|---|---|
| `curve25519_64.rs` | `fiat-rust/src/curve25519_64.rs` | `65d0365e1bd1b4ac3993cff8dad79adcc48c49d54374795517050e8d3eaf8a24` |
| `curve25519_32.rs` | `fiat-rust/src/curve25519_32.rs` | `d87c42f753ef1c0927e2f55470e1c6f362acadb0a1d85f4f95a8bc76e0e6c309` |

They are compiled as the private modules `fiat::curve25519_64` and `fiat::curve25519_32` of the
crate. Unlike the C files they were generated without `--use-value-barrier`; the only place where
libnewciphers needs a barrier is its own conditional swap, which uses
`nc_common::ct::value_barrier_*`.
