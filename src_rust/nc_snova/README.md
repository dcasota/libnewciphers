# nc_snova: SNOVA in Rust

Native Rust port of `../../src/snova` (SNOVA v3.1, NIST additional signatures round 3; the C
library vendors upstream's `OPT=OPT` implementation `snova_opt.c`). Safe Rust only
(`#![forbid(unsafe_code)]`), no FFI, depends only on `nc_common`.

## What is ported

| Module | Upstream name | (v, o, q, l, r, m1) | pk | sk | sig |
|---|---|---|---:|---:|---:|
| `i_k` | SNOVA_I_K | (29, 3, 16, 4, 8, 5) | 376 | 96 | 528 |
| `i_b` | SNOVA_I_B | (27, 4, 16, 4, 6, 5) | 656 | 96 | 388 |
| `i_s` | SNOVA_I_S | (27, 5, 16, 4, 4, 5) | 1016 | 96 | 272 |
| `iii_k` | SNOVA_III_K | (38, 4, 16, 4, 8, 7) | 912 | 96 | 688 |
| `iii_b` | SNOVA_III_B | (38, 5, 16, 4, 6, 7) | 1416 | 96 | 532 |
| `iii_s` | SNOVA_III_S | (38, 6, 16, 4, 5, 7) | 2032 | 96 | 456 |
| `v_k` | SNOVA_V_K | (40, 4, 16, 5, 8, 6) | 1216 | 96 | 896 |
| `v_b` | SNOVA_V_B | (40, 5, 16, 5, 6, 6) | 1891 | 96 | 691 |
| `v_s` | SNOVA_V_S | (40, 6, 16, 5, 5, 6) | 2716 | 96 | 591 |

Every module offers the API of `include/nc_snova.h`: `keypair()`, `sign(msg, sk)`,
`verify(sig, msg, pk)`, and the constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`. These are
the nine SHAKE parameter sets of SNOVA v3.1 (the nine `_AES` variants are not ported, as in the C
library). They share one implementation, `src/snova_core.rs`, driven by `Params` (`v`, `o`, `r`
and the fixed tables); the file is compiled once per `(l, m1)` pair, as the modules
`snova::l4m5` (level I), `snova::l4m7` (level III) and `snova::l5m6` (level V), because `l` and
`m1` are compile-time constants of the code (array sizes, the powers of `S`).

Ported as in the C wrapper `nc_snova_api.c`: a 48-byte seed and a 16-byte salt from
`randombytes`, message digest `SHAKE256(m, 64)`, `sk = pk_seed || sk_seed || SHAKE256(pk, 48)`,
public matrices from the SNOVA-SHAKE expander (block `b` = first 168 bytes of
`SHAKE128(seed || b)`), round-3 options `FIXED_ABQ`, `HASH_PK`, `ABQ_ALG2`.

`src/abq.rs` holds the fixed public tables `A`, `B`, `q1`, `q2` of the nine sets and the powers of
`S` for `l = 5`. It was converted mechanically from
`src/snova/upstream/abq/abq_snova_{i,iii,v}_{k,b,s}.h` and `abq_snova.h`; the products
`q1[a] * q2[b]` (`abq_opt_*.h` in C) are computed at run time, and the conversion script checked
that they equal the precomputed C tables.

## Differences from the C library

`snova_opt.c` is a heavily optimized implementation: 16-multiple tables indexed by public
values, bitsliced Karatsuba products for secret operands, a bit-plane layout of the expanded
key, a permuted column order in the Gaussian elimination. This port does **not** copy that
machinery. It computes the same algebra with dense matrices over GF(16) (one element per
byte, eight per machine word):

- `P22 = T12^t (P11 T12 + P12) + P21 T12`, `F12 = P11 T12 + P12`, `F21 = P21 + T12^t P11`;
- the whipped signature `W` (rows `S^ab X`), `W^t P W`, `W^t F12`, `(F21 W)^t`;
- `apply_E`: `sum_alpha A (sum_{a,b} q1_a q2_b T_ab) B`;
- the linear system in the oil variables with the same row and column order as the C code,
  solved by the same masked Gaussian elimination; the signature is `(V + T12 O, O)`.

All values are determined by this algebra, so keys and signatures are bit-identical (proved
by the KATs). The port is slower than the C code (not benchmarked; the whole test suite with
about 230 signatures and verifications runs in about 9 s).
There is no expanded-key API (`sk_expand`/`pk_expand` are internal steps of `sign`/`verify`),
and no stack clearing (buffers live on the heap and are wiped).

## Constant time

Stricter than the C structure in one respect: there are no lookup tables at all. Every
GF(16) product, public or secret, turns the multiplier into four bit masks and never into an
index, so upstream's rule "tables must never be indexed by a secret" holds trivially. The
Gaussian elimination is the masked one of the C code (conditional row additions until the
pivot is nonzero, inversion as `a^14`, masked elimination, branch-free back substitution).
The only secret-derived value that is made public is the one-bit flag "the linear system is
singular, retry with the next vinegar counter" (`// public: ...` in `sign_digest`). The public
seed, `H(pk)` and the salt are public by design. Secret temporaries are wiped with
`nc_common::ct` (matrices on drop).

**The Rust port has NOT been checked with Valgrind or dudect.** Wiping and value barriers rely
on `std::hint::black_box`, which is best effort.

## Tests

`CARGO_TARGET_DIR=target-mv cargo test -j 2 --release -p nc_snova` (from `src_rust/`), about 80 s on a loaded machine.

- **Full KAT, all 9 sets, 100 vectors each (900 vectors)**: the complete `PQCsignKAT_<name>.rsp` is
  regenerated in memory (NIST CTR_DRBG, key generation, signing, `sm = sig || msg`,
  verification) and its SHAKE256 digest (24 bytes) is compared with the official value in
  `tests/kat/snova/KATs` (upstream `dist/KATs`). **All 9 digests match.** Because this port is
  not a line-by-line port of the table-driven C code, these vectors are the evidence that it
  computes the same function.
- First 3 vectors of every set field by field (`tests/kat/snova/*_first3.rsp`, the same files as
  `tests/test_snova.c`): pk, sk and `sm = sig || msg` byte for byte.
- All sets on a thread with a 256 KB stack.
- `rng_failure`, all 9 sets: a failing RNG (`nc_common::set_randombytes_try_hook`) makes `keypair` and
  `sign` return `NcError::Rng` on their single request; `verify` never asks for randomness.
- Round trip x8 per set with modified message, modified signature, modified salt, short
  signature, modified public key (seed and `P22`), wrong key lengths.
- 64 signatures with one key per set (exercises the "singular system" restart).
- Unit tests: GF(16) arithmetic against a reference multiplication; `S` is symmetric and the
  table holds `S^0 .. S^3`.
