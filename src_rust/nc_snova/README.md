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

Every module offers the API of `include/nc_snova.h`: `keypair()`, `sign(msg, sk)`,
`verify(sig, msg, pk)`, and the constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`. The three
sets share one implementation driven by `snova::Params` (`v`, `o`, `r` and the fixed tables).

Ported as in the C wrapper `nc_snova_api.c`: a 48-byte seed and a 16-byte salt from
`randombytes`, message digest `SHAKE256(m, 64)`, `sk = pk_seed || sk_seed || SHAKE256(pk, 48)`,
public matrices from the SNOVA-SHAKE expander (block `b` = first 168 bytes of
`SHAKE128(seed || b)`), round-3 options `FIXED_ABQ`, `HASH_PK`, `ABQ_ALG2`.

`src/abq.rs` holds the fixed public tables `A`, `B`, `q1`, `q2` of the three sets. It was
converted mechanically from `src/snova/upstream/abq/abq_snova_i_{k,b,s}.h`; the products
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

`CARGO_TARGET_DIR=target-mv cargo test -j 2 --release -p nc_snova` (from `src_rust/`), about 9 s.

- KAT: `tests/kat/snova/PQCsignKAT_SNOVA_I_{K,B,S}_first3.rsp` (3 vectors each, the same files
  as `tests/test_snova.c`): the NIST CTR_DRBG is seeded, the key pair and the signature are
  generated, and pk, sk and `sm = sig || msg` are compared byte for byte; the signature is
  verified. **All 3 sets pass, 3/3 vectors each.**
- Round trip x8 per set with modified message, modified signature, modified salt, short
  signature, modified public key (seed and `P22`), wrong key lengths.
- 64 signatures with one key per set (exercises the "singular system" restart).
- Unit tests: GF(16) arithmetic against a reference multiplication; `S` is symmetric and the
  table holds `S^0 .. S^3`.
