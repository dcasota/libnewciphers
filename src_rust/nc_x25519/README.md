# nc_x25519

Native Rust port of `../../src/x25519`: **X25519 as defined in RFC 7748 (January 2016)**.
No FFI, `#![forbid(unsafe_code)]`, depends only on `nc_common`. Needs Rust 1.83 or later (the
fiat-crypto files use `const fn` with `&mut` parameters).

**X25519 is not post-quantum**: Shor's algorithm breaks it. It is here as the classical half
of the hybrid key exchanges (X-Wing, X25519MLKEM768, HPKE MLKEM768-X25519) and as the group of
DHKEM(X25519) of plain HPKE (RFC 9180); no default uses it alone. **Not implemented:**
signatures (the library has no Ed25519 and no other classical signature scheme), X448, the
NIST curves (P-256 and P-384 are in `nc_ecdh`).

## API (everything in `include/nc_x25519.h`)

Inputs are `&[u8]` and must be 32 bytes (`NcError::InvalidLength` otherwise); outputs are
`[u8; 32]`.

| C | Rust | What it does |
|---|---|---|
| `nc_x25519_keypair` | `keypair() -> Result<([u8; 32], [u8; 32]), NcError>` | `(pk, sk)`; `sk` = 32 bytes from `nc_common::randombytes`, stored unclamped; `pk = X25519(sk, 9)`. `NcError::Rng` if the RNG fails. |
| `nc_x25519_public_from_private` | `public_from_private(sk)` | `X25519(sk, 9)` |
| `nc_x25519_shared_secret` | `shared_secret(sk, peer_pk)` | `X25519(sk, peer_pk)` **with the all-zero check** of RFC 7748 Sec. 6.1: `Err(NcError::InvalidInput)` and no secret if the result is all zero |
| `nc_x25519_shared_secret_raw` | `shared_secret_raw(sk, peer_pk)` | the same **without the check**: a low-order peer key gives `Ok([0u8; 32])` |
| `nc_x25519_scalarmult` | `scalarmult(scalar, u)` | `X25519(k, u)` of RFC 7748 Sec. 5; same computation as `_raw` |
| `nc_x25519_check_nonzero` | `check_nonzero(ss) -> bool` | `true` if `ss` is 32 bytes that are not all zero |

Constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`, `SCALARBYTES` (32 each).

Which shared-secret function to call: `shared_secret` for plain ECDH and wherever the protocol
demands the check (TLS 1.3, RFC 8446 Sec. 7.4.2; HPKE, RFC 9180 Sec. 7.1.4); `shared_secret_raw`
only where a specification defines the shared secret as the bare X25519 output. The hybrid
constructions must follow their own specifications on this point; see `../../src/x25519/README.md`.

Input handling as RFC 7748 Sec. 5 prescribes: the scalar is clamped inside the computation
(the stored key is not changed), bit 255 of the u-coordinate is ignored, non-canonical
u-coordinates are reduced, nothing is rejected, the output is canonical.

## Implementation

- `src/fiat/curve25519_64.rs`, `src/fiat/curve25519_32.rs`: the field arithmetic of the
  fiat-crypto project (machine-verified, generated code), **unchanged** upstream files, licence
  files next to them (`src/fiat/README.md`: commit and hashes). This is vendored third-party
  source inside the crate, not a Cargo dependency.
- `src/lib.rs`: the ladder, the conditional swap, the inversion chain and the API, mirroring
  `src/x25519/nc_x25519.c` step by step. The ladder is written once (a macro) and instantiated
  for both field implementations: 5 x 51-bit limbs with `u128` products on targets with 64-bit
  pointers, 10 x 25.5-bit limbs with `u64` products elsewhere. The distinct fiat-crypto types
  for "tight" and "loose" field elements are kept, so the compiler checks the bound rules of
  the generated code.

## Constant time

Same structure as the C code: always 255 ladder steps; the scalar bit is used only as the mask
of a conditional swap, and the mask passes through `nc_common::ct::value_barrier_u64/u32`;
fixed inversion chain; branch-free reduction and encoding; the all-zero check ORs all bytes,
masks the output and only then branches on the verdict, which is the public result of the
function. Secret temporaries are wiped with `nc_common::ct::wipe`; this is best effort, since
safe Rust has no volatile write and the compiler may leave moved copies on the stack. Returned
keys and secrets are plain `[u8; 32]`: the caller wipes them.

`u128` multiplication: on 64-bit targets it compiles to the CPU's widening multiply
(assumed data-independent, see the C README); on a 32-bit target the 32-bit field code is
used, whose `u64` products depend on the core's 32 x 32 -> 64 multiplier, which is not
constant-time on some small cores.

The Rust port has **not** been checked with Valgrind or dudect.

## Tests (`tests/kat.rs`, vectors from `../../tests/kat/x25519/`)

    CARGO_TARGET_DIR=<dir> cargo test -p nc_x25519 -j 2 --release

- RFC 7748 Sec. 5.2 and 6.1: all values; the iterated test with 1 and 1,000 iterations, and
  with 1,000,000 iterations when `NC_FULL_KAT=1` (the chain alternates between the two field
  implementations).
- Wycheproof `x25519_test.json`: all 518 cases, `shared_secret_raw` / `scalarmult` against the
  expected value, `shared_secret` rejecting exactly the 31 cases flagged `ZeroSharedSecret`.
- Self-generated cross-check file (924 cases; C / Rust / Python agreement, not standard vectors).
- Every vector runs through the public function and through **both** field implementations,
  whatever the target.
- API: wrong lengths, `check_nonzero` for every single bit, deterministic and failing RNG
  hooks, 32 Diffie-Hellman round trips, clamped bits and bit 255 ignored, u and u + p agree,
  low-order inputs.
