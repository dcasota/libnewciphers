# nc_ed25519

Native Rust port of `../../src/ed25519`: **Ed25519, Ed25519ctx and Ed25519ph as defined in
RFC 8032 (January 2017), Sec. 5.1**. No FFI, `#![forbid(unsafe_code)]`, depends only on
`nc_common`. Needs Rust 1.83 or later (the fiat-crypto files use `const fn` with `&mut`
parameters).

**Ed25519 is not post-quantum**: Shor's algorithm breaks it. It is not part of CNSA 2.0.
**Not implemented:** Ed448, batch verification, a digest-input form of Ed25519ph, an
expanded-key or key-pair form of the private key.

## API (everything in `include/nc_ed25519.h`)

| C | Rust | What it does |
|---|---|---|
| `nc_ed25519_keypair` | `keypair() -> Result<(Vec<u8>, Vec<u8>), NcError>` | `(pk, sk)`; `sk` = 32 bytes from `nc_common::randombytes` (the seed). `NcError::Rng` if the RNG fails. |
| `nc_ed25519_keypair_derand` | `keypair_derand(seed)` | the same from a given 32-byte seed; `sk` is the seed |
| `nc_ed25519_public_from_private` | `public_from_private(sk) -> Result<Vec<u8>, NcError>` | the public key of a seed (RFC 8032 Sec. 5.1.5) |
| `nc_ed25519_sign` | `sign(msg, sk) -> Result<Vec<u8>, NcError>` | Ed25519 signature, 64 bytes, deterministic |
| `nc_ed25519_verify` | `verify(sig, msg, pk) -> bool` | `false` also for a signature or key of the wrong length |
| `nc_ed25519_sign_ctx`, `_verify_ctx` | `sign_ctx(msg, ctx, sk)`, `verify_ctx(sig, msg, ctx, pk)` | Ed25519ctx, context of 1 to 255 bytes |
| `nc_ed25519_sign_ph`, `_verify_ph` | `sign_ph(msg, ctx, sk)`, `verify_ph(sig, msg, ctx, pk)` | Ed25519ph: the message is hashed with SHA-512 by the function; context of 0 to 255 bytes |

Constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `SEEDBYTES` (32 each), `BYTES` (64),
`CTX_MAXBYTES` (255). A private key that is not 32 bytes, an empty context for Ed25519ctx or a
context of more than 255 bytes give `Err(NcError::InvalidLength)` from the signing functions
and `false` from the verifying ones.

The private key is the 32-byte **seed** of RFC 8032 (the `CurvePrivateKey` of RFC 8410). The
signing functions derive scalar, prefix and public key from it on every call; there is no
function that takes a public key next to the private key (signing with a public key that does
not belong to the private key reveals the key). Signing draws no randomness.

## Verification rules

The same as in C and Python; `../../src/ed25519/README.md` explains them. A signature
`R || S` on `M` under `A` is accepted iff: it is 64 bytes; `S < L`; `A` decodes strictly
(canonical y, a point of the curve, not "x = 0 with sign bit 1") and is not of small order;
`R` decodes strictly and is not of small order; and the **cofactorless** equation
`[S]B = R + [k]A` holds. Signatures that only a cofactored verifier accepts are rejected.
Verification is variable time (public data).

## Implementation

- Field arithmetic: the fiat-crypto files that `nc_x25519` vendors
  (`../nc_x25519/src/fiat/curve25519_64.rs`, `curve25519_32.rs`; unchanged upstream files,
  licence files and hashes in `../nc_x25519/src/fiat/`). They are compiled into this crate as
  private modules with `#[path]`, so the workspace holds one copy of them. That ties the
  crate to its place in this workspace (`publish = false`).
- `src/lib.rs`: group law (RFC 8032 Sec. 5.1.4, complete formulas), fixed-window scalar
  multiplication, scalars modulo L, encodings and EdDSA, mirroring `src/ed25519/nc_ed25519.c`.
  The group code is written once (a macro) and instantiated for both field implementations:
  5 x 51-bit limbs with `u128` products on targets with 64-bit pointers, 10 x 25.5-bit limbs
  with `u64` products elsewhere. Unlike the C code it keeps every field element "tight"
  (a carry after each addition and subtraction); the values are the same.
- SHA-512 is `nc_common::sha2::Sha512`.

## Constant time

Same structure as the C code: 64 fixed 4-bit windows per scalar multiplication; the table
entry is selected by reading all 16 entries under a mask that passes through
`nc_common::ct::value_barrier_u64/u32`; complete formulas without special cases; 260 identical
steps for a reduction modulo L with a masked subtraction; fixed inversion chain; branch-free
encoding. Secret temporaries are wiped with `nc_common::ct::wipe`; this is best effort, since
safe Rust has no volatile write and the compiler may leave moved copies of field elements on
the stack. Returned keys are plain `Vec<u8>`: the caller wipes them. **The Rust port has NOT
been checked with Valgrind or dudect.**

## Tests (`tests/kat.rs`, vectors from `../../tests/kat/ed25519/`)

No expected value was produced by libnewciphers; sources and versions are in
`../../tests/kat/ed25519/README.md`.

- RFC 8032 Sec. 7.1, 7.2, 7.3: all 10 vectors (public key, signature, verification,
  separation of the three schemes).
- Project Wycheproof `ed25519_test.json`: all 210 cases; the 29 "acceptable" ones as the
  verdict file says (21 accepted, 8 rejected).
- ed25519-speccheck: 12 cases; crafted edge cases with libsodium verdicts: 97 cases.
- 212 key pairs and signatures computed by OpenSSL.
- The key pair of RFC 8410 Sec. 10.
- API: wrong lengths, context rules, determinism, every bit of signature and public key
  flipped, RNG failure.

Every pure-Ed25519 vector runs through the public functions and through both field
implementations (`test_backends`, hidden from the documentation), which must agree.

```
cd src_rust
cargo test -p nc_ed25519 --release
```
