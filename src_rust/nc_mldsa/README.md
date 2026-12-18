# nc_mldsa: ML-DSA (FIPS 204) in Rust

Native Rust port of `../../src/mldsa` (the libnewciphers wrapper around mldsa-native v2.1.0,
portable C backend). Safe Rust only (`#![forbid(unsafe_code)]`), no FFI, depends only on
`nc_common`.

## What is ported

| Module | Set | pk | sk | sig |
|---|---|---|---|---|
| `mldsa_44` | ML-DSA-44 | 1312 | 2560 | 2420 |
| `mldsa_65` | ML-DSA-65 | 1952 | 4032 | 3309 |
| `mldsa_87` | ML-DSA-87 | 2592 | 4896 | 4627 |

Every module offers the whole API of `include/nc_mldsa.h`:

| Rust | C | Notes |
|---|---|---|
| `keypair()` | `nc_mldsa_<ps>_keypair` | seed `xi` = 32 bytes from `randombytes` |
| `sign(msg, sk)`, `verify(sig, msg, pk)` | `..._sign`, `..._verify` | pure ML-DSA, empty context, hedged (`rnd` = 32 bytes from `randombytes`) |
| `sign_ctx(msg, ctx, sk)`, `verify_ctx(sig, msg, ctx, pk)` | `..._sign_ctx`, `..._verify_ctx` | context of 0..=255 bytes |
| `keypair_internal(&xi)` | `..._keypair_internal` | Algorithm 6, testing only |
| `sign_internal(mprime, &rnd, sk)` | `..._sign_internal` | Algorithm 7 on the formatted `M'`; all-zero `rnd` = deterministic variant |
| `verify_internal(sig, mprime, pk)` | `..._verify_internal` | Algorithm 8 |

Constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`, and at crate level `SEEDBYTES`,
`RNDBYTES`, `CTX_MAXBYTES`.

Signing returns `Result<Vec<u8>, NcError>`: wrong secret-key length `InvalidLength`, context
longer than 255 bytes `InvalidInput`, RNG failure `Rng`. Verification returns `bool` and is
`false` for every invalid input, including a signature or key of the wrong length (FIPS 204
section 3.6.2).

Not provided, as in the C library: HashML-DSA (pre-hash), external-mu, `pk_from_sk`.

The three sets share one implementation driven by a parameter struct. The zeta table is
computed at compile time.

## Differences from the C library

- Buffers are `Vec<u8>` / slices; a failed signing call returns an error instead of a zeroed
  signature and `*siglen = 0`.
- Plain scalar code following the Dilithium reference structure; the x4-batched Keccak and the
  lazy polynomial-vector variants of mldsa-native are not reproduced. Outputs are identical.
- The secret key is not range-checked when it is decoded (FIPS 204 skDecode assumes a
  well-formed key); only its length is checked.
- If the 16-bit counter of ExpandMask were ever exhausted (probability negligible), signing
  returns `NcError::Internal` instead of looping on.

## Constant time

Same structure as the C code: Montgomery / Barrett style reductions and division-free
Decompose / Power2Round, a norm check without early exit, and a branch-free MakeHint. The only
secret-dependent values that decide a branch are the ones the C code declassifies, each
marked `// public: ...` in `src/sign.rs` and `src/poly.rs`:

- the three rejection decisions of the signing loop (`||z||`, `||r0||`, `||c*t0||` together
  with the number of hints); a rejected `z` is never revealed and is wiped;
- the challenge `c~` (part of the signature) in SampleInBall;
- which nibbles of the SHAKE stream are rejected in RejBoundedPoly during key generation
  (the `t_valid` declassification of mldsa-native), not the accepted
  coefficients;
- `rho` (part of the public key) in the rejection sampling of the matrix A;
- hint packing, after the signature has been accepted.

**The Rust port has NOT been checked with Valgrind or dudect.** Wiping relies on
`std::hint::black_box`, which is best effort.

## Tests

`CARGO_TARGET_DIR=target-fips cargo test -j 2 --release -p nc_mldsa` (from `src_rust/`), about
0.2 s of test time. `tests/kat.rs` mirrors `tests/test_mldsa.c`:

- All 84 NIST ACVP cases of `../../tests/kat/mldsa/`. **All pass.**
  - `mldsa_keygen.txt`: 12 (4 per set), `xi` -> `pk`, `sk` byte-exact.
  - `mldsa_siggen.txt`: 42 (ML-DSA-44: 15, -65: 14, -87: 13; 24 external and 18 internal,
    22 deterministic and 20 hedged). External vectors run through `sign_ctx` with `rnd`
    delivered by the `randombytes` hook, through `sign` if the context is empty, and through
    `sign_internal` on a locally formatted `M'`; every signature is byte-exact and verified.
  - `mldsa_sigver.txt`: 30 (10 per set; 6 valid, 24 invalid: modified message, commitment,
    `z`, hint).
- Per set 4 round trips with empty and 0/85/170/255-byte contexts, tamper rejection (message,
  message length, signature bytes including the hint area, signature length +-1, public key,
  context changed / dropped / shortened), hedged signatures differ, deterministic signatures
  repeat, 256-byte context rejected, wrong key lengths, `keypair` equals `keypair_internal` on
  the same RNG bytes.
- Not ported from the C test: RNG-failure propagation (the `nc_common` test hook cannot fail).
