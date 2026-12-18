# nc_slhdsa: SLH-DSA (FIPS 205) in Rust

Native Rust port of `../../src/slhdsa` (the libnewciphers wrapper around slhdsa-c). Safe Rust
only (`#![forbid(unsafe_code)]`), no FFI, depends only on `nc_common`. This is FIPS 205, not
round-3 SPHINCS+.

## What is ported

All 12 parameter sets, one module each:

| Module | Set | n | pk | sk | sig |
|---|---|---|---|---|---|
| `sha2_128s` / `shake_128s` | SLH-DSA-SHA2-128s / SHAKE-128s | 16 | 32 | 64 | 7856 |
| `sha2_128f` / `shake_128f` | SLH-DSA-SHA2-128f / SHAKE-128f | 16 | 32 | 64 | 17088 |
| `sha2_192s` / `shake_192s` | SLH-DSA-SHA2-192s / SHAKE-192s | 24 | 48 | 96 | 16224 |
| `sha2_192f` / `shake_192f` | SLH-DSA-SHA2-192f / SHAKE-192f | 24 | 48 | 96 | 35664 |
| `sha2_256s` / `shake_256s` | SLH-DSA-SHA2-256s / SHAKE-256s | 32 | 64 | 128 | 29792 |
| `sha2_256f` / `shake_256f` | SLH-DSA-SHA2-256f / SHAKE-256f | 32 | 64 | 128 | 49856 |

Every module offers the whole API of `include/nc_slhdsa.h`:

| Rust | C | Notes |
|---|---|---|
| `keypair()` | `..._keypair` | `SK.seed \|\| SK.prf \|\| PK.seed` = `3N` bytes from one `randombytes` call |
| `sign(msg, sk)`, `verify(sig, msg, pk)` | `..._sign`, `..._verify` | pure SLH-DSA, empty context, hedged (`opt_rand` = `N` bytes from `randombytes`) |
| `sign_ctx`, `sign_ctx_deterministic`, `verify_ctx` | same names | context of at most 255 bytes; deterministic: `opt_rand = PK.seed` |
| `hash_sign`, `hash_sign_deterministic`, `hash_verify` | same names | HashSLH-DSA with a `Prehash` function |
| `keypair_internal(sk_seed, sk_prf, pk_seed)` | `..._keypair_internal` | Algorithm 18, testing only |
| `sign_internal(msg, sk, Option<addrnd>)` | `..._sign_internal` | Algorithm 19; `None` = deterministic |
| `verify_internal(sig, msg, pk)` | `..._verify_internal` | Algorithm 20 |

Constants: `N`, `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`, and at crate level
`MAX_CONTEXTBYTES`. `Prehash` has the 12 functions of the C enum: SHA-224, SHA-256, SHA-384,
SHA-512, SHA-512/224, SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 (256-bit
output), SHAKE256 (512-bit output).

Signing returns `Result<Vec<u8>, NcError>`: wrong key or seed length `InvalidLength`, context
longer than 255 bytes `InvalidInput`, RNG failure `Rng`. Verification returns `bool`; any
other signature length is rejected.

The 12 sets share one implementation driven by a parameter struct (`n`, `h`, `d`, `h'`, `a`,
`k`, `m`, hash family).

## Differences from the C library

- Buffers are `Vec<u8>` / slices; an invalid pre-hash id cannot be expressed (`Prehash` is an
  enum), and NULL-pointer cases do not exist.
- The Merkle trees are computed with a simple recursion instead of slhdsa-c's iterative
  tree hash; the hash calls and the results are the same.
- SHA-512/224 and SHA-512/256 are not in `nc_common`, so `src/sha512t.rs` carries a private
  copy of the SHA-512 compression function (checked against `nc_common::sha2::sha512` in a unit
  test) and derives the SHA-512/t initial values with the FIPS 180-4 generation function.
  SHA3-224 uses the generic `nc_common::keccak::Sha3`.
- The SHA-2 sets reuse a hash state that has already absorbed the padded `PK.seed` block, like
  the C code.

## Constant time

SLH-DSA needs no declassification of secret values. As in the C code, the data-dependent
branches (WOTS+ chain lengths, FORS indices, authentication-path order) depend only on the
message digest, which is derived from the public randomizer R, and on FORS / XMSS roots that
every verifier recomputes from the signature. They are marked `// public: ...` in
`src/slh.rs`. `SK.seed` and `SK.prf` only ever enter SHA-2 / Keccak / HMAC, which are
branch-free. Secret temporaries are wiped with `nc_common::ct`.

**The Rust port has NOT been checked with Valgrind or dudect.** Wiping relies on
`std::hint::black_box`, which is best effort.

## Tests

`CARGO_TARGET_DIR=target-fips cargo test -j 2 --release -p nc_slhdsa` (from `src_rust/`), about
20 s of test time on a loaded machine (the tests run in parallel). `tests/kat.rs` mirrors
`tests/test_slhdsa.c`:

- All 146 NIST ACVP cases of `../../tests/kat/slhdsa/`. **All pass.**
  - `slhdsa_keygen.txt`: 48 (4 per set), seeds -> `pk`, `sk` byte-exact.
  - `slhdsa_siggen.txt`: 60. Every `f` set 8 (pure deterministic x2, pure hedged x2, internal
    deterministic / hedged, pre-hash deterministic / hedged); SHA2-128s and SHAKE-128s 4 each;
    192s / 256s one each. In total 32 pure, 14 pre-hash, 14 internal; 32 deterministic,
    28 hedged. As in the C test the file holds the length and the SHA-256 digest of each
    expected signature; the produced signature is hashed and compared, and also verified.
    Hedged external vectors receive `additionalRandomness` through the `randombytes` hook.
    Pre-hash functions covered: SHA2-256, SHA2-384, SHA2-512, SHA2-512/224, SHA2-512/256,
    SHA3-256, SHA3-512, SHAKE-128, SHAKE-256.
  - `slhdsa_sigver.txt`: 38 (16 valid, 22 invalid: modified message, modified R / SIGFORS /
    SIGHT, too small, too large); SHA2-128s and SHAKE-128s 9 each, the other sets 2 each.
- Round trips for all 12 sets (reduced for the `s` sets, as in C): pure / context /
  deterministic / pre-hash / internal, tampered message, R, signature body, PK.root, context,
  wrong lengths, pure-vs-internal and pure-vs-pre-hash domain separation, 256-byte context
  rejected, `keypair` equals `keypair_internal` on the same RNG bytes.
- Unit tests: the private SHA-512 compression function against `nc_common`, and SHA-512/224 and
  SHA-512/256 of "abc".
- Not ported from the C test: RNG-failure propagation (the `nc_common` test hook cannot fail)
  and the NULL-pointer / invalid-enum argument checks (not expressible in Rust).
