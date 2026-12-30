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
| `hash_sign`, `hash_sign_deterministic`, `hash_verify` | same names | HashSLH-DSA with a `Prehash` function; one weaker than the set is refused (below) |
| `keypair_internal(sk_seed, sk_prf, pk_seed)` | `..._keypair_internal` | Algorithm 18: the key pair determined by the three n-byte seeds (known-answer tests, seed-based key storage) |
| `sign_internal(msg, sk, Option<addrnd>)` | `..._sign_internal` | Algorithm 19; `None` = deterministic |
| `verify_internal(sig, msg, pk)` | `..._verify_internal` | Algorithm 20 |

Constants: `N`, `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`, and at crate level
`MAX_CONTEXTBYTES`. `Prehash` has the 12 functions of the C enum: SHA-224, SHA-256, SHA-384,
SHA-512, SHA-512/224, SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 (256-bit
output), SHAKE256 (512-bit output).

Signing returns `Result<Vec<u8>, NcError>`: wrong key or seed length `InvalidLength`, context
longer than 255 bytes or a pre-hash weaker than the set `InvalidInput`, RNG failure `Rng`.
Verification returns `bool`; any other signature length is rejected.

**Pre-hash strength**, as in the C library (`src/slhdsa/README.md`, "Minimum strength of the
pre-hash"): FIPS 205 section 10.2 asks for a pre-hash with "at least 8n bits of classical
security strength against both collision and second preimage attacks". `hash_sign` and
`hash_sign_deterministic` return `InvalidInput` (before any `randombytes` request), and
`hash_verify` returns `false`, for a `Prehash` with less collision strength (FIPS 202 Table 4):
the three 224-bit functions on every set; SHA-256, SHA-512/256, SHA3-256 and SHAKE128 on the
192 and 256 sets; SHA-384 and SHA3-384 on the 256 sets. The table is in the `Prehash` docs.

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

`CARGO_TARGET_DIR=target-fips cargo test -j 2 -p nc_slhdsa` (from `src_rust/`), about 2 minutes
of test time on a loaded machine (the tests run in parallel; the additional `s`-set sigGen
vectors account for most of it). `tests/kat.rs` mirrors
`tests/test_slhdsa.c`:

- All 210 NIST ACVP cases of `../../tests/kat/slhdsa/` give the expected result: 187 known
  answers and 23 expected refusals, the pre-hash vectors whose pre-hash is weaker than their set
  (signing must return `InvalidInput` without an RNG request, verification `false` whatever the
  expected result; the number per file is asserted: sigGen 4 + 13, sigVer 1 + 5).
  - `slhdsa_siggen_ext.txt`: 57 further sigGen vectors. HashSLH-DSA with all 12 pre-hash
    functions on the 128f sets (22; SHA2-224, SHA3-224 and SHA3-384 do not occur in the first
    file), and for SHA2-192s, SHA2-256s, SHAKE-192s, SHAKE-256s each: pure hedged, internal
    deterministic, internal hedged, pre-hash deterministic, pre-hash hedged; for the 128s sets
    internal hedged and pre-hash deterministic; 11 more give each set and variant whose pre-hash
    vectors all use a weaker pre-hash one with a strong enough pre-hash. Every `s` set therefore
    has bit-exact vectors for every interface. The signed pre-hash functions are the nine that
    some set accepts; the three 224-bit ones occur only as refusals.
  - `slhdsa_sigver_ext.txt`: 7 HashSLH-DSA sigVer vectors for SHA2-224, SHA3-224, SHA3-384
    (1 valid, 6 invalid); the five 224-bit ones (the valid one among them) are refused.
  - `slhdsa_keygen.txt`: 48 (4 per set), seeds -> `pk`, `sk` byte-exact.
  - `slhdsa_siggen.txt`: 60. Every `f` set 8 (pure deterministic x2, pure hedged x2, internal
    deterministic / hedged, pre-hash deterministic / hedged); SHA2-128s and SHAKE-128s 4 each;
    192s / 256s one each. In total 32 pure, 14 pre-hash, 14 internal; 32 deterministic,
    28 hedged. As in the C test the file holds the length and the SHA-256 digest of each
    expected signature; the produced signature is hashed and compared, and also verified.
    Hedged external vectors receive `additionalRandomness` through the `randombytes` hook.
    Pre-hash functions in the file: SHA2-256, SHA2-384, SHA2-512, SHA2-512/256, SHA3-256,
    SHA3-512, SHAKE-128, SHAKE-256; 4 of the 14 pre-hash vectors are refusals.
  - `slhdsa_sigver.txt`: 38 (16 valid, 22 invalid: modified message, modified R / SIGFORS /
    SIGHT, too small, too large); SHA2-128s and SHAKE-128s 9 each, the other sets 2 each. The
    valid SHAKE-128s vector with SHA2-512/224 (tc 351) is refused.
- `prehash_policy_*` (one test per set): every `Prehash` on the set. Refused ones fail in
  `hash_sign` / `hash_sign_deterministic` without an RNG request and in `hash_verify` - on the
  `f` sets for a signature that FIPS 205 Algorithm 25 without the rule accepts (`sign_internal`
  over M' built by the test with `nc_common`'s hash functions; for SHA-512/224 and SHA-512/256,
  which `nc_common` lacks, an arbitrary signature). Accepted ones on the `f` sets round-trip and
  verify with `verify_internal` over the test's M'. The `s` sets run only the refusals.
- Round trips for all 12 sets: pure signing, tampered message, R, signature body, PK.root,
  wrong lengths, pure-vs-internal domain separation, 256-byte context rejected, `keypair`
  equals `keypair_internal` on the same RNG bytes. The `f` sets also run random round trips of
  the context / deterministic / pre-hash / internal interfaces and check that the deterministic
  functions never call `randombytes`; for the `s` sets (slow signing) that half is left out, as
  in C, because those interfaces are covered bit-exactly by the sigGen vectors above.
- Unit tests: the private SHA-512 compression function against `nc_common`, and SHA-512/224 and
  SHA-512/256 of "abc".
- `rng_failure`: a failing RNG (`nc_common::set_randombytes_try_hook`) makes `keypair`, `sign`,
  `sign_ctx` and `hash_sign` return `NcError::Rng` on their single request (all 12 sets; the seed
  buffer is wiped, no output exists yet); for the two 128f sets also with real keys, and the
  `*_deterministic` / `*_internal` functions and verification never ask for randomness.
- Not ported from the C test: the NULL-pointer / invalid-enum argument checks (not expressible
  in Rust).
