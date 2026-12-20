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
| `sign_ctx_deterministic(msg, ctx, sk)` | `..._sign_ctx_deterministic` | deterministic variant (`rnd = 0^32`), no RNG |
| `hash_sign_digest(ph, ctx, alg, sk)`, `hash_sign_digest_deterministic(..)`, `hash_verify_digest(sig, ph, ctx, alg, pk)` | `..._hash_sign_digest`, `..._hash_sign_digest_deterministic`, `..._hash_verify_digest` | HashML-DSA (Algorithms 4/5) on the caller-computed digest `ph = PH(M)`; `alg` is a `nc_mldsa::Prehash` (12 functions, `alg.digest_len()` gives the required length) |
| `compute_mu(msg, ctx, pk)` | `..._compute_mu` | external mu (64 bytes) from public data |
| `sign_extmu(&mu, sk)`, `sign_extmu_deterministic(&mu, sk)`, `verify_extmu(sig, &mu, pk)` | `..._sign_extmu`, `..._sign_extmu_deterministic`, `..._verify_extmu` | Algorithms 7/8 on a caller-computed mu |
| `pk_from_sk(sk)` | `..._pk_from_sk` | secret-key validation (s1/s2 range, t0 and tr consistent) and recovery of pk; `InvalidInput` for an inconsistent key |
| `keypair_internal(&xi)` | `..._keypair_internal` | Algorithm 6: the key pair determined by the 32-byte seed (seed-based key storage) |
| `sign_internal(mprime, &rnd, sk)` | `..._sign_internal` | Algorithm 7 on the formatted `M'`; all-zero `rnd` = deterministic variant |
| `verify_internal(sig, mprime, pk)` | `..._verify_internal` | Algorithm 8 |

Constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`, and at crate level `SEEDBYTES`,
`RNDBYTES`, `CTX_MAXBYTES`, `MUBYTES`.

Signing returns `Result<Vec<u8>, NcError>`: wrong secret-key or digest length `InvalidLength`,
context longer than 255 bytes `InvalidInput`, RNG failure `Rng`. Verification returns `bool` and is
`false` for every invalid input, including a signature or key of the wrong length (FIPS 204
section 3.6.2).

Not provided: the optional key-generation pairwise consistency test of the C build
(`NC_MLDSA_KEYGEN_PCT`, a FIPS 140-3 module self-test that is off by default in C as well).

The three sets share one implementation driven by a parameter struct. The zeta table is
computed at compile time.

## Differences from the C library

- Buffers are `Vec<u8>` / slices; a failed signing call returns an error instead of a zeroed
  signature and `*siglen = 0`.
- Plain scalar code following the Dilithium reference structure; the x4-batched Keccak and the
  lazy polynomial-vector variants of mldsa-native are not reproduced. Outputs are identical.
- Every signing function first checks that all coefficients of s1 and s2 in the secret key
  are in `[-eta, eta]` and returns `NcError::InvalidInput` if one is not, before it draws
  random bytes (`check_sk_range` in `src/sign.rs`; the same rule as in the C library). The
  key encoding has room for coefficients below `-eta`, and a signature made with such a key
  can leak secret information. The check examines every stored value without a branch and
  decides on the accumulated verdict alone. It is the range check only: use `pk_from_sk` to
  validate an imported key completely (t0 and tr). A malformed key cannot hang or panic the
  signer (tested).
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
0.5 s of test time. `tests/kat.rs` mirrors `tests/test_mldsa.c`:

- All 228 NIST ACVP cases of `../../tests/kat/mldsa/`. **All pass.**
  - `mldsa_siggen_ext.txt`: 66 (48 preHash = HashML-DSA with all 12 hash functions per set,
    18 externalMu; deterministic and hedged). Hedged vectors go through the hedged API with
    `rnd` from the hook, deterministic ones through the `_deterministic` API under a hook that
    panics if `randombytes` is called. The public key comes from `pk_from_sk` on the ACVP
    secret key. The stored digest `ph` is cross-checked against `nc_common` for the seven
    functions it implements (SHA-256, SHA-512, SHA3-256/384/512, SHAKE128/256).
  - `mldsa_sigver_ext.txt`: 78 (preHash and externalMu; 16 valid, 62 invalid).
  - deterministic external vectors of `mldsa_siggen.txt` are also reproduced through
    `sign_ctx_deterministic` and `compute_mu` + `sign_extmu_deterministic`; keyGen vectors also
    check `pk_from_sk(sk) == pk`.
  - `mldsa_keygen.txt`: 12 (4 per set), `xi` -> `pk`, `sk` byte-exact.
  - `mldsa_siggen.txt`: 42 (ML-DSA-44: 15, -65: 14, -87: 13; 24 external and 18 internal,
    22 deterministic and 20 hedged). External vectors run through `sign_ctx` with `rnd`
    delivered by the `randombytes` hook, through `sign` if the context is empty, and through
    `sign_internal` on a locally formatted `M'`; every signature is byte-exact and verified.
  - `mldsa_sigver.txt`: 30 (10 per set; 6 valid, 24 invalid: modified message, commitment,
    `z`, hint).
- `tests/wycheproof.rs`: Project Wycheproof, the nine files
  `../../tests/kat/mldsa/wycheproof_*.txt` (1138 tests; source, commit, SHA-256, format and
  the meaning of every check in `../../tests/kat/mldsa/README.md`), applied as `doc/mldsa.md`
  of Wycheproof describes. sign_seed: `keypair_internal(xi)` must give the public key;
  sign_noseed: `pk_from_sk(sk)` must give it. A test without `rnd` is signed with
  `sign_ctx_deterministic` under a hook that panics if `randombytes` is called, the test with
  `rnd` with the hedged `sign_ctx` and `rnd` from the hook; both also through `sign_internal`
  on `M'`, and through `sign_extmu_deterministic` / `sign_extmu` on `mu`, which must equal
  `compute_mu`. Every signature is byte-exact and verified. Contexts of 256 bytes give
  `NcError::InvalidInput` (verification: `false`), secret keys of a wrong length
  `NcError::InvalidLength`, public keys and signatures of a wrong length `false`. verify:
  227 valid, 404 invalid. **1129 tests are run and pass.** The other 9 are the seeds of a
  wrong length: `keypair_internal` takes `&[u8; 32]`, so they cannot be passed and are
  counted as not applicable (the Python tests run them). Each test function fails unless run
  + not applicable equals `numberOfTests` of the file and the split is the expected one.
  The six `InvalidPrivateKey` tests (s1 or s2 out of range) expect signing to fail: the
  test requires all eight signing functions and `pk_from_sk` to return
  `NcError::InvalidInput` for these keys, under a hook that panics if random bytes are drawn.
- Per set 4 round trips with empty and 0/85/170/255-byte contexts, tamper rejection (message,
  message length, signature bytes including the hint area, signature length +-1, public key,
  context changed / dropped / shortened), hedged signatures differ, deterministic signatures
  repeat, 256-byte context rejected, wrong key lengths, `keypair` equals `keypair_internal` on
  the same RNG bytes.
- Per set: HashML-DSA round trips with all 12 pre-hash functions (wrong OID, digest, digest
  length, context rejected; pure-vs-pre-hash domain separation), external mu in both directions,
  `pk_from_sk` (modified rho / tr / t0, out-of-range s1 rejected), signing with an all-ones
  s1/s2 terminates.
- `rng_failure`, all 3 sets: a failing RNG (`nc_common::set_randombytes_try_hook`) makes `keypair`,
  `sign`, `sign_ctx`, `hash_sign_digest` and `sign_extmu` return `NcError::Rng` on their single
  request (the seed buffer is wiped, no output exists yet); the `*_deterministic` and
  `*_internal` functions, `compute_mu`, `pk_from_sk` and verification never ask for randomness.
