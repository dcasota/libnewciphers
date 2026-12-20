# nc_mlkem: ML-KEM (FIPS 203) in Rust

Native Rust port of `../../src/mlkem` (the libnewciphers wrapper around mlkem-native v2.1.0,
portable C backend). Safe Rust only (`#![forbid(unsafe_code)]`), no FFI, depends only on
`nc_common`.

## What is ported

| Module | Set | pk (ek) | sk (dk) | ct | ss |
|---|---|---|---|---|---|
| `mlkem_512` | ML-KEM-512 | 800 | 1632 | 768 | 32 |
| `mlkem_768` | ML-KEM-768 | 1184 | 2400 | 1088 | 32 |
| `mlkem_1024` | ML-KEM-1024 | 1568 | 3168 | 1568 | 32 |

Every module offers the whole API of `include/nc_mlkem.h`:

| Rust | C | Notes |
|---|---|---|
| `keypair()` | `nc_mlkem_<ps>_keypair` | draws `d \|\| z` (64 bytes) with one `randombytes` call |
| `keypair_derand(&[u8; 64])` | `..._keypair_derand` | ML-KEM.KeyGen_internal: the key pair determined by the seed `d \|\| z` (seed-based key storage) |
| `encaps(pk)` | `..._encaps` | section 7.2 modulus check, then 32 bytes `m` from `randombytes` |
| `encaps_derand(pk, &[u8; 32])` | `..._encaps_derand` | ML-KEM.Encaps_internal incl. the check; `m` must be 32 fresh random secret bytes (known-answer tests or a caller-supplied RNG) |
| `decaps(ct, sk)` | `..._decaps` | section 7.3 hash check; implicit rejection (`J(z \|\| c)`, still `Ok`) |
| `check_pk(pk)`, `check_sk(sk)` | `..._check_pk/_check_sk` | the input checks on their own |

Constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `CIPHERTEXTBYTES`, `BYTES`, and at crate level
`KEYPAIR_SEEDBYTES`, `ENCAPS_SEEDBYTES`.

Errors (`nc_common::NcError`): wrong buffer length `InvalidLength`; failed section 7.2 or 7.3
check `InvalidInput` (C: `NC_MLKEM_ERR_INVALID_PK` / `_INVALID_SK`); RNG failure `Rng`.

The three sets share one implementation driven by a small parameter struct (`k`, `eta1`,
`eta2`, `du`, `dv`). The zeta table is computed at compile time.

## Differences from the C library

- Buffers are `Vec<u8>` / slices; the length ("type") checks that the fixed-size C API leaves to
  the caller are done here and reported as `InvalidLength`.
- On an RNG failure nothing is returned, so there is no output to zeroize; the seed buffer is
  wiped.
- The arithmetic follows the same algorithms (Montgomery / Barrett reduction, NTT,
  division-free compression with the mlkem-native constants) but is written as plain scalar
  loops; the x4-batched Keccak of the C code is not reproduced. Outputs are identical.
- mlkem-native's optional pairwise consistency test (C build option `NC_MLKEM_KEYGEN_PCT`, off
  by default; a FIPS 140-3 module self-test that FIPS 203 does not require) is not ported.

## Constant time

Same structure as the C code: no division or modulo on secrets (Barrett / Montgomery
reduction, multiply-and-shift compression), message encoding and decoding with masks, the
re-encryption check in `decaps` is a constant-time comparison whose result stays a secret bit
and selects between the real key and `J(z || c)` with a constant-time conditional move.
Branches on data exist only where the C code has them on public values (marked
`// public: ...`): the rejection sampling of the matrix A from `rho`, and the results of the
section 7.2 / 7.3 checks. Secret temporaries are wiped with `nc_common::ct`.

**The Rust port has NOT been checked with Valgrind or dudect.** Wiping and value barriers
rely on `std::hint::black_box`, which is best effort.

## Tests

`CARGO_TARGET_DIR=target-fips cargo test -j 2 --release -p nc_mlkem` (from `src_rust/`), about
0.2 s of test time. `tests/kat.rs` mirrors `tests/test_mlkem.c`:

- All 240 NIST ACVP cases of `../../tests/kat/mlkem/acvp_mlkem.txt`, per parameter set:
  25 keyGen (`d`, `z` -> `ek`, `dk`), 25 encapsulation (`ek`, `m` -> `c`, `K`), 5 valid and
  5 modified-ciphertext decapsulations (implicit-rejection key), 10 decapsulation-key checks,
  10 encapsulation-key checks. **All pass.**
- `tests/wycheproof.rs`: Project Wycheproof, the twelve files
  `../../tests/kat/mlkem/wycheproof_*.txt` (1725 tests; source, commit, SHA-256 and format in
  `../../tests/kat/mlkem/README.md`). Key generation from the seed (300 tests),
  encapsulation with a given `m` (399 valid; 336 encapsulation keys that fail the modulus
  check give `NcError::InvalidInput`, 60 of a wrong length `NcError::InvalidLength`), key
  generation plus decapsulation (483 valid, 90 of them with the implicit-rejection key; 60
  ciphertexts of a wrong length give `NcError::InvalidLength`), decapsulation with a given
  `dk` (9 valid; 6 keys that fail the hash check, 6 keys and 6 ciphertexts of a wrong length).
  **1665 tests are run and pass.** The other 60 are the seeds of a wrong length:
  `keypair_derand` takes `&[u8; 64]`, so they cannot be passed and are counted as not
  applicable (the Python tests run them). Each test function fails unless run + not
  applicable equals `numberOfTests` of the file and the split is the expected one.
- Per set 10 random round trips with tampered ciphertext, tampered `dk_PKE`, tampered `ek`
  copy / `H(ek)` / `z` in `dk`, `ek` coefficient `>= q` rejected and `q - 1` accepted, wrong
  lengths, and randomized `keypair` / `encaps` equal to the derandomized functions on the same
  RNG bytes.
- `rng_failure`, all 3 sets: a failing RNG (`nc_common::set_randombytes_try_hook`) makes `keypair` and
  `encaps` return `NcError::Rng` on their single request; `keypair_derand`, `encaps_derand`,
  `decaps` and the key checks never ask for randomness.
