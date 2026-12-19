# nc_ecdh (Rust)

Native Rust port of `src/ecdh`: elliptic-curve Diffie-Hellman on NIST P-256 (secp256r1) and P-384
(secp384r1) — the ECC CDH primitive of SP 800-56A Rev. 3 Sec. 5.7.1.2
(cofactor 1) with the encodings of TLS 1.3 (RFC 8446 Sec. 4.2.8.2, 7.4.2). `#![forbid(unsafe_code)]`,
no dependency besides `nc_common`. Details of the scheme, the standards and the validation rules:
`../../src/ecdh/README.md`.

**Not post-quantum.** The two curves are here because post-quantum constructions need them:
they are the classical halves of the hybrid key exchanges SecP256r1MLKEM768 and
SecP384r1MLKEM1024 and of the HPKE hybrid KEMs MLKEM768-P256 and MLKEM1024-P384, and the groups
of DHKEM(P-256) / DHKEM(P-384) of plain HPKE (RFC 9180). **Not implemented:** ECDSA, compressed
points, other curves (no P-521: no post-quantum hybrid of the library uses it).

## API

Modules `nc_ecdh::p256`, `nc_ecdh::p384`, each with

| Item | |
|---|---|
| `keypair() -> Result<(Vec<u8>, Vec<u8>), NcError>` | `(pk, sk)`; d uniform in [1, n-1] by rejection sampling (FIPS 186-5 A.2.2 / A.4.2, SP 800-56A 5.6.1.2.2), at most 64 candidates |
| `public_from_private(sk: &[u8]) -> Result<Vec<u8>, NcError>` | `pk = d * G` |
| `shared_secret(sk: &[u8], peer_pk: &[u8]) -> Result<Vec<u8>, NcError>` | full validation of `peer_pk`, then the x-coordinate of `d * Q` |
| `validate_public(pk: &[u8]) -> bool` | full public-key validation (SP 800-56A 5.6.2.3.3) |
| `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES` | 65 / 32 / 32 (P-256), 97 / 48 / 48 (P-384) |

Public key: `0x04 || X || Y`; private key and shared secret: fixed-length big-endian. Errors:
`NcError::InvalidLength` (wrong buffer length), `NcError::InvalidInput` (invalid peer key, or a
private key outside [1, n-1]), `NcError::Rng` (RNG failure, or 64 rejected candidates in a
row), `NcError::Internal` (result at infinity: unreachable for valid inputs).
`nc_ecdh::KEYPAIR_MAX_TRIES` = 64.

Bit-compatible with the C library: the same random bytes give the same key pair (tested with
the NIST KeyPair vectors through a scripted RNG), and all outputs are checked against the same
vector files.

## Implementation

- `src/fiat/`: the fiat-crypto field arithmetic, unchanged upstream Rust files (see the README
  there). `*_64.rs` on 64-bit targets, `*_32.rs` elsewhere. The hidden module `nc_ecdh::fe32`
  exposes the same API over the 32-bit code on every target; it exists for the tests.
- `src/field.rs`: trait `Field` and one wrapper type per field and limb size.
- `src/curve.rs`: the port of `ecdh_curve.inc`, generic over `Field`: complete addition and
  doubling (Renes-Costello-Batina 2016, Algorithms 4 and 6), fixed 4-bit window scalar
  multiplication with masked table selection, inversion with a fixed sequence, validation, key
  generation.
- `src/params.rs`: domain parameters.

## Constant time

The structure of the C code is kept: fixed number of point operations, complete formulas, table
selection by scanning all 16 entries under a mask from `nc_common::ct::ct_mask_u64` (which
passes it through `std::hint::black_box`), no secret-dependent branch or index. The three
verdicts that are branched on (rejection flag of a candidate, "private key in range", "result is
finite") are the declassification points of the C code and are commented `// public:`.
Public-key validation is not constant-time (public data).

**Not checked with Valgrind or dudect.** `black_box` is a best-effort barrier. Wiping uses
`nc_common::ct::{memzero, wipe}` on the table, the accumulator, the temporaries of the point
operations and the byte buffers; values that the compiler moved or copied (field elements are
`Copy`) may leave copies on the stack that are not wiped. The returned `Vec<u8>` (private key,
shared secret) is the caller's to wipe. On 32-bit targets the 64-bit products of the `_32` code
and their timing depend on the target's multiplier (see the C README).

## Tests

`tests/kat.rs`, 11 tests, each over the default field code and over `fe32`: NIST CAVP ECC CDH
(25 per curve), CAVP KeyPair (10 per curve, also through `keypair()`), CAVP PKV (12 per curve),
RFC 5903 Section 8, Project Wycheproof `ecdh_secp*r1_ecpoint_test` (1,145 tests), the self-made
keys of `own_public_keys.txt`, every single-bit change of the encoding of G, other encodings
and lengths, private keys outside the range, round trips, rejection sampling at the boundaries
and RNG failure (`set_randombytes_try_hook`).

    cd src_rust && cargo test -p nc_ecdh --release

Status (2026-12-19, rustc 1.97, x86-64 Windows): 11 passed, 0 failed, about 2 s.
