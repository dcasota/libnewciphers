# newciphers.ecdh

Pure-Python port of `src/ecdh`: elliptic-curve Diffie-Hellman on NIST P-256 (secp256r1) and P-384
(secp384r1) — the ECC CDH primitive of SP 800-56A Rev. 3 Sec. 5.7.1.2
(cofactor 1) with the encodings of TLS 1.3 (RFC 8446 Sec. 4.2.8.2, 7.4.2). Details of the
scheme, the standards and the validation rules: `../../../src/ecdh/README.md`.

**Not post-quantum.** The two curves are here because post-quantum constructions need them:
they are the classical halves of the hybrid key exchanges SecP256r1MLKEM768 and
SecP384r1MLKEM1024 and of the HPKE hybrid KEMs MLKEM768-P256 and MLKEM1024-P384, and the groups
of DHKEM(P-256) / DHKEM(P-384) of plain HPKE (RFC 9180). **Not implemented:** ECDSA, compressed
points, other curves (no P-521: no post-quantum hybrid of the library uses it).

## API

Objects `p256`, `p384` (also `PARAMETER_SETS["p256"]` ...), each with

| Member | |
|---|---|
| `keypair() -> (pk, sk)` | d uniform in [1, n-1] by rejection sampling (FIPS 186-5 A.2.2 / A.4.2, SP 800-56A 5.6.1.2.2), at most 64 candidates |
| `public_from_private(sk) -> pk` | `pk = d * G` |
| `shared_secret(sk, peer_pk) -> ss` | full validation of `peer_pk`, then the x-coordinate of `d * Q` |
| `validate_public(pk) -> bool` | full public-key validation (SP 800-56A 5.6.2.3.3) |
| `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES` | 65 / 32 / 32 (P-256), 97 / 48 / 48 (P-384) |

Public key: `0x04 || X || Y`; private key and shared secret: fixed-length big-endian `bytes`.
`NcError` for a wrong type or length, an invalid peer key, a private key outside [1, n-1], or
64 rejected candidates in a row; an exception raised by the RNG hook propagates.
`validate_public` returns `False` for anything that is not a valid key (wrong type included).

Bit-compatible with the C library: the same random bytes give the same key pair, all outputs
are checked against the same vector files.

## Implementation

`core.py` follows the C code step by step (complete formulas of Renes-Costello-Batina 2016,
Algorithms 4 and 6; 4-bit windows; one inversion) with Python integers.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter itself
are data-dependent). This port is for study, testing and interoperability, not for protecting
secrets. Secrets belong to the native backend (`newciphers.backend`), which runs the same
operation in the C library.

**Backend wiring:** `__init__.py` ends with the `_backend.wire(__name__)` lines. With the
default backend the four operations of `p256` and `p384` are calls of the C library
`nc_ecdh`; the pure code runs only with `NEWCIPHERS_BACKEND=pure`. `validate_public` returns
`False` for a byte string of the wrong length in both backends.

## Tests

`tests/test_ecdh.py`, 15 tests: domain parameters (p and n prime, G on the curve, n·G = O,
Hasse bound), the complete formulas against textbook affine arithmetic (all pairs out of
infinity, G, 2G, −G, −2G and random points), NIST CAVP ECC CDH (25 per curve), CAVP KeyPair
(10 per curve, also through `keypair()`), CAVP PKV (12 per curve), RFC 5903 Section 8, Project
Wycheproof `ecdh_secp*r1_ecpoint_test` (all 1,145 tests), own invalid-curve / twist / encoding
tests, private keys outside the range, rejection sampling and RNG failure.

    cd src_python && NEWCIPHERS_BACKEND=pure python -m unittest tests.test_ecdh

Status (2026-12-19, Python 3.14): 15 tests OK in about 5 s (full vector sets; no reduced set
is needed). Speed: one `shared_secret` takes about 7 ms (P-256), 14 ms (P-384).
