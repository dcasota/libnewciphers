# ed25519: Ed25519 (RFC 8032)

Pure-Python port of `../../../src/ed25519` (C API: `include/nc_ed25519.h`): **Ed25519,
Ed25519ctx and Ed25519ph of RFC 8032 (January 2017), Sec. 5.1**, written with Python integers
from the formulas of RFC 8032 Sec. 5.1. Standard library only (`hashlib` supplies SHA-512).

**Ed25519 is not post-quantum**: Shor's algorithm breaks it. It is not part of CNSA 2.0.
**Not implemented:** Ed448, batch verification, a digest-input form of Ed25519ph, an
expanded-key or key-pair form of the private key.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent; this port indexes its table with the scalar window). The Python
port is for study, testing and interoperability, not for protecting secrets. Secrets belong to
the native backend (`newciphers.backend`), which runs the same operation in the C library.

## What is ported

| C | Python | Result |
|---|---|---|
| `nc_ed25519_keypair` | `ed25519_keypair()` | `(pk, sk)`; `sk` = 32 bytes from `newciphers.common.randombytes` (the seed) |
| `nc_ed25519_keypair_derand` | `ed25519_keypair_derand(seed)` | `(pk, sk)` from a given seed; `sk` is the seed |
| `nc_ed25519_public_from_private` | `ed25519_public_from_private(sk)` | the public key of a seed |
| `nc_ed25519_sign` | `ed25519_sign(msg, sk)` | 64-byte signature, deterministic |
| `nc_ed25519_verify` | `ed25519_verify(sig, msg, pk)` | `bool` |
| `nc_ed25519_sign_ctx`, `nc_ed25519_verify_ctx` | `ed25519_sign_ctx(msg, ctx, sk)`, `ed25519_verify_ctx(sig, msg, ctx, pk)` | Ed25519ctx, context of 1 to 255 bytes |
| `nc_ed25519_sign_ph`, `nc_ed25519_verify_ph` | `ed25519_sign_ph(msg, ctx, sk)`, `ed25519_verify_ph(sig, msg, ctx, pk)` | Ed25519ph: the message is hashed with SHA-512 by the function; context of 0 to 255 bytes |

Everything in the C header is ported. Constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`,
`SEEDBYTES` (32 each), `BYTES` (64), `CTX_MAXBYTES` (255). Inputs are `bytes`, `bytearray` or
`memoryview`; outputs are `bytes`.

Errors, as `PORTING.md` prescribes and identically in both backends: a wrong type, a key of the
wrong length, a context of more than 255 bytes or an empty context for Ed25519ctx raise
`NcError` (also in the verify functions); a signature of the wrong length is simply invalid
(`False`).

The private key is the 32-byte **seed** of RFC 8032 (the `CurvePrivateKey` of RFC 8410). The
signing functions derive scalar, prefix and public key from it on every call; there is no
function that takes a public key next to the private key.

## Verification rules

The same as in C and Rust (`../../../src/ed25519/README.md` explains them): 64 bytes; `S < L`;
`A` decodes strictly (canonical y, a point of the curve, not "x = 0 with sign bit 1") and is
not of small order; `R` decodes strictly and is not of small order; the **cofactorless**
equation `[S]B = R + [k]A` holds. Signatures that only a cofactored verifier accepts are
rejected.

## Backend wiring

`__init__.py` ends with the usual `_backend.wire(__name__)` lines: with the default backend
every function is one call of the C library `nc_ed25519` (constant-time key generation and
signing), and the pure code of this package runs only with `NEWCIPHERS_BACKEND=pure`. The
function names follow the wiring rules of `PORTING.md` (`nc_ed25519_<name>` is the
module-level `ed25519_<name>`; the `verify` functions return `bool`). One small adapter in
`newciphers/_native/_schemes.py` (`_ed25519_adapter`) raises `NcError` for a bad context
length before a verify call, where the C function would only return "non-zero"; it looks at
the length only.

## Tests (`tests/test_ed25519.py`, vectors from `../../tests/kat/ed25519/`)

No expected value was produced by libnewciphers; sources and versions are in
`../../../tests/kat/ed25519/README.md`.

- RFC 8032 Sec. 7.1, 7.2, 7.3: all 10 vectors.
- Project Wycheproof `ed25519_test.json`: all 210 cases; the 29 "acceptable" ones as the
  verdict file says.
- ed25519-speccheck (12 cases) and the crafted edge cases with libsodium verdicts (97).
- 212 key pairs and signatures computed by OpenSSL.
- The key pair of RFC 8410 Sec. 10.
- API: wrong lengths and types, context rules, determinism, every bit of signature and public
  key flipped, RNG failure and short RNG output.

The whole file runs in about 10 seconds in pure Python (a signature takes about 7 ms, a
verification about 8 ms, measured on a busy machine); nothing is skipped and `NC_FULL_KAT`
changes nothing. Native against
pure, call by call, including the error cases: `tests/test_native_cross.py`
(`Classical.test_ed25519`).

```
cd src_python
NEWCIPHERS_BACKEND=pure python -m unittest tests.test_ed25519
```
