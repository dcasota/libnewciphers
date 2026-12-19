# x25519: X25519 (RFC 7748)

Pure-Python port of `../../../src/x25519` (C API: `include/nc_x25519.h`): the function X25519
of **RFC 7748 (January 2016)**, written with Python integers directly from the formulas of
RFC 7748 Sec. 5. Standard library only.

**X25519 is not post-quantum**: Shor's algorithm breaks it. It is here as the classical half
of the hybrid key exchanges (X-Wing, X25519MLKEM768, HPKE MLKEM768-X25519) and as the group of
DHKEM(X25519) of plain HPKE (RFC 9180); no default uses it alone. **Not implemented:**
signatures (the library has no Ed25519 and no other classical signature scheme), X448, the
NIST curves (P-256 and P-384 are in `newciphers.ecdh`).

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent; this port even swaps with an `if`). The Python port is for study,
testing and interoperability, not for protecting secrets. Secrets belong to the native
backend (`newciphers.backend`), which runs the same operation in the C library.

## What is ported

| C | Python | Result |
|---|---|---|
| `nc_x25519_keypair` | `x25519_keypair()` | `(pk, sk)`; `sk` = 32 bytes from `newciphers.common.randombytes`, stored unclamped |
| `nc_x25519_public_from_private` | `x25519_public_from_private(sk)` | `X25519(sk, 9)` |
| `nc_x25519_shared_secret` | `x25519_shared_secret(sk, peer_pk)` | `X25519(sk, peer_pk)`; **raises `NcError` if the result is all zero** (check of RFC 7748 Sec. 6.1) |
| `nc_x25519_shared_secret_raw` | `x25519_shared_secret_raw(sk, peer_pk)` | the same **without the check**: a low-order peer key returns 32 zero bytes |
| `nc_x25519_scalarmult` | `x25519_scalarmult(scalar, u)` | `X25519(k, u)` of RFC 7748 Sec. 5; same computation as `_raw` |
| `nc_x25519_check_nonzero` | `x25519_check_nonzero(ss)` | `True` if `ss` is not all zero, `False` if it is |

Everything in the C header is ported. Constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`,
`SCALARBYTES` (32 each). Inputs are `bytes`, `bytearray` or `memoryview` of exactly 32 bytes;
anything else raises `NcError`. Outputs are `bytes`.

Which shared-secret function to call: see `../../../src/x25519/README.md` ("The all-zero
check"). In short: `x25519_shared_secret` unless a specification defines the shared secret as
the bare X25519 output.

Input handling as RFC 7748 Sec. 5 prescribes: the scalar is clamped inside the computation,
bit 255 of the u-coordinate is ignored, non-canonical u-coordinates are reduced, nothing is
rejected, the output is canonical.

## Backend wiring

`__init__.py` ends with the usual `_backend.wire(__name__)` lines: with the default backend
every function is one call of the C library `nc_x25519` (constant-time ladder), and the pure
code of this package runs only with `NEWCIPHERS_BACKEND=pure`. The function names follow the
wiring rules of `PORTING.md` (`nc_x25519_<name>` is the module-level `x25519_<name>`;
`x25519_check_nonzero` returns `bool`).

## Tests (`tests/test_x25519.py`, vectors from `../../tests/kat/x25519/`)

    NEWCIPHERS_BACKEND=pure python -m unittest tests.test_x25519

- RFC 7748 Sec. 5.2 (both vectors, iterated test with 1 and 1,000 iterations) and Sec. 6.1.
  The 1,000,000-iteration value is not run in Python (about an hour); C and Rust run it with
  `NC_FULL_KAT=1`.
- Wycheproof `x25519_test.json`: all 518 cases, read with `json`; `x25519_shared_secret_raw`
  and `x25519_scalarmult` against the expected value, `x25519_shared_secret` raising exactly
  for the 31 cases flagged `ZeroSharedSecret`.
- The self-generated cross-check file (924 cases). This port generated it
  (`src/x25519/tools/gen_crosscheck.py`), so for Python it is a regression check; its purpose
  is that C and Rust reproduce it.
- Wrong lengths and types, `x25519_check_nonzero` for every single bit, deterministic,
  failing and short RNG hooks, Diffie-Hellman round trips, clamped bits and bit 255 ignored,
  u and u + p agree, low-order inputs.

Speed: about 2 to 4 ms per scalar multiplication (CPython 3.14, shared machine); the test file
runs in about 16 s.
