# newciphers.aead

Pure-Python port of `src/aead` of libnewciphers (C API: `include/nc_aead.h`). Standard library
only. See `src/aead/README.md` for the full description, the limits and their sources.

## What is ported

Everything the C header exposes; function names are the C names without `nc_`:

- AES-GCM (NIST SP 800-38D), AES-128/192/256 (AES-256-GCM is the default choice):
  `aead_aes_gcm_encrypt(key, nonce, aad, pt, taglen=16) -> (ct, tag)`,
  `aead_aes_gcm_decrypt(key, nonce, aad, ct, tag) -> pt`, the any-IV-length forms
  `aead_aes_gcm_encrypt_iv` / `aead_aes_gcm_decrypt_iv`, and the combined form
  `aead_aes_gcm_seal(key, nonce, aad, pt) -> ct || tag` / `aead_aes_gcm_open(key, nonce, aad, data) -> pt`.
- ChaCha20-Poly1305 (RFC 8439): `aead_chacha20_poly1305_encrypt` / `_decrypt` / `_seal` / `_open`,
  the raw `aead_chacha20_xor(key, nonce, counter, data)` and the one-time MAC
  `aead_poly1305(key, msg)` (both with sharp edges; read their docstrings).
- AES Key Wrap (SP 800-38F): `aead_aes_kw_wrap` / `aead_aes_kw_unwrap` (RFC 3394),
  `aead_aes_kwp_wrap` / `aead_aes_kwp_unwrap` (RFC 5649), `aes_kwp_ctbytes(n)`.
- Nonce helper: `AeadNoncegen`, `aead_noncegen_init_deterministic(fixed)`,
  `aead_noncegen_init_random()`, `aead_noncegen_next(g)`, `aead_random_nonce()`.

Not implemented, as in C: AES-GCM-SIV (RFC 8452), XChaCha20-Poly1305, incremental interfaces.

Invalid parameters and a failed tag or integrity check raise `NcError`; no plaintext is returned.
`None` stands for an empty byte string. There is no in-place operation (`bytes` are immutable).

**Nonce reuse with the same key is catastrophic for both AEADs** and is the caller's
responsibility unless an `AeadNoncegen` is used (one per key). A random generator refuses after
2^32 nonces, a deterministic one after 2^64 - 1. With AES-GCM the receiver must fix the tag
length: a 12-byte prefix of a 16-byte tag is a valid 12-byte tag.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter itself
are data-dependent; `newciphers.common.aes` uses tables, GHASH and Poly1305 use Python integers).
The Python port is for study, testing and interoperability, not for protecting secrets. Secrets
belong to the native backend (`newciphers.backend`), which runs the same operation in the C
library.

## Backend status

The package is wired to the native backend (`__init__.py` ends with `backend.wire(__name__)`):
with the default backend every function is one call of the C library `nc_aead`; the pure code
runs only with `NEWCIPHERS_BACKEND=pure`. `AeadNoncegen` keeps its (public) state in the Python
object and calls `nc_aead_noncegen_*` for every step, like `WgcmIvgen`; random nonces then come
from the C library's RNG. `aes_kwp_ctbytes` is arithmetic on a public length (a macro in C) and
is the same Python function in every mode.

## Tests and speed

`tests/test_aead.py` reads the vectors of `../tests/kat/aead/` (the same files as the C test):
NIST CAVP GCM, the 18 McGrew-Viega test cases, RFC 8439 (28), RFC 3394 / RFC 5649 (8), NIST CAVP
KW / KWP (12 x 100), Wycheproof `aes_gcm_test` (316), `chacha20_poly1305_test` (325),
`aes_wrap_test` (165), `aes_kwp_test` (254); it also checks that the Wycheproof `.txt` files used
by C and Rust equal the original JSON, and runs round trips, tampering, parameter checks and the
nonce generators including a failing RNG hook.

By default every third CAVP GCM vector is run (2250 of 6750); `NC_FULL_KAT=1` runs all.
Measured (Python 3.14, loaded machine): the default run takes about 15 s; AES-256-GCM about
0.29 MB/s, ChaCha20-Poly1305 about 0.27 MB/s on 64 KiB messages.

    cd src_python && NEWCIPHERS_BACKEND=pure python -m unittest tests.test_aead
