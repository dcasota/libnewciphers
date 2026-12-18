# Python port of libnewciphers: conventions (every port follows these)

Goal: a native, pure-Python port of the C library in `../src`, one package per scheme. No bindings to the
C code, no third-party packages (standard library only; `hashlib` supplies SHA-2, SHA-3 and SHAKE).
Target: Python 3.11+. All text in English.

## Layout
- `src_python/newciphers/common/`      shared code (owner: the "common" port; nobody else edits it)
- `src_python/newciphers/<scheme>/`    one package per scheme, same names as `../src/<scheme>`
- `src_python/tests/test_<scheme>.py`  one test file per scheme (unittest; runnable with `python -m unittest`)
- `src_python/newciphers/<scheme>/README.md`  what is ported, what is not, test status, speed
- Known-answer files are read from `../tests/kat/<scheme>/` (do not copy them).
Only touch your own scheme packages, your own test files and nothing else.

## Common API (`newciphers.common`)
- `randombytes(n: int) -> bytes`               system RNG (`secrets.token_bytes`) unless a hook is set
- `set_randombytes_hook(fn | None)`            fn(n) -> bytes; tests use it for deterministic KATs
- `NistCtrDrbg(seed48: bytes)` with `.random_bytes(n) -> bytes`   the NIST AES-256 CTR_DRBG of the KAT files
- `aes.AES(key: bytes)` with `.encrypt_block(b16) -> bytes`, `.decrypt_block(b16) -> bytes` (AES-128/192/256),
  plus `aes.ctr_keystream(key, iv16, n)` and `aes.ecb_encrypt(key, data)`
- `ct_eq(a: bytes, b: bytes) -> bool`          (`hmac.compare_digest`)
- `class NcError(Exception)`

## Public API of a scheme (mirror the C API in `../include/nc_<scheme>.h`)
One class or module-level namespace per parameter set, named like the C suffix, for example
`newciphers.mlkem.mlkem_768`:
- KEM:        `keypair() -> (pk, sk)`, `encaps(pk) -> (ct, ss)`, `decaps(ct, sk) -> ss`
- Signature:  `keypair() -> (pk, sk)`, `sign(msg, sk) -> sig`, `verify(sig, msg, pk) -> bool`
- Size constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `CIPHERTEXTBYTES`, `BYTES`
- Symmetric schemes: functions named like the C ones without the `nc_` prefix; errors raise `NcError`
  (a failed AEAD tag check raises `NcError` and returns no plaintext).
Inputs and outputs are `bytes`.

## Correctness (the acceptance criterion)
- The port must be bit-compatible with the C library: same keys, ciphertexts and signatures for the same
  random bytes. Prove it with the vectors in `../tests/kat/<scheme>/` (see `../tests/test_<scheme>.c` for
  how the C test reads them and seeds the DRBG).
- Pure Python is slow. Where the full KAT set would take more than about 2 minutes per parameter set, test
  the first N vectors by default and the full set when the environment variable `NC_FULL_KAT=1` is set.
  State N and the measured time in the scheme README.
- Also test: round trip, a modified ciphertext/signature/tag is rejected, wrong key lengths raise `NcError`.
  A signature of the wrong length is simply invalid: `verify` returns `False`, as the C functions do.
- Port every parameter set the C header exposes. If one cannot be finished, say so in the README and in
  your final report. Never fake a result, never hard-code expected outputs, never skip a failing test.
- QR-UOV: port the default leak-free signing behaviour of the C library (see `../src/qruov/README.md`).

## Security statement (put it in each scheme README)
Pure Python cannot be made constant-time (big integers, table lookups and the interpreter itself are
data-dependent). The Python port is for study, testing and interoperability, not for protecting secrets.
