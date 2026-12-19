# hash: SHA-2, SHA-3 and SHAKE (FIPS 180-4, FIPS 202)

Python counterpart of `../../../src/hash` (C API: `include/nc_hash.h`). Nothing is
re-implemented: `hashlib` computes every function, this package gives it the names, identifiers
and rules of the C library. The one exception is SHA-512/256, which `hashlib` has only when
Python is linked against an OpenSSL that provides it; `sha512t.py` is a pure-Python fallback
for builds without it (`HASHLIB_SHA512_256` says which one is in use).

## Security statement

`hashlib` runs compiled code (OpenSSL or CPython's own implementations), but this package
cannot wipe memory, and the SHA-512/256 fallback is pure Python, which cannot be made
constant-time. The Python port is for study, testing and interoperability, not for protecting
secrets.

## API

| C | Python |
|---|---|
| `nc_hash_id` | `HashId` (IntEnum) and the constants `SHA224`, `SHA256`, `SHA384`, `SHA512`, `SHA512_256`, `SHA3_224`, `SHA3_256`, `SHA3_384`, `SHA3_512`, `SHAKE128`, `SHAKE256` (values 1..11 as in C) |
| `nc_hash_sha224` ... `nc_hash_sha3_512` | `hash_sha224(data)` ... `hash_sha3_512(data)` |
| `nc_hash_shake128`, `nc_hash_shake256` | `hash_shake128(outlen, data)`, `hash_shake256(outlen, data)` |
| `nc_hash_digest_len`, `nc_hash_block_len` | `hash_digest_len(id)`, `hash_block_len(id)` (0 for an unknown identifier) |
| `nc_hash_digest`, `nc_hash_xof` | `hash_digest(id, data)`, `hash_xof(id, outlen, data)` |
| `nc_hash_ctx` and its functions | `Hash(id)` with `update(data)`, `final()`, `squeeze(outlen)`, `copy()`, `clear()` |

Constants: `SHA224_BYTES` ... `SHA3_512_BYTES`, `SHA224_BLOCKBYTES` ... `SHAKE256_BLOCKBYTES`,
`MAX_BYTES` (64), `MAX_BLOCKBYTES` (168).

Inputs are bytes-like; `None` is the empty input. An unknown identifier, the wrong kind of
identifier (digest on an XOF, XOF on a hash), a non-bytes input, a negative output length, and
any use of a `Hash` after `final()` / `clear()` or `update` after `squeeze` raise `NcError`.

`Hash.squeeze` recomputes the SHAKE output up to the current position on every call, because
`hashlib` only returns the first n bytes of the output. That is quadratic in the number of
calls and meant for the small outputs of key derivation.

## Native backend

Wired (`__init__.py` ends with `backend.wire(__name__)`): with the default backend every
function is one call of the C library `nc_hash`, and `Hash(id)` keeps its state in a C
`nc_hash_ctx` that `final` and `clear` wipe. `hash_digest_len` / `hash_block_len` return the
sizes of the loaded library. The pure code of this package runs only with
`NEWCIPHERS_BACKEND=pure`.

## Tests

`tests/test_hash.py` (13 tests, about 11 s): the NIST CAVP files in `../../tests/kat/hash/`
(ShortMsg, LongMsg, Monte Carlo for nine hashes; ShortMsg, LongMsg, VariableOut, Monte Carlo for
SHAKE128/256), one million `a`, incremental against one-shot around the block boundaries, the
pure SHA-512/256 fallback against the CAVP vectors and against `hashlib`, and argument checks.
All vectors run by default; there is no reduced set.

    NEWCIPHERS_BACKEND=pure python -m unittest tests.test_hash
