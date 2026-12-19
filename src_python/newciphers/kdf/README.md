# kdf: HMAC and HKDF (FIPS 198-1 / RFC 2104, RFC 5869)

Python counterpart of `../../../src/kdf` (C API: `include/nc_kdf.h`), built on
`newciphers.hash` and therefore on `hashlib`. HMAC is written out over that layer (two hash
objects and the ipad / opad blocks) instead of calling the standard `hmac` module, so that all
nine hashes work on every Python build, including SHA-512/256 where OpenSSL lacks it. The tests
compare the result with the standard `hmac` module for the eight hashes it always has.

## Security statement

Pure Python cannot be made constant-time and cannot wipe keys from memory. The tag comparison
uses `hmac.compare_digest` (through `ct_eq`), everything else is ordinary Python. The Python
port is for study, testing and interoperability, not for protecting secrets.

## API

The hash is chosen with an identifier of `newciphers.hash` (`hash.SHA256`, `hash.SHA384`,
`hash.SHA512`, `hash.SHA3_256`, ...). Every fixed-length hash is accepted, the XOFs are not.

| C | Python |
|---|---|
| `nc_kdf_hmac` | `kdf_hmac(id, key, msg) -> bytes` |
| `nc_kdf_hmac_verify` | `kdf_hmac_verify(id, tag, key, msg) -> bool` |
| `nc_kdf_hmac_ctx` and its functions | `Hmac(id, key)` with `update(data)`, `final()`, `final_verify(tag) -> bool`, `copy()`, `clear()` |
| `nc_kdf_hkdf_extract` | `kdf_hkdf_extract(id, salt, ikm) -> bytes` |
| `nc_kdf_hkdf_expand` | `kdf_hkdf_expand(id, okmlen, prk, info) -> bytes` |
| `nc_kdf_hkdf` | `kdf_hkdf(id, okmlen, salt, ikm, info) -> bytes` |

Constants: `HMAC_MAX_BYTES` (64), `HKDF_MAX_BLOCKS` (255).

Inputs are bytes-like; `None` is the empty input. Rules, as in C:

- A wrong tag is `False`. A bad argument is `NcError`: unknown or XOF identifier, non-bytes
  input, a tag length outside `min(L/2, 16) .. L`.
- HKDF output above `255 * HashLen` bytes, a negative or non-integer length, and a PRK shorter
  than HashLen raise `NcError`.
- An empty salt means HashLen zero bytes; an empty info is the empty string.
- No minimum HMAC key length is enforced.

## Native backend

Wired (`__init__.py` ends with `backend.wire(__name__)`): with the default backend every
function is one call of the C library `nc_kdf`, and `Hmac(id, key)` keeps its keyed state in a C
`nc_kdf_hmac_ctx` that `final`, `final_verify` and `clear` wipe. A tag of a length that is never
accepted is `NcError` in both backends (the length is public and is checked before the C call);
only a tag that does not verify is `False`. The pure code runs only with
`NEWCIPHERS_BACKEND=pure`.

## Tests

`tests/test_kdf.py` (9 tests, about 1 s): RFC 4231, NIST CAVP `HMAC.rsp` (1275 vectors),
RFC 5869 cases 1-3, the Wycheproof HMAC files for nine hashes and HKDF files for three with
their valid and invalid cases (all from `../../tests/kat/kdf/`), tampering of every tag bit,
key byte and message byte, every tag length, HKDF limits and zero lengths, the SHA-512/256
fallback path, and argument checks. All vectors run by default.

    NEWCIPHERS_BACKEND=pure python -m unittest tests.test_kdf
