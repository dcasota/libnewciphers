# newciphers.hybrid (pure Python)

Port of `../../../src/hybrid` (C API: `include/nc_hybrid.h`): hybrid post-quantum / traditional
key establishment, built on `newciphers.mlkem`, `newciphers.x25519`, `newciphers.ecdh` and
`hashlib`. Details, rationale and the relation to NIST SP 800-227 / SP 800-56C:
`../../../src/hybrid/README.md`.

| Object | Specification | Status |
|---|---|---|
| `xwing` | draft-connolly-cfrg-xwing-kem-11 (23 September 2026) | **PROVISIONAL**: an Internet-Draft; may change before publication |
| `x25519mlkem768`, `secp256r1mlkem768`, `secp384r1mlkem1024` | RFC 10024 (August 2026; formerly draft-ietf-tls-ecdhe-mlkem-05) | published RFC |

`xwing` is a KEM (32-byte key out of a SHA3-256 combiner). The three TLS groups are
**key-agreement building blocks for a TLS 1.3 stack**: their result is the plain concatenation of
the component secrets (64 / 64 / 80 bytes) and must only be fed into the TLS 1.3 key schedule or
another KDF, never used as a key. For general use take `xwing` or HPKE.

## API

Every object (also `PARAMETER_SETS["xwing"]` ...):

- `keypair() -> (pk, sk)`, `keypair_derand(coins) -> (pk, sk)`
- `encaps(pk) -> (ct, ss)`, `encaps_derand(pk, coins) -> (ct, ss)`
- `decaps(ct, sk) -> ss`
- `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `CIPHERTEXTBYTES`, `BYTES`, `KEYPAIR_SEEDBYTES`,
  `ENCAPS_SEEDBYTES`

`xwing` also has `derive_keypair(ikm)` (HPKE DeriveKeyPair; `ikm` of at least 32 bytes, a
hardening of this library, shorter raises `NcError`), `HPKE_KEM_ID`, `TLS_GROUP`; the
TLS groups have `GROUP` (0x11EC, 0x11EB, 0x11ED), `CLIENTSHAREBYTES`, `SERVERSHAREBYTES`. For the
TLS groups `pk` is the client key share, `sk` the client's private state, `ct` the server key
share.

Every failure raises `NcError`: wrong type or length, a rejected peer value (FIPS 203 Sec. 7.2
check, invalid curve point, all-zero X25519 result in a TLS group), invalid private state or
coins, RNG failure. Unlike C (three error codes) and Rust (three error variants), the Python
port does not tell these apart except in the message.

Bit-compatible with the C library: same outputs for the same coins and the same RNG draws.

## Tests

`tests/test_hybrid.py` (11 tests, about 8 s): the three X-Wing vectors of the draft, the 36
OpenSSL interoperability samples, every construction rebuilt from the component packages,
randomised against derandomised functions, tampering with each half, invalid peer values,
damaged private state, wrong types and lengths, RNG failure on every draw.

    NEWCIPHERS_BACKEND=pure python -m unittest tests.test_hybrid

`tests/test_hybrid_acvp.py`: the 25 tests of the NIST ACVP set `X-WING-keyGen-1.0`, all run;
the encapDecap set is not used (`../../../tests/kat/hybrid/README.md`).

## Backend

Wired to the native backend (`__init__.py` ends with `_backend.wire(__name__)`): with the
default backend every operation of `xwing`, `x25519mlkem768`, `secp256r1mlkem768` and
`secp384r1mlkem1024` is one call of the C library `nc_hybrid`. The pure code of this package runs
only with `NEWCIPHERS_BACKEND=pure` (the components it calls then run in pure Python too).

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter itself
are data-dependent). The Python port is for study, testing and interoperability, not for
protecting secrets. Secrets belong to the native backend (`newciphers.backend`), which runs the
same operation in the C library.
