# nc_hybrid (Rust)

Native Rust port of `../../src/hybrid` (C API: `include/nc_hybrid.h`): hybrid post-quantum /
traditional key establishment. `#![forbid(unsafe_code)]`; depends on `nc_common`, `nc_hash`,
`nc_mlkem`, `nc_x25519`, `nc_ecdh` only. Details, rationale and the relation to NIST SP 800-227 /
SP 800-56C: `../../src/hybrid/README.md`.

| Module | Specification | Status |
|---|---|---|
| `xwing` | draft-connolly-cfrg-xwing-kem-11 (23 September 2026) | **PROVISIONAL**: an Internet-Draft; may change before publication |
| `x25519mlkem768`, `secp256r1mlkem768`, `secp384r1mlkem1024` | RFC 10024 (August 2026; formerly draft-ietf-tls-ecdhe-mlkem-05) | published RFC |

`xwing` is a KEM (32-byte key out of a SHA3-256 combiner). The three TLS groups are
**key-agreement building blocks for a TLS 1.3 stack**: their result is the plain concatenation of
the component secrets (64 / 64 / 80 bytes) and must only be fed into the TLS 1.3 key schedule or
another KDF, never used as a key. For general use take `xwing` or HPKE.

## API

Each module:

```rust
pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError>;                    // (pk, sk)
pub fn keypair_derand(coins: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError>;
pub fn encaps(pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError>;            // (ct, ss)
pub fn encaps_derand(pk: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError>;
pub fn decaps(ct: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError>;
pub const PUBLICKEYBYTES, SECRETKEYBYTES, CIPHERTEXTBYTES, BYTES, KEYPAIR_SEEDBYTES, ENCAPS_SEEDBYTES
```

plus `xwing::derive_keypair(ikm)` (HPKE DeriveKeyPair; `ikm` of at least 32 bytes, a hardening
of this library, shorter is `NcError::InvalidLength`), `xwing::{HPKE_KEM_ID, TLS_GROUP, LABEL}`,
and in the TLS modules `GROUP` (0x11EC, 0x11EB, 0x11ED), `CLIENTSHAREBYTES`, `SERVERSHAREBYTES`.
For the TLS groups: `pk` = client key share, `sk` = client private state, `ct` = server key
share; `keypair` is the client's key generation, `encaps` the server's step, `decaps` the
client's.

Errors: `InvalidLength` (wrong length, also of a received share); `InvalidInput` (the peer's
value was rejected: FIPS 203 Sec. 7.2 check, invalid curve point, all-zero X25519 result in a
TLS group; in TLS an `illegal_parameter` alert); `Internal` (invalid private state or coins);
`Rng`. No partial results.

Bit-compatible with the C library: same outputs for the same coins and the same RNG draws
(X-Wing: one draw of 32 / 64 bytes; TLS groups: the ML-KEM coins, then the ECDH key generation).

## Tests (`tests/kat.rs`, 10 tests; `tests/acvp.rs`, 1 test)

The same files as the C tests, from `../../tests/kat/hybrid/`: the three X-Wing vectors of the
draft (bit for bit) and the 36 OpenSSL 3.5.8 / 3.5.9 interoperability samples for the TLS groups
(RFC 10024 has no vectors). Further: every construction rebuilt from the component crates;
randomised against derandomised functions (number and size of RNG draws); tampering with each
half; low-order X25519 points (accepted by X-Wing as the draft specifies, rejected by
X25519MLKEM768); invalid curve points; invalid ML-KEM keys; damaged private state; wrong
lengths; RNG failure on every draw; all constructions on a 256 KiB stack.

`tests/acvp.rs`: the 25 tests of the NIST ACVP set `X-WING-keyGen-1.0`
(`acvp_xwing_keygen.txt`), all run; the encapDecap set is not used
(`../../tests/kat/hybrid/README.md`).

    cargo test -p nc_hybrid --release

## Constant time

Same structure as the C code: public checks of the peer's values first; then both component
operations always run, and their results are looked at only afterwards. Secret temporaries are
wiped with `nc_common::ct::memzero` (best effort: Rust may leave moved copies behind, and the
returned `Vec`s are the caller's to wipe). Unlike the C code, the result handling is an ordinary
`match` on the component results: the component crates already turn their verdicts into
`Result`s. The Rust port has NOT been checked with Valgrind or dudect.
