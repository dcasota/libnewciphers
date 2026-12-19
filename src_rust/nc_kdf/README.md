# nc_kdf

Rust counterpart of `../../src/kdf` (`include/nc_kdf.h`): HMAC (FIPS 198-1 / RFC 2104) and HKDF
(RFC 5869) over the hash functions of `nc_hash`. No FFI, `#![forbid(unsafe_code)]`, depends
only on `nc_common` and `nc_hash`.

Hashes: every fixed-length `HashId` (SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256,
SHA3-224/256/384/512). `HashId::Shake128` / `Shake256` give `NcError::Unsupported`.

## API

| C | Rust |
|---|---|
| `nc_kdf_hmac` | `kdf_hmac(id, key, msg) -> Result<Vec<u8>, NcError>`, `kdf_hmac_into(id, out, key, msg) -> Result<usize, NcError>` |
| `nc_kdf_hmac_verify` | `kdf_hmac_verify(id, tag, key, msg) -> Result<(), NcError>` |
| `nc_kdf_hmac_ctx`, `nc_kdf_hmac_init` | `Hmac::new(id, key) -> Result<Hmac, NcError>` |
| `nc_kdf_hmac_update` | `Hmac::update(&mut self, data)` |
| `nc_kdf_hmac_final` | `Hmac::finalize(&mut self) -> Result<Vec<u8>, NcError>`, `Hmac::finalize_into(&mut self, out)` |
| `nc_kdf_hmac_final_verify` | `Hmac::finalize_verify(&mut self, tag) -> Result<(), NcError>` |
| `nc_kdf_hmac_copy`, `nc_kdf_hmac_clear` | `Hmac::clone()`, `Hmac::clear()`; dropping wipes too |
| `nc_kdf_hkdf_extract` | `kdf_hkdf_extract(id, salt, ikm) -> Result<Vec<u8>, NcError>`, `kdf_hkdf_extract_into(id, prk, salt, ikm)` |
| `nc_kdf_hkdf_expand` | `kdf_hkdf_expand(id, okmlen, prk, info) -> Result<Vec<u8>, NcError>`, `kdf_hkdf_expand_into(id, okm, prk, info)` |
| `nc_kdf_hkdf` | `kdf_hkdf(id, okmlen, salt, ikm, info) -> Result<Vec<u8>, NcError>`, `kdf_hkdf_into(id, okm, salt, ikm, info)` |

Constants: `KDF_HMAC_MAX_BYTES` (64), `KDF_HKDF_MAX_BLOCKS` (255).

Rules (the same as in C, see `../../src/kdf/README.md`):

- Verify returns `Ok(())` or `Err(NcError::VerificationFailed)`; it is a `Result`, not a
  `bool`, so that an ignored verdict is a compiler warning. Accepted tag lengths are
  `min(L/2, 16) ..= L` bytes; another length is `NcError::InvalidLength`.
- HKDF output above `255 * HashLen` bytes and a PRK shorter than HashLen are
  `NcError::InvalidLength`; nothing is written.
- An empty salt means HashLen zero bytes; an empty info is the empty string.
- No minimum HMAC key length is enforced.

## Constant time and wiping

Secret: the HMAC key; for HKDF the IKM, the PRK and the output. The code branches only on
lengths and the identifier. Tags are compared with `nc_common::ct::ct_eq`. Key blocks, pads,
the intermediate PRK and the block T(i) are wiped with `nc_common::ct::memzero`; hash states
wipe themselves on drop. The functions that return a `Vec` hand a secret to the caller, who
has to wipe it; the `_into` functions avoid the heap. The Rust port has NOT been checked with
Valgrind or dudect.

## Tests

`tests/kat.rs` reads `../../tests/kat/kdf/` (sources in the README there): RFC 4231, NIST CAVP
`HMAC.rsp` (1275 vectors), RFC 5869 cases 1-3, the Wycheproof HMAC files for nine hashes and
HKDF files for three (valid and invalid cases), plus tampering of every tag bit, key byte and
message byte, every tag length, HKDF limits and zero lengths, clone and state checks. 8 tests
plus one doc test. The Wycheproof JSON is read line by line (the workspace has no JSON crate);
the number of tests found is checked against `numberOfTests`.

    CARGO_TARGET_DIR=<dir> cargo test -p nc_kdf -j2 --release
