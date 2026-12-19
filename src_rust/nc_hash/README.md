# nc_hash

Rust counterpart of `../../src/hash` (`include/nc_hash.h`): SHA-2 (FIPS 180-4), SHA-3 and
SHAKE (FIPS 202) as a public crate. No FFI, `#![forbid(unsafe_code)]`, depends only on
`nc_common`.

The crate is a thin layer over `nc_common::sha2` and `nc_common::keccak`, which already hold
the implementations. It adds:

- **SHA-512/256** (`sha512_256.rs`): `nc_common::sha2` keeps its SHA-512 compression function
  and initial values private, so this variant carries its own copy of the compression function.
- **SHA3-224**: the alias `Sha3_224 = nc_common::keccak::Sha3<144, 28>` (the generic sponge is
  public in `nc_common`, only the alias was missing).
- the identifier `HashId` and the generic layer other crates build on.

## API

| C | Rust |
|---|---|
| `nc_hash_id` | `enum HashId` (`Sha224` = 1 ... `Shake256` = 11, same values), `HashId::from_u32`, `HashId::ALL` |
| `nc_hash_digest_len`, `nc_hash_block_len` | `hash_digest_len(id)`, `hash_block_len(id)`; also `id.digest_len()`, `id.block_len()`, `id.is_xof()` |
| `nc_hash_sha224` ... `nc_hash_sha3_512` | `hash_sha224(input) -> [u8; 28]` ... `hash_sha3_512(input) -> [u8; 64]` |
| `nc_hash_shake128`, `nc_hash_shake256` | `hash_shake128(out, input)`, `hash_shake256(out, input)` |
| `nc_hash_digest` | `hash_digest(id, input) -> Result<Vec<u8>, NcError>`, `hash_digest_into(id, out, input) -> Result<usize, NcError>` |
| `nc_hash_xof` | `hash_xof(id, outlen, input) -> Result<Vec<u8>, NcError>`, `hash_xof_into(id, out, input)` |
| `nc_hash_ctx`, `nc_hash_init` | `Hash::new(id)` |
| `nc_hash_update` | `Hash::update(&mut self, data) -> Result<(), NcError>` |
| `nc_hash_final` | `Hash::finalize(&mut self) -> Result<Vec<u8>, NcError>`, `Hash::finalize_into(&mut self, out) -> Result<usize, NcError>` |
| `nc_hash_squeeze` | `Hash::squeeze(&mut self, out) -> Result<(), NcError>` |
| `nc_hash_copy` | `Hash::clone()` |
| `nc_hash_clear` | `Hash::clear()`; dropping wipes too |

Constants: `HASH_SHA224_BYTES` ... `HASH_SHA3_512_BYTES`, `HASH_MAX_BYTES` (64),
`HASH_MAX_BLOCKBYTES` (168). The typed incremental types are re-exported: `Sha224`, `Sha256`,
`Sha384`, `Sha512`, `Sha512_256`, `Sha3_224`, `Sha3_256`, `Sha3_384`, `Sha3_512`, `Shake128`,
`Shake256`.

Errors: `NcError::Unsupported` for the wrong kind of identifier (digest / finalize on an XOF,
xof / squeeze on a hash), `NcError::InvalidLength` for an output buffer shorter than the
digest, `NcError::InvalidInput` for a call on a finished or cleared state and for `update`
after `squeeze`.

Differences from C: there is no invalid identifier (the enum has none), so the lookups never
return 0 for "unknown"; one-shot typed functions cannot fail and return arrays.

## Not implemented

SHA-1, SHA-512/224, cSHAKE / KMAC (SP 800-185), bit-oriented input.

## Constant time

Word operations only, no data-dependent table index or branch; control flow depends on
lengths and the identifier. States are wiped on drop, on `finalize` and on `clear`. Digests
are returned to the caller (`Vec` or array) and are the caller's to wipe if they are secret.
The Rust port has NOT been checked with Valgrind or dudect.

## Tests

`tests/kat.rs` reads `../../tests/kat/hash/` (see the README there): all NIST CAVP ShortMsg,
LongMsg and Monte Carlo files for the nine hash functions, the SHAKE128/256 ShortMsg, LongMsg,
VariableOut and Monte Carlo files, one million `a`, incremental against one-shot around the
block boundaries, clone, and the state and argument checks. 10 tests plus one doc test.

    CARGO_TARGET_DIR=<dir> cargo test -p nc_hash -j2 --release
