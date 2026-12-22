# nc_hpke

Rust counterpart of `../../src/hpke` (`include/nc_hpke.h`): Hybrid Public Key Encryption. No FFI,
`#![forbid(unsafe_code)]`, depends only on `nc_common`, `nc_hash`, `nc_kdf`, `nc_aead`,
`nc_x25519`, `nc_ecdh`, `nc_mlkem` (and on `nc_hybrid` for one test).

- **RFC 9180** (stable): modes Base, PSK, Auth, AuthPSK; DHKEM over P-256, P-384, X25519
  (three of the five KEMs of the RFC);
  HKDF-SHA256/384/512; AES-128-GCM, AES-256-GCM, ChaCha20Poly1305, export-only. DHKEM(P-521)
  `0x0012` and DHKEM(X448) `0x0021` are not implemented: `Suite::is_supported()` is false, the
  size lookups return 0, every other function returns `HpkeError::Unsupported`.
- **PROVISIONAL** (Internet-Drafts, may change): draft-ietf-hpke-pq-05 with
  draft-ietf-hpke-hpke-05, draft-irtf-cfrg-hybrid-kems-12, draft-irtf-cfrg-concrete-hybrid-kems-04
  and RFC 9861: ML-KEM-512/768/1024 (`0x0040`-`0x0042`), MLKEM768-P256 `0x0050`, MLKEM1024-P384
  `0x0051`, MLKEM768-X25519 = X-Wing `0x647a`; one-stage KDFs SHAKE128 `0x0010`, SHAKE256
  `0x0011`, TurboSHAKE128 `0x0012`, TurboSHAKE256 `0x0013`. No Auth modes for these KEMs.

What is implemented, the suite tables, the rules, the limits and what HPKE does not provide are
described in `../../src/hpke/README.md`; they apply unchanged. Outputs are bit-identical to
the C library for the same inputs and randomness.

## API

| C | Rust |
|---|---|
| `nc_hpke_suite` | `Suite { kem, kdf, aead }`, `Suite::new`, `is_supported()`, `is_provisional()` |
| `NC_HPKE_KEM_*`, `NC_HPKE_KDF_*`, `NC_HPKE_AEAD_*`, `NC_HPKE_MODE_*` | `KEM_*`, `KDF_*`, `AEAD_*`, `MODE_*` (`u16` / `u8`) |
| `nc_hpke_kem_nsecret` ... `nc_hpke_aead_nt` | `kem_nsecret`, `kem_nenc`, `kem_npk`, `kem_nsk`, `kem_nrandom`, `kem_has_auth`, `kdf_nh`, `kdf_is_one_stage`, `aead_nk`, `aead_nn`, `aead_nt` |
| `nc_hpke_generate_key_pair`, `nc_hpke_derive_key_pair` | `generate_key_pair(kem) -> (pk, sk)`, `derive_key_pair(kem, ikm) -> (pk, sk)` |
| `nc_hpke_public_from_private`, `nc_hpke_deserialize_public_key`, `nc_hpke_deserialize_private_key` | `public_from_private(kem, sk)`, `deserialize_public_key(kem, bytes)`, `deserialize_private_key(kem, bytes)` |
| `nc_hpke_setup_sender` (`_derand`) | `setup_sender(suite, mode, pk_r, info, psk, psk_id, sk_s: Option<&[u8]>) -> (enc, Context)`, `setup_sender_derand(..., ikm_e)` |
| `nc_hpke_setup_receiver` | `setup_receiver(suite, mode, enc, sk_r, info, psk, psk_id, pk_s: Option<&[u8]>) -> Context` |
| `nc_hpke_ctx`, `nc_hpke_context_seal/open/export/clear` | `Context::seal(aad, pt)`, `open(aad, ct)`, `export(exporter_context, len)`, `clear()`, `role()`, `seq()`, `suite()`; wiped on drop; not `Clone` |
| `nc_hpke_seal`, `_open`, `_seal_psk`, `_open_psk`, `_seal_auth`, `_open_auth`, `_seal_auth_psk`, `_open_auth_psk` | `seal(suite, pk_r, info, aad, pt) -> (enc, ct)`, `open(suite, enc, sk_r, info, aad, ct) -> pt`, and the `_psk`, `_auth`, `_auth_psk` forms with the extra arguments last |
| `nc_hpke_kem_encap_derand`, `nc_hpke_kem_decap`, `nc_hpke_key_schedule`, `nc_hpke_kat_trace`, `nc_hpke_kdf_derive` | `kem_encap_derand(kem, pk_r, sk_s, ikm_e) -> (shared_secret, enc)`, `kem_decap(kem, enc, sk_r, pk_s)`, `key_schedule(suite, role, mode, shared_secret, info, psk, psk_id, trace)`, `KatTrace`, `kdf_derive(kdf, outlen, ikm)` |
| `NC_HPKE_ERR_*` | `HpkeError::{Fail, Key, Open, Limit, Rng, Unsupported}` with `code()` (the C value) and `From<HpkeError> for NcError` |

All functions return `Result<_, HpkeError>`. An empty slice stands for an absent `info`, `psk`,
`psk_id` or `aad`.

`ikm` of `derive_key_pair` has at least Nsk bytes for every KEM (32; 48 for P-384; 64 for
ML-KEM), and so has `ikm_e` of the `_derand` functions for the DHKEMs; shorter is
`HpkeError::Fail`. RFC 9180 section 7.1.3 says "SHOULD have length at least Nsk"; the library
enforces it as a hardening (see `src/hpke/README.md`, "Rules the library enforces").

## Constant time and wiping

The crate itself branches only on identifiers, lengths, the mode and the public verdicts of
the component crates (invalid peer value, rejected candidate scalar, AEAD verdict); see the C
README. Secret temporaries are wiped with `nc_common::ct::memzero`; a `Context` wipes itself on
drop. Returned `Vec`s that hold secrets (private keys, shared secrets, plaintexts, exported
values) belong to the caller. Temporary `Vec`s returned by the component crates are wiped where
this crate owns them. The Rust port has NOT been checked with Valgrind or dudect.

## Tests

`cargo test -p nc_hpke --release`: the same vector files as the C test (`../../tests/kat/hpke/`:
64 RFC 9180 vectors with every intermediate value, 12 vectors of draft-ietf-hpke-pq-05, 19
TurboSHAKE vectors of RFC 9861), KEM `0x647a` against `nc_hybrid::xwing`, round trips of all 672
valid suite/mode combinations, tampering, cross-suite confusion, PSK rules, limits, invalid
keys, roles, failed open, sequence-number limit (unit test), RNG use and failure.
`tests/wycheproof.rs`: all 367 tests of the twelve Project Wycheproof HPKE files
(`wycheproof_hpke_*.txt`; X25519 and ML-KEM-512/768/1024; encap, decrypt and sequence tests),
none not applicable (`../../tests/kat/hpke/README.md`).
