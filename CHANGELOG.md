# Changelog

Changes that a user of the library has to know about: changed behaviour, added and removed
functions, security fixes. The structure follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Every `0.x` version is a pre-release and may change behaviour without a deprecation period.
The full list of commits is on the release page of each version.

## [Unreleased]

### Changed

- **HPKE `DeriveKeyPair` refuses input keying material shorter than Nsk, for every KEM.**
  `nc_hpke_derive_key_pair` (Rust `derive_key_pair`, Python `hpke_derive_key_pair`) returns
  `NC_HPKE_ERR_FAIL` (`HpkeError::Fail`, `ERR_FAIL`) when `ikm` is shorter than the private
  key: 32 bytes for DHKEM(P-256), DHKEM(X25519) and the hybrid KEMs MLKEM768-P256,
  MLKEM1024-P384 and MLKEM768-X25519, 48 bytes for DHKEM(P-384), 64 bytes for ML-KEM-512,
  -768 and -1024. Before, every length was accepted, and an empty `ikm` gave a key pair that
  anyone can compute. RFC 9180 section 7.1.3 recommends the length ("SHOULD have length at
  least Nsk"), draft-ietf-hpke-pq-05 section 4 recommends 32 bytes for the hybrid KEMs and
  states nothing for ML-KEM; the library enforces it as a hardening. Keys derived from Nsk
  bytes or more are unchanged.
- **The deterministic HPKE encapsulation of the DHKEMs refuses `ikmE` shorter than Nsk.**
  `nc_hpke_setup_sender_derand` and `nc_hpke_kem_encap_derand` (and their Rust and Python
  counterparts) return the same error for DHKEM(P-256), DHKEM(P-384) and DHKEM(X25519),
  because `ikmE` is the `ikm` of the ephemeral key pair. For the other KEMs `ikmE` already
  had to have exactly `nc_hpke_kem_nrandom(kem)` bytes.
- **X-Wing `DeriveKeyPair` refuses input keying material shorter than 32 bytes.**
  `nc_hybrid_xwing_derive_keypair` returns `NC_HYBRID_ERR_FAIL` (Rust `xwing::derive_keypair`:
  `NcError::InvalidLength`; Python `xwing.derive_keypair`: `NcError`). Before, every length
  was accepted, also zero. draft-connolly-cfrg-xwing-kem-11 states no length; the minimum is
  a hardening of this library. Keys derived from 32 bytes or more are unchanged.
- The pure-Python port refuses an `ikm` above the input limit of SHA-256 (2^61 - 84 bytes) for
  DHKEM(P-256) and DHKEM(X25519), as the C library and the Rust port already did.

### Fixed

- Rust port: the `nc_sqisign` crate did not compile on Linux and macOS (module paths through a
  non-existent directory); fixed, and the whole Rust workspace is now tested on Linux in CI
  (PR #4).

## [0.1.0] - 2026-12-20

The first pre-release. What it contains, what is verified and what is not is described in
`README.md` and `LIMITATIONS.md` of the tag `v0.1.0`.
