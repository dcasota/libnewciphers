//! `nc_rustls`: cryptography for [rustls](https://github.com/rustls/rustls) from the Rust port
//! of libnewciphers.
//!
//! libnewciphers does not contain a TLS stack. In Rust, TLS comes from rustls, which takes all
//! of its cryptography from a [`CryptoProvider`]. This crate offers two things, written against
//! **rustls 0.23.49** (pinned exactly; the provider traits differ in 0.21, 0.22 and 0.24):
//!
//! 1. **Key-exchange groups for any provider** ([`kx`]): the post-quantum hybrid groups
//!    X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 (RFC 10024) and the classical
//!    X25519, P-256 and P-384, each as a `&'static dyn SupportedKxGroup`.
//! 2. **A complete TLS 1.3 provider** ([`provider`]): TLS 1.3 cipher suites, key-exchange
//!    groups, the system random number generator, and ML-DSA (FIPS 204) for certificates
//!    and handshake signatures.
//!
//! # Defaults
//!
//! [`provider`] offers the strongest choices only and fails closed: a peer that cannot meet
//! them gets no connection instead of a weaker one.
//!
//! * **Key exchange: hybrids only, strongest first**: SecP384r1MLKEM1024, X25519MLKEM768,
//!   SecP256r1MLKEM768 ([`DEFAULT_KX_GROUPS`]). **No classical-only key exchange**: against a
//!   peer without an RFC 10024 hybrid group the handshake fails (`handshake_failure`,
//!   `PeerIncompatible::NoKxGroupsInCommon` on a rustls server).
//! * **Cipher suites: 256-bit keys only**: TLS13_AES_256_GCM_SHA384, then
//!   TLS13_CHACHA20_POLY1305_SHA256 ([`DEFAULT_CIPHER_SUITES`]). **No 128-bit suite**:
//!   TLS_AES_128_GCM_SHA256, which RFC 8446 makes mandatory to implement, is implemented and
//!   exported ([`cipher_suite::TLS13_AES_128_GCM_SHA256`]) but not offered.
//! * **TLS 1.3 only.**
//! * **Post-quantum authentication only** (ML-DSA; SLH-DSA on certificates), see below.
//!
//! Two default configurations negotiate SecP384r1MLKEM1024 with TLS13_AES_256_GCM_SHA384 in
//! one round trip. How rustls 0.23.49 uses the group list (which key shares a client sends,
//! and that a server follows the client's order among the hybrid groups, not its own) is
//! described at [`DEFAULT_KX_GROUPS`].
//!
//! Weaker choices are an explicit decision of the application, field by field:
//!
//! ```
//! let provider = rustls::crypto::CryptoProvider {
//!     // adds secp384r1, X25519, secp256r1 behind the hybrids: classical-only key exchange possible
//!     kx_groups: nc_rustls::ALL_KX_GROUPS.to_vec(),
//!     // adds TLS_AES_128_GCM_SHA256 behind the 256-bit suites
//!     cipher_suites: nc_rustls::ALL_CIPHER_SUITES.to_vec(),
//!     ..nc_rustls::provider()
//! };
//! ```
//!
//! Classical certificates (RSA, ECDSA, Ed25519) need another provider, see the next section.
//!
//! # What [`provider`] can and cannot authenticate
//!
//! The Rust port of libnewciphers has **no RSA, no ECDSA and no Ed25519**. A configuration
//! built from [`provider`] alone therefore
//!
//! * verifies only certificate chains signed with ML-DSA-44/-65/-87 (RFC 9881) or SLH-DSA
//!   (RFC 9909, certificate signatures only) whose end-entity key is an ML-DSA key, and
//! * signs the handshake only with an ML-DSA private key.
//!
//! It **cannot talk to a server that presents an RSA or ECDSA certificate**, which today is
//! practically every public web server. For that case combine providers field by field: key
//! exchange (hybrid groups only, as above), record protection, key schedule and randomness
//! from this crate, classical signature verification (and signing) from another provider.
//! `CryptoProvider` is a plain struct, so this needs no support from either crate:
//!
//! ```ignore
//! // Cargo.toml: rustls = { version = "=0.23.49", default-features = false, features = ["std", "ring"] }
//! let classical = rustls::crypto::ring::default_provider();
//! let provider = rustls::crypto::CryptoProvider {
//!     // RSA / ECDSA / Ed25519 from ring, plus ML-DSA and SLH-DSA from this crate
//!     signature_verification_algorithms: nc_rustls::verify::extend(classical.signature_verification_algorithms),
//!     // private keys: RSA / ECDSA / Ed25519 from ring (use nc_rustls::provider().key_provider for ML-DSA keys)
//!     key_provider: classical.key_provider,
//!     // everything else from libnewciphers
//!     ..nc_rustls::provider()
//! };
//! let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
//!     .with_safe_default_protocol_versions()?
//!     .with_root_certificates(roots)
//!     .with_no_client_auth();
//! ```
//!
//! This recipe is exercised by the test `tests/mixed_provider.rs` (with *ring* as a
//! dev-dependency). The other direction, the hybrid groups inside another provider, is shown
//! in [`kx`].
//!
//! # Using the provider on its own (post-quantum certificates)
//!
//! ```no_run
//! use std::sync::Arc;
//! # fn load() -> (rustls::RootCertStore, Vec<rustls::pki_types::CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>) { unimplemented!() }
//! # fn main() -> Result<(), rustls::Error> {
//! let (roots, chain, key) = load(); // ML-DSA certificates, PKCS#8 ML-DSA key
//! let provider = Arc::new(nc_rustls::provider());
//!
//! let client = rustls::ClientConfig::builder_with_provider(provider.clone())
//!     .with_safe_default_protocol_versions()?
//!     .with_root_certificates(roots)
//!     .with_no_client_auth();
//!
//! let server = rustls::ServerConfig::builder_with_provider(provider)
//!     .with_safe_default_protocol_versions()?
//!     .with_no_client_auth()
//!     .with_single_cert(chain, key)?;
//! # let _ = (client, server); Ok(()) }
//! ```
//!
//! # Scope
//!
//! * **TLS 1.3 only.** There are no TLS 1.2 cipher suites, and this crate builds rustls
//!   without its `tls12` feature.
//! * **No QUIC**: the cipher suites have no header-protection keys (`quic: None`).
//! * No session-ticket encrypter (`ProducesTickets`): resumption works with rustls'
//!   server-side session cache (the default); stateless tickets need a ticketer from elsewhere.
//! * No HPKE provider for ECH (`nc_hpke` exists in the library; it is not wired here).
//! * The TLS use of ML-DSA follows draft-ietf-tls-mldsa (code points 0x0904..0x0906 as
//!   implemented by rustls 0.23.49 and OpenSSL 3.5) and is **provisional** until that draft is
//!   published.
//!
//! # Security notes
//!
//! * The Rust port keeps the constant-time structure of the C library, but it has **not** been
//!   measured with Valgrind or dudect.
//! * Wiping of secrets is best effort: this crate and the library are `#![forbid(unsafe_code)]`
//!   and cannot prevent the compiler from leaving moved copies behind. Buffers this crate
//!   owns (private keys of a key exchange, AEAD keys, HKDF pseudorandom keys, the signing
//!   key) are overwritten on drop.
//! * AES-GCM is the portable, table-free implementation of `nc_aead`: no AES-NI / PCLMULQDQ /
//!   ARMv8 crypto extensions. It is constant-time by construction and correspondingly slow
//!   (see the README for measured numbers); `nc_aead` expands the AES key for every record.
//! * Memory allocation failure aborts the process (Rust's default).
//! * This is not a FIPS 140 module; [`CryptoProvider::fips`] is `false`.
//!
//! [`CryptoProvider`]: rustls::crypto::CryptoProvider
//! [`CryptoProvider::fips`]: rustls::crypto::CryptoProvider::fips

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use rustls::crypto::{CryptoProvider, GetRandomFailed, SecureRandom};

mod aead;
mod hash;
pub mod kx;
pub mod sign;
pub mod verify;

#[cfg(test)]
mod tests;

/// The rustls version this crate is written against and pinned to.
pub const RUSTLS_VERSION: &str = "0.23.49";

/// The TLS 1.3 cipher suites. [`provider`] offers the two with 256-bit keys
/// ([`crate::DEFAULT_CIPHER_SUITES`]); TLS13_AES_128_GCM_SHA256 is opt-in.
pub mod cipher_suite {
    pub use crate::aead::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
}

pub use aead::{ALL_CIPHER_SUITES, DEFAULT_CIPHER_SUITES};
pub use kx::{ALL_KX_GROUPS, DEFAULT_KX_GROUPS};

/// A complete TLS 1.3 [`CryptoProvider`] built only from libnewciphers, with the strongest
/// choices only (see "Defaults" in the [crate documentation](crate)).
///
/// | Field | Content |
/// |---|---|
/// | `cipher_suites` | TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256 (this order, [`DEFAULT_CIPHER_SUITES`]); no 128-bit suite |
/// | `kx_groups` | SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768 (this order, [`kx::DEFAULT_KX_GROUPS`]); no classical group |
/// | `signature_verification_algorithms` | ML-DSA-44/-65/-87; SLH-DSA for certificate signatures ([`verify::SUPPORTED_SIG_ALGS`]) |
/// | `secure_random` | `nc_common::randombytes` (the operating-system RNG unless the application installed another generator in `nc_common`) |
/// | `key_provider` | ML-DSA private keys from PKCS#8 ([`sign::KeyProvider`]) |
///
/// **This provider authenticates post-quantum (ML-DSA) certificates only**: there is no RSA,
/// ECDSA or Ed25519. See the [crate documentation](crate) for the recipe that takes classical
/// certificate verification from another provider. TLS 1.3 only; no QUIC.
///
/// **Fail-closed**: a peer that has none of the three hybrid groups, or only
/// TLS_AES_128_GCM_SHA256, or only a classical certificate, cannot be reached with this
/// provider. The classical groups ([`ALL_KX_GROUPS`]) and the 128-bit suite
/// ([`ALL_CIPHER_SUITES`]) are opt-in: replace the field in the returned struct.
///
/// The provider can be passed to `ClientConfig::builder_with_provider` /
/// `ServerConfig::builder_with_provider` or installed as the process default with
/// `provider().install_default()`.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::SUPPORTED_SIG_ALGS,
        secure_random: &Random,
        key_provider: &sign::KeyProvider,
    }
}

/// [`SecureRandom`] on `nc_common::randombytes`.
#[derive(Debug)]
struct Random;

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        nc_common::randombytes(buf).map_err(|_| GetRandomFailed)
    }
}

/// The [`SecureRandom`] of [`provider`], for use in another provider:
/// `nc_common::randombytes`, i.e. the operating-system generator, or the process-wide /
/// thread-local generator the application installed in `nc_common`.
pub static SECURE_RANDOM: &dyn SecureRandom = &Random;
