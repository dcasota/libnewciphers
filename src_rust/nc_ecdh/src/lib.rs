//! `nc_ecdh`: elliptic-curve Diffie-Hellman on the NIST curves P-256 (secp256r1), P-384
//! (secp384r1) and P-521 (secp521r1). Native Rust port of `src/ecdh` of libnewciphers.
//!
//! This is the ECC CDH primitive of SP 800-56A Rev. 3 Sec. 5.7.1.2 (cofactor 1) with the
//! encodings of TLS 1.3 (RFC 8446 Sec. 4.2.8.2 and 7.4.2): the **classical** half of the hybrid
//! key exchanges SecP256r1MLKEM768 and SecP384r1MLKEM1024. On its own it is broken by a quantum
//! computer (Shor's algorithm).
//!
//! One module per curve ([`p256`], [`p384`], [`p521`]), each with
//!
//! * `keypair() -> Result<(pk, sk), NcError>`: private scalar uniform in `[1, n-1]` by
//!   rejection sampling (FIPS 186-5 A.2.2 / SP 800-56A Rev. 3 Sec. 5.6.1.2.2);
//! * `public_from_private(sk) -> Result<pk, NcError>`: `Q = d * G`;
//! * `shared_secret(sk, peer_pk) -> Result<ss, NcError>`: the x-coordinate of `d * Q`; the peer
//!   key is fully validated first;
//! * `validate_public(pk) -> bool`: full public-key validation (SP 800-56A Rev. 3
//!   Sec. 5.6.2.3.3);
//! * `PUBLICKEYBYTES` (65 / 97 / 133), `SECRETKEYBYTES` (32 / 48 / 66), `BYTES` (32 / 48 / 66).
//!
//! Public keys are SEC 1 uncompressed points `0x04 || X || Y`; private keys and shared secrets
//! are fixed-length big-endian byte strings. The shared secret is the raw x-coordinate: feed it
//! to a KDF.
//!
//! Errors: `NcError::InvalidLength` for a buffer of the wrong length, `NcError::InvalidInput`
//! for an invalid peer key or a private key outside `[1, n-1]`, `NcError::Rng` if the random
//! number generator fails or returns 64 rejected candidates in a row.
//!
//! Not implemented: ECDSA, compressed or hybrid point encodings, other curves.
//!
//! # Field arithmetic
//! The machine-verified code of the fiat-crypto project, taken unchanged (`src/fiat/`, see the
//! README there; MIT / Apache-2.0 / BSD-1-Clause): `*_64.rs` with `u128` products on 64-bit
//! targets, `*_32.rs` with `u64` products elsewhere. The hidden module [`fe32`] exposes the
//! 32-bit code on every target so that the tests cover it.
//!
//! # Constant time
//! Same structure as the C code: a fixed number of doublings and additions, the complete
//! formulas of Renes, Costello and Batina (no exceptional cases), table selection by masking
//! with `nc_common::ct` value barriers, inversion with a fixed operation sequence, branch-free
//! encoding. Public-key validation works on public data and may take data-dependent time.
//! The Rust port has NOT been checked with Valgrind or dudect, and wiping in safe Rust is best
//! effort (moved or copied values may leave copies on the stack).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod curve;
mod field;
mod params;

/// The fiat-crypto field arithmetic, unchanged upstream files (see `src/fiat/README.md`).
#[allow(dead_code, clippy::all, rustdoc::all, missing_docs)]
mod fiat {
    pub mod p256_32;
    pub mod p256_64;
    pub mod p384_32;
    pub mod p384_64;
    pub mod p521_32;
    pub mod p521_64;
}

macro_rules! curve_api {
    ($params:ident, $field:ty, $flen:expr) => {
        use nc_common::NcError;

        /// Size of a public key: `0x04 || X || Y`.
        pub const PUBLICKEYBYTES: usize = 1 + 2 * $flen;
        /// Size of a private key: the scalar d, big-endian.
        pub const SECRETKEYBYTES: usize = $flen;
        /// Size of a shared secret: the x-coordinate, big-endian.
        pub const BYTES: usize = $flen;

        /// Generates a key pair `(pk, sk)`.
        ///
        /// The private scalar is uniform in `[1, n-1]`, by rejection sampling as in FIPS 186-5
        /// A.2.2 / SP 800-56A Rev. 3 Sec. 5.6.1.2.2: `SECRETKEYBYTES` random bytes (P-521: the
        /// 7 surplus bits of the first byte are cleared) give c; if `c > n-2` a new candidate
        /// is drawn; `d = c + 1`. Only the fact that a discarded candidate was rejected is
        /// revealed. `NcError::Rng` if the generator fails or returns 64 rejected candidates in
        /// a row.
        pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
            crate::curve::keypair::<$field>(&crate::params::$params)
        }

        /// `pk = d * G` for the private key `sk`. Constant time in `sk`.
        ///
        /// `NcError::InvalidInput` if `sk` is not in `[1, n-1]`; that verdict is the only thing
        /// revealed about such a value.
        pub fn public_from_private(sk: &[u8]) -> Result<Vec<u8>, NcError> {
            crate::curve::public_from_private::<$field>(&crate::params::$params, sk)
        }

        /// The x-coordinate of `d * Q` (SP 800-56A Rev. 3 Sec. 5.7.1.2, RFC 8446 Sec. 7.4.2).
        ///
        /// `peer_pk` is fully validated first (see [`validate_public`]); an invalid peer key
        /// gives `NcError::InvalidInput` before the private key is used. Constant time in `sk`
        /// and in the result.
        pub fn shared_secret(sk: &[u8], peer_pk: &[u8]) -> Result<Vec<u8>, NcError> {
            crate::curve::shared_secret::<$field>(&crate::params::$params, sk, peer_pk)
        }

        /// Full public-key validation (SP 800-56A Rev. 3 Sec. 5.6.2.3.3; the checks RFC 8446
        /// Sec. 4.2.8.2 requires): right length, first byte `0x04`, `X < p`, `Y < p`,
        /// `Y^2 = X^3 - 3X + b`. The point at infinity has no encoding of this form, and
        /// `n * Q = infinity` holds for every point of these prime-order curves (cofactor 1).
        /// Public data: not constant time.
        pub fn validate_public(pk: &[u8]) -> bool {
            crate::curve::validate_public::<$field>(&crate::params::$params, pk)
        }
    };
}

/// ECDH on NIST P-256 (secp256r1).
pub mod p256 {
    #[cfg(target_pointer_width = "64")]
    curve_api!(P256, crate::field::P256F64, 32);
    #[cfg(not(target_pointer_width = "64"))]
    curve_api!(P256, crate::field::P256F32, 32);
}

/// ECDH on NIST P-384 (secp384r1).
pub mod p384 {
    #[cfg(target_pointer_width = "64")]
    curve_api!(P384, crate::field::P384F64, 48);
    #[cfg(not(target_pointer_width = "64"))]
    curve_api!(P384, crate::field::P384F32, 48);
}

/// ECDH on NIST P-521 (secp521r1).
pub mod p521 {
    #[cfg(target_pointer_width = "64")]
    curve_api!(P521, crate::field::P521F64, 66);
    #[cfg(not(target_pointer_width = "64"))]
    curve_api!(P521, crate::field::P521F32, 66);
}

/// The same API over the 32-bit field code on every target. For the tests only: applications
/// use [`p256`], [`p384`], [`p521`], which pick the field code that fits the target.
#[doc(hidden)]
pub mod fe32 {
    /// P-256 over the 32-bit field code.
    pub mod p256 {
        curve_api!(P256, crate::field::P256F32, 32);
    }
    /// P-384 over the 32-bit field code.
    pub mod p384 {
        curve_api!(P384, crate::field::P384F32, 48);
    }
    /// P-521 over the 32-bit field code.
    pub mod p521 {
        curve_api!(P521, crate::field::P521F32, 66);
    }
}

/// Number of candidates `keypair` draws before it reports `NcError::Rng`.
pub const KEYPAIR_MAX_TRIES: usize = curve::KEYPAIR_MAX_TRIES;
