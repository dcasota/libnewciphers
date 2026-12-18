//! `nc_mldsa`: ML-DSA (FIPS 204, Module-Lattice-Based Digital Signature Standard) in safe Rust.
//!
//! Native port of the ML-DSA part of libnewciphers (which wraps mldsa-native, portable C
//! backend). One module per parameter set: [`mldsa_44`], [`mldsa_65`], [`mldsa_87`].
//!
//! ```
//! use nc_mldsa::mldsa_65;
//! let (pk, sk) = mldsa_65::keypair().unwrap();
//! let sig = mldsa_65::sign(b"message", &sk).unwrap();
//! assert!(mldsa_65::verify(&sig, b"message", &pk));
//! ```
//!
//! * `keypair` / `sign` / `verify`: pure ML-DSA with an empty context string; signing is hedged
//!   (32 fresh bytes from `nc_common::randombytes`). Signatures are detached and always
//!   `BYTES` long.
//! * `sign_ctx` / `verify_ctx`: the same with a context string of 0..=255 bytes.
//! * `keypair_internal` / `sign_internal` / `verify_internal`: FIPS 204 Algorithms 6-8 for
//!   known-answer testing (the message is the already formatted `M'`). Do not use them to sign
//!   application messages.
//!
//! Keys use the FIPS 204 encodings `pk = rho || t1` and
//! `sk = rho || K || tr || s1 || s2 || t0`. Not provided (as in the C library): HashML-DSA,
//! external-mu, `pk_from_sk`.
//!
//! The code keeps the constant-time structure of the C library (the rejection decisions of the
//! signing loop are the only declassified secret-dependent values) but has **not** been checked
//! with Valgrind or dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod poly;
mod sign;

pub use nc_common::NcError;

/// Length of the seed `xi` of `keypair_internal`.
pub const SEEDBYTES: usize = 32;
/// Length of `rnd` of `sign_internal`.
pub const RNDBYTES: usize = 32;
/// Maximum length of a context string.
pub const CTX_MAXBYTES: usize = 255;

macro_rules! mldsa_module {
    ($name:ident, $doc:literal, $k:expr, $l:expr, $eta:expr, $tau:expr, $g1:expr, $g2:expr,
     $omega:expr, $ctilde:expr) => {
        #[doc = $doc]
        pub mod $name {
            use crate::sign::{self, Params};
            use nc_common::NcError;

            const P: Params = Params {
                k: $k,
                l: $l,
                eta: $eta,
                tau: $tau,
                gamma1_bits: $g1,
                gamma2_div: $g2,
                omega: $omega,
                ctilde: $ctilde,
            };

            /// Length of a public key.
            pub const PUBLICKEYBYTES: usize = P.pk_bytes();
            /// Length of a secret key.
            pub const SECRETKEYBYTES: usize = P.sk_bytes();
            /// Length of a signature.
            pub const BYTES: usize = P.sig_bytes();

            /// ML-DSA.KeyGen: returns `(pk, sk)`; draws 32 bytes from `nc_common::randombytes`.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                sign::keypair(&P)
            }

            /// ML-DSA.KeyGen_internal from the seed `xi`. For testing only.
            pub fn keypair_internal(xi: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
                sign::keypair_internal(&P, xi)
            }

            /// ML-DSA.Sign with an empty context string (hedged).
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                sign::sign_ctx(&P, msg, &[], sk)
            }

            /// ML-DSA.Sign with a context string of at most 255 bytes (hedged). A longer
            /// context gives [`NcError::InvalidInput`].
            pub fn sign_ctx(msg: &[u8], ctx: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                sign::sign_ctx(&P, msg, ctx, sk)
            }

            /// ML-DSA.Sign_internal on the formatted message `M'` with an explicit `rnd`
            /// (all-zero `rnd` is the deterministic variant). For testing only.
            pub fn sign_internal(mprime: &[u8], rnd: &[u8; 32], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                sign::sign_internal(&P, &[mprime], rnd, sk)
            }

            /// ML-DSA.Verify with an empty context string. `false` for any invalid input,
            /// including a signature or key of the wrong length.
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                sign::verify_ctx(&P, sig, msg, &[], pk)
            }

            /// ML-DSA.Verify with a context string (more than 255 bytes: `false`).
            pub fn verify_ctx(sig: &[u8], msg: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
                sign::verify_ctx(&P, sig, msg, ctx, pk)
            }

            /// ML-DSA.Verify_internal on the formatted message `M'`. For testing only.
            pub fn verify_internal(sig: &[u8], mprime: &[u8], pk: &[u8]) -> bool {
                sign::verify_internal(&P, sig, &[mprime], pk)
            }
        }
    };
}

mldsa_module!(mldsa_44, "ML-DSA-44 (NIST category 2).", 4, 4, 2, 39, 17, 88, 80, 32);
mldsa_module!(mldsa_65, "ML-DSA-65 (NIST category 3).", 6, 5, 4, 49, 19, 32, 55, 48);
mldsa_module!(mldsa_87, "ML-DSA-87 (NIST category 5).", 8, 7, 2, 60, 19, 32, 75, 64);
