//! `nc_mlkem`: ML-KEM (FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism) in safe Rust.
//!
//! Native port of the ML-KEM part of libnewciphers (which wraps mlkem-native, portable C
//! backend). One module per parameter set: [`mlkem_512`], [`mlkem_768`], [`mlkem_1024`].
//!
//! ```
//! use nc_mlkem::mlkem_768;
//! let (pk, sk) = mlkem_768::keypair().unwrap();
//! let (ct, ss) = mlkem_768::encaps(&pk).unwrap();
//! assert_eq!(mlkem_768::decaps(&ct, &sk).unwrap(), ss);
//! ```
//!
//! Key formats are the FIPS 203 encodings: `pk = ek`, `sk = dk = dk_PKE || ek || H(ek) || z`.
//!
//! Errors: a buffer of the wrong length gives [`NcError::InvalidLength`]; a failed FIPS 203
//! section 7.2 modulus check (`encaps`, `check_pk`) or section 7.3 hash check (`decaps`,
//! `check_sk`) gives [`NcError::InvalidInput`]; an RNG failure gives [`NcError::Rng`].
//! `decaps` uses implicit rejection: a modified ciphertext yields `J(z || c)` and `Ok`.
//!
//! The code keeps the constant-time structure of the C library but has **not** been checked
//! with Valgrind or dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod kem;
mod poly;

pub use nc_common::NcError;

/// Length of the `d || z` seed of `keypair_derand`.
pub const KEYPAIR_SEEDBYTES: usize = 64;
/// Length of the message `m` of `encaps_derand`.
pub const ENCAPS_SEEDBYTES: usize = 32;

macro_rules! mlkem_module {
    ($name:ident, $doc:literal, $k:expr, $eta1:expr, $du:expr, $dv:expr) => {
        #[doc = $doc]
        pub mod $name {
            use crate::kem::{self, Params};
            use nc_common::NcError;

            const P: Params = Params {
                k: $k,
                eta1: $eta1,
                eta2: 2,
                du: $du,
                dv: $dv,
            };

            /// Length of the encapsulation key `ek`.
            pub const PUBLICKEYBYTES: usize = P.pk_bytes();
            /// Length of the decapsulation key `dk`.
            pub const SECRETKEYBYTES: usize = P.sk_bytes();
            /// Length of a ciphertext.
            pub const CIPHERTEXTBYTES: usize = P.ct_bytes();
            /// Length of the shared secret.
            pub const BYTES: usize = 32;

            /// ML-KEM.KeyGen: returns `(pk, sk)`. Draws 64 bytes (`d || z`) from
            /// `nc_common::randombytes` in one call.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                kem::keypair(&P)
            }

            /// ML-KEM.KeyGen_internal with `coins = d || z`: the key pair determined by the
            /// 64-byte seed. Use it to keep only the seed as private key and re-expand it;
            /// the seed must come from a cryptographic RNG and stay secret.
            pub fn keypair_derand(coins: &[u8; 64]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
                kem::keypair_derand(&P, coins)
            }

            /// ML-KEM.Encaps: returns `(ct, ss)`. Runs the FIPS 203 section 7.2 check on `pk`
            /// and draws 32 bytes (`m`) from `nc_common::randombytes`.
            pub fn encaps(pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
                kem::encaps(&P, pk)
            }

            /// ML-KEM.Encaps_internal(ek, m), including the section 7.2 check. For
            /// known-answer tests and callers with their own RNG: `m` must be 32 fresh,
            /// uniformly random, secret bytes for every call.
            pub fn encaps_derand(pk: &[u8], m: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
                kem::encaps_derand(&P, pk, m)
            }

            /// ML-KEM.Decaps: returns the shared secret. Runs the FIPS 203 section 7.3 check
            /// on `sk`; an invalid ciphertext of the right length gives the implicit-rejection
            /// key `J(z || c)` and `Ok`.
            pub fn decaps(ct: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                kem::decaps(&P, ct, sk)
            }

            /// The FIPS 203 section 7.2 encapsulation-key check (length and modulus).
            pub fn check_pk(pk: &[u8]) -> Result<(), NcError> {
                kem::check_pk(&P, pk)
            }

            /// The FIPS 203 section 7.3 decapsulation-key check (length and hash).
            pub fn check_sk(sk: &[u8]) -> Result<(), NcError> {
                kem::check_sk(&P, sk)
            }
        }
    };
}

mlkem_module!(mlkem_512, "ML-KEM-512 (NIST category 1).", 2, 3, 10, 4);
mlkem_module!(mlkem_768, "ML-KEM-768 (NIST category 3).", 3, 2, 10, 4);
mlkem_module!(mlkem_1024, "ML-KEM-1024 (NIST category 5).", 4, 2, 11, 5);
