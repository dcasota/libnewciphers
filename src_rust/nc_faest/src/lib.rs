//! `nc_faest`: native Rust port of the FAEST part of libnewciphers.
//!
//! FAEST is a VOLE-in-the-head signature scheme whose security rests on AES (or on an
//! Even-Mansour construction built from AES / Rijndael). This crate ports the NIST round-3
//! submission (FAEST specification v3.0) as shipped in `../../src/faest`, bit for bit: for
//! the same random bytes it produces the same keys and signatures as the C library.
//!
//! One module per parameter set, each with the same API:
//!
//! ```
//! use nc_faest::faest_128f as faest;
//! let (pk, sk) = faest::keypair().unwrap();
//! let sig = faest::sign(b"message", &sk).unwrap();
//! assert_eq!(sig.len(), faest::BYTES);
//! assert!(faest::verify(&sig, b"message", &pk));
//! assert!(!faest::verify(&sig, b"another message", &pk));
//! ```
//!
//! Signatures are detached and have a fixed length.
//!
//! # Constant time
//! The port keeps the structure of the C code: masked shift-and-add field arithmetic, an
//! arithmetic (table-free) AES S-box, the bitsliced AES of `nc_common` for the PRG, and the
//! same declassification points (the key-generation restart, the public key, and the
//! challenge `chall_3` with everything derived from it: the grinding loop and the opening of
//! the vector commitment). It has **not** been checked with Valgrind or dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
// index-heavy code that mirrors the C reference line by line
#![allow(clippy::needless_range_loop, clippy::manual_is_multiple_of)]

mod bavc;
mod consts;
mod faest;
mod fields;
mod owf_proof;
mod params;
mod prg;
mod rijndael;
mod ro;
mod tables;
mod uhash;
mod utils;
mod vole;

pub use nc_common::NcError;

macro_rules! faest_param_set {
    ($(#[$doc:meta])* $module:ident, $params:ident, $pk:expr, $sk:expr, $sig:expr) => {
        $(#[$doc])*
        pub mod $module {
            use crate::params::$params as PARAMS;
            use nc_common::NcError;

            /// Size of a public key in bytes.
            pub const PUBLICKEYBYTES: usize = $pk;
            /// Size of a secret key in bytes.
            pub const SECRETKEYBYTES: usize = $sk;
            /// Size of a signature in bytes.
            pub const BYTES: usize = $sig;

            /// Generates a key pair `(public key, secret key)`.
            ///
            /// Returns [`NcError::Rng`] if the random number generator fails.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                crate::faest::keypair(&PARAMS)
            }

            /// Signs `msg` with the secret key `sk` and returns the detached signature
            /// ([`BYTES`] bytes). Signing is randomized.
            ///
            /// Returns [`NcError::InvalidLength`] if `sk` does not have [`SECRETKEYBYTES`]
            /// bytes, [`NcError::InvalidInput`] if `sk` breaks the key-generation rule (the
            /// two lowest bits of the OWF key are both 1; no generated key does) and
            /// [`NcError::Rng`] if the random number generator fails.
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                crate::faest::sign(&PARAMS, msg, sk)
            }

            /// FAEST.Sign with caller-supplied randomness `rho` of any length: for fixed inputs
            /// the signature is deterministic, and an empty `rho` gives the deterministic
            /// variant of the specification. Does not use the random number generator.
            /// [`sign`] is this function with `lambda/8` fresh random bytes. `rho` is
            /// secret-grade input; if in doubt use [`sign`].
            ///
            /// Returns [`NcError::InvalidLength`] if `sk` does not have [`SECRETKEYBYTES`]
            /// bytes and [`NcError::InvalidInput`] if `sk` breaks the key-generation rule.
            pub fn sign_with_randomness(msg: &[u8], sk: &[u8], rho: &[u8]) -> Result<Vec<u8>, NcError> {
                crate::faest::sign_with_randomness_checked(&PARAMS, msg, sk, rho)
            }

            /// Returns `true` if `sig` is a valid signature of `msg` under the public key
            /// `pk`. Wrong lengths give `false`.
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                crate::faest::verify(&PARAMS, sig, msg, pk)
            }

            /// Returns `true` if `sk` is a well-formed secret key (the key-generation rule on
            /// the OWF key holds) and `pk` is the public key that belongs to it. Use it for
            /// keys that come from storage or from another party: [`sign`] does not check
            /// the secret key. Wrong lengths give `false`.
            pub fn validate_keypair(pk: &[u8], sk: &[u8]) -> bool {
                crate::faest::validate_keypair(&PARAMS, pk, sk)
            }

            #[cfg(test)]
            mod tests {
                #[test]
                fn sizes() {
                    assert_eq!(super::PUBLICKEYBYTES, super::PARAMS.pk_size());
                    assert_eq!(super::SECRETKEYBYTES, super::PARAMS.sk_size());
                    assert_eq!(super::BYTES, super::PARAMS.sig_size);
                }
            }
        }
    };
}

faest_param_set!(
    /// FAEST-128s (NIST level 1, small signatures).
    faest_128s,
    FAEST_128S,
    32,
    32,
    4066
);
faest_param_set!(
    /// FAEST-128f (NIST level 1, fast).
    faest_128f,
    FAEST_128F,
    32,
    32,
    5170
);
faest_param_set!(
    /// FAEST-192s (NIST level 3, small signatures).
    faest_192s,
    FAEST_192S,
    48,
    40,
    9410
);
faest_param_set!(
    /// FAEST-192f (NIST level 3, fast).
    faest_192f,
    FAEST_192F,
    48,
    40,
    11738
);
faest_param_set!(
    /// FAEST-256s (NIST level 5, small signatures).
    faest_256s,
    FAEST_256S,
    48,
    48,
    16626
);
faest_param_set!(
    /// FAEST-256f (NIST level 5, fast).
    faest_256f,
    FAEST_256F,
    48,
    48,
    20856
);
faest_param_set!(
    /// FAEST-EM-128s (Even-Mansour variant, NIST level 1, small signatures).
    faest_em_128s,
    FAEST_EM_128S,
    32,
    32,
    3466
);
faest_param_set!(
    /// FAEST-EM-128f (Even-Mansour variant, NIST level 1, fast).
    faest_em_128f,
    FAEST_EM_128F,
    32,
    32,
    4170
);
faest_param_set!(
    /// FAEST-EM-192s (Even-Mansour variant, NIST level 3, small signatures).
    faest_em_192s,
    FAEST_EM_192S,
    48,
    48,
    7874
);
faest_param_set!(
    /// FAEST-EM-192f (Even-Mansour variant, NIST level 3, fast).
    faest_em_192f,
    FAEST_EM_192F,
    48,
    48,
    9818
);
faest_param_set!(
    /// FAEST-EM-256s (Even-Mansour variant, NIST level 5, small signatures).
    faest_em_256s,
    FAEST_EM_256S,
    64,
    64,
    14554
);
faest_param_set!(
    /// FAEST-EM-256f (Even-Mansour variant, NIST level 5, fast).
    faest_em_256f,
    FAEST_EM_256F,
    64,
    64,
    18084
);
