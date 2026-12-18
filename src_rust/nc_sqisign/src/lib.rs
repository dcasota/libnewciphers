//! `nc_sqisign`: native Rust port of SQIsign ("nist-v3", the round-3 submission) from
//! libnewciphers.
//!
//! One module per parameter set, named like the suffix of the C functions
//! (`nc_sqisign_lvl1_*` -> [`lvl1`], ...):
//!
//! | module  | upstream variant | NIST level | pk  | sk  | signature |
//! |---------|------------------|------------|-----|-----|-----------|
//! | `lvl1`  | SQIsign_p324_3   | I          | 83  | 270 | 200       |
//! | `lvl3`  | SQIsign_p500_27  | III        | 129 | 417 | 306       |
//! | `lvl5`  | SQIsign_p664_17  | V          | 169 | 549 | 406       |
//!
//! ```no_run
//! use nc_sqisign::lvl1;
//! let (pk, sk) = lvl1::keypair().unwrap();
//! let sig = lvl1::sign(b"message", &sk).unwrap();
//! assert!(lvl1::verify(&sig, b"message", &pk));
//! ```
//!
//! Signatures are detached and of fixed length. Randomness comes from `nc_common::randombytes`.
//!
//! # Constant time
//! Verification only handles public data. Key generation and signing are **not constant-time**:
//! the big-integer, quaternion and ideal-to-isogeny layers branch on secret values and have
//! secret-dependent operand sizes, exactly like the C library (see the README).
#![forbid(unsafe_code)]

pub mod prng;

macro_rules! level {
    ($feat:literal, $name:ident, $precomp:literal, $fp:literal, $doc:literal) => {
        #[cfg(feature = $feat)]
        #[doc = $doc]
        pub mod $name {
            #[path = $precomp]
            pub(crate) mod params;
            #[cfg(feature = "ec")]
            #[path = $fp]
            pub(crate) mod fp_level;
            #[path = "../lvlx/mod.rs"]
            pub(crate) mod imp;

            /// Size of a public key in bytes.
            pub const PUBLICKEYBYTES: usize = params::PUBLICKEY_BYTES;
            /// Size of a secret key in bytes.
            pub const SECRETKEYBYTES: usize = params::SECRETKEY_BYTES;
            /// Size of a signature in bytes.
            pub const BYTES: usize = params::SIGNATURE_BYTES;

            /// Generates a key pair `(pk, sk)`. Not constant-time.
            #[cfg(feature = "sign")]
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), nc_common::NcError> {
                imp::signature::sqisign_keypair()
            }

            /// Signs `msg` with the secret key `sk` and returns the detached signature
            /// ([`BYTES`] bytes). Not constant-time.
            #[cfg(feature = "sign")]
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, nc_common::NcError> {
                imp::signature::sqisign_sign_signature(msg, sk)
            }

            /// Verifies the detached signature `sig` of `msg` under the public key `pk`.
            /// Wrong lengths and malformed inputs give `false`.
            #[cfg(feature = "ec")]
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                imp::verification::sqisign_verify(sig, msg, pk)
            }
        }
    };
}

level!("lvl1", lvl1, "../precomp/p324_3.rs", "../gf/fp_p324_3.rs", "SQIsign level I (SQIsign_p324_3).");
level!("lvl3", lvl3, "../precomp/p500_27.rs", "../gf/fp_p500_27.rs", "SQIsign level III (SQIsign_p500_27).");
level!("lvl5", lvl5, "../precomp/p664_17.rs", "../gf/fp_p664_17.rs", "SQIsign level V (SQIsign_p664_17).");
