//! `nc_mayo`: native Rust port of the MAYO signature scheme of libnewciphers
//! (NIST additional signatures, round 3; C sources in `src/mayo`).
//!
//! One module per parameter set, named like the suffix of the C functions:
//! [`mayo_1`], [`mayo_2`], [`mayo_3`], [`mayo_5`]. Each offers `keypair()`, `sign(msg, sk)`,
//! `verify(sig, msg, pk)` and the size constants. Signatures are detached and of fixed length.
//!
//! ```
//! use nc_mayo::mayo_1;
//! let (pk, sk) = mayo_1::keypair().unwrap();
//! let sig = mayo_1::sign(b"message", &sk).unwrap();
//! assert!(mayo_1::verify(&sig, b"message", &pk));
//! ```
//!
//! The port is bit-compatible with the C library (same keys and signatures for the same random
//! bytes). It keeps the constant-time structure of the C code; the only secret-derived value
//! that is made public is the one-bit restart decision of the solver ("the linear system has
//! full rank"). The Rust code has **not** been checked with Valgrind or dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod arith;
mod mayo;
pub mod params;

pub use params::Params;

/// Generic entry points taking the parameter set as an argument.
pub mod generic {
    pub use crate::mayo::{keypair, sign, verify};
}

macro_rules! mayo_set {
    ($(#[$doc:meta])* $module:ident, $params:ident) => {
        $(#[$doc])*
        pub mod $module {
            use crate::params::$params as P;
            use nc_common::NcError;

            /// Size of the (compact) public key in bytes.
            pub const PUBLICKEYBYTES: usize = P.cpk_bytes;
            /// Size of the (compact) secret key in bytes.
            pub const SECRETKEYBYTES: usize = P.csk_bytes;
            /// Size of a signature in bytes.
            pub const BYTES: usize = P.sig_bytes;

            /// Generates a key pair `(public key, secret key)`.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                crate::mayo::keypair(&P)
            }

            /// Signs `msg`; returns the detached signature of [`BYTES`] bytes.
            /// A secret key of the wrong length gives [`NcError::InvalidLength`].
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                crate::mayo::sign(&P, msg, sk)
            }

            /// Verifies a detached signature; `false` for a signature or key of the wrong length.
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                crate::mayo::verify(&P, sig, msg, pk)
            }
        }
    };
}

mayo_set!(
    /// MAYO-1 (NIST level 1).
    mayo_1,
    MAYO_1
);
mayo_set!(
    /// MAYO-2 (NIST level 1).
    mayo_2,
    MAYO_2
);
mayo_set!(
    /// MAYO-3 (NIST level 3).
    mayo_3,
    MAYO_3
);
mayo_set!(
    /// MAYO-5 (NIST level 5).
    mayo_5,
    MAYO_5
);
