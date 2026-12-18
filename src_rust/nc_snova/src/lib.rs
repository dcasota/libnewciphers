//! `nc_snova`: native Rust port of the SNOVA signature scheme of libnewciphers
//! (NIST additional signatures, round 3, SNOVA v3.1; C sources in `src/snova`).
//!
//! One module per parameter set, named like the suffix of the C functions:
//!
//! | module | (v, o, q, l, r, m1) | public key | secret key | signature |
//! |---|---|---:|---:|---:|
//! | [`i_k`] | (29, 3, 16, 4, 8, 5) | 376 | 96 | 528 |
//! | [`i_b`] | (27, 4, 16, 4, 6, 5) | 656 | 96 | 388 |
//! | [`i_s`] | (27, 5, 16, 4, 4, 5) | 1016 | 96 | 272 |
//!
//! Each module offers `keypair()`, `sign(msg, sk)`, `verify(sig, msg, pk)` and the size
//! constants. Signatures are detached and of fixed length.
//!
//! ```
//! use nc_snova::i_k;
//! let (pk, sk) = i_k::keypair().unwrap();
//! let sig = i_k::sign(b"message", &sk).unwrap();
//! assert!(i_k::verify(&sig, b"message", &pk));
//! ```
//!
//! The port is bit-compatible with the C library. Every GF(16) product is branch-free and
//! table-free (no secret-indexed and no public-indexed tables), the Gaussian elimination is
//! masked, and the only secret-derived value that is made public is the one-bit flag "the
//! linear system is singular, retry with the next vinegar counter". The Rust code has **not**
//! been checked with Valgrind or dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod abq;
mod gf16;
pub mod snova;

pub use snova::Params;

macro_rules! snova_set {
    ($(#[$doc:meta])* $module:ident, $name:expr, $v:expr, $o:expr, $r:expr, $am:ident, $bm:ident, $q1:ident, $q2:ident) => {
        $(#[$doc])*
        pub mod $module {
            use crate::snova::Params;
            use nc_common::NcError;

            /// The parameter set of this module.
            pub static PARAMS: Params = Params {
                name: $name,
                v: $v,
                o: $o,
                r: $r,
                am: &crate::abq::$am,
                bm: &crate::abq::$bm,
                q1: &crate::abq::$q1,
                q2: &crate::abq::$q2,
            };

            /// Size of the public key in bytes.
            pub const PUBLICKEYBYTES: usize = PARAMS.pk_bytes();
            /// Size of the secret key in bytes.
            pub const SECRETKEYBYTES: usize = PARAMS.sk_bytes();
            /// Size of a signature in bytes.
            pub const BYTES: usize = PARAMS.sig_bytes();

            /// Generates a key pair `(public key, secret key)`.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                crate::snova::keypair(&PARAMS)
            }

            /// Signs `msg`; returns the detached signature of [`BYTES`] bytes.
            /// A secret key of the wrong length gives [`NcError::InvalidLength`].
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                crate::snova::sign(&PARAMS, msg, sk)
            }

            /// Verifies a detached signature; `false` for a signature or key of the wrong length.
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                crate::snova::verify(&PARAMS, sig, msg, pk)
            }
        }
    };
}

snova_set!(
    /// SNOVA_I_K: (v, o, r) = (29, 3, 8), smallest public key.
    i_k, "SNOVA_I_K", 29, 3, 8, I_K_AM, I_K_BM, I_K_Q1, I_K_Q2
);
snova_set!(
    /// SNOVA_I_B: (v, o, r) = (27, 4, 6), balanced.
    i_b, "SNOVA_I_B", 27, 4, 6, I_B_AM, I_B_BM, I_B_Q1, I_B_Q2
);
snova_set!(
    /// SNOVA_I_S: (v, o, r) = (27, 5, 4), smallest signature.
    i_s, "SNOVA_I_S", 27, 5, 4, I_S_AM, I_S_BM, I_S_Q1, I_S_Q2
);
