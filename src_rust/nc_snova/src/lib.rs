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
//! | [`iii_k`] | (38, 4, 16, 4, 8, 7) | 912 | 96 | 688 |
//! | [`iii_b`] | (38, 5, 16, 4, 6, 7) | 1416 | 96 | 532 |
//! | [`iii_s`] | (38, 6, 16, 4, 5, 7) | 2032 | 96 | 456 |
//! | [`v_k`] | (40, 4, 16, 5, 8, 6) | 1216 | 96 | 896 |
//! | [`v_b`] | (40, 5, 16, 5, 6, 6) | 1891 | 96 | 691 |
//! | [`v_s`] | (40, 6, 16, 5, 5, 6) | 2716 | 96 | 591 |
//!
//! These are the nine parameter sets of SNOVA v3.1 whose public key is expanded with SHAKE.
//! The nine `_AES` variants (AES-128-CTR expansion) are not ported, as in the C library.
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
    ($(#[$doc:meta])* $module:ident, $core:ident, $name:expr, $v:expr, $o:expr, $r:expr, $am:ident, $bm:ident, $q1:ident, $q2:ident) => {
        $(#[$doc])*
        pub mod $module {
            use crate::snova::$core::Params;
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
                crate::snova::$core::keypair(&PARAMS)
            }

            /// Signs `msg`; returns the detached signature of [`BYTES`] bytes.
            /// A secret key of the wrong length gives [`NcError::InvalidLength`].
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                crate::snova::$core::sign(&PARAMS, msg, sk)
            }

            /// Verifies a detached signature; `false` for a signature or key of the wrong length.
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                crate::snova::$core::verify(&PARAMS, sig, msg, pk)
            }
        }
    };
}

snova_set!(
    /// SNOVA_I_K: (v, o, r) = (29, 3, 8), smallest public key.
    i_k,
    l4m5,
    "SNOVA_I_K",
    29,
    3,
    8,
    I_K_AM,
    I_K_BM,
    I_K_Q1,
    I_K_Q2
);
snova_set!(
    /// SNOVA_I_B: (v, o, r) = (27, 4, 6), balanced.
    i_b,
    l4m5,
    "SNOVA_I_B",
    27,
    4,
    6,
    I_B_AM,
    I_B_BM,
    I_B_Q1,
    I_B_Q2
);
snova_set!(
    /// SNOVA_I_S: (v, o, r) = (27, 5, 4), smallest signature.
    i_s,
    l4m5,
    "SNOVA_I_S",
    27,
    5,
    4,
    I_S_AM,
    I_S_BM,
    I_S_Q1,
    I_S_Q2
);
snova_set!(
    /// SNOVA_III_K: (v, o, r) = (38, 4, 8), NIST level III.
    iii_k,
    l4m7,
    "SNOVA_III_K",
    38,
    4,
    8,
    III_K_AM,
    III_K_BM,
    III_K_Q1,
    III_K_Q2
);
snova_set!(
    /// SNOVA_III_B: (v, o, r) = (38, 5, 6), NIST level III.
    iii_b,
    l4m7,
    "SNOVA_III_B",
    38,
    5,
    6,
    III_B_AM,
    III_B_BM,
    III_B_Q1,
    III_B_Q2
);
snova_set!(
    /// SNOVA_III_S: (v, o, r) = (38, 6, 5), NIST level III.
    iii_s,
    l4m7,
    "SNOVA_III_S",
    38,
    6,
    5,
    III_S_AM,
    III_S_BM,
    III_S_Q1,
    III_S_Q2
);
snova_set!(
    /// SNOVA_V_K: (v, o, r) = (40, 4, 8), NIST level V.
    v_k,
    l5m6,
    "SNOVA_V_K",
    40,
    4,
    8,
    V_K_AM,
    V_K_BM,
    V_K_Q1,
    V_K_Q2
);
snova_set!(
    /// SNOVA_V_B: (v, o, r) = (40, 5, 6), NIST level V.
    v_b,
    l5m6,
    "SNOVA_V_B",
    40,
    5,
    6,
    V_B_AM,
    V_B_BM,
    V_B_Q1,
    V_B_Q2
);
snova_set!(
    /// SNOVA_V_S: (v, o, r) = (40, 6, 5), NIST level V.
    v_s,
    l5m6,
    "SNOVA_V_S",
    40,
    6,
    5,
    V_S_AM,
    V_S_BM,
    V_S_Q1,
    V_S_Q2
);
