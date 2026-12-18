//! `nc_uov`: native Rust port of the UOV (Unbalanced Oil and Vinegar) signature scheme of
//! libnewciphers (NIST additional signatures, round 3; C sources in `src/uov`).
//!
//! One module per parameter set, named like the suffix of the C functions:
//!
//! | module | upstream name | public key | secret key | signature |
//! |---|---|---:|---:|---:|
//! | [`ip`] | uov-Ip | 321,300 | 278,087 | 135 |
//! | [`ip_pkc`] | uov-Ip-pkc | 46,591 | 278,087 | 135 |
//! | [`ip_pkc_skc`] | uov-Ip-pkc-skc | 46,591 | 32 | 135 |
//! | [`is`] | uov-Is | 412,160 | 348,704 | 96 |
//! | [`is_pkc`] | uov-Is-pkc | 66,576 | 348,704 | 96 |
//! | [`is_pkc_skc`] | uov-Is-pkc-skc | 66,576 | 32 | 96 |
//!
//! Each module offers `keypair()`, `sign(msg, sk)`, `verify(sig, msg, pk)` and the size
//! constants. Signatures are detached and of fixed length.
//!
//! ```
//! use nc_uov::ip_pkc_skc;
//! let (pk, sk) = ip_pkc_skc::keypair().unwrap();
//! let sig = ip_pkc_skc::sign(b"message", &sk).unwrap();
//! assert!(ip_pkc_skc::verify(&sig, b"message", &pk));
//! ```
//!
//! The port is bit-compatible with the C library. It keeps the constant-time structure of the
//! C code (masked Gaussian elimination, branch-free and table-free field arithmetic); the only
//! secret-derived value that is made public is the one-bit flag "the vinegar system is
//! singular, retry". The Rust code has **not** been checked with Valgrind or dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod field;
pub mod uov;

pub use uov::{Sizes, Uov, Variant};

macro_rules! uov_set {
    ($(#[$doc:meta])* $module:ident, $field:ident, $n:expr, $m:expr, $variant:ident, $alg:expr) => {
        $(#[$doc])*
        pub mod $module {
            use crate::field::$field;
            use crate::uov::{Uov, Variant};
            use nc_common::NcError;

            const INSTANCE: Uov<$field> = Uov::new($n, $m);
            const VARIANT: Variant = Variant::$variant;

            /// Size of the public key in bytes.
            pub const PUBLICKEYBYTES: usize = INSTANCE.s.pk_bytes(VARIANT);
            /// Size of the secret key in bytes.
            pub const SECRETKEYBYTES: usize = INSTANCE.s.sk_bytes(VARIANT);
            /// Size of a signature in bytes.
            pub const BYTES: usize = INSTANCE.s.sig_bytes();
            /// Algorithm name as printed in the header of the upstream KAT files.
            pub const ALGNAME: &str = $alg;

            /// Generates a key pair `(public key, secret key)`.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                INSTANCE.keypair(VARIANT)
            }

            /// Signs `msg`; returns the detached signature of [`BYTES`] bytes.
            /// A secret key of the wrong length gives [`NcError::InvalidLength`].
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                INSTANCE.sign(VARIANT, msg, sk)
            }

            /// Verifies a detached signature; `false` for a signature or key of the wrong length.
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                INSTANCE.verify(VARIANT, sig, msg, pk)
            }
        }
    };
}

uov_set!(
    /// uov-Ip (n = 119, m = 45, GF(256)), expanded keys.
    ip, Gf256, 119, 45, Classic, "OV(256,119,45)-classic"
);
uov_set!(
    /// uov-Ip-pkc: compressed public key.
    ip_pkc, Gf256, 119, 45, Pkc, "OV(256,119,45)-pkc"
);
uov_set!(
    /// uov-Ip-pkc-skc: compressed public key, 32-byte secret key.
    ip_pkc_skc, Gf256, 119, 45, PkcSkc, "OV(256,119,45)-pkc-skc"
);
uov_set!(
    /// uov-Is (n = 160, m = 64, GF(16)), expanded keys.
    is, Gf16, 160, 64, Classic, "OV(16,160,64)-classic"
);
uov_set!(
    /// uov-Is-pkc: compressed public key.
    is_pkc, Gf16, 160, 64, Pkc, "OV(16,160,64)-pkc"
);
uov_set!(
    /// uov-Is-pkc-skc: compressed public key, 32-byte secret key.
    is_pkc_skc, Gf16, 160, 64, PkcSkc, "OV(16,160,64)-pkc-skc"
);
