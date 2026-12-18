//! `nc_qruov`: native Rust port of the QR-UOV (quotient-ring UOV) signature scheme of
//! libnewciphers (NIST additional signatures, round 3; C sources in `src/qruov`).
//!
//! One module per parameter set. The C suffixes start with a digit (`1q127l3_aes`), which is
//! not a valid Rust identifier, so the modules carry the prefix `qruov_`:
//!
//! | module | (q, L, v, m) | public key | signature |
//! |---|---|---:|---:|
//! | [`qruov_1q127l3_aes`], [`qruov_1q127l3_shake`] | 127, 3, 156, 54 | 24,256 | 200 |
//! | [`qruov_1q127l10_aes`], [`qruov_1q127l10_shake`] | 127, 10, 540, 60 | 11,041 | 541 |
//! | [`qruov_1q31l3_aes`], [`qruov_1q31l3_shake`] | 31, 3, 165, 60 | 23,641 | 157 |
//! | [`qruov_1q31l10_aes`], [`qruov_1q31l10_shake`] | 31, 10, 600, 70 | 12,266 | 435 |
//! | [`qruov_1q7l10_aes`], [`qruov_1q7l10_shake`] | 7, 10, 740, 100 | 20,641 | 331 |
//!
//! `_aes` expands the public seed with AES-128-CTR, `_shake` with SHAKE128. The secret key is
//! a 32-byte seed. Each module offers `keypair()`, `sign(msg, sk)`, `verify(sig, msg, pk)`,
//! `sign_leak_free`, `sign_spec_compat` and the size constants.
//!
//! # Two signing procedures
//! * **Leak-free (default, `sign` and `sign_leak_free`)**: the default of the C library. A
//!   rank-deficient oil system is never used: only the bit "rank == m" is made public and the
//!   vinegar is resampled. Signatures are ordinary QR-UOV signatures and verify with the
//!   unchanged verifier, but for inputs whose first vinegar gives a rank-deficient system they
//!   differ from the official KAT signatures.
//! * **Spec-exact (`sign_spec_compat`)**: the exact round-3 procedure (`NC_QRUOV_SPEC_COMPAT`
//!   in the C library). It reproduces the official KATs byte for byte, but the rank of the
//!   oil system leaks through timing. With the cargo feature `spec-compat`, `sign` uses this
//!   procedure.
//!
//! Key generation and verification are the same in both modes.
//!
//! ```
//! use nc_qruov::qruov_1q127l3_aes as qruov;
//! let (pk, sk) = qruov::keypair().unwrap();
//! let sig = qruov::sign(b"message", &sk).unwrap();
//! assert!(qruov::verify(&sig, b"message", &pk));
//! ```
//!
//! The Rust code has **not** been checked with Valgrind or dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod gf;
mod linsys;
pub mod params;
mod qruov;

pub use params::Params;

/// Generic entry points taking the parameter set as a type argument.
pub mod generic {
    pub use crate::qruov::{keypair, sign_leak_free, sign_spec_compat, verify};
}

macro_rules! qruov_set {
    ($(#[$doc:meta])* $module:ident, $params:ident) => {
        $(#[$doc])*
        pub mod $module {
            use crate::params::{Params, $params as P};
            use nc_common::NcError;

            /// Size of the public key in bytes.
            pub const PUBLICKEYBYTES: usize = <P as Params>::PK_LEN;
            /// Size of the secret key in bytes.
            pub const SECRETKEYBYTES: usize = <P as Params>::SK_LEN;
            /// Size of a signature in bytes.
            pub const BYTES: usize = <P as Params>::SIG_LEN;
            /// Algorithm name as printed in the header of the upstream KAT files.
            pub const ALGNAME: &str = <P as Params>::ALGNAME;

            /// Generates a key pair `(public key, secret key)`.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                crate::qruov::keypair::<P>()
            }

            /// Signs `msg`; returns the detached signature of [`BYTES`] bytes.
            ///
            /// This is the leak-free procedure unless the crate is built with the cargo feature
            /// `spec-compat`. A secret key of the wrong length gives [`NcError::InvalidLength`].
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                #[cfg(feature = "spec-compat")]
                {
                    crate::qruov::sign_spec_compat::<P>(msg, sk)
                }
                #[cfg(not(feature = "spec-compat"))]
                {
                    crate::qruov::sign_leak_free::<P>(msg, sk)
                }
            }

            /// Signs `msg` with the leak-free procedure (default of the C library).
            pub fn sign_leak_free(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                crate::qruov::sign_leak_free::<P>(msg, sk)
            }

            /// Signs `msg` with the exact round-3 procedure (reproduces the official KATs; the
            /// rank of the oil system leaks through timing).
            pub fn sign_spec_compat(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                crate::qruov::sign_spec_compat::<P>(msg, sk)
            }

            /// Verifies a detached signature; `false` for a signature or key of the wrong length.
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                crate::qruov::verify::<P>(sig, msg, pk)
            }
        }
    };
}

qruov_set!(
    /// qruov1q127L3v156m54, AES-128-CTR public-seed expansion (C suffix `1q127l3_aes`).
    qruov_1q127l3_aes, Q127L3Aes
);
qruov_set!(
    /// qruov1q127L3v156m54, SHAKE128 public-seed expansion (C suffix `1q127l3_shake`).
    qruov_1q127l3_shake, Q127L3Shake
);
qruov_set!(
    /// qruov1q127L10v540m60, AES-128-CTR public-seed expansion (C suffix `1q127l10_aes`).
    qruov_1q127l10_aes, Q127L10Aes
);
qruov_set!(
    /// qruov1q127L10v540m60, SHAKE128 public-seed expansion (C suffix `1q127l10_shake`).
    qruov_1q127l10_shake, Q127L10Shake
);
qruov_set!(
    /// qruov1q31L3v165m60, AES-128-CTR public-seed expansion (C suffix `1q31l3_aes`).
    qruov_1q31l3_aes, Q31L3Aes
);
qruov_set!(
    /// qruov1q31L3v165m60, SHAKE128 public-seed expansion (C suffix `1q31l3_shake`).
    qruov_1q31l3_shake, Q31L3Shake
);
qruov_set!(
    /// qruov1q31L10v600m70, AES-128-CTR public-seed expansion (C suffix `1q31l10_aes`).
    qruov_1q31l10_aes, Q31L10Aes
);
qruov_set!(
    /// qruov1q31L10v600m70, SHAKE128 public-seed expansion (C suffix `1q31l10_shake`).
    qruov_1q31l10_shake, Q31L10Shake
);
qruov_set!(
    /// qruov1q7L10v740m100, AES-128-CTR public-seed expansion (C suffix `1q7l10_aes`).
    qruov_1q7l10_aes, Q7L10Aes
);
qruov_set!(
    /// qruov1q7L10v740m100, SHAKE128 public-seed expansion (C suffix `1q7l10_shake`).
    qruov_1q7l10_shake, Q7L10Shake
);
