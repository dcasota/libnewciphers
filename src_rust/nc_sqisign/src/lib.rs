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

// The public items of a level module. Invoked once in each of `lvl1.rs`, `lvl3.rs` and `lvl5.rs`,
// after the declarations of `params`, `fp_level` and `imp`.
macro_rules! level_api {
    () => {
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
    };
}

// Each level is a file of its own (`lvl1.rs`, ...), not an inline `mod lvl1 { ... }` block, because
// of how `#[path]` is resolved. In a file that is not a `mod.rs`, a `#[path]` on a module outside
// any inline block is relative to the directory of that file, so `lvl1.rs` reaches
// `precomp/p324_3.rs`, `gf/fp_p324_3.rs` and `lvlx/mod.rs` with paths that only name directories
// that exist. Inside an inline block in this file the same attribute is resolved against
// `src/lvl1/`, a directory that does not exist; a path such as `../precomp/p324_3.rs` then opens
// only where the file system removes `lvl1/..` without looking at `lvl1` (Windows) and fails with
// "No such file or directory" on Linux and macOS.
#[cfg(feature = "lvl1")]
pub mod lvl1;
#[cfg(feature = "lvl3")]
pub mod lvl3;
#[cfg(feature = "lvl5")]
pub mod lvl5;
