//! `nc_common`: the shared foundation of the native Rust port of libnewciphers.
//!
//! Every scheme crate (`nc_mlkem`, `nc_mldsa`, ...) builds on this crate and on nothing else
//! outside the workspace. It provides:
//!
//! * [`randombytes`]: the operating-system RNG, replaceable for the whole process
//!   ([`set_global_randombytes`], for a hardware RNG or an approved DRBG) or for one thread
//!   ([`set_randombytes_hook`], [`set_randombytes_try_hook`], for known-answer tests), and the
//!   [`NistCtrDrbg`] that the NIST KAT files were generated with;
//! * [`keccak`]: SHA-3, SHAKE128/256 and Keccak-f\[1600\];
//! * [`sha2`]: SHA-224, SHA-256, SHA-384 and SHA-512;
//! * [`aes`]: constant-time (bitsliced) AES-128/192/256 with multi-block and CTR helpers;
//! * [`ct`]: constant-time comparison and selection, secure wiping, value barriers;
//! * [`NcError`], the error type of the whole port;
//! * [`hex`]: hexadecimal encoding and decoding for KAT files.
//!
//! The crate contains no `unsafe` code. Its only third-party dependency is `getrandom`
//! (the operating-system RNG).
//!
//! # Constant time
//! The code keeps secrets out of branches and memory indices, but it has **not** been checked
//! with Valgrind or dudect, and safe Rust offers only best-effort barriers
//! ([`std::hint::black_box`]) against optimizer-introduced leaks and for wiping memory.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod aes;
pub mod ct;
mod drbg;
mod error;
pub mod hex;
pub mod keccak;
mod rng;
pub mod sha2;

pub use drbg::NistCtrDrbg;
pub use error::NcError;
pub use rng::{
    randombytes, set_global_randombytes, set_randombytes_hook, set_randombytes_nist_drbg,
    set_randombytes_try_hook, GlobalRandombytes, RandombytesHook, RandombytesTryHook,
};
