//! `nc_frodokem`: FrodoKEM, the KEM built on the plain (unstructured) Learning With Errors
//! problem, in its standard (salted) form of ISO/IEC 18033-2:2006/Amd 2:2026 and
//! draft-longa-cfrg-frodokem. Native Rust port of `src/frodokem` of libnewciphers, which is the
//! official FrodoKEM implementation PQCrypto-LWEKE v1.1 (portable FAST_GENERIC code).
//!
//! | module | NIST level | A from | public key | secret key | ciphertext | shared secret |
//! |---|---|---|---|---|---|---|
//! | [`frodokem_640_aes`] | 1 | AES-128 | 9616 | 19888 | 9752 | 16 |
//! | [`frodokem_640_shake`] | 1 | SHAKE128 | 9616 | 19888 | 9752 | 16 |
//! | [`frodokem_976_aes`] | 3 | AES-128 | 15632 | 31296 | 15792 | 24 |
//! | [`frodokem_976_shake`] | 3 | SHAKE128 | 15632 | 31296 | 15792 | 24 |
//! | [`frodokem_1344_aes`] | 5 | AES-128 | 21520 | 43088 | 21696 | 32 |
//! | [`frodokem_1344_shake`] | 5 | SHAKE128 | 21520 | 43088 | 21696 | 32 |
//!
//! `keypair` and `encaps` draw their randomness from `nc_common::randombytes` (one request
//! each, as in C). `decaps` uses implicit rejection: an invalid ciphertext of the right length
//! yields the pseudorandom shared secret F(ct || s) and still succeeds. The ephemeral eFrodoKEM
//! variants are not part of libnewciphers.
//!
//! ```
//! use nc_frodokem::frodokem_640_shake;
//! let (pk, sk) = frodokem_640_shake::keypair().unwrap();
//! let (ct, ss_sender) = frodokem_640_shake::encaps(&pk).unwrap();
//! let ss_receiver = frodokem_640_shake::decaps(&ct, &sk).unwrap();
//! assert_eq!(ss_sender, ss_receiver);
//! ```
//!
//! # Constant time
//! The port keeps the constant-time structure of the C code: the error sampler compares with
//! the CDF table by the sign of a difference (no branch, no secret index), the matrix products
//! have data-independent loops, and the comparison of the re-encrypted ciphertext and the
//! choice between k' and s are branch-free (`nc_common::ct`). The matrix A is generated from
//! the public seed_A only. Secret temporaries are wiped with the best-effort
//! `nc_common::ct::memzero` / `wipe`. The Rust port has **not** been checked with Valgrind or
//! dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod kem;
mod params;

macro_rules! frodokem_module {
    ($name:ident, $params:ident, $doc:literal, $pk:literal, $sk:literal, $ct:literal, $ss:literal) => {
        #[doc = $doc]
        pub mod $name {
            use crate::params::$params as P;
            use nc_common::NcError;

            /// Size of the public key in bytes.
            pub const PUBLICKEYBYTES: usize = $pk;
            /// Size of the secret key in bytes (s || pk || S || H(pk)).
            pub const SECRETKEYBYTES: usize = $sk;
            /// Size of the ciphertext in bytes (c1 || c2 || salt).
            pub const CIPHERTEXTBYTES: usize = $ct;
            /// Size of the shared secret in bytes.
            pub const BYTES: usize = $ss;

            // the sizes of the C header against the sizes that follow from the parameters
            const _: () = assert!(P.public_key_bytes() == PUBLICKEYBYTES);
            const _: () = assert!(P.secret_key_bytes() == SECRETKEYBYTES);
            const _: () = assert!(P.ciphertext_bytes() == CIPHERTEXTBYTES);
            const _: () = assert!(P.ss == BYTES);

            /// Generates a key pair `(pk, sk)`. Fails only if the random number generator
            /// fails ([`NcError::Rng`]).
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                crate::kem::keypair(&P)
            }

            /// Encapsulates: returns `(ciphertext, shared secret)` for the public key `pk`.
            /// A public key of the wrong length gives [`NcError::InvalidLength`].
            pub fn encaps(pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
                crate::kem::encaps(&P, pk)
            }

            /// Decapsulates: returns the shared secret for the ciphertext `ct` and the secret
            /// key `sk`. An invalid ciphertext of the right length gives a pseudorandom shared
            /// secret (implicit rejection), not an error. A ciphertext or secret key of the
            /// wrong length gives [`NcError::InvalidLength`].
            pub fn decaps(ct: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                crate::kem::decaps(&P, ct, sk)
            }
        }
    };
}

frodokem_module!(
    frodokem_640_aes,
    FRODO640_AES,
    "FrodoKEM-640-AES (NIST security level 1, A from AES-128).",
    9616,
    19888,
    9752,
    16
);
frodokem_module!(
    frodokem_640_shake,
    FRODO640_SHAKE,
    "FrodoKEM-640-SHAKE (NIST security level 1, A from SHAKE128).",
    9616,
    19888,
    9752,
    16
);
frodokem_module!(
    frodokem_976_aes,
    FRODO976_AES,
    "FrodoKEM-976-AES (NIST security level 3, A from AES-128).",
    15632,
    31296,
    15792,
    24
);
frodokem_module!(
    frodokem_976_shake,
    FRODO976_SHAKE,
    "FrodoKEM-976-SHAKE (NIST security level 3, A from SHAKE128).",
    15632,
    31296,
    15792,
    24
);
frodokem_module!(
    frodokem_1344_aes,
    FRODO1344_AES,
    "FrodoKEM-1344-AES (NIST security level 5, A from AES-128).",
    21520,
    43088,
    21696,
    32
);
frodokem_module!(
    frodokem_1344_shake,
    FRODO1344_SHAKE,
    "FrodoKEM-1344-SHAKE (NIST security level 5, A from SHAKE128).",
    21520,
    43088,
    21696,
    32
);
