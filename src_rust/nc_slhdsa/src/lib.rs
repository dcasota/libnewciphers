//! `nc_slhdsa`: SLH-DSA (FIPS 205, Stateless Hash-Based Digital Signature Standard) in safe
//! Rust.
//!
//! Native port of the SLH-DSA part of libnewciphers (which wraps slhdsa-c). All 12 parameter
//! sets, one module each: `sha2_128s`, `sha2_128f`, `sha2_192s`, `sha2_192f`, `sha2_256s`,
//! `sha2_256f`, `shake_128s`, `shake_128f`, `shake_192s`, `shake_192f`, `shake_256s`,
//! `shake_256f`.
//!
//! ```
//! use nc_slhdsa::shake_128f;
//! let (pk, sk) = shake_128f::keypair().unwrap();
//! let sig = shake_128f::sign(b"message", &sk).unwrap();
//! assert!(shake_128f::verify(&sig, b"message", &pk));
//! ```
//!
//! Per parameter set:
//! * `keypair`, `sign` / `verify`: pure SLH-DSA with the empty context string; `sign` is hedged
//!   (`opt_rand` = `N` fresh bytes from `nc_common::randombytes`).
//! * `sign_ctx` / `sign_ctx_deterministic` / `verify_ctx`: pure SLH-DSA with a context string
//!   of at most 255 bytes; the deterministic variant uses `opt_rand = PK.seed`.
//! * `hash_sign` / `hash_sign_deterministic` / `hash_verify`: HashSLH-DSA with one of the 12
//!   pre-hash functions of [`Prehash`]; a pre-hash weaker than the parameter set (fewer than
//!   `8n` bits of collision strength, FIPS 205 section 10.2) is refused, see [`Prehash`].
//! * `keypair_internal`, `sign_internal`, `verify_internal`: FIPS 205 Algorithms 18-20 for
//!   known-answer testing; applications must use the pure or pre-hash interface.
//!
//! Signatures are detached and always `BYTES` long. Keys: `pk = PK.seed || PK.root` (`2N`
//! bytes), `sk = SK.seed || SK.prf || PK.seed || PK.root` (`4N` bytes).
//!
//! SLH-DSA needs no declassification of secret values (see the notes in the source). The Rust
//! port has **not** been checked with Valgrind or dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod hash;
mod sha512t;
mod slh;

pub use hash::Prehash;
pub use nc_common::NcError;

/// Maximum length of a context string.
pub const MAX_CONTEXTBYTES: usize = 255;

macro_rules! slhdsa_module {
    ($name:ident, $doc:literal, $sha2:expr, $n:expr, $h:expr, $d:expr, $hp:expr, $a:expr,
     $k:expr, $m:expr) => {
        #[doc = $doc]
        pub mod $name {
            use crate::hash::{Params, Prehash};
            use crate::slh::{self, Mode};
            use nc_common::NcError;

            const P: Params = Params {
                n: $n,
                h: $h,
                d: $d,
                hp: $hp,
                a: $a,
                k: $k,
                m: $m,
                sha2: $sha2,
            };

            /// Security parameter `n` in bytes (length of the seeds and of `addrnd`).
            pub const N: usize = P.n;
            /// Length of a public key (`2N`).
            pub const PUBLICKEYBYTES: usize = P.pk_bytes();
            /// Length of a secret key (`4N`).
            pub const SECRETKEYBYTES: usize = P.sk_bytes();
            /// Length of a signature.
            pub const BYTES: usize = P.sig_bytes();

            /// slh_keygen: returns `(pk, sk)`. Draws `SK.seed || SK.prf || PK.seed` (`3N`
            /// bytes) from `nc_common::randombytes` in one call.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                slh::keygen(&P)
            }

            /// slh_keygen_internal: the key pair determined by three `N`-byte seeds (which
            /// must come from a cryptographic RNG if the key is to be used).
            pub fn keypair_internal(
                sk_seed: &[u8],
                sk_prf: &[u8],
                pk_seed: &[u8],
            ) -> Result<(Vec<u8>, Vec<u8>), NcError> {
                slh::keygen_internal(&P, sk_seed, sk_prf, pk_seed)
            }

            /// Pure SLH-DSA signature with the empty context string (hedged).
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                slh::sign(&P, Mode::Pure, true, msg, &[], sk)
            }

            /// Pure SLH-DSA signature with a context string of at most 255 bytes (hedged).
            pub fn sign_ctx(msg: &[u8], ctx: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                slh::sign(&P, Mode::Pure, true, msg, ctx, sk)
            }

            /// Deterministic variant of [`sign_ctx`] (`opt_rand = PK.seed`).
            pub fn sign_ctx_deterministic(
                msg: &[u8],
                ctx: &[u8],
                sk: &[u8],
            ) -> Result<Vec<u8>, NcError> {
                slh::sign(&P, Mode::Pure, false, msg, ctx, sk)
            }

            /// HashSLH-DSA signature (hedged): the message is hashed with `ph` first.
            /// `Err(NcError::InvalidInput)` if `ph` is weaker than this parameter set (see
            /// [`Prehash`]); no randomness is drawn then.
            pub fn hash_sign(
                msg: &[u8],
                ctx: &[u8],
                ph: Prehash,
                sk: &[u8],
            ) -> Result<Vec<u8>, NcError> {
                slh::sign(&P, Mode::Prehash(ph), true, msg, ctx, sk)
            }

            /// Deterministic variant of [`hash_sign`].
            pub fn hash_sign_deterministic(
                msg: &[u8],
                ctx: &[u8],
                ph: Prehash,
                sk: &[u8],
            ) -> Result<Vec<u8>, NcError> {
                slh::sign(&P, Mode::Prehash(ph), false, msg, ctx, sk)
            }

            /// slh_sign_internal on the formatted message. `addrnd` is `N` bytes of
            /// randomness, or `None` for the deterministic variant. For testing only.
            pub fn sign_internal(
                msg: &[u8],
                sk: &[u8],
                addrnd: Option<&[u8]>,
            ) -> Result<Vec<u8>, NcError> {
                slh::sign_internal(&P, &[msg], sk, addrnd)
            }

            /// Verifies a pure SLH-DSA signature with the empty context string. `false` for
            /// any invalid input, including a signature or key of the wrong length.
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                slh::verify(&P, Mode::Pure, sig, msg, &[], pk)
            }

            /// Verifies a pure SLH-DSA signature with a context string.
            pub fn verify_ctx(sig: &[u8], msg: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
                slh::verify(&P, Mode::Pure, sig, msg, ctx, pk)
            }

            /// Verifies a HashSLH-DSA signature. `false` if `ph` is weaker than this parameter
            /// set (see [`Prehash`]), whatever the signature.
            pub fn hash_verify(sig: &[u8], msg: &[u8], ctx: &[u8], ph: Prehash, pk: &[u8]) -> bool {
                slh::verify(&P, Mode::Prehash(ph), sig, msg, ctx, pk)
            }

            /// slh_verify_internal on the formatted message. For testing only.
            pub fn verify_internal(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                slh::verify_internal(&P, sig, &[msg], pk)
            }
        }
    };
}

//                                                             sha2   n   h   d  h'  a   k   m
slhdsa_module!(
    sha2_128s,
    "SLH-DSA-SHA2-128s (category 1).",
    true,
    16,
    63,
    7,
    9,
    12,
    14,
    30
);
slhdsa_module!(
    sha2_128f,
    "SLH-DSA-SHA2-128f (category 1).",
    true,
    16,
    66,
    22,
    3,
    6,
    33,
    34
);
slhdsa_module!(
    sha2_192s,
    "SLH-DSA-SHA2-192s (category 3).",
    true,
    24,
    63,
    7,
    9,
    14,
    17,
    39
);
slhdsa_module!(
    sha2_192f,
    "SLH-DSA-SHA2-192f (category 3).",
    true,
    24,
    66,
    22,
    3,
    8,
    33,
    42
);
slhdsa_module!(
    sha2_256s,
    "SLH-DSA-SHA2-256s (category 5).",
    true,
    32,
    64,
    8,
    8,
    14,
    22,
    47
);
slhdsa_module!(
    sha2_256f,
    "SLH-DSA-SHA2-256f (category 5).",
    true,
    32,
    68,
    17,
    4,
    9,
    35,
    49
);
slhdsa_module!(
    shake_128s,
    "SLH-DSA-SHAKE-128s (category 1).",
    false,
    16,
    63,
    7,
    9,
    12,
    14,
    30
);
slhdsa_module!(
    shake_128f,
    "SLH-DSA-SHAKE-128f (category 1).",
    false,
    16,
    66,
    22,
    3,
    6,
    33,
    34
);
slhdsa_module!(
    shake_192s,
    "SLH-DSA-SHAKE-192s (category 3).",
    false,
    24,
    63,
    7,
    9,
    14,
    17,
    39
);
slhdsa_module!(
    shake_192f,
    "SLH-DSA-SHAKE-192f (category 3).",
    false,
    24,
    66,
    22,
    3,
    8,
    33,
    42
);
slhdsa_module!(
    shake_256s,
    "SLH-DSA-SHAKE-256s (category 5).",
    false,
    32,
    64,
    8,
    8,
    14,
    22,
    47
);
slhdsa_module!(
    shake_256f,
    "SLH-DSA-SHAKE-256f (category 5).",
    false,
    32,
    68,
    17,
    4,
    9,
    35,
    49
);
