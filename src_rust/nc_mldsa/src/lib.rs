//! `nc_mldsa`: ML-DSA (FIPS 204, Module-Lattice-Based Digital Signature Standard) in safe Rust.
//!
//! Native port of the ML-DSA part of libnewciphers (which wraps mldsa-native, portable C
//! backend). One module per parameter set: [`mldsa_44`], [`mldsa_65`], [`mldsa_87`].
//!
//! ```
//! use nc_mldsa::mldsa_65;
//! let (pk, sk) = mldsa_65::keypair().unwrap();
//! let sig = mldsa_65::sign(b"message", &sk).unwrap();
//! assert!(mldsa_65::verify(&sig, b"message", &pk));
//! ```
//!
//! * `keypair` / `sign` / `verify`: pure ML-DSA with an empty context string; signing is hedged
//!   (32 fresh bytes from `nc_common::randombytes`). Signatures are detached and always
//!   `BYTES` long.
//! * `sign_ctx` / `verify_ctx`: the same with a context string of 0..=255 bytes.
//! * `sign_ctx_deterministic`: the FIPS 204 deterministic variant (`rnd = 0^32`, no RNG).
//! * `hash_sign_digest` / `hash_sign_digest_deterministic` / `hash_verify_digest`: HashML-DSA
//!   (FIPS 204 Algorithms 4 and 5). The caller hashes the message with one of the 12 approved
//!   functions and passes the digest together with its [`Prehash`] identifier; a digest of the
//!   wrong length is rejected.
//! * `compute_mu` / `sign_extmu` / `sign_extmu_deterministic` / `verify_extmu`: external mu
//!   (the message representative `mu = H(H(pk) || M')` is computed outside the signer).
//! * `pk_from_sk`: validates an imported secret key and returns its public key.
//! * Every signing function first checks that the coefficients of s1 and s2 in the secret key
//!   are in `[-eta, eta]` and returns [`NcError::InvalidInput`] if one is not, before it draws
//!   random bytes: a signature made with such a key can leak secret information. This is the
//!   range check alone; `pk_from_sk` is the complete check of an imported key.
//! * `keypair_internal` / `sign_internal` / `verify_internal`: FIPS 204 Algorithms 6-8.
//!   `keypair_internal` derives the key pair from the 32-byte seed `xi` (the way to keep only
//!   the seed as private key); `sign_internal` / `verify_internal` take the already formatted
//!   `M'` and exist for known-answer testing. Do not use those two to sign application
//!   messages.
//!
//! Keys use the FIPS 204 encodings `pk = rho || t1` and
//! `sk = rho || K || tr || s1 || s2 || t0`.
//!
//! The code keeps the constant-time structure of the C library (the rejection decisions of the
//! signing loop and the verdict of the secret-key range check are the only secret-dependent
//! values the control flow depends on) but has **not** been checked
//! with Valgrind or dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod poly;
mod sign;

pub use nc_common::NcError;
pub use sign::Prehash;

/// Length of the seed `xi` of `keypair_internal`.
pub const SEEDBYTES: usize = 32;
/// Length of `rnd` of `sign_internal`.
pub const RNDBYTES: usize = 32;
/// Maximum length of a context string.
pub const CTX_MAXBYTES: usize = 255;
/// Length of the external message representative `mu`.
pub const MUBYTES: usize = 64;

macro_rules! mldsa_module {
    ($name:ident, $doc:literal, $k:expr, $l:expr, $eta:expr, $tau:expr, $g1:expr, $g2:expr,
     $omega:expr, $ctilde:expr) => {
        #[doc = $doc]
        pub mod $name {
            use crate::sign::{self, Params, Prehash};
            use nc_common::NcError;

            const P: Params = Params {
                k: $k,
                l: $l,
                eta: $eta,
                tau: $tau,
                gamma1_bits: $g1,
                gamma2_div: $g2,
                omega: $omega,
                ctilde: $ctilde,
            };

            /// Length of a public key.
            pub const PUBLICKEYBYTES: usize = P.pk_bytes();
            /// Length of a secret key.
            pub const SECRETKEYBYTES: usize = P.sk_bytes();
            /// Length of a signature.
            pub const BYTES: usize = P.sig_bytes();

            /// ML-DSA.KeyGen: returns `(pk, sk)`; draws 32 bytes from `nc_common::randombytes`.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                sign::keypair(&P)
            }

            /// ML-DSA.KeyGen_internal: the key pair determined by the 32-byte seed `xi`.
            /// `xi` must come from an approved RBG and is as secret as the secret key.
            pub fn keypair_internal(xi: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
                sign::keypair_internal(&P, xi)
            }

            /// ML-DSA.Sign with an empty context string (hedged).
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                sign::sign_ctx(&P, msg, &[], sk, true)
            }

            /// ML-DSA.Sign with a context string of at most 255 bytes (hedged). A longer
            /// context gives [`NcError::InvalidInput`].
            pub fn sign_ctx(msg: &[u8], ctx: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                sign::sign_ctx(&P, msg, ctx, sk, true)
            }

            /// Deterministic variant of [`sign_ctx`] (`rnd = 0^32`); does not use the RNG.
            pub fn sign_ctx_deterministic(
                msg: &[u8],
                ctx: &[u8],
                sk: &[u8],
            ) -> Result<Vec<u8>, NcError> {
                sign::sign_ctx(&P, msg, ctx, sk, false)
            }

            /// HashML-DSA.Sign (hedged) on the digest `ph = PH(M)` computed by the caller
            /// with the hash function `alg`. `ph` must be `alg.digest_len()` bytes.
            pub fn hash_sign_digest(
                ph: &[u8],
                ctx: &[u8],
                alg: Prehash,
                sk: &[u8],
            ) -> Result<Vec<u8>, NcError> {
                sign::hash_sign_digest(&P, ph, ctx, alg, sk, true)
            }

            /// Deterministic variant of [`hash_sign_digest`].
            pub fn hash_sign_digest_deterministic(
                ph: &[u8],
                ctx: &[u8],
                alg: Prehash,
                sk: &[u8],
            ) -> Result<Vec<u8>, NcError> {
                sign::hash_sign_digest(&P, ph, ctx, alg, sk, false)
            }

            /// HashML-DSA.Verify on the digest `ph`. `false` for any invalid input.
            pub fn hash_verify_digest(
                sig: &[u8],
                ph: &[u8],
                ctx: &[u8],
                alg: Prehash,
                pk: &[u8],
            ) -> bool {
                sign::hash_verify_digest(&P, sig, ph, ctx, alg, pk)
            }

            /// The message representative `mu` of pure ML-DSA for `msg` and `ctx` under the
            /// public key `pk` (input of [`sign_extmu`] / [`verify_extmu`]).
            pub fn compute_mu(msg: &[u8], ctx: &[u8], pk: &[u8]) -> Result<[u8; 64], NcError> {
                sign::compute_mu(&P, msg, ctx, pk)
            }

            /// Signs a caller-computed `mu` (external mu, hedged). The result is an ordinary
            /// ML-DSA signature.
            pub fn sign_extmu(mu: &[u8; 64], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                sign::sign_extmu(&P, mu, sk, true)
            }

            /// Deterministic variant of [`sign_extmu`].
            pub fn sign_extmu_deterministic(mu: &[u8; 64], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                sign::sign_extmu(&P, mu, sk, false)
            }

            /// Verifies a signature against a caller-computed `mu`.
            pub fn verify_extmu(sig: &[u8], mu: &[u8; 64], pk: &[u8]) -> bool {
                sign::verify_mu(&P, sig, mu, pk)
            }

            /// Validates a secret key (range of s1/s2, consistency of t0 and tr) and returns
            /// its public key; [`NcError::InvalidInput`] if the key is not consistent.
            pub fn pk_from_sk(sk: &[u8]) -> Result<Vec<u8>, NcError> {
                sign::pk_from_sk(&P, sk)
            }

            /// ML-DSA.Sign_internal on the formatted message `M'` with an explicit `rnd`
            /// (all-zero `rnd` is the deterministic variant). For testing only.
            pub fn sign_internal(
                mprime: &[u8],
                rnd: &[u8; 32],
                sk: &[u8],
            ) -> Result<Vec<u8>, NcError> {
                sign::sign_internal(&P, &[mprime], rnd, sk)
            }

            /// ML-DSA.Verify with an empty context string. `false` for any invalid input,
            /// including a signature or key of the wrong length.
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                sign::verify_ctx(&P, sig, msg, &[], pk)
            }

            /// ML-DSA.Verify with a context string (more than 255 bytes: `false`).
            pub fn verify_ctx(sig: &[u8], msg: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
                sign::verify_ctx(&P, sig, msg, ctx, pk)
            }

            /// ML-DSA.Verify_internal on the formatted message `M'`. For testing only.
            pub fn verify_internal(sig: &[u8], mprime: &[u8], pk: &[u8]) -> bool {
                sign::verify_internal(&P, sig, &[mprime], pk)
            }
        }
    };
}

mldsa_module!(
    mldsa_44,
    "ML-DSA-44 (NIST category 2).",
    4,
    4,
    2,
    39,
    17,
    88,
    80,
    32
);
mldsa_module!(
    mldsa_65,
    "ML-DSA-65 (NIST category 3).",
    6,
    5,
    4,
    49,
    19,
    32,
    55,
    48
);
mldsa_module!(
    mldsa_87,
    "ML-DSA-87 (NIST category 5).",
    8,
    7,
    2,
    60,
    19,
    32,
    75,
    64
);
