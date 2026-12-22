//! `nc_mqom`: native Rust port of MQOM ("MQ on my Mind") v3.0.0, the NIST round-3 version of
//! the MPC-in-the-head signature scheme based on the multivariate quadratic problem, as built
//! by libnewciphers (`../../src/mqom`).
//!
//! One module per parameter set, named like the C suffix (`nc_mqom_<ps>_*`). All 18 instances
//! of the specification are provided: `cat{1,3,5}_gf16_fast_{ct,ot}`,
//! `cat{1,3,5}_gf16_short_{ct,ot}` and `cat{1,3,5}_gf2_shorter_{ct,ot}` (for example
//! [`cat1_gf16_fast_ct`], [`cat3_gf2_shorter_ot`], [`cat5_gf16_short_ct`]).
//! Each offers `keypair()`, `sign(msg, sk)`, `verify(sig, msg, pk)` (detached, fixed-size
//! signatures) and the size constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`.
//!
//! The port is bit-compatible with the C library: the same random bytes give the same keys
//! and signatures (see `tests/kat.rs`).
//!
//! # Constant time
//! Secret data (the secret vector x, the master seed, GGM seeds, shares) only flows through
//! mask-based field arithmetic and the bitsliced AES of `nc_common` (category 1) or the
//! bitsliced Rijndael-256 of this crate (categories 3 and 5); branches and indices
//! depend only on public values (parameters, the salt, the public key and the Fiat-Shamir
//! digest `sig_id` with everything derived from it). The port has **not** been checked with
//! Valgrind or dudect.

#![forbid(unsafe_code)]

mod blc;
mod field;
mod mq;
mod params;
mod rijndael;
mod scheme;
mod sym;

macro_rules! paramset {
    ($(#[$doc:meta])* $name:ident, $params:ident) => {
        $(#[$doc])*
        pub mod $name {
            use crate::params::{Params, $params};
            use nc_common::NcError;

            const P: Params = $params;
            /// Public key size in bytes.
            pub const PUBLICKEYBYTES: usize = P.pk_bytes();
            /// Secret key size in bytes.
            pub const SECRETKEYBYTES: usize = P.sk_bytes();
            /// Signature size in bytes.
            pub const BYTES: usize = P.sig_bytes();

            /// Generates a key pair `(pk, sk)`. Fails only if the random number generator fails.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                crate::scheme::keypair(&P)
            }

            /// Signs `msg` with the secret key `sk`; returns the detached signature.
            /// Fails with [`NcError::InvalidLength`] if `sk` has the wrong size and with the
            /// error of the random number generator if that fails.
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                crate::scheme::sign(&P, msg, sk)
            }

            /// Returns `true` if `sig` is a valid signature of `msg` under `pk`
            /// (wrong lengths give `false`).
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                crate::scheme::verify(&P, sig, msg, pk)
            }
        }
    };
}

paramset!(
    /// MQOM3-L1-gf16-fast-ct: NIST category 1, GF(16), "fast", correlated trees.
    cat1_gf16_fast_ct,
    CAT1_GF16_FAST_CT
);
paramset!(
    /// MQOM3-L1-gf16-fast-ot: NIST category 1, GF(16), "fast", one tree.
    cat1_gf16_fast_ot,
    CAT1_GF16_FAST_OT
);
paramset!(
    /// MQOM3-L1-gf16-short-ct: NIST category 1, GF(16), "short", correlated trees.
    cat1_gf16_short_ct,
    CAT1_GF16_SHORT_CT
);
paramset!(
    /// MQOM3-L1-gf16-short-ot: NIST category 1, GF(16), "short", one tree.
    cat1_gf16_short_ot,
    CAT1_GF16_SHORT_OT
);
paramset!(
    /// MQOM3-L1-gf2-shorter-ct: NIST category 1, GF(2), "shorter", correlated trees.
    cat1_gf2_shorter_ct,
    CAT1_GF2_SHORTER_CT
);
paramset!(
    /// MQOM3-L1-gf2-shorter-ot: NIST category 1, GF(2), "shorter", one tree.
    cat1_gf2_shorter_ot,
    CAT1_GF2_SHORTER_OT
);
paramset!(
    /// MQOM3-L3-gf16-fast-ct: NIST category 3, GF(16), "fast", correlated trees.
    cat3_gf16_fast_ct,
    CAT3_GF16_FAST_CT
);
paramset!(
    /// MQOM3-L3-gf16-fast-ot: NIST category 3, GF(16), "fast", one tree.
    cat3_gf16_fast_ot,
    CAT3_GF16_FAST_OT
);
paramset!(
    /// MQOM3-L3-gf16-short-ct: NIST category 3, GF(16), "short", correlated trees.
    cat3_gf16_short_ct,
    CAT3_GF16_SHORT_CT
);
paramset!(
    /// MQOM3-L3-gf16-short-ot: NIST category 3, GF(16), "short", one tree.
    cat3_gf16_short_ot,
    CAT3_GF16_SHORT_OT
);
paramset!(
    /// MQOM3-L3-gf2-shorter-ct: NIST category 3, GF(2), "shorter", correlated trees.
    cat3_gf2_shorter_ct,
    CAT3_GF2_SHORTER_CT
);
paramset!(
    /// MQOM3-L3-gf2-shorter-ot: NIST category 3, GF(2), "shorter", one tree.
    cat3_gf2_shorter_ot,
    CAT3_GF2_SHORTER_OT
);
paramset!(
    /// MQOM3-L5-gf16-fast-ct: NIST category 5, GF(16), "fast", correlated trees.
    cat5_gf16_fast_ct,
    CAT5_GF16_FAST_CT
);
paramset!(
    /// MQOM3-L5-gf16-fast-ot: NIST category 5, GF(16), "fast", one tree.
    cat5_gf16_fast_ot,
    CAT5_GF16_FAST_OT
);
paramset!(
    /// MQOM3-L5-gf16-short-ct: NIST category 5, GF(16), "short", correlated trees.
    cat5_gf16_short_ct,
    CAT5_GF16_SHORT_CT
);
paramset!(
    /// MQOM3-L5-gf16-short-ot: NIST category 5, GF(16), "short", one tree.
    cat5_gf16_short_ot,
    CAT5_GF16_SHORT_OT
);
paramset!(
    /// MQOM3-L5-gf2-shorter-ct: NIST category 5, GF(2), "shorter", correlated trees.
    cat5_gf2_shorter_ct,
    CAT5_GF2_SHORTER_CT
);
paramset!(
    /// MQOM3-L5-gf2-shorter-ot: NIST category 5, GF(2), "shorter", one tree.
    cat5_gf2_shorter_ot,
    CAT5_GF2_SHORTER_OT
);
