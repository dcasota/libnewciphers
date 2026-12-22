//! `nc_hqc`: HQC (Hamming Quasi-Cyclic), the code-based KEM selected by NIST in March 2025
//! (draft FIPS 207). Native Rust port of `src/hqc` of libnewciphers, which is the official HQC
//! reference implementation v5.1.1 (2025+ specification: 32-byte decapsulation key seed).
//!
//! | module | NIST level | public key | secret key | ciphertext | shared secret |
//! |---|---|---|---|---|---|
//! | [`hqc_1`] | 1 | 2241 | 32 | 4433 | 32 |
//! | [`hqc_3`] | 3 | 4514 | 32 | 8978 | 32 |
//! | [`hqc_5`] | 5 | 7237 | 32 | 14421 | 32 |
//!
//! `keypair` and `encaps` draw their randomness from `nc_common::randombytes`. `decaps` uses
//! implicit rejection: an invalid ciphertext of the right length yields a pseudorandom shared
//! secret and still succeeds.
//!
//! ```
//! use nc_hqc::hqc_1;
//! let (pk, sk) = hqc_1::keypair().unwrap();
//! let (ct, ss_sender) = hqc_1::encaps(&pk).unwrap();
//! let ss_receiver = hqc_1::decaps(&ct, &sk).unwrap();
//! assert_eq!(ss_sender, ss_receiver);
//! ```
//!
//! # Constant time
//! The port keeps the constant-time structure of the C code: masked carry-less multiplication
//! in GF(2^8) and GF(2)\[X\], Barrett reduction instead of division, the constant-time
//! fixed-weight samplers and the masked `vect_write_support_to_vector`, a fixed-iteration
//! Reed-Solomon / Reed-Muller decoder, and a branch-free selection between the real and the
//! rejection key. The only declassified value is the loop-exit flag of the rejection sampler
//! for the secret vectors (the total number of draws; see `vector.rs`). The Rust port has
//! **not** been checked with Valgrind or dudect.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod gf;
mod gf2x;
mod kem;
mod params;
mod reed_muller;
mod reed_solomon;
mod symmetric;
mod vector;

macro_rules! hqc_module {
    ($name:ident, $params:ident, $doc:literal, $pk:literal, $ct:literal) => {
        #[doc = $doc]
        pub mod $name {
            use crate::params::$params as P;
            use nc_common::NcError;

            /// Size of the public (encapsulation) key in bytes.
            pub const PUBLICKEYBYTES: usize = $pk;
            /// Size of the secret (decapsulation) key in bytes: the 32-byte master seed.
            pub const SECRETKEYBYTES: usize = 32;
            /// Size of the ciphertext in bytes.
            pub const CIPHERTEXTBYTES: usize = $ct;
            /// Size of the shared secret in bytes.
            pub const BYTES: usize = 32;

            // the sizes of the C header against the sizes that follow from the parameters
            const _: () = assert!(P.public_key_bytes() == PUBLICKEYBYTES);
            const _: () = assert!(P.ciphertext_bytes() == CIPHERTEXTBYTES);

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

hqc_module!(hqc_1, HQC1, "HQC-1 (NIST security level 1).", 2241, 4433);
hqc_module!(hqc_3, HQC3, "HQC-3 (NIST security level 3).", 4514, 8978);
hqc_module!(hqc_5, HQC5, "HQC-5 (NIST security level 5).", 7237, 14421);

/// Access to internals for the crate's own tests. Not part of the supported API.
#[doc(hidden)]
pub mod testing {
    use crate::params::{Params, HQC1, HQC3, HQC5};

    fn params(level: u8) -> &'static Params {
        match level {
            1 => &HQC1,
            3 => &HQC3,
            5 => &HQC5,
            _ => panic!("unknown HQC level"),
        }
    }

    /// `(n1, k, t)` of the Reed-Solomon code and the Reed-Muller multiplicity.
    pub fn code_params(level: u8) -> (usize, usize, usize, usize) {
        let p = params(level);
        (p.n1, p.k, p.t, p.multiplicity())
    }

    /// The computed table `gf_exp` (compare with `gf.h`).
    pub fn gf_exp(level: u8) -> Vec<u16> {
        crate::reed_solomon::tables(params(level)).gf_exp.to_vec()
    }

    /// The computed generator polynomial (compare with `RS_POLY_COEFS`).
    pub fn rs_generator(level: u8) -> Vec<u16> {
        crate::reed_solomon::tables(params(level)).generator.clone()
    }

    /// The computed table `alpha_ij_pow`, row by row.
    pub fn alpha_ij_pow(level: u8) -> Vec<u16> {
        crate::reed_solomon::tables(params(level))
            .alpha_ij_pow
            .concat()
    }

    /// The computed table `eval_alpha_pow`, row by row.
    pub fn eval_alpha_pow(level: u8) -> Vec<u8> {
        crate::reed_solomon::tables(params(level))
            .eval_alpha_pow
            .concat()
    }

    /// GF(2^8) multiplication and inversion.
    pub fn gf_mul(a: u8, b: u8) -> u8 {
        crate::gf::gf_mul(a as u16, b as u16) as u8
    }

    /// GF(2^8) inversion (0 maps to 0).
    pub fn gf_inverse(a: u8) -> u8 {
        crate::gf::gf_inverse(a as u16) as u8
    }

    /// Reed-Solomon encoding: k message bytes -> n1 codeword bytes.
    pub fn rs_encode(level: u8, msg: &[u8]) -> Vec<u8> {
        let p = params(level);
        let mut cdw = vec![0u8; p.n1];
        crate::reed_solomon::reed_solomon_encode(p, &mut cdw, msg);
        cdw
    }

    /// Reed-Solomon decoding: n1 codeword bytes -> k message bytes.
    pub fn rs_decode(level: u8, cdw: &[u8]) -> Vec<u8> {
        let p = params(level);
        let mut msg = vec![0u8; p.k];
        crate::reed_solomon::reed_solomon_decode(p, &mut msg, cdw);
        msg
    }

    /// Concatenated code: k message bytes -> codeword of n1 * n2 bits (64-bit words).
    pub fn code_encode(level: u8, msg: &[u8]) -> Vec<u64> {
        let p = params(level);
        let mut em = vec![0u64; p.vec_n1n2_64()];
        crate::kem::code_encode(p, &mut em, msg);
        em
    }

    /// Concatenated code: (noisy) codeword -> k message bytes.
    pub fn code_decode(level: u8, em: &[u64]) -> Vec<u8> {
        let p = params(level);
        let mut m = vec![0u8; p.k];
        crate::kem::code_decode(p, &mut m, em);
        m
    }

    /// Multiplication in GF(2)[X] / (X^n - 1) on vectors of ceil(n / 64) words.
    pub fn vect_mul(level: u8, a: &[u64], b: &[u64]) -> Vec<u64> {
        let p = params(level);
        let mut o = vec![0u64; p.vec_n_64()];
        crate::gf2x::vect_mul(p, &mut o, a, b);
        o
    }

    /// The parameter n.
    pub fn n(level: u8) -> usize {
        params(level).n
    }
}
