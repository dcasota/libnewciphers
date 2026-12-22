//! Signature verification algorithms for certificate chains and TLS 1.3 CertificateVerify.
//!
//! * ML-DSA-44 / -65 / -87 (FIPS 204, pure ML-DSA with an empty context string): X.509 use
//!   per RFC 9881; in the TLS handshake under the `SignatureScheme` code points `mldsa44`
//!   (0x0904), `mldsa65` (0x0905), `mldsa87` (0x0906) of draft-ietf-tls-mldsa, which rustls
//!   0.23.49 knows as `SignatureScheme::ML_DSA_44` etc. **That draft is not an RFC: the TLS
//!   use of ML-DSA is PROVISIONAL.**
//! * SLH-DSA, all twelve parameter sets (FIPS 205, pure SLH-DSA with an empty context string):
//!   **for signatures on certificates only** (X.509 use per RFC 9909), for example a
//!   stateless-hash-based root or intermediate CA above an ML-DSA end-entity certificate.
//!   rustls 0.23.49 has no `SignatureScheme` for SLH-DSA, so an SLH-DSA key cannot sign the
//!   handshake (CertificateVerify) and an SLH-DSA end-entity certificate is not usable.
//!
//! There is no RSA, ECDSA or Ed25519 here: the Rust port of libnewciphers does not contain
//! them. See the crate documentation for how to take classical certificate verification from
//! another provider.

use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
};
use rustls::SignatureScheme;

struct Verifier {
    name: &'static str,
    /// The same identifier for the public key and the signature (no parameters): RFC 9881
    /// section 2, RFC 9909 section 3.
    id: AlgorithmIdentifier,
    /// `verify(sig, msg, pk)`: `false` for every invalid input, including wrong lengths.
    verify: fn(&[u8], &[u8], &[u8]) -> bool,
}

impl core::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "nc_rustls::verify::{}", self.name)
    }
}

impl SignatureVerificationAlgorithm for Verifier {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if (self.verify)(signature, message, public_key) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }
}

/// ML-DSA-44 (FIPS 204; `id-ml-dsa-44`, 2.16.840.1.101.3.4.3.17).
pub static ML_DSA_44: &dyn SignatureVerificationAlgorithm = &Verifier {
    name: "ML_DSA_44",
    id: alg_id::ML_DSA_44,
    verify: nc_mldsa::mldsa_44::verify,
};

/// ML-DSA-65 (FIPS 204; `id-ml-dsa-65`, 2.16.840.1.101.3.4.3.18).
pub static ML_DSA_65: &dyn SignatureVerificationAlgorithm = &Verifier {
    name: "ML_DSA_65",
    id: alg_id::ML_DSA_65,
    verify: nc_mldsa::mldsa_65::verify,
};

/// ML-DSA-87 (FIPS 204; `id-ml-dsa-87`, 2.16.840.1.101.3.4.3.19).
pub static ML_DSA_87: &dyn SignatureVerificationAlgorithm = &Verifier {
    name: "ML_DSA_87",
    id: alg_id::ML_DSA_87,
    verify: nc_mldsa::mldsa_87::verify,
};

macro_rules! slh_dsa {
    ($stat:ident, $module:ident, $arc:literal, $doc:literal) => {
        #[doc = $doc]
        ///
        /// For signatures on certificates only (see the [module documentation](self)).
        pub static $stat: &dyn SignatureVerificationAlgorithm = &Verifier {
            name: stringify!($stat),
            // OBJECT IDENTIFIER 2.16.840.1.101.3.4.3.<arc>, no parameters (RFC 9909 section 3)
            id: AlgorithmIdentifier::from_slice(&[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, $arc,
            ]),
            verify: nc_slhdsa::$module::verify,
        };
    };
}

slh_dsa!(
    SLH_DSA_SHA2_128S,
    sha2_128s,
    20,
    "SLH-DSA-SHA2-128s (FIPS 205; 2.16.840.1.101.3.4.3.20)."
);
slh_dsa!(
    SLH_DSA_SHA2_128F,
    sha2_128f,
    21,
    "SLH-DSA-SHA2-128f (FIPS 205; 2.16.840.1.101.3.4.3.21)."
);
slh_dsa!(
    SLH_DSA_SHA2_192S,
    sha2_192s,
    22,
    "SLH-DSA-SHA2-192s (FIPS 205; 2.16.840.1.101.3.4.3.22)."
);
slh_dsa!(
    SLH_DSA_SHA2_192F,
    sha2_192f,
    23,
    "SLH-DSA-SHA2-192f (FIPS 205; 2.16.840.1.101.3.4.3.23)."
);
slh_dsa!(
    SLH_DSA_SHA2_256S,
    sha2_256s,
    24,
    "SLH-DSA-SHA2-256s (FIPS 205; 2.16.840.1.101.3.4.3.24)."
);
slh_dsa!(
    SLH_DSA_SHA2_256F,
    sha2_256f,
    25,
    "SLH-DSA-SHA2-256f (FIPS 205; 2.16.840.1.101.3.4.3.25)."
);
slh_dsa!(
    SLH_DSA_SHAKE_128S,
    shake_128s,
    26,
    "SLH-DSA-SHAKE-128s (FIPS 205; 2.16.840.1.101.3.4.3.26)."
);
slh_dsa!(
    SLH_DSA_SHAKE_128F,
    shake_128f,
    27,
    "SLH-DSA-SHAKE-128f (FIPS 205; 2.16.840.1.101.3.4.3.27)."
);
slh_dsa!(
    SLH_DSA_SHAKE_192S,
    shake_192s,
    28,
    "SLH-DSA-SHAKE-192s (FIPS 205; 2.16.840.1.101.3.4.3.28)."
);
slh_dsa!(
    SLH_DSA_SHAKE_192F,
    shake_192f,
    29,
    "SLH-DSA-SHAKE-192f (FIPS 205; 2.16.840.1.101.3.4.3.29)."
);
slh_dsa!(
    SLH_DSA_SHAKE_256S,
    shake_256s,
    30,
    "SLH-DSA-SHAKE-256s (FIPS 205; 2.16.840.1.101.3.4.3.30)."
);
slh_dsa!(
    SLH_DSA_SHAKE_256F,
    shake_256f,
    31,
    "SLH-DSA-SHAKE-256f (FIPS 205; 2.16.840.1.101.3.4.3.31)."
);

/// The ML-DSA algorithms (certificates and handshake signatures).
pub static ML_DSA_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[ML_DSA_44, ML_DSA_65, ML_DSA_87];

/// The SLH-DSA algorithms (certificate signatures only).
pub static SLH_DSA_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    SLH_DSA_SHA2_128S,
    SLH_DSA_SHA2_128F,
    SLH_DSA_SHA2_192S,
    SLH_DSA_SHA2_192F,
    SLH_DSA_SHA2_256S,
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_192S,
    SLH_DSA_SHAKE_192F,
    SLH_DSA_SHAKE_256S,
    SLH_DSA_SHAKE_256F,
];

/// What [`crate::provider`] verifies: ML-DSA and SLH-DSA signatures on certificates, ML-DSA
/// signatures in the handshake. **Post-quantum certificates only.**
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        ML_DSA_44,
        ML_DSA_65,
        ML_DSA_87,
        SLH_DSA_SHA2_128S,
        SLH_DSA_SHA2_128F,
        SLH_DSA_SHA2_192S,
        SLH_DSA_SHA2_192F,
        SLH_DSA_SHA2_256S,
        SLH_DSA_SHA2_256F,
        SLH_DSA_SHAKE_128S,
        SLH_DSA_SHAKE_128F,
        SLH_DSA_SHAKE_192S,
        SLH_DSA_SHAKE_192F,
        SLH_DSA_SHAKE_256S,
        SLH_DSA_SHAKE_256F,
    ],
    mapping: &[
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
    ],
};

/// The entries to append to another provider's `WebPkiSupportedAlgorithms::mapping` so that it
/// also accepts ML-DSA handshake signatures (see the crate documentation).
pub static ML_DSA_MAPPING: &[(SignatureScheme, &[&dyn SignatureVerificationAlgorithm])] = &[
    (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
    (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
    (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
];

/// Returns `base` extended by the ML-DSA and SLH-DSA algorithms of this crate: the way to let
/// another provider's classical algorithms (RSA, ECDSA, Ed25519) and the post-quantum ones of
/// this crate verify side by side (see the crate documentation).
///
/// Algorithms of `base` come first; an ML-DSA scheme that `base` already maps keeps the
/// implementation of `base`. `WebPkiSupportedAlgorithms` holds `&'static` slices, so the two
/// combined tables (a few hundred bytes) are allocated once per call and never freed: call
/// this once at start-up, not per connection.
pub fn extend(base: WebPkiSupportedAlgorithms) -> WebPkiSupportedAlgorithms {
    let mut all: Vec<&'static dyn SignatureVerificationAlgorithm> = base.all.to_vec();
    all.extend_from_slice(SUPPORTED_SIG_ALGS.all);
    let mut mapping = base.mapping.to_vec();
    for entry in ML_DSA_MAPPING {
        if !mapping.iter().any(|(scheme, _)| *scheme == entry.0) {
            mapping.push(*entry);
        }
    }
    WebPkiSupportedAlgorithms {
        all: Vec::leak(all),
        mapping: Vec::leak(mapping),
    }
}
