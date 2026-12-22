//! Private keys for the handshake signature (CertificateVerify): ML-DSA-44 / -65 / -87.
//!
//! Keys are loaded from PKCS#8 (`PrivateKeyDer::Pkcs8`) in any of the three private-key forms
//! of RFC 9881 (seed, expanded key, both) through `nc_keys::pkcs8_decode` and
//! `nc_keys::check::mldsa_import`: the seed is expanded, an expanded key is validated
//! (`pk_from_sk`), seed and expanded key are compared when both are present, and an embedded
//! public key must match.
//!
//! Signatures are hedged pure ML-DSA with an empty context string (FIPS 204 Algorithm 2), as
//! draft-ietf-tls-mldsa specifies for CertificateVerify.

use std::fmt;
use std::sync::Arc;

use rustls::pki_types::{alg_id, AlgorithmIdentifier, PrivateKeyDer, SubjectPublicKeyInfoDer};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Kind {
    fn scheme(self) -> SignatureScheme {
        match self {
            Kind::MlDsa44 => SignatureScheme::ML_DSA_44,
            Kind::MlDsa65 => SignatureScheme::ML_DSA_65,
            Kind::MlDsa87 => SignatureScheme::ML_DSA_87,
        }
    }

    fn alg_id(self) -> AlgorithmIdentifier {
        match self {
            Kind::MlDsa44 => alg_id::ML_DSA_44,
            Kind::MlDsa65 => alg_id::ML_DSA_65,
            Kind::MlDsa87 => alg_id::ML_DSA_87,
        }
    }

    fn sign(self, msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, nc_common::NcError> {
        match self {
            Kind::MlDsa44 => nc_mldsa::mldsa_44::sign(msg, sk),
            Kind::MlDsa65 => nc_mldsa::mldsa_65::sign(msg, sk),
            Kind::MlDsa87 => nc_mldsa::mldsa_87::sign(msg, sk),
        }
    }
}

struct Inner {
    kind: Kind,
    /// Raw public key (the content of the subjectPublicKey BIT STRING).
    pk: Vec<u8>,
    /// Expanded secret key in the FIPS 204 encoding; wiped on drop by `nc_keys::Secret`.
    sk: nc_keys::Secret,
}

/// An ML-DSA private key usable as a rustls [`SigningKey`].
///
/// Create it with [`MlDsaSigningKey::from_pkcs8_der`] or through
/// [`KeyProvider`](rustls::crypto::KeyProvider) (`provider().key_provider.load_private_key(..)`,
/// which is what `ServerConfig::builder_with_provider(..).with_single_cert(..)` calls).
#[derive(Clone)]
pub struct MlDsaSigningKey(Arc<Inner>);

impl MlDsaSigningKey {
    /// Loads an ML-DSA private key from DER-encoded PKCS#8 / OneAsymmetricKey (RFC 9881
    /// section 6; seed, expanded key or both), with the consistency checks named in the
    /// [module documentation](self).
    ///
    /// Errors: `Error::General` with a text that says whether the encoding is malformed, the
    /// algorithm is not ML-DSA, or the key is inconsistent. The text never contains key
    /// material.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        let key = nc_keys::pkcs8_decode(der).map_err(|e| match e {
            nc_common::NcError::Unsupported => {
                general("unsupported private-key algorithm (only ML-DSA keys can sign)")
            }
            _ => general("malformed PKCS#8 private key"),
        })?;
        let kind = match key.alg {
            nc_keys::Alg::Mldsa44 => Kind::MlDsa44,
            nc_keys::Alg::Mldsa65 => Kind::MlDsa65,
            nc_keys::Alg::Mldsa87 => Kind::MlDsa87,
            _ => {
                return Err(general(
                    "unsupported private-key algorithm (only ML-DSA keys can sign)",
                ))
            }
        };
        let (pk, sk) = nc_keys::check::mldsa_import(&key)
            .map_err(|_| general("inconsistent or invalid ML-DSA private key"))?;
        Ok(MlDsaSigningKey(Arc::new(Inner { kind, pk, sk })))
    }

    /// The signature scheme of this key (`ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87`).
    pub fn scheme(&self) -> SignatureScheme {
        self.0.kind.scheme()
    }
}

fn general(what: &str) -> Error {
    Error::General(format!("nc_rustls: {what}"))
}

impl fmt::Debug for MlDsaSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // never prints key material
        f.debug_struct("MlDsaSigningKey")
            .field("scheme", &self.0.kind.scheme())
            .finish_non_exhaustive()
    }
}

impl SigningKey for MlDsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if !offered.contains(&self.0.kind.scheme()) {
            return None;
        }
        Some(Box::new(MlDsaSigner(self.0.clone())))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(rustls::sign::public_key_to_spki(
            &self.0.kind.alg_id(),
            &self.0.pk,
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        // The TLS 1.2 SignatureAlgorithm registry has no value for ML-DSA (and ML-DSA is not
        // defined for TLS 1.2); rustls' own providers return the same placeholder.
        SignatureAlgorithm::Unknown(0)
    }
}

struct MlDsaSigner(Arc<Inner>);

impl fmt::Debug for MlDsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigner")
            .field("scheme", &self.0.kind.scheme())
            .finish_non_exhaustive()
    }
}

impl Signer for MlDsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.kind.sign(message, &self.0.sk).map_err(|e| match e {
            nc_common::NcError::Rng => Error::FailedToGetRandomBytes,
            _ => general("signing failed"),
        })
    }

    fn scheme(&self) -> SignatureScheme {
        self.0.kind.scheme()
    }
}

/// The [`KeyProvider`](rustls::crypto::KeyProvider) of [`crate::provider`]: loads ML-DSA
/// private keys from PKCS#8. Every other key type (RSA, ECDSA, Ed25519, SEC1, PKCS#1) is
/// refused with `Error::General`.
#[derive(Debug)]
pub struct KeyProvider;

impl rustls::crypto::KeyProvider for KeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        any_supported_type(&key_der)
    }
}

/// Loads a private key of any type this crate can sign with (ML-DSA in PKCS#8).
pub fn any_supported_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    match der {
        PrivateKeyDer::Pkcs8(pkcs8) => Ok(Arc::new(MlDsaSigningKey::from_pkcs8_der(
            pkcs8.secret_pkcs8_der(),
        )?)),
        _ => Err(general(
            "unsupported private-key format (only PKCS#8 ML-DSA keys can sign)",
        )),
    }
}
