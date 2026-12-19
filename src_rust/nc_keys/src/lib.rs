//! Key encodings of libnewciphers (encoding layer of `nc_keys`), a native Rust port of
//! `src/keys` of the C library.
//!
//! * [`der`]: a minimal, strict DER reader and writer (definite lengths, canonical encoding
//!   enforced) for exactly the structures needed here.
//! * [`spki_encode`] / [`spki_decode`]: SubjectPublicKeyInfo (RFC 5280).
//! * [`pkcs8_encode`] / [`pkcs8_decode`]: PKCS#8 PrivateKeyInfo / OneAsymmetricKey (RFC 5958)
//!   with the key formats of RFC 9935 (ML-KEM), RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA) and
//!   RFC 8410 (X25519, Ed25519).
//! * [`pem`]: the textual encoding of RFC 7468 with a base64 codec that maps characters by
//!   arithmetic and masks (no table indexed by secret data).
//! * [`Alg`]: a stable identifier for every KEM and signature parameter set of the library,
//!   with name, object identifier and key lengths.
//!
//! HQC and the round-3 signature candidates have **no** standard object identifier; none is
//! invented here. For them there is only the library's own raw container ([`raw_encode`]),
//! which other software does not read.
//!
//! Not implemented: BER, X.509 certificates, CMS, JOSE/COSE, encrypted PKCS#8 (PBES2).
//!
//! The crate depends on `nc_common` only. The checks that need a scheme (seed against expanded
//! key, private against public key) are in the module `check`, behind the cargo features
//! `mlkem`, `mldsa` and `slhdsa`.
//!
//! Errors: malformed input is [`NcError::InvalidInput`], an unknown object identifier or an
//! algorithm without standard encoding is [`NcError::Unsupported`], a key of the wrong length
//! is [`NcError::InvalidLength`], a failed consistency check is
//! [`NcError::VerificationFailed`].
//!
//! Secrets: private-key bytes are only copied; decisions are taken on tags, lengths and
//! object identifiers. Outputs that hold private keys are returned as [`Secret`], which wipes
//! its memory when dropped. The port has NOT been checked with Valgrind or dudect.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod alg;
mod alg_table;
#[cfg(any(feature = "mlkem", feature = "mldsa", feature = "slhdsa"))]
pub mod check;
pub mod der;
#[cfg(feature = "envelope")]
pub mod envelope;
#[cfg(feature = "envelope")]
pub mod hierarchy;
pub mod pem;
mod pkix;

pub use alg::{Alg, AlgInfo, Kind, SkFormat, ALGS};
pub use nc_common::NcError;
pub use pkix::{
    pkcs8_decode, pkcs8_encode, pkcs8_parse, raw_decode, raw_encode, spki_decode, spki_encode,
    spki_parse, Form, Pkcs8Raw, PrivateKey, SpkiRaw, RAW_HEADERBYTES,
};

/// A byte string that is wiped when it goes out of scope (private keys and their encodings).
pub struct Secret(Vec<u8>);

impl Secret {
    /// Takes ownership of `v`; the memory is wiped on drop.
    pub fn new(v: Vec<u8>) -> Self {
        Secret(v)
    }
    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::Deref for Secret {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        nc_common::ct::memzero(&mut self.0);
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}
