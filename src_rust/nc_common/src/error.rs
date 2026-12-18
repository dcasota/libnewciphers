//! The error type shared by every crate of the port.

use std::fmt;

/// Error returned by the fallible functions of the libnewciphers Rust port.
///
/// The C library only distinguishes `NC_OK` from `NC_ERR`; the Rust port keeps the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NcError {
    /// The operating-system random number generator failed.
    Rng,
    /// A key, ciphertext, signature, nonce, tag or other buffer has the wrong length.
    InvalidLength,
    /// An argument is malformed (bad encoding, value out of range, inconsistent parameters).
    InvalidInput,
    /// A signature, authentication tag or other integrity check did not verify.
    VerificationFailed,
    /// The requested parameter set or operation is not available in this port.
    Unsupported,
    /// An internal operation failed (for example a signing loop that ran out of attempts).
    Internal,
}

impl fmt::Display for NcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NcError::Rng => "the system random number generator failed",
            NcError::InvalidLength => "an input has the wrong length",
            NcError::InvalidInput => "an input is malformed",
            NcError::VerificationFailed => "verification failed",
            NcError::Unsupported => "unsupported parameter set or operation",
            NcError::Internal => "internal error",
        })
    }
}

impl std::error::Error for NcError {}
