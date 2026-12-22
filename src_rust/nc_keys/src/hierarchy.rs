//! Key hierarchy: purpose-bound subkeys from a master key with HKDF (RFC 5869; the HMAC option
//! of the two-step derivation of NIST SP 800-56C Rev. 2). Rust port of
//! `src/keys/nc_keys_hierarchy.c`; cargo feature `envelope`.
//!
//! `derive` = HKDF-Hash(salt = none, IKM = master, info, L = outlen) with
//!
//! ```text
//! info = len(label) (1) | "newciphers key hierarchy" | version 1 (1) | len(purpose) (2) |
//!        purpose | len(key_id) (2) | key_id | epoch (8) | outlen (4)        (big endian)
//! ```
//!
//! Every variable field is length-prefixed, so different inputs never give the same `info`,
//! and a shorter subkey is not a prefix of a longer one.
//!
//! This is NOT a password hash: `master` must be a uniformly random key of at least 32 bytes.

use crate::Secret;
use nc_common::NcError;
use nc_kdf::HashId;

/// Domain label of the `info` string.
pub const LABEL: &[u8] = b"newciphers key hierarchy";
/// Version octet of the `info` string.
pub const VERSION: u8 = 1;
/// Shortest master key.
pub const MIN_MASTERBYTES: usize = 32;
/// Longest master key.
pub const MAX_MASTERBYTES: usize = 1024;
/// Longest purpose string.
pub const MAX_PURPOSEBYTES: usize = 255;
/// Longest key identifier.
pub const MAX_KEYIDBYTES: usize = 255;

/// Hash function of the derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeriveHash {
    /// HKDF-SHA256.
    Sha256 = 2,
    /// HKDF-SHA384 (default).
    #[default]
    Sha384 = 3,
    /// HKDF-SHA512.
    Sha512 = 4,
}

impl DeriveHash {
    fn id(self) -> (HashId, usize) {
        match self {
            DeriveHash::Sha256 => (HashId::Sha256, 32),
            DeriveHash::Sha384 => (HashId::Sha384, 48),
            DeriveHash::Sha512 => (HashId::Sha512, 64),
        }
    }
    /// By the `nc_hash` identifier (2, 3, 4); 0 = default.
    pub fn from_id(id: u32) -> Option<Self> {
        match id {
            0 | 3 => Some(DeriveHash::Sha384),
            2 => Some(DeriveHash::Sha256),
            4 => Some(DeriveHash::Sha512),
            _ => None,
        }
    }
}

/// The `info` octets of [`derive`] (public).
pub fn derive_info(
    purpose: &[u8],
    key_id: &[u8],
    epoch: u64,
    outlen: usize,
) -> Result<Vec<u8>, NcError> {
    if purpose.is_empty() || purpose.len() > MAX_PURPOSEBYTES || key_id.len() > MAX_KEYIDBYTES {
        return Err(NcError::InvalidLength);
    }
    if outlen == 0 || outlen as u64 > 0xffff_ffff {
        return Err(NcError::InvalidLength);
    }
    let mut info =
        Vec::with_capacity(1 + LABEL.len() + 1 + 2 + purpose.len() + 2 + key_id.len() + 12);
    info.push(LABEL.len() as u8);
    info.extend_from_slice(LABEL);
    info.push(VERSION);
    info.extend_from_slice(&(purpose.len() as u16).to_be_bytes());
    info.extend_from_slice(purpose);
    info.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
    info.extend_from_slice(key_id);
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(&(outlen as u32).to_be_bytes());
    Ok(info)
}

/// Subkey of `outlen` bytes (1 .. 255 * HashLen) for `purpose` (1..255 bytes), `key_id`
/// (0..255 bytes) and `epoch` (generation number) from `master` (32..1024 bytes of full
/// entropy).
pub fn derive(
    hash: DeriveHash,
    master: &[u8],
    purpose: &[u8],
    key_id: &[u8],
    epoch: u64,
    outlen: usize,
) -> Result<Secret, NcError> {
    let (id, hlen) = hash.id();
    if master.len() < MIN_MASTERBYTES || master.len() > MAX_MASTERBYTES {
        return Err(NcError::InvalidLength);
    }
    let info = derive_info(purpose, key_id, epoch, outlen)?;
    if outlen > 255 * hlen {
        return Err(NcError::InvalidLength);
    }
    nc_kdf::kdf_hkdf(id, outlen, &[], master, &info).map(Secret::new)
}
