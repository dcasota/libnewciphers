//! `nc_kdf`: HMAC and HKDF of libnewciphers (C: `include/nc_kdf.h`).
//!
//! * HMAC: FIPS 198-1 (July 2008) / RFC 2104, over every fixed-length hash of `nc_hash`
//!   (SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256, SHA3-224/256/384/512). For SHA-3 the
//!   block length is the sponge rate (FIPS 202 section 7).
//! * HKDF: RFC 5869 (May 2010): extract, expand, extract-then-expand.
//!
//! The XOFs (`HashId::Shake128` / `Shake256`) are refused with `NcError::Unsupported`.
//!
//! # Secrets and constant time
//! Secret: the HMAC key, and for HKDF the input keying material, the pseudorandom key and the
//! output. Public: all lengths and the hash identifier (and salt / info for HKDF). The code
//! branches only on lengths and the identifier. Tags are compared with
//! `nc_common::ct::ct_eq` (no early exit). Key blocks and pads are wiped, hash states wipe
//! themselves on drop. Returned `Vec`s hold secrets and are the caller's to wipe; the `_into`
//! functions write to caller buffers instead. The Rust port has not been checked with
//! Valgrind or dudect.
//!
//! ```
//! use nc_hash::HashId;
//! use nc_kdf::*;
//! let tag = kdf_hmac(HashId::Sha256, b"key", b"message").unwrap();
//! assert!(kdf_hmac_verify(HashId::Sha256, &tag, b"key", b"message").is_ok());
//! assert!(kdf_hmac_verify(HashId::Sha256, &tag, b"key", b"massage").is_err());
//!
//! let okm = kdf_hkdf(HashId::Sha256, 42, b"salt", b"input keying material", b"info").unwrap();
//! let prk = kdf_hkdf_extract(HashId::Sha256, b"salt", b"input keying material").unwrap();
//! assert_eq!(kdf_hkdf_expand(HashId::Sha256, 42, &prk, b"info").unwrap(), okm);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use nc_common::ct::{ct_eq, memzero};
pub use nc_common::NcError;
pub use nc_hash::HashId;
use nc_hash::{hash_digest_into, Hash, HASH_MAX_BLOCKBYTES, HASH_MAX_BYTES};

/// Largest tag (= largest digest) of any supported hash.
pub const KDF_HMAC_MAX_BYTES: usize = HASH_MAX_BYTES;
/// RFC 5869 section 2.3: the HKDF output is limited to 255 * HashLen bytes.
pub const KDF_HKDF_MAX_BLOCKS: usize = 255;

/// Tag lengths accepted by the verify functions: `min(L / 2, 16) <= taglen <= L`, that is at
/// least 128 bits, or 112 bits for the two 224-bit hashes. Lengths are public.
fn taglen_ok(digest: usize, taglen: usize) -> bool {
    taglen >= (digest / 2).min(16) && taglen <= digest
}

/// Incremental HMAC (C: `nc_kdf_hmac_ctx` with `nc_kdf_hmac_init`, `_update`, `_final`,
/// `_final_verify`, `_copy`, `_clear`).
///
/// `new`, `update`\*, then `finalize` / `finalize_into` / `finalize_verify`; these end the
/// computation and wipe the state, also when they fail. `clone()` copies a keyed state (for
/// many messages under one key, or messages with a common prefix). The state is key-dependent
/// and is wiped on drop.
#[derive(Clone)]
pub struct Hmac {
    id: HashId,
    inner: Hash,
    outer: Hash,
}

impl Hmac {
    /// Keys a new HMAC computation. The key may have any length, including 0; a key longer
    /// than the block length is hashed first (FIPS 198-1 section 4). No minimum key length is
    /// enforced: the security strength is at most `8 * key.len()` bits.
    /// `NcError::Unsupported` for an XOF identifier.
    pub fn new(id: HashId, key: &[u8]) -> Result<Self, NcError> {
        if id.is_xof() {
            return Err(NcError::Unsupported);
        }
        let block = id.block_len();
        let mut k0 = [0u8; HASH_MAX_BLOCKBYTES];
        let mut pad = [0u8; HASH_MAX_BLOCKBYTES];
        // public: only the key length decides
        if key.len() > block {
            hash_digest_into(id, &mut k0, key)?;
        } else {
            k0[..key.len()].copy_from_slice(key);
        }
        let mut inner = Hash::new(id);
        let mut outer = Hash::new(id);
        for (p, k) in pad[..block].iter_mut().zip(k0.iter()) {
            *p = k ^ 0x36;
        }
        let r1 = inner.update(&pad[..block]);
        for (p, k) in pad[..block].iter_mut().zip(k0.iter()) {
            *p = k ^ 0x5c;
        }
        let r2 = outer.update(&pad[..block]);
        memzero(&mut k0);
        memzero(&mut pad);
        r1?;
        r2?;
        Ok(Hmac { id, inner, outer })
    }

    /// The hash identifier of this computation.
    pub fn id(&self) -> HashId {
        self.id
    }

    /// Absorbs more of the message. `NcError::InvalidInput` after the computation has ended.
    pub fn update(&mut self, data: &[u8]) -> Result<(), NcError> {
        self.inner.update(data)
    }

    /// Ends the computation into `full`; returns the tag length. Always wipes the state.
    fn finish(&mut self, full: &mut [u8; HASH_MAX_BYTES]) -> Result<usize, NcError> {
        let r = self.inner.finalize_into(full).and_then(|n| {
            self.outer.update(&full[..n])?;
            self.outer.finalize_into(full)
        });
        self.clear();
        r
    }

    /// Ends the computation and writes the full tag (`id.digest_len()` bytes) to the front of
    /// `out`; returns the tag length. `NcError::InvalidLength` if `out` is too short.
    pub fn finalize_into(&mut self, out: &mut [u8]) -> Result<usize, NcError> {
        if out.len() < self.id.digest_len() {
            self.clear();
            return Err(NcError::InvalidLength);
        }
        let mut full = [0u8; HASH_MAX_BYTES];
        let r = self.finish(&mut full);
        if let Ok(n) = r {
            out[..n].copy_from_slice(&full[..n]);
        }
        memzero(&mut full);
        r
    }

    /// Ends the computation and returns the full tag.
    pub fn finalize(&mut self) -> Result<Vec<u8>, NcError> {
        let mut out = vec![0u8; self.id.digest_len()];
        self.finalize_into(&mut out)?;
        Ok(out)
    }

    /// Ends the computation and checks `tag` in constant time. `tag` may be the full tag or
    /// its leftmost bytes, with `min(L / 2, 16) <= tag.len() <= L` (`NcError::InvalidLength`
    /// otherwise). A wrong tag gives `NcError::VerificationFailed`.
    pub fn finalize_verify(&mut self, tag: &[u8]) -> Result<(), NcError> {
        if !taglen_ok(self.id.digest_len(), tag.len()) {
            self.clear();
            return Err(NcError::InvalidLength);
        }
        let mut full = [0u8; HASH_MAX_BYTES];
        let r = self.finish(&mut full);
        let equal = ct_eq(&full[..tag.len()], tag);
        memzero(&mut full);
        r?;
        // public: the verdict of the comparison
        if equal {
            Ok(())
        } else {
            Err(NcError::VerificationFailed)
        }
    }

    /// Wipes the state; every later call fails. Dropping does the same.
    pub fn clear(&mut self) {
        self.inner.clear();
        self.outer.clear();
    }
}

/// One-shot HMAC (C: `nc_kdf_hmac`): the full tag, `id.digest_len()` bytes.
pub fn kdf_hmac(id: HashId, key: &[u8], msg: &[u8]) -> Result<Vec<u8>, NcError> {
    let mut h = Hmac::new(id, key)?;
    h.update(msg)?;
    h.finalize()
}

/// One-shot HMAC into a caller buffer (no heap allocation); returns the tag length.
pub fn kdf_hmac_into(id: HashId, out: &mut [u8], key: &[u8], msg: &[u8]) -> Result<usize, NcError> {
    let mut h = Hmac::new(id, key)?;
    h.update(msg)?;
    h.finalize_into(out)
}

/// Verifies a tag in constant time (C: `nc_kdf_hmac_verify`). `Ok(())` iff `tag` equals the
/// first `tag.len()` bytes of HMAC(key, msg). Use this, never `==`, to check a received tag.
/// Accepted tag lengths: `min(L / 2, 16) <= tag.len() <= L` (`NcError::InvalidLength`
/// otherwise); a wrong tag gives `NcError::VerificationFailed`.
pub fn kdf_hmac_verify(id: HashId, tag: &[u8], key: &[u8], msg: &[u8]) -> Result<(), NcError> {
    if id.is_xof() {
        return Err(NcError::Unsupported);
    }
    if !taglen_ok(id.digest_len(), tag.len()) {
        return Err(NcError::InvalidLength);
    }
    let mut h = Hmac::new(id, key)?;
    h.update(msg)?;
    h.finalize_verify(tag)
}

/// HKDF-Extract into a caller buffer (RFC 5869 section 2.2): `PRK = HMAC-Hash(salt, IKM)`,
/// `id.digest_len()` bytes written to the front of `prk`; returns that length. An empty salt
/// means "no salt": HashLen zero bytes, as the RFC says.
pub fn kdf_hkdf_extract_into(
    id: HashId,
    prk: &mut [u8],
    salt: &[u8],
    ikm: &[u8],
) -> Result<usize, NcError> {
    if id.is_xof() {
        return Err(NcError::Unsupported);
    }
    let zeros = [0u8; HASH_MAX_BYTES];
    let salt = if salt.is_empty() {
        &zeros[..id.digest_len()]
    } else {
        salt
    };
    kdf_hmac_into(id, prk, salt, ikm)
}

/// HKDF-Extract (C: `nc_kdf_hkdf_extract`); returns the PRK (`id.digest_len()` bytes).
pub fn kdf_hkdf_extract(id: HashId, salt: &[u8], ikm: &[u8]) -> Result<Vec<u8>, NcError> {
    let mut prk = vec![0u8; id.digest_len()];
    kdf_hkdf_extract_into(id, &mut prk, salt, ikm)?;
    Ok(prk)
}

/// HKDF-Expand into a caller buffer (RFC 5869 section 2.3): fills `okm`.
/// `prk` must be at least HashLen bytes and `okm` at most `255 * HashLen` bytes
/// (`NcError::InvalidLength` otherwise; nothing is written). `okm` may be empty.
pub fn kdf_hkdf_expand_into(
    id: HashId,
    okm: &mut [u8],
    prk: &[u8],
    info: &[u8],
) -> Result<(), NcError> {
    if id.is_xof() {
        return Err(NcError::Unsupported);
    }
    let digest = id.digest_len();
    if prk.len() < digest || okm.len() > KDF_HKDF_MAX_BLOCKS * digest {
        return Err(NcError::InvalidLength);
    }
    let base = Hmac::new(id, prk)?;
    let mut t = [0u8; HASH_MAX_BYTES];
    let mut tlen = 0usize;
    let mut r = Ok(());
    // T(0) = empty; T(i) = HMAC(PRK, T(i-1) | info | i), i = 1..255
    for (i, chunk) in okm.chunks_mut(digest).enumerate() {
        let mut h = base.clone();
        r = h
            .update(&t[..tlen])
            .and_then(|_| h.update(info))
            .and_then(|_| h.update(&[(i + 1) as u8]))
            .and_then(|_| h.finalize_into(&mut t))
            .map(|_| ());
        if r.is_err() {
            break;
        }
        tlen = digest;
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    memzero(&mut t);
    if r.is_err() {
        memzero(okm);
    }
    r
}

/// HKDF-Expand (C: `nc_kdf_hkdf_expand`); returns `okmlen` bytes of output keying material.
pub fn kdf_hkdf_expand(
    id: HashId,
    okmlen: usize,
    prk: &[u8],
    info: &[u8],
) -> Result<Vec<u8>, NcError> {
    if !id.is_xof() && okmlen > KDF_HKDF_MAX_BLOCKS * id.digest_len() {
        return Err(NcError::InvalidLength); // before allocating
    }
    let mut okm = vec![0u8; okmlen];
    kdf_hkdf_expand_into(id, &mut okm, prk, info)?;
    Ok(okm)
}

/// HKDF, extract-then-expand, into a caller buffer (RFC 5869 section 2.1). The intermediate
/// PRK is wiped. Same rules as the two steps.
pub fn kdf_hkdf_into(
    id: HashId,
    okm: &mut [u8],
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<(), NcError> {
    if id.is_xof() {
        return Err(NcError::Unsupported);
    }
    if okm.len() > KDF_HKDF_MAX_BLOCKS * id.digest_len() {
        return Err(NcError::InvalidLength);
    }
    let mut prk = [0u8; HASH_MAX_BYTES];
    let r = kdf_hkdf_extract_into(id, &mut prk, salt, ikm)
        .and_then(|n| kdf_hkdf_expand_into(id, okm, &prk[..n], info));
    memzero(&mut prk);
    r
}

/// HKDF, extract-then-expand (C: `nc_kdf_hkdf`); returns `okmlen` bytes.
pub fn kdf_hkdf(
    id: HashId,
    okmlen: usize,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<Vec<u8>, NcError> {
    if !id.is_xof() && okmlen > KDF_HKDF_MAX_BLOCKS * id.digest_len() {
        return Err(NcError::InvalidLength); // before allocating
    }
    let mut okm = vec![0u8; okmlen];
    kdf_hkdf_into(id, &mut okm, salt, ikm, info)?;
    Ok(okm)
}
