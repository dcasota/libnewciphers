//! `nc_hash`: the hash functions of libnewciphers as a public API (C: `include/nc_hash.h`).
//!
//! * SHA-2 (FIPS 180-4): SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256
//! * SHA-3 (FIPS 202): SHA3-224, SHA3-256, SHA3-384, SHA3-512
//! * XOFs (FIPS 202): SHAKE128, SHAKE256
//!
//! The crate is a thin layer over `nc_common::sha2` and `nc_common::keccak`. It adds what
//! `nc_common` does not have (SHA-512/256 in [`sha512_256`], the SHA3-224 parameters), the
//! identifier [`HashId`] and a generic layer that other crates (`nc_kdf`, `nc_hybrid`,
//! `nc_hpke`, `nc_keys`) build on: [`hash_digest`], [`hash_xof`], and the incremental [`Hash`].
//!
//! Not implemented: SHA-1, SHA-512/224, cSHAKE/KMAC (SP 800-185), bit-oriented input.
//!
//! # Constant time
//! SHA-2 and Keccak use only additions, rotations and boolean operations on words: no table
//! lookup with a data-dependent index and no data-dependent branch. Only input and output
//! lengths and the identifier (all public) steer the control flow. States are wiped on drop.
//! The Rust port has not been checked with Valgrind or dudect.
//!
//! ```
//! use nc_hash::*;
//! assert_eq!(hash_sha256(b"abc")[..4], [0xba, 0x78, 0x16, 0xbf]);
//! assert_eq!(hash_digest(HashId::Sha256, b"abc").unwrap(), hash_sha256(b"abc"));
//!
//! let mut h = Hash::new(HashId::Sha3_256);
//! h.update(b"a").unwrap();
//! h.update(b"bc").unwrap();
//! assert_eq!(h.finalize().unwrap(), hash_sha3_256(b"abc"));
//!
//! let mut x = Hash::new(HashId::Shake128);
//! x.update(b"abc").unwrap();
//! let mut out = [0u8; 40];
//! x.squeeze(&mut out[..7]).unwrap(); // output can be squeezed in pieces
//! x.squeeze(&mut out[7..]).unwrap();
//! assert_eq!(out.to_vec(), hash_xof(HashId::Shake128, 40, b"abc").unwrap());
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod sha512_256;

pub use nc_common::keccak::{Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
pub use nc_common::sha2::{Sha224, Sha256, Sha384, Sha512};
pub use nc_common::NcError;
pub use sha512_256::Sha512_256;

/// Incremental SHA3-224 (rate 144 bytes); `nc_common::keccak` has the generic sponge but no
/// alias for these parameters.
pub type Sha3_224 = nc_common::keccak::Sha3<144, 28>;

/// Digest length of SHA-224 in bytes.
pub const HASH_SHA224_BYTES: usize = 28;
/// Digest length of SHA-256 in bytes.
pub const HASH_SHA256_BYTES: usize = 32;
/// Digest length of SHA-384 in bytes.
pub const HASH_SHA384_BYTES: usize = 48;
/// Digest length of SHA-512 in bytes.
pub const HASH_SHA512_BYTES: usize = 64;
/// Digest length of SHA-512/256 in bytes.
pub const HASH_SHA512_256_BYTES: usize = 32;
/// Digest length of SHA3-224 in bytes.
pub const HASH_SHA3_224_BYTES: usize = 28;
/// Digest length of SHA3-256 in bytes.
pub const HASH_SHA3_256_BYTES: usize = 32;
/// Digest length of SHA3-384 in bytes.
pub const HASH_SHA3_384_BYTES: usize = 48;
/// Digest length of SHA3-512 in bytes.
pub const HASH_SHA3_512_BYTES: usize = 64;
/// Largest digest of any fixed-length function.
pub const HASH_MAX_BYTES: usize = 64;
/// Largest block length of any function (SHAKE128).
pub const HASH_MAX_BLOCKBYTES: usize = 168;

/// Algorithm identifier. The numeric values equal the C enum `nc_hash_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HashId {
    /// SHA-224
    Sha224 = 1,
    /// SHA-256
    Sha256 = 2,
    /// SHA-384
    Sha384 = 3,
    /// SHA-512
    Sha512 = 4,
    /// SHA-512/256
    Sha512_256 = 5,
    /// SHA3-224
    Sha3_224 = 6,
    /// SHA3-256
    Sha3_256 = 7,
    /// SHA3-384
    Sha3_384 = 8,
    /// SHA3-512
    Sha3_512 = 9,
    /// SHAKE128 (XOF: no fixed digest length)
    Shake128 = 10,
    /// SHAKE256 (XOF: no fixed digest length)
    Shake256 = 11,
}

impl HashId {
    /// All identifiers, in the order of their numeric values.
    pub const ALL: [HashId; 11] = [
        HashId::Sha224,
        HashId::Sha256,
        HashId::Sha384,
        HashId::Sha512,
        HashId::Sha512_256,
        HashId::Sha3_224,
        HashId::Sha3_256,
        HashId::Sha3_384,
        HashId::Sha3_512,
        HashId::Shake128,
        HashId::Shake256,
    ];

    /// The identifier with the numeric value `v` of the C enum, if there is one.
    pub fn from_u32(v: u32) -> Option<HashId> {
        if (1..=11).contains(&v) {
            Some(Self::ALL[v as usize - 1])
        } else {
            None
        }
    }

    /// Digest length in bytes; 0 for the XOFs (no fixed length).
    pub const fn digest_len(self) -> usize {
        match self {
            HashId::Sha224 | HashId::Sha3_224 => 28,
            HashId::Sha256 | HashId::Sha512_256 | HashId::Sha3_256 => 32,
            HashId::Sha384 | HashId::Sha3_384 => 48,
            HashId::Sha512 | HashId::Sha3_512 => 64,
            HashId::Shake128 | HashId::Shake256 => 0,
        }
    }

    /// Block length in bytes: the input block of the compression function (SHA-2) or the
    /// sponge rate (SHA-3, SHAKE). This is the "B" of HMAC.
    pub const fn block_len(self) -> usize {
        match self {
            HashId::Sha224 | HashId::Sha256 => 64,
            HashId::Sha384 | HashId::Sha512 | HashId::Sha512_256 => 128,
            HashId::Sha3_224 => 144,
            HashId::Sha3_256 | HashId::Shake256 => 136,
            HashId::Sha3_384 => 104,
            HashId::Sha3_512 => 72,
            HashId::Shake128 => 168,
        }
    }

    /// `true` for SHAKE128 and SHAKE256.
    pub const fn is_xof(self) -> bool {
        matches!(self, HashId::Shake128 | HashId::Shake256)
    }
}

/// Digest length of `id` in bytes; 0 for the XOFs (C: `nc_hash_digest_len`).
pub const fn hash_digest_len(id: HashId) -> usize {
    id.digest_len()
}

/// Block length of `id` in bytes (C: `nc_hash_block_len`).
pub const fn hash_block_len(id: HashId) -> usize {
    id.block_len()
}

// ---- one-shot functions ----

/// SHA-224 (C: `nc_hash_sha224`).
pub fn hash_sha224(input: &[u8]) -> [u8; 28] {
    nc_common::sha2::sha224(input)
}

/// SHA-256 (C: `nc_hash_sha256`).
pub fn hash_sha256(input: &[u8]) -> [u8; 32] {
    nc_common::sha2::sha256(input)
}

/// SHA-384 (C: `nc_hash_sha384`).
pub fn hash_sha384(input: &[u8]) -> [u8; 48] {
    nc_common::sha2::sha384(input)
}

/// SHA-512 (C: `nc_hash_sha512`).
pub fn hash_sha512(input: &[u8]) -> [u8; 64] {
    nc_common::sha2::sha512(input)
}

/// SHA-512/256 (C: `nc_hash_sha512_256`).
pub fn hash_sha512_256(input: &[u8]) -> [u8; 32] {
    sha512_256::sha512_256(input)
}

/// SHA3-224 (C: `nc_hash_sha3_224`).
pub fn hash_sha3_224(input: &[u8]) -> [u8; 28] {
    let mut h = Sha3_224::new();
    h.update(input);
    h.finalize()
}

/// SHA3-256 (C: `nc_hash_sha3_256`).
pub fn hash_sha3_256(input: &[u8]) -> [u8; 32] {
    nc_common::keccak::sha3_256(input)
}

/// SHA3-384 (C: `nc_hash_sha3_384`).
pub fn hash_sha3_384(input: &[u8]) -> [u8; 48] {
    nc_common::keccak::sha3_384(input)
}

/// SHA3-512 (C: `nc_hash_sha3_512`).
pub fn hash_sha3_512(input: &[u8]) -> [u8; 64] {
    nc_common::keccak::sha3_512(input)
}

/// SHAKE128: fills `out` (any length) with the XOF output of `input` (C: `nc_hash_shake128`).
pub fn hash_shake128(out: &mut [u8], input: &[u8]) {
    nc_common::keccak::shake128(input, out)
}

/// SHAKE256: fills `out` (any length) with the XOF output of `input` (C: `nc_hash_shake256`).
pub fn hash_shake256(out: &mut [u8], input: &[u8]) {
    nc_common::keccak::shake256(input, out)
}

/// One-shot hash by identifier (C: `nc_hash_digest`). Returns `id.digest_len()` bytes.
/// `NcError::Unsupported` for an XOF identifier (use [`hash_xof`]).
pub fn hash_digest(id: HashId, input: &[u8]) -> Result<Vec<u8>, NcError> {
    let mut h = Hash::new(id);
    h.update(input)?;
    h.finalize()
}

/// One-shot hash by identifier into a caller buffer, without a heap allocation: writes
/// `id.digest_len()` bytes to the front of `out` and returns that length.
/// `NcError::InvalidLength` if `out` is too short, `NcError::Unsupported` for an XOF.
pub fn hash_digest_into(id: HashId, out: &mut [u8], input: &[u8]) -> Result<usize, NcError> {
    let mut h = Hash::new(id);
    h.update(input)?;
    h.finalize_into(out)
}

/// One-shot XOF by identifier (C: `nc_hash_xof`): `outlen` bytes of SHAKE128 / SHAKE256.
/// `NcError::Unsupported` for a fixed-length hash identifier.
pub fn hash_xof(id: HashId, outlen: usize, input: &[u8]) -> Result<Vec<u8>, NcError> {
    let mut out = vec![0u8; outlen];
    hash_xof_into(id, &mut out, input)?;
    Ok(out)
}

/// One-shot XOF by identifier, filling a caller buffer.
pub fn hash_xof_into(id: HashId, out: &mut [u8], input: &[u8]) -> Result<(), NcError> {
    match id {
        HashId::Shake128 => hash_shake128(out, input),
        HashId::Shake256 => hash_shake256(out, input),
        _ => return Err(NcError::Unsupported),
    }
    Ok(())
}

// ---- incremental interface ----

#[derive(Clone)]
enum State {
    Sha224(Sha224),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha512_256(Sha512_256),
    Sha3_224(Sha3_224),
    Sha3_256(Sha3_256),
    Sha3_384(Sha3_384),
    Sha3_512(Sha3_512),
    Shake128(Shake128),
    Shake256(Shake256),
    /// After `finalize` / `clear`: every call fails.
    Done,
}

/// Incremental hash or XOF selected by a [`HashId`] (C: `nc_hash_ctx` with `nc_hash_init`,
/// `nc_hash_update`, `nc_hash_final`, `nc_hash_squeeze`, `nc_hash_copy`, `nc_hash_clear`).
///
/// * fixed-length hash: [`new`](Self::new), [`update`](Self::update)\*, [`finalize`](Self::finalize)
/// * XOF: `new`, `update`\* (absorb), [`squeeze`](Self::squeeze)+
///
/// The result does not depend on how the input is split over `update` calls, and the
/// squeezed outputs concatenate to the one-shot output. After the first `squeeze`, `update`
/// fails. `finalize` on an XOF and `squeeze` on a hash fail with `NcError::Unsupported`.
/// `clone()` copies the state (C: `nc_hash_copy`). The state is wiped when the value is
/// dropped, finalized or cleared.
#[derive(Clone)]
pub struct Hash {
    id: HashId,
    state: State,
    squeezing: bool,
}

impl Hash {
    /// Creates an empty state for `id` (C: `nc_hash_init`).
    pub fn new(id: HashId) -> Self {
        let state = match id {
            HashId::Sha224 => State::Sha224(Sha224::new()),
            HashId::Sha256 => State::Sha256(Sha256::new()),
            HashId::Sha384 => State::Sha384(Sha384::new()),
            HashId::Sha512 => State::Sha512(Sha512::new()),
            HashId::Sha512_256 => State::Sha512_256(Sha512_256::new()),
            HashId::Sha3_224 => State::Sha3_224(Sha3_224::new()),
            HashId::Sha3_256 => State::Sha3_256(Sha3_256::new()),
            HashId::Sha3_384 => State::Sha3_384(Sha3_384::new()),
            HashId::Sha3_512 => State::Sha3_512(Sha3_512::new()),
            HashId::Shake128 => State::Shake128(Shake128::new()),
            HashId::Shake256 => State::Shake256(Shake256::new()),
        };
        Hash {
            id,
            state,
            squeezing: false,
        }
    }

    /// The identifier this state was created with.
    pub fn id(&self) -> HashId {
        self.id
    }

    /// Absorbs more input (for the XOFs this is "absorb"). `NcError::InvalidInput` after a
    /// squeeze, after `finalize` or after `clear`.
    pub fn update(&mut self, data: &[u8]) -> Result<(), NcError> {
        if self.squeezing {
            return Err(NcError::InvalidInput);
        }
        match &mut self.state {
            State::Sha224(h) => h.update(data),
            State::Sha256(h) => h.update(data),
            State::Sha384(h) => h.update(data),
            State::Sha512(h) => h.update(data),
            State::Sha512_256(h) => h.update(data),
            State::Sha3_224(h) => h.update(data),
            State::Sha3_256(h) => h.update(data),
            State::Sha3_384(h) => h.update(data),
            State::Sha3_512(h) => h.update(data),
            State::Shake128(h) => h.absorb(data),
            State::Shake256(h) => h.absorb(data),
            State::Done => return Err(NcError::InvalidInput),
        }
        Ok(())
    }

    /// Ends the input and writes the digest (`id.digest_len()` bytes) to the front of `out`;
    /// returns the digest length. The state is wiped and unusable afterwards, also when `out`
    /// is too short. `NcError::Unsupported` for an XOF (the XOF state is left as it was),
    /// `NcError::InvalidLength` if `out` is too short,
    /// `NcError::InvalidInput` if the state was already finalized or cleared.
    pub fn finalize_into(&mut self, out: &mut [u8]) -> Result<usize, NcError> {
        let n = self.id.digest_len();
        if self.id.is_xof() && !matches!(self.state, State::Done) {
            return Err(NcError::Unsupported); // as in C: the XOF state stays usable
        }
        let state = core::mem::replace(&mut self.state, State::Done);
        if out.len() < n {
            return Err(NcError::InvalidLength);
        }
        macro_rules! put {
            ($h:expr) => {{
                let mut d = $h.finalize();
                out[..n].copy_from_slice(&d);
                nc_common::ct::memzero(&mut d);
            }};
        }
        match state {
            State::Sha224(h) => put!(h),
            State::Sha256(h) => put!(h),
            State::Sha384(h) => put!(h),
            State::Sha512(h) => put!(h),
            State::Sha512_256(h) => put!(h),
            State::Sha3_224(h) => put!(h),
            State::Sha3_256(h) => put!(h),
            State::Sha3_384(h) => put!(h),
            State::Sha3_512(h) => put!(h),
            State::Shake128(_) | State::Shake256(_) => return Err(NcError::Unsupported),
            State::Done => return Err(NcError::InvalidInput),
        }
        Ok(n)
    }

    /// Ends the input and returns the digest (C: `nc_hash_final`). See
    /// [`finalize_into`](Self::finalize_into) for the errors; this variant allocates.
    pub fn finalize(&mut self) -> Result<Vec<u8>, NcError> {
        let mut out = vec![0u8; self.id.digest_len()];
        self.finalize_into(&mut out)?;
        Ok(out)
    }

    /// Writes the next `out.len()` bytes of XOF output (C: `nc_hash_squeeze`). May be called
    /// repeatedly. `NcError::Unsupported` for a fixed-length hash, `NcError::InvalidInput`
    /// after `clear`.
    pub fn squeeze(&mut self, out: &mut [u8]) -> Result<(), NcError> {
        match &mut self.state {
            State::Shake128(h) => h.squeeze(out),
            State::Shake256(h) => h.squeeze(out),
            State::Done => return Err(NcError::InvalidInput),
            _ => return Err(NcError::Unsupported),
        }
        self.squeezing = true;
        Ok(())
    }

    /// Wipes the state (C: `nc_hash_clear`); every later call fails. Dropping does the same.
    pub fn clear(&mut self) {
        self.state = State::Done;
        self.squeezing = false;
    }
}
