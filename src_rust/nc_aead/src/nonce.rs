//! 96-bit nonce generators for AES-GCM and ChaCha20-Poly1305.

use nc_common::{randombytes, NcError};

/// Nonce length.
pub const NONCEBYTES: usize = 12;
/// Deterministic nonce: 32-bit fixed field ...
pub const NONCE_FIXEDBYTES: usize = 4;
/// ... followed by a 64-bit big-endian counter.
pub const NONCE_COUNTERBYTES: usize = 8;
/// A deterministic generator issues at most 2^64 - 1 nonces (it refuses to wrap).
pub const NONCE_MAX_DETERMINISTIC: u64 = u64::MAX;
/// A random generator issues at most 2^32 nonces (SP 800-38D section 8.3).
pub const NONCE_MAX_RANDOM: u64 = 1 << 32;

/// Nonce generator, ONE PER KEY (not thread-safe; its state must live as long as the key).
///
/// * deterministic (SP 800-38D section 8.2.1): nonce = fixed (32 bits) || counter (64-bit
///   big-endian, starting at 0, + 1 per nonce). Refuses after 2^64 - 1 nonces.
/// * random (SP 800-38D section 8.2.2): 96 bits from `nc_common::randombytes`. Refuses after
///   2^32 nonces.
#[derive(Debug, Clone)]
pub struct NonceGen {
    /// The fixed field of a deterministic generator (zero for a random one).
    pub fixed: [u8; NONCE_FIXEDBYTES],
    /// Nonces issued so far = next counter value.
    pub count: u64,
    /// `false` = deterministic, `true` = random.
    pub random: bool,
}

impl NonceGen {
    /// `nc_aead_noncegen_init_deterministic`.
    pub fn init_deterministic(fixed: &[u8; NONCE_FIXEDBYTES]) -> NonceGen {
        NonceGen {
            fixed: *fixed,
            count: 0,
            random: false,
        }
    }

    /// `nc_aead_noncegen_init_random`.
    pub fn init_random() -> NonceGen {
        NonceGen {
            fixed: [0; NONCE_FIXEDBYTES],
            count: 0,
            random: true,
        }
    }

    /// `nc_aead_noncegen_next`: the next nonce. Fails with [`NcError::InvalidInput`] once the
    /// per-key limit is reached and with [`NcError::Rng`] if the RNG fails (a failed draw is not
    /// counted); no nonce is returned in either case.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<[u8; NONCEBYTES], NcError> {
        let limit = if self.random {
            NONCE_MAX_RANDOM
        } else {
            NONCE_MAX_DETERMINISTIC
        };
        if self.count >= limit {
            return Err(NcError::InvalidInput); // per-key limit: refuse, never wrap
        }
        let mut nonce = [0u8; NONCEBYTES];
        if self.random {
            randombytes(&mut nonce)?;
        } else {
            nonce[..NONCE_FIXEDBYTES].copy_from_slice(&self.fixed);
            nonce[NONCE_FIXEDBYTES..].copy_from_slice(&self.count.to_be_bytes());
        }
        self.count += 1;
        Ok(nonce)
    }
}

/// `nc_aead_noncegen_init_deterministic` as a free function.
pub fn aead_noncegen_init_deterministic(fixed: &[u8; NONCE_FIXEDBYTES]) -> NonceGen {
    NonceGen::init_deterministic(fixed)
}

/// `nc_aead_noncegen_init_random` as a free function.
pub fn aead_noncegen_init_random() -> NonceGen {
    NonceGen::init_random()
}

/// `nc_aead_noncegen_next` as a free function.
pub fn aead_noncegen_next(g: &mut NonceGen) -> Result<[u8; NONCEBYTES], NcError> {
    g.next()
}

/// `nc_aead_random_nonce`: one random 96-bit nonce, without a counter. The caller must not
/// encrypt more than 2^32 messages under one key with nonces from this function.
pub fn aead_random_nonce() -> Result<[u8; NONCEBYTES], NcError> {
    let mut nonce = [0u8; NONCEBYTES];
    randombytes(&mut nonce)?;
    Ok(nonce)
}
