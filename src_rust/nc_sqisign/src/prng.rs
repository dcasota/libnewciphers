//! SHAKE-256 based PRNG of SQIsign (C: `common/generic/prng.c`).
//!
//! A 48-byte root seed is drawn from `nc_common::randombytes` and kept per thread; every domain
//! stream is `SHAKE256(seed || d)` for a 3-byte separator `d`.

use nc_common::keccak::Shake256;
use nc_common::NcError;
use std::cell::RefCell;

/// Size of the root seed.
pub const PRNG_SEED_BYTES: usize = 48;

/// Domain separator of the default stream.
pub const DS_DEFAULT_DOMAIN: &[u8; 3] = b"def";
/// Domain separator of the response stream.
pub const DS_RESPONSE_DOMAIN: &[u8; 3] = b"res";
/// Domain separator of the commitment stream.
pub const DS_COMMITMENT_DOMAIN: &[u8; 3] = b"com";
/// Domain separator of the key generation stream.
pub const DS_KEYGEN_DOMAIN: &[u8; 3] = b"key";

/// One independent SHAKE-256 stream (C: `prng_domain_ctx_t`).
pub struct PrngDomain {
    ctx: Option<Shake256>,
}

impl PrngDomain {
    /// An unseeded context.
    pub const fn unseeded() -> Self {
        PrngDomain { ctx: None }
    }

    /// C: `prng_domain_seed`. Derives the stream of `domain` from the root seed of this thread.
    /// Returns 0 on success, -1 if the root is not seeded.
    pub fn seed(&mut self, domain: &[u8; 3]) -> i32 {
        self.ctx = None;
        ROOT.with(|r| {
            let root = r.borrow();
            match root.as_ref() {
                None => -1,
                Some(seed) => {
                    let mut s = Shake256::new();
                    s.absorb(&seed[..]);
                    s.absorb(&domain[..]);
                    s.finalize();
                    self.ctx = Some(s);
                    0
                }
            }
        })
    }

    /// C: `prng_domain_clear`.
    pub fn clear(&mut self) {
        self.ctx = None;
    }

    /// C: `prng_random_bytes`. Returns 0 on success, -1 on an unseeded context (nothing written).
    pub fn random_bytes(&mut self, out: &mut [u8]) -> i32 {
        match self.ctx.as_mut() {
            None => -1,
            Some(s) => {
                s.squeeze(out);
                0
            }
        }
    }
}

thread_local! {
    static ROOT: RefCell<Option<[u8; PRNG_SEED_BYTES]>> = const { RefCell::new(None) };
    static DEFAULT_DOMAIN: RefCell<PrngDomain> = const { RefCell::new(PrngDomain::unseeded()) };
}

/// C: `prng_seed`. (Re)seeds the root of this thread from `randombytes` and derives the default
/// domain.
pub fn prng_seed() -> Result<(), NcError> {
    prng_clear();
    let mut seed = [0u8; PRNG_SEED_BYTES];
    nc_common::randombytes(&mut seed)?;
    ROOT.with(|r| *r.borrow_mut() = Some(seed));
    nc_common::ct::memzero(&mut seed);
    let rc = DEFAULT_DOMAIN.with(|d| d.borrow_mut().seed(DS_DEFAULT_DOMAIN));
    if rc != 0 {
        prng_clear();
        return Err(NcError::Rng);
    }
    Ok(())
}

/// C: `prng_clear`. Wipes the root seed and the default domain of this thread.
pub fn prng_clear() {
    ROOT.with(|r| {
        let mut root = r.borrow_mut();
        if let Some(seed) = root.as_mut() {
            nc_common::ct::memzero(seed);
        }
        *root = None;
    });
    DEFAULT_DOMAIN.with(|d| d.borrow_mut().clear());
}

/// Runs `f` with the default domain of this thread (C: `&PRNG_default_domain`).
/// Must not be nested.
pub fn with_default_domain<R>(f: impl FnOnce(&mut PrngDomain) -> R) -> R {
    DEFAULT_DOMAIN.with(|d| f(&mut d.borrow_mut()))
}
