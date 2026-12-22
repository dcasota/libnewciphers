//! The NIST AES-256 CTR_DRBG used to generate the known-answer files (`rng.c` of PQCgenKAT:
//! no derivation function, no personalization string, no reseeding).

use crate::aes::Aes;
use crate::ct::memzero;

/// Deterministic generator compatible with `randombytes_init` / `randombytes` of the NIST
/// PQCgenKAT tooling. **For tests only**: it is deterministic by design.
///
/// ```
/// let mut drbg = nc_common::NistCtrDrbg::new(&[0u8; 48]);
/// let mut out = [0u8; 32];
/// drbg.fill(&mut out);
/// ```
#[derive(Clone)]
pub struct NistCtrDrbg {
    key: [u8; 32],
    /// The counter block `V + 1` (the next block to encrypt), big-endian.
    next: [u8; 16],
}

impl NistCtrDrbg {
    /// Seeds the generator with 48 bytes of entropy (`randombytes_init(seed, NULL, 256)`).
    pub fn new(seed: &[u8; 48]) -> Self {
        let mut d = NistCtrDrbg {
            key: [0u8; 32],
            next: [0u8; 16],
        };
        d.next[15] = 1;
        d.update(Some(seed));
        d
    }

    /// `AES256_CTR_DRBG_Update`: derives a fresh key and counter.
    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let aes = Aes::new(&self.key).expect("32-byte key");
        let mut temp = [0u8; 48];
        aes.ctr_keystream_be128(&mut self.next, &mut temp);
        if let Some(p) = provided {
            for (t, x) in temp.iter_mut().zip(p.iter()) {
                *t ^= x;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.next.copy_from_slice(&temp[32..]);
        increment_be(&mut self.next);
        memzero(&mut temp);
    }

    /// Fills `out` with the next output bytes. One call corresponds to one call of the C
    /// `randombytes(out, out.len())`: the result depends on how the requests are split.
    pub fn fill(&mut self, out: &mut [u8]) {
        let aes = Aes::new(&self.key).expect("32-byte key");
        aes.ctr_keystream_be128(&mut self.next, out);
        drop(aes);
        self.update(None);
    }
}

impl Drop for NistCtrDrbg {
    fn drop(&mut self) {
        memzero(&mut self.key);
        memzero(&mut self.next);
    }
}

/// Adds one to a 128-bit big-endian counter (wrapping).
fn increment_be(v: &mut [u8; 16]) {
    *v = u128::from_be_bytes(*v).wrapping_add(1).to_be_bytes();
}
