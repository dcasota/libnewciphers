//! The random oracles H0..H5 (`random_oracle.c`): SHAKE128 for lambda = 128, SHAKE256
//! otherwise, with a one-byte domain separator appended to the input.

use crate::params::{IV_SIZE, N_MASK, N_MASK_BYTES};
use nc_common::keccak::{Shake128, Shake256};

/// An incremental SHAKE context selected by the security parameter.
#[derive(Clone)]
pub(crate) enum Xof {
    S128(Shake128),
    S256(Shake256),
}

impl Xof {
    pub fn new(lambda: usize) -> Xof {
        if lambda == 128 {
            Xof::S128(Shake128::new())
        } else {
            Xof::S256(Shake256::new())
        }
    }
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Xof::S128(s) => s.absorb(data),
            Xof::S256(s) => s.absorb(data),
        }
    }
    /// Appends the domain separator and switches to squeezing.
    pub fn finalize(&mut self, domain: u8) {
        self.update(&[domain]);
        match self {
            Xof::S128(s) => s.finalize(),
            Xof::S256(s) => s.finalize(),
        }
    }
    pub fn squeeze(&mut self, out: &mut [u8]) {
        match self {
            Xof::S128(s) => s.squeeze(out),
            Xof::S256(s) => s.squeeze(out),
        }
    }
    /// `finalize(domain)` followed by one `squeeze`.
    pub fn finish(mut self, domain: u8, out: &mut [u8]) {
        self.finalize(domain);
        self.squeeze(out);
    }
}

pub(crate) const DS_H0: u8 = 0;
pub(crate) const DS_H1: u8 = 1;
pub(crate) const DS_H2_0: u8 = 8;
pub(crate) const DS_H2_1: u8 = 9;
pub(crate) const DS_H2_2: u8 = 10;
pub(crate) const DS_H2_3: u8 = 11;
pub(crate) const DS_H3: u8 = 3;
const DS_H4: u8 = 4;
const DS_H5: u8 = 5;

/// H4: `iv = H(iv_pre || mu || 4)`.
pub(crate) fn h4(iv: &mut [u8; IV_SIZE], iv_pre: &[u8], mu: &[u8], lambda: usize) {
    let mut ctx = Xof::new(lambda);
    ctx.update(&iv_pre[..IV_SIZE]);
    ctx.update(&mu[..lambda * 2 / 8]);
    ctx.finish(DS_H4, iv);
}

/// H5: `N_MASK` bits of `H(iv || e || L_e || 5)`.
pub(crate) fn h5(iv: &[u8], e: u32, l_e: &[u8], lambda: usize) -> [u8; N_MASK_BYTES] {
    let mut ctx = Xof::new(lambda);
    ctx.update(&iv[..IV_SIZE]);
    ctx.update(&e.to_le_bytes());
    ctx.update(&l_e[..lambda / 8]);
    let mut digest = [0u8; N_MASK_BYTES];
    ctx.finish(DS_H5, &mut digest);
    if N_MASK % 8 != 0 {
        digest[N_MASK_BYTES - 1] &= (1u8 << (N_MASK % 8)) - 1;
    }
    digest
}
