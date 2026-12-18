//! Parameter sets and the derived ("extended") parameters of SDitH round 3.

use crate::cipher::Cipher;
use crate::field::Field;
use nc_common::keccak::{Shake128, Shake256};

/// Number of bytes of the proof-of-work counter revealed in the signature.
pub(crate) const PROOFOW_CTR_REVEALED_BYTES: usize = 4;
/// Low salt bits reserved for the domain-separation tweak.
pub(crate) const GGM_TWEAK_BITS: u32 = 24;
/// Shift of the repetition index in the VOLE PRG tweak.
pub(crate) const VOLE_RNG_REPET_SHIFT: u32 = 16;

pub(crate) const HASH_BAVC_PREFIX: u8 = 1;
pub(crate) const HASH_AUX_PREFIX: u8 = 2;
pub(crate) const HASH_LINES_PREFIX: u8 = 3;
pub(crate) const HASH_PIOP_PREFIX: u8 = 4;
pub(crate) const PROOFOW_H0_PREFIX: u8 = 5;
pub(crate) const PROOFOW_H1_PREFIX: u8 = 6;

pub(crate) const MUX_DEPTH: usize = 4;

/// Main parameters of a parameter set (`signature_parameters` in C).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Params {
    pub lambda: usize,
    pub kappa: usize,
    pub tau: usize,
    pub target_topen: usize,
    pub proofow_w: usize,
    pub rsd_w: usize,
    pub rsd_n: usize,
    pub mux_arities: [usize; MUX_DEPTH],
    /// Proof of work over the block cipher (`*_cipherpow`) instead of SHAKE.
    pub cipher_pow: bool,
}

const fn ps(
    lambda: usize,
    kappa: usize,
    tau: usize,
    target_topen: usize,
    proofow_w: usize,
    rsd_w: usize,
    rsd_n: usize,
    last_arity: usize,
    cipher_pow: bool,
) -> Params {
    Params { lambda, kappa, tau, target_topen, proofow_w, rsd_w, rsd_n, mux_arities: [4, 4, 4, last_arity], cipher_pow }
}

pub(crate) const CAT1_SHORT: Params = ps(128, 11, 11, 109, 9, 56, 10360, 3, false);
pub(crate) const CAT3_SHORT: Params = ps(192, 11, 17, 169, 7, 73, 18396, 4, false);
pub(crate) const CAT5_SHORT: Params = ps(256, 11, 23, 228, 5, 104, 19864, 3, false);
pub(crate) const CAT1_FAST: Params = ps(128, 7, 18, 107, 4, 56, 10360, 3, false);
pub(crate) const CAT3_FAST: Params = ps(192, 7, 27, 161, 5, 73, 18396, 4, false);
pub(crate) const CAT5_FAST: Params = ps(256, 7, 36, 216, 6, 104, 19864, 3, false);
// The cipher-grinding variants share kappa and the RSD parameters with the base sets (same
// pk / sk); cat1-fast and cat3-fast have their own tau, target_topen and proofow_w.
pub(crate) const CAT1_SHORT_CIPHERPOW: Params = ps(128, 11, 11, 109, 9, 56, 10360, 3, true);
pub(crate) const CAT3_SHORT_CIPHERPOW: Params = ps(192, 11, 17, 169, 7, 73, 18396, 4, true);
pub(crate) const CAT5_SHORT_CIPHERPOW: Params = ps(256, 11, 23, 228, 5, 104, 19864, 3, true);
pub(crate) const CAT1_FAST_CIPHERPOW: Params = ps(128, 7, 17, 101, 11, 56, 10360, 3, true);
pub(crate) const CAT3_FAST_CIPHERPOW: Params = ps(192, 7, 26, 155, 12, 73, 18396, 4, true);
pub(crate) const CAT5_FAST_CIPHERPOW: Params = ps(256, 7, 36, 216, 6, 104, 19864, 3, true);

/// The XOF of a parameter set: SHAKE128 for category 1, SHAKE256 otherwise.
pub(crate) enum Xof {
    S128(Shake128),
    S256(Shake256),
}

impl Xof {
    pub fn absorb(&mut self, data: &[u8]) {
        match self {
            Xof::S128(x) => x.absorb(data),
            Xof::S256(x) => x.absorb(data),
        }
    }
    /// Finalizes (on first call) and squeezes.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        match self {
            Xof::S128(x) => x.squeeze(out),
            Xof::S256(x) => x.squeeze(out),
        }
    }
}

/// Smallest multiple of 8 such that the density of solutions drops below 1/100
/// (`compute_rsd_codim` in C, same floating-point formula).
fn compute_rsd_codim(rsd_n: usize, rsd_w: usize) -> usize {
    const LOG2_INV_TARGET_DENSITY: f64 = 6.64385618977; // log2(100)
    let nsw = (rsd_n / rsd_w) as f64; // exact division
    let min_codim = (rsd_w as f64 * nsw.log2() + LOG2_INV_TARGET_DENSITY).ceil() as usize;
    (min_codim + 7) & !7
}

/// Derived parameters (`extended_parameters_t` in C) plus the primitives of the set.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ext {
    pub p: Params,
    pub lambda: usize,
    pub lb: usize,
    pub kappa: usize,
    pub tau: usize,
    pub rsd_w: usize,
    pub rsd_n: usize,
    pub rsd_npw: usize,
    pub rsd_codim: usize,
    pub rsd_codim_bytes: usize,
    pub rsd_codim_limbs: usize,
    pub rsd_codim_slice: usize,
    pub mux_inputs: usize,
    pub degree: usize,
    pub num_inputs_pairs: usize,
    pub num_cchk_pairs: usize,
    pub l: usize,
    pub lbyte: usize,
    pub lslice: usize,
    pub cchk_ncols: usize,
    pub field: Field,
    pub cipher: Cipher,
    pub pk_bytes: usize,
    pub sk_bytes: usize,
    pub sig_bytes: usize,
}

impl Ext {
    pub fn new(p: &Params) -> Ext {
        let lambda = p.lambda;
        let lb = lambda / 8;
        assert!(lambda >= p.tau * p.kappa);
        let rsd_npw = p.rsd_n / p.rsd_w;
        assert_eq!(rsd_npw * p.rsd_w, p.rsd_n);
        let rsd_codim = compute_rsd_codim(p.rsd_n, p.rsd_w);
        let mut mux_inputs = 0;
        let mut chall_unitary_powers = 0;
        for &a in p.mux_arities.iter() {
            mux_inputs += a - 1;
            if a > 2 {
                chall_unitary_powers += 32;
            }
        }
        assert!(chall_unitary_powers <= lambda);
        let degree = MUX_DEPTH.max(2);
        let num_inputs_pairs = mux_inputs * p.rsd_w;
        let num_cchk_pairs = lambda + 16;
        let num_cz_pairs = lambda * (degree - 1);
        let real_l = num_inputs_pairs + num_cchk_pairs + num_cz_pairs;
        let l = (real_l + 7) & !7;
        let lbyte = l / 8;
        let lslice = (lbyte + 31) & !31;
        let cipher = if lambda == 128 { Cipher::aes128() } else { Cipher::rijndael256() };
        let rsd_codim_bytes = rsd_codim.div_ceil(8);
        let rsd_codim_limbs = rsd_codim.div_ceil(lambda);
        let rsd_codim_slice = rsd_codim_bytes.div_ceil(cipher.block) * cipher.block;
        assert!(rsd_codim_slice >= rsd_codim_limbs * lb);
        assert_eq!(rsd_codim % 8, 0);
        let enc_bytes = (p.rsd_w * mux_inputs).div_ceil(8);
        let pk_bytes = lb + rsd_codim_bytes;
        let sk_bytes = lb + rsd_codim_bytes + enc_bytes;
        let sig_bytes = lb
            + p.target_topen * lb
            + p.tau * 2 * lb
            + lbyte * (p.tau - 1)
            + num_cchk_pairs / 8
            + num_inputs_pairs.div_ceil(8)
            + (degree - 1) * lb
            + 2 * lb
            + PROOFOW_CTR_REVEALED_BYTES;
        Ext {
            p: *p,
            lambda,
            lb,
            kappa: p.kappa,
            tau: p.tau,
            rsd_w: p.rsd_w,
            rsd_n: p.rsd_n,
            rsd_npw,
            rsd_codim,
            rsd_codim_bytes,
            rsd_codim_limbs,
            rsd_codim_slice,
            mux_inputs,
            degree,
            num_inputs_pairs,
            num_cchk_pairs,
            l,
            lbyte,
            lslice,
            cchk_ncols: l - num_cchk_pairs,
            field: Field::new(lambda),
            cipher,
            pk_bytes,
            sk_bytes,
            sig_bytes,
        }
    }

    pub fn xof(&self) -> Xof {
        if self.lambda == 128 {
            Xof::S128(Shake128::new())
        } else {
            Xof::S256(Shake256::new())
        }
    }

    /// One-shot hash of the concatenation of `parts` into `out`.
    pub fn hash(&self, parts: &[&[u8]], out: &mut [u8]) {
        let mut x = self.xof();
        for p in parts {
            x.absorb(p);
        }
        x.squeeze(out);
    }

    /// Copies a seed / salt of `lambda / 8` bytes into a zero-padded cipher block
    /// (category 3: 192-bit values in a 256-bit block).
    pub fn pad_block(&self, v: &[u8]) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..self.lb].copy_from_slice(&v[..self.lb]);
        b
    }
}
