//! Parameter sets (`upstream/ref/hqc-{1,3,5}/parameters.h`). All values are public.

/// Seed size in bytes.
pub(crate) const SEED_BYTES: usize = 32;
/// Salt size in bytes.
pub(crate) const SALT_BYTES: usize = 16;
/// Shared secret size in bytes.
pub(crate) const SHARED_SECRET_BYTES: usize = 32;
/// Size of the multiplicative group of GF(2^8).
pub(crate) const GF_MUL_ORDER: usize = 255;

/// One HQC parameter set.
#[derive(Debug)]
pub(crate) struct Params {
    /// 1, 3 or 5.
    pub level: u8,
    /// The parameter n of the scheme (a prime).
    pub n: usize,
    /// Length of the Reed-Solomon code.
    pub n1: usize,
    /// Length of the duplicated Reed-Muller code.
    pub n2: usize,
    /// Weight of the secret vectors x and y.
    pub omega: usize,
    /// Weight of the error vector e.
    pub omega_e: usize,
    /// Weight of the vectors r1 and r2.
    pub omega_r: usize,
    /// Error-correcting capacity of the Reed-Solomon code.
    pub t: usize,
    /// Dimension of the Reed-Solomon code = message size in bytes.
    pub k: usize,
    /// Barrett multiplier floor(2^32 / n).
    pub n_mu: u64,
    /// Rejection threshold floor(2^24 / n) * n for uniform sampling in [0, n).
    pub rejection_threshold: u32,
}

impl Params {
    /// Length in bits of the concatenated code.
    pub const fn n1n2(&self) -> usize {
        self.n1 * self.n2
    }
    /// Bytes needed for n bits.
    pub const fn vec_n_bytes(&self) -> usize {
        self.n.div_ceil(8)
    }
    /// Bytes needed for n1*n2 bits.
    pub const fn vec_n1n2_bytes(&self) -> usize {
        self.n1n2().div_ceil(8)
    }
    /// 64-bit words needed for n bits.
    pub const fn vec_n_64(&self) -> usize {
        self.n.div_ceil(64)
    }
    /// 64-bit words needed for n1*n2 bits.
    pub const fn vec_n1n2_64(&self) -> usize {
        self.n1n2().div_ceil(64)
    }
    /// Number of 128-bit Reed-Muller codewords per Reed-Solomon symbol.
    pub const fn multiplicity(&self) -> usize {
        self.n2.div_ceil(128)
    }
    /// Public key size in bytes (seed || s).
    pub const fn public_key_bytes(&self) -> usize {
        SEED_BYTES + self.vec_n_bytes()
    }
    /// Ciphertext size in bytes (u || v || salt).
    pub const fn ciphertext_bytes(&self) -> usize {
        self.vec_n_bytes() + self.vec_n1n2_bytes() + SALT_BYTES
    }
    /// Mask of the valid bits in the last word of an n-bit vector (`BITMASK(PARAM_N, 64)`).
    pub const fn last_word_mask(&self) -> u64 {
        (1u64 << (self.n % 64)) - 1
    }
}

pub(crate) static HQC1: Params = Params {
    level: 1,
    n: 17669,
    n1: 46,
    n2: 384,
    omega: 67,
    omega_e: 76,
    omega_r: 76,
    t: 15,
    k: 16,
    n_mu: 243079,
    rejection_threshold: 16767881,
};

pub(crate) static HQC3: Params = Params {
    level: 3,
    n: 35851,
    n1: 56,
    n2: 640,
    omega: 101,
    omega_e: 114,
    omega_r: 114,
    t: 16,
    k: 24,
    n_mu: 119800,
    rejection_threshold: 16742417,
};

pub(crate) static HQC5: Params = Params {
    level: 5,
    n: 57637,
    n1: 90,
    n2: 640,
    omega: 132,
    omega_e: 150,
    omega_r: 150,
    t: 29,
    k: 32,
    n_mu: 74517,
    rejection_threshold: 16772367,
};
