//! Run-time description of an MQOM v3 parameter set (the C code fixes these at compile time).

/// Seed size in bytes (lambda / 8). All category-1 sets use 16.
pub const SEED: usize = 16;
/// Salt size in bytes.
pub const SALT: usize = 16;
/// Digest size in bytes (2 * lambda / 8).
pub const DIGEST: usize = 32;
/// Size of the grinding nonce in bytes.
pub const NONCE: usize = 4;

/// One MQOM v3 parameter set.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// log2 of the base field size: 1 (GF(2)) or 4 (GF(16)).
    pub base_log: usize,
    /// log2 of the extension field size: 8 (GF(256)) or 16 (GF(256^2)).
    pub ext_log: usize,
    /// Number of MQ variables (= number of equations over the base field).
    pub n: usize,
    /// Number of parallel repetitions.
    pub tau: usize,
    /// log2 of the number of evaluation points per repetition.
    pub nb_evals_log: usize,
    /// Proof-of-work parameter of the AES grinding.
    pub w: u32,
    /// `true` for the One-Tree BLC variant, `false` for Correlated-Trees.
    pub ot: bool,
    /// One-Tree only: number of GGM nodes revealed in an opening.
    pub t_open: usize,
}

const fn ceil_log2(x: usize) -> usize {
    let mut h = 0;
    while (1usize << h) < x {
        h += 1;
    }
    h
}

impl Params {
    pub const fn mu(&self) -> usize {
        self.ext_log / self.base_log
    }
    /// Number of equations over the extension field (M / mu, with M = N).
    pub const fn m_mu(&self) -> usize {
        self.n / self.mu()
    }
    pub const fn eta(&self) -> usize {
        128 / self.ext_log
    }
    pub const fn ext_bytes(&self) -> usize {
        self.ext_log / 8
    }
    pub const fn nb_evals(&self) -> usize {
        1 << self.nb_evals_log
    }
    /// Serialized size of the secret vector x.
    pub const fn x_bytes(&self) -> usize {
        self.n * self.base_log / 8
    }
    pub const fn y_bytes(&self) -> usize {
        self.m_mu() * self.ext_bytes()
    }
    pub const fn pk_bytes(&self) -> usize {
        2 * SEED + self.y_bytes()
    }
    pub const fn sk_bytes(&self) -> usize {
        self.pk_bytes() + self.x_bytes()
    }
    /// Serialized size of eta extension-field elements.
    pub const fn alpha_bytes(&self) -> usize {
        self.eta() * self.ext_bytes()
    }
    /// Size of one expanded leaf row (x share followed by u share).
    pub const fn row_bytes(&self) -> usize {
        self.x_bytes() + self.alpha_bytes()
    }
    /// One-Tree: number of leaves of the big GGM tree.
    pub const fn ot_leaves(&self) -> usize {
        self.tau * self.nb_evals()
    }
    /// One-Tree: h = ceil(log2(tau * N)).
    pub const fn ggm_h(&self) -> usize {
        ceil_log2(self.ot_leaves())
    }
    /// Number of trailing salt bytes replaced by the tweak.
    pub const fn tweak_bytes(&self) -> usize {
        if self.ot {
            3
        } else {
            2
        }
    }
    /// Correlated-Trees: size of the opening of one repetition.
    pub const fn ct_chunk(&self) -> usize {
        self.nb_evals_log * SEED + DIGEST + (self.x_bytes() - SEED) + self.alpha_bytes()
    }
    pub const fn opening_bytes(&self) -> usize {
        if self.ot {
            self.t_open * SEED + self.tau * (DIGEST + self.x_bytes() + self.alpha_bytes())
        } else {
            self.tau * self.ct_chunk()
        }
    }
    pub const fn sig_bytes(&self) -> usize {
        DIGEST + SALT + NONCE + self.opening_bytes()
    }
}

pub const CAT1_GF16_FAST_CT: Params =
    Params { base_log: 4, ext_log: 8, n: 64, tau: 17, nb_evals_log: 8, w: 9, ot: false, t_open: 0 };
pub const CAT1_GF16_FAST_OT: Params =
    Params { base_log: 4, ext_log: 8, n: 64, tau: 17, nb_evals_log: 8, w: 9, ot: true, t_open: 119 };
pub const CAT1_GF16_SHORT_CT: Params =
    Params { base_log: 4, ext_log: 16, n: 64, tau: 12, nb_evals_log: 11, w: 8, ot: false, t_open: 0 };
pub const CAT1_GF2_SHORTER_CT: Params =
    Params { base_log: 1, ext_log: 16, n: 160, tau: 10, nb_evals_log: 12, w: 18, ot: false, t_open: 0 };
pub const CAT1_GF2_SHORTER_OT: Params =
    Params { base_log: 1, ext_log: 16, n: 160, tau: 10, nb_evals_log: 13, w: 8, ot: true, t_open: 110 };
pub const CAT1_GF16_SHORT_OT: Params =
    Params { base_log: 4, ext_log: 16, n: 64, tau: 12, nb_evals_log: 11, w: 8, ot: true, t_open: 120 };
