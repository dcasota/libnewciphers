//! Run-time description of an MQOM v3 parameter set (the C code fixes these at compile time).
//!
//! All 18 instances of the specification: NIST categories 1, 3 and 5, each with the variants
//! gf16-fast, gf16-short and gf2-shorter, each with the Correlated-Trees (`_ct`) and the
//! One-Tree (`_ot`) batch line commitment. The values are those of
//! `src/mqom/mqom3_parameters_<set>.h`.

/// Size of the grinding nonce in bytes.
pub const NONCE: usize = 4;
/// Largest seed / salt size in bytes (category 5).
pub const MAX_SEED: usize = 32;

/// One MQOM v3 parameter set.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// Security parameter lambda in bits: 128, 192 or 256 (NIST category 1, 3, 5).
    pub sec: usize,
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
    /// Seed size in bytes (lambda / 8): 16, 24 or 32. Also the block size of the cipher.
    pub const fn seed(&self) -> usize {
        self.sec / 8
    }
    /// Salt size in bytes (lambda / 8).
    pub const fn salt(&self) -> usize {
        self.sec / 8
    }
    /// Digest size in bytes (2 * lambda / 8).
    pub const fn digest(&self) -> usize {
        self.sec / 4
    }
    pub const fn mu(&self) -> usize {
        self.ext_log / self.base_log
    }
    /// Number of equations over the extension field (M / mu, with M = N).
    pub const fn m_mu(&self) -> usize {
        self.n / self.mu()
    }
    pub const fn eta(&self) -> usize {
        self.sec / self.ext_log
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
        2 * self.seed() + self.y_bytes()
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
        self.nb_evals_log * self.seed()
            + self.digest()
            + (self.x_bytes() - self.seed())
            + self.alpha_bytes()
    }
    pub const fn opening_bytes(&self) -> usize {
        if self.ot {
            self.t_open * self.seed()
                + self.tau * (self.digest() + self.x_bytes() + self.alpha_bytes())
        } else {
            self.tau * self.ct_chunk()
        }
    }
    pub const fn sig_bytes(&self) -> usize {
        self.digest() + self.salt() + NONCE + self.opening_bytes()
    }
}

pub const CAT1_GF16_FAST_CT: Params = Params {
    sec: 128,
    base_log: 4,
    ext_log: 8,
    n: 64,
    tau: 17,
    nb_evals_log: 8,
    w: 9,
    ot: false,
    t_open: 0,
};
pub const CAT1_GF16_FAST_OT: Params = Params {
    sec: 128,
    base_log: 4,
    ext_log: 8,
    n: 64,
    tau: 17,
    nb_evals_log: 8,
    w: 9,
    ot: true,
    t_open: 119,
};
pub const CAT1_GF16_SHORT_CT: Params = Params {
    sec: 128,
    base_log: 4,
    ext_log: 16,
    n: 64,
    tau: 12,
    nb_evals_log: 11,
    w: 8,
    ot: false,
    t_open: 0,
};
pub const CAT1_GF16_SHORT_OT: Params = Params {
    sec: 128,
    base_log: 4,
    ext_log: 16,
    n: 64,
    tau: 12,
    nb_evals_log: 11,
    w: 8,
    ot: true,
    t_open: 120,
};
pub const CAT1_GF2_SHORTER_CT: Params = Params {
    sec: 128,
    base_log: 1,
    ext_log: 16,
    n: 160,
    tau: 10,
    nb_evals_log: 12,
    w: 18,
    ot: false,
    t_open: 0,
};
pub const CAT1_GF2_SHORTER_OT: Params = Params {
    sec: 128,
    base_log: 1,
    ext_log: 16,
    n: 160,
    tau: 10,
    nb_evals_log: 13,
    w: 8,
    ot: true,
    t_open: 110,
};
pub const CAT3_GF16_FAST_CT: Params = Params {
    sec: 192,
    base_log: 4,
    ext_log: 8,
    n: 96,
    tau: 26,
    nb_evals_log: 8,
    w: 10,
    ot: false,
    t_open: 0,
};
pub const CAT3_GF16_FAST_OT: Params = Params {
    sec: 192,
    base_log: 4,
    ext_log: 8,
    n: 96,
    tau: 26,
    nb_evals_log: 8,
    w: 10,
    ot: true,
    t_open: 186,
};
pub const CAT3_GF16_SHORT_CT: Params = Params {
    sec: 192,
    base_log: 4,
    ext_log: 16,
    n: 96,
    tau: 18,
    nb_evals_log: 11,
    w: 12,
    ot: false,
    t_open: 0,
};
pub const CAT3_GF16_SHORT_OT: Params = Params {
    sec: 192,
    base_log: 4,
    ext_log: 16,
    n: 96,
    tau: 19,
    nb_evals_log: 11,
    w: 2,
    ot: true,
    t_open: 175,
};
pub const CAT3_GF2_SHORTER_CT: Params = Params {
    sec: 192,
    base_log: 1,
    ext_log: 16,
    n: 240,
    tau: 16,
    nb_evals_log: 12,
    w: 16,
    ot: false,
    t_open: 0,
};
pub const CAT3_GF2_SHORTER_OT: Params = Params {
    sec: 192,
    base_log: 1,
    ext_log: 16,
    n: 240,
    tau: 17,
    nb_evals_log: 12,
    w: 5,
    ot: true,
    t_open: 170,
};
pub const CAT5_GF16_FAST_CT: Params = Params {
    sec: 256,
    base_log: 4,
    ext_log: 8,
    n: 128,
    tau: 35,
    nb_evals_log: 8,
    w: 11,
    ot: false,
    t_open: 0,
};
pub const CAT5_GF16_FAST_OT: Params = Params {
    sec: 256,
    base_log: 4,
    ext_log: 8,
    n: 128,
    tau: 36,
    nb_evals_log: 8,
    w: 4,
    ot: true,
    t_open: 235,
};
pub const CAT5_GF16_SHORT_CT: Params = Params {
    sec: 256,
    base_log: 4,
    ext_log: 16,
    n: 128,
    tau: 25,
    nb_evals_log: 11,
    w: 6,
    ot: false,
    t_open: 0,
};
pub const CAT5_GF16_SHORT_OT: Params = Params {
    sec: 256,
    base_log: 4,
    ext_log: 16,
    n: 128,
    tau: 25,
    nb_evals_log: 11,
    w: 6,
    ot: true,
    t_open: 238,
};
pub const CAT5_GF2_SHORTER_CT: Params = Params {
    sec: 256,
    base_log: 1,
    ext_log: 16,
    n: 320,
    tau: 22,
    nb_evals_log: 12,
    w: 14,
    ot: false,
    t_open: 0,
};
pub const CAT5_GF2_SHORTER_OT: Params = Params {
    sec: 256,
    base_log: 1,
    ext_log: 16,
    n: 320,
    tau: 22,
    nb_evals_log: 12,
    w: 14,
    ot: true,
    t_open: 241,
};
