//! Parameter sets (`parameters.h` and `instances.c` of the reference implementation).

use crate::tables::{self, Tables};

/// AES block size and IV size in bytes.
pub(crate) const IV_SIZE: usize = 16;
/// Degree of the zero-knowledge hash.
pub(crate) const D_ZK: usize = 7;
/// Number of masks.
pub(crate) const N_MASK: usize = 10;
/// `ceil(N_MASK / 8)`.
pub(crate) const N_MASK_BYTES: usize = N_MASK.div_ceil(8);
/// Largest number of VOLE instances.
pub(crate) const MAX_TAU: usize = 33;

/// One FAEST parameter set (`faest_paramset_t`).
pub(crate) struct Params {
    pub lambda: usize,
    pub tau: usize,
    pub w_grind: usize,
    pub t_open: usize,
    pub ell: usize,
    pub k: usize,
    pub tau1: usize,
    pub l: usize,
    pub nst: usize,
    pub ske: usize,
    pub r: usize,
    pub lke: usize,
    pub lenc: usize,
    pub sig_size: usize,
    pub owf_input_size: usize,
    pub owf_output_size: usize,
    pub n_mult: usize,
    pub tables: &'static Tables,
}

impl Params {
    /// EM instances have no key-expansion constraints.
    #[inline]
    pub fn is_em(&self) -> bool {
        self.ske == 0
    }
    #[inline]
    pub fn lambda_bytes(&self) -> usize {
        self.lambda / 8
    }
    pub fn pk_size(&self) -> usize {
        self.owf_input_size + self.owf_output_size
    }
    pub fn sk_size(&self) -> usize {
        self.owf_input_size + self.lambda / 8
    }
}

#[allow(clippy::too_many_arguments)]
const fn make(
    lambda: usize,
    tau: usize,
    w_grind: usize,
    t_open: usize,
    ell: usize,
    nst: usize,
    ske: usize,
    r: usize,
    lke: usize,
    lenc: usize,
    sig_size: usize,
    owf_input_size: usize,
    owf_output_size: usize,
    n_mult: usize,
    tables: &'static Tables,
) -> Params {
    let tau1 = (lambda - w_grind) % tau;
    let tau0 = tau - tau1;
    let k = (lambda - w_grind) / tau + 1;
    let l = tau1 * (1 << k) + tau0 * (1 << (k - 1));
    Params {
        lambda,
        tau,
        w_grind,
        t_open,
        ell,
        k,
        tau1,
        l,
        nst,
        ske,
        r,
        lke,
        lenc,
        sig_size,
        owf_input_size,
        owf_output_size,
        n_mult,
        tables,
    }
}

//                                         lambda tau w  T_open ell  Nst Ske R  Lke  Lenc  sig   in  out n_mult
pub(crate) static FAEST_128S: Params = make(
    128,
    11,
    7,
    102,
    960,
    4,
    40,
    10,
    448,
    512,
    4066,
    16,
    16,
    312,
    &tables::t128s::TABLES,
);
pub(crate) static FAEST_128F: Params = make(
    128,
    17,
    8,
    108,
    960,
    4,
    40,
    10,
    448,
    512,
    5170,
    16,
    16,
    312,
    &tables::t128f::TABLES,
);
pub(crate) static FAEST_192S: Params = make(
    192,
    16,
    12,
    162,
    1728,
    4,
    32,
    12,
    448,
    640,
    9410,
    16,
    32,
    504,
    &tables::t192s::TABLES,
);
pub(crate) static FAEST_192F: Params = make(
    192,
    24,
    8,
    163,
    1728,
    4,
    32,
    12,
    448,
    640,
    11738,
    16,
    32,
    504,
    &tables::t192f::TABLES,
);
pub(crate) static FAEST_256S: Params = make(
    256,
    22,
    6,
    225,
    2208,
    4,
    52,
    14,
    672,
    768,
    16626,
    16,
    32,
    696,
    &tables::t256s::TABLES,
);
pub(crate) static FAEST_256F: Params = make(
    256,
    33,
    8,
    229,
    2208,
    4,
    52,
    14,
    672,
    768,
    20856,
    16,
    32,
    704,
    &tables::t256f::TABLES,
);
pub(crate) static FAEST_EM_128S: Params = make(
    128,
    11,
    7,
    103,
    640,
    4,
    0,
    10,
    128,
    512,
    3466,
    16,
    16,
    312,
    &tables::t128s::TABLES,
);
pub(crate) static FAEST_EM_128F: Params = make(
    128,
    17,
    8,
    105,
    640,
    4,
    0,
    10,
    128,
    512,
    4170,
    16,
    16,
    312,
    &tables::t128f::TABLES,
);
pub(crate) static FAEST_EM_192S: Params = make(
    192,
    16,
    8,
    162,
    1152,
    6,
    0,
    12,
    192,
    960,
    7874,
    24,
    24,
    504,
    &tables::tem_192s::TABLES,
);
pub(crate) static FAEST_EM_192F: Params = make(
    192,
    25,
    8,
    171,
    1152,
    6,
    0,
    12,
    192,
    960,
    9818,
    24,
    24,
    504,
    &tables::tem_192f::TABLES,
);
pub(crate) static FAEST_EM_256S: Params = make(
    256,
    22,
    6,
    218,
    1792,
    8,
    0,
    14,
    256,
    1536,
    14554,
    32,
    32,
    696,
    &tables::t256s::TABLES,
);
pub(crate) static FAEST_EM_256F: Params = make(
    256,
    33,
    8,
    229,
    1792,
    8,
    0,
    14,
    256,
    1536,
    18084,
    32,
    32,
    704,
    &tables::t256f::TABLES,
);
