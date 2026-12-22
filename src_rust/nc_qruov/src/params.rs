//! QR-UOV parameter sets (`qruov_param.h`, `qruov_tau.h`, `qruov.h` of the C library).

/// Length of the public seed in bytes.
pub const SEED_PK_LEN: usize = 16;
/// Length of the secret seed (and of the per-signature seeds) in bytes.
pub const SEED_SK_LEN: usize = 32;

/// A QR-UOV parameter set together with the choice of the public-seed PRG.
/// Everything here is a public constant.
pub trait Params: 'static {
    /// NIST security category (1, 3 or 5).
    const CATEGORY: usize;
    /// Field size `q` (7, 31 or 127; always `2^k - 1`).
    const Q: u32;
    /// Degree `L` of the quotient ring `F_q[x]/(x^L - fc*x^fe - fc0)`.
    const L: usize;
    /// Number of vinegar variables over `F_q`.
    const VQ: usize;
    /// Number of equations (= oil variables) over `F_q`.
    const MQ: usize;
    /// Coefficient `fc` of the defining polynomial.
    const FC: u32;
    /// Coefficient `fc0` of the defining polynomial.
    const FC0: u32;
    /// Exponent `fe` of the defining polynomial.
    const FE: usize;
    /// Bytes drawn to rejection-sample `n1` coefficients.
    const TAU_N1: usize;
    /// Bytes drawn to rejection-sample `n2` coefficients.
    const TAU_N2: usize;
    /// Bytes drawn to rejection-sample `v` coefficients.
    const TAU_V: usize;
    /// Bytes drawn to rejection-sample `m` coefficients.
    const TAU_M: usize;
    /// `true`: the public seed is expanded with AES-128-CTR; `false`: with SHAKE128.
    const AES: bool;
    /// Algorithm name as printed in the header of the upstream KAT files.
    const ALGNAME: &'static str;

    /// Bits of a packed coefficient.
    const Q_LOG: usize = match Self::Q {
        127 => 7,
        31 => 5,
        _ => 3,
    };
    /// Maximal rank deficiency the spec-exact signer accepts.
    const DELTA: usize = match Self::Q {
        127 => 2,
        31 => 3,
        _ => 4,
    };
    /// Number of variables over the ring.
    const N: usize = (Self::VQ + Self::MQ) / Self::L;
    /// Number of vinegar variables over the ring.
    const V: usize = Self::VQ / Self::L;
    /// Number of oil variables over the ring.
    const M: usize = Self::MQ / Self::L;
    /// Coefficients of the upper triangle of a `V x V` ring matrix.
    const N1: usize = Self::L * Self::V * (Self::V + 1) / 2;
    /// Coefficients of a `V x M` ring matrix.
    const N2: usize = Self::L * Self::V * Self::M;
    /// Coefficients of `P3` for one equation.
    const P3_EQ_COEFF_LEN: usize = Self::L * Self::M * (Self::M + 1) / 2;
    /// Coefficients of `P3`.
    const P3_COEFF_LEN: usize = Self::MQ * Self::P3_EQ_COEFF_LEN;
    /// Coefficients of the signature vector.
    const SIG_S_COEFF_LEN: usize = Self::L * Self::N;
    /// Bytes of the packed `P3`.
    const P3_SERIALIZED_LEN: usize = (Self::Q_LOG * Self::P3_COEFF_LEN + 7) >> 3;
    /// Bytes of the packed signature vector.
    const SIG_S_SERIALIZED_LEN: usize = (Self::Q_LOG * Self::SIG_S_COEFF_LEN + 7) >> 3;
    /// Length of the salt in bytes (16, 24 or 32 for category 1, 3 or 5).
    const SALT_LEN: usize = match Self::CATEGORY {
        1 => 16,
        3 => 24,
        _ => 32,
    };
    /// Signature size in bytes.
    const SIG_LEN: usize = Self::SALT_LEN + Self::SIG_S_SERIALIZED_LEN;
    /// Public-key size in bytes.
    const PK_LEN: usize = SEED_PK_LEN + Self::P3_SERIALIZED_LEN;
    /// Secret-key size in bytes.
    const SK_LEN: usize = SEED_SK_LEN;
    /// Index of the coefficient that carries the `F_q` value of a ring element (`perm(0)`).
    const PERM0: usize = Self::FE - 1;
}

/// `QRUOV_perm(t)`.
#[inline(always)]
pub(crate) fn perm<P: Params>(t: usize) -> usize {
    if t < P::FE {
        P::FE - 1 - t
    } else {
        P::L + P::FE - 1 - t
    }
}

macro_rules! qruov_params {
    ($(#[$doc:meta])* $aes:ident, $shake:ident, $cat:expr, $q:expr, $l:expr, $v:expr, $m:expr,
     $fc:expr, $fc0:expr, $fe:expr, $tn1:expr, $tn2:expr, $tv:expr, $tm:expr, $name:expr) => {
        $(#[$doc])*
        /// Public seed expanded with AES-128-CTR.
        pub struct $aes;
        impl Params for $aes {
            const CATEGORY: usize = $cat;
            const Q: u32 = $q;
            const L: usize = $l;
            const VQ: usize = $v;
            const MQ: usize = $m;
            const FC: u32 = $fc;
            const FC0: u32 = $fc0;
            const FE: usize = $fe;
            const TAU_N1: usize = $tn1;
            const TAU_N2: usize = $tn2;
            const TAU_V: usize = $tv;
            const TAU_M: usize = $tm;
            const AES: bool = true;
            const ALGNAME: &'static str = concat!($name, "aes");
        }
        $(#[$doc])*
        /// Public seed expanded with SHAKE128.
        pub struct $shake;
        impl Params for $shake {
            const CATEGORY: usize = $cat;
            const Q: u32 = $q;
            const L: usize = $l;
            const VQ: usize = $v;
            const MQ: usize = $m;
            const FC: u32 = $fc;
            const FC0: u32 = $fc0;
            const FE: usize = $fe;
            const TAU_N1: usize = $tn1;
            const TAU_N2: usize = $tn2;
            const TAU_V: usize = $tv;
            const TAU_M: usize = $tm;
            const AES: bool = false;
            const ALGNAME: &'static str = concat!($name, "shake");
        }
    };
}

qruov_params!(
    /// qruov1q127L3v156m54.
    Q127L3Aes,
    Q127L3Shake,
    1,
    127,
    3,
    156,
    54,
    1,
    1,
    1,
    4267,
    2916,
    192,
    82,
    "qruov1q127l3v156m54"
);
qruov_params!(
    /// qruov1q127L10v540m60.
    Q127L10Aes,
    Q127L10Shake,
    1,
    127,
    10,
    540,
    60,
    2,
    1,
    3,
    15135,
    3357,
    594,
    89,
    "qruov1q127l10v540m60"
);
qruov_params!(
    /// qruov1q31L3v165m60.
    Q31L3Aes,
    Q31L3Shake,
    1,
    31,
    3,
    165,
    60,
    1,
    1,
    1,
    4959,
    3571,
    226,
    104,
    "qruov1q31l3v165m60"
);
qruov_params!(
    /// qruov1q31L10v600m70.
    Q31L10Aes,
    Q31L10Shake,
    1,
    31,
    10,
    600,
    70,
    5,
    1,
    3,
    19242,
    4518,
    704,
    116,
    "qruov1q31l10v600m70"
);
qruov_params!(
    /// qruov1q7L10v740m100.
    Q7L10Aes,
    Q7L10Shake,
    1,
    7,
    10,
    740,
    100,
    2,
    1,
    1,
    32629,
    8947,
    1024,
    201,
    "qruov1q7l10v740m100"
);
qruov_params!(
    /// qruov3q127L3v228m78 (NIST category 3).
    C3Q127L3Aes,
    C3Q127L3Shake,
    3,
    127,
    3,
    228,
    78,
    1,
    1,
    1,
    9020,
    6123,
    283,
    120,
    "qruov3q127l3v228m78"
);
qruov_params!(
    /// qruov3q127L10v820m90 (NIST category 3).
    C3Q127L10Aes,
    C3Q127L10Shake,
    3,
    127,
    10,
    820,
    90,
    2,
    1,
    3,
    34603,
    7600,
    902,
    134,
    "qruov3q127l10v820m90"
);
qruov_params!(
    /// qruov3q31L3v246m87 (NIST category 3).
    C3Q31L3Aes,
    C3Q31L3Shake,
    3,
    31,
    3,
    246,
    87,
    1,
    1,
    1,
    10878,
    7655,
    338,
    154,
    "qruov3q31l3v246m87"
);
qruov_params!(
    /// qruov3q31L10v890m100 (NIST category 3).
    C3Q31L10Aes,
    C3Q31L10Shake,
    3,
    31,
    10,
    890,
    100,
    5,
    1,
    3,
    41974,
    9507,
    1046,
    169,
    "qruov3q31l10v890m100"
);
qruov_params!(
    /// qruov3q7L10v1100m140 (NIST category 3).
    C3Q7L10Aes,
    C3Q7L10Shake,
    3,
    7,
    10,
    1100,
    140,
    2,
    1,
    1,
    71432,
    18461,
    1526,
    289,
    "qruov3q7l10v1100m140"
);
qruov_params!(
    /// qruov5q127L3v306m105 (NIST category 5).
    C5Q127L3Aes,
    C5Q127L3Shake,
    5,
    127,
    3,
    306,
    105,
    1,
    1,
    1,
    16144,
    11018,
    380,
    162,
    "qruov5q127l3v306m105"
);
qruov_params!(
    /// qruov5q127L10v1040m110 (NIST category 5).
    C5Q127L10Aes,
    C5Q127L10Shake,
    5,
    127,
    10,
    1040,
    110,
    2,
    1,
    3,
    55473,
    11760,
    1148,
    168,
    "qruov5q127l10v1040m110"
);
qruov_params!(
    /// qruov5q31L3v324m114 (NIST category 5).
    C5Q31L3Aes,
    C5Q31L3Shake,
    5,
    31,
    3,
    324,
    114,
    1,
    1,
    1,
    18738,
    13145,
    447,
    203,
    "qruov5q31l3v324m114"
);
qruov_params!(
    /// qruov5q31L10v1120m120 (NIST category 5).
    C5Q31L10Aes,
    C5Q31L10Shake,
    5,
    31,
    10,
    1120,
    120,
    5,
    1,
    3,
    66236,
    14326,
    1324,
    210,
    "qruov5q31l10v1120m120"
);
qruov_params!(
    /// qruov5q7L10v1490m190 (NIST category 5).
    C5Q7L10Aes,
    C5Q7L10Shake,
    5,
    7,
    10,
    1490,
    190,
    2,
    1,
    1,
    130305,
    33694,
    2065,
    391,
    "qruov5q7l10v1490m190"
);
