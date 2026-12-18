//! The four MAYO parameter sets (`mayo_constants.h` of the C library).

/// A MAYO parameter set. All fields are public constants of the scheme.
#[derive(Debug)]
pub struct Params {
    /// Name of the set.
    pub name: &'static str,
    /// Number of variables.
    pub n: usize,
    /// Number of equations.
    pub m: usize,
    /// Number of 64-bit limbs of a nibble-packed vector of `m` field elements.
    pub m_vec_limbs: usize,
    /// Dimension of the oil space.
    pub o: usize,
    /// `n - o`.
    pub v: usize,
    /// Whipping parameter.
    pub k: usize,
    /// Bytes of an encoded vector of `m` elements.
    pub m_bytes: usize,
    /// Bytes of the encoded oil space.
    pub o_bytes: usize,
    /// Bytes of an encoded vinegar vector.
    pub v_bytes: usize,
    /// Bytes of the encoded randomizer `r`.
    pub r_bytes: usize,
    /// Bytes of the packed `P1`.
    pub p1_bytes: usize,
    /// Bytes of the packed `P2`.
    pub p2_bytes: usize,
    /// Bytes of the compact secret key.
    pub csk_bytes: usize,
    /// Bytes of the compact public key.
    pub cpk_bytes: usize,
    /// Bytes of a signature.
    pub sig_bytes: usize,
    /// The four low coefficients of the reduction polynomial `f(z)`.
    pub f_tail: [u8; 4],
    /// Whipping schedule: `(row, column)` of label `l` at `[2l], [2l+1]`.
    pub whip_pos: &'static [u8],
    /// Bytes of the salt.
    pub salt_bytes: usize,
    /// Bytes of the message digest.
    pub digest_bytes: usize,
    /// Bytes of the public seed.
    pub pk_seed_bytes: usize,
    /// Bytes of the secret seed.
    pub sk_seed_bytes: usize,
}

impl Params {
    pub(crate) const fn a_cols(&self) -> usize {
        self.k * self.o + 1
    }
    pub(crate) const fn p1_limbs(&self) -> usize {
        self.v * (self.v + 1) / 2 * self.m_vec_limbs
    }
    pub(crate) const fn p2_limbs(&self) -> usize {
        self.v * self.o * self.m_vec_limbs
    }
    pub(crate) const fn p3_limbs(&self) -> usize {
        self.o * (self.o + 1) / 2 * self.m_vec_limbs
    }
}

const F_TAIL_64: [u8; 4] = [8, 0, 2, 8];
const F_TAIL_80: [u8; 4] = [2, 0, 4, 2];
const F_TAIL_108: [u8; 4] = [8, 0, 1, 7];
const F_TAIL_142: [u8; 4] = [4, 0, 8, 1];

#[rustfmt::skip]
static WHIP_POS_5: [u8; 30] = [
    1,1, 3,2, 4,1, 2,0, 3,0, 4,2, 4,0, 4,4,
    2,2, 4,3, 3,1, 0,0, 3,3, 1,0, 2,1,
];

#[rustfmt::skip]
static WHIP_POS_10: [u8; 110] = [
    5,1, 6,4, 8,5, 8,8, 9,2, 8,0, 1,1, 2,0,
    7,2, 9,7, 0,0, 6,1, 6,0, 5,5, 7,1, 3,3,
    3,2, 7,5, 9,4, 4,1, 7,6, 8,2, 4,4, 8,3,
    5,0, 1,0, 5,3, 9,0, 9,9, 8,7, 5,2, 9,8,
    7,0, 5,4, 9,3, 7,4, 6,6, 8,1, 7,7, 4,3,
    4,0, 8,4, 4,2, 9,6, 3,0, 2,1, 6,5, 9,5,
    6,3, 8,6, 3,1, 2,2, 9,1, 6,2, 7,3,
];

#[rustfmt::skip]
static WHIP_POS_11: [u8; 132] = [
    5,4, 9,6, 10,8, 8,5, 4,0, 4,3, 2,2, 5,0,
    10,5, 9,8, 7,3, 3,1, 9,1, 1,0, 7,0, 3,2,
    6,2, 10,6, 3,3, 5,1, 10,1, 5,3, 5,5, 10,4,
    9,3, 8,8, 7,7, 6,5, 6,3, 7,4, 8,6, 10,3,
    3,0, 10,10, 7,2, 0,0, 8,1, 6,6, 4,4, 2,0,
    6,0, 10,7, 2,1, 8,0, 8,2, 7,6, 9,2, 5,2,
    9,5, 7,1, 10,2, 8,3, 8,7, 9,9, 8,4, 1,1,
    6,4, 4,2, 6,1, 9,7, 9,4, 7,5, 9,0, 4,1,
    10,0, 10,9,
];

#[rustfmt::skip]
static WHIP_POS_12: [u8; 156] = [
    5,0, 9,5, 7,4, 11,9, 8,4, 6,3, 6,4, 1,1,
    10,3, 9,1, 7,2, 10,2, 7,0, 11,10, 6,6, 11,1,
    4,3, 9,3, 7,3, 11,2, 9,0, 10,5, 6,5, 8,5,
    4,0, 6,0, 3,2, 5,4, 9,9, 7,6, 1,0, 6,1,
    11,0, 8,8, 9,2, 8,1, 10,8, 2,1, 11,4, 10,7,
    8,2, 4,4, 8,3, 4,1, 8,6, 5,2, 10,9, 7,1,
    11,5, 7,5, 10,10, 9,4, 2,0, 3,0, 6,2, 3,1,
    11,7, 10,0, 7,7, 9,7, 5,3, 3,3, 0,0, 5,5,
    2,2, 9,6, 11,11, 8,7, 10,4, 10,1, 5,1, 8,0,
    11,6, 9,8, 11,8, 11,3, 4,2, 10,6,
];

/// MAYO-1 (NIST level 1).
pub static MAYO_1: Params = Params {
    name: "MAYO_1",
    n: 88,
    m: 80,
    m_vec_limbs: 5,
    o: 8,
    v: 80,
    k: 10,
    m_bytes: 40,
    o_bytes: 320,
    v_bytes: 40,
    r_bytes: 40,
    p1_bytes: 129600,
    p2_bytes: 25600,
    csk_bytes: 24,
    cpk_bytes: 1456,
    sig_bytes: 464,
    f_tail: F_TAIL_80,
    whip_pos: &WHIP_POS_10,
    salt_bytes: 24,
    digest_bytes: 32,
    pk_seed_bytes: 16,
    sk_seed_bytes: 24,
};

/// MAYO-2 (NIST level 1).
pub static MAYO_2: Params = Params {
    name: "MAYO_2",
    n: 86,
    m: 64,
    m_vec_limbs: 4,
    o: 13,
    v: 73,
    k: 5,
    m_bytes: 32,
    o_bytes: 475,
    v_bytes: 37,
    r_bytes: 33,
    p1_bytes: 86432,
    p2_bytes: 30368,
    csk_bytes: 24,
    cpk_bytes: 2928,
    sig_bytes: 239,
    f_tail: F_TAIL_64,
    whip_pos: &WHIP_POS_5,
    salt_bytes: 24,
    digest_bytes: 32,
    pk_seed_bytes: 16,
    sk_seed_bytes: 24,
};

/// MAYO-3 (NIST level 3).
pub static MAYO_3: Params = Params {
    name: "MAYO_3",
    n: 118,
    m: 108,
    m_vec_limbs: 7,
    o: 10,
    v: 108,
    k: 11,
    m_bytes: 54,
    o_bytes: 540,
    v_bytes: 54,
    r_bytes: 55,
    p1_bytes: 317844,
    p2_bytes: 58320,
    csk_bytes: 32,
    cpk_bytes: 2986,
    sig_bytes: 681,
    f_tail: F_TAIL_108,
    whip_pos: &WHIP_POS_11,
    salt_bytes: 32,
    digest_bytes: 48,
    pk_seed_bytes: 16,
    sk_seed_bytes: 32,
};

/// MAYO-5 (NIST level 5).
pub static MAYO_5: Params = Params {
    name: "MAYO_5",
    n: 154,
    m: 142,
    m_vec_limbs: 9,
    o: 12,
    v: 142,
    k: 12,
    m_bytes: 71,
    o_bytes: 852,
    v_bytes: 71,
    r_bytes: 72,
    p1_bytes: 720863,
    p2_bytes: 120984,
    csk_bytes: 40,
    cpk_bytes: 5554,
    sig_bytes: 964,
    f_tail: F_TAIL_142,
    whip_pos: &WHIP_POS_12,
    salt_bytes: 40,
    digest_bytes: 64,
    pk_seed_bytes: 16,
    sk_seed_bytes: 40,
};
