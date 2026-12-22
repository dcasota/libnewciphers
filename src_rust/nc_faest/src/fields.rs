//! Binary field arithmetic (`fields.c`): GF(2^8), GF(2^128), GF(2^192), GF(2^256), the
//! three-fold extensions GF(2^384), GF(2^576), GF(2^768) used by the leaf hash, and the F_2
//! matrix / polynomial helpers of the VOLE multiplication tables.
//!
//! All multiplications are the masked shift-and-add loops of the reference implementation:
//! no branches and no table lookups that depend on the operands.

use crate::consts;

/// An element of GF(2^lambda), little-endian limbs; unused high limbs are zero.
pub(crate) type Bf = [u64; 4];

pub(crate) const BF_ZERO: Bf = [0; 4];
pub(crate) const BF_ONE: Bf = [1, 0, 0, 0];

// GF(2^8) with X^8 + X^4 + X^3 + X + 1
const BF8_MODULUS: u8 = 0x1b;
// GF(2^128) and GF(2^192) with X^n + X^7 + X^2 + X + 1
const BF128_MODULUS: u64 = (1 << 7) | (1 << 2) | (1 << 1) | 1;
const BF192_MODULUS: u64 = (1 << 7) | (1 << 2) | (1 << 1) | 1;
// GF(2^256) with X^256 + X^10 + X^5 + X^2 + 1
const BF256_MODULUS: u64 = (1 << 10) | (1 << 5) | (1 << 2) | 1;
// GF(2^384) with X^384 + X^12 + X^3 + X^2 + 1
const BF384_MODULUS: u64 = (1 << 12) | (1 << 3) | (1 << 2) | 1;
// GF(2^576) with X^576 + X^13 + X^4 + X^3 + 1
const BF576_MODULUS: u64 = (1 << 13) | (1 << 4) | (1 << 3) | 1;
// GF(2^768) with X^768 + X^19 + X^17 + X^4 + 1
const BF768_MODULUS: u64 = (1 << 19) | (1 << 17) | (1 << 4) | 1;

// ---------------------------------------------------------------- GF(2^8)

pub(crate) fn bf8_mul(mut lhs: u8, rhs: u8) -> u8 {
    let mut result = 0u8.wrapping_sub(rhs & 1) & lhs;
    for idx in 1..8 {
        let mask = 0u8.wrapping_sub((lhs >> 7) & 1);
        lhs = (lhs << 1) ^ (mask & BF8_MODULUS);
        result ^= 0u8.wrapping_sub((rhs >> idx) & 1) & lhs;
    }
    result
}

pub(crate) fn bf8_square(lhs: u8) -> u8 {
    bf8_mul(lhs, lhs)
}

/// Inversion as x^254 (0 maps to 0); no table, no branch.
pub(crate) fn bf8_inv(x: u8) -> u8 {
    let t2 = bf8_square(x);
    let t3 = bf8_mul(x, t2);
    let t5 = bf8_mul(t3, t2);
    let t7 = bf8_mul(t5, t2);
    let t14 = bf8_square(t7);
    let t28 = bf8_square(t14);
    let t56 = bf8_square(t28);
    let t63 = bf8_mul(t56, t7);
    let t126 = bf8_square(t63);
    let t252 = bf8_square(t126);
    bf8_mul(t252, t2)
}

// ---------------------------------------------------------------- generic shift-and-add

/// `a * b` in GF(2)[X] / (X^(64 N) + modulus), where `b` has `bbits` bits.
#[inline(always)]
fn mul_core<const N: usize>(a: &[u64; N], b: &[u64], bbits: usize, modulus: u64) -> [u64; N] {
    let mut tmp = *a;
    let mut dst = [0u64; N];
    let m0 = 0u64.wrapping_sub(b[0] & 1);
    for i in 0..N {
        dst[i] = tmp[i] & m0;
    }
    for idx in 1..bbits {
        let mask = 0u64.wrapping_sub(tmp[N - 1] >> 63);
        for i in (1..N).rev() {
            tmp[i] = (tmp[i] << 1) | (tmp[i - 1] >> 63);
        }
        tmp[0] = (tmp[0] << 1) ^ (mask & modulus);
        let bm = 0u64.wrapping_sub((b[idx / 64] >> (idx % 64)) & 1);
        for i in 0..N {
            dst[i] ^= tmp[i] & bm;
        }
    }
    dst
}

#[inline(never)]
fn mul_128(a: &Bf, b: &[u64], bbits: usize) -> Bf {
    let r = mul_core::<2>(&[a[0], a[1]], b, bbits, BF128_MODULUS);
    [r[0], r[1], 0, 0]
}

#[inline(never)]
fn mul_192(a: &Bf, b: &[u64], bbits: usize) -> Bf {
    let r = mul_core::<3>(&[a[0], a[1], a[2]], b, bbits, BF192_MODULUS);
    [r[0], r[1], r[2], 0]
}

#[inline(never)]
fn mul_256(a: &Bf, b: &[u64], bbits: usize) -> Bf {
    mul_core::<4>(a, b, bbits, BF256_MODULUS)
}

#[inline(always)]
pub(crate) fn bf_add(a: &Bf, b: &Bf) -> Bf {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}

#[inline(always)]
pub(crate) fn bf_add_assign(a: &mut Bf, b: &Bf) {
    a[0] ^= b[0];
    a[1] ^= b[1];
    a[2] ^= b[2];
    a[3] ^= b[3];
}

/// `a` if the low bit of `bit` is 1, zero otherwise (mask, no branch).
#[inline(always)]
pub(crate) fn bf_mul_bit(a: &Bf, bit: u8) -> Bf {
    let m = 0u64.wrapping_sub((bit & 1) as u64);
    [a[0] & m, a[1] & m, a[2] & m, a[3] & m]
}

#[inline(always)]
pub(crate) fn bf_from_bit(bit: u8) -> Bf {
    [(bit & 1) as u64, 0, 0, 0]
}

/// The field GF(2^lambda) together with the constants the OWF proof needs.
pub(crate) struct Gf {
    /// Number of 64-bit limbs.
    pub n: usize,
    /// Element size in bytes.
    pub bytes: usize,
    alpha: &'static [[u64; 4]; 7],
    /// The constants `bfSSS_c` of the S-box evaluation.
    pub c: &'static [[u64; 4]; 9],
    /// ByteCombine(2).
    pub bc2: Bf,
}

pub(crate) static GF128: Gf = Gf {
    n: 2,
    bytes: 16,
    alpha: &consts::ALPHA_128,
    c: &consts::C_128,
    bc2: consts::BC2_128[0],
};
pub(crate) static GF192: Gf = Gf {
    n: 3,
    bytes: 24,
    alpha: &consts::ALPHA_192,
    c: &consts::C_192,
    bc2: consts::BC2_192[0],
};
pub(crate) static GF256: Gf = Gf {
    n: 4,
    bytes: 32,
    alpha: &consts::ALPHA_256,
    c: &consts::C_256,
    bc2: consts::BC2_256[0],
};

impl Gf {
    pub fn for_lambda(lambda: usize) -> &'static Gf {
        match lambda {
            256 => &GF256,
            192 => &GF192,
            _ => &GF128,
        }
    }

    pub fn load(&self, src: &[u8]) -> Bf {
        let mut r = BF_ZERO;
        for (i, limb) in r.iter_mut().enumerate().take(self.n) {
            *limb = u64::from_le_bytes(src[8 * i..8 * i + 8].try_into().expect("8 bytes"));
        }
        r
    }

    pub fn store(&self, dst: &mut [u8], x: &Bf) {
        for i in 0..self.n {
            dst[8 * i..8 * i + 8].copy_from_slice(&x[i].to_le_bytes());
        }
    }

    #[inline]
    pub fn mul(&self, a: &Bf, b: &Bf) -> Bf {
        match self.n {
            2 => mul_128(a, b, 128),
            3 => mul_192(a, b, 192),
            _ => mul_256(a, b, 256),
        }
    }

    #[inline]
    pub fn square(&self, a: &Bf) -> Bf {
        self.mul(a, a)
    }

    /// Multiplication by an element of GF(2^64) embedded as a polynomial of degree < 64.
    #[inline]
    pub fn mul_64(&self, a: &Bf, b: u64) -> Bf {
        let b = [b];
        match self.n {
            2 => mul_128(a, &b, 64),
            3 => mul_192(a, &b, 64),
            _ => mul_256(a, &b, 64),
        }
    }

    /// ByteCombine: `x[0] + sum_i x[i] * alpha^i`.
    pub fn byte_combine(&self, x: &[Bf]) -> Bf {
        let mut dst = x[0];
        for i in 1..8 {
            let tmp = self.mul(&x[i], &self.alpha[i - 1]);
            bf_add_assign(&mut dst, &tmp);
        }
        dst
    }

    /// ByteCombine of the bits of `x` (masked additions of the constants).
    pub fn byte_combine_bits(&self, x: u8) -> Bf {
        let mut dst = bf_from_bit(x);
        for i in 1..8 {
            let tmp = bf_mul_bit(&self.alpha[i - 1], x >> i);
            bf_add_assign(&mut dst, &tmp);
        }
        dst
    }

    pub fn byte_combine_sq(&self, x: &[Bf]) -> Bf {
        let tmp = sq_bit(x);
        self.byte_combine(&tmp)
    }
}

/// Bit-wise squaring in GF(2^8) applied to eight tags.
pub(crate) fn sq_bit(i: &[Bf]) -> [Bf; 8] {
    let mut o = [BF_ZERO; 8];
    o[7] = bf_add(&i[6], &i[7]);
    o[0] = bf_add(&i[0], &i[4]);
    bf_add_assign(&mut o[0], &i[6]);
    o[1] = bf_add(&i[4], &o[7]);
    o[2] = bf_add(&i[1], &i[5]);
    o[3] = bf_add(&o[1], &i[5]);
    o[4] = bf_add(&i[2], &i[4]);
    bf_add_assign(&mut o[4], &i[7]);
    o[5] = bf_add(&i[5], &i[6]);
    o[6] = bf_add(&i[3], &i[5]);
    o
}

pub(crate) fn sq_bit_inplace(tag: &mut [Bf; 8]) {
    *tag = sq_bit(&tag[..]);
}

// ---------------------------------------------------------------- leaf hash fields

fn load_limbs<const N: usize>(src: &[u8]) -> [u64; N] {
    let mut r = [0u64; N];
    for (i, limb) in r.iter_mut().enumerate() {
        *limb = u64::from_le_bytes(src[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    }
    r
}

fn leaf_hash_n<const N3: usize>(
    h: &mut [u8],
    uhash: &[u8],
    x: &[u8],
    lambda_bytes: usize,
    modulus: u64,
) {
    let mut x0 = [0u64; 4];
    for i in 0..lambda_bytes / 8 {
        x0[i] = u64::from_le_bytes(x[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    }
    let u: [u64; N3] = load_limbs(uhash);
    let x1: [u64; N3] = load_limbs(&x[lambda_bytes..]);
    let mut r = mul_core::<N3>(&u, &x0, lambda_bytes * 8, modulus);
    for i in 0..N3 {
        r[i] ^= x1[i];
        h[8 * i..8 * i + 8].copy_from_slice(&r[i].to_le_bytes());
    }
    nc_common::ct::wipe(&mut x0);
    nc_common::ct::wipe(&mut r);
}

/// LeafHash: `h = uhash * x0 + x1` in GF(2^(3 lambda)), with `x = x0 || x1` (4 lambda bits).
pub(crate) fn leaf_hash(h: &mut [u8], uhash: &[u8], x: &[u8], lambda: usize) {
    match lambda {
        256 => leaf_hash_n::<12>(h, uhash, x, 32, BF768_MODULUS),
        192 => leaf_hash_n::<9>(h, uhash, x, 24, BF576_MODULUS),
        _ => leaf_hash_n::<6>(h, uhash, x, 16, BF384_MODULUS),
    }
}

// ---------------------------------------------------------------- F_2 helpers

#[inline]
pub(crate) fn bit_word_mask(bits: usize) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Parity of a 64-bit word (xor fold, no table).
#[inline]
pub(crate) fn parity64(mut x: u64) -> u8 {
    x ^= x >> 32;
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    (x & 1) as u8
}

/// Word `word_idx` of the first `rows` bits of `src` (little-endian, masked).
fn load_src_word(src: &[u8], word_idx: usize, rows: usize) -> u64 {
    let remaining_bits = rows - word_idx * 64;
    let start = word_idx * 8;
    let n = if remaining_bits >= 64 {
        8
    } else {
        remaining_bits.div_ceil(8)
    };
    let mut b = [0u8; 8];
    b[..n].copy_from_slice(&src[start..start + n]);
    u64::from_le_bytes(b) & bit_word_mask(remaining_bits)
}

fn xor_dst_word(dst: &mut [u8], word_idx: usize, dst_bits: usize, value: u64) {
    let word_bit_offset = word_idx * 64;
    // public: depends only on lengths
    if word_bit_offset >= dst_bits {
        return;
    }
    let remaining_bits = dst_bits - word_bit_offset;
    let word_bits = remaining_bits.min(64);
    let word_bytes = word_bits.div_ceil(8);
    let v = (value & bit_word_mask(word_bits)).to_le_bytes();
    for (d, s) in dst[word_idx * 8..word_idx * 8 + word_bytes]
        .iter_mut()
        .zip(v.iter())
    {
        *d ^= *s;
    }
}

/// `dst[col] = <src, table[col]>` over F_2 for `col < columns`; `src` has `rows` bits.
pub(crate) fn bf2_matrix_mul_tbl(
    dst: &mut [u8],
    src: &[u8],
    table: &[u64],
    rows: usize,
    columns: usize,
    table_words: usize,
) {
    let row_words = rows.div_ceil(64);
    let mut s = [0u64; 12];
    for (w, sw) in s.iter_mut().enumerate().take(row_words) {
        *sw = load_src_word(src, w, rows);
    }
    for col in 0..columns {
        let mut acc = 0u64;
        for w in 0..row_words {
            acc ^= s[w] & table[col * table_words + w];
        }
        let bit = parity64(acc);
        let m = col % 8;
        dst[col / 8] = (dst[col / 8] & !(1u8 << m)) | (bit << m);
    }
    nc_common::ct::wipe(&mut s);
}

fn xor_shifted_table(
    dst: &mut [u8],
    dst_bits: usize,
    table: &[u64],
    table_bits: usize,
    shift: usize,
    mask: u64,
) {
    let table_words = table_bits.div_ceil(64);
    let dst_word_idx = shift / 64;
    let dst_bit_offset = shift % 64;
    let mut carry = 0u64;
    for (i, &table_word) in table.iter().enumerate().take(table_words) {
        let mut shifted = table_word;
        if dst_bit_offset != 0 {
            shifted = (table_word << dst_bit_offset) | carry;
            carry = table_word >> (64 - dst_bit_offset);
        }
        xor_dst_word(dst, dst_word_idx + i, dst_bits, shifted & mask);
    }
    if dst_bit_offset != 0 {
        xor_dst_word(dst, dst_word_idx + table_words, dst_bits, carry & mask);
    }
}

/// `dst ^= src * table` in F_2[X] (`src` has `src_bits` bits, the public `table` `table_bits`).
pub(crate) fn bf2_poly_mul(
    dst: &mut [u8],
    src: &[u8],
    src_bits: usize,
    table: &[u64],
    table_bits: usize,
) {
    let src_words = src_bits.div_ceil(64);
    let dst_bits = src_bits + table_bits - 1;
    for w in 0..src_words {
        let src_word = load_src_word(src, w, src_bits);
        let src_word_bits = (src_bits - w * 64).min(64);
        for b in 0..src_word_bits {
            let src_mask = 0u64.wrapping_sub((src_word >> b) & 1);
            xor_shifted_table(dst, dst_bits, table, table_bits, w * 64 + b, src_mask);
        }
    }
}

/// `dst = src mod table` in F_2[X] (`table` has `table_bits` bits, top bit set).
pub(crate) fn bf2_poly_reduce(
    dst: &mut [u8],
    src: &[u8],
    src_bits: usize,
    table: &[u64],
    table_bits: usize,
) {
    let src_bytes = src_bits.div_ceil(8);
    dst[..src_bytes].copy_from_slice(&src[..src_bytes]);
    let mut i = src_bits;
    while i >= table_bits {
        let bit = (dst[(i - 1) / 8] >> ((i - 1) % 8)) & 1;
        let mask = 0u64.wrapping_sub(bit as u64);
        xor_shifted_table(dst, src_bits, table, table_bits, i - table_bits, mask);
        i -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bf8_inverse() {
        for x in 1..=255u8 {
            assert_eq!(bf8_mul(x, bf8_inv(x)), 1);
        }
        assert_eq!(bf8_inv(0), 0);
    }

    #[test]
    fn field_axioms() {
        for gf in [&GF128, &GF192, &GF256] {
            let mut a = BF_ZERO;
            let mut b = BF_ZERO;
            let mut c = BF_ZERO;
            for i in 0..gf.n {
                a[i] = 0x0123_4567_89ab_cdef_u64.wrapping_mul(2 * i as u64 + 3);
                b[i] = 0xfedc_ba98_7654_3210_u64.wrapping_mul(2 * i as u64 + 5);
                c[i] = 0x0f1e_2d3c_4b5a_6978_u64.wrapping_mul(2 * i as u64 + 7);
            }
            assert_eq!(gf.mul(&a, &BF_ONE), a);
            assert_eq!(gf.mul(&a, &b), gf.mul(&b, &a));
            assert_eq!(gf.mul(&gf.mul(&a, &b), &c), gf.mul(&a, &gf.mul(&b, &c)));
            assert_eq!(
                gf.mul(&a, &bf_add(&b, &c)),
                bf_add(&gf.mul(&a, &b), &gf.mul(&a, &c))
            );
            assert_eq!(gf.mul_64(&a, b[0]), gf.mul(&a, &[b[0], 0, 0, 0]));
            // ByteCombine is a ring homomorphism GF(2^8) -> GF(2^lambda)
            let (x, y) = (0x57u8, 0x83u8);
            assert_eq!(
                gf.mul(&gf.byte_combine_bits(x), &gf.byte_combine_bits(y)),
                gf.byte_combine_bits(bf8_mul(x, y))
            );
            assert_eq!(gf.byte_combine_bits(2), gf.bc2);
        }
    }
}
