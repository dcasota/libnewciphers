//! Arithmetic in GF(2^128), GF(2^192) and GF(2^256) (the field F_lambda of SDitH).
//!
//! Elements are little-endian bit strings (`lambda / 8` bytes, bit `i` = coefficient of `X^i`),
//! held as up to four 64-bit limbs. The moduli are those of the C code:
//! `X^128 + X^7 + X^2 + X + 1`, `X^192 + X^7 + X^2 + X + 1`, `X^256 + X^10 + X^5 + X^2 + 1`.
//!
//! Multiplication is word level and constant time: carry-less limb products built from
//! BearSSL's `bmul32` (integer multiplies, masks and xors only) followed by sparse shift-xor
//! reduction. No branch or memory access depends on the operands.

/// A field element (only the first `Field::n` limbs are used, the others are zero).
pub(crate) type Fe = [u64; 4];

pub(crate) const FE_ZERO: Fe = [0; 4];
pub(crate) const FE_ONE: Fe = [1, 0, 0, 0];

/// Branchless 32x32 -> 64 carry-less product (BearSSL).
#[inline(always)]
fn bmul32(x: u32, y: u32) -> u64 {
    let x0 = (x & 0x1111_1111) as u64;
    let x1 = (x & 0x2222_2222) as u64;
    let x2 = (x & 0x4444_4444) as u64;
    let x3 = (x & 0x8888_8888) as u64;
    let y0 = (y & 0x1111_1111) as u64;
    let y1 = (y & 0x2222_2222) as u64;
    let y2 = (y & 0x4444_4444) as u64;
    let y3 = (y & 0x8888_8888) as u64;
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);
    (z0 & 0x1111_1111_1111_1111)
        | (z1 & 0x2222_2222_2222_2222)
        | (z2 & 0x4444_4444_4444_4444)
        | (z3 & 0x8888_8888_8888_8888)
}

/// 64x64 -> 128 carry-less product, returns (hi, lo).
#[inline(always)]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    let (a0, a1, b0, b1) = (a as u32, (a >> 32) as u32, b as u32, (b >> 32) as u32);
    let z0 = bmul32(a0, b0);
    let z2 = bmul32(a1, b1);
    let z1 = bmul32(a0 ^ a1, b0 ^ b1) ^ z0 ^ z2;
    (z2 ^ (z1 >> 32), z0 ^ (z1 << 32))
}

/// The field F_lambda.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Field {
    /// Number of 64-bit limbs (2, 3 or 4).
    pub n: usize,
    /// Exponents of the low part of the modulus (besides `X^lambda` and 1 = `X^0` included).
    exps: [u32; 4],
}

impl Field {
    pub fn new(lambda: usize) -> Self {
        match lambda {
            128 => Field {
                n: 2,
                exps: [0, 1, 2, 7],
            },
            192 => Field {
                n: 3,
                exps: [0, 1, 2, 7],
            },
            256 => Field {
                n: 4,
                exps: [0, 2, 5, 10],
            },
            _ => panic!("unsupported lambda"),
        }
    }

    /// Element size in bytes.
    pub fn bytes(&self) -> usize {
        8 * self.n
    }

    #[inline]
    pub fn load(&self, b: &[u8]) -> Fe {
        let mut r = FE_ZERO;
        for i in 0..self.n {
            r[i] = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
        }
        r
    }

    #[inline]
    pub fn store(&self, b: &mut [u8], x: &Fe) {
        for i in 0..self.n {
            b[8 * i..8 * i + 8].copy_from_slice(&x[i].to_le_bytes());
        }
    }

    #[inline]
    pub fn add(a: &Fe, b: &Fe) -> Fe {
        [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
    }

    /// Reduces a polynomial of degree < 2 * lambda.
    #[inline]
    fn reduce(&self, t: &mut [u64; 8]) -> Fe {
        let n = self.n;
        for i in (n..2 * n).rev() {
            let v = t[i];
            t[i] = 0;
            for &e in self.exps.iter() {
                t[i - n] ^= v << e;
                if e > 0 {
                    t[i - n + 1] ^= v >> (64 - e);
                }
            }
        }
        let mut r = FE_ZERO;
        r[..n].copy_from_slice(&t[..n]);
        r
    }

    /// Field product (constant time).
    pub fn mul(&self, a: &Fe, b: &Fe) -> Fe {
        let n = self.n;
        let mut t = [0u64; 8];
        for i in 0..n {
            for j in 0..n {
                let (hi, lo) = clmul64(a[i], b[j]);
                t[i + j] ^= lo;
                t[i + j + 1] ^= hi;
            }
        }
        self.reduce(&mut t)
    }

    /// `a * b` where `b` is 0 or 1 (a plain mask; only the low limb of `b` is read, as in C).
    #[inline]
    pub fn mul_f2(a: &Fe, b: &Fe) -> Fe {
        let m = b[0].wrapping_neg();
        [a[0] & m, a[1] & m, a[2] & m, a[3] & m]
    }

    /// `x^p` for a public exponent.
    pub fn pow(&self, x: &Fe, mut p: u64) -> Fe {
        let mut res = FE_ONE;
        let mut tx = *x;
        while p > 0 {
            if p & 1 == 1 {
                res = self.mul(&res, &tx);
            }
            p >>= 1;
            if p > 0 {
                tx = self.mul(&tx, &tx);
            }
        }
        res
    }

    /// Field inverse `a^(2^lambda - 2)` (the C code uses a variable-time extended Euclid on
    /// public values; the inverse is unique, so the result is the same). Inverse of 0 is 0.
    pub fn inv(&self, a: &Fe) -> Fe {
        // a^(2^lambda - 2) = prod_{i=1}^{lambda-1} a^(2^i)
        let lambda = 64 * self.n;
        let mut sq = self.mul(a, a);
        let mut res = sq;
        for _ in 2..lambda {
            sq = self.mul(&sq, &sq);
            res = self.mul(&res, &sq);
        }
        res
    }

    /// `sum_i x_i * X^(k*i)` for `size` elements read from `x` with a stride of `stride` bytes
    /// (requires `k * (size - 1) < lambda`, as in the C code). Constant time in the elements.
    pub fn echelon_pow2(&self, k: usize, x: &[u8], size: usize, stride: usize) -> Fe {
        let n = self.n;
        let mut t = [0u64; 8];
        for i in 0..size {
            let xi = self.load(&x[i * stride..]);
            let sh = k * i;
            let (q, r) = (sh / 64, (sh % 64) as u32);
            for l in 0..n {
                t[q + l] ^= xi[l] << r;
                if r > 0 {
                    t[q + l + 1] ^= xi[l] >> (64 - r);
                }
            }
        }
        self.reduce(&mut t)
    }

    /// `sum_{i < lambda} x_i * X^i` over `lambda` contiguous elements.
    pub fn sum_pow2(&self, x: &[u8]) -> Fe {
        self.echelon_pow2(1, x, 64 * self.n, self.bytes())
    }

    /// `sum_i x_i * y_i` over `size` contiguous elements.
    pub fn dot(&self, x: &[u8], y: &[u8], size: usize) -> Fe {
        let lb = self.bytes();
        let mut acc = FE_ZERO;
        for i in 0..size {
            let p = self.mul(&self.load(&x[i * lb..]), &self.load(&y[i * lb..]));
            acc = Self::add(&acc, &p);
        }
        acc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rnd(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    /// Bit-by-bit reference product (the C `gfprod128` loop, generalised).
    fn slow_mul(f: &Field, a: &Fe, b: &Fe) -> Fe {
        let n = f.n;
        let mut tt = *a;
        let mut rr = FE_ZERO;
        let mut p = 0u64;
        for &e in f.exps.iter() {
            p |= 1 << e;
        }
        for i in 0..64 * n {
            if (b[i / 64] >> (i % 64)) & 1 == 1 {
                rr = Field::add(&rr, &tt);
            }
            let top = tt[n - 1] >> 63;
            for l in (1..n).rev() {
                tt[l] = (tt[l] << 1) | (tt[l - 1] >> 63);
            }
            tt[0] <<= 1;
            if top == 1 {
                tt[0] ^= p;
            }
        }
        rr
    }

    #[test]
    fn mul_inv_echelon() {
        let mut s = 0x1234_5678_9abc_def1u64;
        for lambda in [128usize, 192, 256] {
            let f = Field::new(lambda);
            for _ in 0..50 {
                let mut a = FE_ZERO;
                let mut b = FE_ZERO;
                for l in 0..f.n {
                    a[l] = rnd(&mut s);
                    b[l] = rnd(&mut s);
                }
                let c = f.mul(&a, &b);
                assert_eq!(c, slow_mul(&f, &a, &b));
                assert_eq!(f.mul(&a, &f.inv(&a)), FE_ONE);
                assert_eq!(f.pow(&a, 3), f.mul(&a, &f.mul(&a, &a)));
            }
            // echelon against the naive definition
            let lb = f.bytes();
            let mut buf = vec![0u8; lb * lambda];
            for x in buf.iter_mut() {
                *x = rnd(&mut s) as u8;
            }
            let mut acc = FE_ZERO;
            let mut xp = FE_ONE;
            let x = [2u64, 0, 0, 0];
            for i in 0..lambda {
                acc = Field::add(&acc, &f.mul(&xp, &f.load(&buf[i * lb..])));
                xp = f.mul(&xp, &x);
            }
            assert_eq!(f.sum_pow2(&buf), acc);
        }
    }
}
