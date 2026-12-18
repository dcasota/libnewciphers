//! Private fixed-width unsigned integers of `NWORDS_ORDER + 1` limbs. They stand in for the `ibz_t`
//! temporaries which the C code of the ec/verification layers uses for scalars (all values involved are
//! non-negative and below 2^(64 * NWORDS_ORDER + 1), and no `bitlen`-dependent behaviour is observable
//! there), so that these layers do not depend on the `mp` layer.

use super::super::params::NWORDS_ORDER;

pub(crate) const SCAL_N: usize = NWORDS_ORDER + 1;
pub(crate) type Scal = [u64; SCAL_N];

/// C: `ibz_copy_bits` (the low `bitlen` bits of `src`).
pub(crate) fn scal_copy_bits(src: &[u64], bitlen: i32) -> Scal {
    let n = ((bitlen + 63) / 64) as usize;
    let mut r = [0u64; SCAL_N];
    r[..n].copy_from_slice(&src[..n]);
    let rem = (bitlen as usize) % 64;
    if rem != 0 {
        r[n - 1] &= (1u64 << rem) - 1;
    }
    r
}

pub(crate) fn scal_is_zero(a: &Scal) -> bool {
    let mut acc = 0u64;
    for &x in a.iter() {
        acc |= x;
    }
    acc == 0
}

pub(crate) fn scal_is_one(a: &Scal) -> bool {
    let mut acc = a[0] ^ 1;
    for &x in a.iter().skip(1) {
        acc |= x;
    }
    acc == 0
}

#[inline]
pub(crate) fn scal_is_odd(a: &Scal) -> bool {
    a[0] & 1 == 1
}

/// -1, 0, 1 like `ibz_cmp` (unsigned values).
pub(crate) fn scal_cmp(a: &Scal, b: &Scal) -> i32 {
    for i in (0..SCAL_N).rev() {
        if a[i] != b[i] {
            return if a[i] > b[i] { 1 } else { -1 };
        }
    }
    0
}

/// a - b modulo 2^(64 * SCAL_N).
pub(crate) fn scal_sub(a: &Scal, b: &Scal) -> Scal {
    let mut r = [0u64; SCAL_N];
    let mut borrow = 0u64;
    for i in 0..SCAL_N {
        let (d0, b0) = a[i].overflowing_sub(b[i]);
        let (d1, b1) = d0.overflowing_sub(borrow);
        r[i] = d1;
        borrow = (b0 | b1) as u64;
    }
    r
}

/// a + b modulo 2^(64 * SCAL_N).
pub(crate) fn scal_add(a: &Scal, b: &Scal) -> Scal {
    let mut r = [0u64; SCAL_N];
    let mut carry = 0u64;
    for i in 0..SCAL_N {
        let (s0, c0) = a[i].overflowing_add(b[i]);
        let (s1, c1) = s0.overflowing_add(carry);
        r[i] = s1;
        carry = (c0 | c1) as u64;
    }
    r
}

/// (a - 1) mod 2^bits, computed without branches (C: `ibz_sub(.., 1)` followed by `ibz_mod2exp`).
pub(crate) fn scal_sub_one_mod2exp(a: &Scal, bits: i32) -> Scal {
    let mut one = [0u64; SCAL_N];
    one[0] = 1;
    let mut r = scal_sub(a, &one);
    let bits = bits as usize;
    for (i, limb) in r.iter_mut().enumerate() {
        // public: the mask only depends on the (public) bit length
        if 64 * i >= bits {
            *limb = 0;
        } else if 64 * (i + 1) > bits {
            *limb &= (1u64 << (bits - 64 * i)) - 1;
        }
    }
    r
}

/// In-place logical right shift by one bit.
#[inline]
pub(crate) fn scal_shr1(a: &mut Scal) {
    for i in 0..SCAL_N - 1 {
        a[i] = (a[i] >> 1) | (a[i + 1] << 63);
    }
    a[SCAL_N - 1] >>= 1;
}

/// a * 2^n modulo 2^(64 * SCAL_N) (the shift amount is public).
pub(crate) fn scal_shl(a: &Scal, n: u32) -> Scal {
    let words = (n / 64) as usize;
    let bits = n % 64;
    let mut r = [0u64; SCAL_N];
    for i in (words..SCAL_N).rev() {
        let mut v = a[i - words] << bits;
        if bits != 0 && i > words {
            v |= a[i - words - 1] >> (64 - bits);
        }
        r[i] = v;
    }
    r
}

/// Swaps a and b if mask is all ones, leaves them if mask is zero (C: `ibz_cswap`).
#[inline]
pub(crate) fn scal_cswap(a: &mut Scal, b: &mut Scal, mask: u64) {
    for i in 0..SCAL_N {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}
