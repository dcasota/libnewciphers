//! Branch-free machine-word helpers (C: `mp/ref/include/mp_ct.h`, RADIX_64).
//!
//! The optimisation barriers of the C code map to `nc_common::ct::value_barrier_*`.

use nc_common::ct::{value_barrier_u32, value_barrier_u64};

/// C: `ct_barrier_u64`.
#[inline(always)]
pub fn ct_barrier_u64(x: u64) -> u64 {
    value_barrier_u64(x)
}

/// C: `ct_barrier_u32`.
#[inline(always)]
pub fn ct_barrier_u32(x: u32) -> u32 {
    value_barrier_u32(x)
}

/// C: `ct_barrier_i32`.
#[inline(always)]
pub fn ct_barrier_i32(x: i32) -> i32 {
    value_barrier_u32(x as u32) as i32
}

/// C: `ct_barrier_digit`.
#[inline(always)]
pub fn ct_barrier_digit(x: u64) -> u64 {
    value_barrier_u64(x)
}

/// C: `ct_is_digit_nonzero`. 1 iff x != 0.
#[inline(always)]
pub fn ct_is_digit_nonzero(x: u64) -> u32 {
    ((x | 0u64.wrapping_sub(x)) >> 63) as u32
}

/// C: `ct_is_digit_zero`. 1 iff x == 0.
#[inline(always)]
pub fn ct_is_digit_zero(x: u64) -> u32 {
    1 ^ ct_is_digit_nonzero(x)
}

/// C: `ct_is_digit_lessthan`. 1 iff x < y.
#[inline(always)]
pub fn ct_is_digit_lessthan(x: u64, y: u64) -> u32 {
    ((x ^ ((x ^ y) | (x.wrapping_sub(y) ^ y))) >> 63) as u32
}

/// C: `ct_limb_bit_length`. bitlen(x), 0 for x == 0.
#[inline(always)]
pub fn ct_limb_bit_length(x: u64) -> usize {
    let safe_x = x | 1;
    let leading_zeros = safe_x.leading_zeros() as u64;
    let len = 64 - leading_zeros;
    let nonzero_mask = ct_barrier_digit(0u64.wrapping_sub(ct_is_digit_nonzero(x) as u64));
    (len & nonzero_mask) as usize
}

/// C: `ct_is_u64_lessthan`. 1 iff x < y.
#[inline(always)]
pub fn ct_is_u64_lessthan(x: u64, y: u64) -> u32 {
    ((x ^ ((x ^ y) | (x.wrapping_sub(y) ^ y))) >> 63) as u32
}

/// C: `ct_select_words`. c <- a if mask == 0, c <- b if mask == !0, over `nwords` limbs.
#[inline]
pub fn ct_select_words(c: &mut [u64], a: &[u64], b: &[u64], mask: u64, nwords: i32) {
    for i in 0..nwords as usize {
        c[i] = ((a[i] ^ b[i]) & mask) ^ a[i];
    }
}

/// C: `ct_max0`. Branchless max(e, 0).
#[inline(always)]
pub fn ct_max0(e: i32) -> i32 {
    let sign_bit = (e as u32) >> 31;
    let mask_neg = 0u32.wrapping_sub(sign_bit);
    ((e as u32) & !mask_neg) as i32
}

/// C: `ct_mask`. All-ones iff condition != 0.
#[inline(always)]
pub fn ct_mask(condition: u64) -> u64 {
    ct_barrier_u64(0u64.wrapping_sub((condition | 0u64.wrapping_sub(condition)) >> 63))
}

/// C: `ct_abs64`.
#[inline(always)]
pub fn ct_abs64(x: i64) -> u64 {
    let ux = x as u64;
    let mask = (x >> 63) as u64;
    (ux ^ mask).wrapping_sub(mask)
}

/// C: `ct_shr_sat64`. x >> s, saturating to 0 for s >= 64.
#[inline(always)]
pub fn ct_shr_sat64(x: u64, s: u32) -> u64 {
    let in_range = ct_mask((s < 64) as u64);
    (x >> (s & 63)) & in_range
}

/// C: `ct_negate_mask_i32_inplace`.
#[inline(always)]
pub fn ct_negate_mask_i32_inplace(mask: u32, x: &mut i32) {
    let m = ct_barrier_u32(mask);
    let ux = *x as u32;
    *x = (ux ^ m).wrapping_sub(m) as i32;
}

/// C: `ct_swap_u64`.
#[inline(always)]
pub fn ct_swap_u64(mask: u64, a: &mut u64, b: &mut u64) {
    let t = (*a ^ *b) & ct_barrier_u64(mask);
    *a ^= t;
    *b ^= t;
}

/// C: `ct_swap_i32`.
#[inline(always)]
pub fn ct_swap_i32(mask: u32, a: &mut i32, b: &mut i32) {
    let t = (*a ^ *b) & ct_barrier_i32(mask as i32);
    *a ^= t;
    *b ^= t;
}

/// C: `ct_select32`. a if condition == 1, b if condition == 0.
#[inline(always)]
pub fn ct_select32(condition: i32, a: i32, b: i32) -> i32 {
    let mask = ct_barrier_i32(condition.wrapping_neg());
    (a & mask) | (b & !mask)
}

/// C: `ct_max`.
#[inline(always)]
pub fn ct_max(a: i32, b: i32) -> i32 {
    ct_select32((a > b) as i32, a, b)
}

/// C: `ct_min`.
#[inline(always)]
pub fn ct_min(a: i32, b: i32) -> i32 {
    ct_select32((a < b) as i32, a, b)
}

/// C: `ct_select_u32`. a if condition == 1, b if condition == 0.
#[inline(always)]
pub fn ct_select_u32(condition: u32, a: u32, b: u32) -> u32 {
    let mask = ct_barrier_u32(condition.wrapping_neg());
    (a & mask) | (b & !mask)
}

/// C: `ct_select_u64`. a if condition == 1, b if condition == 0.
#[inline(always)]
pub fn ct_select_u64(condition: u64, a: u64, b: u64) -> u64 {
    let mask = ct_barrier_u64(condition.wrapping_neg());
    (a & mask) | (b & !mask)
}

/// C: `ct_max_u32`.
#[inline(always)]
pub fn ct_max_u32(a: u32, b: u32) -> u32 {
    ct_select_u32((a > b) as u32, a, b)
}

/// C: `ct_min_u32`.
#[inline(always)]
pub fn ct_min_u32(a: u32, b: u32) -> u32 {
    ct_select_u32((a < b) as u32, a, b)
}

/// C: `ct_max_u64`.
#[inline(always)]
pub fn ct_max_u64(a: u64, b: u64) -> u64 {
    ct_select_u64((a > b) as u64, a, b)
}

/// C: `ct_swap_i64`.
#[inline(always)]
pub fn ct_swap_i64(mask: u64, a: &mut i64, b: &mut i64) {
    let t = (*a ^ *b) & (ct_barrier_u64(mask) as i64);
    *a ^= t;
    *b ^= t;
}

/// C: `ct_abs_sign_i64`. `*abs_val = |scalar|`, `*sign = 1` iff scalar < 0.
#[inline(always)]
pub fn ct_abs_sign_i64(scalar: i64, abs_val: &mut u64, sign: &mut u64) {
    let u = scalar as u64;
    let mask = (scalar >> 63) as u64;
    *abs_val = (u ^ mask).wrapping_sub(mask);
    *sign = mask & 1;
}

/// C: `ct_isqrt_32`. floor(sqrt(n)) by a fixed 16-step masked binary search.
#[inline]
pub fn ct_isqrt_32(n: u32) -> u64 {
    let mut res: u32 = 0;
    for bit in (0..16).rev() {
        let temp: u32 = res | (1u32 << bit);
        // C: `temp * temp` is a 32-bit unsigned product (wraps).
        let mask = ct_barrier_u32(((temp.wrapping_mul(temp) <= n) as u32).wrapping_neg());
        res = (mask & temp) | (!mask & res);
    }
    res as u64
}

/// C: `ct_mul_high_halves`. High 64 bits of the signed 128-bit product a*b.
#[inline]
pub fn ct_mul_high_halves(a: i64, b: i64) -> i64 {
    let ua = a as u64;
    let ub = b as u64;

    let ah = (ua >> 32) as u32;
    let al = ua as u32;
    let bh = (ub >> 32) as u32;
    let bl = ub as u32;

    let p00 = (al as u64) * (bl as u64);
    let p01 = (al as u64) * (bh as u64);
    let p10 = (ah as u64) * (bl as u64);
    let p11 = (ah as u64) * (bh as u64);

    let mid_sum = (p00 >> 32) + (p01 as u32 as u64) + (p10 as u32 as u64);
    let mut res_high = p11
        .wrapping_add(p01 >> 32)
        .wrapping_add(p10 >> 32)
        .wrapping_add(mid_sum >> 32);

    let mask_a = 0u64.wrapping_sub(ua >> 63);
    let mask_b = 0u64.wrapping_sub(ub >> 63);
    res_high = res_high.wrapping_sub(mask_a & ub);
    res_high = res_high.wrapping_sub(mask_b & ua);

    res_high as i64
}

/// C: `ct_sqr_high_halves`. High 64 bits of a*a.
#[inline]
pub fn ct_sqr_high_halves(a: i64) -> u64 {
    let ua = a as u64;
    let ah = (ua >> 32) as u32;
    let al = ua as u32;

    let p00 = (al as u64) * (al as u64);
    let p01 = (ah as u64) * (al as u64);
    let p11 = (ah as u64) * (ah as u64);
    let mid_sum = (p00 >> 32).wrapping_add((p01 as u32 as u64) << 1);
    let mut res_high = p11
        .wrapping_add((p01 >> 32) << 1)
        .wrapping_add(mid_sum >> 32);
    let mask_a = 0u64.wrapping_sub(ua >> 63);
    res_high = res_high.wrapping_sub(mask_a & (ua << 1));

    res_high
}

/// C: `ct_mul_high` (RADIX_64: 128-bit product).
#[inline(always)]
pub fn ct_mul_high(a: i64, b: i64) -> i64 {
    (((a as i128) * (b as i128)) >> 64) as i64
}

/// C: `ct_sqr_high` (RADIX_64: 128-bit product).
#[inline(always)]
pub fn ct_sqr_high(a: i64) -> u64 {
    ((((a as i128) * (a as i128)) >> 64) as i64) as u64
}

/// C: `ct_div_unsigned_nonzero`. floor(X / Y), Y != 0, restoring division.
#[inline]
pub fn ct_div_unsigned_nonzero(x: u64, y: u64) -> u64 {
    let mut q: u64 = 0;
    let mut r: u64 = 0;
    for i in (0..64).rev() {
        r = (r << 1) | ((x >> i) & 1);
        let diff = r.wrapping_sub(y);
        let borrow = ((!r & y) | ((!r | y) & diff)) >> 63;
        let mask = (1u64.wrapping_sub(borrow)).wrapping_neg();
        r = (diff & mask) | (r & !mask);
        q = (q << 1) | (1 & mask);
    }
    q
}
