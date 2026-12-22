//! Big-integer arithmetic (C: `mp/ref/lvlx/mp.c`, RADIX_64, NDEBUG, without NC_SQISIGN_VT_MODEXP).

use super::ct::*;
use super::modqx::*;
use super::primality::{probprime_bpsw_internal, qlapoty_find_jacobi_minus_one};
use super::{Ibz, IBZ_CONST_ONE, IBZ_CONST_THREE, IBZ_CONST_TWO, IBZ_CONST_ZERO};
use crate::prng::{with_default_domain, PrngDomain};

use super::super::params::IBZ_NLIMBS;

const NBL: i32 = 64; // NUM_BITS_LIMB
const MAX_BITS: i32 = (IBZ_NLIMBS as i32) * NBL;
const WIDE: usize = 2 * IBZ_NLIMBS + 1;

// Fail-closed fault flag of the big-integer layer (C: `ibz_fault_*`, mp.h group ibz_fault).
//
// An `Ibz` has a fixed capacity of `IBZ_NLIMBS * 64` bits. The preconditions of this layer (results
// that fit the capacity, non-zero divisors, moduli that fit the Montgomery mod-q layer, sampling
// ranges) are only `assert`ed upstream; a violation would silently wrap, index out of bounds
// (a panic in Rust), divide by zero or loop forever. Every such precondition is checked here: a
// violation sets this sticky per-thread flag and the operation returns a well-defined (but
// meaningless) value. Key generation and signing clear the flag on entry and fail if it is set on
// exit. For honest inputs the flag is never set and no output changes.
thread_local! {
    static IBZ_FAULT: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// C: `ibz_fault_clear`.
pub fn ibz_fault_clear() {
    IBZ_FAULT.with(|f| f.set(false));
}

/// C: `ibz_fault_get`. True if a precondition of the big-integer layer was violated since the last clear.
pub fn ibz_fault_get() -> bool {
    IBZ_FAULT.with(|f| f.get())
}

/// C: `ibz_fault_set`.
pub fn ibz_fault_set() {
    IBZ_FAULT.with(|f| f.set(true));
}

// The modulus fits the Montgomery mod-q layer and is odd and positive (C: `ibz_modq_modulus_ok`).
fn ibz_modq_modulus_ok(p: &Ibz) -> bool {
    let numwords = (p.bitlen + MODQRADIX + 1) / MODQRADIX;
    numwords >= 1
        && (numwords as usize) < MODQLIMBS
        && ibz_is_positive(p) != 0
        && ibz_is_odd(p) != 0
}

// C: NUM_LIMBS(bits)
#[inline(always)]
fn num_limbs(bits: i32) -> i32 {
    (bits + (NBL - 1)) / NBL
}

#[inline(always)]
fn nl(bits: i32) -> usize {
    num_limbs(bits) as usize
}

#[inline(always)]
fn int_min(a: i32, b: i32) -> i32 {
    if a < b {
        a
    } else {
        b
    }
}

#[inline(always)]
fn int_max(a: i32, b: i32) -> i32 {
    if a > b {
        a
    } else {
        b
    }
}

// C: ADDC
#[inline(always)]
fn addc(a: u64, b: u64, carry: u32) -> (u64, u32) {
    let t = (a as u128) + (b as u128) + (carry as u128);
    (t as u64, (t >> 64) as u32)
}

// C: SUBC
#[inline(always)]
fn subc(a: u64, b: u64, borrow: u32) -> (u64, u32) {
    let t = (a as u128)
        .wrapping_sub(b as u128)
        .wrapping_sub(borrow as u128);
    (t as u64, ((t >> 64) as u32) & 1)
}

// All-ones iff a < 0 (C: ~(digit_t)ibz_is_positive(a)).
#[inline(always)]
fn neg_mask(a: &Ibz) -> u64 {
    !(ibz_is_positive(a) as i64 as u64)
}

/// C: `ibz_init`. Sets x to 0 (bitlen 1). Only limb 0 is written, as in C.
pub fn ibz_init(x: &mut Ibz) {
    ibz_set(x, 0, 0);
}

// Multiprecision right shift by 1...RADIX-1
fn mp_shiftr(x: &mut [u64], shift: u32, nwords: usize) -> u64 {
    let bit_out = x[0] & 1;
    for i in 0..nwords - 1 {
        x[i] = (x[i] >> shift) ^ (x[i + 1] << (64 - shift));
    }
    x[nwords - 1] >>= shift;
    bit_out
}

fn multiple_mp_shiftr(x: &mut [u64], shift: u32, nwords: usize) {
    let mut t = shift;
    while t > 63 {
        mp_shiftr(x, 63, nwords);
        t -= 63;
    }
    mp_shiftr(x, t, nwords);
}

// Sets the bits i+1, ..., 63 of a to the value of bit i.
#[inline(always)]
fn propagate_bit(a: &mut u64, i: i32) {
    let v = 1u64 << i;
    *a = (*a & (v - 1)).wrapping_sub(*a & v);
}

fn normalise(a: &mut Ibz) {
    let n = num_limbs(a.bitlen);
    let b = a.bitlen - NBL * (n - 1); // number of bits used in highest limb
    let n = n as usize;
    a.limbs[n - 1] &= u64::MAX >> (NBL - b);
    propagate_bit(&mut a.limbs[n - 1], b - 1);
}

/// C: `ibz_set`. Interprets the lowest `bitlen` bits of x as a signed integer.
pub fn ibz_set(a: &mut Ibz, x: i64, bitlen: i32) {
    let mut bitlen = bitlen;
    bitlen += (bitlen == 0) as i32;
    let flag = (bitlen <= 32) as i32;
    a.bitlen = flag * bitlen + (1 - flag) * 32;
    a.limbs[0] = x as u64;
    normalise(a);
}

/// C: `ibz_copy`. Copies `NLIMBS(bitlen)` limbs and the bound.
#[inline]
pub fn ibz_copy(target: &mut Ibz, source: &Ibz) {
    let n = nl(source.bitlen);
    target.limbs[..n].copy_from_slice(&source.limbs[..n]);
    target.bitlen = source.bitlen;
}

/// C: `ibz_swap`.
pub fn ibz_swap(a: &mut Ibz, b: &mut Ibz) {
    ibz_cswap(a, b, u64::MAX);
}

/// C: `ibz_cswap`. Swaps iff `cond` is all-ones (must be 0 or all-ones).
pub fn ibz_cswap(a: &mut Ibz, b: &mut Ibz, cond: u64) {
    for i in 0..IBZ_NLIMBS {
        let t = cond & (a.limbs[i] ^ b.limbs[i]);
        a.limbs[i] ^= t;
        b.limbs[i] ^= t;
    }
    let t1 = (cond as i32) & (a.bitlen ^ b.bitlen);
    a.bitlen ^= t1;
    b.bitlen ^= t1;
}

/// C: `ibz_get_bound`.
#[inline]
pub fn ibz_get_bound(x: &Ibz) -> i32 {
    x.bitlen
}

/// C: `ibz_set_bound`.
pub fn ibz_set_bound(a: &mut Ibz, bitlen: i32) {
    let mut bitlen = int_max(bitlen, 0);
    bitlen = int_min(bitlen, MAX_BITS);
    if bitlen == a.bitlen {
        return;
    }
    if bitlen > a.bitlen {
        // Increase bound
        let n0 = nl(a.bitlen);
        let n1 = nl(bitlen);
        let bit = a.limbs[n0 - 1] >> 63;
        for i in n0..n1 {
            a.limbs[i] = bit.wrapping_neg();
        }
        a.bitlen = bitlen;
    } else {
        // Decrease bound
        a.bitlen = bitlen + (bitlen == 0) as i32;
        normalise(a);
    }
}

/// C: `ibz_copy_bits`. Imports a non-negative little-endian digit array of `bitlen` bits; the
/// target gets bound `bitlen + 1`.
pub fn ibz_copy_bits(target: &mut Ibz, source: &[u64], bitlen: i32) {
    // fail closed instead of indexing past the limbs (the sign bit needs bitlen + 1 <= capacity)
    if bitlen < 0 || bitlen + 1 > MAX_BITS {
        ibz_fault_set();
        ibz_set(target, 0, 1);
        return;
    }
    let n = nl(bitlen);
    target.limbs[..n].copy_from_slice(&source[..n]);
    target.bitlen = bitlen + 1;
    let n1 = nl(target.bitlen);
    if n1 > n {
        target.limbs[n1 - 1] = 0;
    } else {
        let j = bitlen - NBL * (n1 as i32 - 1);
        target.limbs[n1 - 1] &= (1u64 << j) - 1;
    }
}

/// C: `ibz_copy_digits`.
pub fn ibz_copy_digits(target: &mut Ibz, source: &[u64], numwords: i32) {
    ibz_copy_bits(target, source, numwords * NBL);
}

/// C macro `ibz_copy_digit_array(I, T)`: imports the whole array.
pub fn ibz_copy_digit_array(target: &mut Ibz, source: &[u64]) {
    ibz_copy_digits(target, source, source.len() as i32);
}

/// C: `ibz_to_digits`. Copies `NLIMBS(ibz_bitsize(source))` limbs of a non-negative value.
pub fn ibz_to_digits(target: &mut [u64], source: &Ibz) {
    let bitlen = ibz_bitsize(source);
    let n = nl(bitlen);
    target[..n].copy_from_slice(&source.limbs[..n]);
}

/// C: `ibz_to_digits_n`. Fixed-length variant: writes all `nwords` limbs of target.
pub fn ibz_to_digits_n(target: &mut [u64], nwords: i32, source: &Ibz) {
    let n = num_limbs(source.bitlen);
    let m = int_min(nwords, IBZ_NLIMBS as i32);
    for i in 0..m {
        let in_bound = 0u64.wrapping_sub(ct_is_u64_lessthan(i as u64, n as u64) as u64);
        target[i as usize] = source.limbs[i as usize] & in_bound;
    }
    for i in m..nwords {
        target[i as usize] = 0;
    }
}

/// C macro `ibz_to_digit_array(T, I)`: fixed-length export into the whole array.
pub fn ibz_to_digit_array(target: &mut [u64], source: &Ibz) {
    let n = target.len() as i32;
    ibz_to_digits_n(target, n, source);
}

/// C: `ibz_get`. The value mod 2^32 as `i32`.
#[inline]
pub fn ibz_get(i: &Ibz) -> i32 {
    (i.limbs[0] & 0xFFFF_FFFF) as u32 as i32
}

/// C: `ibz_convert_to_str`. Writes the base 10 or base 16 representation into `str`
/// (replacing its contents). Returns -1 on success, 0 on an unsupported base.
pub fn ibz_convert_to_str(i: &Ibz, str: &mut String, base: i32) -> i32 {
    if base != 10 && base != 16 {
        return 0;
    }
    str.clear();

    let negative = ibz_is_positive(i) == 0;
    let mut absval = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_abs(&mut absval, i);

    if negative {
        str.push('-');
    }

    if ibz_is_zero(&absval) != 0 {
        str.push('0');
        return -1;
    }

    if base == 16 {
        const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
        let bits = ibz_bitsize(&absval);
        let nnibbles = (bits + 3) / 4;
        for k in (0..nnibbles).rev() {
            let bitpos = k * 4;
            let limb = (bitpos / NBL) as usize;
            let off = bitpos % NBL;
            let nibble = ((absval.limbs[limb] >> off) & 0xF) as usize;
            str.push(HEX_DIGITS[nibble] as char);
        }
        return -1;
    }

    let mut tmp: Vec<u8> = Vec::new();
    let mut ten = Ibz::default();
    ibz_set(&mut ten, 10, 5);
    while ibz_is_zero(&absval) == 0 {
        let mut q = Ibz {
            bitlen: 0,
            limbs: [0; IBZ_NLIMBS],
        };
        let mut r = Ibz {
            bitlen: 0,
            limbs: [0; IBZ_NLIMBS],
        };
        ibz_div(&mut q, &mut r, &absval, &ten);
        tmp.push(b'0' + (ibz_get(&r) as u8));
        ibz_copy(&mut absval, &q);
    }
    for k in (0..tmp.len()).rev() {
        str.push(tmp[k] as char);
    }
    -1
}

/// C: `ibz_set_from_str`. Imports a base 10 or base 16 string. Returns -1 on success, 0 on
/// failure.
pub fn ibz_set_from_str(i: &mut Ibz, str: &str, base: i32) -> i32 {
    if base != 10 && base != 16 {
        return 0;
    }

    i.limbs = [0; IBZ_NLIMBS];
    i.bitlen = 1;

    let bytes = str.as_bytes();
    let mut p = 0usize;
    let mut negative = false;
    if p < bytes.len() && bytes[p] == b'-' {
        negative = true;
        p += 1;
    } else if p < bytes.len() && bytes[p] == b'+' {
        p += 1;
    }
    if p >= bytes.len() {
        return 0;
    }

    let capacity = MAX_BITS;
    let mut base_ibz = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_set(&mut base_ibz, base as i64, if base == 16 { 6 } else { 5 });

    while p < bytes.len() {
        let c = bytes[p];
        let d: i32;
        if c.is_ascii_digit() {
            d = (c - b'0') as i32;
        } else if base == 16 && (b'a'..=b'f').contains(&c) {
            d = (c - b'a') as i32 + 10;
        } else if base == 16 && (b'A'..=b'F').contains(&c) {
            d = (c - b'A') as i32 + 10;
        } else {
            return 0;
        }
        if d >= base {
            return 0;
        }

        let mut digit_ibz = Ibz {
            bitlen: 0,
            limbs: [0; IBZ_NLIMBS],
        };
        ibz_set(&mut digit_ibz, d as i64, if base == 16 { 6 } else { 5 });
        let t = *i;
        ibz_mul(i, &t, &base_ibz);
        let t = *i;
        ibz_add(i, &t, &digit_ibz);
        p += 1;
    }
    i.bitlen = ibz_bitsize(i) + 1;
    if negative {
        neg_inplace(i);
    }
    if i.bitlen > capacity {
        i.bitlen = capacity;
        return 0;
    }
    -1
}

/// C: `ibz_add`. sum = a + b, bound max(bounds) + 1 (capped at the capacity).
pub fn ibz_add(sum: &mut Ibz, a: &Ibz, b: &Ibz) {
    let la = nl(a.bitlen);
    let lb = nl(b.bitlen);
    let a_hi = neg_mask(a);
    let b_hi = neg_mask(b);

    let mut n = int_max(a.bitlen, b.bitlen) + 1;
    let capped = n > MAX_BITS;
    n = int_min(n, MAX_BITS);
    sum.bitlen = n;

    let mut carry: u32 = 0;
    for i in 0..nl(n) {
        let a_limb = if i < la { a.limbs[i] } else { a_hi };
        let b_limb = if i < lb { b.limbs[i] } else { b_hi };
        let (s, c) = addc(a_limb, b_limb, carry);
        sum.limbs[i] = s;
        carry = c;
    }
    // The bound was clamped to the capacity, so the sum may have wrapped: it did iff both operands
    // have the same sign and the result has the other one.
    if capped {
        let s_hi = 0u64.wrapping_sub(sum.limbs[IBZ_NLIMBS - 1] >> 63);
        if (!(a_hi ^ b_hi) & (a_hi ^ s_hi)) != 0 {
            ibz_fault_set();
        }
    }
}

/// C: `ibz_sub`. diff = a - b, bound max(bounds) + 1 (capped at the capacity).
pub fn ibz_sub(diff: &mut Ibz, a: &Ibz, b: &Ibz) {
    let la = nl(a.bitlen);
    let lb = nl(b.bitlen);
    let a_hi = neg_mask(a);
    let b_hi = neg_mask(b);

    let mut n = int_max(a.bitlen, b.bitlen) + 1;
    let capped = n > MAX_BITS;
    n = int_min(n, MAX_BITS);
    diff.bitlen = n;

    let mut carry: u32 = 0;
    for i in 0..nl(n) {
        let a_limb = if i < la { a.limbs[i] } else { a_hi };
        let b_limb = if i < lb { b.limbs[i] } else { b_hi };
        let (s, c) = subc(a_limb, b_limb, carry);
        diff.limbs[i] = s;
        carry = c;
    }
    // wrap detection as in ibz_add (a - b wraps iff the signs differ and the result's sign is not a's)
    if capped {
        let d_hi = 0u64.wrapping_sub(diff.limbs[IBZ_NLIMBS - 1] >> 63);
        if ((a_hi ^ b_hi) & (a_hi ^ d_hi)) != 0 {
            ibz_fault_set();
        }
    }
}

/// C: `ibz_mul`. prod = a * b, bound `a.bitlen + b.bitlen - 1` (capped at the capacity).
pub fn ibz_mul(prod: &mut Ibz, a: &Ibz, b: &Ibz) {
    let m1_is_neg = neg_mask(a);
    let m2_is_neg = neg_mask(b);

    let mut m1 = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut m2 = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut m1, a, m1_is_neg);
    ibz_cneg(&mut m2, b, m2_is_neg);

    let mut res = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut n = a.bitlen + b.bitlen - 1;
    // The product is truncated to the capacity below. If the bound had to be clamped, check the actual
    // sizes: |a*b| < 2^(bitsize(a) + bitsize(b)) must stay below 2^(capacity - 1), else fail closed.
    if n > MAX_BITS && ibz_bitsize(&m1) + ibz_bitsize(&m2) > MAX_BITS - 1 {
        ibz_fault_set();
    }
    n = int_min(n, MAX_BITS);
    res.bitlen = n;

    let n1 = nl(m1.bitlen);
    let n2 = nl(m2.bitlen);
    for i in 0..n1 {
        let mut carry: u64 = 0;
        let n3 = if n2 < IBZ_NLIMBS - i {
            n2
        } else {
            IBZ_NLIMBS - i
        };
        let mi = m1.limbs[i] as u128;
        for j in 0..n3 {
            let sum = mi * (m2.limbs[j] as u128) + (res.limbs[i + j] as u128) + (carry as u128);
            res.limbs[i + j] = sum as u64;
            carry = (sum >> 64) as u64;
        }
        if i + n2 < IBZ_NLIMBS {
            res.limbs[i + n2] = carry;
        }
    }

    ibz_cneg(prod, &res, m1_is_neg ^ m2_is_neg);
}

/// C: `ibz_neg`. neg = -a (same bound).
pub fn ibz_neg(neg: &mut Ibz, a: &Ibz) {
    let n = nl(a.bitlen);
    let mut carry: u64 = 1;
    for i in 0..n {
        let t = (!a.limbs[i] as u128) + (carry as u128);
        neg.limbs[i] = t as u64;
        carry = (t >> 64) as u64;
    }
    neg.bitlen = a.bitlen;
}

// C: ibz_neg(x, x)
#[inline]
fn neg_inplace(x: &mut Ibz) {
    cneg_inplace(x, u64::MAX);
}

/// C: `ibz_cneg`. out = -a if mask == all-ones, out = a if mask == 0.
pub fn ibz_cneg(out: &mut Ibz, a: &Ibz, mask: u64) {
    let n = nl(a.bitlen);
    let mut carry: u128 = (mask & 1) as u128;
    for i in 0..n {
        let t = ((a.limbs[i] ^ mask) as u128) + carry;
        out.limbs[i] = t as u64;
        carry = t >> 64;
    }
    out.bitlen = a.bitlen;
}

// C: ibz_cneg(x, x, mask)
#[inline]
fn cneg_inplace(x: &mut Ibz, mask: u64) {
    let n = nl(x.bitlen);
    let mut carry: u128 = (mask & 1) as u128;
    for i in 0..n {
        let t = ((x.limbs[i] ^ mask) as u128) + carry;
        x.limbs[i] = t as u64;
        carry = t >> 64;
    }
}

/// C: `ibz_abs`.
pub fn ibz_abs(abs: &mut Ibz, a: &Ibz) {
    ibz_cneg(abs, a, neg_mask(a));
}

#[inline]
fn mp_shl1_bit(x: &mut [u64], nwords: usize, bit_in: u64) {
    let mut carry = bit_in;
    for i in 0..nwords {
        let v = x[i];
        x[i] = (v << 1) | carry;
        carry = v >> 63;
    }
}

// Number of leading zero bits in a digit (64 for 0).
#[inline]
fn mp_clz_digit(x: u64) -> u32 {
    (NBL - ct_limb_bit_length(x) as i32) as u32
}

// r = a << shift, shift in [0, 64). Returns the bits that fall off the top of word n-1.
fn mp_shl_words(r: &mut [u64], a: &[u64], n: usize, shift: u32) -> u64 {
    let mut carry: u64 = 0;
    for i in 0..n {
        let w = a[i];
        r[i] = (w << shift) | carry;
        carry = (w >> 1) >> (63 - shift);
    }
    carry
}

// r = a >> shift, shift in [0, 64).
fn mp_shr_words(r: &mut [u64], a: &[u64], n: usize, shift: u32) {
    let mut carry: u64 = 0;
    for i in (0..n).rev() {
        let w = a[i];
        r[i] = (w >> shift) | carry;
        carry = (w << 1) << (63 - shift);
    }
}

// Knuth's Algorithm D: unsigned u divided by v (v[vlen-1] != 0). Requires ulen >= vlen >= 1,
// q gets ulen-vlen+1 words, r gets vlen words.
fn mp_divmod_schoolbook(
    q: &mut [u64],
    r: &mut [u64],
    u: &[u64],
    ulen: usize,
    v: &[u64],
    vlen: usize,
) {
    if vlen == 1 {
        let d = v[0] as u128;
        let mut rem: u128 = 0;
        for i in (0..ulen).rev() {
            let num = (rem << 64) | (u[i] as u128);
            q[i] = (num / d) as u64;
            rem = num % d;
        }
        r[0] = rem as u64;
        return;
    }

    let shift = mp_clz_digit(v[vlen - 1]);
    let mut vn = vec![0u64; vlen];
    mp_shl_words(&mut vn, v, vlen, shift);
    let mut un = vec![0u64; ulen + 1];
    let topcarry = mp_shl_words(&mut un, u, ulen, shift);
    un[ulen] = topcarry;

    let qlen = ulen - vlen + 1;
    let base: u128 = 1u128 << 64;
    let vtop = vn[vlen - 1] as u128;
    let vsec = vn[vlen - 2] as u128;

    for j in (0..qlen).rev() {
        let num = ((un[j + vlen] as u128) << 64) | (un[j + vlen - 1] as u128);
        let mut qhat = num / vtop;
        let mut rhat = num % vtop;
        if qhat >= base {
            qhat = base - 1;
            rhat = num.wrapping_sub(qhat.wrapping_mul(vtop));
        }

        while rhat < base
            && qhat.wrapping_mul(vsec) > (rhat << 64).wrapping_add(un[j + vlen - 2] as u128)
        {
            qhat -= 1;
            rhat = rhat.wrapping_add(vtop);
        }

        let mut borrow: u64 = 0;
        let mut carry: u128 = 0;
        for i in 0..vlen {
            let prod = qhat.wrapping_mul(vn[i] as u128).wrapping_add(carry);
            carry = prod >> 64;
            let prod_lo = prod as u64;
            let t = un[j + i];
            let sub1 = t.wrapping_sub(prod_lo);
            let borrow_a = (t < prod_lo) as u64;
            let sub2 = sub1.wrapping_sub(borrow);
            let borrow_b = (sub1 < borrow) as u64;
            un[j + i] = sub2;
            borrow = borrow_a + borrow_b;
        }
        {
            let t = un[j + vlen];
            let c_lo = carry as u64;
            let sub1 = t.wrapping_sub(c_lo);
            let borrow_a = (t < c_lo) as u64;
            let sub2 = sub1.wrapping_sub(borrow);
            let borrow_b = (sub1 < borrow) as u64;
            un[j + vlen] = sub2;
            borrow = borrow_a + borrow_b;
        }

        if borrow != 0 {
            qhat = qhat.wrapping_sub(1);
            let mut addcarry: u128 = 0;
            for i in 0..vlen {
                let s = (un[j + i] as u128) + (vn[i] as u128) + addcarry;
                un[j + i] = s as u64;
                addcarry = s >> 64;
            }
            un[j + vlen] = ((un[j + vlen] as u128).wrapping_add(addcarry)) as u64;
        }

        q[j] = qhat as u64;
    }
    mp_shr_words(r, &un, vlen, shift);
}

// r = a + b (unsigned), returns the final carry past word rlen-1.
fn mp_add_raw(r: &mut [u64], rlen: usize, a: &[u64], alen: usize, b: &[u64], blen: usize) -> u64 {
    let mut carry: u32 = 0;
    for i in 0..rlen {
        let av = if i < alen { a[i] } else { 0 };
        let bv = if i < blen { b[i] } else { 0 };
        let (s, c) = addc(av, bv, carry);
        r[i] = s;
        carry = c;
    }
    carry as u64
}

// r += b over rlen words (C: mp_add_raw(r, rlen, r, rlen, b, blen)).
fn mp_add_raw_inplace(r: &mut [u64], rlen: usize, b: &[u64], blen: usize) -> u64 {
    let mut carry: u32 = 0;
    for i in 0..rlen {
        let bv = if i < blen { b[i] } else { 0 };
        let (s, c) = addc(r[i], bv, carry);
        r[i] = s;
        carry = c;
    }
    carry as u64
}

// r = a - b (unsigned), returns 1 iff the true a-b is negative.
fn mp_sub_raw(r: &mut [u64], rlen: usize, a: &[u64], alen: usize, b: &[u64], blen: usize) -> u64 {
    let mut borrow: u32 = 0;
    for i in 0..rlen {
        let av = if i < alen { a[i] } else { 0 };
        let bv = if i < blen { b[i] } else { 0 };
        let (s, c) = subc(av, bv, borrow);
        r[i] = s;
        borrow = c;
    }
    borrow as u64
}

// r -= b over rlen words (C: mp_sub_raw(r, rlen, r, rlen, b, blen)).
fn mp_sub_raw_inplace(r: &mut [u64], rlen: usize, b: &[u64], blen: usize) -> u64 {
    let mut borrow: u32 = 0;
    for i in 0..rlen {
        let bv = if i < blen { b[i] } else { 0 };
        let (s, c) = subc(r[i], bv, borrow);
        r[i] = s;
        borrow = c;
    }
    borrow as u64
}

// dst[0..n-1] += src[0..n-1]*limb (in place), returning the carry past word n-1.
#[inline]
fn mp_addmul_1_raw(dst: &mut [u64], src: &[u64], n: usize, limb: u64) -> u64 {
    let mut carry: u128 = 0;
    for j in 0..n {
        let t = (limb as u128) * (src[j] as u128) + (dst[j] as u128) + carry;
        dst[j] = t as u64;
        carry = t >> 64;
    }
    carry as u64
}

const MP_MUL_SWAP_RATIO_THRESHOLD: usize = 4;

// prod = a*b, plain schoolbook, prod must have (at least) alen+blen words.
fn mp_mul_raw(prod: &mut [u64], a: &[u64], alen: usize, b: &[u64], blen: usize) {
    for x in prod[..alen + blen].iter_mut() {
        *x = 0;
    }

    let longer_len = if alen > blen { alen } else { blen };
    let shorter_len = if alen < blen { alen } else { blen };
    let worth_swapping = longer_len >= MP_MUL_SWAP_RATIO_THRESHOLD * shorter_len;
    let (outer, outer_len, inner, inner_len) = if worth_swapping && alen > blen {
        (b, blen, a, alen)
    } else {
        (a, alen, b, blen)
    };

    for i in 0..outer_len {
        let oi = outer[i];
        if oi == 0 {
            continue;
        }
        let mut carry = mp_addmul_1_raw(&mut prod[i..], inner, inner_len, oi);
        let mut k = i + inner_len;
        while carry != 0 {
            let t = (prod[k] as u128) + (carry as u128);
            prod[k] = t as u64;
            carry = (t >> 64) as u64;
            k += 1;
        }
    }
}

// Adds X into R at word-offset off.
fn mp_add_inplace_at(r: &mut [u64], x: &[u64], xlen: usize, off: usize) {
    let mut carry: u128 = 0;
    let mut i = 0usize;
    while i < xlen {
        let idx = off + i;
        let s = (r[idx] as u128) + (x[i] as u128) + carry;
        r[idx] = s as u64;
        carry = s >> 64;
        i += 1;
    }
    while carry != 0 {
        let idx = off + i;
        let s = (r[idx] as u128) + carry;
        r[idx] = s as u64;
        carry = s >> 64;
        i += 1;
    }
}

// a -= 1, a being a len-word unsigned array.
fn mp_dec1_raw(a: &mut [u64], len: usize) {
    for i in 0..len {
        if a[i] != 0 {
            a[i] -= 1;
            return;
        }
        a[i] = u64::MAX;
    }
}

// Burnikel-Ziegler Alg.2 (D3n2n): divides a 3n-word A by a 2n-word B, B[2n-1] != 0,
// producing a quotient Qhat of n+1 words and a remainder R of 2n words.
fn mp_div_d3n2n(qhat: &mut [u64], r: &mut [u64], a: &[u64], b: &[u64], n: usize) {
    let b0 = &b[..n];
    let b1 = &b[n..2 * n];
    let a0 = &a[..n];
    let ah = &a[n..3 * n];

    let mut r1 = vec![0u64; n];
    mp_div_d2n1n(qhat, &mut r1, ah, b1, n);

    let l = 2 * n + 1;
    let mut rbuf = vec![0u64; l];
    rbuf[..n].copy_from_slice(a0);
    rbuf[n..2 * n].copy_from_slice(&r1);

    let mut prod = vec![0u64; l];
    mp_mul_raw(&mut prod, qhat, n + 1, b0, n);

    let mut borrow = mp_sub_raw_inplace(&mut rbuf, l, &prod, l);
    while borrow != 0 {
        mp_dec1_raw(qhat, n + 1);
        let addcarry = mp_add_raw_inplace(&mut rbuf, l, b, 2 * n);
        borrow = if addcarry != 0 { 0 } else { 1 };
    }
    r[..2 * n].copy_from_slice(&rbuf[..2 * n]);
}

#[inline(always)]
fn mp_bz_should_recurse(n: usize) -> bool {
    n % 2 == 0 && n >= 2
}

// Burnikel-Ziegler Alg.1 (D2n1n): divides a 2n-word A by an n-word B, B[n-1] != 0,
// producing a quotient Q of n+1 words and a remainder R of n words.
fn mp_div_d2n1n(q: &mut [u64], r: &mut [u64], a: &[u64], b: &[u64], n: usize) {
    if !mp_bz_should_recurse(n) {
        mp_divmod_schoolbook(q, r, a, 2 * n, b, n);
        return;
    }
    let n2 = n / 2;
    let a0 = &a[..n2];
    let a1 = &a[n2..2 * n];

    let mut q1 = vec![0u64; n2 + 1];
    let mut r1 = vec![0u64; n];
    mp_div_d3n2n(&mut q1, &mut r1, a1, b, n2);

    let mut aa = vec![0u64; n + n2];
    aa[..n2].copy_from_slice(a0);
    aa[n2..n2 + n].copy_from_slice(&r1);

    let mut q2 = vec![0u64; n2 + 1];
    mp_div_d3n2n(&mut q2, r, &aa, b, n2);

    for x in q[..n + 1].iter_mut() {
        *x = 0;
    }
    q[..n2 + 1].copy_from_slice(&q2);
    mp_add_inplace_at(q, &q1, n2 + 1, n2);
}

// Burnikel-Ziegler's unsigned division of u by v, blockwise with block size n = vlen.
// q gets mp_div_qlen(ulen, vlen) words, r gets vlen words.
fn mp_div_unsigned(q: &mut [u64], r: &mut [u64], u: &[u64], ulen: usize, v: &[u64], vlen: usize) {
    let n = vlen;

    let shift = mp_clz_digit(v[n - 1]);
    let mut vn = vec![0u64; n];
    mp_shl_words(&mut vn, v, n, shift);

    let un_len = ulen + 1;
    let mut un = vec![0u64; un_len];
    let topcarry = mp_shl_words(&mut un, u, ulen, shift);
    un[ulen] = topcarry;

    let mut t = un_len / n;
    if un_len % n != 0 {
        t += 1;
    }
    let qbuf_len = t * n + 1;

    for x in q[..qbuf_len].iter_mut() {
        *x = 0;
    }

    let mut rem = vec![0u64; n];
    let mut window = vec![0u64; 2 * n];
    let mut qi = vec![0u64; n + 1];

    for i in (0..t).rev() {
        for k in 0..n {
            let j = i * n + k;
            window[k] = if j < un_len { un[j] } else { 0 };
        }
        if i == t - 1 {
            let borrow = mp_sub_raw(&mut rem, n, &window, n, &vn, n);
            if borrow != 0 {
                rem.copy_from_slice(&window[..n]);
            } else {
                q[i * n] = 1;
            }
            continue;
        }
        window[n..2 * n].copy_from_slice(&rem);
        mp_div_d2n1n(&mut qi, &mut rem, &window, &vn, n);
        mp_add_inplace_at(q, &qi, n + 1, i * n);
    }
    mp_shr_words(r, &rem, n, shift);
}

// Exact word count of the quotient buffer of mp_div_unsigned.
fn mp_div_qlen(ulen: usize, vlen: usize) -> usize {
    let n = vlen;
    let un_len = ulen + 1;
    let mut t = un_len / n;
    if un_len % n != 0 {
        t += 1;
    }
    t * n + 1
}

/// C: `ibz_div`. Euclidean division rounding towards zero: a = quotient*b + remainder,
/// |remainder| < |b|, remainder has the sign of a. Bounds: quotient gets `a.bitlen`,
/// remainder `b.bitlen`.
pub fn ibz_div(quotient: &mut Ibz, remainder: &mut Ibz, a: &Ibz, b: &Ibz) {
    // division by zero fails closed (C upstream: assert only)
    if ibz_is_zero(b) != 0 {
        ibz_fault_set();
        ibz_set(quotient, 0, 1);
        ibz_set(remainder, 0, 1);
        return;
    }
    let n = int_max(a.bitlen, b.bitlen);
    let l = nl(n);

    let a_neg = neg_mask(a);
    let b_neg = neg_mask(b);

    let mut abs_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut abs_b = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut abs_a, a, a_neg);
    ibz_cneg(&mut abs_b, b, b_neg);

    let mut ulen = l;
    while ulen > 1 && abs_a.limbs[ulen - 1] == 0 {
        ulen -= 1;
    }
    let mut vlen = l;
    while vlen > 1 && abs_b.limbs[vlen - 1] == 0 {
        vlen -= 1;
    }

    for x in quotient.limbs[..l].iter_mut() {
        *x = 0;
    }
    for x in remainder.limbs[..l].iter_mut() {
        *x = 0;
    }

    let mut a_lt_b = ulen < vlen;
    if !a_lt_b && ulen == vlen {
        for i in (0..ulen).rev() {
            if abs_a.limbs[i] != abs_b.limbs[i] {
                a_lt_b = abs_a.limbs[i] < abs_b.limbs[i];
                break;
            }
        }
    }

    if a_lt_b {
        remainder.limbs[..ulen].copy_from_slice(&abs_a.limbs[..ulen]);
    } else if !mp_bz_should_recurse(vlen) {
        mp_divmod_schoolbook(
            &mut quotient.limbs,
            &mut remainder.limbs,
            &abs_a.limbs,
            ulen,
            &abs_b.limbs,
            vlen,
        );
    } else {
        let qbuf_len = mp_div_qlen(ulen, vlen);

        let mut qbuf = vec![0u64; qbuf_len];
        let mut rbuf = vec![0u64; vlen];
        mp_div_unsigned(&mut qbuf, &mut rbuf, &abs_a.limbs, ulen, &abs_b.limbs, vlen);

        let qcopy = if qbuf_len < l { qbuf_len } else { l };
        quotient.limbs[..qcopy].copy_from_slice(&qbuf[..qcopy]);
        remainder.limbs[..vlen].copy_from_slice(&rbuf[..vlen]);
    }

    quotient.bitlen = a.bitlen;
    remainder.bitlen = b.bitlen;

    if a_neg != b_neg {
        neg_inplace(quotient);
    }
    if a_neg != 0 {
        neg_inplace(remainder);
    }
}

/// C: `ibz_div_2exp`. Right shift of a by exp bits (limb-wise logical shift over
/// `NLIMBS(a.bitlen)` limbs, exactly as C); bound `a.bitlen - exp` (at least 1).
pub fn ibz_div_2exp(quotient: &mut Ibz, a: &Ibz, exp: u32) {
    ibz_copy(quotient, a);

    if exp == 0 {
        return;
    }

    let iexp = if exp < MAX_BITS as u32 {
        exp as i32
    } else {
        MAX_BITS
    };

    multiple_mp_shiftr(&mut quotient.limbs, iexp as u32, nl(a.bitlen));
    quotient.bitlen = if iexp < a.bitlen { a.bitlen - iexp } else { 1 };
}

// Multiprecision left shift by 1...RADIX-1
#[inline]
fn mp_shiftl(x: &mut [u64], shift: u32, nwords: usize) {
    for i in (1..nwords).rev() {
        x[i] = (x[i] << shift) ^ (x[i - 1] >> (64 - shift));
    }
    x[0] <<= shift;
}

// In-place logical left shift of x by `shift` bits.
#[inline]
fn multiple_mp_shiftl(x: &mut [u64], shift: u32, nwords: usize) {
    let word_shift = (shift / 64) as i32;
    let bit_shift = shift % 64;

    for i in (0..nwords as i32).rev() {
        let src = i - word_shift;
        let lo = if src >= 0 { x[src as usize] } else { 0 };
        let hi = if src - 1 >= 0 {
            x[(src - 1) as usize]
        } else {
            0
        };
        x[i as usize] = if bit_shift == 0 {
            lo
        } else {
            (lo << bit_shift) | (hi >> (64 - bit_shift))
        };
    }
}

/// C: `ibz_set_bound_ct`. Constant-time variant of `ibz_set_bound` (bitlen public).
pub fn ibz_set_bound_ct(a: &mut Ibz, bitlen: i32) {
    let mut bitlen = int_max(bitlen, 0);
    bitlen = int_min(bitlen, MAX_BITS);

    if bitlen >= a.bitlen {
        let n0 = nl(a.bitlen);
        let n1 = nl(bitlen);
        let bit: u64 = if n0 > 0 { a.limbs[n0 - 1] >> 63 } else { 0 };
        for i in n0..n1 {
            a.limbs[i] = bit.wrapping_neg();
        }
        a.bitlen = bitlen;
    } else {
        a.bitlen = bitlen + (bitlen == 0) as i32;
        let n = num_limbs(a.bitlen);
        let b = a.bitlen - NBL * (n - 1);
        let n = n as usize;
        let mask_p: u64 = if b >= NBL { u64::MAX } else { (1u64 << b) - 1 };
        let signmask = 0u64.wrapping_sub((a.limbs[n - 1] >> (b - 1)) & 1);
        a.limbs[n - 1] = (a.limbs[n - 1] & mask_p) | (signmask & !mask_p);
    }
}

/// C: `ibz_bitsize_ct`. Bit size of |a| (0 for a == 0), constant-time in the value.
pub fn ibz_bitsize_ct(a: &Ibz) -> i32 {
    let nwords = num_limbs(a.bitlen);
    if nwords == 0 {
        return 0;
    }
    let mut abs_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut abs_a, a, neg_mask(a));
    let mut top_word: u64 = 0;
    let mut top_idx: i32 = 0;
    let mut found: u32 = 0;
    for i in (0..nwords).rev() {
        let w = abs_a.limbs[i as usize];
        let nz = ct_is_digit_nonzero(w);
        let take = ct_barrier_digit(0u64.wrapping_sub((nz & (1 - found)) as u64));
        top_word = (top_word & !take) | (w & take);
        top_idx = (((top_idx as u64) & !take) | ((i as u64) & take)) as i32;
        found |= nz;
    }
    top_idx * NBL + ct_limb_bit_length(top_word) as i32
}

/// C: `ibz_mul_2exp`. product = a * 2^exp, truncated to the capacity; bound `a.bitlen + exp`.
pub fn ibz_mul_2exp(product: &mut Ibz, a: &Ibz, exp: u32) {
    ibz_copy(product, a);

    if exp == 0 {
        return;
    }

    let iexp = if exp < MAX_BITS as u32 {
        exp as i32
    } else {
        MAX_BITS
    };

    let mut bitlen_out = a.bitlen + iexp;
    // the shift truncates at the capacity; fail closed if significant bits would be shifted out
    if bitlen_out > MAX_BITS {
        let sz = ibz_bitsize(a);
        if sz != 0 && sz + iexp > MAX_BITS - 1 {
            ibz_fault_set();
        }
    }
    bitlen_out = int_min(bitlen_out, MAX_BITS);
    ibz_set_bound(product, bitlen_out);

    multiple_mp_shiftl(&mut product.limbs, iexp as u32, nl(bitlen_out));
}

fn digit_tailzerolen(x: u64) -> i32 {
    // C: __builtin_ctzg(x, 0) where available, else a masked binary search; they differ only
    // for x == 0, where the caller masks the result away.
    let mut x = x;
    let mut n: i32 = 0;
    let mut shift = 32u32;
    while shift >= 1 {
        let low_mask = (1u64 << shift) - 1;
        let hi = x >> shift;
        let low_is_zero = 1 - ct_is_digit_nonzero(x & low_mask);
        let mask = 0u64.wrapping_sub(low_is_zero as u64);
        x = ((x ^ hi) & mask) ^ x;
        n += ((shift as u64) & mask) as i32;
        shift >>= 1;
    }
    n
}

/// C: `ibz_two_adic`. Position of the lowest set bit (0 for the value 0).
pub fn ibz_two_adic(pow: &Ibz) -> i32 {
    let nwords = num_limbs(pow.bitlen);

    let mut result: i32 = 0;
    let mut found: u32 = 0;

    for i in 0..nwords {
        let w = pow.limbs[i as usize];
        let nz = ct_is_digit_nonzero(w);
        let candidate = i * 64 + digit_tailzerolen(w);

        let mask = -((nz & (1 - found)) as i32);
        result = ((result ^ candidate) & mask) ^ result;
        found |= nz;
        if found != 0 {
            break;
        }
    }

    result
}

/// C: `ibz_mod`. r = a mod b, always non-negative (the sign of b is ignored).
pub fn ibz_mod(r: &mut Ibz, a: &Ibz, b: &Ibz) {
    // reduction modulo zero fails closed (C upstream: assert only)
    if ibz_is_zero(b) != 0 {
        ibz_fault_set();
        ibz_set(r, 0, 1);
        return;
    }
    let n = int_max(a.bitlen, b.bitlen);
    let l = nl(n);

    let a_neg = neg_mask(a);
    let b_neg = neg_mask(b);

    let mut abs_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut abs_b = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut abs_a, a, a_neg);
    ibz_cneg(&mut abs_b, b, b_neg);

    let mut ulen = l;
    while ulen > 1 && abs_a.limbs[ulen - 1] == 0 {
        ulen -= 1;
    }
    let mut vlen = l;
    while vlen > 1 && abs_b.limbs[vlen - 1] == 0 {
        vlen -= 1;
    }

    for x in r.limbs[..l].iter_mut() {
        *x = 0;
    }

    let mut a_lt_b = ulen < vlen;
    if !a_lt_b && ulen == vlen {
        for i in (0..ulen).rev() {
            if abs_a.limbs[i] != abs_b.limbs[i] {
                a_lt_b = abs_a.limbs[i] < abs_b.limbs[i];
                break;
            }
        }
    }

    if a_lt_b {
        r.limbs[..ulen].copy_from_slice(&abs_a.limbs[..ulen]);
    } else if !mp_bz_should_recurse(vlen) {
        let mut qscratch = [0u64; IBZ_NLIMBS];
        mp_divmod_schoolbook(
            &mut qscratch,
            &mut r.limbs,
            &abs_a.limbs,
            ulen,
            &abs_b.limbs,
            vlen,
        );
    } else {
        let qbuf_len = mp_div_qlen(ulen, vlen);

        let mut qbuf = vec![0u64; qbuf_len];
        let mut rbuf = vec![0u64; vlen];
        mp_div_unsigned(&mut qbuf, &mut rbuf, &abs_a.limbs, ulen, &abs_b.limbs, vlen);
        r.limbs[..vlen].copy_from_slice(&rbuf[..vlen]);
    }

    r.bitlen = b.bitlen;
    if a_neg != 0 {
        neg_inplace(r);
    }

    if ibz_is_positive(r) == 0 {
        let t = *r;
        if b_neg != 0 {
            ibz_sub(r, &t, b);
        } else {
            ibz_add(r, &t, b);
        }
    }
}

// Multiprecision modulo 2^e
fn mp_mod_2exp(a: &mut [u64], e: u32, nwords: u32) {
    let q = e >> 6;
    let r = e & 63;

    if q < nwords {
        a[q as usize] &= (1u64 << r) - 1;

        for i in (q + 1)..nwords {
            a[i as usize] = 0;
        }
    }
}

/// C: `ibz_mod2exp`. r = a mod 2^exp in [0, 2^exp), bound `exp + 1`.
pub fn ibz_mod2exp(r: &mut Ibz, a: &Ibz, exp: u32) {
    ibz_copy(r, a);
    ibz_set_bound(r, exp as i32 + 1);
    mp_mod_2exp(&mut r.limbs, exp, num_limbs(exp as i32 + 1) as u32);
}

/// C: `ibz_mod_ui`. n mod d for a single-word d (C: `unsigned long`; the 64-bit layout is used).
pub fn ibz_mod_ui(n: &Ibz, d: u64) -> u64 {
    let d_digits = [d];

    let mut d_ibz = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_copy_bits(&mut d_ibz, &d_digits, 64);

    let mut r = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_mod(&mut r, n, &d_ibz);

    r.limbs[0]
}

/// C: `ibz_divides`. -1 if a is divisible by b, 0 otherwise.
pub fn ibz_divides(a: &Ibz, b: &Ibz) -> i32 {
    let mut r = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_mod(&mut r, a, b);
    ibz_is_zero(&r)
}

/// C: `ibz_pow`. pow = x^e (`ebits` is unused, as in C).
pub fn ibz_pow(pow: &mut Ibz, x: &Ibz, e: u32, _ebits: i32) {
    let mut e = e;
    let mut r0 = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut r1 = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_copy(&mut r0, &IBZ_CONST_ONE);
    ibz_copy(&mut r1, x);
    while e != 0 {
        if e & 1 != 0 {
            let t = r0;
            ibz_mul(&mut r0, &t, &r1);
        }
        e >>= 1;
        if e != 0 {
            let t = r1;
            ibz_mul(&mut r1, &t, &t);
        }
    }
    ibz_copy(pow, &r0);
}

pub(super) fn ibz_to_modq(a: &mut Spint, x: &Ibz) {
    let nlimbs = num_limbs(x.bitlen);
    for i in 0..MODQLIMBS {
        let bitpos = (i as i32) * MODQRADIX;
        if bitpos >= x.bitlen {
            a[i] = 0;
            continue;
        }
        let limb = bitpos / NBL;
        let offset = bitpos % NBL;
        let mut v: u128 = (x.limbs[limb as usize] as u128) >> offset;
        if offset != 0 && offset + MODQRADIX > NBL && limb + 1 < nlimbs {
            v |= (x.limbs[(limb + 1) as usize] as u128) << (NBL - offset);
        }
        a[i] = (v as u64) & MODQLIMBMASK;
    }
}

fn ibz_from_modq(x: &mut Ibz, a: &Spint, numwords: i32) {
    let mut aa = [0u64; MODQLIMBS];
    modqx_modcpy(a, &mut aa, numwords);
    ibz_set(x, 0, 1);
    for i in (0..numwords as usize).rev() {
        let t = *x;
        ibz_mul_2exp(x, &t, MODQRADIX as u32);
        x.limbs[0] |= aa[i] & MODQLIMBMASK;
    }
    x.bitlen = numwords * MODQRADIX + 1;
}

/// C: `ibz_pow_mod`. res = x^e mod p for an odd p, assuming 0 <= x, e < p. Bound `p.bitlen`.
pub fn ibz_pow_mod(res: &mut Ibz, x: &Ibz, e: &Ibz, p: &Ibz) {
    let mut pp = [0u64; MODQLIMBS];
    let mut ee = [0u64; MODQLIMBS];
    let mut xx = [0u64; MODQLIMBS];
    let mut two_p = [0u64; MODQLIMBS];
    let mut table = [[0u64; MODQLIMBS]; TABLE_SIZE];
    let pbitlen = p.bitlen;
    let numwords = (p.bitlen + MODQRADIX + 1) / MODQRADIX;
    // fail closed if the modulus does not fit the Montgomery mod-q layer or is not odd and positive
    if !ibz_modq_modulus_ok(p) || ibz_is_positive(x) == 0 || ibz_is_positive(e) == 0 {
        ibz_fault_set();
        ibz_set(res, 0, 1);
        return;
    }
    ibz_to_modq(&mut pp, p);
    modqx_modcpy(&pp, &mut two_p, numwords);
    modqx_modshl(1, &mut two_p, numwords);
    ibz_to_modq(&mut xx, x);
    let t = xx;
    modqx_nresx(&t, &mut xx, &two_p, numwords);
    ibz_to_modq(&mut ee, e);
    let ndash = modqx_getndash(pp[0]);
    modqx_modone(&mut table[0], &two_p, numwords);
    let t = xx;
    modqx_modxpowe_windowed(&pp, &two_p, ndash, &t, &ee, &mut table, &mut xx, numwords);
    let t = xx;
    modqx_redc(&t, &mut xx, &pp, ndash, numwords);
    ibz_from_modq(res, &xx, numwords);
    res.bitlen = pbitlen;
}

pub(super) fn ibz_bit_at(x: &Ibz, i: i32) -> i32 {
    ((x.limbs[(i / NBL) as usize] >> (i % NBL)) & 1) as i32
}

// Modular exponentiation s = x^e mod n, entirely in Montgomery form (the libnewciphers
// fixed-window replacement of upstream's sliding window; `window` is unused).
pub(super) fn modxpowe_non_ct(
    s: &mut Spint,
    x: &Spint,
    e: &Ibz,
    n: &Spint,
    two_n: &Spint,
    ndash: u64,
    numwords: i32,
    _window: i32,
) {
    let mut ee = [0u64; MODQLIMBS];
    let mut xx = [0u64; MODQLIMBS];
    let mut one = [0u64; MODQLIMBS];
    let mut table = [[0u64; MODQLIMBS]; TABLE_SIZE];
    ibz_to_modq(&mut ee, e);
    modqx_modcpy(x, &mut xx, numwords);
    one[0] = 1;
    modqx_nresx(&one, &mut table[0], two_n, numwords);
    modqx_modxpowe_windowed(n, two_n, ndash, &xx, &ee, &mut table, s, numwords);
}

/// C: `ibz_sqrt_m1_mod`. A square root of -1 modulo a prime p = 1 mod 4. Draws from the default
/// PRNG domain. Bound `p.bitlen`.
pub fn ibz_sqrt_m1_mod(res: &mut Ibz, p: &Ibz) {
    let mut x = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut e = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let pbitlen = p.bitlen;
    let window = if ibz_bitsize(p) <= 160 { 4 } else { 6 };
    let numwords = (p.bitlen + MODQRADIX + 1) / MODQRADIX;
    let mut pp = [0u64; MODQLIMBS];
    let mut xx = [0u64; MODQLIMBS];
    let mut yy = [0u64; MODQLIMBS];
    let mut two_p = [0u64; MODQLIMBS];
    let mut one = [0u64; MODQLIMBS];

    // fail closed on a modulus outside the function's domain
    if !ibz_modq_modulus_ok(p) || (ibz_get(p) & 3) != 1 {
        ibz_fault_set();
        ibz_set(res, 0, 1);
        return;
    }
    ibz_to_modq(&mut pp, p);
    modqx_modcpy(&pp, &mut two_p, numwords);
    modqx_modshl(1, &mut two_p, numwords);
    ibz_div_2exp(&mut e, p, 2);
    let ndash = modqx_getndash(pp[0]);
    modqx_modone(&mut one, &two_p, numwords);
    // Bounded: for a prime p = 1 mod 4 every draw succeeds with probability 1/2, so 256 failures mean
    // that p is not such a prime (or that the PRNG failed): fail closed instead of looping forever.
    let mut tries = 0;
    loop {
        if tries >= 256 || ibz_rand_interval(&mut x, &IBZ_CONST_ZERO, p) == 0 {
            ibz_fault_set();
            ibz_set(res, 0, 1);
            return;
        }
        tries += 1;
        ibz_to_modq(&mut xx, &x);
        let t = xx;
        modxpowe_non_ct(&mut xx, &t, &e, &pp, &two_p, ndash, numwords, window);
        modqx_modsqr(&xx, &mut yy, &pp, ndash, numwords);
        let t = yy;
        modqx_modadd(&t, &one, &mut yy, &two_p, numwords);
        if modqx_modis0(&yy, &pp, ndash, numwords) != 0 {
            break;
        }
    }
    let t = xx;
    modqx_redc(&t, &mut xx, &pp, ndash, numwords);
    ibz_from_modq(res, &xx, numwords);
    res.bitlen = pbitlen;
}

// Variable-time Tonelli-Shanks square root modulo p = 1 mod 4
fn ibz_sqrt_mod_p_1mod4(sqrt: &mut Ibz, a: &Ibz, p: &Ibz) -> i32 {
    let pbitlen = p.bitlen;
    let numwords = (p.bitlen + MODQRADIX + 1) / MODQRADIX;
    let window = if ibz_bitsize(p) <= 160 { 4 } else { 6 };
    // fail closed on arguments outside the function's domain
    if !ibz_modq_modulus_ok(p) || ibz_is_positive(a) == 0 || ibz_cmp(p, &IBZ_CONST_THREE) <= 0 {
        ibz_fault_set();
        ibz_set(sqrt, 0, 1);
        return 0;
    }

    // Factor p-1 = q * 2^s with q odd
    let mut pm1 = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut q = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut qp1o2 = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut z = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_sub(&mut pm1, p, &IBZ_CONST_ONE);
    let s = ibz_two_adic(&pm1);
    ibz_div_2exp(&mut q, &pm1, s as u32);
    ibz_add(&mut qp1o2, &q, &IBZ_CONST_ONE);
    let t = qp1o2;
    ibz_div_2exp(&mut qp1o2, &t, 1);

    // Find a fixed quadratic non-residue z
    // bounded (a prime p has (p-1)/2 non-residues: 256 failures mean p is not prime or the PRNG failed)
    let mut tries = 0;
    loop {
        if tries >= 256 || ibz_rand_interval(&mut z, &IBZ_CONST_ONE, &pm1) == 0 {
            ibz_fault_set();
            ibz_set(sqrt, 0, 1);
            return 0;
        }
        tries += 1;
        if ibz_legendre(&z, p) == -1 {
            break;
        }
    }

    let mut pp = [0u64; MODQLIMBS];
    let mut two_p = [0u64; MODQLIMBS];
    let mut one = [0u64; MODQLIMBS];
    let mut aa = [0u64; MODQLIMBS];
    let mut zz = [0u64; MODQLIMBS];
    let mut cc = [0u64; MODQLIMBS];
    let mut tt = [0u64; MODQLIMBS];
    let mut rr = [0u64; MODQLIMBS];
    let mut bb = [0u64; MODQLIMBS];
    let mut bsq = [0u64; MODQLIMBS];
    let mut tmp = [0u64; MODQLIMBS];
    ibz_to_modq(&mut pp, p);
    modqx_modcpy(&pp, &mut two_p, numwords);
    modqx_modshl(1, &mut two_p, numwords);
    let ndash = modqx_getndash(pp[0]);
    modqx_modone(&mut one, &two_p, numwords);

    ibz_to_modq(&mut aa, a);
    let t = aa;
    modqx_nresx(&t, &mut aa, &two_p, numwords);
    ibz_to_modq(&mut zz, &z);
    let t = zz;
    modqx_nresx(&t, &mut zz, &two_p, numwords);

    modxpowe_non_ct(&mut cc, &zz, &q, &pp, &two_p, ndash, numwords, window); // c = z^q
    modxpowe_non_ct(&mut tt, &aa, &q, &pp, &two_p, ndash, numwords, window); // t = a^q
    modxpowe_non_ct(&mut rr, &aa, &qp1o2, &pp, &two_p, ndash, numwords, window); // R = a^((q+1)/2)

    let mut m = s;
    while modqx_modcmp(&tt, &one, &pp, ndash, numwords) == 0 {
        // Find the least i in (0, M) such that t^(2^i) = 1
        modqx_modcpy(&tt, &mut tmp, numwords);
        let mut i = 0;
        while modqx_modcmp(&tmp, &one, &pp, ndash, numwords) == 0 {
            modsqr_assign(&mut tmp, &pp, ndash, numwords);
            i += 1;
            if i >= m {
                return 0; // Number is not a square
            }
        }

        // b = c^(2^(M-i-1))
        modqx_modcpy(&cc, &mut bb, numwords);
        for _ in 0..(m - i - 1) {
            modsqr_assign(&mut bb, &pp, ndash, numwords);
        }
        modmul_assign(&mut rr, &bb, &pp, ndash, numwords); // R = R*b
        modqx_modsqr(&bb, &mut bsq, &pp, ndash, numwords); // b^2
        modmul_assign(&mut tt, &bsq, &pp, ndash, numwords); // t = t*b^2
        modqx_modcpy(&bsq, &mut cc, numwords); // c = b^2
        m = i;
    }

    let t = rr;
    modqx_redc(&t, &mut rr, &pp, ndash, numwords);
    ibz_from_modq(sqrt, &rr, numwords);
    sqrt.bitlen = pbitlen;
    1
}

// Variable-time exponentiation-based square root modulo p = 3 mod 4
fn ibz_sqrt_mod_p_3mod4(sqrt: &mut Ibz, a: &Ibz, p: &Ibz) -> i32 {
    let pbitlen = p.bitlen;
    let numwords = (p.bitlen + MODQRADIX + 1) / MODQRADIX;
    let window = if ibz_bitsize(p) <= 160 { 4 } else { 6 };
    // fail closed on arguments outside the function's domain
    if !ibz_modq_modulus_ok(p) || ibz_is_positive(a) == 0 {
        ibz_fault_set();
        ibz_set(sqrt, 0, 1);
        return 0;
    }

    // e = (p+1)/4
    let mut e = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_add(&mut e, p, &IBZ_CONST_ONE);
    let t = e;
    ibz_div_2exp(&mut e, &t, 2);

    let mut pp = [0u64; MODQLIMBS];
    let mut two_p = [0u64; MODQLIMBS];
    let mut aa = [0u64; MODQLIMBS];
    let mut ss = [0u64; MODQLIMBS];
    ibz_to_modq(&mut pp, p);
    modqx_modcpy(&pp, &mut two_p, numwords);
    modqx_modshl(1, &mut two_p, numwords);
    let ndash = modqx_getndash(pp[0]);
    ibz_to_modq(&mut aa, a);
    let t = aa;
    modqx_nresx(&t, &mut aa, &two_p, numwords);

    modxpowe_non_ct(&mut ss, &aa, &e, &pp, &two_p, ndash, numwords, window); // a^((p+1)/4)
    modqx_modsqr(&ss, &mut two_p, &pp, ndash, numwords);
    let result = 1 & modqx_modcmp(&two_p, &aa, &pp, ndash, numwords);

    let t = ss;
    modqx_redc(&t, &mut ss, &pp, ndash, numwords);
    ibz_from_modq(sqrt, &ss, numwords);
    sqrt.bitlen = pbitlen;
    -result
}

/// C: `ibz_sqrt_mod_p`. Square root of a modulo an odd prime p (0 <= a < p).
///
/// Return values exactly as C: for p = 3 mod 4: -1 on success, 0 if a is a non-square (sqrt is
/// written in both cases); for p = 1 mod 4 (Tonelli-Shanks, draws from the default PRNG
/// domain): **1** on success, 0 if a is a non-square; 0 for even p.
pub fn ibz_sqrt_mod_p(sqrt: &mut Ibz, a: &Ibz, p: &Ibz) -> i32 {
    if (ibz_get(p) & 3) == 3 {
        ibz_sqrt_mod_p_3mod4(sqrt, a, p)
    } else if (ibz_get(p) & 3) == 1 {
        ibz_sqrt_mod_p_1mod4(sqrt, a, p)
    } else {
        0
    }
}

/// C: `ibz_cmp`. +1 if a > b, 0 if a == b, -1 if a < b.
pub fn ibz_cmp(a: &Ibz, b: &Ibz) -> i32 {
    let la = nl(a.bitlen);
    let lb = nl(b.bitlen);

    let a_hi = (a.limbs[la - 1] >> 63).wrapping_neg();
    let b_hi = (b.limbs[lb - 1] >> 63).wrapping_neg();

    let mut gt: u64 = 0;
    let mut lt: u64 = 0;
    let top = if la > lb { la } else { lb };
    for i in (0..top).rev() {
        let a_limb = if i < la { a.limbs[i] } else { a_hi };
        let b_limb = if i < lb { b.limbs[i] } else { b_hi };
        let undecided = !(gt | lt);
        gt |= undecided & 0u64.wrapping_sub(ct_is_digit_lessthan(b_limb, a_limb) as u64);
        lt |= undecided & 0u64.wrapping_sub(ct_is_digit_lessthan(a_limb, b_limb) as u64);
    }
    let sign_differs = a_hi ^ b_hi;
    gt = (gt & !sign_differs) | (b_hi & sign_differs);
    lt = (lt & !sign_differs) | (a_hi & sign_differs);
    (gt & 1) as i32 - (lt & 1) as i32
}

/// C: `ibz_cmp_int32`. Compares x with y (y != i32::MIN).
pub fn ibz_cmp_int32(x: &Ibz, y: i32) -> i32 {
    let mut yy = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_set(&mut yy, y as i64, 32);
    ibz_cmp(x, &yy)
}

/// C: `ibz_is_zero`. -1 if x == 0, 0 otherwise.
pub fn ibz_is_zero(x: &Ibz) -> i32 {
    let mut acc: u64 = 0;
    for i in 0..nl(x.bitlen) {
        acc |= x.limbs[i];
    }
    -(ct_is_digit_zero(acc) as i32)
}

/// C: `ibz_is_one`. -1 if x == 1, 0 otherwise.
pub fn ibz_is_one(x: &Ibz) -> i32 {
    let mut acc: u64 = x.limbs[0] ^ 1;
    for i in 1..nl(x.bitlen) {
        acc |= x.limbs[i];
    }
    -(ct_is_digit_zero(acc) as i32)
}

/// C: `ibz_is_positive`. -1 if x >= 0, 0 otherwise.
#[inline]
pub fn ibz_is_positive(x: &Ibz) -> i32 {
    let n = nl(x.bitlen);
    ((x.limbs[n - 1] >> 63) as i32) - 1
}

/// C: `ibz_is_even`. -1 if x is even, 0 otherwise.
#[inline]
pub fn ibz_is_even(x: &Ibz) -> i32 {
    -(((x.limbs[0] & 1) ^ 1) as i32)
}

/// C: `ibz_is_odd`. -1 if x is odd, 0 otherwise.
#[inline]
pub fn ibz_is_odd(x: &Ibz) -> i32 {
    -((x.limbs[0] & 1) as i32)
}

/// C: `ibz_rand_interval_with_domain`. Uniform value in [a, b] drawn from `domain`
/// (`(b.bitlen + 64 + 7) / 8` bytes per attempt). Returns -1 on success, 0 on failure.
/// Bound of the result: `b.bitlen`.
pub fn ibz_rand_interval_with_domain(
    rand: &mut Ibz,
    a: &Ibz,
    b: &Ibz,
    domain: &mut PrngDomain,
) -> i32 {
    let mut t = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut bma = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_sub(&mut bma, b, a);
    let tmp = bma;
    ibz_add(&mut bma, &tmp, &IBZ_CONST_ONE);
    let numbits = b.bitlen + 64; // Add 64 bits to reduce bias
                                 // Fail closed (C upstream: assert only): an empty interval would divide by zero below, and an upper
                                 // bound within 64 bits of the capacity does not leave room for the sampled value.
    if numbits >= MAX_BITS || ibz_cmp(&bma, &IBZ_CONST_ZERO) <= 0 {
        ibz_fault_set();
        return 0;
    }
    let numbytes = ((numbits + 7) / 8) as usize;
    let numwords = (numbits / NBL + 1) as usize;
    let padlen = numbits - (numwords as i32 - 1) * NBL;
    let mut bytes = [0u8; IBZ_NLIMBS * 8];
    loop {
        if domain.random_bytes(&mut bytes[..numbytes]) != 0 {
            return 0;
        }
        // The bytes overwrite the little-endian memory image of t.limbs.
        for k in 0..numbytes {
            let sh = 8 * (k % 8);
            let l = &mut t.limbs[k / 8];
            *l = (*l & !(0xffu64 << sh)) | ((bytes[k] as u64) << sh);
        }
        t.limbs[numwords - 1] &= (1u64 << padlen) - 1;
        t.bitlen = numbits + 1;
        let tmp = t;
        ibz_add(&mut t, &tmp, &bma);
        if ibz_bitsize(&t) <= numbits {
            break;
        }
    }
    nc_common::ct::memzero(&mut bytes);
    let tmp = t;
    ibz_mod(&mut t, &tmp, &bma);
    ibz_add(rand, a, &t);
    ibz_set_bound(rand, b.bitlen);
    -1
}

/// C: `ibz_rand_interval`. Samples from the default PRNG domain of this thread.
pub fn ibz_rand_interval(rand: &mut Ibz, a: &Ibz, b: &Ibz) -> i32 {
    with_default_domain(|d| ibz_rand_interval_with_domain(rand, a, b, d))
}

/// C: `ibz_rand_interval_minm_m_with_domain`. Uniform value in [-m, m], bound 32.
pub fn ibz_rand_interval_minm_m_with_domain(
    rand: &mut Ibz,
    m: i32,
    domain: &mut PrngDomain,
) -> i32 {
    let mut mm = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_set(&mut mm, m as i64, 32);
    let t = mm;
    ibz_add(&mut mm, &t, &t);
    let ret = ibz_rand_interval_with_domain(rand, &IBZ_CONST_ZERO, &mm, domain);
    if ret == 0 {
        return 0;
    }
    ibz_set(&mut mm, m as i64, 32);
    let t = *rand;
    ibz_sub(rand, &t, &mm);
    ibz_set_bound(rand, 32);
    ret
}

/// C: `ibz_rand_interval_minm_m`. Samples from the default PRNG domain of this thread.
pub fn ibz_rand_interval_minm_m(rand: &mut Ibz, m: i32) -> i32 {
    with_default_domain(|d| ibz_rand_interval_minm_m_with_domain(rand, m, d))
}

// Bit length of a single digit.
fn digit_bitlen(x: u64) -> i32 {
    // C: NUM_BITS_LIMB - __builtin_clzg(x, 0) where available, else a masked binary search;
    // they agree for every x != 0, and no caller passes 0.
    let mut x = x;
    let mut n: i32 = 0;
    let mut shift = 32u32;
    while shift >= 1 {
        let hi = x >> shift;
        let mask = 0u64.wrapping_sub(ct_is_digit_nonzero(hi) as u64);
        x = ((x ^ hi) & mask) ^ x;
        n += ((shift as u64) & mask) as i32;
        shift >>= 1;
    }
    n + (x & 1) as i32
}

/// C: `ibz_bitsize`. Bit size of |a| (0 for a == 0).
#[inline]
pub fn ibz_bitsize(a: &Ibz) -> i32 {
    ibz_bitsize_ct(a)
}

/// C: `ibz_size_in_base`. Exact digit count for power-of-two bases, an upper bound otherwise.
pub fn ibz_size_in_base(a: &Ibz, base: i32) -> i32 {
    if base < 2 {
        return 0;
    }

    let n = ibz_bitsize(a);
    if n == 0 {
        return 0;
    }

    if (base & (base - 1)) == 0 {
        let k = digit_bitlen(base as i64 as u64) - 1;
        return (n + k - 1) / k;
    }

    let b = digit_bitlen(base as i64 as u64) - 1;
    (n + b - 1) / b + 1
}

/// C: `ibz_mul_by_int_and_set_bound`. prod = a * b with the bound set to `result_bound`.
pub fn ibz_mul_by_int_and_set_bound(prod: &mut Ibz, a: &Ibz, b: i32, result_bound: i32) {
    let xs = 0u64.wrapping_sub((b < 0) as u64);
    let xmag = ((b as i64 as u64) ^ xs).wrapping_sub(xs); // |b|

    let la = nl(a.bitlen);
    let asg: u64 = if la > 0 {
        0u64.wrapping_sub(a.limbs[la - 1] >> 63)
    } else {
        0
    };
    ibz_cneg(prod, a, asg); // prod = |a|

    let n = nl(result_bound);
    let mut carry: u128 = 0;
    for i in 0..n {
        let ai = if i < la { prod.limbs[i] } else { 0 };
        let t = (ai as u128) * (xmag as u128) + carry;
        prod.limbs[i] = t as u64;
        carry = t >> 64;
    }
    prod.bitlen = (n as i32) * NBL;
    cneg_inplace(prod, asg ^ xs);
    ibz_set_bound_ct(prod, result_bound);
}

/// C: `ibz_add_and_set_bound`. sum = a + b with the bound set to `result_bound`.
pub fn ibz_add_and_set_bound(sum: &mut Ibz, a: &Ibz, b: &Ibz, result_bound: i32) {
    ibz_add(sum, a, b);
    ibz_set_bound_ct(sum, result_bound);
}

/// C: `ibz_add_int_and_set_bound`. sum = a + b with the bound set to `result_bound`.
pub fn ibz_add_int_and_set_bound(sum: &mut Ibz, a: &Ibz, b: i32, result_bound: i32) {
    let mut bb = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_set(&mut bb, b as i64, 32);
    ibz_add(sum, a, &bb);
    ibz_set_bound(sum, result_bound);
}

/// C: `ibz_extract_i64`. sign(a) * (bits [offset, offset+63) of |a|).
pub fn ibz_extract_i64(a: &Ibz, offset: i32) -> i64 {
    let mut u = ibz_extract_u64(a, offset);
    u &= (1u64 << 63) - 1;
    let s: i64 = 1 - 2 * ((ibz_is_positive(a) + 1) as i64);
    s.wrapping_mul(u as i64)
}

/// C: `ibz_extract_u64`. Bits [offset, offset+64) of |a|.
pub fn ibz_extract_u64(a: &Ibz, offset: i32) -> u64 {
    let mut abs_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut abs_a, a, neg_mask(a)); // |a|

    let n = nl(abs_a.bitlen);
    let word_off = offset >> 6;
    let bit_off = (offset & (NBL - 1)) as u32;
    let mut w = [0u64; 2];
    for j in 0..=1i32 {
        let mut acc: u64 = 0;
        for idx in 0..n {
            let hit = ct_barrier_digit(0u64.wrapping_sub(ct_is_digit_zero(
                ((idx as i32) ^ (word_off + j)) as i64 as u64,
            ) as u64));
            acc |= abs_a.limbs[idx] & hit;
        }
        w[j as usize] = acc;
    }

    (w[0] >> bit_off) | ((w[1] << 1) << (63 - bit_off))
}

// Lehmer's algorithm inner loop, double-digit version.
fn mp_lehmer_inner(
    x: u128,
    y: u128,
    a_out: &mut i64,
    b_out: &mut i64,
    c_out: &mut i64,
    d_out: &mut i64,
) -> i32 {
    let mut a: i128 = 1;
    let mut b: i128 = 0;
    let mut c: i128 = 0;
    let mut d: i128 = 1;
    let mut xx = x;
    let mut yy = y;
    const BOUND: i128 = 1i128 << 62;
    const Q_BOUND: u128 = 1u128 << 64;
    const Q_SMALL: i32 = 32;
    let mut steps = 0;

    loop {
        if yy == 0 {
            break;
        }

        let q: u128;
        let rem: u128;
        {
            let mut r = xx;
            let mut cnt = 0;
            while cnt < Q_SMALL && r >= yy {
                r -= yy;
                cnt += 1;
            }
            if r < yy {
                q = cnt as u128;
                rem = r;
            } else {
                let extra_q = r / yy;
                q = (Q_SMALL as u128).wrapping_add(extra_q);
                rem = r.wrapping_sub(extra_q.wrapping_mul(yy));
            }
        }

        if q >= Q_BOUND {
            break;
        }
        let w = q as i128;

        let n_c = a.wrapping_sub(w.wrapping_mul(c));
        let n_d = b.wrapping_sub(w.wrapping_mul(d));
        if n_c > BOUND || n_c < -BOUND || n_d > BOUND || n_d < -BOUND {
            break;
        }

        let n_a = c;
        let n_b = d;
        let nx = yy;
        let ny = rem;

        let mut v_diff = n_d.wrapping_sub(d);
        if v_diff < 0 {
            v_diff = -v_diff;
        }
        let abs_nd = if n_d < 0 { -n_d } else { n_d };
        if !(ny >= (abs_nd as u128) && nx.wrapping_sub(ny) >= (v_diff as u128)) {
            break;
        }

        a = n_a;
        b = n_b;
        c = n_c;
        d = n_d;
        xx = nx;
        yy = ny;
        steps += 1;

        if b == 0 {
            break;
        }
    }

    *a_out = a as i64;
    *b_out = b as i64;
    *c_out = c as i64;
    *d_out = d as i64;
    steps
}

// result = A*u + B*v: A, B are signed single-digit values and u, v are nonnegative.
fn mp_lehmer_combine(
    result: &mut [u64],
    reslen: usize,
    a: i64,
    u: &[u64],
    len1: usize,
    b: i64,
    v: &[u64],
    len2: usize,
) {
    let neg1 = a < 0;
    let neg2 = b < 0;
    let abs1 = [if neg1 { a.wrapping_neg() } else { a } as u64];
    let abs2 = [if neg2 { b.wrapping_neg() } else { b } as u64];

    let mut term1 = vec![0u64; reslen];
    let mut term2 = vec![0u64; reslen];
    let mut tmp1 = vec![0u64; len1 + 1];
    let mut tmp2 = vec![0u64; len2 + 1];
    mp_mul_raw(&mut tmp1, u, len1, &abs1, 1);
    mp_mul_raw(&mut tmp2, v, len2, &abs2, 1);
    let c1 = if len1 + 1 < reslen { len1 + 1 } else { reslen };
    let c2 = if len2 + 1 < reslen { len2 + 1 } else { reslen };
    term1[..c1].copy_from_slice(&tmp1[..c1]);
    term2[..c2].copy_from_slice(&tmp2[..c2]);

    if neg1 == neg2 {
        let _ = mp_add_raw(result, reslen, &term1, reslen, &term2, reslen);
    } else {
        let (pos_term, neg_term) = if neg1 {
            (&term2, &term1)
        } else {
            (&term1, &term2)
        };
        let _ = mp_sub_raw(result, reslen, pos_term, reslen, neg_term, reslen);
    }
}

// Multiprecision comparison: (1) a>b, (0) a=b, (-1) a<b
#[inline]
fn mp_compare(a: &[u64], b: &[u64], nwords: usize) -> i32 {
    let mut gt: u64 = 0;
    let mut lt: u64 = 0;
    for i in (0..nwords).rev() {
        let undecided = !(gt | lt);
        gt |= undecided & 0u64.wrapping_sub(ct_is_digit_lessthan(b[i], a[i]) as u64);
        lt |= undecided & 0u64.wrapping_sub(ct_is_digit_lessthan(a[i], b[i]) as u64);
    }
    (gt & 1) as i32 - (lt & 1) as i32
}

#[inline]
fn trimmed_len(x: &[u64], l: usize) -> usize {
    let mut len = l;
    while len > 1 && x[len - 1] == 0 {
        len -= 1;
    }
    len
}

// The Lehmer step selection shared by ibz_gcd / ibz_xgcd / ibz_invmod.
#[inline]
fn lehmer_select(
    u: &[u64],
    v: &[u64],
    ulen: usize,
    vlen: usize,
    a: &mut i64,
    b: &mut i64,
    c: &mut i64,
    d: &mut i64,
) -> i32 {
    if ulen as i32 - vlen as i32 >= 2 {
        0
    } else {
        let has_lo = ulen >= 2;
        let x = ((u[ulen - 1] as u128) << 64) | (if has_lo { u[ulen - 2] as u128 } else { 0 });
        let y = ((v[ulen - 1] as u128) << 64) | (if has_lo { v[ulen - 2] as u128 } else { 0 });
        mp_lehmer_inner(x, y, a, b, c, d)
    }
}

/// C: `ibz_gcd`. Non-negative gcd (Lehmer); bound max(a.bitlen, b.bitlen); gcd(0,0) = 0 with
/// bound 1.
pub fn ibz_gcd(gcd: &mut Ibz, a: &Ibz, b: &Ibz) {
    if ibz_is_zero(a) != 0 && ibz_is_zero(b) != 0 {
        ibz_set(gcd, 0, 0);
        return;
    }
    let n = int_max(a.bitlen, b.bitlen);
    let l = nl(n);

    let a_neg = neg_mask(a);
    let b_neg = neg_mask(b);
    let mut abs_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut abs_b = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut abs_a, a, a_neg);
    ibz_cneg(&mut abs_b, b, b_neg);

    let mut u = [0u64; IBZ_NLIMBS];
    let mut v = [0u64; IBZ_NLIMBS];
    if mp_compare(&abs_a.limbs, &abs_b.limbs, l) >= 0 {
        u[..l].copy_from_slice(&abs_a.limbs[..l]);
        v[..l].copy_from_slice(&abs_b.limbs[..l]);
    } else {
        u[..l].copy_from_slice(&abs_b.limbs[..l]);
        v[..l].copy_from_slice(&abs_a.limbs[..l]);
    }

    let mut ulen = trimmed_len(&u, l);
    let mut vlen = trimmed_len(&v, l);

    loop {
        if v[vlen - 1] == 0 {
            break;
        }

        let (mut ca, mut cb, mut cc, mut cd) = (0i64, 0i64, 0i64, 0i64);
        let steps = lehmer_select(&u, &v, ulen, vlen, &mut ca, &mut cb, &mut cc, &mut cd);

        if steps == 0 {
            let qbuf_len = mp_div_qlen(ulen, vlen);

            let mut qbuf = vec![0u64; qbuf_len];
            let mut rbuf = vec![0u64; vlen];
            mp_div_unsigned(&mut qbuf, &mut rbuf, &u, ulen, &v, vlen);

            u[..vlen].copy_from_slice(&v[..vlen]);
            for x in u[vlen..l].iter_mut() {
                *x = 0;
            }
            v[..vlen].copy_from_slice(&rbuf[..vlen]);
            for x in v[vlen..l].iter_mut() {
                *x = 0;
            }
        } else {
            let reslen = (if ulen > vlen { ulen } else { vlen }) + 2;
            let mut new_u = vec![0u64; reslen];
            let mut new_v = vec![0u64; reslen];
            mp_lehmer_combine(&mut new_u, reslen, ca, &u, ulen, cb, &v, vlen);
            mp_lehmer_combine(&mut new_v, reslen, cc, &u, ulen, cd, &v, vlen);

            for x in u[..l].iter_mut() {
                *x = 0;
            }
            for x in v[..l].iter_mut() {
                *x = 0;
            }
            let ccount = if reslen < l { reslen } else { l };
            u[..ccount].copy_from_slice(&new_u[..ccount]);
            v[..ccount].copy_from_slice(&new_v[..ccount]);
        }

        ulen = trimmed_len(&u, l);
        vlen = trimmed_len(&v, l);
    }

    gcd.bitlen = n;
    gcd.limbs[..l].copy_from_slice(&u[..l]);
}

// Multiplies a single-word signed coefficient by an ibz_t.
fn mp_mul_small_signed(prod: &mut Ibz, coef: i64, x: &Ibz) {
    if coef == 0 || ibz_is_zero(x) != 0 {
        ibz_set(prod, 0, 1);
        return;
    }

    let x_neg = neg_mask(x);
    let result_neg = (((coef < 0) as u64) ^ x_neg) & 1;
    let abs_coef = [if coef < 0 { coef.wrapping_neg() } else { coef } as u64];

    let mut abs_x = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut abs_x, x, x_neg);

    let xlen = nl(abs_x.bitlen);
    let mut result = [0u64; IBZ_NLIMBS + 1];
    mp_mul_raw(&mut result, &abs_x.limbs, xlen, &abs_coef, 1);

    let mut result_bitlen = abs_x.bitlen + digit_bitlen(abs_coef[0]) - 1;
    let max_bitlen = MAX_BITS - 1;
    result_bitlen = int_min(result_bitlen, max_bitlen);
    ibz_copy_bits(prod, &result, result_bitlen);
    if result_neg != 0 {
        neg_inplace(prod);
    }
}

// new = A*cu + B*cv (C: two mp_mul_small_signed and one ibz_add)
#[inline]
fn lehmer_cofactor(new: &mut Ibz, a: i64, cu: &Ibz, b: i64, cv: &Ibz, t1: &mut Ibz, t2: &mut Ibz) {
    mp_mul_small_signed(t1, a, cu);
    mp_mul_small_signed(t2, b, cv);
    ibz_add(new, t1, t2);
}

/// C: `ibz_xgcd`. gcd = u*a + v*b (Lehmer). Bounds: gcd gets max(a.bitlen, b.bitlen), u and v
/// get `bitsize + 1`.
pub fn ibz_xgcd(gcd: &mut Ibz, u: &mut Ibz, v: &mut Ibz, a: &Ibz, b: &Ibz) {
    let n = int_max(a.bitlen, b.bitlen);
    let l = nl(n);

    let a_neg = neg_mask(a);
    let b_neg = neg_mask(b);
    let mut abs_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut abs_b = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut abs_a, a, a_neg);
    ibz_cneg(&mut abs_b, b, b_neg);

    let mut ru = [0u64; IBZ_NLIMBS];
    let mut rv = [0u64; IBZ_NLIMBS];
    let mut cu_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut cu_b = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut cv_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut cv_b = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    if mp_compare(&abs_a.limbs, &abs_b.limbs, l) >= 0 {
        ru[..l].copy_from_slice(&abs_a.limbs[..l]);
        rv[..l].copy_from_slice(&abs_b.limbs[..l]);
        ibz_set(&mut cu_a, 1, 2);
        ibz_set(&mut cu_b, 0, 2);
        ibz_set(&mut cv_a, 0, 2);
        ibz_set(&mut cv_b, 1, 2);
    } else {
        ru[..l].copy_from_slice(&abs_b.limbs[..l]);
        rv[..l].copy_from_slice(&abs_a.limbs[..l]);
        ibz_set(&mut cu_a, 0, 2);
        ibz_set(&mut cu_b, 1, 2);
        ibz_set(&mut cv_a, 1, 2);
        ibz_set(&mut cv_b, 0, 2);
    }

    let mut ulen = trimmed_len(&ru, l);
    let mut vlen = trimmed_len(&rv, l);

    loop {
        if rv[vlen - 1] == 0 {
            break;
        }

        let (mut ca, mut cb, mut cc, mut cd) = (0i64, 0i64, 0i64, 0i64);
        let steps = lehmer_select(&ru, &rv, ulen, vlen, &mut ca, &mut cb, &mut cc, &mut cd);

        if steps == 0 {
            let qbuf_len = mp_div_qlen(ulen, vlen);
            let mut qbuf = vec![0u64; qbuf_len];
            let mut rbuf = vec![0u64; vlen];
            mp_div_unsigned(&mut qbuf, &mut rbuf, &ru, ulen, &rv, vlen);

            let qlen = trimmed_len(&qbuf, qbuf_len);

            let mut qz = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            ibz_copy_digits(&mut qz, &qbuf, qlen as i32);

            let mut q_cv_a = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut new_cv_a = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            ibz_mul(&mut q_cv_a, &qz, &cv_a);
            ibz_sub(&mut new_cv_a, &cu_a, &q_cv_a);

            let mut q_cv_b = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut new_cv_b = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            ibz_mul(&mut q_cv_b, &qz, &cv_b);
            ibz_sub(&mut new_cv_b, &cu_b, &q_cv_b);

            ibz_copy(&mut cu_a, &cv_a);
            ibz_copy(&mut cu_b, &cv_b);
            ibz_copy(&mut cv_a, &new_cv_a);
            ibz_copy(&mut cv_b, &new_cv_b);

            ru[..vlen].copy_from_slice(&rv[..vlen]);
            for x in ru[vlen..l].iter_mut() {
                *x = 0;
            }
            rv[..vlen].copy_from_slice(&rbuf[..vlen]);
            for x in rv[vlen..l].iter_mut() {
                *x = 0;
            }
        } else {
            let reslen = (if ulen > vlen { ulen } else { vlen }) + 2;
            let mut new_ru = vec![0u64; reslen];
            let mut new_rv = vec![0u64; reslen];
            mp_lehmer_combine(&mut new_ru, reslen, ca, &ru, ulen, cb, &rv, vlen);
            mp_lehmer_combine(&mut new_rv, reslen, cc, &ru, ulen, cd, &rv, vlen);

            let mut t1 = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut t2 = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut new_cu_a = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut new_cv_a = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            lehmer_cofactor(&mut new_cu_a, ca, &cu_a, cb, &cv_a, &mut t1, &mut t2);
            lehmer_cofactor(&mut new_cv_a, cc, &cu_a, cd, &cv_a, &mut t1, &mut t2);

            let mut new_cu_b = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut new_cv_b = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            lehmer_cofactor(&mut new_cu_b, ca, &cu_b, cb, &cv_b, &mut t1, &mut t2);
            lehmer_cofactor(&mut new_cv_b, cc, &cu_b, cd, &cv_b, &mut t1, &mut t2);

            ibz_copy(&mut cu_a, &new_cu_a);
            ibz_copy(&mut cv_a, &new_cv_a);
            ibz_copy(&mut cu_b, &new_cu_b);
            ibz_copy(&mut cv_b, &new_cv_b);

            for x in ru[..l].iter_mut() {
                *x = 0;
            }
            for x in rv[..l].iter_mut() {
                *x = 0;
            }
            let ccount = if reslen < l { reslen } else { l };
            ru[..ccount].copy_from_slice(&new_ru[..ccount]);
            rv[..ccount].copy_from_slice(&new_rv[..ccount]);
        }

        ulen = trimmed_len(&ru, l);
        vlen = trimmed_len(&rv, l);
    }

    gcd.bitlen = n;
    gcd.limbs[..l].copy_from_slice(&ru[..l]);

    cu_a.bitlen = ibz_bitsize(&cu_a) + 1;
    cu_b.bitlen = ibz_bitsize(&cu_b) + 1;

    ibz_cneg(u, &cu_a, a_neg);
    ibz_cneg(v, &cu_b, b_neg);
}

/// C: `ibz_crt`. 0 <= x < m1*m2 with x = a1 mod m1 and x = a2 mod m2 (m1, m2 positive, coprime).
pub fn ibz_crt(x: &mut Ibz, a1: &Ibz, a2: &Ibz, m1: &Ibz, m2: &Ibz) {
    let mut u = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let _ok = ibz_invmod(&mut u, m1, m2);

    let mut diff_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut prod = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut r = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_sub(&mut diff_a, a2, a1);
    ibz_mul(&mut prod, &diff_a, &u);
    ibz_mod(&mut r, &prod, m2);

    let mut x0 = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_mul(&mut prod, m1, &r);
    ibz_add(&mut x0, a1, &prod);
    ibz_mul(&mut prod, m1, m2);
    ibz_mod(x, &x0, &prod);
}

/// C: `ibz_legendre`. Jacobi symbol (a/p) for odd p and 0 <= a < p: -1, 0 or 1.
pub fn ibz_legendre(a: &Ibz, p: &Ibz) -> i32 {
    if ibz_is_zero(a) != 0 {
        return 0;
    }
    // fail closed outside the domain (the binary algorithm below needs p odd and positive, a >= 0)
    if ibz_is_positive(a) == 0 || ibz_is_positive(p) == 0 || ibz_is_even(p) != 0 {
        ibz_fault_set();
        return 0;
    }

    let mut u = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut v = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_copy(&mut u, a);
    ibz_copy(&mut v, p);

    let mut sym = true;
    while ibz_is_one(&u) == 0 {
        // u reaches zero exactly when gcd(a, p) != 1, where the Jacobi symbol is 0. (C upstream only
        // asserted this away and then divided 0 by 4 forever.)
        if ibz_is_zero(&u) != 0 {
            return 0;
        }
        let u4 = (u.limbs[0] % 4) as u32;

        if u4 == 0 {
            let t = u;
            ibz_div_2exp(&mut u, &t, 2);
            continue;
        }

        if u4 == 2 {
            let t = u;
            ibz_div_2exp(&mut u, &t, 1);
            if v.limbs[0] % 8 == 3 || v.limbs[0] % 8 == 5 {
                sym = !sym;
            }
            continue;
        }

        if ibz_cmp(&u, &v) >= 0 {
            let t = u;
            ibz_sub(&mut u, &t, &v);
            continue;
        }

        if u4 == 3 && v.limbs[0] % 4 == 3 {
            sym = !sym;
        }

        // swap
        core::mem::swap(&mut u, &mut v);
    }

    if sym {
        1
    } else {
        -1
    }
}

/// C: `ibz_invmod`. inv in [0, mod) with a*inv = 1 mod `mod_` (Lehmer). Returns -1 if the
/// inverse exists, 0 otherwise (inv is written in both cases).
pub fn ibz_invmod(inv: &mut Ibz, a: &Ibz, mod_: &Ibz) -> i32 {
    let n = int_max(a.bitlen, mod_.bitlen);
    let l = nl(n);

    let a_neg = neg_mask(a);
    let mut abs_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut abs_mod = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut abs_a, a, a_neg);
    ibz_copy(&mut abs_mod, mod_);

    let mut u = [0u64; IBZ_NLIMBS];
    let mut v = [0u64; IBZ_NLIMBS];
    let mut cu = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut cv = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    if mp_compare(&abs_a.limbs, &abs_mod.limbs, l) >= 0 {
        u[..l].copy_from_slice(&abs_a.limbs[..l]);
        v[..l].copy_from_slice(&abs_mod.limbs[..l]);
        ibz_set(&mut cu, 1, 2);
        ibz_set(&mut cv, 0, 2);
    } else {
        u[..l].copy_from_slice(&abs_mod.limbs[..l]);
        v[..l].copy_from_slice(&abs_a.limbs[..l]);
        ibz_set(&mut cu, 0, 2);
        ibz_set(&mut cv, 1, 2);
    }

    let mut ulen = trimmed_len(&u, l);
    let mut vlen = trimmed_len(&v, l);

    loop {
        if v[vlen - 1] == 0 {
            break;
        }

        let (mut ca, mut cb, mut cc, mut cd) = (0i64, 0i64, 0i64, 0i64);
        let steps = lehmer_select(&u, &v, ulen, vlen, &mut ca, &mut cb, &mut cc, &mut cd);

        if steps == 0 {
            let qbuf_len = mp_div_qlen(ulen, vlen);
            let mut qbuf = vec![0u64; qbuf_len];
            let mut rbuf = vec![0u64; vlen];
            mp_div_unsigned(&mut qbuf, &mut rbuf, &u, ulen, &v, vlen);

            let qlen = trimmed_len(&qbuf, qbuf_len);

            let mut qz = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut q_cv = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut new_cv = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            ibz_copy_digits(&mut qz, &qbuf, qlen as i32);
            ibz_mul(&mut q_cv, &qz, &cv);
            ibz_sub(&mut new_cv, &cu, &q_cv);
            ibz_copy(&mut cu, &cv);
            ibz_copy(&mut cv, &new_cv);

            u[..vlen].copy_from_slice(&v[..vlen]);
            for x in u[vlen..l].iter_mut() {
                *x = 0;
            }
            v[..vlen].copy_from_slice(&rbuf[..vlen]);
            for x in v[vlen..l].iter_mut() {
                *x = 0;
            }
        } else {
            let reslen = (if ulen > vlen { ulen } else { vlen }) + 2;
            let mut new_u = vec![0u64; reslen];
            let mut new_v = vec![0u64; reslen];
            mp_lehmer_combine(&mut new_u, reslen, ca, &u, ulen, cb, &v, vlen);
            mp_lehmer_combine(&mut new_v, reslen, cc, &u, ulen, cd, &v, vlen);

            let mut t1 = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut t2 = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut new_cu = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            let mut new_cv = Ibz {
                bitlen: 0,
                limbs: [0; IBZ_NLIMBS],
            };
            lehmer_cofactor(&mut new_cu, ca, &cu, cb, &cv, &mut t1, &mut t2);
            lehmer_cofactor(&mut new_cv, cc, &cu, cd, &cv, &mut t1, &mut t2);
            ibz_copy(&mut cu, &new_cu);
            ibz_copy(&mut cv, &new_cv);

            for x in u[..l].iter_mut() {
                *x = 0;
            }
            for x in v[..l].iter_mut() {
                *x = 0;
            }
            let ccount = if reslen < l { reslen } else { l };
            u[..ccount].copy_from_slice(&new_u[..ccount]);
            v[..ccount].copy_from_slice(&new_v[..ccount]);
        }

        ulen = trimmed_len(&u, l);
        vlen = trimmed_len(&v, l);
    }

    let mut coeff = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut coeff, &cu, a_neg);
    ibz_mod(inv, &coeff, mod_);

    if ulen == 1 && u[0] == 1 {
        -1
    } else {
        0
    }
}

/// C: `ibz_invmod_2e`. Inverse of a modulo 2^e by Newton-Hensel lifting; inv in [0, 2^e) with
/// bound e + 1. Returns -1 if a is odd, 0 otherwise.
pub fn ibz_invmod_2e(inv: &mut Ibz, a: &Ibz, e: i32) -> i32 {
    // fail closed (C upstream: assert only)
    if e < 0 || e + 1 > MAX_BITS {
        ibz_fault_set();
        ibz_set(inv, 0, 1);
        return 0;
    }
    if e == 0 {
        ibz_set(inv, 0, 1);
        return -1;
    }

    let exists = ibz_is_odd(a);

    let mut x = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut t = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_copy(&mut x, &IBZ_CONST_ONE);

    let mut prec = 1;
    while prec < e {
        let mut next = 2 * prec;
        if next > e {
            next = e;
        }
        ibz_mul(&mut t, a, &x);
        let tc = t;
        ibz_sub(&mut t, &IBZ_CONST_TWO, &tc);
        let xc = x;
        ibz_mul(&mut x, &xc, &t);
        let xc = x;
        ibz_mod2exp(&mut x, &xc, next as u32);
        prec = next;
    }
    ibz_mod2exp(inv, &x, e as u32);
    exists
}

/// C: `ibz_invmat`. In-place inverse of the 2x2 matrix [[r1, r2], [s1, s2]] modulo 2^e.
/// Returns -1 if the inverse exists, 0 otherwise.
pub fn ibz_invmat(r1: &mut Ibz, r2: &mut Ibz, s1: &mut Ibz, s2: &mut Ibz, e: i32) -> i32 {
    let mut a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut b = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut c = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut d = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_copy(&mut a, r1);
    ibz_copy(&mut b, r2);
    ibz_copy(&mut c, s1);
    ibz_copy(&mut d, s2);
    if a.bitlen > e + 1 {
        a.bitlen = e + 1;
    }
    if b.bitlen > e + 1 {
        b.bitlen = e + 1;
    }
    if c.bitlen > e + 1 {
        c.bitlen = e + 1;
    }
    if d.bitlen > e + 1 {
        d.bitlen = e + 1;
    }

    let mut det = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut tmp = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_mul(&mut det, &a, &d);
    ibz_mul(&mut tmp, &b, &c);
    let t = det;
    ibz_sub(&mut det, &t, &tmp);

    let exists = ibz_is_odd(&det);

    let t = det;
    ibz_invmod_2e(&mut det, &t, e);

    let mut neg = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_mul(&mut tmp, &d, &det);
    ibz_mod2exp(r1, &tmp, e as u32);
    ibz_neg(&mut neg, &b);
    ibz_mul(&mut tmp, &neg, &det);
    ibz_mod2exp(r2, &tmp, e as u32);
    ibz_neg(&mut neg, &c);
    ibz_mul(&mut tmp, &neg, &det);
    ibz_mod2exp(s1, &tmp, e as u32);
    ibz_mul(&mut tmp, &a, &det);
    ibz_mod2exp(s2, &tmp, e as u32);

    exists
}

// Top keep limbs of a[la] * b[lb] (one-sided approximation, see C).
fn mp_mul_high(r: &mut [u64], a: &[u64], la: usize, b: &[u64], lb: usize, keep: usize) {
    let mut c0 = la as i32 + lb as i32 - keep as i32 - 2;
    if c0 < 0 {
        c0 = 0;
    }
    let c0 = c0 as usize;
    let next = la + lb - c0;
    let mut ext = vec![0u64; next];
    for i in 0..la {
        let j0 = if c0 > i { c0 - i } else { 0 };
        if j0 >= lb {
            continue;
        }
        let mut carry: u128 = 0;
        for j in j0..lb {
            let sum = (a[i] as u128) * (b[j] as u128) + (ext[i + j - c0] as u128) + carry;
            ext[i + j - c0] = sum as u64;
            carry = sum >> 64;
        }
        ext[i + lb - c0] = carry as u64;
    }
    r[..keep].copy_from_slice(&ext[next - keep..next]);
}

// Reciprocal square root of a single normalized limb, in Q2.62.
fn digit_rsqrt_seed(a1: u64) -> u64 {
    let mut y: u64 = 1u64 << 62; // 1.0
    for _ in 0..8 {
        let p = (((y as u128) * (y as u128)) >> 64) as u64;
        let q = (((p as u128) * (a1 as u128)) >> 64) as u64;
        let h = (3u64 << 60).wrapping_sub(q);
        y = (((y as u128) * (h as u128)) >> 61) as u64;
    }
    y.wrapping_sub(16)
}

// Bit length of an unsigned limb array, zero if the array is zero.
fn mp_bitlen_non_ct(x: &[u64], nwords: usize) -> i32 {
    for i in (0..nwords).rev() {
        if x[i] != 0 {
            return (i as i32) * NBL + digit_bitlen(x[i]);
        }
    }
    0
}

/// C: `ibz_sqrt_floor`. sqrt = floor(sqrt(a)) for a >= 0; bound `(bitsize(a) + 1) / 2 + 1`.
pub fn ibz_sqrt_floor(sqrt: &mut Ibz, a: &Ibz) {
    // fail closed on a negative argument (C upstream: assert only)
    if ibz_is_positive(a) == 0 {
        ibz_fault_set();
        ibz_set(sqrt, 0, 1);
        return;
    }
    let b_eff = mp_bitlen_non_ct(&a.limbs, nl(a.bitlen));

    if b_eff == 0 {
        ibz_set(sqrt, 0, 1);
        return;
    }

    let n_eff = nl(b_eff);
    let m = (n_eff + 1) / 2;

    // Step 1: normalize.
    let z = 2 * NBL * (m as i32) - b_eff;
    let t = z & !1;
    let th = z >> 1;
    let off = 2 * m - n_eff;
    let tb = t - NBL * (off as i32);

    let mut av = vec![0u64; 2 * m + 2];
    av[2 + off..2 + off + n_eff].copy_from_slice(&a.limbs[..n_eff]);
    if tb != 0 {
        mp_shiftl(&mut av[2..], tb as u32, 2 * m);
    }

    // Step 2: seed at L = 1, embedded into L = 2
    let mut y = vec![0u64; m + 1];
    y[0] = 0;
    y[1] = digit_rsqrt_seed(av[2 * m + 1]);
    let mut l: usize = 2;

    // Step 3: Newton stages.
    let mut s = vec![0u64; 2 * (m + 1)];
    let mut tt = vec![0u64; 2 * (m + 1) + 2];
    let mut h = vec![0u64; 2 * (m + 1) + 2];
    let mut u = vec![0u64; 3 * (m + 1)];
    let margin = [64u64];
    let mut lout: usize = 2;
    loop {
        mp_mul_raw(&mut s, &y, l, &y, l);
        let a_t = &av[(2 * m + 2 - 2 * l)..];
        mp_mul_high(&mut tt, a_t, 2 * l, &s, 2 * l, 2 * l + 2);
        for x in h[..2 * l + 2].iter_mut() {
            *x = 0;
        }
        h[2 * l + 1] = 3u64 << 60;
        mp_sub_raw_inplace(&mut h, 2 * l + 2, &tt, 2 * l + 2);
        mp_mul_raw(&mut u, &y, l, &h[2..], 2 * l);
        let win = &mut u[(3 * l - lout - 1)..];
        mp_shiftr(win, 61, lout + 1);
        y[..lout].copy_from_slice(&win[..lout]);
        mp_sub_raw_inplace(&mut y, lout, &margin, 1);
        l = lout;
        lout = if 2 * l - 1 < m + 1 { 2 * l - 1 } else { m + 1 };
        if l >= m + 1 {
            break;
        }
    }

    // Step 4: multiply through, then correct. A_f is the top m+1 limbs of A.
    let mut p = vec![0u64; 2 * (m + 1)];
    mp_mul_raw(&mut p, &av[m + 1..], m + 1, &y, m + 1);
    let sh = &mut p[m + 1..];
    mp_shiftr(sh, 62, m + 1);

    let avv = &mut av[2..]; // the 2m-limb value of A, holding the remainder from here on
    let mut ssq = vec![0u64; 2 * m];
    let mut d = vec![0u64; 2 * m];
    let one = [1u64];
    let two = [2u64];
    mp_mul_raw(&mut ssq, sh, m, sh, m);
    mp_sub_raw_inplace(avv, 2 * m, &ssq, 2 * m);
    d[..m].copy_from_slice(&sh[..m]);
    mp_shl1_bit(&mut d, 2 * m, 1); // d = 2*Shat + 1
    while mp_compare(avv, &d, 2 * m) >= 0 {
        mp_sub_raw_inplace(avv, 2 * m, &d, 2 * m);
        mp_add_raw_inplace(sh, m, &one, 1);
        mp_add_raw_inplace(&mut d, 2 * m, &two, 1);
    }

    // Step 5: denormalize and write out
    if th != 0 {
        mp_shiftr(sh, th as u32, m);
    }
    ibz_copy_bits(sqrt, sh, (b_eff + 1) / 2);
}

/// C: `ibz_probab_prime`. BPSW (sieve, strong Miller-Rabin base 2, strong Lucas-Selfridge)
/// plus max(reps - 24, 0) random Miller-Rabin rounds (those draw from the default PRNG domain).
/// Returns -1 if n is probably prime, 0 if composite.
pub fn ibz_probab_prime(n: &Ibz, reps: i32) -> i32 {
    // Fail closed (C upstream: assert only). The witness sampling needs 64 spare bits and the Montgomery
    // layer two; a candidate that large is reported as "not prime" and the fault flag is set.
    if n.bitlen > MODQBITS - 2 || n.bitlen + 65 >= MAX_BITS {
        ibz_fault_set();
        return 0;
    }
    let mut tight = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut arg = n;

    if ibz_is_positive(n) != 0 {
        let actual_bits = ibz_bitsize(n);
        let tight_bound = actual_bits + 1;

        if tight_bound < n.bitlen {
            ibz_copy_bits(&mut tight, &n.limbs, actual_bits);
            arg = &tight;
        }
    }

    if probprime_bpsw_internal(arg, reps) != 0 {
        -1
    } else {
        0
    }
}

/// C: `ibz_sqrt_m1_mod_verified`. Tries to find a square root of -1 modulo n (n = 1 mod 4) with
/// one modular exponentiation. Returns -1 if a verified root was stored in `res` (bound
/// `n.bitlen`), 0 otherwise.
pub fn ibz_sqrt_m1_mod_verified(res: &mut Ibz, n: &Ibz) -> i32 {
    // fail closed on a modulus outside the function's domain
    if !ibz_modq_modulus_ok(n) || (n.limbs[0] & 3) != 1 {
        ibz_fault_set();
        return 0;
    }
    let window = if ibz_bitsize(n) <= 160 { 4 } else { 6 };

    // Step 0. Small Jacobi-base selection: find a small prime a such that (a/n) = -1.
    let a = qlapoty_find_jacobi_minus_one(n);

    if a == 0 {
        return 0;
    }

    let nbitlen = n.bitlen;
    let numwords = (nbitlen + MODQRADIX + 1) / MODQRADIX;

    let mut nn = [0u64; MODQLIMBS];
    let mut two_n = [0u64; MODQLIMBS];
    let mut one = [0u64; MODQLIMBS];
    let mut x = [0u64; MODQLIMBS];
    let mut y = [0u64; MODQLIMBS];
    let mut tmp = [0u64; MODQLIMBS];

    ibz_to_modq(&mut nn, n);

    modqx_modcpy(&nn, &mut two_n, numwords);
    modqx_modshl(1, &mut two_n, numwords);

    let ndash = modqx_getndash(nn[0]);
    modqx_modone(&mut one, &two_n, numwords);

    // Convert the small prime a to the Montgomery representation.
    modqx_modcpy(&one, &mut x, numwords);

    let mut acc = [0u64; MODQLIMBS];
    let mut aa = a;

    while aa != 0 {
        if aa & 1 != 0 {
            modqx_modadd(&acc, &x, &mut tmp, &two_n, numwords);
            modqx_modcpy(&tmp, &mut acc, numwords);
        }

        aa >>= 1;

        if aa != 0 {
            modqx_modadd(&x, &x, &mut tmp, &two_n, numwords);
            modqx_modcpy(&tmp, &mut x, numwords);
        }
    }

    modqx_modcpy(&acc, &mut x, numwords);

    // Step 1. res = a^((n-1)/4) mod n
    let mut e = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_div_2exp(&mut e, n, 2);

    let t = x;
    modxpowe_non_ct(&mut x, &t, &e, &nn, &two_n, ndash, numwords, window);

    // Step 3. Verification: res^2 + 1 == 0 mod n.
    modqx_modsqr(&x, &mut y, &nn, ndash, numwords);
    let t = y;
    modqx_modadd(&t, &one, &mut y, &two_n, numwords);

    if modqx_modis0(&y, &nn, ndash, numwords) == 0 {
        return 0;
    }

    // Step 4. Store the root in res.
    let t = x;
    modqx_redc(&t, &mut x, &nn, ndash, numwords);
    ibz_from_modq(res, &x, numwords);
    res.bitlen = nbitlen;

    -1
}

// ===============================================================================================
// Constant-time fixed-point and wide-arithmetic layer (ibz_ct_*)

// Number of word-ladder stages needed to cover any |shift| <= max_shift. PUBLIC.
fn mp_shift_word_stages(max_shift: i32) -> i32 {
    let max_ws = max_shift >> 6;
    let mut nw = 0;
    while (max_ws >> nw) != 0 {
        nw += 1;
    }
    nw
}

// t <<= shift, truncated to nwords limbs. shift >= 0 and SECRET; max_shift PUBLIC.
fn mp_shl_ct(t: &mut [u64], nwords: i32, shift: i32, max_shift: i32) {
    let nw = mp_shift_word_stages(max_shift);
    let ws = shift >> 6;
    let bs = (shift & (NBL - 1)) as u32;

    for b in 0..nw {
        let off = 1i32 << b; // PUBLIC
        let m = 0u64.wrapping_sub(((ws >> b) & 1) as u64);
        for i in (0..nwords).rev() {
            let src = i - off;
            let cand = if src >= 0 { t[src as usize] } else { 0 };
            t[i as usize] ^= (t[i as usize] ^ cand) & m;
        }
    }

    for i in (0..nwords).rev() {
        let lo = t[i as usize];
        let hi = if i - 1 >= 0 { t[(i - 1) as usize] } else { 0 };
        t[i as usize] = (lo << bs) | ((hi >> 1) >> (63 - bs));
    }
}

// t = shift >= 0 ? (t << shift) : arithmetic-right-shift(t, -shift), truncated to nwords limbs.
// shift SECRET (including its sign), max_shift PUBLIC. (C ping-pongs between t and a scratch
// buffer; here two local buffers are used.)
fn mp_shift_ct(t: &mut [u64], nwords: i32, shift: i32, max_shift: i32) {
    let nw = mp_shift_word_stages(max_shift);
    let sgn = shift >> 31; // all-ones iff shift < 0
    let mag = (shift ^ sgn).wrapping_sub(sgn); // |shift|
    let dir = sgn as i64 as u64; // all-ones iff shifting right
    let ws = mag >> 6;
    let bs = (mag & (NBL - 1)) as u32;
    let n = nwords as usize;

    let mut cur = [0u64; WIDE];
    let mut nxt = [0u64; WIDE];
    cur[..n].copy_from_slice(&t[..n]);
    let sign = 0u64.wrapping_sub(t[n - 1] >> 63); // sign-extension digit

    for b in 0..nw {
        let off = 1i32 << b; // PUBLIC
        let m = 0u64.wrapping_sub(((ws >> b) & 1) as u64);
        for i in 0..nwords {
            let sl = i - off;
            let sr = i + off;
            let cl = if sl >= 0 { cur[sl as usize] } else { 0 };
            let cr = if sr < nwords { cur[sr as usize] } else { sign };
            let cand = cl ^ ((cl ^ cr) & dir);
            nxt[i as usize] = cur[i as usize] ^ ((cur[i as usize] ^ cand) & m);
        }
        core::mem::swap(&mut cur, &mut nxt);
    }

    for i in 0..n {
        let lo = cur[i];
        let hl = if i >= 1 { cur[i - 1] } else { 0 };
        let hr = if i + 1 < n { cur[i + 1] } else { sign };
        let vl = (lo << bs) | ((hl >> 1) >> (63 - bs));
        let vr = (lo >> bs) | ((hr << 1) << (63 - bs));
        t[i] = vl ^ ((vl ^ vr) & dir);
    }
}

/// C: `ibz_ct_shift`. Masked shift by a secret amount: left for shift >= 0, arithmetic right
/// for shift < 0; |shift| <= max_shift; result truncated to `out_bitlen`.
pub fn ibz_ct_shift(res: &mut Ibz, a: &Ibz, shift: i32, max_shift: i32, out_bitlen: i32) {
    let work_bitlen = if a.bitlen > out_bitlen {
        a.bitlen
    } else {
        out_bitlen
    };
    let nwords = num_limbs(work_bitlen);

    let mut t = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_copy(&mut t, a);
    ibz_set_bound_ct(&mut t, work_bitlen);

    mp_shift_ct(&mut t.limbs, nwords, shift, max_shift);

    t.bitlen = num_limbs(out_bitlen) * NBL;
    ibz_set_bound_ct(&mut t, out_bitlen);
    ibz_copy(res, &t);
}

// out = a * b (schoolbook, unsigned, na/nb limbs). Caller zeroes out.
fn mp_mul_wide(out: &mut [u64], a: &[u64], na: usize, b: &[u64], nb: usize) {
    for i in 0..na {
        let mut carry: u128 = 0;
        for j in 0..nb {
            let sum = (out[i + j] as u128) + (a[i] as u128) * (b[j] as u128) + carry;
            out[i + j] = sum as u64;
            carry = sum >> 64;
        }
        out[i + nb] = carry as u64;
    }
}

// out = sign_prod ? -mag : mag, two's complement.
fn mp_signed_finish(out: &mut [u64; WIDE], mag: &[u64; WIDE], nwords: usize, sign_prod: u64) {
    let mut negbuf = [0u64; WIDE];
    let mut carry: u32 = 1;
    for i in 0..nwords {
        let (s, c) = addc(!mag[i], 0, carry);
        negbuf[i] = s;
        carry = c;
    }
    ct_select_words(out, mag, &negbuf, sign_prod, nwords as i32);
}

// out = a*b as a signed (na+nb+1)-limb two's complement value. Returns nwords.
fn mp_wide_signed_mul(out: &mut [u64; WIDE], a: &Ibz, b: &Ibz) -> i32 {
    let sign_a = neg_mask(a);
    let sign_b = neg_mask(b);
    let sign_prod = (sign_a ^ sign_b) & ibz_ct_nonzero_mask(a) & ibz_ct_nonzero_mask(b);

    let mut abs_a = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut abs_b = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_cneg(&mut abs_a, a, sign_a);
    ibz_cneg(&mut abs_b, b, sign_b);

    let na = nl(a.bitlen);
    let nb = nl(b.bitlen);
    let nwords = na + nb + 1; // +1 guard limb

    let mut prodbuf = [0u64; WIDE];
    mp_mul_wide(&mut prodbuf, &abs_a.limbs, na, &abs_b.limbs, nb);

    mp_signed_finish(out, &prodbuf, nwords, sign_prod);
    nwords as i32
}

// Narrows buf's low NLIMBS(out_bitlen) limbs into an ibz bound to out_bitlen.
fn mp_wide_to_ibz_bound(res: &mut Ibz, buf: &[u64], out_bitlen: i32) {
    let nout = nl(out_bitlen);
    let mut out = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    out.limbs[..nout].copy_from_slice(&buf[..nout]);
    out.bitlen = (nout as i32) * NBL;
    ibz_set_bound_ct(&mut out, out_bitlen);
    ibz_copy(res, &out);
}

/// C: `ibz_ct_highmul_p`. res = floor((a*b) / 2^P), truncated to `out_bitlen`; P public.
pub fn ibz_ct_highmul_p(res: &mut Ibz, a: &Ibz, b: &Ibz, P: i32, out_bitlen: i32) {
    let mut signed_buf = [0u64; WIDE];
    let nwords = mp_wide_signed_mul(&mut signed_buf, a, b);

    let mut shifted = [0u64; WIDE];
    mp_ashr_bits(&mut shifted, &signed_buf, nwords, P);

    mp_wide_to_ibz_bound(res, &shifted, out_bitlen);
}

/// C: `ibz_ct_highmul_s`. res = trunc_{out_bitlen}(a*b * 2^shift), shift secret, bounded by
/// max_shift in absolute value.
pub fn ibz_ct_highmul_s(
    res: &mut Ibz,
    a: &Ibz,
    b: &Ibz,
    shift: i32,
    max_shift: i32,
    out_bitlen: i32,
) {
    let mut t = [0u64; WIDE];
    let nwords = mp_wide_signed_mul(&mut t, a, b);

    mp_shift_ct(&mut t, nwords, shift, max_shift);

    mp_wide_to_ibz_bound(res, &t, out_bitlen);
}

/// C: `ibz_ct_lt_mask`. All-ones iff a < b, else 0.
pub fn ibz_ct_lt_mask(a: &Ibz, b: &Ibz) -> u64 {
    let la = nl(a.bitlen);
    let lb = nl(b.bitlen);
    let n = if la > lb { la } else { lb };
    let sa: u64 = if la > 0 {
        0u64.wrapping_sub(a.limbs[la - 1] >> 63)
    } else {
        0
    };
    let sb: u64 = if lb > 0 {
        0u64.wrapping_sub(b.limbs[lb - 1] >> 63)
    } else {
        0
    };

    let mut borrow: u32 = 0;
    let mut top: u64 = 0;
    for i in 0..=n {
        let x = if i < la { a.limbs[i] } else { sa };
        let y = if i < lb { b.limbs[i] } else { sb };
        let (s, c) = subc(x, y, borrow);
        top = s;
        borrow = c;
    }
    0u64.wrapping_sub(top >> 63)
}

/// C: `ibz_ct_nonzero_mask`. All-ones iff a != 0, else 0.
pub fn ibz_ct_nonzero_mask(a: &Ibz) -> u64 {
    let mut acc: u64 = 0;
    for i in 0..nl(a.bitlen) {
        acc |= a.limbs[i];
    }
    ct_barrier_digit(0u64.wrapping_sub(ct_is_digit_nonzero(acc) as u64))
}

// Q = floor((xhi:xlo)/y), 128-bit/64-bit restoring division, assuming xhi < y and y != 0.
fn ct_div128_by64(xhi: u64, xlo: u64, y: u64) -> u64 {
    let mut rlo = xhi;
    let mut q: u64 = 0;
    for i in (0..64).rev() {
        let rhi = rlo >> 63;
        rlo = (rlo << 1) | ((xlo >> i) & 1);
        let ge = ct_barrier_u64(rhi | (1 - ct_is_u64_lessthan(rlo, y)) as u64);
        let mask = 0u64.wrapping_sub(ge);
        rlo = rlo.wrapping_sub(y & mask);
        q = (q << 1) | ge;
    }
    q
}

/// C: `ibz_ct_fp_recip`. W ~= 2^(P+s)/D with s = bitsize(D) (returned through `s_out`), D > 0,
/// by `nrounds` Newton-Raphson rounds from a 64-bit seed.
pub fn ibz_ct_fp_recip(W: &mut Ibz, s_out: &mut i32, D: &Ibz, P: i32, nrounds: i32) {
    let s = ibz_bitsize_ct(D); // secret
    *s_out = s;

    let shift = P - s; // secret
    let max_shift = if P > ibz_get_bound(D) {
        P
    } else {
        ibz_get_bound(D)
    };

    let wbits = P + 4;

    let mut dn = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_ct_shift(&mut dn, D, shift, max_shift, wbits);

    let top64 = ibz_extract_u64(&dn, P - 64);
    let q64 = ct_div128_by64(0x7FFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF, top64);

    let mut w = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut buf = [0u64; IBZ_NLIMBS];
    buf[0] = q64;
    ibz_copy_digits(&mut w, &buf, 1);
    let t = w;
    ibz_ct_shl(&mut w, &t, P - 63, P - 63, wbits);

    let mut two_scaled = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_set(&mut two_scaled, 1, 2);
    let t = two_scaled;
    ibz_mul_2exp(&mut two_scaled, &t, (P + 1) as u32);
    ibz_set_bound_ct(&mut two_scaled, wbits + 2);

    for _ in 0..nrounds {
        let mut t = Ibz {
            bitlen: 0,
            limbs: [0; IBZ_NLIMBS],
        };
        let mut u = Ibz {
            bitlen: 0,
            limbs: [0; IBZ_NLIMBS],
        };
        ibz_ct_highmul_p(&mut t, &dn, &w, P, wbits);
        ibz_set_bound_ct(&mut t, wbits + 2);
        ibz_sub(&mut u, &two_scaled, &t);
        let wc = w;
        ibz_ct_highmul_p(&mut w, &wc, &u, P, wbits);
    }

    ibz_copy(W, &w);
    ibz_set_bound_ct(W, wbits);
}

/// C: `ibz_ct_round_shift_limb`. q = round(x / 2^P), ties toward +infinity, for P and
/// out_bitlen multiples of 64.
pub fn ibz_ct_round_shift_limb(q: &mut Ibz, x: &Ibz, P: i32, out_bitlen: i32) {
    let p_limb = (P / NBL) as usize;
    let nq = (out_bitlen / NBL) as usize;

    let mut xw = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_copy(&mut xw, x);
    ibz_set_bound_ct(&mut xw, ((p_limb + nq) as i32) * NBL);

    let mut round_bit: u64 = 0;
    if p_limb > 0 {
        round_bit = (xw.limbs[p_limb - 1] >> 63) & 1;
    }

    let mut res = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut carry = round_bit as u32;
    for i in 0..nq {
        let (s, c) = addc(xw.limbs[p_limb + i], 0, carry);
        res.limbs[i] = s;
        carry = c;
    }
    res.bitlen = out_bitlen;
    ibz_copy(q, &res);
}

// out = arithmetic right shift of the nwords-limb two's complement value x by k bits. k PUBLIC.
fn mp_ashr_bits(out: &mut [u64], x: &[u64], nwords: i32, k: i32) {
    let sign: u64 = if nwords > 0 {
        0u64.wrapping_sub(x[(nwords - 1) as usize] >> 63)
    } else {
        0
    };
    let word_shift = k / NBL;
    let bit_shift = k % NBL;
    for i in 0..nwords {
        let src = i + word_shift;
        let lo = if src < nwords { x[src as usize] } else { sign };
        let hi = if src + 1 < nwords {
            x[(src + 1) as usize]
        } else {
            sign
        };
        out[i as usize] = if bit_shift == 0 {
            lo
        } else {
            (lo >> bit_shift) | (hi << (NBL - bit_shift))
        };
    }
}

/// C: `ibz_ct_shl`. res = trunc_{out_bitlen}(a << shift), 0 <= shift <= max_shift, shift secret.
pub fn ibz_ct_shl(res: &mut Ibz, a: &Ibz, shift: i32, max_shift: i32, out_bitlen: i32) {
    let work_bitlen = if a.bitlen > out_bitlen {
        a.bitlen
    } else {
        out_bitlen
    };
    let nwords = num_limbs(work_bitlen);
    ibz_copy(res, a);
    ibz_set_bound_ct(res, work_bitlen);

    mp_shl_ct(&mut res.limbs, nwords, shift, max_shift);

    res.bitlen = num_limbs(out_bitlen) * NBL;
    ibz_set_bound_ct(res, out_bitlen);
}
