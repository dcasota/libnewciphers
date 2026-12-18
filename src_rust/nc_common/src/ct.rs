//! Constant-time helpers.
//!
//! All selection helpers take a `bit` that must be `0` or `1`. They follow one convention:
//! **`bit == 0` selects the first value, `bit == 1` selects the second**.
//!
//! The helpers are written without secret-dependent branches or memory indices, and pass
//! secrets through [`std::hint::black_box`] so that the optimizer is discouraged from turning
//! mask arithmetic back into branches. `black_box` is a best-effort barrier, not a guarantee;
//! the Rust port has not been checked with Valgrind or dudect.

use std::hint::black_box;

/// Hides the value of `x` from the optimizer (best effort) and returns it unchanged.
#[inline]
pub fn value_barrier_u8(x: u8) -> u8 {
    black_box(x)
}

/// Hides the value of `x` from the optimizer (best effort) and returns it unchanged.
#[inline]
pub fn value_barrier_u32(x: u32) -> u32 {
    black_box(x)
}

/// Hides the value of `x` from the optimizer (best effort) and returns it unchanged.
#[inline]
pub fn value_barrier_u64(x: u64) -> u64 {
    black_box(x)
}

/// Returns `0xFF` if `bit == 1` and `0x00` if `bit == 0`.
#[inline]
pub fn ct_mask_u8(bit: u8) -> u8 {
    value_barrier_u8(bit & 1).wrapping_neg()
}

/// Returns `0xFFFF_FFFF` if `bit == 1` and `0` if `bit == 0`.
#[inline]
pub fn ct_mask_u32(bit: u8) -> u32 {
    value_barrier_u32((bit & 1) as u32).wrapping_neg()
}

/// Returns `0xFFFF_FFFF_FFFF_FFFF` if `bit == 1` and `0` if `bit == 0`.
#[inline]
pub fn ct_mask_u64(bit: u8) -> u64 {
    value_barrier_u64((bit & 1) as u64).wrapping_neg()
}

/// Returns `if_zero` when `bit == 0` and `if_one` when `bit == 1`, without branching.
#[inline]
pub fn ct_select_u8(if_zero: u8, if_one: u8, bit: u8) -> u8 {
    if_zero ^ (ct_mask_u8(bit) & (if_zero ^ if_one))
}

/// Returns `if_zero` when `bit == 0` and `if_one` when `bit == 1`, without branching.
#[inline]
pub fn ct_select_u32(if_zero: u32, if_one: u32, bit: u8) -> u32 {
    if_zero ^ (ct_mask_u32(bit) & (if_zero ^ if_one))
}

/// Returns `if_zero` when `bit == 0` and `if_one` when `bit == 1`, without branching.
#[inline]
pub fn ct_select_u64(if_zero: u64, if_one: u64, bit: u8) -> u64 {
    if_zero ^ (ct_mask_u64(bit) & (if_zero ^ if_one))
}

/// Returns `1` if `x == 0` and `0` otherwise, without branching.
#[inline]
pub fn ct_is_zero_u64(x: u64) -> u8 {
    let x = value_barrier_u64(x);
    (1 ^ ((x | x.wrapping_neg()) >> 63)) as u8
}

/// Compares two byte strings and returns `1` if they are equal, `0` otherwise.
///
/// The running time depends only on the lengths. Slices of different length compare unequal
/// (the lengths are treated as public).
#[inline]
pub fn ct_eq_bit(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        // public: buffer lengths are not secret
        return 0;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    ct_is_zero_u64(acc as u64)
}

/// Compares two byte strings in constant time; `true` if they are equal.
///
/// The running time depends only on the lengths. Slices of different length compare unequal
/// (the lengths are treated as public). The returned `bool` is a declassified value: branch on
/// it only where the C code branches on the result of the comparison. Use [`ct_eq_bit`] together
/// with [`ct_cmov`] when the result itself must stay secret.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    ct_eq_bit(a, b) == 1
}

/// Conditional move: copies `src` into `dst` if `bit == 1`, leaves `dst` unchanged if
/// `bit == 0`. Both cases take the same time.
///
/// # Panics
/// Panics if the slices have different lengths.
#[inline]
pub fn ct_cmov(dst: &mut [u8], src: &[u8], bit: u8) {
    assert_eq!(dst.len(), src.len(), "ct_cmov: length mismatch");
    let mask = ct_mask_u8(bit);
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= mask & (*d ^ *s);
    }
}

/// Overwrites `buf` with zeros in a way the optimizer should not remove.
///
/// Safe Rust has no volatile write, so this fills the buffer with a zero obtained through
/// [`std::hint::black_box`] and then passes the buffer through `black_box` again, which makes
/// the store observable to the optimizer. This is a best-effort barrier (the standard library
/// documents `black_box` as such), in line with `#![forbid(unsafe_code)]`.
#[inline(never)]
pub fn memzero(buf: &mut [u8]) {
    wipe(buf);
}

/// Like [`memzero`] for slices of any plain value type (`u16`, `u32`, `u64`, small arrays, ...):
/// every element is overwritten with `T::default()`.
#[inline(never)]
pub fn wipe<T: Copy + Default>(buf: &mut [T]) {
    let zero = black_box(T::default());
    for x in buf.iter_mut() {
        *x = zero;
    }
    black_box(buf);
}
