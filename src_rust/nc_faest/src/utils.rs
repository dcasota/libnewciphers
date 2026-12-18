//! Bit helpers (`utils.c`).

use crate::params::Params;

#[inline(always)]
pub(crate) fn get_bit(buf: &[u8], index: usize) -> u8 {
    (buf[index / 8] >> (index % 8)) & 1
}

#[inline(always)]
pub(crate) fn set_bit(buf: &mut [u8], index: usize, value: u8) {
    let m = index % 8;
    buf[index / 8] = (buf[index / 8] & !(1u8 << m)) | (value << m);
}

/// `bits` (1..=16) bits of `src` starting at bit `offset`.
pub(crate) fn extract_bit_slice(src: &[u8], offset: usize, bits: usize) -> u16 {
    let bit_offset = offset & 7;
    let byte_idx = offset >> 3;
    let mut value = (src[byte_idx] >> bit_offset) as u32;
    if bit_offset + bits > 8 {
        value |= (src[byte_idx + 1] as u32) << (8 - bit_offset);
    }
    if bit_offset + bits > 16 {
        value |= (src[byte_idx + 2] as u32) << (16 - bit_offset);
    }
    (value & ((1u32 << bits) - 1)) as u16
}

/// ORs the `bits` low bits of `value` into `dst` at bit `offset`.
pub(crate) fn insert_bit_slice(dst: &mut [u8], offset: usize, value: u16, bits: usize) {
    let bit_offset = offset & 7;
    let byte_idx = offset >> 3;
    let shifted = (value as u32) << bit_offset;
    dst[byte_idx] |= shifted as u8;
    if bit_offset + bits > 8 {
        dst[byte_idx + 1] |= (shifted >> 8) as u8;
    }
    if bit_offset + bits > 16 {
        dst[byte_idx + 2] |= (shifted >> 16) as u8;
    }
}

/// DecodeAllChall_3: the index of the hidden leaf of every tree.
pub(crate) fn decode_all_chall_3(decoded: &mut [u16], chall: &[u8], p: &Params) {
    let (t1, k) = (p.tau1, p.k);
    for (i, d) in decoded.iter_mut().enumerate().take(p.tau) {
        let (lo, hi) = if i < t1 {
            (i * k, (i + 1) * k)
        } else {
            let t = i - t1;
            (t1 * k + t * (k - 1), t1 * k + (t + 1) * (k - 1))
        };
        *d = extract_bit_slice(chall, lo, hi - lo);
    }
}

#[inline]
pub(crate) fn xor_into(out: &mut [u8], a: &[u8]) {
    for (o, x) in out.iter_mut().zip(a.iter()) {
        *o ^= *x;
    }
}

/// Bit-matrix transpose: bit `r` of row `c` of `dst` becomes bit `c` of row `r` of `src`, for
/// `r < rows`, `c < cols`. Rows are `src_stride` / `dst_stride` bytes apart. Other bits of
/// `dst` are left unchanged. No data-dependent branches.
pub(crate) fn transpose_matrix(
    src: &[u8],
    src_stride: usize,
    dst: &mut [u8],
    dst_stride: usize,
    rows: usize,
    cols: usize,
) {
    for r in 0..rows {
        let srow = &src[r * src_stride..];
        let rb = r / 8;
        let rs = r % 8;
        let keep = !(1u8 << rs);
        for c in 0..cols {
            let bit = (srow[c / 8] >> (c % 8)) & 1;
            let d = &mut dst[c * dst_stride + rb];
            *d = (*d & keep) | (bit << rs);
        }
    }
}
