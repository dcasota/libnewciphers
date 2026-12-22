//! Duplicated Reed-Muller code RM(1,7) (`upstream/ref/reed_muller.c`).
//!
//! A codeword is 128 bits = two 64-bit words of the vector; as in the C code (a union over
//! `uint32_t[4]` on a little-endian machine) it is handled as four 32-bit words:
//! word 0 = low half of the first 64-bit word, word 1 = its high half, and so on.
//!
//! Constant time: encoding uses bit masks; decoding uses a fixed Hadamard transform and a
//! masked peak search (the update mask passes through a value barrier, `CT_OPAQUE` in C).

use crate::params::Params;
use nc_common::ct::{value_barrier_u32, wipe};

/// All-ones if bit 0 of `x` is set.
#[inline(always)]
fn bit0mask(x: u32) -> u32 {
    (x & 1).wrapping_neg()
}

/// Encodes one byte into a 128-bit RM(1,7) codeword (four 32-bit words).
fn encode(message: u32) -> [u32; 4] {
    let mut word = [0u32; 4];
    let mut first_word = bit0mask(message >> 7);
    first_word ^= bit0mask(message) & 0x55555555;
    first_word ^= bit0mask(message >> 1) & 0x33333333;
    first_word ^= bit0mask(message >> 2) & 0x0f0f0f0f;
    first_word ^= bit0mask(message >> 3) & 0xff00ff00;
    first_word ^= bit0mask(message >> 4) & 0xffff0000;
    word[0] = first_word;
    first_word ^= bit0mask(message >> 5);
    word[1] = first_word;
    first_word ^= bit0mask(message >> 6);
    word[3] = first_word;
    first_word ^= bit0mask(message >> 5);
    word[2] = first_word;
    word
}

/// Hadamard transform of 128 values (seven passes; the result ends up in `dst`).
fn hadamard(src: &mut [i16; 128], dst: &mut [i16; 128]) {
    let mut p1: &mut [i16; 128] = src;
    let mut p2: &mut [i16; 128] = dst;
    for _ in 0..7 {
        for i in 0..64 {
            p2[i] = p1[2 * i].wrapping_add(p1[2 * i + 1]);
            p2[i + 64] = p1[2 * i].wrapping_sub(p1[2 * i + 1]);
        }
        std::mem::swap(&mut p1, &mut p2);
    }
}

/// The 32-bit word `part` (0..4) of codeword number `idx` in the vector `cdw`.
#[inline(always)]
fn cw_word(cdw: &[u64], idx: usize, part: usize) -> u32 {
    (cdw[2 * idx + part / 2] >> (32 * (part % 2))) as u32
}

/// Adds the `multiplicity` copies of a codeword bit by bit into 128 counters.
fn expand_and_sum(dest: &mut [i16; 128], cdw: &[u64], first: usize, multiplicity: usize) {
    for part in 0..4 {
        let w = cw_word(cdw, first, part);
        for bit in 0..32 {
            dest[part * 32 + bit] = ((w >> (bit ^ 7)) & 1) as i16;
        }
    }
    for copy in 1..multiplicity {
        for part in 0..4 {
            let w = cw_word(cdw, first + copy, part);
            for bit in 0..32 {
                dest[part * 32 + bit] += ((w >> (bit ^ 7)) & 1) as i16;
            }
        }
    }
}

/// Finds the position of the peak of largest absolute value, in constant time; bit 7 of the
/// result is set if the peak is positive.
fn find_peaks(transform: &[i16; 128]) -> i32 {
    let mut peak_abs_value: i32 = 0;
    let mut peak_value: i32 = 0;
    let mut peak_pos: i32 = 0;
    for (i, &tr) in transform.iter().enumerate() {
        let t = tr as i32;
        // absolute value
        let pos_mask = ((t.wrapping_neg() as u32) >> 31).wrapping_neg() as i32;
        let absolute = (pos_mask & t) | (!pos_mask & t.wrapping_neg());
        // all ones if absolute > peak_abs_value, zero otherwise
        let update_mask = value_barrier_u32(
            ((peak_abs_value.wrapping_sub(absolute) as u32) >> 31).wrapping_neg(),
        ) as i32;
        peak_value ^= update_mask & (peak_value ^ t);
        peak_pos ^= update_mask & (peak_pos ^ i as i32);
        peak_abs_value ^= update_mask & (peak_abs_value ^ absolute);
    }
    // set bit 7 if the peak is positive
    peak_pos |= (((peak_value.wrapping_neg() as u32) >> 31) << 7) as i32;
    peak_pos
}

/// Encodes the n1 bytes of `msg` into `cdw` (VEC_N1N2_SIZE_64 words), each byte as
/// `multiplicity` identical RM(1,7) codewords.
pub(crate) fn reed_muller_encode(p: &Params, cdw: &mut [u64], msg: &[u8]) {
    let mult = p.multiplicity();
    for (i, &byte) in msg[..p.n1].iter().enumerate() {
        let w = encode(byte as u32);
        let lo = (w[0] as u64) | ((w[1] as u64) << 32);
        let hi = (w[2] as u64) | ((w[3] as u64) << 32);
        for copy in 0..mult {
            let idx = i * mult + copy;
            cdw[2 * idx] = lo;
            cdw[2 * idx + 1] = hi;
        }
    }
}

/// Decodes `cdw` (VEC_N1N2_SIZE_64 words) into the n1 bytes of `msg`.
pub(crate) fn reed_muller_decode(p: &Params, msg: &mut [u8], cdw: &[u64]) {
    let mult = p.multiplicity();
    let mut expanded = [0i16; 128];
    let mut transform = [0i16; 128];
    for (i, m) in msg[..p.n1].iter_mut().enumerate() {
        // collect the codewords
        expand_and_sum(&mut expanded, cdw, i * mult, mult);
        // apply the Hadamard transform
        hadamard(&mut expanded, &mut transform);
        // fix the first entry to get the half Hadamard transform
        transform[0] = transform[0].wrapping_sub((64 * mult) as i16);
        // finish the decoding
        *m = find_peaks(&transform) as u8;
    }
    wipe(&mut expanded);
    wipe(&mut transform);
}
