//! Vector sampling and utilities (`upstream/ref/vector.c`).
//!
//! Constant time (carried over from the C code, see the comments there):
//! * [`vect_generate_random_support1`] (secret `x`, `y`; keygen and the expansion of the
//!   decapsulation key in decaps) scans all `weight` slots with masks for every draw; only the
//!   loop-exit flag is declassified, so only the total number of draws leaks.
//! * [`vect_generate_random_support2`] (message-derived `r1`, `r2`, `e`) is the
//!   fixed-iteration sampler of HQC v5 (Sendrier 2021, Algorithm 5).
//! * [`vect_write_support_to_vector`] visits every word of the vector for every support
//!   element and ORs in the bit under a mask; no memory index depends on a secret position.
//!
//! Masks and loop indices that the C code hides with `CT_OPAQUE` pass through
//! `nc_common::ct::value_barrier_*` here.

use crate::params::Params;
use nc_common::ct::{value_barrier_u32, value_barrier_u64, wipe};
use nc_common::keccak::Shake256;

/// 1 if `v1 == v2`, else 0, in constant time.
#[inline(always)]
fn is_equal(v1: u32, v2: u32) -> u32 {
    1 ^ ((v1.wrapping_sub(v2) | v2.wrapping_sub(v1)) >> 31)
}

/// 1 if `v1 < v2`, else 0, in constant time (both values below 2^31).
#[inline(always)]
fn is_less(v1: u32, v2: u32) -> u32 {
    v1.wrapping_sub(v2) >> 31
}

/// Constant-time Barrett reduction modulo n (no division on secrets).
#[inline(always)]
fn barrett_reduce(p: &Params, x: u32) -> u32 {
    let n = p.n as u32;
    let q = ((x as u64) * p.n_mu) >> 32;
    let mut r = x.wrapping_sub((q as u32).wrapping_mul(n));
    let reduce_flag = (r.wrapping_sub(n) >> 31) ^ 1;
    let mask = reduce_flag.wrapping_neg();
    r = r.wrapping_sub(mask & n);
    r
}

/// Rejection sampler for `weight` distinct uniform indices in [0, n) (secret `x`, `y`).
///
/// Constant-time form of libnewciphers (same XOF consumption and the same output as upstream,
/// so the KATs are unchanged): every pass touches all `weight` slots with masks, and only the
/// loop-exit flag is declassified. Leakage = total number of draws = weight + #rejected +
/// #duplicate draws. For i.i.d. uniform draws that count is statistically independent of the
/// resulting support, the seed is the fixed secret-key seed, and no attacker-controllable
/// input influences it.
pub(crate) fn vect_generate_random_support1(p: &Params, ctx: &mut Shake256, support: &mut [u32], weight: usize) {
    let weight32 = weight as u32;
    let mut rand_bytes = [0u8; 3];
    let mut i: u32 = 0; // secret: number of accepted positions
    let mut done = weight == 0;

    while !done {
        ctx.squeeze(&mut rand_bytes);
        let mut candidate = (rand_bytes[0] as u32) | ((rand_bytes[1] as u32) << 8) | ((rand_bytes[2] as u32) << 16);

        let mut accept = is_less(candidate, p.rejection_threshold);
        candidate = barrett_reduce(p, candidate);

        // jj hides the induction variable from the optimizer; otherwise a compiler may split
        // these loops at the secret i (j < i / j == i), reintroducing a secret loop bound.
        let mut found = 0u32;
        for (j, s) in support[..weight].iter().enumerate() {
            let jj = value_barrier_u32(j as u32);
            found |= is_less(jj, i) & is_equal(*s, candidate);
        }
        accept &= found ^ 1;

        for (j, s) in support[..weight].iter_mut().enumerate() {
            let jj = value_barrier_u32(j as u32);
            let mask = value_barrier_u32(is_equal(jj, i).wrapping_neg());
            *s = (mask & candidate) | (!mask & *s);
        }
        i = i.wrapping_add(accept);

        // public: only the loop-exit flag is declassified, i.e. only the total number of draws
        // leaks (see above)
        done = value_barrier_u32(is_equal(i, weight32)) == 1;
    }
    wipe(&mut rand_bytes);
}

/// `GenerateRandomSupport` of the specification: `weight` distinct indices with a fixed number
/// of iterations (used for the message-derived vectors `r1`, `r2`, `e`).
pub(crate) fn vect_generate_random_support2(p: &Params, ctx: &mut Shake256, support: &mut [u32], weight: usize) {
    let mut rand_bytes = vec![0u8; 4 * weight];
    ctx.squeeze(&mut rand_bytes);

    for i in 0..weight {
        let buff = u32::from_le_bytes(rand_bytes[4 * i..4 * i + 4].try_into().expect("4 bytes")) as u64;
        support[i] = (i as u32).wrapping_add(((buff * (p.n - i) as u64) >> 32) as u32);
    }

    // for (int32_t i = weight - 1; i-- > 0;)
    for i in (0..weight.saturating_sub(1)).rev() {
        let mut found = 0u32;
        for j in i + 1..weight {
            found |= is_equal(support[j], support[i]);
        }
        let mask = value_barrier_u32(found.wrapping_neg());
        support[i] = (mask & i as u32) ^ (!mask & support[i]);
    }
    wipe(&mut rand_bytes);
}

/// Sets the bits listed in `support` in the vector `v` (VEC_N_SIZE_64 words), in constant
/// time: for every word of `v` all support elements are visited and their bit is ORed in under
/// a mask that says whether the element belongs to this word.
pub(crate) fn vect_write_support_to_vector(p: &Params, v: &mut [u64], support: &[u32], weight: usize) {
    let mut index_tab = vec![0u32; weight];
    let mut bit_tab = vec![0u64; weight];

    // Kept scalar and opaque (the C code disables vectorization here): the shift count is a
    // secret position, a scalar shift is constant time.
    for i in 0..weight {
        index_tab[i] = support[i] >> 6;
        let pos = value_barrier_u32(support[i] & 0x3f);
        bit_tab[i] = 1u64 << pos;
    }

    for (i, word) in v[..p.vec_n_64()].iter_mut().enumerate() {
        let mut val = 0u64;
        for j in 0..weight {
            let tmp = (i as u32).wrapping_sub(index_tab[j]);
            let val1 = 1 ^ ((tmp | tmp.wrapping_neg()) >> 31);
            let mask = value_barrier_u64((val1 as u64).wrapping_neg());
            val |= bit_tab[j] & mask;
        }
        *word |= val;
    }
    wipe(&mut index_tab);
    wipe(&mut bit_tab);
}

/// Uniform vector of weight `weight` by rejection sampling (key generation: `x`, `y`).
pub(crate) fn vect_sample_fixed_weight1(p: &Params, ctx: &mut Shake256, v: &mut [u64], weight: usize) {
    let mut support = vec![0u32; p.omega_r];
    vect_generate_random_support1(p, ctx, &mut support, weight);
    vect_write_support_to_vector(p, v, &support, weight);
    wipe(&mut support);
}

/// Vector of weight `weight` with the fixed-iteration sampler (encryption: `r1`, `r2`, `e`).
pub(crate) fn vect_sample_fixed_weight2(p: &Params, ctx: &mut Shake256, v: &mut [u64], weight: usize) {
    let mut support = vec![0u32; p.omega_r];
    vect_generate_random_support2(p, ctx, &mut support, weight);
    vect_write_support_to_vector(p, v, &support, weight);
    wipe(&mut support);
}

/// Loads `bytes` into 64-bit words (little-endian, like `memcpy` on the reference platform).
pub(crate) fn load_words(v: &mut [u64], bytes: &[u8]) {
    for (w, chunk) in v.iter_mut().zip(bytes.chunks(8)) {
        let mut b = [0u8; 8];
        b[..chunk.len()].copy_from_slice(chunk);
        *w = u64::from_le_bytes(b);
    }
}

/// Stores the first `out.len()` bytes of the little-endian representation of `v`.
pub(crate) fn store_words(out: &mut [u8], v: &[u64]) {
    for (chunk, w) in out.chunks_mut(8).zip(v.iter()) {
        chunk.copy_from_slice(&w.to_le_bytes()[..chunk.len()]);
    }
}

/// Random vector of dimension n from the XOF (public vector `h`).
pub(crate) fn vect_set_random(p: &Params, ctx: &mut Shake256, v: &mut [u64]) {
    let mut bytes = vec![0u8; p.vec_n_bytes()];
    ctx.squeeze(&mut bytes);
    load_words(v, &bytes);
    v[p.vec_n_64() - 1] &= p.last_word_mask();
}

/// `o[i] ^= v[i]` for the first `size` words.
pub(crate) fn vect_add_assign(o: &mut [u64], v: &[u64], size: usize) {
    for (a, b) in o[..size].iter_mut().zip(v[..size].iter()) {
        *a ^= b;
    }
}

/// Constant-time comparison: 0 if the byte strings are equal, 1 otherwise.
pub(crate) fn vect_compare(v1: &[u8], v2: &[u8]) -> u8 {
    debug_assert_eq!(v1.len(), v2.len());
    let mut r: u16 = 0x0100;
    for (a, b) in v1.iter().zip(v2.iter()) {
        r |= (a ^ b) as u16;
    }
    (r.wrapping_sub(1) >> 8) as u8
}

/// Truncates the vector in place to n1*n2 bits, zeroing all bits beyond.
pub(crate) fn vect_truncate(p: &Params, v: &mut [u64]) {
    let orig_words = p.vec_n_64();
    let mut new_full_words = p.n1n2() / 64;
    let remaining_bits = p.n1n2() % 64;
    if remaining_bits > 0 {
        v[new_full_words] &= (1u64 << remaining_bits) - 1;
        new_full_words += 1;
    }
    for w in v[new_full_words..orig_words].iter_mut() {
        *w = 0;
    }
}
