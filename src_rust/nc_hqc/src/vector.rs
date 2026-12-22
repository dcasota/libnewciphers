//! Vector sampling and utilities (`upstream/ref/vector.c`).
//!
//! Constant time (carried over from the C code, see the comments there):
//! * [`vect_generate_random_supports1`] (secret `x`, `y`; keygen and the expansion of the
//!   decapsulation key in decaps) scans all slots with masks for every draw and performs a
//!   fixed number of draws; the completion loop behind it runs with probability < 2^-256.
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

/// Number of draws that [`vect_generate_random_supports1`] performs beyond the minimum
/// `count * weight` (same constant as `SUPPORT1_EXTRA_DRAWS` in the C code).
///
/// The sampler needs one more draw for every rejected or duplicate candidate. The exact
/// distribution of the number of extra draws gives, for every HQC parameter set and for
/// `count` = 1 and 2, `Pr[more than 54 extra draws] < 2^-256`; 64 leaves a margin.
const SUPPORT1_EXTRA_DRAWS: usize = 64;

/// One draw of the rejection sampler, in constant time: reads 3 bytes from the XOF and, if
/// the candidate is accepted (below the rejection threshold and not yet present in the support
/// that is being filled), stores it in slot `*i`. `*i` (number of accepted positions so far,
/// over all supports) and `*base` (first slot of the support being filled) are secret; every
/// slot is touched with masks. Once `*i == support.len()` the draw changes nothing.
#[inline(always)]
fn support1_draw(
    p: &Params,
    ctx: &mut Shake256,
    support: &mut [u32],
    weight: u32,
    i: &mut u32,
    base: &mut u32,
) {
    let mut rand_bytes = [0u8; 3];
    ctx.squeeze(&mut rand_bytes);
    let mut candidate =
        (rand_bytes[0] as u32) | ((rand_bytes[1] as u32) << 8) | ((rand_bytes[2] as u32) << 16);

    let mut accept = is_less(candidate, p.rejection_threshold);
    candidate = barrett_reduce(p, candidate);

    // jj hides the induction variable from the optimizer; otherwise a compiler may split
    // these loops at the secret i (j < i / j == i), reintroducing a secret loop bound.
    let mut found = 0u32;
    for (j, s) in support.iter().enumerate() {
        let jj = value_barrier_u32(j as u32);
        // slot j belongs to the current support and is already filled: base <= j < i
        found |= (is_less(jj, *base) ^ 1) & is_less(jj, *i) & is_equal(*s, candidate);
    }
    // no duplicate, and the sampling is not complete yet (afterwards a draw changes nothing)
    accept &= (found ^ 1) & is_less(*i, support.len() as u32);

    for (j, s) in support.iter_mut().enumerate() {
        let jj = value_barrier_u32(j as u32);
        let mask = value_barrier_u32((is_equal(jj, *i) & accept).wrapping_neg());
        *s = (mask & candidate) | (!mask & *s);
    }
    *i = i.wrapping_add(accept);
    // the current support is complete: the next one starts at slot i
    let next = value_barrier_u32(is_equal(*i, base.wrapping_add(weight)).wrapping_neg());
    *base = base.wrapping_add(next & weight);
    wipe(&mut rand_bytes);
}

/// Rejection sampler for `count` supports of `weight` distinct uniform indices in [0, n)
/// each, taken one after the other from the same XOF stream (secret `x`, `y`). Support number
/// c is written to `support[c * weight..(c + 1) * weight]`; `support.len()` must be
/// `count * weight`.
///
/// Constant-time form of libnewciphers with a FIXED number of draws (the accepted positions
/// and their order are those of the upstream sampler, so keys and KATs are unchanged): every
/// draw touches all slots with masks, and the number of draws is the constant
/// `count * weight + SUPPORT1_EXTRA_DRAWS`. Draws after the last accepted position change
/// nothing; they only read XOF output that no one uses, so **the XOF must not be used for
/// anything else afterwards** and all supports of one XOF stream have to come from one call.
/// The loop that follows completes the sampling if the fixed number of draws was not enough;
/// its exit flag is the only declassified value, and for an honestly generated seed it is
/// taken with probability < 2^-256. It keeps the function bit-identical to upstream for every
/// possible seed.
pub(crate) fn vect_generate_random_supports1(
    p: &Params,
    ctx: &mut Shake256,
    support: &mut [u32],
    weight: usize,
    count: usize,
) {
    let total = weight * count;
    debug_assert_eq!(support.len(), total);
    let weight32 = weight as u32;
    let mut i: u32 = 0; // secret: number of accepted positions
    let mut base: u32 = 0; // secret: first slot of the support being filled

    for _ in 0..total + SUPPORT1_EXTRA_DRAWS {
        support1_draw(p, ctx, support, weight32, &mut i, &mut base);
    }
    // public: 1 except with probability < 2^-256 (see above)
    while value_barrier_u32(is_equal(i, total as u32)) != 1 {
        support1_draw(p, ctx, support, weight32, &mut i, &mut base);
    }
}

/// `GenerateRandomSupport` of the specification: `weight` distinct indices with a fixed number
/// of iterations (used for the message-derived vectors `r1`, `r2`, `e`).
pub(crate) fn vect_generate_random_support2(
    p: &Params,
    ctx: &mut Shake256,
    support: &mut [u32],
    weight: usize,
) {
    let mut rand_bytes = vec![0u8; 4 * weight];
    ctx.squeeze(&mut rand_bytes);

    for i in 0..weight {
        let buff =
            u32::from_le_bytes(rand_bytes[4 * i..4 * i + 4].try_into().expect("4 bytes")) as u64;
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
pub(crate) fn vect_write_support_to_vector(
    p: &Params,
    v: &mut [u64],
    support: &[u32],
    weight: usize,
) {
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

/// Uniform vector of weight `weight` by rejection sampling (expansion of the decryption key
/// seed into `y`). The XOF must not be used afterwards.
pub(crate) fn vect_sample_fixed_weight1(
    p: &Params,
    ctx: &mut Shake256,
    v: &mut [u64],
    weight: usize,
) {
    let mut support = vec![0u32; weight];
    vect_generate_random_supports1(p, ctx, &mut support, weight, 1);
    vect_write_support_to_vector(p, v, &support, weight);
    wipe(&mut support);
}

/// Two uniform vectors of weight `weight` from one XOF stream (key generation: `y` = `v1`,
/// then `x` = `v2`). Same result as two consecutive runs of the upstream sampler, with a fixed
/// number of XOF reads for both together. The XOF must not be used afterwards.
pub(crate) fn vect_sample_fixed_weight1_pair(
    p: &Params,
    ctx: &mut Shake256,
    v1: &mut [u64],
    v2: &mut [u64],
    weight: usize,
) {
    let mut support = vec![0u32; 2 * weight];
    vect_generate_random_supports1(p, ctx, &mut support, weight, 2);
    vect_write_support_to_vector(p, v1, &support[..weight], weight);
    vect_write_support_to_vector(p, v2, &support[weight..], weight);
    wipe(&mut support);
}

/// Vector of weight `weight` with the fixed-iteration sampler (encryption: `r1`, `r2`, `e`).
pub(crate) fn vect_sample_fixed_weight2(
    p: &Params,
    ctx: &mut Shake256,
    v: &mut [u64],
    weight: usize,
) {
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
