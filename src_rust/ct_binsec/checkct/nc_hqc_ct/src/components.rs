//! Probes of the parts of HQC that the whole functions do not reach (key generation and
//! decapsulation stop at the sampler's exit flag) or that BINSEC does not finish at the full
//! length within the time limit (see whole.rs). They call the library's own functions
//! (src_rust/nc_hqc/src, compiled into this driver) with the inputs the library has at that
//! point.
//!
//! Secret supports (positions of the set bits of a secret vector): every position any secret
//! value in [0, n), also repeated positions, which the sampler never returns (a superset).

use crate::harness::{probe, PrivateRng, PublicRng};
use crate::kem::{code_decode, code_encode, ct_pke_keygen_after_sampler};
use crate::params::{Params, HQC1, SEED_BYTES};
use crate::reed_muller::reed_muller_decode;
use crate::reed_solomon::reed_solomon_decode;
use crate::symmetric::xof_init;
use crate::vector::vect_sample_fixed_weight2;
use core::hint::black_box;

/// A secret position in [0, n), n < 2^15: 15 secret bits, minus n if the value is >= n
/// (branch-free; the mask goes through black_box, see the ML-DSA driver's secrets.rs).
fn secret_position(n: u32) -> u32 {
    let x = (PrivateRng.next_u32() & 0x7fff) as i32;
    let ge = black_box(((n as i32 - 1 - x) >> 31) as u32); // all ones if x >= n
    x as u32 - (n & ge)
}

/// HQC-1 with the vector length n = 2053 (33 words instead of 277) and everything else
/// unchanged, for the product in GF(2)[X] / (X^n - 1): the same functions (`vect_mul`: the
/// Karatsuba recursion down to the masked schoolbook multiplication, the reduction), whose
/// branches depend only on the public length, at a size BINSEC finishes. n is prime, as the
/// n of HQC; n mod 64 = 5, so the last word is partial, as for n = 17669.
static HQC1_SHORT: Params = Params {
    level: 1,
    n: 2053,
    n1: 46,
    n2: 384,
    omega: 67,
    omega_e: 76,
    omega_r: 76,
    t: 15,
    k: 16,
    n_mu: 243079,
    rejection_threshold: 16767881,
};

// Key generation after the sampler, at the short length: the supports of y and x secret,
// seed_ek public (any value). Writes y and x (vect_write_support_to_vector), h from seed_ek,
// s = x + y.h (vect_mul), the public key. Expected: SECURE.
probe!(hqc_keygen_after_sampler_short, {
    let p = &HQC1_SHORT;
    let support: Vec<u32> = (0..2 * p.omega)
        .map(|_| secret_position(p.n as u32))
        .collect();
    let seed_ek: [u8; SEED_BYTES] = PublicRng.bytes();
    black_box(ct_pke_keygen_after_sampler(p, &support, &seed_ek));
});

// The fixed-iteration sampler of the encryption (r1, r2, e), at the full length: theta secret.
// SHAKE256 of theta, vect_generate_random_support2 and vect_write_support_to_vector over the
// 277 words. Expected: SECURE.
probe!(hqc_sample_fixed_weight2_1, {
    let theta: [u8; SEED_BYTES] = PrivateRng.bytes();
    let mut xof = xof_init(&theta);
    let mut r = vec![0u64; HQC1.vec_n_64()];
    vect_sample_fixed_weight2(&HQC1, &mut xof, &mut r, HQC1.omega_r);
    black_box(&r);
});

// The concatenated code, encoding (encryption): the message m secret. Reed-Solomon, then the
// duplicated Reed-Muller code. Expected: SECURE.
probe!(hqc_code_encode_1, {
    let m: [u8; 16] = PrivateRng.bytes();
    let mut em = vec![0u64; HQC1.vec_n1n2_64()];
    code_encode(&HQC1, &mut em, &m);
    black_box(&em);
});

// Decoding (decryption), in its two halves: the noisy codeword v - u.y secret.
// Reed-Muller decoding of the 46 blocks of 384 bits. Expected: SECURE.
probe!(hqc_rm_decode_1, {
    let mut em = vec![0u64; HQC1.vec_n1n2_64()];
    for w in em.iter_mut() {
        *w = (PrivateRng.next_u32() as u64) << 32 | PrivateRng.next_u32() as u64;
    }
    let mut cdw = vec![0u8; HQC1.n1];
    reed_muller_decode(&HQC1, &mut cdw, &em);
    black_box(&cdw);
});
// Reed-Solomon decoding of the 46-byte codeword (syndromes, error locator, roots, error
// values, fixed number of iterations). Expected: SECURE.
probe!(hqc_rs_decode_1, {
    let mut cdw = vec![0u8; HQC1.n1];
    PrivateRng.fill_bytes(&mut cdw);
    let mut m = vec![0u8; HQC1.k];
    reed_solomon_decode(&HQC1, &mut m, &cdw);
    black_box(&m);
});

// Both halves together, as decryption calls them. Expected: SECURE (or the time limit; then
// the two probes above are the result).
probe!(hqc_code_decode_1, {
    let mut em = vec![0u64; HQC1.vec_n1n2_64()];
    for w in em.iter_mut() {
        *w = (PrivateRng.next_u32() as u64) << 32 | PrivateRng.next_u32() as u64;
    }
    let mut m = vec![0u8; HQC1.k];
    code_decode(&HQC1, &mut m, &em);
    black_box(&m);
});
