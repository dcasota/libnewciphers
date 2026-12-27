//! Probes of key generation and decapsulation after the rejection sampler of x and y, whose
//! exit flag the library declassifies (see whole.rs). The functions are the library's own
//! (src_rust/nc_hqc/src, compiled into this driver); the forwarding functions in main.rs repeat
//! the lines of `pke_keygen`, `pke_decrypt` and `decaps` that follow the sampler.
//!
//! The inputs are what the library has at that point: the supports (positions of the set bits)
//! of the secret vectors, every position any secret value in [0, n) (also repeated positions,
//! which the sampler never returns: a superset), and the public values (seed_ek, the public
//! key, the ciphertext).

use crate::harness::{probe, PrivateRng, PublicRng};
use crate::kem::{ct_decaps_after_sampler, ct_pke_keygen_after_sampler};
use crate::params::{HQC1, SEED_BYTES};
use crate::whole::PK_1;
use core::hint::black_box;

/// A secret position in [0, n), n < 2^15: 15 secret bits, minus n if the value is >= n
/// (branch-free; the mask goes through black_box, see the ML-DSA driver's secrets.rs).
fn secret_position(n: u32) -> u32 {
    let x = (PrivateRng.next_u32() & 0x7fff) as i32;
    let ge = black_box(((n as i32 - 1 - x) >> 31) as u32); // all ones if x >= n
    x as u32 - (n & ge)
}

fn secret_support(count: usize) -> Vec<u32> {
    (0..count).map(|_| secret_position(HQC1.n as u32)).collect()
}

// The supports of y and x secret, seed_ek public (any value). Writes y and x, h from seed_ek,
// s = x + y.h, the public key. Expected: SECURE.
probe!(hqc_keygen_after_sampler_1, {
    let support = secret_support(2 * HQC1.omega);
    let seed_ek: [u8; SEED_BYTES] = PublicRng.bytes();
    black_box(ct_pke_keygen_after_sampler(&HQC1, &support, &seed_ek));
});

// The support of y and sigma secret, the public key concrete (build.rs), the ciphertext public
// (any value). Decryption (u.y, the Reed-Muller and Reed-Solomon decoders), G, the
// re-encryption, J, the comparison and the constant-time selection of the key. Expected:
// SECURE.
probe!(hqc_decaps_after_sampler_1, {
    let y = secret_support(HQC1.omega);
    let sigma: [u8; 16] = PrivateRng.bytes();
    let ct: [u8; nc_hqc::hqc_1::CIPHERTEXTBYTES] = PublicRng.bytes();
    black_box(ct_decaps_after_sampler(&HQC1, &ct, &y, &sigma, PK_1));
});
