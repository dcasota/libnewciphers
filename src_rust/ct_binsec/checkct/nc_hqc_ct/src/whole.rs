//! Probes of whole functions of nc_hqc, for HQC-1. The decapsulation is called through the
//! crate's API; key generation and encapsulation through their deterministic cores
//! (`keygen_internal`, `encaps_internal` of kem.rs, which `keypair` and `encaps` call with the
//! output of the system RNG, which cannot run under BINSEC).
//!
//! The declassification of the library: the exit flag of the completion loop of the rejection
//! sampler for the secret vectors x and y (`vect_generate_random_supports1`, vector.rs; it is 1
//! except with probability < 2^-256). Key generation and decapsulation (which regenerates the
//! key pair from the seed) run through it; for BINSEC the flag is secret, and deciding whether
//! it can differ needs a solver query through SHAKE256 of the secret seed that no solver can
//! answer (a seed for which 64 extra draws are not enough would be needed), so these probes are
//! expected to end there: INSECURE, or "unknown" when the time limit ends the query, or "error"
//! when the memory limit does (src_rust/ct_binsec/expected.txt). components.rs covers what lies
//! after the sampler.

use crate::harness::{probe, PrivateRng, PublicRng};
use crate::kem::{ct_encaps, ct_keygen};
use crate::params::{HQC1, SALT_BYTES, SEED_BYTES};
use core::hint::black_box;
use nc_hqc::hqc_1;

/// The public key of build.rs: concrete.
pub static PK_1: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hqc_1_pk.bin"));

// The master seed secret. Expected: ends at the sampler's exit flag.
probe!(hqc_whole_keygen_1, {
    let seed: [u8; SEED_BYTES] = PrivateRng.bytes();
    let _ = black_box(ct_keygen(&HQC1, &seed));
});

// m secret, the salt public (it is the last field of the ciphertext), ek public (concrete).
// Fixed-iteration sampler of r1, r2, e, the products, the concatenated code. Expected: SECURE.
probe!(hqc_whole_encaps_1, {
    let m: [u8; 16] = PrivateRng.bytes();
    let salt: [u8; SALT_BYTES] = PublicRng.bytes();
    let _ = black_box(ct_encaps(&HQC1, PK_1, &m, &salt));
});

// The decapsulation key (the master seed) secret, the ciphertext public (any value).
// Expected: ends at the sampler's exit flag.
probe!(hqc_whole_decaps_1, {
    let sk: [u8; SEED_BYTES] = PrivateRng.bytes();
    let ct: [u8; hqc_1::CIPHERTEXTBYTES] = PublicRng.bytes();
    let _ = black_box(hqc_1::decaps(&ct, &sk));
});
