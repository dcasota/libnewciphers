//! Probes of whole functions of nc_hqc, for HQC-1: the decapsulation through the crate's API,
//! key generation through its deterministic core (`keygen_internal` of kem.rs, which `keypair`
//! calls with the output of the system RNG, which cannot run under BINSEC).
//!
//! The declassification of the library: the exit flag of the completion loop of the rejection
//! sampler for the secret vectors x and y (`vect_generate_random_supports1`, vector.rs; it is 1
//! except with probability < 2^-256). Key generation and decapsulation (which regenerates the
//! key pair from the seed) run through it; for BINSEC the flag is secret, and deciding whether
//! it can differ needs a solver query through SHAKE256 of the secret seed that cannot succeed
//! (it would need a seed for which 64 extra draws are not enough). In the first run the query
//! took more than the memory limit; these probes are expected to end there ("error", or
//! INSECURE at the sampler). components.rs covers what follows.
//!
//! Not probed whole: the encapsulation (`encaps_internal`) and the parts of key generation and
//! decapsulation after the sampler at the full length: BINSEC did not finish them within the
//! time limit (one path, no solver query, 8 to 9 million instructions in 900 s: the products
//! in GF(2)[X] of 277 words). components.rs splits them.

use crate::harness::{probe, PrivateRng, PublicRng};
use crate::kem::ct_keygen;
use crate::params::{HQC1, SEED_BYTES};
use core::hint::black_box;
use nc_hqc::hqc_1;

// The master seed secret. Expected: ends at the sampler's exit flag.
probe!(hqc_whole_keygen_1, {
    let seed: [u8; SEED_BYTES] = PrivateRng.bytes();
    let _ = black_box(ct_keygen(&HQC1, &seed));
});

// The decapsulation key (the master seed) secret, the ciphertext public (any value).
// Expected: ends at the sampler's exit flag.
probe!(hqc_whole_decaps_1, {
    let sk: [u8; SEED_BYTES] = PrivateRng.bytes();
    let ct: [u8; hqc_1::CIPHERTEXTBYTES] = PublicRng.bytes();
    let _ = black_box(hqc_1::decaps(&ct, &sk));
});
