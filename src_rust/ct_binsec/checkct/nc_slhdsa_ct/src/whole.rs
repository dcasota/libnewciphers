//! Probes of whole public functions of nc_slhdsa, called through the crate's API as an
//! application calls them.
//!
//! BINSEC has no declassification (see the ML-DSA driver, whole.rs): signing is expected to end
//! INSECURE at the first value that the library treats as public after computing it from a
//! secret (src_rust/ct_binsec/expected.txt names the function). Key generation has none and is
//! expected SECURE.

use crate::harness::{probe, PrivateRng, PublicRng};
use core::hint::black_box;
use nc_slhdsa::{sha2_128f, shake_128f};

const N: usize = 16;

// ---- key generation from the seeds (slh_keygen_internal, Algorithm 18) ---------------------
// SK.seed and SK.prf secret, PK.seed public (any value). Builds the top XMSS tree: 2^h' = 8
// WOTS+ public keys (35 chains of 15 F each) and the tree above them. Expected: SECURE.

probe!(slhdsa_whole_keygen_sha2_128f, {
    let sk_seed: [u8; N] = PrivateRng.bytes();
    let sk_prf: [u8; N] = PrivateRng.bytes();
    let pk_seed: [u8; N] = PublicRng.bytes();
    let _ = black_box(sha2_128f::keypair_internal(&sk_seed, &sk_prf, &pk_seed));
});
probe!(slhdsa_whole_keygen_shake_128f, {
    let sk_seed: [u8; N] = PrivateRng.bytes();
    let sk_prf: [u8; N] = PrivateRng.bytes();
    let pk_seed: [u8; N] = PublicRng.bytes();
    let _ = black_box(shake_128f::keypair_internal(&sk_seed, &sk_prf, &pk_seed));
});

// ---- deterministic signing (slh_sign_internal, Algorithm 19, opt_rand = PK.seed) -----------
// SK.seed and SK.prf secret, PK.seed, PK.root and the message public (any value). Covers
// PRF_msg (the randomizer R), H_msg (the digest), and fors_sign with indices that are secret
// for BINSEC. Expected first finding: `fors_pk_from_sig`, whose hashing order follows the bits
// of the FORS indices. The library treats them as public: they come from the digest of R,
// which is the first field of the signature, and every verifier recomputes them
// (FIPS 205 Algorithm 20).

fn secret_key() -> [u8; 4 * N] {
    let mut sk = [0u8; 4 * N];
    PrivateRng.fill_bytes(&mut sk[..2 * N]);
    PublicRng.fill_bytes(&mut sk[2 * N..]);
    sk
}

probe!(slhdsa_whole_sign_sha2_128f, {
    let sk = secret_key();
    let msg: [u8; 32] = PublicRng.bytes();
    let _ = black_box(sha2_128f::sign_internal(&msg, &sk, None));
});
probe!(slhdsa_whole_sign_shake_128f, {
    let sk = secret_key();
    let msg: [u8; 32] = PublicRng.bytes();
    let _ = black_box(shake_128f::sign_internal(&msg, &sk, None));
});
