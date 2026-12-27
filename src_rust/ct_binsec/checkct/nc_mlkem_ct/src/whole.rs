//! Probes of whole public functions of nc_mlkem, called through the crate's API as an
//! application calls them.
//!
//! BINSEC has no declassification: a value the library treats as public after it is computed
//! from a secret stays secret for it, and a branch on such a value is a finding; the analysis
//! of a path stops at the first finding. Key generation is therefore expected to end INSECURE
//! at a documented declassification point (src_rust/ct_binsec/expected.txt names the function,
//! src_rust/ct_binsec/binsec_results.py checks it): everything it executes before that point is
//! proven free of secret-dependent branches, memory addresses and divisions, and a finding
//! anywhere before it fails the job. components.rs covers what lies after it. Encapsulation
//! and decapsulation have no declassification and are expected SECURE.

use crate::harness::{probe, PrivateRng, PublicRng};
use core::hint::black_box;
use nc_mlkem::{mlkem_1024, mlkem_512, mlkem_768};

// The key pairs of build.rs (seed 0x5a..): concrete, so that SampleNTT on their public rho is a
// concrete computation (a symbolic rho would make its rejection loop a path explosion).
static PK_512: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mlkem_512_pk.bin"));
static SK_512: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mlkem_512_sk.bin"));
static PK_768: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mlkem_768_pk.bin"));
static SK_768: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mlkem_768_sk.bin"));
static PK_1024: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mlkem_1024_pk.bin"));
static SK_1024: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mlkem_1024_sk.bin"));

/// A decapsulation key `dk_PKE || ek || H(ek) || z` with `ek` and `H(ek)` of `sk` (public: the
/// encapsulation key and its hash) and a secret `dk_PKE` and `z`. dk_PKE is any byte string
/// (every 12-bit value, also those >= q that a valid key does not have): a superset of the
/// valid keys; it need not belong to ek, the code takes the same path either way.
fn secret_dk(sk: &[u8], pk_len: usize) -> Vec<u8> {
    let mut dk = sk.to_vec();
    let n = dk.len() - pk_len - 64;
    PrivateRng.fill_bytes(&mut dk[..n]);
    let z = dk.len() - 32;
    PrivateRng.fill_bytes(&mut dk[z..]);
    dk
}

// ---- key generation from the seed (ML-KEM.KeyGen_internal) -------------------------------
// d || z secret. Expected first finding: SampleNTT (`poly_rej_uniform`) on rho, which is
// SHA3-512 output of d for BINSEC and the public last field of the encapsulation key for the
// library.

probe!(mlkem_whole_keygen_512, {
    let coins: [u8; 64] = PrivateRng.bytes();
    let _ = black_box(mlkem_512::keypair_derand(&coins));
});
probe!(mlkem_whole_keygen_768, {
    let coins: [u8; 64] = PrivateRng.bytes();
    let _ = black_box(mlkem_768::keypair_derand(&coins));
});
probe!(mlkem_whole_keygen_1024, {
    let coins: [u8; 64] = PrivateRng.bytes();
    let _ = black_box(mlkem_1024::keypair_derand(&coins));
});

// ---- encapsulation with fixed randomness (ML-KEM.Encaps_internal) -------------------------
// m secret, ek public (concrete, build.rs). Includes the section 7.2 modulus check of ek.
// Expected: SECURE.

probe!(mlkem_whole_encaps_512, {
    let m: [u8; 32] = PrivateRng.bytes();
    let _ = black_box(mlkem_512::encaps_derand(PK_512, &m));
});
probe!(mlkem_whole_encaps_768, {
    let m: [u8; 32] = PrivateRng.bytes();
    let _ = black_box(mlkem_768::encaps_derand(PK_768, &m));
});
probe!(mlkem_whole_encaps_1024, {
    let m: [u8; 32] = PrivateRng.bytes();
    let _ = black_box(mlkem_1024::encaps_derand(PK_1024, &m));
});

// ---- decapsulation (ML-KEM.Decaps) ---------------------------------------------------------
// dk_PKE and z secret, ek and H(ek) public (concrete), the ciphertext public and symbolic (any
// value). Includes the section 7.3 hash check, K-PKE.Decrypt, the re-encryption, the
// comparison and the implicit-rejection key J(z || c) with its constant-time selection: whether
// the re-encryption matches depends on the secret dk_PKE and stays secret, so both outcomes
// (accept and implicit rejection) lie on the one analysed path. Expected: SECURE.

probe!(mlkem_whole_decaps_512, {
    let dk = secret_dk(SK_512, PK_512.len());
    let ct: [u8; mlkem_512::CIPHERTEXTBYTES] = PublicRng.bytes();
    let _ = black_box(mlkem_512::decaps(&ct, &dk));
});
probe!(mlkem_whole_decaps_768, {
    let dk = secret_dk(SK_768, PK_768.len());
    let ct: [u8; mlkem_768::CIPHERTEXTBYTES] = PublicRng.bytes();
    let _ = black_box(mlkem_768::decaps(&ct, &dk));
});
probe!(mlkem_whole_decaps_1024, {
    let dk = secret_dk(SK_1024, PK_1024.len());
    let ct: [u8; mlkem_1024::CIPHERTEXTBYTES] = PublicRng.bytes();
    let _ = black_box(mlkem_1024::decaps(&ct, &dk));
});
