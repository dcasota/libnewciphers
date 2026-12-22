//! The concatenated code (`upstream/common/code.c`), HQC-PKE (`upstream/ref/hqc.c`,
//! `parsing.c`) and HQC-KEM (`upstream/common/hqc-kem.c`).

use crate::gf2x::vect_mul;
use crate::params::{Params, SALT_BYTES, SEED_BYTES, SHARED_SECRET_BYTES};
use crate::reed_muller::{reed_muller_decode, reed_muller_encode};
use crate::reed_solomon::{reed_solomon_decode, reed_solomon_encode};
use crate::symmetric::{hash_g, hash_h, hash_i, hash_j, xof_init, xof_init_dom_sep};
use crate::vector::*;
use nc_common::ct::{memzero, wipe};
use nc_common::{randombytes, NcError};

/// Encodes the k-byte message `m` into the codeword `em` (VEC_N1N2_SIZE_64 words):
/// Reed-Solomon, then duplicated Reed-Muller.
pub(crate) fn code_encode(p: &Params, em: &mut [u64], m: &[u8]) {
    let mut tmp = vec![0u8; p.n1];
    reed_solomon_encode(p, &mut tmp, m);
    reed_muller_encode(p, em, &tmp);
    memzero(&mut tmp);
}

/// Decodes the (noisy) codeword `em` into the k-byte message `m`.
pub(crate) fn code_decode(p: &Params, m: &mut [u8], em: &[u64]) {
    let mut tmp = vec![0u8; p.n1];
    reed_muller_decode(p, &mut tmp, em);
    reed_solomon_decode(p, m, &tmp);
    memzero(&mut tmp);
}

/// HQC-PKE key generation from a seed. Returns `(ek_pke, dk_pke)`; `dk_pke` is the 32-byte
/// seed from which the secret vector `y` is regenerated.
fn pke_keygen(p: &Params, seed: &[u8; SEED_BYTES]) -> (Vec<u8>, [u8; SEED_BYTES]) {
    let n64 = p.vec_n_64();
    // Derive keypair seeds
    let mut keypair_seed = hash_i(seed);
    let (seed_dk, seed_ek) = keypair_seed.split_at(SEED_BYTES);

    let mut x = vec![0u64; n64];
    let mut y = vec![0u64; n64];
    let mut h = vec![0u64; n64];
    let mut s = vec![0u64; n64];

    // Compute decryption key
    let mut dk_xof = xof_init(seed_dk);
    // y and x come from one XOF stream: one call with a fixed number of XOF reads
    vect_sample_fixed_weight1_pair(p, &mut dk_xof, &mut y, &mut x, p.omega);

    // Compute encryption key: s = x + y.h
    let mut ek_xof = xof_init(seed_ek);
    vect_set_random(p, &mut ek_xof, &mut h);
    vect_mul(p, &mut s, &y, &h);
    vect_add_assign(&mut s, &x, n64);

    // Parse encryption key to string
    let mut ek_pke = vec![0u8; p.public_key_bytes()];
    ek_pke[..SEED_BYTES].copy_from_slice(seed_ek);
    store_words(&mut ek_pke[SEED_BYTES..], &s);

    // Parse decryption key to string
    let mut dk_pke = [0u8; SEED_BYTES];
    dk_pke.copy_from_slice(seed_dk);

    memzero(&mut keypair_seed);
    wipe(&mut x);
    wipe(&mut y);
    (ek_pke, dk_pke)
}

/// HQC-PKE encryption of the k-byte message `m` with the randomness `theta`.
/// Returns `(u, v)` with VEC_N_SIZE_64 and VEC_N1N2_SIZE_64 words.
fn pke_encrypt(p: &Params, ek_pke: &[u8], m: &[u8], theta: &[u8]) -> (Vec<u64>, Vec<u64>) {
    let n64 = p.vec_n_64();
    let n1n2_64 = p.vec_n1n2_64();
    let mut h = vec![0u64; n64];
    let mut s = vec![0u64; n64];
    let mut r1 = vec![0u64; n64];
    let mut r2 = vec![0u64; n64];
    let mut e = vec![0u64; n64];
    let mut tmp = vec![0u64; n64];
    let mut u = vec![0u64; n64];
    let mut v = vec![0u64; n1n2_64];

    // Initialize the XOF using theta
    let mut theta_xof = xof_init(&theta[..SEED_BYTES]);

    // Retrieve h and s from the public key
    let mut ek_xof = xof_init(&ek_pke[..SEED_BYTES]);
    vect_set_random(p, &mut ek_xof, &mut h);
    load_words(&mut s, &ek_pke[SEED_BYTES..SEED_BYTES + p.vec_n_bytes()]);

    // Generate r2, e and r1
    vect_sample_fixed_weight2(p, &mut theta_xof, &mut r2, p.omega_r);
    vect_sample_fixed_weight2(p, &mut theta_xof, &mut e, p.omega_e);
    vect_sample_fixed_weight2(p, &mut theta_xof, &mut r1, p.omega_r);

    // Compute u = r1 + r2.h
    vect_mul(p, &mut u, &r2, &h);
    vect_add_assign(&mut u, &r1, n64);

    // Compute v = C.encode(m)
    code_encode(p, &mut v, m);

    // Compute v = C.encode(m) + Truncate(s.r2 + e)
    vect_mul(p, &mut tmp, &r2, &s);
    vect_add_assign(&mut tmp, &e, n64);
    vect_truncate(p, &mut tmp);
    vect_add_assign(&mut v, &tmp, n1n2_64);

    wipe(&mut r1);
    wipe(&mut r2);
    wipe(&mut e);
    wipe(&mut tmp);
    (u, v)
}

/// HQC-PKE decryption: recovers the k-byte message from `(u, v)`.
fn pke_decrypt(p: &Params, m: &mut [u8], dk_pke: &[u8; SEED_BYTES], u: &[u64], v: &[u64]) {
    let n64 = p.vec_n_64();
    let n1n2_64 = p.vec_n1n2_64();
    let mut y = vec![0u64; n64];
    let mut tmp1 = vec![0u64; n64];
    let mut tmp2 = vec![0u64; n64];

    // Parse the decryption key: regenerate y from the seed
    let mut dk_xof = xof_init(dk_pke);
    vect_sample_fixed_weight1(p, &mut dk_xof, &mut y, p.omega);

    // Compute u.y, then Truncate(u.y)
    vect_mul(p, &mut tmp1, &y, u);
    vect_truncate(p, &mut tmp1);
    // Compute v - Truncate(u.y)
    tmp2[..n1n2_64].copy_from_slice(&v[..n1n2_64]);
    vect_add_assign(&mut tmp2, &tmp1, n1n2_64);

    // Compute the plaintext m
    code_decode(p, m, &tmp2);

    wipe(&mut y);
    wipe(&mut tmp1);
    wipe(&mut tmp2);
}

/// Serializes `(u, v, salt)` into the KEM ciphertext.
fn c_kem_to_string(p: &Params, u: &[u64], v: &[u64], salt: &[u8; SALT_BYTES]) -> Vec<u8> {
    let (nb, n1n2b) = (p.vec_n_bytes(), p.vec_n1n2_bytes());
    let mut ct = vec![0u8; p.ciphertext_bytes()];
    store_words(&mut ct[..nb], u);
    store_words(&mut ct[nb..nb + n1n2b], v);
    ct[nb + n1n2b..].copy_from_slice(salt);
    ct
}

/// `hqc_kem_keygen_internal`: derives the KEM key pair from the master seed.
///  - seed_pke          <- XOF(seed_kem || k)
///  - (ek_pke, dk_pke)  <- HQC-PKE.KeyGen(seed_pke)
///  - ek_kem <- ek_pke, dk_kem <- seed_kem
fn keygen_internal(p: &Params, seed_kem: &[u8; SEED_BYTES]) -> (Vec<u8>, Vec<u8>) {
    let mut seed_pke = [0u8; SEED_BYTES];
    let mut ctx_kem = xof_init_dom_sep(seed_kem, p.k as u8);
    ctx_kem.squeeze(&mut seed_pke);

    let (ek_pke, mut dk_pke) = pke_keygen(p, &seed_pke);
    let dk_kem = seed_kem.to_vec();

    memzero(&mut seed_pke);
    memzero(&mut dk_pke);
    (ek_pke, dk_kem)
}

/// `hqc_kem_keygen`: samples the master seed with `randombytes` (one call, 32 bytes).
pub(crate) fn keypair(p: &Params) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let mut seed_kem = [0u8; SEED_BYTES];
    if let Err(e) = randombytes(&mut seed_kem) {
        memzero(&mut seed_kem);
        return Err(e);
    }
    let keys = keygen_internal(p, &seed_kem);
    memzero(&mut seed_kem);
    Ok(keys)
}

/// `hqc_kem_encaps_internal`:
///  - (K, theta) <- G(H(ek_kem) || m || salt)
///  - c <- HQC-PKE.Encrypt(ek_kem, m, theta)
///  - c_kem <- (c, salt)
fn encaps_internal(
    p: &Params,
    ek_kem: &[u8],
    m: &[u8],
    salt: &[u8; SALT_BYTES],
) -> (Vec<u8>, Vec<u8>) {
    let hash_ek_kem = hash_h(ek_kem);
    let mut k_theta = hash_g(&hash_ek_kem, m, salt);
    let (mut u, mut v) = pke_encrypt(p, ek_kem, m, &k_theta[SHARED_SECRET_BYTES..]);

    let c_kem = c_kem_to_string(p, &u, &v, salt);
    let k = k_theta[..SHARED_SECRET_BYTES].to_vec();

    memzero(&mut k_theta);
    wipe(&mut u);
    wipe(&mut v);
    (c_kem, k)
}

/// `hqc_kem_encaps`: samples `m` (k bytes) and `salt` (16 bytes) with two `randombytes` calls.
/// Returns `(ciphertext, shared secret)`.
pub(crate) fn encaps(p: &Params, ek_kem: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    // public: lengths
    if ek_kem.len() != p.public_key_bytes() {
        return Err(NcError::InvalidLength);
    }
    let mut m = vec![0u8; p.k];
    let mut salt = [0u8; SALT_BYTES];
    let rng = randombytes(&mut m).and_then(|_| randombytes(&mut salt));
    if let Err(e) = rng {
        memzero(&mut m);
        memzero(&mut salt);
        return Err(e);
    }
    let out = encaps_internal(p, ek_kem, &m, &salt);
    memzero(&mut m);
    Ok(out)
}

/// `hqc_kem_decaps_internal`. `dk_kem` is the KEM master seed:
///  - (seed_pke, sigma) <- XOF(dk_kem || k)
///  - (ek_pke, dk_pke)  <- HQC-PKE.KeyGen(seed_pke)
///  - m' <- HQC-PKE.Decrypt(dk_pke, c)
///  - (K', theta') <- G(H(ek_pke) || m' || salt)
///  - K_bar <- J(H(ek_pke), sigma, c)
///  - c' <- HQC-PKE.Encrypt(ek_pke, m', theta')
///  - select K' or K_bar depending on the ciphertext match (constant time, implicit rejection)
pub(crate) fn decaps(p: &Params, c_kem: &[u8], dk_kem: &[u8]) -> Result<Vec<u8>, NcError> {
    // public: lengths
    if c_kem.len() != p.ciphertext_bytes() || dk_kem.len() != SEED_BYTES {
        return Err(NcError::InvalidLength);
    }
    let (nb, n1n2b) = (p.vec_n_bytes(), p.vec_n1n2_bytes());
    let (n64, n1n2_64) = (p.vec_n_64(), p.vec_n1n2_64());

    // Re-derive seed_pke and sigma from dk_kem, then regenerate the PKE key pair
    let mut seed_pke = [0u8; SEED_BYTES];
    let mut sigma = vec![0u8; p.k];
    let mut ctx_kem = xof_init_dom_sep(dk_kem, p.k as u8);
    ctx_kem.squeeze(&mut seed_pke);
    ctx_kem.squeeze(&mut sigma);
    let (ek_pke, mut dk_pke) = pke_keygen(p, &seed_pke);

    // Parse the ciphertext
    let mut c_u = vec![0u64; n64];
    let mut c_v = vec![0u64; n1n2_64];
    load_words(&mut c_u, &c_kem[..nb]);
    load_words(&mut c_v, &c_kem[nb..nb + n1n2b]);
    let salt: [u8; SALT_BYTES] = c_kem[nb + n1n2b..].try_into().expect("salt");

    // Compute the message m'
    let mut m_prime = vec![0u8; p.k];
    pke_decrypt(p, &mut m_prime, &dk_pke, &c_u, &c_v);

    // Compute the shared key K' and the ciphertext c'
    let hash_ek_pke = hash_h(&ek_pke);
    let mut k_theta_prime = hash_g(&hash_ek_pke, &m_prime, &salt);
    let (mut u_prime, mut v_prime) =
        pke_encrypt(p, &ek_pke, &m_prime, &k_theta_prime[SHARED_SECRET_BYTES..]);

    // Compute the rejection key K_bar
    let mut k_bar = hash_j(p, &hash_ek_pke, &sigma, &c_kem[..nb + n1n2b], &salt);

    // Compare c and c' over the serialized bytes (VEC_N_SIZE_BYTES of u, VEC_N1N2_SIZE_BYTES
    // of v), without early exit. The salt of c' is a copy of the received salt.
    let mut c_prime = c_kem_to_string(p, &u_prime, &v_prime, &salt);
    let mut result = vect_compare(&c_kem[..nb], &c_prime[..nb]);
    result |= vect_compare(&c_kem[nb..nb + n1n2b], &c_prime[nb..nb + n1n2b]);
    result |= vect_compare(&salt, &c_prime[nb + n1n2b..]);
    // 0xFF if the ciphertexts match, 0x00 otherwise; the choice stays secret (no branch)
    let result = nc_common::ct::value_barrier_u8(result.wrapping_sub(1));
    let mut k_prime = vec![0u8; SHARED_SECRET_BYTES];
    for i in 0..SHARED_SECRET_BYTES {
        k_prime[i] = (k_theta_prime[i] & result) ^ (k_bar[i] & !result);
    }

    memzero(&mut seed_pke);
    memzero(&mut dk_pke);
    memzero(&mut sigma);
    memzero(&mut m_prime);
    memzero(&mut k_theta_prime);
    memzero(&mut k_bar);
    memzero(&mut c_prime);
    wipe(&mut u_prime);
    wipe(&mut v_prime);
    Ok(k_prime)
}
