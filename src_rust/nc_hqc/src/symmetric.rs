//! The XOF and the hash functions G, H, I, J with their domain separators
//! (`upstream/common/symmetric.c`).

use crate::params::{Params, SALT_BYTES, SEED_BYTES};
use nc_common::keccak::{Sha3_256, Sha3_512, Shake256};

const HQC_G_FCT_DOMAIN: u8 = 0;
const HQC_H_FCT_DOMAIN: u8 = 1;
const HQC_I_FCT_DOMAIN: u8 = 2;
const HQC_J_FCT_DOMAIN: u8 = 3;

/// SHAKE256 XOF over `seed` (the state is wiped when the value is dropped).
pub(crate) fn xof_init(seed: &[u8]) -> Shake256 {
    let mut ctx = Shake256::new();
    ctx.absorb(seed);
    ctx.finalize();
    ctx
}

/// SHAKE256 XOF over `seed || domain_separator`.
pub(crate) fn xof_init_dom_sep(seed: &[u8], domain_separator: u8) -> Shake256 {
    let mut ctx = Shake256::new();
    ctx.absorb(seed);
    ctx.absorb(&[domain_separator]);
    ctx.finalize();
    ctx
}

/// G: SHA3-512(H(ek) || m || salt || 0).
pub(crate) fn hash_g(
    hash_ek_kem: &[u8; SEED_BYTES],
    m: &[u8],
    salt: &[u8; SALT_BYTES],
) -> [u8; 64] {
    let mut c = Sha3_512::new();
    c.update(hash_ek_kem);
    c.update(m);
    c.update(salt);
    c.update(&[HQC_G_FCT_DOMAIN]);
    c.finalize()
}

/// H: SHA3-256(ek || 1).
pub(crate) fn hash_h(ek_kem: &[u8]) -> [u8; 32] {
    let mut c = Sha3_256::new();
    c.update(ek_kem);
    c.update(&[HQC_H_FCT_DOMAIN]);
    c.finalize()
}

/// I: SHA3-512(seed || 2).
pub(crate) fn hash_i(seed: &[u8; SEED_BYTES]) -> [u8; 64] {
    let mut c = Sha3_512::new();
    c.update(seed);
    c.update(&[HQC_I_FCT_DOMAIN]);
    c.finalize()
}

/// J: SHA3-256(H(ek) || sigma || u || v || salt || 3); `u_v` is the serialized `u || v`, i.e.
/// the first VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES bytes of the ciphertext.
pub(crate) fn hash_j(
    p: &Params,
    hash_ek_kem: &[u8; SEED_BYTES],
    sigma: &[u8],
    u_v: &[u8],
    salt: &[u8; SALT_BYTES],
) -> [u8; 32] {
    debug_assert_eq!(u_v.len(), p.vec_n_bytes() + p.vec_n1n2_bytes());
    let mut c = Sha3_256::new();
    c.update(hash_ek_kem);
    c.update(sigma);
    c.update(u_v);
    c.update(salt);
    c.update(&[HQC_J_FCT_DOMAIN]);
    c.finalize()
}
