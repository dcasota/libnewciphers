//! Symmetric building blocks: XOF (SHAKE128), TweakSalt, LinOrtho, the AES-128 based
//! SeedDerive / PRG. All category-1 parameter sets use AES-128 (seed = block = 16 bytes).
//!
//! In every AES call of MQOM the *key* is public (a tweaked salt, a public seed or
//! Fiat-Shamir output) and the *plaintext* may be secret; `nc_common::aes` is bitsliced and
//! constant time in both.

use crate::params::{Params, SALT, SEED};
use nc_common::aes::Aes;
use nc_common::keccak::Shake128;

pub const DS_SEEDEQ: u8 = 0;
pub const DS_COM2: u8 = 1;
pub const DS_PRESIGID: u8 = 2;
pub const DS_MSGDIGEST: u8 = 3;
pub const DS_SIGID: u8 = 4;
pub const DS_GRINDING: u8 = 5;
pub const DS_CHALLENGE: u8 = 6;
pub const DS_COM1: u8 = 7;
pub const DS_GAMMA: u8 = 8;

pub const SEL_BLC_LEFT: u8 = 0;
pub const SEL_BLC_RIGHT: u8 = 1;
pub const SEL_GGM: u8 = 2;
pub const SEL_SEED_EXPAND: u8 = 3;

/// `out = SHAKE128(tag || parts[0] || parts[1] || ...)`.
pub fn xof(tag: u8, parts: &[&[u8]], out: &mut [u8]) {
    let mut s = Shake128::new();
    s.absorb(&[tag]);
    for part in parts {
        s.absorb(part);
    }
    s.finalize();
    s.squeeze(out);
}

/// TweakSalt: replaces the trailing bytes of the salt by `sel + 4 * v` (little endian).
pub fn tweak_salt(p: &Params, salt: &[u8], sel: u8, v: u32) -> [u8; SALT] {
    let tweak = sel as u32 + 4 * v;
    let mut out = [0u8; SALT];
    out.copy_from_slice(&salt[..SALT]);
    let nb = p.tweak_bytes();
    for i in 0..nb {
        out[SALT - nb + i] = (tweak >> (8 * i)) as u8;
    }
    out
}

/// AES-128 keyed with a tweaked salt. public: the salt is part of the signature.
pub fn tweaked_aes(p: &Params, salt: &[u8], sel: u8, v: u32) -> Aes {
    Aes::new(&tweak_salt(p, salt, sel, v)).expect("16-byte key")
}

/// IndexIdentifier(e, j) = e + 64 * j.
#[inline]
pub fn index_identifier(e: usize, j: usize) -> u32 {
    (e + 64 * j) as u32
}

/// LinOrtho: (lo, hi) -> (hi ^ lo, lo).
#[inline]
pub fn lin_ortho(seed: &[u8]) -> [u8; SEED] {
    let mut out = [0u8; SEED];
    let h = SEED / 2;
    for i in 0..h {
        out[i] = seed[h + i] ^ seed[i];
        out[h + i] = seed[i];
    }
    out
}

/// `dst[..16] = a[..16] ^ b[..16]`.
#[inline]
pub fn xor16(a: &[u8], b: &[u8], dst: &mut [u8]) {
    for i in 0..SEED {
        dst[i] = a[i] ^ b[i];
    }
}

/// Derives the two children of every seed in `parents` (a multiple of 16 bytes):
/// `left = Enc(parent) ^ LinOrtho(parent)`, `right = left ^ parent`.
/// `children` receives `left_0 || right_0 || left_1 || ...`.
pub fn seed_derive_level(aes: &Aes, parents: &[u8], children: &mut [u8]) {
    let mut enc = crate::field::SecBytes::new(parents.len());
    enc.copy_from_slice(parents);
    aes.encrypt_blocks(&mut enc);
    for (k, parent) in parents.chunks_exact(SEED).enumerate() {
        let lo = lin_ortho(parent);
        let (left, right) = children[2 * k * SEED..(2 * k + 2) * SEED].split_at_mut(SEED);
        xor16(&enc[k * SEED..], &lo, left);
        xor16(left, parent, right);
    }
}

/// PRG(seed, nbytes): AES-128 keyed with the (public) seed over little-endian block counters.
pub fn prg(seed: &[u8], out: &mut [u8]) {
    let aes = Aes::new(&seed[..SEED]).expect("16-byte key");
    let nblocks = out.len().div_ceil(SEED);
    let mut buf = vec![0u8; nblocks * SEED];
    for (k, block) in buf.chunks_exact_mut(SEED).enumerate() {
        block[..4].copy_from_slice(&(k as u32).to_le_bytes());
    }
    aes.encrypt_blocks(&mut buf);
    out.copy_from_slice(&buf[..out.len()]);
}
