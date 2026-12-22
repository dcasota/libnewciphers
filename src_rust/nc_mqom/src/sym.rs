//! Symmetric building blocks: XOF (SHAKE128 / SHAKE256), TweakSalt, LinOrtho, the block-cipher
//! based SeedDerive / PRG.
//!
//! The block cipher `Enc` maps lambda bits to lambda bits under a lambda-bit key
//! (`enc_local.h` of the C code):
//! - category 1: AES-128;
//! - category 5: Rijndael-256-256 (256-bit block, 256-bit key);
//! - category 3: Rijndael-256-256 with the 192-bit key and the 192-bit plaintext each padded
//!   with 64 zero bits, and the ciphertext truncated to its first 192 bits.
//!
//! In every cipher call of MQOM the *key* is public (a tweaked salt, a public seed or
//! Fiat-Shamir output) and the *plaintext* may be secret; `nc_common::aes` and the
//! Rijndael-256 of [`crate::rijndael`] are bitsliced, table free and constant time in both.

use crate::field::SecBytes;
use crate::params::{Params, MAX_SEED};
use crate::rijndael;
use nc_common::aes::Aes;
use nc_common::ct::memzero;
use nc_common::keccak::{Shake128, Shake256};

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

/// `out = XOF(tag || parts[0] || parts[1] || ...)` with XOF = SHAKE128 for category 1 and
/// SHAKE256 for categories 3 and 5.
pub fn xof(p: &Params, tag: u8, parts: &[&[u8]], out: &mut [u8]) {
    if p.sec == 128 {
        let mut s = Shake128::new();
        s.absorb(&[tag]);
        for part in parts {
            s.absorb(part);
        }
        s.finalize();
        s.squeeze(out);
    } else {
        let mut s = Shake256::new();
        s.absorb(&[tag]);
        for part in parts {
            s.absorb(part);
        }
        s.finalize();
        s.squeeze(out);
    }
}

/// The lambda-bit block cipher of a parameter set, keyed.
#[allow(clippy::large_enum_variant)] // a Box would put the round keys on the heap
pub enum Cipher {
    /// Category 1: AES-128.
    Aes(Aes),
    /// Categories 3 and 5: Rijndael-256-256 with its expanded key (a public key in every
    /// use, see the module documentation); `block` is the logical block size (24 or 32).
    Rijndael {
        c: rijndael::Cipher,
        rk: Vec<u8>,
        block: usize,
    },
}

impl Cipher {
    /// Key schedule. `key` holds at least `p.seed()` bytes; only those are used.
    pub fn new(p: &Params, key: &[u8]) -> Cipher {
        let sd = p.seed();
        if sd == 16 {
            Cipher::Aes(Aes::new(&key[..16]).expect("16-byte key"))
        } else {
            // category 3: key || 0^64
            let c = rijndael::Cipher::rijndael256();
            let mut k = [0u8; 32];
            k[..sd].copy_from_slice(&key[..sd]);
            let mut rk = vec![0u8; c.rk_bytes()];
            c.key_schedule_many(&mut rk, &k, 1);
            memzero(&mut k);
            Cipher::Rijndael { c, rk, block: sd }
        }
    }

    /// Encrypts every `p.seed()`-byte block of `data` in place and independently.
    pub fn encrypt_blocks(&self, data: &mut [u8]) {
        match self {
            Cipher::Aes(aes) => aes.encrypt_blocks(data),
            Cipher::Rijndael { c, rk, block: 32 } => c.encrypt_many(data, |_| &rk[..]),
            Cipher::Rijndael { c, rk, block } => {
                // category 3: pad each 24-byte block with 64 zero bits, truncate the result.
                // The scratch buffer may hold secret plaintexts: it is wiped on drop.
                const CHUNK: usize = 64;
                let b = *block;
                let mut tmp = SecBytes::new(CHUNK * 32);
                for part in data.chunks_mut(CHUNK * b) {
                    let n = part.len() / b;
                    tmp[..n * 32].fill(0);
                    for i in 0..n {
                        tmp[i * 32..i * 32 + b].copy_from_slice(&part[i * b..(i + 1) * b]);
                    }
                    c.encrypt_many(&mut tmp[..n * 32], |_| &rk[..]);
                    for i in 0..n {
                        part[i * b..(i + 1) * b].copy_from_slice(&tmp[i * 32..i * 32 + b]);
                    }
                }
            }
        }
    }
}

/// TweakSalt: replaces the trailing bytes of the salt by `sel + 4 * v` (little endian).
/// Returns the tweaked salt in the first `p.salt()` bytes.
pub fn tweak_salt(p: &Params, salt: &[u8], sel: u8, v: u32) -> [u8; MAX_SEED] {
    let sl = p.salt();
    let tweak = sel as u32 + 4 * v;
    let mut out = [0u8; MAX_SEED];
    out[..sl].copy_from_slice(&salt[..sl]);
    let nb = p.tweak_bytes();
    for i in 0..nb {
        out[sl - nb + i] = (tweak >> (8 * i)) as u8;
    }
    out
}

/// The cipher keyed with a tweaked salt. public: the salt is part of the signature.
pub fn tweaked_cipher(p: &Params, salt: &[u8], sel: u8, v: u32) -> Cipher {
    Cipher::new(p, &tweak_salt(p, salt, sel, v))
}

/// IndexIdentifier(e, j) = e + 64 * j.
#[inline]
pub fn index_identifier(e: usize, j: usize) -> u32 {
    (e + 64 * j) as u32
}

/// LinOrtho: (lo, hi) -> (hi ^ lo, lo), written to `out[..sd]` (`sd` = seed size).
#[inline]
pub fn lin_ortho(sd: usize, seed: &[u8], out: &mut [u8]) {
    let h = sd / 2;
    for i in 0..h {
        out[i] = seed[h + i] ^ seed[i];
        out[h + i] = seed[i];
    }
}

/// `dst[..sd] = a[..sd] ^ b[..sd]`.
#[inline]
pub fn xor_seed(sd: usize, a: &[u8], b: &[u8], dst: &mut [u8]) {
    for i in 0..sd {
        dst[i] = a[i] ^ b[i];
    }
}

/// Derives the two children of every seed in `parents` (a multiple of the seed size):
/// `left = Enc(parent) ^ LinOrtho(parent)`, `right = left ^ parent`.
/// `children` receives `left_0 || right_0 || left_1 || ...`.
pub fn seed_derive_level(p: &Params, cipher: &Cipher, parents: &[u8], children: &mut [u8]) {
    let sd = p.seed();
    let mut enc = SecBytes::new(parents.len());
    enc.copy_from_slice(parents);
    cipher.encrypt_blocks(&mut enc);
    let mut lo = SecBytes::new(sd);
    for (k, parent) in parents.chunks_exact(sd).enumerate() {
        lin_ortho(sd, parent, &mut lo);
        let (left, right) = children[2 * k * sd..(2 * k + 2) * sd].split_at_mut(sd);
        xor_seed(sd, &enc[k * sd..], &lo, left);
        xor_seed(sd, left, parent, right);
    }
}

/// PRG(seed, nbytes): the cipher keyed with the (public) seed over little-endian block
/// counters (`Bits_lambda(k)`, zero padded).
pub fn prg(p: &Params, seed: &[u8], out: &mut [u8]) {
    let sd = p.seed();
    let cipher = Cipher::new(p, seed);
    let nblocks = out.len().div_ceil(sd);
    let mut buf = vec![0u8; nblocks * sd];
    for (k, block) in buf.chunks_exact_mut(sd).enumerate() {
        block[..4].copy_from_slice(&(k as u32).to_le_bytes());
    }
    cipher.encrypt_blocks(&mut buf);
    out.copy_from_slice(&buf[..out.len()]);
}
