//! Byte-oriented AES / Rijndael with 128-, 192- and 256-bit blocks (`aes.c`): key expansion,
//! encryption, the one-way functions and the witness extension.
//!
//! The S-box is computed arithmetically (inversion in GF(2^8) as x^254 followed by the affine
//! map), exactly like the reference implementation: no tables, no secret-dependent branches.

use crate::fields::{bf8_inv, bf8_mul};
use crate::params::Params;
use nc_common::ct::memzero;

const MAX_ROUNDS: usize = 14;
const MAX_BLOCK_BYTES: usize = 32;

const ROUND_CONSTANTS: [u8; 30] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f,
    0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91,
];

fn compute_sbox(x: u8) -> u8 {
    let t = bf8_inv(x);
    t ^ t.rotate_left(1) ^ t.rotate_left(2) ^ t.rotate_left(3) ^ t.rotate_left(4) ^ 0x63
}

/// Expanded key: round `r` occupies `bytes[r * 4 * block_words ..][.. 4 * block_words]`
/// (column-major, like the block). Wiped on drop.
pub(crate) struct RoundKeys {
    pub bytes: [u8; (MAX_ROUNDS + 1) * MAX_BLOCK_BYTES],
    pub block_words: usize,
    pub rounds: usize,
}

impl Drop for RoundKeys {
    fn drop(&mut self) {
        memzero(&mut self.bytes);
    }
}

impl RoundKeys {
    #[inline]
    pub fn round(&self, r: usize) -> &[u8] {
        let n = 4 * self.block_words;
        &self.bytes[r * n..(r + 1) * n]
    }
    /// Word `k` of the expanded key.
    #[inline]
    pub fn word(&self, k: usize) -> &[u8] {
        &self.bytes[4 * k..4 * k + 4]
    }
}

/// Rijndael key expansion for `key_words` key words, `block_words` block words.
pub(crate) fn expand_key(
    key: &[u8],
    key_words: usize,
    block_words: usize,
    num_rounds: usize,
) -> RoundKeys {
    let mut rk = RoundKeys {
        bytes: [0; (MAX_ROUNDS + 1) * MAX_BLOCK_BYTES],
        block_words,
        rounds: num_rounds,
    };
    rk.bytes[..4 * key_words].copy_from_slice(&key[..4 * key_words]);
    for k in key_words..block_words * (num_rounds + 1) {
        let mut tmp = [
            rk.bytes[4 * k - 4],
            rk.bytes[4 * k - 3],
            rk.bytes[4 * k - 2],
            rk.bytes[4 * k - 1],
        ];
        // public: the branches depend only on the word index
        if k % key_words == 0 {
            tmp = [
                compute_sbox(tmp[1]),
                compute_sbox(tmp[2]),
                compute_sbox(tmp[3]),
                compute_sbox(tmp[0]),
            ];
            tmp[0] ^= ROUND_CONSTANTS[k / key_words - 1];
        }
        if key_words > 6 && k % key_words == 4 {
            for t in tmp.iter_mut() {
                *t = compute_sbox(*t);
            }
        }
        let m = k - key_words;
        for j in 0..4 {
            rk.bytes[4 * k + j] = rk.bytes[4 * m + j] ^ tmp[j];
        }
        memzero(&mut tmp);
    }
    rk
}

fn add_round_key(round: usize, state: &mut [u8], rk: &RoundKeys) {
    for (s, k) in state.iter_mut().zip(rk.round(round).iter()) {
        *s ^= *k;
    }
}

fn sub_bytes(state: &mut [u8]) {
    for s in state.iter_mut() {
        *s = compute_sbox(*s);
    }
}

fn shift_row(state: &mut [u8], block_words: usize) {
    let mut new_state = [0u8; MAX_BLOCK_BYTES];
    let shifts: [usize; 4] = if block_words == 8 {
        [0, 1, 3, 4]
    } else {
        [0, 1, 2, 3]
    };
    for i in 0..block_words {
        for r in 0..4 {
            new_state[4 * i + r] = state[4 * ((i + shifts[r]) % block_words) + r];
        }
    }
    state.copy_from_slice(&new_state[..4 * block_words]);
    memzero(&mut new_state);
}

fn mix_column(state: &mut [u8]) {
    for col in state.chunks_exact_mut(4) {
        let s = [col[0], col[1], col[2], col[3]];
        col[0] = bf8_mul(s[0], 0x02) ^ bf8_mul(s[1], 0x03) ^ s[2] ^ s[3];
        col[1] = s[0] ^ bf8_mul(s[1], 0x02) ^ bf8_mul(s[2], 0x03) ^ s[3];
        col[2] = s[0] ^ s[1] ^ bf8_mul(s[2], 0x02) ^ bf8_mul(s[3], 0x03);
        col[3] = bf8_mul(s[0], 0x03) ^ s[1] ^ s[2] ^ bf8_mul(s[3], 0x02);
    }
}

/// Encrypts one block of `4 * block_words` bytes in place.
pub(crate) fn encrypt_block(rk: &RoundKeys, state: &mut [u8]) {
    let bw = rk.block_words;
    add_round_key(0, state, rk);
    for round in 1..rk.rounds {
        sub_bytes(state);
        shift_row(state, bw);
        mix_column(state);
        add_round_key(round, state, rk);
    }
    sub_bytes(state);
    shift_row(state, bw);
    add_round_key(rk.rounds, state, rk);
}

/// The one-way function of the parameter set: `output = OWF_key(input)`.
pub(crate) fn owf(p: &Params, key: &[u8], input: &[u8], output: &mut [u8]) {
    let nk = p.lambda / 32;
    if p.is_em() {
        // Even-Mansour: the public input is the cipher key, the secret key is the block
        let rk = expand_key(input, nk, nk, p.r);
        output.copy_from_slice(key);
        encrypt_block(&rk, output);
        for (o, k) in output.iter_mut().zip(key.iter()) {
            *o ^= *k;
        }
    } else {
        let rk = expand_key(key, nk, 4, p.r);
        output[..16].copy_from_slice(&input[..16]);
        encrypt_block(&rk, &mut output[..16]);
        if p.owf_output_size == 32 {
            output[16..32].copy_from_slice(&input[..16]);
            output[16] ^= 0x1;
            encrypt_block(&rk, &mut output[16..32]);
        }
    }
}

/// AES.ExtendWitness: the `ell / 8` witness bytes for the secret `key` and public `input`.
pub(crate) fn extend_witness(p: &Params, key: &[u8], input: &[u8]) -> Vec<u8> {
    let lambda = p.lambda;
    let num_rounds = p.r;
    let block_words = p.nst;
    let blocksize = 32 * p.nst;
    let beta = lambda.div_ceil(blocksize);
    let is_em = p.is_em();
    let nk = lambda / 32;
    let mut w = Vec::with_capacity(p.ell / 8);

    // switch input and key for EM
    let (key, input) = if is_em { (input, key) } else { (key, input) };
    let rk = expand_key(key, nk, block_words, num_rounds);

    if !is_em {
        // key schedule constraints only for AES, not for EM
        for i in 0..nk {
            w.extend_from_slice(rk.word(i));
        }
        let mut ik = nk;
        for _ in 0..p.ske / 4 {
            w.extend_from_slice(rk.word(ik));
            ik += if lambda == 192 { 6 } else { 4 };
        }
    } else {
        // the OWF key
        w.extend_from_slice(&input[..lambda / 8]);
    }
    debug_assert_eq!(w.len(), p.lke / 8);

    let mut state = [0u8; MAX_BLOCK_BYTES];
    for b in 0..beta {
        let st = &mut state[..4 * block_words];
        st.copy_from_slice(&input[..4 * block_words]);
        if b == 1 {
            st[0] ^= 0x1;
        }
        add_round_key(0, st, &rk);
        for round in 1..num_rounds {
            sub_bytes(st);
            shift_row(st, block_words);
            if round % 2 == 0 {
                w.extend_from_slice(st);
            }
            mix_column(st);
            add_round_key(round, st, &rk);
        }
        // the last round is not committed to
    }
    memzero(&mut state);
    debug_assert_eq!(w.len(), p.ell / 8);
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_matches_common() {
        for len in [16usize, 24, 32] {
            let key: Vec<u8> = (0..len as u8)
                .map(|i| i.wrapping_mul(7).wrapping_add(3))
                .collect();
            let mut block = [0u8; 16];
            for (i, b) in block.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(17);
            }
            let mut expect = block;
            nc_common::aes::Aes::new(&key)
                .unwrap()
                .encrypt_block(&mut expect);
            let rk = expand_key(&key, len / 4, 4, len / 4 + 6);
            encrypt_block(&rk, &mut block);
            assert_eq!(block, expect);
        }
    }
}
