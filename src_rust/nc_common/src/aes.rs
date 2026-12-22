//! Constant-time AES-128/192/256 (FIPS 197).
//!
//! The implementation is **bitsliced**: the state is held as eight 128-bit words, one per bit
//! position of a byte, and up to eight blocks are processed at once. The S-box is evaluated as
//! a Boolean circuit (Boyar-Peralta), so there are no table lookups and no branches that depend
//! on the key or the data. The key schedule uses the same circuit.
//!
//! Because eight blocks cost about as much as one, prefer the multi-block functions
//! ([`Aes::encrypt_blocks`], [`Aes::ctr_keystream_be128`], [`Aes::ctr_keystream_be32`]) over
//! calling [`Aes::encrypt_block`] in a loop.

use crate::ct::wipe;
use crate::NcError;

/// The bitsliced state: `q[b]` holds bit `b` of every state byte; inside a word, bit
/// `8 * i + k` belongs to byte `i` (0..16, FIPS 197 input order) of block `k` (0..8).
type State = [u128; 8];

const fn repeat32(x: u32) -> u128 {
    let x = x as u128;
    x | x << 32 | x << 64 | x << 96
}

const fn repeat8(x: u8) -> u128 {
    repeat32(u32::from_le_bytes([x, x, x, x]))
}

#[inline(always)]
fn swap_bits(q: &mut State, i: usize, j: usize, lo: u128, shift: u32) {
    let (a, b) = (q[i], q[j]);
    q[i] = (a & lo) | ((b & lo) << shift);
    q[j] = ((a >> shift) & lo) | (b & !lo);
}

/// Transposes the 8x8 bit matrix formed, for each byte position, by the eight words.
/// It converts eight little-endian blocks into the bitsliced form and back (an involution).
#[inline]
fn ortho(q: &mut State) {
    const M1: u128 = repeat8(0x55);
    const M2: u128 = repeat8(0x33);
    const M4: u128 = repeat8(0x0F);
    swap_bits(q, 0, 1, M1, 1);
    swap_bits(q, 2, 3, M1, 1);
    swap_bits(q, 4, 5, M1, 1);
    swap_bits(q, 6, 7, M1, 1);
    swap_bits(q, 0, 2, M2, 2);
    swap_bits(q, 1, 3, M2, 2);
    swap_bits(q, 4, 6, M2, 2);
    swap_bits(q, 5, 7, M2, 2);
    swap_bits(q, 0, 4, M4, 4);
    swap_bits(q, 1, 5, M4, 4);
    swap_bits(q, 2, 6, M4, 4);
    swap_bits(q, 3, 7, M4, 4);
}

/// The AES S-box as a Boolean circuit (Boyar and Peralta, "A small depth-16 circuit for the
/// AES S-box"), applied to all 128 byte slots at once.
#[inline]
fn sub_bytes(q: &mut State) {
    let (x0, x1, x2, x3, x4, x5, x6, x7) = (q[7], q[6], q[5], q[4], q[3], q[2], q[1], q[0]);

    // top linear transformation
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // non-linear section
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // bottom linear transformation
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;

    *q = [s7, s6, s5, s4, s3, s2, s1, s0];
}

/// The inverse of the affine map of the S-box: `out_i = in_(i+2) ^ in_(i+5) ^ in_(i+7)` after
/// adding the constant 0x63 to the input.
#[inline]
fn inv_affine(q: &mut State) {
    let (q0, q1, q2, q3, q4, q5, q6, q7) = (!q[0], !q[1], q[2], q[3], q[4], !q[5], !q[6], q[7]);
    *q = [
        q2 ^ q5 ^ q7,
        q3 ^ q6 ^ q0,
        q4 ^ q7 ^ q1,
        q5 ^ q0 ^ q2,
        q6 ^ q1 ^ q3,
        q7 ^ q2 ^ q4,
        q0 ^ q3 ^ q5,
        q1 ^ q4 ^ q6,
    ];
}

/// The inverse S-box: with S = A o Inv, S^-1 = Inv o A^-1 = A^-1 o S o A^-1.
#[inline]
fn inv_sub_bytes(q: &mut State) {
    inv_affine(q);
    sub_bytes(q);
    inv_affine(q);
}

const ROW1: u128 = repeat32(0x0000_FF00);
const ROW2: u128 = repeat32(0x00FF_0000);
const ROW3: u128 = repeat32(0xFF00_0000);
const ROW0: u128 = repeat32(0x0000_00FF);

#[inline]
fn shift_rows(q: &mut State) {
    for x in q.iter_mut() {
        *x = (*x & ROW0)
            | (*x & ROW1).rotate_right(32)
            | (*x & ROW2).rotate_right(64)
            | (*x & ROW3).rotate_right(96);
    }
}

#[inline]
fn inv_shift_rows(q: &mut State) {
    for x in q.iter_mut() {
        *x = (*x & ROW0)
            | (*x & ROW1).rotate_left(32)
            | (*x & ROW2).rotate_left(64)
            | (*x & ROW3).rotate_left(96);
    }
}

/// Rotates every column by one row: `out[row] = in[row + 1]`.
#[inline(always)]
fn rot_rows1(x: u128) -> u128 {
    ((x >> 8) & repeat32(0x00FF_FFFF)) | ((x << 24) & repeat32(0xFF00_0000))
}

/// Rotates every column by two rows: `out[row] = in[row + 2]`.
#[inline(always)]
fn rot_rows2(x: u128) -> u128 {
    ((x >> 16) & repeat32(0x0000_FFFF)) | ((x << 16) & repeat32(0xFFFF_0000))
}

/// Multiplies every state byte by `x` in GF(2^8) (reduction polynomial 0x11B).
#[inline(always)]
fn xtime(t: &State) -> State {
    [
        t[7],
        t[0] ^ t[7],
        t[1],
        t[2] ^ t[7],
        t[3] ^ t[7],
        t[4],
        t[5],
        t[6],
    ]
}

/// MixColumns: `out[row] = 2 a[row] ^ 3 a[row+1] ^ a[row+2] ^ a[row+3]
///                       = 2 t[row] ^ a[row+1] ^ t[row+2]` with `t[row] = a[row] ^ a[row+1]`.
#[inline]
fn mix_columns(q: &mut State) {
    let mut r = [0u128; 8];
    let mut t = [0u128; 8];
    for i in 0..8 {
        r[i] = rot_rows1(q[i]);
        t[i] = q[i] ^ r[i];
    }
    let d = xtime(&t);
    for i in 0..8 {
        q[i] = d[i] ^ r[i] ^ rot_rows2(t[i]);
    }
}

/// InvMixColumns = MixColumns o (multiplication by the circulant matrix (5, 0, 4, 0)):
/// `u[row] = a[row] ^ 4 (a[row] ^ a[row+2])`.
#[inline]
fn inv_mix_columns(q: &mut State) {
    let mut t = [0u128; 8];
    for i in 0..8 {
        t[i] = q[i] ^ rot_rows2(q[i]);
    }
    let t4 = xtime(&xtime(&t));
    for i in 0..8 {
        q[i] ^= t4[i];
    }
    mix_columns(q);
}

#[inline(always)]
fn add_round_key(q: &mut State, rk: &State) {
    for i in 0..8 {
        q[i] ^= rk[i];
    }
}

/// S-box on the four bytes of a key-schedule word, through the bitsliced circuit.
fn sub_word(w: [u8; 4]) -> [u8; 4] {
    let mut q: State = [0; 8];
    q[0] = u32::from_le_bytes(w) as u128;
    ortho(&mut q);
    sub_bytes(&mut q);
    ortho(&mut q);
    let out = (q[0] as u32).to_le_bytes();
    wipe(&mut q);
    out
}

/// Spreads one 16-byte round key over all eight block slots of a bitsliced state.
fn broadcast_round_key(rk: &[u8]) -> State {
    let w = u128::from_le_bytes(rk.try_into().expect("16 bytes"));
    let mut q: State = [0; 8];
    for (b, x) in q.iter_mut().enumerate() {
        // each byte of the product is 0x00 or 0xFF: no carries between bytes
        *x = ((w >> b) & repeat8(0x01)).wrapping_mul(0xFF);
    }
    q
}

const MAX_ROUND_KEYS: usize = 15;

/// An expanded AES key (AES-128, AES-192 or AES-256, chosen by the key length).
///
/// ```
/// use nc_common::aes::Aes;
/// let aes = Aes::new(&[0u8; 32]).unwrap(); // AES-256
/// let mut block = [0u8; 16];
/// aes.encrypt_block(&mut block);
/// aes.decrypt_block(&mut block);
/// assert_eq!(block, [0u8; 16]);
/// ```
///
/// The round keys are wiped when the value is dropped.
#[derive(Clone)]
pub struct Aes {
    /// Bitsliced round keys; entries `0..=rounds` are in use.
    round_keys: [State; MAX_ROUND_KEYS],
    rounds: usize,
}

impl Aes {
    /// The AES block size in bytes.
    pub const BLOCK_BYTES: usize = 16;

    /// Expands a 16-, 24- or 32-byte key. Any other length gives [`NcError::InvalidLength`].
    pub fn new(key: &[u8]) -> Result<Aes, NcError> {
        const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];
        let nk = match key.len() {
            // public: the key length selects the AES variant
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return Err(NcError::InvalidLength),
        };
        let rounds = nk + 6;
        let mut w = [0u8; 16 * MAX_ROUND_KEYS];
        w[..key.len()].copy_from_slice(key);
        for i in nk..4 * (rounds + 1) {
            let mut temp = [w[4 * i - 4], w[4 * i - 3], w[4 * i - 2], w[4 * i - 1]];
            // public: the branches depend only on the word index
            if i % nk == 0 {
                temp = sub_word([temp[1], temp[2], temp[3], temp[0]]);
                temp[0] ^= RCON[i / nk - 1];
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            for j in 0..4 {
                w[4 * i + j] = w[4 * (i - nk) + j] ^ temp[j];
            }
            wipe(&mut temp);
        }
        let mut round_keys = [[0u128; 8]; MAX_ROUND_KEYS];
        for (r, rk) in round_keys.iter_mut().enumerate().take(rounds + 1) {
            *rk = broadcast_round_key(&w[16 * r..16 * r + 16]);
        }
        wipe(&mut w);
        Ok(Aes { round_keys, rounds })
    }

    /// The key size in bytes (16, 24 or 32).
    pub fn key_bytes(&self) -> usize {
        4 * (self.rounds - 6)
    }

    /// Number of rounds (10, 12 or 14).
    pub fn rounds(&self) -> usize {
        self.rounds
    }

    /// Encrypts the eight little-endian-loaded blocks in `w`.
    fn encrypt8(&self, w: &mut State) {
        ortho(w);
        add_round_key(w, &self.round_keys[0]);
        for rk in &self.round_keys[1..self.rounds] {
            sub_bytes(w);
            shift_rows(w);
            mix_columns(w);
            add_round_key(w, rk);
        }
        sub_bytes(w);
        shift_rows(w);
        add_round_key(w, &self.round_keys[self.rounds]);
        ortho(w);
    }

    /// Decrypts the eight little-endian-loaded blocks in `w`.
    fn decrypt8(&self, w: &mut State) {
        ortho(w);
        add_round_key(w, &self.round_keys[self.rounds]);
        for r in (1..self.rounds).rev() {
            inv_shift_rows(w);
            inv_sub_bytes(w);
            add_round_key(w, &self.round_keys[r]);
            inv_mix_columns(w);
        }
        inv_shift_rows(w);
        inv_sub_bytes(w);
        add_round_key(w, &self.round_keys[0]);
        ortho(w);
    }

    /// Encrypts one 16-byte block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut w: State = [0; 8];
        w[0] = u128::from_le_bytes(*block);
        self.encrypt8(&mut w);
        *block = w[0].to_le_bytes();
        wipe(&mut w);
    }

    /// Decrypts one 16-byte block in place.
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut w: State = [0; 8];
        w[0] = u128::from_le_bytes(*block);
        self.decrypt8(&mut w);
        *block = w[0].to_le_bytes();
        wipe(&mut w);
    }

    fn process_blocks(&self, data: &mut [u8], encrypt: bool) {
        assert!(
            data.len() % 16 == 0,
            "AES: data length must be a multiple of 16 bytes"
        );
        for group in data.chunks_mut(128) {
            let mut w: State = [0; 8];
            for (x, b) in w.iter_mut().zip(group.chunks_exact(16)) {
                *x = u128::from_le_bytes(b.try_into().expect("16 bytes"));
            }
            if encrypt {
                self.encrypt8(&mut w);
            } else {
                self.decrypt8(&mut w);
            }
            for (x, b) in w.iter().zip(group.chunks_exact_mut(16)) {
                b.copy_from_slice(&x.to_le_bytes());
            }
            wipe(&mut w);
        }
    }

    /// Encrypts every 16-byte block of `data` in place and independently (ECB), eight blocks
    /// at a time. This is the fast path for callers that build their own counter blocks.
    ///
    /// # Panics
    /// Panics if `data.len()` is not a multiple of 16.
    pub fn encrypt_blocks(&self, data: &mut [u8]) {
        self.process_blocks(data, true);
    }

    /// Decrypts every 16-byte block of `data` in place and independently (ECB).
    ///
    /// # Panics
    /// Panics if `data.len()` is not a multiple of 16.
    pub fn decrypt_blocks(&self, data: &mut [u8]) {
        self.process_blocks(data, false);
    }

    fn ctr_keystream(&self, counter: &mut [u8; 16], out: &mut [u8], full_width: bool) {
        let mut ctr = u128::from_be_bytes(*counter);
        for group in out.chunks_mut(128) {
            let mut w: State = [0; 8];
            for x in w.iter_mut().take(group.len().div_ceil(16)) {
                // the bitsliced core loads blocks as little-endian words
                *x = ctr.swap_bytes();
                ctr = if full_width {
                    ctr.wrapping_add(1)
                } else {
                    (ctr & !0xFFFF_FFFF) | ((ctr as u32).wrapping_add(1) as u128)
                };
            }
            self.encrypt8(&mut w);
            for (x, b) in w.iter().zip(group.chunks_mut(16)) {
                b.copy_from_slice(&x.to_le_bytes()[..b.len()]);
            }
            wipe(&mut w);
        }
        *counter = ctr.to_be_bytes();
    }

    /// Writes CTR-mode keystream to `out`: `E(counter) || E(counter + 1) || ...`, where the
    /// whole 16-byte counter block is one **128-bit big-endian** integer (wrapping). This is
    /// the counter of the NIST CTR_DRBG and of "AES-CTR with a 128-bit counter".
    ///
    /// On return `counter` is the first unused counter block, so the call can be repeated to
    /// continue the stream **provided every call but the last asks for a multiple of 16 bytes**
    /// (a partial final block is consumed entirely).
    pub fn ctr_keystream_be128(&self, counter: &mut [u8; 16], out: &mut [u8]) {
        self.ctr_keystream(counter, out, true);
    }

    /// Like [`ctr_keystream_be128`](Self::ctr_keystream_be128), but only the **last four
    /// bytes** of the counter block are incremented (32-bit big-endian, wrapping); the first
    /// twelve bytes (the nonce) stay fixed. This is the counter of GCM and of the usual
    /// "96-bit nonce, 32-bit counter" AES-CTR.
    pub fn ctr_keystream_be32(&self, counter: &mut [u8; 16], out: &mut [u8]) {
        self.ctr_keystream(counter, out, false);
    }
}

impl Drop for Aes {
    fn drop(&mut self) {
        for rk in self.round_keys.iter_mut() {
            wipe(rk);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The S-box computed from its definition (inverse in GF(2^8), then the affine map).
    fn reference_sbox(x: u8) -> u8 {
        fn mul(mut a: u8, mut b: u8) -> u8 {
            let mut r = 0;
            while b != 0 {
                if b & 1 != 0 {
                    r ^= a;
                }
                a = (a << 1) ^ (if a & 0x80 != 0 { 0x1B } else { 0 });
                b >>= 1;
            }
            r
        }
        // x^254 is the inverse (and maps 0 to 0)
        let mut inv = 1u8;
        for _ in 0..254 {
            inv = mul(inv, x);
        }
        inv ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63
    }

    #[test]
    fn sbox_circuit_matches_definition() {
        for start in (0..256).step_by(128) {
            // 8 blocks of 16 bytes = 128 different inputs per pass
            let mut w: State = [0; 8];
            let mut bytes = [0u8; 128];
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = (start + i) as u8;
            }
            for (x, c) in w.iter_mut().zip(bytes.chunks_exact(16)) {
                *x = u128::from_le_bytes(c.try_into().unwrap());
            }
            let original = w;
            ortho(&mut w);
            sub_bytes(&mut w);
            let mut fwd = w;
            ortho(&mut fwd);
            for (k, x) in fwd.iter().enumerate() {
                for (i, b) in x.to_le_bytes().iter().enumerate() {
                    assert_eq!(*b, reference_sbox(bytes[16 * k + i]));
                }
            }
            inv_sub_bytes(&mut w);
            ortho(&mut w);
            assert_eq!(w, original);
        }
    }

    #[test]
    fn linear_layers_invert() {
        let mut w: State = [0; 8];
        for (k, x) in w.iter_mut().enumerate() {
            *x = 0x0123_4567_89AB_CDEF_0F1E_2D3C_4B5A_6978u128.wrapping_mul(2 * k as u128 + 3);
        }
        let original = w;
        shift_rows(&mut w);
        assert_ne!(w, original);
        inv_shift_rows(&mut w);
        assert_eq!(w, original);
        mix_columns(&mut w);
        assert_ne!(w, original);
        inv_mix_columns(&mut w);
        assert_eq!(w, original);
        ortho(&mut w);
        ortho(&mut w);
        assert_eq!(w, original);
    }
}
