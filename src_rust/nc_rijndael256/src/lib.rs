//! `nc_rijndael256`: Rijndael with a 256-bit block and a 256-bit key (Nb = 8, Nk = 8, Nr = 14,
//! ShiftRows offsets (0, 1, 3, 4)), as proposed by NIST for standardization (SP 800-197
//! pre-draft call for comments, December 2024). Native Rust port of `src/rijndael256` of
//! libnewciphers; no NIST text or NIST test vectors exist yet (see the README).
//!
//! # Constant time
//! Like the C code, the implementation is **table-free**: SubBytes is computed bitsliced (one
//! machine word per bit plane), with the GF(2^8) inversion as `x^254` (13 bitsliced
//! multiplications) followed by the affine map; MixColumns uses a branch-free `xtime`. There are
//! no table lookups and no branches that depend on the key or the data. The Rust port has not
//! been checked with Valgrind or dudect.
//!
//! ```
//! use nc_rijndael256::Rijndael256;
//! let ctx = Rijndael256::new(&[7u8; 32]).unwrap();
//! let mut block = [0u8; 32];
//! ctx.encrypt_block(&mut block);
//! ctx.decrypt_block(&mut block);
//! assert_eq!(block, [0u8; 32]);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use nc_common::ct::{memzero, wipe};
use nc_common::NcError;

/// Block size in bytes.
pub const BLOCKBYTES: usize = 32;
/// Key size in bytes (the only key size in NIST's proposal).
pub const KEYBYTES: usize = 32;
/// Number of rounds.
pub const ROUNDS: usize = 14;

const NB: usize = 8;
const RKBYTES: usize = (ROUNDS + 1) * BLOCKBYTES;
/// Number of blocks processed in parallel by the bitsliced S-box (128 byte lanes per plane).
const PAR: usize = 4;

/// Bit planes: plane `j`, lane `k` = bit `j` of byte `k` (up to 128 bytes).
type Planes = [u128; 8];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & 0u8.wrapping_sub(x >> 7))
}

fn pack(s: &[u8]) -> Planes {
    let mut p = [0u128; 8];
    for (k, &b) in s.iter().enumerate() {
        for (j, pj) in p.iter_mut().enumerate() {
            *pj |= (((b >> j) & 1) as u128) << k;
        }
    }
    p
}

fn unpack(s: &mut [u8], p: &Planes) {
    for (k, b) in s.iter_mut().enumerate() {
        let mut v = 0u8;
        for (j, pj) in p.iter().enumerate() {
            v |= (((pj >> k) & 1) as u8) << j;
        }
        *b = v;
    }
}

/// `a * b` in GF(2^8) mod x^8 + x^4 + x^3 + x + 1, bitsliced.
fn gfmul(a: &Planes, b: &Planes) -> Planes {
    let mut t = [0u128; 15];
    for i in 0..8 {
        for j in 0..8 {
            t[i + j] ^= a[i] & b[j];
        }
    }
    for k in (8..15).rev() {
        // x^8 = x^4 + x^3 + x + 1
        let v = t[k];
        t[k - 4] ^= v;
        t[k - 5] ^= v;
        t[k - 7] ^= v;
        t[k - 8] ^= v;
    }
    let mut r = [0u128; 8];
    r.copy_from_slice(&t[..8]);
    wipe(&mut t);
    r
}

/// `x <- x^254` (the inverse, with 0 -> 0).
fn gfinv(x: &mut Planes) {
    let mut sq = gfmul(x, x); // x^2
    let mut acc = sq;
    for _ in 0..6 {
        // x^4 .. x^128
        sq = gfmul(&sq, &sq);
        acc = gfmul(&acc, &sq);
    }
    *x = acc;
    wipe(&mut sq);
    wipe(&mut acc);
}

/// S-box affine map: b_i ^ b_{i+4} ^ b_{i+5} ^ b_{i+6} ^ b_{i+7} ^ c_i, c = 0x63.
fn affine(p: &mut Planes) {
    let mut q = [0u128; 8];
    for i in 0..8 {
        q[i] = p[i] ^ p[(i + 4) & 7] ^ p[(i + 5) & 7] ^ p[(i + 6) & 7] ^ p[(i + 7) & 7];
    }
    q[0] = !q[0];
    q[1] = !q[1];
    q[5] = !q[5];
    q[6] = !q[6];
    *p = q;
    wipe(&mut q);
}

/// Inverse affine map: b_{i+2} ^ b_{i+5} ^ b_{i+7} ^ d_i, d = 0x05.
fn affine_inv(p: &mut Planes) {
    let mut q = [0u128; 8];
    for i in 0..8 {
        q[i] = p[(i + 2) & 7] ^ p[(i + 5) & 7] ^ p[(i + 7) & 7];
    }
    q[0] = !q[0];
    q[2] = !q[2];
    *p = q;
    wipe(&mut q);
}

/// SubBytes (`inv == false`) or InvSubBytes on up to 128 bytes.
fn subbytes(s: &mut [u8], inv: bool) {
    debug_assert!(s.len() <= 128);
    let mut p = pack(s);
    // public: the direction is not secret
    if inv {
        affine_inv(&mut p);
    }
    gfinv(&mut p);
    if !inv {
        affine(&mut p);
    }
    unpack(s, &p);
    wipe(&mut p);
}

/// ShiftRows offsets for Nb = 8.
const OFF: [usize; 4] = [0, 1, 3, 4];

/// State layout: byte (row r, column c) at `4c + r`.
fn shiftrows(s: &mut [u8], inv: bool) {
    let mut t = [0u8; BLOCKBYTES];
    t.copy_from_slice(s);
    for r in 1..4 {
        for c in 0..NB {
            if !inv {
                s[4 * c + r] = t[4 * ((c + OFF[r]) % NB) + r];
            } else {
                s[4 * ((c + OFF[r]) % NB) + r] = t[4 * c + r];
            }
        }
    }
    memzero(&mut t);
}

fn mixcolumns(s: &mut [u8]) {
    for a in s.chunks_exact_mut(4) {
        let (a0, a1, a2, a3) = (a[0], a[1], a[2], a[3]);
        let t = a0 ^ a1 ^ a2 ^ a3;
        a[0] = a0 ^ t ^ xtime(a0 ^ a1);
        a[1] = a1 ^ t ^ xtime(a1 ^ a2);
        a[2] = a2 ^ t ^ xtime(a2 ^ a3);
        a[3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
}

fn invmixcolumns(s: &mut [u8]) {
    // {0e,0b,0d,09} = {02,03,01,01} * {05,00,04,00}
    for a in s.chunks_exact_mut(4) {
        let u = xtime(xtime(a[0] ^ a[2]));
        let v = xtime(xtime(a[1] ^ a[3]));
        a[0] ^= u;
        a[1] ^= v;
        a[2] ^= u;
        a[3] ^= v;
    }
    mixcolumns(s);
}

/// XORs the same 32-byte round key into every block of `s`.
fn addrk(s: &mut [u8], rk: &[u8]) {
    for blk in s.chunks_exact_mut(BLOCKBYTES) {
        for (x, k) in blk.iter_mut().zip(rk.iter()) {
            *x ^= k;
        }
    }
}

/// An expanded Rijndael-256 key (`nc_rijndael256_ctx`). The round keys are wiped on drop.
#[derive(Clone)]
pub struct Rijndael256 {
    rk: [u8; RKBYTES],
}

impl Rijndael256 {
    /// Expands a key. `key` must be exactly 32 bytes; any other length (including the 16- and
    /// 24-byte keys of general Rijndael, which NIST's proposal does not allow) gives
    /// [`NcError::InvalidLength`].
    pub fn new(key: &[u8]) -> Result<Rijndael256, NcError> {
        // public: the key length is not secret
        if key.len() != KEYBYTES {
            return Err(NcError::InvalidLength);
        }
        const NK: usize = 8;
        let total = NB * (ROUNDS + 1);
        let mut rk = [0u8; RKBYTES];
        rk[..KEYBYTES].copy_from_slice(key);
        let mut rcon = 1u8;
        let mut t = [0u8; 4];
        for i in NK..total {
            t.copy_from_slice(&rk[4 * (i - 1)..4 * i]);
            // public: the branches depend only on the word index
            if i % NK == 0 {
                t.rotate_left(1);
                subbytes(&mut t, false);
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if i % NK == 4 {
                subbytes(&mut t, false);
            }
            for j in 0..4 {
                rk[4 * i + j] = rk[4 * (i - NK) + j] ^ t[j];
            }
        }
        memzero(&mut t);
        Ok(Rijndael256 { rk })
    }

    /// Same as [`Rijndael256::new`] (the name of the C function, `nc_rijndael256_init`).
    pub fn init(key: &[u8]) -> Result<Rijndael256, NcError> {
        Self::new(key)
    }

    fn rk(&self, r: usize) -> &[u8] {
        &self.rk[BLOCKBYTES * r..BLOCKBYTES * (r + 1)]
    }

    /// Encrypts up to `PAR` blocks held in `s` (a multiple of 32 bytes).
    fn encrypt_group(&self, s: &mut [u8]) {
        addrk(s, self.rk(0));
        for r in 1..ROUNDS {
            subbytes(s, false);
            for blk in s.chunks_exact_mut(BLOCKBYTES) {
                shiftrows(blk, false);
            }
            mixcolumns(s);
            addrk(s, self.rk(r));
        }
        subbytes(s, false);
        for blk in s.chunks_exact_mut(BLOCKBYTES) {
            shiftrows(blk, false);
        }
        addrk(s, self.rk(ROUNDS));
    }

    fn decrypt_group(&self, s: &mut [u8]) {
        addrk(s, self.rk(ROUNDS));
        for blk in s.chunks_exact_mut(BLOCKBYTES) {
            shiftrows(blk, true);
        }
        subbytes(s, true);
        for r in (1..ROUNDS).rev() {
            addrk(s, self.rk(r));
            invmixcolumns(s);
            for blk in s.chunks_exact_mut(BLOCKBYTES) {
                shiftrows(blk, true);
            }
            subbytes(s, true);
        }
        addrk(s, self.rk(0));
    }

    /// Encrypts one 32-byte block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 32]) {
        self.encrypt_group(block);
    }

    /// Decrypts one 32-byte block in place.
    pub fn decrypt_block(&self, block: &mut [u8; 32]) {
        self.decrypt_group(block);
    }

    /// Encrypts every 32-byte block of `data` in place and independently (ECB), four blocks at
    /// a time (the bitsliced S-box handles 128 bytes per pass). This is the fast path for
    /// callers that build their own counter blocks.
    ///
    /// # Panics
    /// Panics if `data.len()` is not a multiple of 32.
    pub fn encrypt_blocks(&self, data: &mut [u8]) {
        assert!(
            data.len() % BLOCKBYTES == 0,
            "Rijndael-256: data length must be a multiple of 32 bytes"
        );
        for group in data.chunks_mut(PAR * BLOCKBYTES) {
            self.encrypt_group(group);
        }
    }

    /// Decrypts every 32-byte block of `data` in place and independently (ECB).
    ///
    /// # Panics
    /// Panics if `data.len()` is not a multiple of 32.
    pub fn decrypt_blocks(&self, data: &mut [u8]) {
        assert!(
            data.len() % BLOCKBYTES == 0,
            "Rijndael-256: data length must be a multiple of 32 bytes"
        );
        for group in data.chunks_mut(PAR * BLOCKBYTES) {
            self.decrypt_group(group);
        }
    }

    /// Like [`Rijndael256::encrypt_blocks`], but a length that is not a multiple of 32 gives
    /// [`NcError::InvalidLength`] (and leaves `data` unchanged) instead of a panic. Use this
    /// one when the length comes from outside the program.
    pub fn try_encrypt_blocks(&self, data: &mut [u8]) -> Result<(), NcError> {
        // public: the length is not secret
        if data.len() % BLOCKBYTES != 0 {
            return Err(NcError::InvalidLength);
        }
        self.encrypt_blocks(data);
        Ok(())
    }

    /// Like [`Rijndael256::decrypt_blocks`], but with an error instead of a panic for a
    /// length that is not a multiple of 32.
    pub fn try_decrypt_blocks(&self, data: &mut [u8]) -> Result<(), NcError> {
        // public: the length is not secret
        if data.len() % BLOCKBYTES != 0 {
            return Err(NcError::InvalidLength);
        }
        self.decrypt_blocks(data);
        Ok(())
    }

    /// Wipes the expanded key (`nc_rijndael256_clear`). The context must not be used afterwards
    /// (it then holds the all-zero round keys). Dropping the value wipes it as well.
    pub fn clear(&mut self) {
        memzero(&mut self.rk);
    }
}

impl Drop for Rijndael256 {
    fn drop(&mut self) {
        memzero(&mut self.rk);
    }
}

/// `nc_rijndael256_init`: expands a 32-byte key; any other key length is an error.
pub fn rijndael256_init(key: &[u8]) -> Result<Rijndael256, NcError> {
    Rijndael256::new(key)
}

/// `nc_rijndael256_encrypt_block`: encrypts the block `input` into `out`.
pub fn rijndael256_encrypt_block(ctx: &Rijndael256, out: &mut [u8; 32], input: &[u8; 32]) {
    *out = *input;
    ctx.encrypt_block(out);
}

/// `nc_rijndael256_decrypt_block`: decrypts the block `input` into `out`.
pub fn rijndael256_decrypt_block(ctx: &Rijndael256, out: &mut [u8; 32], input: &[u8; 32]) {
    *out = *input;
    ctx.decrypt_block(out);
}

/// `nc_rijndael256_clear`: wipes the expanded key.
pub fn rijndael256_clear(ctx: &mut Rijndael256) {
    ctx.clear();
}
