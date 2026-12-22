//! `nc_ascon`: Ascon (NIST SP 800-232, August 2025): Ascon-AEAD128, Ascon-Hash256,
//! Ascon-XOF128 and Ascon-CXOF128. Native Rust port of `src/ascon` of libnewciphers, which
//! wraps the ascon-c reference ("ref") implementations.
//!
//! # Constant time
//! Ascon uses only XOR, AND, NOT and rotations on 64-bit words: no table lookups and no
//! secret-dependent branches. The tag comparison in [`ascon_aead128_decrypt`] accumulates the
//! XOR of all tag bytes without an early exit and declassifies only the one-bit verdict. The
//! Rust port has not been checked with Valgrind or dudect.
//!
//! ```
//! use nc_ascon::*;
//! let key = [1u8; ASCON_AEAD128_KEYBYTES];
//! let nonce = [2u8; ASCON_AEAD128_NONCEBYTES];
//! let c = ascon_aead128_encrypt(b"message", b"header", &nonce, &key).unwrap();
//! assert_eq!(c.len(), 7 + ASCON_AEAD128_TAGBYTES);
//! assert_eq!(ascon_aead128_decrypt(&c, b"header", &nonce, &key).unwrap(), b"message");
//! let digest = ascon_hash256(b"abc").unwrap();
//! assert_eq!(digest.len(), ASCON_HASH256_BYTES);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use nc_common::ct::{memzero, value_barrier_u32, wipe};
use nc_common::NcError;

/// Ascon-AEAD128 key size in bytes.
pub const ASCON_AEAD128_KEYBYTES: usize = 16;
/// Ascon-AEAD128 nonce size in bytes.
pub const ASCON_AEAD128_NONCEBYTES: usize = 16;
/// Ascon-AEAD128 tag size in bytes.
pub const ASCON_AEAD128_TAGBYTES: usize = 16;
/// Key size of Ascon-AEAD128 with nonce masking (SP 800-232 Sec. 4.2.2): `K1 || K2`.
pub const ASCON_AEAD128_NM_KEYBYTES: usize = 32;
/// Shortest truncated tag (SP 800-232 Sec. 4.3, R4: at least 32 bits).
pub const ASCON_AEAD128_MIN_TAGBYTES: usize = 4;
/// Ascon-Hash256 output size in bytes.
pub const ASCON_HASH256_BYTES: usize = 32;
/// Ascon-CXOF128: the customization string is limited to 2048 bits (256 bytes) by SP 800-232.
pub const ASCON_CXOF128_MAX_CUSTOMBYTES: usize = 256;

// ---- constants.h ----
const ASCON_AEAD_VARIANT: u64 = 1;
const ASCON_HASH_VARIANT: u64 = 2;
const ASCON_XOF_VARIANT: u64 = 3;
const ASCON_CXOF_VARIANT: u64 = 4;
const ASCON_TAG_SIZE: u64 = 16;
const ASCON_HASH_SIZE: u64 = 32;
const ASCON_128A_RATE: usize = 16;
const ASCON_HASH_RATE: usize = 8;
const ASCON_PA_ROUNDS: u64 = 12;
const ASCON_128A_PB_ROUNDS: u64 = 8;
const ASCON_HASH_PB_ROUNDS: u64 = 12;

const ASCON_128A_IV: u64 = ASCON_AEAD_VARIANT
    | (ASCON_PA_ROUNDS << 16)
    | (ASCON_128A_PB_ROUNDS << 20)
    | ((ASCON_TAG_SIZE * 8) << 24)
    | ((ASCON_128A_RATE as u64) << 40);
const ASCON_HASH_IV: u64 = ASCON_HASH_VARIANT
    | (ASCON_PA_ROUNDS << 16)
    | (ASCON_HASH_PB_ROUNDS << 20)
    | ((ASCON_HASH_SIZE * 8) << 24)
    | ((ASCON_HASH_RATE as u64) << 40);
const ASCON_XOF_IV: u64 = ASCON_XOF_VARIANT
    | (ASCON_PA_ROUNDS << 16)
    | (ASCON_HASH_PB_ROUNDS << 20)
    | ((ASCON_HASH_RATE as u64) << 40);
const ASCON_CXOF_IV: u64 = ASCON_CXOF_VARIANT
    | (ASCON_PA_ROUNDS << 16)
    | (ASCON_HASH_PB_ROUNDS << 20)
    | ((ASCON_HASH_RATE as u64) << 40);

// ---- word.h ----
/// Padding byte at byte position `i` of a 64-bit Ascon word.
#[inline]
fn pad(i: usize) -> u64 {
    0x01u64 << (8 * i)
}

/// Domain separation bit.
const DSEP: u64 = 0x80u64 << 56;

/// Loads up to 8 bytes into a 64-bit Ascon word (little-endian).
#[inline]
fn loadbytes(bytes: &[u8]) -> u64 {
    let mut x = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        x |= (b as u64) << (8 * i);
    }
    x
}

/// Stores the low `bytes.len()` (at most 8) bytes of a 64-bit Ascon word.
#[inline]
fn storebytes(bytes: &mut [u8], x: u64) {
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (x >> (8 * i)) as u8;
    }
}

/// Clears the low `n` bytes of a 64-bit Ascon word.
#[inline]
fn clearbytes(mut x: u64, n: usize) -> u64 {
    for i in 0..n {
        x &= !(0xffu64 << (8 * i));
    }
    x
}

// ---- round.h / permutations.h ----
type State = [u64; 5];

#[inline(always)]
fn round(s: &mut State, c: u64) {
    // addition of round constant
    s[2] ^= c;
    // substitution layer
    s[0] ^= s[4];
    s[4] ^= s[3];
    s[2] ^= s[1];
    // keccak s-box
    let mut t = [
        s[0] ^ (!s[1] & s[2]),
        s[1] ^ (!s[2] & s[3]),
        s[2] ^ (!s[3] & s[4]),
        s[3] ^ (!s[4] & s[0]),
        s[4] ^ (!s[0] & s[1]),
    ];
    t[1] ^= t[0];
    t[0] ^= t[4];
    t[3] ^= t[2];
    t[2] = !t[2];
    // linear diffusion layer
    s[0] = t[0] ^ t[0].rotate_right(19) ^ t[0].rotate_right(28);
    s[1] = t[1] ^ t[1].rotate_right(61) ^ t[1].rotate_right(39);
    s[2] = t[2] ^ t[2].rotate_right(1) ^ t[2].rotate_right(6);
    s[3] = t[3] ^ t[3].rotate_right(10) ^ t[3].rotate_right(17);
    s[4] = t[4] ^ t[4].rotate_right(7) ^ t[4].rotate_right(41);
}

const RC: [u64; 12] = [
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b,
];

fn p12(s: &mut State) {
    for &c in RC.iter() {
        round(s, c);
    }
}

fn p8(s: &mut State) {
    for &c in RC[4..].iter() {
        round(s, c);
    }
}

// ---- Ascon-AEAD128 ----

/// Loads key and nonce, initializes the state and absorbs the associated data and the domain
/// separation bit. Returns the state and the two key words.
fn aead_init(ad: &[u8], npub: &[u8], k: &[u8]) -> (State, u64, u64) {
    let k0 = loadbytes(&k[..8]);
    let k1 = loadbytes(&k[8..16]);
    let mut n0 = loadbytes(&npub[..8]);
    let mut n1 = loadbytes(&npub[8..16]);
    // public: the key length selects the nonce-masking option (N xor K2, Sec. 4.2.2)
    if k.len() == ASCON_AEAD128_NM_KEYBYTES {
        n0 ^= loadbytes(&k[16..24]);
        n1 ^= loadbytes(&k[24..32]);
    }
    let mut s: State = [ASCON_128A_IV, k0, k1, n0, n1];
    p12(&mut s);
    s[3] ^= k0;
    s[4] ^= k1;
    if !ad.is_empty() {
        // full associated data blocks
        let mut blocks = ad.chunks_exact(ASCON_128A_RATE);
        for b in &mut blocks {
            s[0] ^= loadbytes(&b[..8]);
            s[1] ^= loadbytes(&b[8..]);
            p8(&mut s);
        }
        // final associated data block
        let rem = blocks.remainder();
        if rem.len() >= 8 {
            s[0] ^= loadbytes(&rem[..8]);
            s[1] ^= loadbytes(&rem[8..]);
            s[1] ^= pad(rem.len() - 8);
        } else {
            s[0] ^= loadbytes(rem);
            s[0] ^= pad(rem.len());
        }
        p8(&mut s);
    }
    // domain separation
    s[4] ^= DSEP;
    (s, k0, k1)
}

/// Finalization: returns the 16-byte tag.
fn aead_final(s: &mut State, k0: u64, k1: u64) -> [u8; 16] {
    s[2] ^= k0;
    s[3] ^= k1;
    p12(s);
    s[3] ^= k0;
    s[4] ^= k1;
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&s[3].to_le_bytes());
    t[8..].copy_from_slice(&s[4].to_le_bytes());
    t
}

fn aead_check(npub: &[u8], k: &[u8]) -> Result<(), NcError> {
    if k.len() != ASCON_AEAD128_KEYBYTES || npub.len() != ASCON_AEAD128_NONCEBYTES {
        return Err(NcError::InvalidLength);
    }
    Ok(())
}

/// Argument check of the `_ex` functions: key 16 or 32 bytes, nonce 16 bytes, tag 4..=16 bytes.
fn aead_check_ex(npub: &[u8], k: &[u8], taglen: usize) -> Result<(), NcError> {
    if (k.len() != ASCON_AEAD128_KEYBYTES && k.len() != ASCON_AEAD128_NM_KEYBYTES)
        || npub.len() != ASCON_AEAD128_NONCEBYTES
        || !(ASCON_AEAD128_MIN_TAGBYTES..=ASCON_AEAD128_TAGBYTES).contains(&taglen)
    {
        return Err(NcError::InvalidLength);
    }
    Ok(())
}

/// `nc_ascon_aead128_encrypt`: encrypts `m` with associated data `ad` under the 16-byte nonce
/// `npub` and the 16-byte key `k`. Returns `ciphertext || tag` (`m.len() + 16` bytes).
///
/// A (key, nonce) pair must never be reused. A key or nonce of the wrong length gives
/// [`NcError::InvalidLength`].
pub fn ascon_aead128_encrypt(
    m: &[u8],
    ad: &[u8],
    npub: &[u8],
    k: &[u8],
) -> Result<Vec<u8>, NcError> {
    aead_check(npub, k)?;
    ascon_aead128_encrypt_ex(m, ad, npub, k, ASCON_AEAD128_TAGBYTES)
}

/// `nc_ascon_aead128_encrypt_ex`: Ascon-AEAD128 with the implementation options of
/// SP 800-232 Sec. 4.2. Returns `ciphertext || tag` with a `taglen`-byte tag.
///
/// * Truncation (Sec. 4.2.1): the tag is the leftmost `taglen` bytes of the 16-byte tag,
///   `taglen` in 4..=16 (R4: at least 32 bits; fewer than 64 bits only after a careful risk
///   analysis; one tag length for the whole life of a key).
/// * Nonce masking (Sec. 4.2.2): a 32-byte key `K1 || K2` runs Ascon-AEAD128 under `K1` with
///   the nonce `npub ^ K2`. Not for use where context commitment or related-key security
///   matter. A 16-byte key is plain Ascon-AEAD128.
///
/// Any other key, nonce or tag length gives [`NcError::InvalidLength`].
pub fn ascon_aead128_encrypt_ex(
    m: &[u8],
    ad: &[u8],
    npub: &[u8],
    k: &[u8],
    taglen: usize,
) -> Result<Vec<u8>, NcError> {
    aead_check_ex(npub, k, taglen)?;
    let clen = m.len().checked_add(taglen).ok_or(NcError::InvalidLength)?;
    let (mut s, mut k0, mut k1) = aead_init(ad, npub, k);
    let mut c = vec![0u8; clen];
    // full plaintext blocks
    let mut mblocks = m.chunks_exact(ASCON_128A_RATE);
    let mut pos = 0;
    for b in &mut mblocks {
        s[0] ^= loadbytes(&b[..8]);
        s[1] ^= loadbytes(&b[8..]);
        c[pos..pos + 8].copy_from_slice(&s[0].to_le_bytes());
        c[pos + 8..pos + 16].copy_from_slice(&s[1].to_le_bytes());
        p8(&mut s);
        pos += ASCON_128A_RATE;
    }
    // final plaintext block
    let rem = mblocks.remainder();
    let mlen = rem.len();
    if mlen >= 8 {
        s[0] ^= loadbytes(&rem[..8]);
        s[1] ^= loadbytes(&rem[8..]);
        storebytes(&mut c[pos..pos + 8], s[0]);
        storebytes(&mut c[pos + 8..pos + mlen], s[1]);
        s[1] ^= pad(mlen - 8);
    } else {
        s[0] ^= loadbytes(rem);
        storebytes(&mut c[pos..pos + mlen], s[0]);
        s[0] ^= pad(mlen);
    }
    pos += mlen;
    // finalize, get tag
    let mut t = aead_final(&mut s, k0, k1);
    c[pos..].copy_from_slice(&t[..taglen]); // leftmost taglen bytes
    memzero(&mut t);
    wipe(&mut s);
    wipe(std::slice::from_mut(&mut k0));
    wipe(std::slice::from_mut(&mut k1));
    Ok(c)
}

/// `nc_ascon_aead128_decrypt`: verifies and decrypts `c = ciphertext || tag`
/// (`c.len() >= 16`). Returns the plaintext (`c.len() - 16` bytes).
///
/// On authentication failure the result is [`NcError::VerificationFailed`] and the decrypted
/// bytes are wiped, never returned. A ciphertext shorter than the tag, or a key or nonce of
/// the wrong length, gives [`NcError::InvalidLength`].
pub fn ascon_aead128_decrypt(
    c: &[u8],
    ad: &[u8],
    npub: &[u8],
    k: &[u8],
) -> Result<Vec<u8>, NcError> {
    aead_check(npub, k)?;
    ascon_aead128_decrypt_ex(c, ad, npub, k, ASCON_AEAD128_TAGBYTES)
}

/// `nc_ascon_aead128_decrypt_ex`: verifies and decrypts `c = ciphertext || tag` with a
/// `taglen`-byte tag and the options of [`ascon_aead128_encrypt_ex`] (16-byte key: plain;
/// 32-byte key: nonce masking). All `taglen` tag bytes are compared in constant time.
///
/// On authentication failure the result is [`NcError::VerificationFailed`] and the decrypted
/// bytes are wiped, never returned. A ciphertext shorter than the tag or a bad key, nonce or
/// tag length gives [`NcError::InvalidLength`].
pub fn ascon_aead128_decrypt_ex(
    c: &[u8],
    ad: &[u8],
    npub: &[u8],
    k: &[u8],
    taglen: usize,
) -> Result<Vec<u8>, NcError> {
    aead_check_ex(npub, k, taglen)?;
    if c.len() < taglen {
        return Err(NcError::InvalidLength);
    }
    let (c, tag) = c.split_at(c.len() - taglen);
    let (mut s, mut k0, mut k1) = aead_init(ad, npub, k);
    let mut m = vec![0u8; c.len()];
    // full ciphertext blocks
    let mut cblocks = c.chunks_exact(ASCON_128A_RATE);
    let mut pos = 0;
    for b in &mut cblocks {
        let c0 = loadbytes(&b[..8]);
        let c1 = loadbytes(&b[8..]);
        m[pos..pos + 8].copy_from_slice(&(s[0] ^ c0).to_le_bytes());
        m[pos + 8..pos + 16].copy_from_slice(&(s[1] ^ c1).to_le_bytes());
        s[0] = c0;
        s[1] = c1;
        p8(&mut s);
        pos += ASCON_128A_RATE;
    }
    // final ciphertext block
    let rem = cblocks.remainder();
    let clen = rem.len();
    if clen >= 8 {
        let c0 = loadbytes(&rem[..8]);
        let c1 = loadbytes(&rem[8..]);
        storebytes(&mut m[pos..pos + 8], s[0] ^ c0);
        storebytes(&mut m[pos + 8..pos + clen], s[1] ^ c1);
        s[0] = c0;
        s[1] = clearbytes(s[1], clen - 8);
        s[1] |= c1;
        s[1] ^= pad(clen - 8);
    } else {
        let c0 = loadbytes(rem);
        storebytes(&mut m[pos..pos + clen], s[0] ^ c0);
        s[0] = clearbytes(s[0], clen);
        s[0] |= c0;
        s[0] ^= pad(clen);
    }
    // finalize, get tag
    let mut t = aead_final(&mut s, k0, k1);
    // constant-time verification: OR-accumulated XOR, branch-free mapping to one bit
    let mut result = 0u32;
    for (a, b) in tag.iter().zip(t.iter()) {
        result |= (a ^ b) as u32;
    }
    let ok = value_barrier_u32(result.wrapping_sub(1) >> 8) & 1;
    memzero(&mut t);
    wipe(&mut s);
    wipe(std::slice::from_mut(&mut k0));
    wipe(std::slice::from_mut(&mut k1));
    // public: only the final verdict (accept/reject) is declassified; the caller learns it
    // from the return value anyway
    if ok != 1 {
        memzero(&mut m);
        return Err(NcError::VerificationFailed);
    }
    Ok(m)
}

// ---- Ascon-Hash256 / XOF128 / CXOF128 ----

/// Absorbs `input` with the 0x01 padding (rate 8 bytes, 12 rounds per block).
fn absorb(s: &mut State, input: &[u8]) {
    let mut blocks = input.chunks_exact(ASCON_HASH_RATE);
    for b in &mut blocks {
        s[0] ^= loadbytes(b);
        p12(s);
    }
    let rem = blocks.remainder();
    s[0] ^= loadbytes(rem);
    s[0] ^= pad(rem.len());
    p12(s);
}

/// Squeezes `out.len()` bytes (`out` must not be empty; the callers handle that case).
fn squeeze(s: &mut State, out: &mut [u8]) {
    let mut pos = 0;
    let mut len = out.len();
    while len > ASCON_HASH_RATE {
        out[pos..pos + 8].copy_from_slice(&s[0].to_le_bytes());
        p12(s);
        pos += ASCON_HASH_RATE;
        len -= ASCON_HASH_RATE;
    }
    storebytes(&mut out[pos..], s[0]);
}

/// `nc_ascon_hash256`: the 32-byte Ascon-Hash256 digest of `input`. Never fails; the `Result`
/// mirrors the C API.
pub fn ascon_hash256(input: &[u8]) -> Result<[u8; ASCON_HASH256_BYTES], NcError> {
    let mut s: State = [ASCON_HASH_IV, 0, 0, 0, 0];
    p12(&mut s);
    absorb(&mut s, input);
    let mut out = [0u8; ASCON_HASH256_BYTES];
    squeeze(&mut s, &mut out);
    wipe(&mut s);
    Ok(out)
}

/// `nc_ascon_xof128`: fills `out` (any length, including zero) with Ascon-XOF128 output for
/// `input`. Never fails; the `Result` mirrors the C API.
pub fn ascon_xof128(out: &mut [u8], input: &[u8]) -> Result<(), NcError> {
    if out.is_empty() {
        return Ok(());
    }
    let mut s: State = [ASCON_XOF_IV, 0, 0, 0, 0];
    p12(&mut s);
    absorb(&mut s, input);
    squeeze(&mut s, out);
    wipe(&mut s);
    Ok(())
}

/// `nc_ascon_cxof128`: fills `out` (any length, including zero) with Ascon-CXOF128 output for
/// `input` and the customization string `cs`. A customization string longer than
/// [`ASCON_CXOF128_MAX_CUSTOMBYTES`] (2048 bits, the SP 800-232 limit) gives
/// [`NcError::InvalidLength`].
pub fn ascon_cxof128(out: &mut [u8], input: &[u8], cs: &[u8]) -> Result<(), NcError> {
    if cs.len() > ASCON_CXOF128_MAX_CUSTOMBYTES {
        return Err(NcError::InvalidLength);
    }
    if out.is_empty() {
        return Ok(());
    }
    let mut s: State = [ASCON_CXOF_IV, 0, 0, 0, 0];
    p12(&mut s);
    // absorb customization length (in bits), then the customization string
    s[0] ^= (cs.len() as u64) * 8;
    p12(&mut s);
    absorb(&mut s, cs);
    absorb(&mut s, input);
    squeeze(&mut s, out);
    wipe(&mut s);
    Ok(())
}

// ---- incremental Ascon-Hash256 / XOF128 / CXOF128 ----

/// Sponge with rate 8 bytes and 12 rounds, fed and read in pieces of any size. Wiped on drop.
#[derive(Clone)]
struct Sponge {
    s: State,
    /// Absorbing: the partial input block.
    buf: [u8; ASCON_HASH_RATE],
    /// Absorbing: bytes in `buf` (0..=7). Squeezing: bytes of `s[0]` already output (0..=8).
    pos: usize,
    squeezing: bool,
}

impl Sponge {
    fn new(iv: u64) -> Sponge {
        let mut s: State = [iv, 0, 0, 0, 0];
        p12(&mut s);
        Sponge {
            s,
            buf: [0; ASCON_HASH_RATE],
            pos: 0,
            squeezing: false,
        }
    }

    fn absorb(&mut self, mut input: &[u8]) {
        if self.pos != 0 {
            // complete the buffered block first
            let n = (ASCON_HASH_RATE - self.pos).min(input.len());
            self.buf[self.pos..self.pos + n].copy_from_slice(&input[..n]);
            self.pos += n;
            input = &input[n..];
            if self.pos < ASCON_HASH_RATE {
                return;
            }
            self.s[0] ^= loadbytes(&self.buf);
            p12(&mut self.s);
            self.pos = 0;
        }
        let mut blocks = input.chunks_exact(ASCON_HASH_RATE);
        for b in &mut blocks {
            self.s[0] ^= loadbytes(b);
            p12(&mut self.s);
        }
        let rem = blocks.remainder();
        self.buf[..rem.len()].copy_from_slice(rem);
        self.pos = rem.len();
    }

    /// Pads and absorbs the buffered partial block.
    fn pad(&mut self) {
        self.s[0] ^= loadbytes(&self.buf[..self.pos]);
        self.s[0] ^= pad(self.pos);
        p12(&mut self.s);
        memzero(&mut self.buf);
        self.pos = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.pad();
            self.squeezing = true;
        }
        let mut done = 0;
        while done < out.len() {
            if self.pos == ASCON_HASH_RATE {
                // current block used up
                p12(&mut self.s);
                self.pos = 0;
            }
            let n = (ASCON_HASH_RATE - self.pos).min(out.len() - done);
            storebytes(&mut out[done..done + n], self.s[0] >> (8 * self.pos));
            self.pos += n;
            done += n;
        }
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        wipe(&mut self.s);
        memzero(&mut self.buf);
    }
}

/// Incremental Ascon-Hash256 (`nc_ascon_hash256_init` / `_update` / `_final`), for inputs that
/// are not available as one slice. The state is wiped when the value is dropped. A clone
/// continues independently (for example to hash several messages with a common prefix).
///
/// ```
/// use nc_ascon::*;
/// let mut h = AsconHash256::new();
/// h.update(b"ab");
/// h.update(b"c");
/// assert_eq!(h.finalize(), ascon_hash256(b"abc").unwrap());
/// ```
#[derive(Clone)]
pub struct AsconHash256(Sponge);

impl AsconHash256 {
    /// Starts a new hash computation.
    pub fn new() -> AsconHash256 {
        AsconHash256(Sponge::new(ASCON_HASH_IV))
    }

    /// Absorbs more input.
    pub fn update(&mut self, input: &[u8]) {
        self.0.absorb(input);
    }

    /// Returns the 32-byte digest of everything absorbed.
    pub fn finalize(mut self) -> [u8; ASCON_HASH256_BYTES] {
        let mut out = [0u8; ASCON_HASH256_BYTES];
        self.0.squeeze(&mut out);
        out
    }
}

impl Default for AsconHash256 {
    fn default() -> Self {
        Self::new()
    }
}

/// Incremental Ascon-XOF128 (`nc_ascon_xof128_init` / `_absorb` / `_squeeze`). `squeeze` may be
/// called repeatedly; the outputs concatenate to the one-shot output. After the first
/// `squeeze`, `absorb` fails with [`NcError::InvalidInput`]. Wiped on drop.
///
/// ```
/// use nc_ascon::*;
/// let mut x = AsconXof128::new();
/// x.absorb(b"abc").unwrap();
/// let (mut a, mut b) = ([0u8; 5], [0u8; 20]);
/// x.squeeze(&mut a);
/// x.squeeze(&mut b);
/// let mut one = [0u8; 25];
/// ascon_xof128(&mut one, b"abc").unwrap();
/// assert_eq!([&a[..], &b[..]].concat(), one);
/// ```
#[derive(Clone)]
pub struct AsconXof128(Sponge);

impl AsconXof128 {
    /// Starts a new XOF computation.
    pub fn new() -> AsconXof128 {
        AsconXof128(Sponge::new(ASCON_XOF_IV))
    }

    /// Absorbs more input; an error once output has been squeezed.
    pub fn absorb(&mut self, input: &[u8]) -> Result<(), NcError> {
        // public: the phase of the computation is not secret
        if self.0.squeezing {
            return Err(NcError::InvalidInput);
        }
        self.0.absorb(input);
        Ok(())
    }

    /// Writes the next `out.len()` output bytes.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

impl Default for AsconXof128 {
    fn default() -> Self {
        Self::new()
    }
}

/// Incremental Ascon-CXOF128 (`nc_ascon_cxof128_init` / `_absorb` / `_squeeze`); see
/// [`AsconXof128`] for the calling sequence. Wiped on drop.
#[derive(Clone)]
pub struct AsconCxof128(Sponge);

impl AsconCxof128 {
    /// Starts a computation with the customization string `cs`. A string longer than
    /// [`ASCON_CXOF128_MAX_CUSTOMBYTES`] (the SP 800-232 limit) gives [`NcError::InvalidLength`].
    pub fn new(cs: &[u8]) -> Result<AsconCxof128, NcError> {
        if cs.len() > ASCON_CXOF128_MAX_CUSTOMBYTES {
            return Err(NcError::InvalidLength);
        }
        let mut sp = Sponge::new(ASCON_CXOF_IV);
        sp.s[0] ^= (cs.len() as u64) * 8; // customization length in bits
        p12(&mut sp.s);
        sp.absorb(cs);
        sp.pad(); // the customization string has its own padding
        Ok(AsconCxof128(sp))
    }

    /// Absorbs more input; an error once output has been squeezed.
    pub fn absorb(&mut self, input: &[u8]) -> Result<(), NcError> {
        // public: the phase of the computation is not secret
        if self.0.squeezing {
            return Err(NcError::InvalidInput);
        }
        self.0.absorb(input);
        Ok(())
    }

    /// Writes the next `out.len()` output bytes.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}
