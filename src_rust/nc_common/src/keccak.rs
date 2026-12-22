//! Keccak-f\[1600\], SHA-3 and SHAKE (FIPS 202).
//!
//! * [`Shake128`], [`Shake256`]: incremental XOFs (`new`, `absorb`, `finalize`, `squeeze`).
//! * [`Sha3_256`], [`Sha3_384`], [`Sha3_512`]: incremental hashes (`new`, `update`, `finalize`).
//! * [`sha3_256`], [`sha3_384`], [`sha3_512`], [`shake128`], [`shake256`]: one-shot functions.
//! * [`keccak_f1600`]: the permutation itself.
//!
//! Keccak has no secret-dependent branches or table lookups; states are wiped on drop.

use crate::ct::wipe;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Rotation offsets of the rho step, in the order visited by the pi permutation.
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// Lane order visited by the pi permutation.
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// The Keccak-f\[1600\] permutation (24 rounds) on a state of 25 lanes, `state[x + 5 * y]`.
pub fn keccak_f1600(state: &mut [u64; 25]) {
    let s = state;
    for &rc in ROUND_CONSTANTS.iter() {
        // theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                s[x + 5 * y] ^= d;
            }
        }
        // rho and pi
        let mut last = s[1];
        for i in 0..24 {
            let j = PI[i];
            let t = s[j];
            s[j] = last.rotate_left(RHO[i]);
            last = t;
        }
        // chi
        for y in 0..5 {
            let row = [
                s[5 * y],
                s[5 * y + 1],
                s[5 * y + 2],
                s[5 * y + 3],
                s[5 * y + 4],
            ];
            for x in 0..5 {
                s[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        // iota
        s[0] ^= rc;
    }
}

/// A Keccak sponge with a byte-oriented rate, shared by SHAKE and SHA-3.
#[derive(Clone)]
struct Sponge {
    state: [u64; 25],
    /// Rate in bytes.
    rate: usize,
    /// Position inside the current rate block (absorbing or squeezing).
    pos: usize,
    /// Domain-separation suffix including the first padding bit (0x1F for SHAKE, 0x06 for SHA-3).
    suffix: u8,
    squeezing: bool,
}

impl Sponge {
    fn new(rate: usize, suffix: u8) -> Self {
        Sponge {
            state: [0u64; 25],
            rate,
            pos: 0,
            suffix,
            squeezing: false,
        }
    }

    #[inline]
    fn xor_byte(&mut self, index: usize, byte: u8) {
        self.state[index / 8] ^= (byte as u64) << (8 * (index % 8));
    }

    fn absorb(&mut self, mut data: &[u8]) {
        assert!(!self.squeezing, "keccak: absorb called after finalize");
        // complete a partially filled block
        while self.pos % 8 != 0 {
            let Some((&b, rest)) = data.split_first() else {
                return;
            };
            self.xor_byte(self.pos, b);
            data = rest;
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
        // whole lanes
        while data.len() >= 8 {
            let (lane, rest) = data.split_at(8);
            self.state[self.pos / 8] ^= u64::from_le_bytes(lane.try_into().expect("8 bytes"));
            data = rest;
            self.pos += 8;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
        // tail: fewer than 8 bytes on a lane boundary, so the block cannot fill up
        for &b in data {
            self.xor_byte(self.pos, b);
            self.pos += 1;
        }
    }

    fn finalize(&mut self) {
        if self.squeezing {
            return;
        }
        let (pos, suffix, rate) = (self.pos, self.suffix, self.rate);
        self.xor_byte(pos, suffix);
        self.xor_byte(rate - 1, 0x80);
        // The permutation runs lazily, on the first squeezed byte.
        self.pos = self.rate;
        self.squeezing = true;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        self.finalize();
        let mut out = out;
        while !out.is_empty() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            let n = out.len().min(self.rate - self.pos);
            let (head, rest) = out.split_at_mut(n);
            for (i, o) in head.iter_mut().enumerate() {
                let idx = self.pos + i;
                *o = (self.state[idx / 8] >> (8 * (idx % 8))) as u8;
            }
            self.pos += n;
            out = rest;
        }
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        wipe(&mut self.state);
    }
}

/// An incremental SHAKE extendable-output function with a rate of `RATE` bytes.
///
/// Use the aliases [`Shake128`] and [`Shake256`].
///
/// ```
/// use nc_common::keccak::Shake256;
/// let mut xof = Shake256::new();
/// xof.absorb(b"hello ");
/// xof.absorb(b"world");
/// xof.finalize();
/// let mut a = [0u8; 10];
/// let mut b = [0u8; 300];
/// xof.squeeze(&mut a); // output can be squeezed in pieces of any size
/// xof.squeeze(&mut b);
/// ```
#[derive(Clone)]
pub struct Shake<const RATE: usize> {
    sponge: Sponge,
}

/// SHAKE128 (rate 168 bytes).
pub type Shake128 = Shake<168>;
/// SHAKE256 (rate 136 bytes).
pub type Shake256 = Shake<136>;

impl<const RATE: usize> Shake<RATE> {
    /// The rate (block size) in bytes: 168 for SHAKE128, 136 for SHAKE256.
    pub const RATE: usize = RATE;

    /// Creates an empty state.
    pub fn new() -> Self {
        Shake {
            sponge: Sponge::new(RATE, 0x1F),
        }
    }

    /// Absorbs more input. May be called any number of times before [`finalize`](Self::finalize).
    ///
    /// # Panics
    /// Panics if called after `finalize` or `squeeze`.
    pub fn absorb(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Ends the input (applies the SHAKE padding). Calling it more than once has no effect.
    pub fn finalize(&mut self) {
        self.sponge.finalize();
    }

    /// Writes the next `out.len()` output bytes. May be called repeatedly; the concatenation of
    /// the outputs does not depend on how the requests are split. If [`finalize`](Self::finalize)
    /// has not been called yet, it is called first.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.sponge.squeeze(out);
    }
}

impl<const RATE: usize> Default for Shake<RATE> {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot SHAKE128: fills `out` with the XOF output of `input`.
pub fn shake128(input: &[u8], out: &mut [u8]) {
    let mut x = Shake128::new();
    x.absorb(input);
    x.squeeze(out);
}

/// One-shot SHAKE256: fills `out` with the XOF output of `input`.
pub fn shake256(input: &[u8], out: &mut [u8]) {
    let mut x = Shake256::new();
    x.absorb(input);
    x.squeeze(out);
}

/// An incremental SHA-3 hash with a rate of `RATE` bytes and a digest of `OUT` bytes.
///
/// Use the aliases [`Sha3_256`], [`Sha3_384`] and [`Sha3_512`].
#[derive(Clone)]
pub struct Sha3<const RATE: usize, const OUT: usize> {
    sponge: Sponge,
}

/// Incremental SHA3-256.
pub type Sha3_256 = Sha3<136, 32>;
/// Incremental SHA3-384.
pub type Sha3_384 = Sha3<104, 48>;
/// Incremental SHA3-512.
pub type Sha3_512 = Sha3<72, 64>;

impl<const RATE: usize, const OUT: usize> Sha3<RATE, OUT> {
    /// Creates an empty state.
    pub fn new() -> Self {
        Sha3 {
            sponge: Sponge::new(RATE, 0x06),
        }
    }

    /// Absorbs more input.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Ends the input and returns the digest.
    pub fn finalize(mut self) -> [u8; OUT] {
        let mut out = [0u8; OUT];
        self.sponge.squeeze(&mut out);
        out
    }
}

impl<const RATE: usize, const OUT: usize> Default for Sha3<RATE, OUT> {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot SHA3-256.
pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(input);
    h.finalize()
}

/// One-shot SHA3-384.
pub fn sha3_384(input: &[u8]) -> [u8; 48] {
    let mut h = Sha3_384::new();
    h.update(input);
    h.finalize()
}

/// One-shot SHA3-512.
pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(input);
    h.finalize()
}
