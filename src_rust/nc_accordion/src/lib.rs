//! `nc_accordion`: cryptographic accordions (NIST SP 800-197A, pre-draft stage). Native Rust
//! port of `src/accordion` of libnewciphers.
//!
//! **None of these functions is a NIST-approved or NIST-specified accordion** (Acc128, Acc256
//! and BBBAcc are not yet defined).
//!
//! * **HCTR2** (Crowley, Huckleberry, Biggers, IACR ePrint 2021/1441) over AES-128/-192/-256:
//!   `hctr2_aes128_*`, `hctr2_aes192_*`, `hctr2_aes256_*`.
//! * **CHCTR2** = HCTR2 cascaded twice under two independent keys (Y. Naito, "CHCTR Family for
//!   BBBAcc", Algorithm 2) over AES-128/-256: `chctr2_aes128_*`, `chctr2_aes256_*`;
//!   key = K1 || K2, both layers get the same tweak.
//! * **EXPERIMENTAL**: `hctr2_r256_*` = HCTR2 generalised to n = 256 over Rijndael-256 with
//!   POLYVAL-256 over x^256 + x^10 + x^5 + x^2 + 1. Not NIST Acc256; no published definition
//!   or security proof exists for this wide variant.
//!
//! All functions are tweakable, length-preserving wide-block encryption. There is no
//! authentication tag: decryption of any ciphertext "succeeds".
//!
//! | mode | key bytes | block / minimum length | cap for message and tweak (each) |
//! |---|---|---|---|
//! | HCTR2-AES-128/192/256 | 16 / 24 / 32 | 16 | 2^48 bits = [`HCTR2_MAXBYTES`] bytes |
//! | CHCTR2-AES-128/256 | 32 / 64 | 16 | 2^64 bits = [`CHCTR2_MAXBYTES`] bytes |
//! | HCTR2-R256 | 32 | 32 | only `usize` ([`HCTR2_R256_MAXBYTES`]) |
//!
//! Inputs outside these bounds, or a key of the wrong length, give
//! [`NcError::InvalidLength`]. The per-key data limits (HCTR2: 2^48 bits, CHCTR2: 2^64 bits,
//! HCTR2-R256: 2^96 bits in total per key) are **not** enforced: the API is stateless and the
//! caller must re-key.
//!
//! # Constant time
//! AES is the bitsliced `nc_common::aes::Aes`, Rijndael-256 the table-free `nc_rijndael256`.
//! POLYVAL / POLYVAL-256 use a masked shift-and-add multiplication (no tables, no carry-less
//! multiply instruction); the masks pass through `nc_common::ct::value_barrier_u64`, because
//! in the C library a compiler turned `r ^= m & b` into a branch on a secret bit
//! (`ACC_CT_OPAQUE` in `nc_accordion.c`). The Rust port has not been checked with Valgrind or
//! dudect, and the barrier (`std::hint::black_box`) is best effort.
//!
//! ```
//! let key = [1u8; 16];
//! let mut data = *b"sector contents of any length >= 16";
//! nc_accordion::accordion_hctr2_aes128_encrypt_in_place(&key, b"sector 7", &mut data).unwrap();
//! nc_accordion::accordion_hctr2_aes128_decrypt_in_place(&key, b"sector 7", &mut data).unwrap();
//! assert_eq!(&data, b"sector contents of any length >= 16");
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use nc_common::aes::Aes;
use nc_common::ct::{memzero, value_barrier_u64, wipe};
use nc_common::NcError;
use nc_rijndael256::Rijndael256;

/// HCTR2 block size in bytes.
pub const HCTR2_BLOCKBYTES: usize = 16;
/// HCTR2 / CHCTR2 minimum message length in bytes.
pub const HCTR2_MINBYTES: usize = 16;
/// HCTR2-AES-128 key size.
pub const HCTR2_AES128_KEYBYTES: usize = 16;
/// HCTR2-AES-192 key size.
pub const HCTR2_AES192_KEYBYTES: usize = 24;
/// HCTR2-AES-256 key size.
pub const HCTR2_AES256_KEYBYTES: usize = 32;
/// CHCTR2-AES-128 key size (K1 || K2).
pub const CHCTR2_AES128_KEYBYTES: usize = 32;
/// CHCTR2-AES-256 key size (K1 || K2).
pub const CHCTR2_AES256_KEYBYTES: usize = 64;
/// Marks `hctr2_r256_*` as experimental (as in the C header).
pub const HCTR2_R256_EXPERIMENTAL: bool = true;
/// HCTR2-R256 block size in bytes.
pub const HCTR2_R256_BLOCKBYTES: usize = 32;
/// HCTR2-R256 minimum message length in bytes.
pub const HCTR2_R256_MINBYTES: usize = 32;
/// HCTR2-R256 key size.
pub const HCTR2_R256_KEYBYTES: usize = 32;

/// log2 of the HCTR2 cap in bits (Acc128 target of the SP 800-197A pre-draft).
pub const HCTR2_MAX_BITS_LOG2: u32 = 48;
/// log2 of the CHCTR2 cap in bits (BBBAcc target of the pre-draft).
pub const CHCTR2_MAX_BITS_LOG2: u32 = 64;
/// HCTR2: largest message length and largest tweak length, in bytes (2^48 bits).
pub const HCTR2_MAXBYTES: u64 = 1 << (HCTR2_MAX_BITS_LOG2 - 3);
/// CHCTR2: largest message length and largest tweak length, in bytes (2^64 bits).
pub const CHCTR2_MAXBYTES: u64 = 1 << (CHCTR2_MAX_BITS_LOG2 - 3);
/// HCTR2-R256: the only cap is the address space (NIST asks for at least 2^96 bits for Acc256).
pub const HCTR2_R256_MAXBYTES: u64 = usize::MAX as u64;

// ---------------- POLYVAL (RFC 8452) and POLYVAL-256 ----------------
// Field element of GF(2^(64 nw)), little-endian: bit j of w[i] = coefficient of x^(64 i + j).
// nw = 2: GF(2^128) mod x^128 + x^127 + x^126 + x^121 + 1   (POLYVAL, RFC 8452)
// nw = 4: GF(2^256) mod x^256 + x^10 + x^5 + x^2 + 1         (POLYVAL-256, our choice)
// dot(a, b) = a * b * x^-(64 nw); POLYVAL(H, X1..Xs): S0 = 0, Sj = dot(S(j-1) ^ Xj, H).
type Fe = [u64; 4];

struct Field {
    /// 2 or 4 words.
    nw: usize,
    /// x^(64 nw) mod f.
    red: Fe,
    /// x^-(64 nw) mod f.
    xinv: Fe,
}

static GF128: Field = Field {
    nw: 2,
    red: [1, 0xC200000000000000, 0, 0],
    xinv: [1, 0x9204000000000000, 0, 0],
};
static GF256: Field = Field {
    nw: 4,
    red: [0x425, 0, 0, 0],
    xinv: [
        0x5189a6f882b7a4ee,
        0x702d4c7c879aa949,
        0x17ed7dccd9265d23,
        0xe111db761b47ab19,
    ],
};

fn fe_load(f: &Field, b: &[u8]) -> Fe {
    let mut r = [0u64; 4];
    for i in 0..f.nw {
        r[i] = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    }
    r
}

fn fe_store(f: &Field, b: &mut [u8], a: &Fe) {
    for i in 0..f.nw {
        b[8 * i..8 * i + 8].copy_from_slice(&a[i].to_le_bytes());
    }
}

/// `a * b mod f`, constant time (Horner over the bits of `a`, most significant first).
///
/// Both masks are hidden from the optimizer with `value_barrier_u64` (the `ACC_CT_OPAQUE` of
/// the C code): without a barrier a compiler may know that `m` is 0 or all-ones and compile
/// `r ^= m & b` into a branch on a secret key / data bit.
fn fe_mul(f: &Field, a: &Fe, b: &Fe) -> Fe {
    let nw = f.nw;
    let mut r = [0u64; 4];
    for i in (0..64 * nw).rev() {
        let m = value_barrier_u64(0u64.wrapping_sub(r[nw - 1] >> 63));
        for k in (1..nw).rev() {
            r[k] = (r[k] << 1) | (r[k - 1] >> 63);
        }
        r[0] <<= 1;
        for (rk, &red) in r[..nw].iter_mut().zip(&f.red[..nw]) {
            *rk ^= m & red;
        }
        let bit = (a[i >> 6] >> (i & 63)) & 1;
        let m = value_barrier_u64(0u64.wrapping_sub(bit));
        for (rk, &bk) in r[..nw].iter_mut().zip(&b[..nw]) {
            *rk ^= m & bk;
        }
    }
    r
}

/// POLYVAL state; `h` = H * x^-n.
#[derive(Clone)]
struct Polyval {
    f: &'static Field,
    h: Fe,
    s: Fe,
}

impl Polyval {
    fn new(f: &'static Field, key: &[u8]) -> Polyval {
        let mut k = fe_load(f, key);
        let h = fe_mul(f, &k, &f.xinv);
        wipe(&mut k);
        Polyval { f, h, s: [0; 4] }
    }

    fn block(&mut self, blk: &[u8]) {
        let mut x = fe_load(self.f, blk);
        let nw = self.f.nw;
        for (xk, &sk) in x[..nw].iter_mut().zip(&self.s[..nw]) {
            *xk ^= sk;
        }
        self.s = fe_mul(self.f, &x, &self.h);
        wipe(&mut x);
    }
}

impl Drop for Polyval {
    fn drop(&mut self) {
        wipe(&mut self.h);
        wipe(&mut self.s);
    }
}

// ---------------- HCTR2 core, block size B = 16 (AES) or 32 (Rijndael-256) ----------------
const MAXB: usize = 32;
/// XCTR chunk: 8 AES blocks or 4 Rijndael-256 blocks, one bitsliced pass in both ciphers.
const XCTR_CHUNK: usize = 128;

/// The block cipher under HCTR2 (round keys are wiped when the cipher is dropped).
#[allow(clippy::large_enum_variant)] // a Box would put the round keys on the heap; one per call
enum Bc {
    Aes(Aes),
    R256(Rijndael256),
}

impl Bc {
    fn enc(&self, blk: &mut [u8]) {
        match self {
            Bc::Aes(a) => a.encrypt_blocks(blk),
            Bc::R256(r) => r.encrypt_blocks(blk),
        }
    }
    fn dec(&self, blk: &mut [u8]) {
        match self {
            Bc::Aes(a) => a.decrypt_blocks(blk),
            Bc::R256(r) => r.decrypt_blocks(blk),
        }
    }
}

/// POLYVAL over `msg`, continuing from the tweak-prefixed state `p0`; result in `out`.
fn hash_msg(out: &mut [u8], b: usize, p0: &Polyval, msg: &[u8]) {
    let mut p = p0.clone();
    let mut chunks = msg.chunks_exact(b);
    for c in &mut chunks {
        p.block(c);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        // pad(M || 1)
        let mut blk = [0u8; MAXB];
        blk[..rem.len()].copy_from_slice(rem);
        blk[rem.len()] = 0x01;
        p.block(&blk[..b]);
        memzero(&mut blk);
    }
    fe_store(p.f, out, &p.s);
}

/// XCTR in place: `data ^= E(S ^ le(1)) || E(S ^ le(2)) || ...`.
fn xctr(k: &Bc, b: usize, s: &[u8], data: &mut [u8]) {
    let mut ks = [0u8; XCTR_CHUNK];
    let mut blk: u64 = 1;
    for chunk in data.chunks_mut(XCTR_CHUNK) {
        let nblk = chunk.len().div_ceil(b);
        for ctr in ks[..nblk * b].chunks_exact_mut(b) {
            ctr.copy_from_slice(s);
            for (c, x) in ctr.iter_mut().zip(blk.to_le_bytes()) {
                *c ^= x;
            }
            blk = blk.wrapping_add(1);
        }
        k.enc(&mut ks[..nblk * b]);
        for (d, x) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= x;
        }
    }
    memzero(&mut ks);
}

/// The public length checks of every mode: `len >= B`, `len <= cap`, `tweaklen <= cap`.
fn lengths_ok(b: usize, maxbytes: u64, len: u64, tweaklen: u64) -> Result<(), NcError> {
    // public: lengths are not secret
    if len < b as u64 {
        return Err(NcError::InvalidLength);
    }
    // per-mode caps: inputs the security argument covers (NCSC/NSA comments)
    if len > maxbytes || tweaklen > maxbytes {
        return Err(NcError::InvalidLength);
    }
    Ok(())
}

/// HCTR2 in place. `maxbytes`: per-mode cap for both message and tweak length (public).
fn hctr2(
    key: &[u8],
    keylen: usize,
    b: usize,
    maxbytes: u64,
    tweak: &[u8],
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), NcError> {
    if key.len() != keylen {
        return Err(NcError::InvalidLength);
    }
    lengths_ok(b, maxbytes, data.len() as u64, tweak.len() as u64)?;
    let f: &'static Field = if b == 32 { &GF256 } else { &GF128 };
    let k = if b == 32 {
        Bc::R256(Rijndael256::new(key)?)
    } else {
        Bc::Aes(Aes::new(key)?)
    };
    let n = data.len() - b;
    let tweaklen = tweak.len() as u64;

    // h = E_k(bin_n(0)), L = E_k(bin_n(1)); both in one pass
    let mut hl = [0u8; 2 * MAXB];
    hl[b] = 1;
    k.enc(&mut hl[..2 * b]);

    // hash prefix: bin_n(2|T| + 2 (+1 if B does not divide |N|)) || pad(T); |T| in bits,
    // bin_n little-endian. 2|T| = 16 * tweaklen needs up to 64 + 4 bits, so it is written as a
    // 128-bit little-endian integer (n >= 128 for every mode): low word = (tweaklen << 4) + c,
    // high word = tweaklen >> 60.
    let mut p0 = Polyval::new(f, &hl[..b]);
    let lenint = (tweaklen << 4).wrapping_add(if n % b != 0 { 3 } else { 2 });
    let lenhi = tweaklen >> 60;
    let mut blk = [0u8; MAXB];
    blk[..8].copy_from_slice(&lenint.to_le_bytes());
    blk[8..16].copy_from_slice(&lenhi.to_le_bytes());
    p0.block(&blk[..b]);
    let mut chunks = tweak.chunks_exact(b);
    for c in &mut chunks {
        p0.block(c);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        blk = [0u8; MAXB];
        blk[..rem.len()].copy_from_slice(rem);
        p0.block(&blk[..b]);
    }

    let (first, rest) = data.split_at_mut(b);
    let mut h = [0u8; MAXB];
    let mut mm = [0u8; MAXB];
    let mut uu = [0u8; MAXB];
    let mut s = [0u8; MAXB];
    hash_msg(&mut h[..b], b, &p0, rest);
    if !decrypt {
        for i in 0..b {
            mm[i] = first[i] ^ h[i]; // MM = M ^ H(T, N)
        }
        uu = mm;
        k.enc(&mut uu[..b]); // UU = E(MM)
    } else {
        for i in 0..b {
            uu[i] = first[i] ^ h[i]; // UU = U ^ H(T, V)
        }
        mm = uu;
        k.dec(&mut mm[..b]); // MM = D(UU)
    }
    for i in 0..b {
        s[i] = mm[i] ^ uu[i] ^ hl[b + i]; // S = MM ^ UU ^ L
    }
    xctr(&k, b, &s[..b], rest); // V / N
    hash_msg(&mut h[..b], b, &p0, rest);
    let src = if decrypt { &mm } else { &uu };
    for i in 0..b {
        first[i] = src[i] ^ h[i];
    }

    memzero(&mut hl);
    memzero(&mut blk);
    memzero(&mut mm);
    memzero(&mut uu);
    memzero(&mut s);
    memzero(&mut h);
    Ok(())
}

// ---------------- CHCTR2 (Naito, "CHCTR Family for BBBAcc", Algorithm 2) ----------------
// Encryption: D = HCTR2[E_K1](T, M); C = HCTR2[E_K2](T, D)   (same tweak T in both layers)
// Decryption: D = HCTR2^-1[E_K2](T, C); M = HCTR2^-1[E_K1](T, D)
// key = K1 || K2 (each klen bytes; library key layout, the spec only names two keys).
// Both HCTR2 layers run under the CHCTR2 cap: the cap belongs to the composed mode, whose
// 2n/3-bit (beyond-birthday) bound is what justifies inputs above the HCTR2 cap.
fn chctr2(
    key: &[u8],
    klen: usize,
    maxbytes: u64,
    tweak: &[u8],
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), NcError> {
    if key.len() != 2 * klen {
        return Err(NcError::InvalidLength);
    }
    // Check the lengths before the first layer runs, so that a rejected call leaves `data`
    // untouched (both layers have the same conditions).
    lengths_ok(16, maxbytes, data.len() as u64, tweak.len() as u64)?;
    let (k1, k2) = key.split_at(klen);
    if !decrypt {
        hctr2(k1, klen, 16, maxbytes, tweak, data, false)?;
        hctr2(k2, klen, 16, maxbytes, tweak, data, false)
    } else {
        hctr2(k2, klen, 16, maxbytes, tweak, data, true)?;
        hctr2(k1, klen, 16, maxbytes, tweak, data, true)
    }
}

fn out_of_place(
    input: &[u8],
    output: &mut [u8],
    f: impl FnOnce(&mut [u8]) -> Result<(), NcError>,
) -> Result<(), NcError> {
    if input.len() != output.len() {
        return Err(NcError::InvalidLength);
    }
    // The checks inside `f` depend only on lengths, so copying first is harmless; on error the
    // output is wiped again rather than left holding the input.
    output.copy_from_slice(input);
    let r = f(output);
    if r.is_err() {
        memzero(output);
    }
    r
}

macro_rules! define_mode {
    ($enc:ident, $dec:ident, $enc_ip:ident, $dec_ip:ident, $core:ident, $name:literal, $keydoc:literal, ($($args:expr),*)) => {
        #[doc = concat!($name, " encryption of `input` into `output` (same length). Key: ", $keydoc,
            ". Errors with [`NcError::InvalidLength`] on a wrong key length, a message shorter than one block, a message or tweak above the mode's cap, or `output.len() != input.len()`.")]
        pub fn $enc(key: &[u8], tweak: &[u8], input: &[u8], output: &mut [u8]) -> Result<(), NcError> {
            out_of_place(input, output, |d| $core(key, $($args,)* tweak, d, false))
        }
        #[doc = concat!($name, " decryption of `input` into `output` (same length); the inverse of [`", stringify!($enc), "`]. There is no tag: every ciphertext decrypts.")]
        pub fn $dec(key: &[u8], tweak: &[u8], input: &[u8], output: &mut [u8]) -> Result<(), NcError> {
            out_of_place(input, output, |d| $core(key, $($args,)* tweak, d, true))
        }
        #[doc = concat!($name, " encryption of `data` in place (the C call with `out == in`). On error `data` is unchanged.")]
        pub fn $enc_ip(key: &[u8], tweak: &[u8], data: &mut [u8]) -> Result<(), NcError> {
            $core(key, $($args,)* tweak, data, false)
        }
        #[doc = concat!($name, " decryption of `data` in place. On error `data` is unchanged.")]
        pub fn $dec_ip(key: &[u8], tweak: &[u8], data: &mut [u8]) -> Result<(), NcError> {
            $core(key, $($args,)* tweak, data, true)
        }
    };
}

define_mode!(
    accordion_hctr2_aes128_encrypt,
    accordion_hctr2_aes128_decrypt,
    accordion_hctr2_aes128_encrypt_in_place,
    accordion_hctr2_aes128_decrypt_in_place,
    hctr2,
    "HCTR2-AES-128",
    "16 bytes",
    (16, 16, HCTR2_MAXBYTES)
);
define_mode!(
    accordion_hctr2_aes192_encrypt,
    accordion_hctr2_aes192_decrypt,
    accordion_hctr2_aes192_encrypt_in_place,
    accordion_hctr2_aes192_decrypt_in_place,
    hctr2,
    "HCTR2-AES-192",
    "24 bytes",
    (24, 16, HCTR2_MAXBYTES)
);
define_mode!(
    accordion_hctr2_aes256_encrypt,
    accordion_hctr2_aes256_decrypt,
    accordion_hctr2_aes256_encrypt_in_place,
    accordion_hctr2_aes256_decrypt_in_place,
    hctr2,
    "HCTR2-AES-256",
    "32 bytes",
    (32, 16, HCTR2_MAXBYTES)
);
define_mode!(
    accordion_hctr2_r256_encrypt,
    accordion_hctr2_r256_decrypt,
    accordion_hctr2_r256_encrypt_in_place,
    accordion_hctr2_r256_decrypt_in_place,
    hctr2,
    "EXPERIMENTAL HCTR2-Rijndael-256 (not NIST Acc256)",
    "32 bytes; block and minimum length 32 bytes",
    (32, 32, HCTR2_R256_MAXBYTES)
);
define_mode!(
    accordion_chctr2_aes128_encrypt,
    accordion_chctr2_aes128_decrypt,
    accordion_chctr2_aes128_encrypt_in_place,
    accordion_chctr2_aes128_decrypt_in_place,
    chctr2,
    "CHCTR2-AES-128",
    "32 bytes = K1 || K2 (two independent uniformly random keys)",
    (16, CHCTR2_MAXBYTES)
);
define_mode!(
    accordion_chctr2_aes256_encrypt,
    accordion_chctr2_aes256_decrypt,
    accordion_chctr2_aes256_encrypt_in_place,
    accordion_chctr2_aes256_decrypt_in_place,
    chctr2,
    "CHCTR2-AES-256",
    "64 bytes = K1 || K2 (two independent uniformly random keys)",
    (32, CHCTR2_MAXBYTES)
);

/// Hooks for the crate's own tests. Not part of the supported API.
///
/// The C library can be compiled with lowered caps (`-DNC_ACCORDION_HCTR2_MAX_BITS_LOG2=...`)
/// to test the exact cap boundaries with real buffers; in Rust the same core is reachable here
/// with the cap as an argument. `check_lengths` is the length check every mode runs before it
/// touches a buffer; a Rust slice of 2^45 bytes cannot be made in a test, so the default caps
/// are tested through it.
#[doc(hidden)]
pub mod testing {
    use super::*;

    /// The modes of this crate.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Mode {
        Hctr2Aes128,
        Hctr2Aes192,
        Hctr2Aes256,
        Chctr2Aes128,
        Chctr2Aes256,
        Hctr2R256,
    }

    impl Mode {
        /// The block size and the default cap of the mode, as used by the public functions.
        pub fn block_and_cap(self) -> (usize, u64) {
            match self {
                Mode::Hctr2Aes128 | Mode::Hctr2Aes192 | Mode::Hctr2Aes256 => (16, HCTR2_MAXBYTES),
                Mode::Chctr2Aes128 | Mode::Chctr2Aes256 => (16, CHCTR2_MAXBYTES),
                Mode::Hctr2R256 => (32, HCTR2_R256_MAXBYTES),
            }
        }
    }

    /// The length check of `mode` with its default cap, for lengths no real buffer can have.
    pub fn check_lengths(mode: Mode, len: u64, tweaklen: u64) -> Result<(), NcError> {
        let (b, cap) = mode.block_and_cap();
        lengths_ok(b, cap, len, tweaklen)
    }

    /// Runs `mode` in place with the cap `maxbytes` instead of the default one. Like the C
    /// compile-time macros, this can only lower a cap: a value above the mode's default is
    /// replaced by the default, so the hook cannot be used to exceed the documented limits.
    pub fn crypt_with_cap(
        mode: Mode,
        maxbytes: u64,
        key: &[u8],
        tweak: &[u8],
        data: &mut [u8],
        decrypt: bool,
    ) -> Result<(), NcError> {
        let maxbytes = maxbytes.min(mode.block_and_cap().1);
        match mode {
            Mode::Hctr2Aes128 => hctr2(key, 16, 16, maxbytes, tweak, data, decrypt),
            Mode::Hctr2Aes192 => hctr2(key, 24, 16, maxbytes, tweak, data, decrypt),
            Mode::Hctr2Aes256 => hctr2(key, 32, 16, maxbytes, tweak, data, decrypt),
            Mode::Hctr2R256 => hctr2(key, 32, 32, maxbytes, tweak, data, decrypt),
            Mode::Chctr2Aes128 => chctr2(key, 16, maxbytes, tweak, data, decrypt),
            Mode::Chctr2Aes256 => chctr2(key, 32, maxbytes, tweak, data, decrypt),
        }
    }
}
