//! `nc_wgcm`: wGCM ("wide" GCM over Rijndael-256). Native Rust port of `src/wgcm` of
//! libnewciphers.
//!
//! **PROVISIONAL - not a NIST-specified construction, no NIST test vectors exist.** NIST's
//! SP 800-38D Rev. 1 second pre-draft call for comments only proposes wGCM; it does not fix
//! the polynomial, the bit/byte order, J0, the counter increment or the length encoding. The
//! respondents' concrete proposals are offered here as named [`Profile`]s that differ only in
//! the 256-bit hash. Ciphertexts will not interoperate with a future NIST wGCM unless NIST
//! makes the same choices. Do not use for production data.
//!
//! Common to all profiles: key 32 bytes; IV exactly 24 bytes; `H = E_K(0^256)`;
//! `J0 = IV || [1]_64`; counter = low 64 bits of the block, big-endian, incremented mod 2^64;
//! the first data block uses `inc_64(J0)`; `S = HASH_H(A || 0^v || C || 0^u || lenblock)`;
//! `T` = first `t` bytes of `E_K(J0) xor S`; `t` in {16, 24, 32} bytes.
//!
//! * [`Profile::Wghash`] (default): f = x^256 + x^10 + x^5 + x^2 + 1, SP 800-38D GCM bit
//!   order, `Y <- (Y ^ X) * H`, lenblock = `[bits(A)]_128 || [bits(C)]_128` big-endian.
//! * [`Profile::Dggp`]: Degabriele-Gilcher-Govinden-Paterson "Classical Polynomial 256": same
//!   f, little-endian blocks, lenblock = `LE128(bits(A)) || LE128(bits(C))`.
//! * [`Profile::Avanzi`]: p = x^256 + x^254 + x^251 + x^246 + 1 in a POLYVAL-like Montgomery
//!   representation, `Y <- (Y ^ X) * H * x^-256`; lenblock as DGGP.
//!
//! # Constant time
//! Rijndael-256 is the table-free `nc_rijndael256`. Every GF(2^256) multiplication is a fixed
//! 256-iteration shift/reduce loop driven by masks (no tables, no branches on H or data); the
//! masks pass through `nc_common::ct::value_barrier_u64` so that the optimizer does not turn
//! `z ^= m & y` into a branch. The tag comparison has no early exit and declassifies only the
//! one-bit verdict. The Rust port has not been checked with Valgrind or dudect.
//!
//! ```
//! use nc_wgcm::*;
//! let key = [3u8; KEYBYTES];
//! let mut ivgen = IvGen::init_deterministic(&[0u8; FIXEDBYTES]);
//! let iv = ivgen.next().unwrap();
//! let mut ct = [0u8; 5];
//! let mut tag = [0u8; 16];
//! wgcm_encrypt(&key, &iv, b"header", b"hello", &mut ct, &mut tag).unwrap();
//! let mut pt = [0u8; 5];
//! wgcm_decrypt(&key, &iv, b"header", &ct, &mut pt, &tag).unwrap();
//! assert_eq!(&pt, b"hello");
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use nc_common::ct::{memzero, value_barrier_u32, value_barrier_u64, wipe};
use nc_common::{randombytes, NcError};
use nc_rijndael256::Rijndael256;

/// Marks the whole module as provisional (as in the C header).
pub const PROVISIONAL: bool = true;
/// Key size in bytes.
pub const KEYBYTES: usize = 32;
/// IV size in bytes (192-bit IV, the NIST pre-draft default).
pub const NONCEBYTES: usize = 24;
/// Block size in bytes.
pub const BLOCKBYTES: usize = 32;
/// Largest tag; the allowed tag lengths are 16, 24 and 32 bytes.
pub const MAXTAGBYTES: usize = 32;
/// Deterministic IV: size of the fixed field (96 bits).
pub const FIXEDBYTES: usize = 12;
/// Deterministic IV: size of the invocation field (96 bits).
pub const INVOCBYTES: usize = 12;

/// `NC_WGCM_PROFILE_WGHASH`.
pub const PROFILE_WGHASH: i32 = 0;
/// `NC_WGCM_PROFILE_DGGP`.
pub const PROFILE_DGGP: i32 = 1;
/// `NC_WGCM_PROFILE_AVANZI`.
pub const PROFILE_AVANZI: i32 = 2;
/// `NC_WGCM_PROFILE_DEFAULT`.
pub const PROFILE_DEFAULT: i32 = PROFILE_WGHASH;

/// Plaintext/ciphertext: at most 2^64 - 2 blocks (64-bit counter; J0 uses the value 1).
pub const MAX_PT_BLOCKS: u64 = 0xFFFF_FFFF_FFFF_FFFE;
/// Associated data: at most 2^64 - 1 blocks.
pub const MAX_AAD_BLOCKS: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Invocations per key: at most 2^64 - 1, enforced by [`IvGen`].
pub const MAX_INVOCATIONS: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Which 256-bit polynomial hash wGCM uses (field, bit/byte order, multiplication, length
/// block). See the crate documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Direct generalisation of the SP 800-38D GHASH (the default).
    Wghash,
    /// Degabriele-Gilcher-Govinden-Paterson "Classical Polynomial 256".
    Dggp,
    /// Avanzi's POLYVAL-like hash over the reciprocal polynomial.
    Avanzi,
}

impl Profile {
    /// The default profile ([`Profile::Wghash`]).
    pub const DEFAULT: Profile = Profile::Wghash;

    /// Converts the integer profile identifier of the C API (`NC_WGCM_PROFILE_*`); an unknown
    /// value gives [`NcError::InvalidInput`].
    pub fn from_id(id: i32) -> Result<Profile, NcError> {
        match id {
            PROFILE_WGHASH => Ok(Profile::Wghash),
            PROFILE_DGGP => Ok(Profile::Dggp),
            PROFILE_AVANZI => Ok(Profile::Avanzi),
            _ => Err(NcError::InvalidInput),
        }
    }

    /// The integer identifier of the C API.
    pub fn id(self) -> i32 {
        match self {
            Profile::Wghash => PROFILE_WGHASH,
            Profile::Dggp => PROFILE_DGGP,
            Profile::Avanzi => PROFILE_AVANZI,
        }
    }
}

impl Default for Profile {
    fn default() -> Self {
        Profile::DEFAULT
    }
}

/// 256-bit field element as four 64-bit words.
///  WGHASH profile: `w[0]` holds bits 0..63 of the GCM bit string (bit 0 = MSB of byte 0 =
///                  coefficient of x^0), big-endian loads, i.e. SP 800-38D reflected order.
///  DGGP / AVANZI:  little-endian integer, `w[0]` = bytes 0..7 (LE), bit i = coefficient of x^i.
type Fe = [u64; 4];

fn load(profile: Profile, b: &[u8]) -> Fe {
    let mut r = [0u64; 4];
    for (i, w) in r.iter_mut().enumerate() {
        let x: [u8; 8] = b[8 * i..8 * i + 8].try_into().expect("8 bytes");
        // public: the profile is a public parameter
        *w = if profile == Profile::Wghash {
            u64::from_be_bytes(x)
        } else {
            u64::from_le_bytes(x)
        };
    }
    r
}

fn store(profile: Profile, b: &mut [u8; 32], a: &Fe) {
    for (i, w) in a.iter().enumerate() {
        let x = if profile == Profile::Wghash {
            w.to_be_bytes()
        } else {
            w.to_le_bytes()
        };
        b[8 * i..8 * i + 8].copy_from_slice(&x);
    }
}

/// All-ones if the lowest bit of `bit` is 1, zero otherwise; the value is hidden from the
/// optimizer so that `z ^= mask & y` stays a masked operation and is not compiled into a branch
/// on a secret bit.
#[inline(always)]
fn mask(bit: u64) -> u64 {
    value_barrier_u64(0u64.wrapping_sub(bit & 1))
}

/// WGHASH: X * Y mod f, f = x^256 + x^10 + x^5 + x^2 + 1, GCM bit order (SP 800-38D
/// Algorithm 1 with R = 1 + x^2 + x^5 + x^10 -> bits 0,2,5,10 -> 0xA420 0000 ...).
fn mul_gcm(x: &Fe, y: &Fe) -> Fe {
    let mut z = [0u64; 4];
    let mut v = *y;
    for i in 0..256 {
        let m = mask(x[i >> 6] >> (63 - (i & 63)));
        let lsb = mask(v[3]);
        z[0] ^= m & v[0];
        z[1] ^= m & v[1];
        z[2] ^= m & v[2];
        z[3] ^= m & v[3];
        v[3] = (v[3] >> 1) | (v[2] << 63);
        v[2] = (v[2] >> 1) | (v[1] << 63);
        v[1] = (v[1] >> 1) | (v[0] << 63);
        v[0] = (v[0] >> 1) ^ (lsb & 0xA420000000000000);
    }
    wipe(&mut v);
    z
}

/// DGGP: X * Y mod f in the plain little-endian representation (bit i = x^i).
/// Horner over the bits of X from x^255 down: Z <- Z*x mod f, then Z ^= x_i * Y.
fn mul_le(x: &Fe, y: &Fe) -> Fe {
    let mut z = [0u64; 4];
    for i in (0..256).rev() {
        let top = mask(z[3] >> 63);
        let m = mask(x[i >> 6] >> (i & 63));
        z[3] = (z[3] << 1) | (z[2] >> 63);
        z[2] = (z[2] << 1) | (z[1] >> 63);
        z[1] = (z[1] << 1) | (z[0] >> 63);
        z[0] = (z[0] << 1) ^ (top & 0x425); // x^256 = x^10 + x^5 + x^2 + 1
        z[0] ^= m & y[0];
        z[1] ^= m & y[1];
        z[2] ^= m & y[2];
        z[3] ^= m & y[3];
    }
    z
}

/// The word-3 part of p = x^256 + x^254 + x^251 + x^246 + 1 (without x^256 and 1).
const P_W3: u64 = (1 << (254 - 192)) | (1 << (251 - 192)) | (1 << (246 - 192));

/// AVANZI: POLYVAL-style dot(X, Y) = X * Y * x^-256 mod p, little-endian representation.
/// Bit-serial Montgomery: for i = 0..255 { Z ^= x_i * Y; Z <- Z * x^-1 mod p (add p if Z is
/// odd, then shift right) }.
fn mul_mont(x: &Fe, y: &Fe) -> Fe {
    let mut z = [0u64; 4];
    for i in 0..256 {
        let m = mask(x[i >> 6] >> (i & 63));
        z[0] ^= m & y[0];
        z[1] ^= m & y[1];
        z[2] ^= m & y[2];
        z[3] ^= m & y[3];
        let odd = mask(z[0]);
        z[0] ^= odd & 1; // + p: constant term ...
        z[3] ^= odd & P_W3; // ... x^246, x^251, x^254
        z[0] = (z[0] >> 1) | (z[1] << 63);
        z[1] = (z[1] >> 1) | (z[2] << 63);
        z[2] = (z[2] >> 1) | (z[3] << 63);
        z[3] = (z[3] >> 1) | (odd & 0x8000000000000000); // x^256 / x = x^255
    }
    z
}

struct Ghash {
    h: Fe,
    y: Fe,
    profile: Profile,
}

impl Ghash {
    fn new(profile: Profile, h: &[u8; 32]) -> Ghash {
        Ghash {
            h: load(profile, h),
            y: [0; 4],
            profile,
        }
    }

    fn block(&mut self, b: &[u8]) {
        let mut x = load(self.profile, b);
        for (xw, yw) in x.iter_mut().zip(self.y.iter()) {
            *xw ^= yw;
        }
        // public: the profile is a public parameter
        self.y = match self.profile {
            Profile::Dggp => mul_le(&x, &self.h),
            Profile::Avanzi => mul_mont(&x, &self.h),
            Profile::Wghash => mul_gcm(&x, &self.h),
        };
        wipe(&mut x);
    }

    /// Absorbs `d`, zero-padded to whole blocks.
    fn data(&mut self, d: &[u8]) {
        let mut chunks = d.chunks_exact(32);
        for c in &mut chunks {
            self.block(c);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut blk = [0u8; 32];
            blk[..rem.len()].copy_from_slice(rem);
            self.block(&blk);
            memzero(&mut blk);
        }
    }
}

impl Drop for Ghash {
    fn drop(&mut self) {
        wipe(&mut self.h);
        wipe(&mut self.y);
    }
}

fn nblocks(n: u64) -> u64 {
    n / 32 + (n % 32 != 0) as u64
}

/// Length limits (see the constants). Public values only. On hosts with a 64-bit `usize` these
/// limits are unreachable by construction; the check is kept as in the C code.
fn lengths_ok(aadlen: u64, len: u64) -> bool {
    let (cb, ab) = (nblocks(len), nblocks(aadlen));
    if cb > MAX_PT_BLOCKS {
        return false; // J0 uses 1, data 2 .. 2^64-1
    }
    if ab > u64::MAX - cb {
        return false; // ab + cb + 1 <= 2^64
    }
    true
}

fn taglen_ok(t: usize) -> bool {
    t == 16 || t == 24 || t == 32
}

/// GCTR from inc64(J0); J0 = IV || [1]_64 (big-endian counter in all profiles). Four counter
/// blocks per pass of the bitsliced cipher. The counter cannot wrap: `lengths_ok` limits the
/// data to 2^64 - 2 blocks.
fn gctr(ctx: &Rijndael256, iv: &[u8], data: &mut [u8]) {
    let mut ks = [0u8; 4 * 32];
    let mut ctr: u64 = 2;
    for chunk in data.chunks_mut(4 * 32) {
        let nb = chunk.len().div_ceil(32);
        for cb in ks[..32 * nb].chunks_exact_mut(32) {
            cb[..24].copy_from_slice(iv);
            cb[24..].copy_from_slice(&ctr.to_be_bytes());
            ctr = ctr.wrapping_add(1);
        }
        ctx.encrypt_blocks(&mut ks[..32 * nb]);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
    }
    memzero(&mut ks);
}

/// Absorbs the ciphertext and the length block and returns the full 32-byte tag value
/// `E_K(J0) ^ S`.
fn finish_tag(
    profile: Profile,
    ctx: &Rijndael256,
    g: &mut Ghash,
    iv: &[u8],
    aadlen: usize,
    c: &[u8],
) -> [u8; 32] {
    g.data(c);
    // length block, bit lengths: WGHASH [len(A)]_128 || [len(C)]_128 big-endian;
    // DGGP/AVANZI LE128(len(A)) || LE128(len(C))
    let abits = (aadlen as u128) << 3;
    let cbits = (c.len() as u128) << 3;
    let mut blk = [0u8; 32];
    if profile == Profile::Wghash {
        blk[..16].copy_from_slice(&abits.to_be_bytes());
        blk[16..].copy_from_slice(&cbits.to_be_bytes());
    } else {
        blk[..16].copy_from_slice(&abits.to_le_bytes());
        blk[16..].copy_from_slice(&cbits.to_le_bytes());
    }
    g.block(&blk);

    let mut j0 = [0u8; 32];
    j0[..24].copy_from_slice(iv);
    j0[31] = 1;
    ctx.encrypt_block(&mut j0); // E_K(J0)
    store(profile, &mut blk, &g.y);
    let mut fulltag = [0u8; 32];
    for j in 0..32 {
        fulltag[j] = j0[j] ^ blk[j];
    }
    memzero(&mut blk);
    memzero(&mut j0);
    fulltag
}

/// Common core, in place.
/// `tag == None` (encryption): `data` = plaintext, becomes the ciphertext; the hash runs over
/// the result; returns the full 32-byte tag value `E_K(J0) ^ S`.
/// `tag == Some(t)` (decryption): `data` = ciphertext. The hash runs over it and the first
/// `t.len()` bytes of the tag value are compared with `t` BEFORE any keystream is applied: on a
/// mismatch the result is [`NcError::VerificationFailed`] and `data` has not been touched, so
/// unverified plaintext never exists in the caller's buffer.
fn core(
    profile: Profile,
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: Option<&[u8]>,
) -> Result<[u8; 32], NcError> {
    if key.len() != KEYBYTES || iv.len() != NONCEBYTES {
        return Err(NcError::InvalidLength);
    }
    if !lengths_ok(aad.len() as u64, data.len() as u64) {
        return Err(NcError::InvalidLength);
    }
    let ctx = Rijndael256::new(key)?;

    let mut blk = [0u8; 32];
    ctx.encrypt_block(&mut blk); // H = E_K(0^256)
    let mut g = Ghash::new(profile, &blk);
    memzero(&mut blk);
    g.data(aad);

    match tag {
        None => {
            gctr(&ctx, iv, data);
            Ok(finish_tag(profile, &ctx, &mut g, iv, aad.len(), data))
        }
        Some(t) => {
            let mut full = finish_tag(profile, &ctx, &mut g, iv, aad.len(), data);
            let mut diff = 0u8;
            for (a, b) in full.iter().zip(t.iter()) {
                diff |= a ^ b;
            }
            memzero(&mut full);
            // The comparison above is constant time (no early exit). Reduce diff to one bit
            // without branching, then declassify only that bit.
            let ok = value_barrier_u32((diff as u32).wrapping_sub(1) >> 8) & 1;
            // public: accept/reject is public by design (it is the return value)
            if ok != 1 {
                return Err(NcError::VerificationFailed);
            }
            gctr(&ctx, iv, data);
            Ok([0u8; 32])
        }
    }
}

/// Encrypts `data` in place with an explicit profile and writes the tag (`tag.len()` must be
/// 16, 24 or 32). On error nothing is written.
pub fn wgcm_encrypt_profile_in_place(
    profile: Profile,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &mut [u8],
) -> Result<(), NcError> {
    if !taglen_ok(tag.len()) {
        return Err(NcError::InvalidLength);
    }
    let mut full = core(profile, key, nonce, aad, data, None)?;
    tag.copy_from_slice(&full[..tag.len()]);
    memzero(&mut full);
    Ok(())
}

/// Verifies the tag and decrypts `data` in place with an explicit profile. The tag is checked
/// before anything is decrypted. On a tag mismatch ([`NcError::VerificationFailed`]) or invalid
/// parameters ([`NcError::InvalidLength`]) the buffer is zeroed, as in the C library.
pub fn wgcm_decrypt_profile_in_place(
    profile: Profile,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), NcError> {
    let rc = if taglen_ok(tag.len()) {
        core(profile, key, nonce, aad, data, Some(tag)).map(|_| ())
    } else {
        Err(NcError::InvalidLength)
    };
    if rc.is_err() {
        memzero(data);
    }
    rc
}

/// `nc_wgcm_encrypt_profile`: encrypts `pt` into `ct` (same length) and writes the tag
/// (`tag.len()` = 16, 24 or 32 bytes). Key 32 bytes, nonce 24 bytes; anything else gives
/// [`NcError::InvalidLength`].
pub fn wgcm_encrypt_profile(
    profile: Profile,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
    ct: &mut [u8],
    tag: &mut [u8],
) -> Result<(), NcError> {
    if pt.len() != ct.len()
        || !taglen_ok(tag.len())
        || key.len() != KEYBYTES
        || nonce.len() != NONCEBYTES
    {
        return Err(NcError::InvalidLength);
    }
    ct.copy_from_slice(pt);
    let r = wgcm_encrypt_profile_in_place(profile, key, nonce, aad, ct, tag);
    if r.is_err() {
        memzero(ct);
    }
    r
}

/// `nc_wgcm_decrypt_profile`: verifies the tag and decrypts `ct` into `pt` (same length).
/// On a tag mismatch ([`NcError::VerificationFailed`]) or invalid parameters
/// ([`NcError::InvalidLength`]) `pt` is zeroed.
pub fn wgcm_decrypt_profile(
    profile: Profile,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
    pt: &mut [u8],
    tag: &[u8],
) -> Result<(), NcError> {
    if pt.len() != ct.len() {
        memzero(pt);
        return Err(NcError::InvalidLength);
    }
    pt.copy_from_slice(ct);
    wgcm_decrypt_profile_in_place(profile, key, nonce, aad, pt, tag)
}

/// `nc_wgcm_encrypt`: [`wgcm_encrypt_profile`] with the default profile (WGHASH).
pub fn wgcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
    ct: &mut [u8],
    tag: &mut [u8],
) -> Result<(), NcError> {
    wgcm_encrypt_profile(Profile::DEFAULT, key, nonce, aad, pt, ct, tag)
}

/// `nc_wgcm_decrypt`: [`wgcm_decrypt_profile`] with the default profile (WGHASH).
pub fn wgcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
    pt: &mut [u8],
    tag: &[u8],
) -> Result<(), NcError> {
    wgcm_decrypt_profile(Profile::DEFAULT, key, nonce, aad, ct, pt, tag)
}

/// `nc_wgcm_hash`: the profile's raw 256-bit polynomial hash, `Y_0 = 0`,
/// `Y_i = mul(Y_{i-1} ^ X_i, H)` over whole 32-byte blocks (no padding, no length block).
/// Exposed for testing and interoperability experiments (it reproduces the Nath-Sarkar
/// Poly-256 / Polyval-256 vectors). `blocks.len()` must be a multiple of 32.
pub fn wgcm_hash(profile: Profile, h: &[u8; 32], blocks: &[u8]) -> Result<[u8; 32], NcError> {
    if blocks.len() % 32 != 0 {
        return Err(NcError::InvalidLength);
    }
    let mut g = Ghash::new(profile, h);
    for b in blocks.chunks_exact(32) {
        g.block(b);
    }
    let mut out = [0u8; 32];
    store(profile, &mut out, &g.y);
    Ok(out)
}

/// IV generator (SP 800-38D Sec. 8.2 style, wGCM pre-draft sizes), `nc_wgcm_ivgen`. Use one
/// generator per key.
///
/// * deterministic: IV = fixed (96 bits) || invocation (96-bit big-endian integer counter,
///   starting at 0, incremented by 1 per IV);
/// * random: IV = 192 bits from `nc_common::randombytes` (no free field).
///
/// Both refuse once [`MAX_INVOCATIONS`] IVs were issued.
#[derive(Debug, Clone)]
pub struct IvGen {
    /// The fixed field of a deterministic generator (zero for a random one).
    pub fixed: [u8; FIXEDBYTES],
    /// IVs issued so far = current invocation field value.
    pub count: u64,
    /// `false` = deterministic, `true` = random.
    pub random: bool,
}

impl IvGen {
    /// `nc_wgcm_ivgen_init_deterministic`.
    pub fn init_deterministic(fixed: &[u8; FIXEDBYTES]) -> IvGen {
        IvGen {
            fixed: *fixed,
            count: 0,
            random: false,
        }
    }

    /// `nc_wgcm_ivgen_init_random`.
    pub fn init_random() -> IvGen {
        IvGen {
            fixed: [0; FIXEDBYTES],
            count: 0,
            random: true,
        }
    }

    /// `nc_wgcm_ivgen_next`: the next IV. Fails with [`NcError::InvalidInput`] once the
    /// per-key invocation limit is reached, and with [`NcError::Rng`] if the system RNG fails;
    /// no IV is returned in either case.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<[u8; NONCEBYTES], NcError> {
        if self.count == MAX_INVOCATIONS {
            return Err(NcError::InvalidInput); // per-key invocation limit
        }
        let mut iv = [0u8; NONCEBYTES];
        if self.random {
            randombytes(&mut iv)?;
        } else {
            iv[..FIXEDBYTES].copy_from_slice(&self.fixed);
            // 96-bit big-endian invocation field; the count has at most 64 bits
            iv[FIXEDBYTES + 4..].copy_from_slice(&self.count.to_be_bytes());
        }
        self.count += 1;
        Ok(iv)
    }
}

/// `nc_wgcm_ivgen_init_deterministic` as a free function.
pub fn wgcm_ivgen_init_deterministic(fixed: &[u8; FIXEDBYTES]) -> IvGen {
    IvGen::init_deterministic(fixed)
}

/// `nc_wgcm_ivgen_init_random` as a free function.
pub fn wgcm_ivgen_init_random() -> IvGen {
    IvGen::init_random()
}

/// `nc_wgcm_ivgen_next` as a free function.
pub fn wgcm_ivgen_next(g: &mut IvGen) -> Result<[u8; NONCEBYTES], NcError> {
    g.next()
}
