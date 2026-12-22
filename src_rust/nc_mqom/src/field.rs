//! Field arithmetic: GF(2) / GF(16) base fields, GF(256) / GF(256^2) extension fields.
//!
//! Extension-field elements are always held in a `u16`. GF(256^2) = GF(256)[X] / (X^2 + X + 32)
//! with the element `a1 * X + a0` stored as `(a1 << 8) | a0`; GF(256) is the subfield `a1 = 0`,
//! so one multiplication routine serves both extension fields. GF(256) uses the AES polynomial
//! x^8 + x^4 + x^3 + x + 1.
//!
//! Everything here is mask based (no tables, no secret-dependent branches), like the
//! `FIELDS_REF` backend of the C code.

use crate::params::Params;
use nc_common::ct::wipe;

/// A heap buffer of secret bytes, wiped on drop.
pub struct SecBytes(pub Vec<u8>);
impl SecBytes {
    pub fn new(len: usize) -> Self {
        SecBytes(vec![0u8; len])
    }
}
impl Drop for SecBytes {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}
impl std::ops::Deref for SecBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl std::ops::DerefMut for SecBytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// A heap buffer of secret extension-field elements, wiped on drop.
pub struct SecExt(pub Vec<u16>);
impl SecExt {
    pub fn new(len: usize) -> Self {
        SecExt(vec![0u16; len])
    }
}
impl Drop for SecExt {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}
impl std::ops::Deref for SecExt {
    type Target = [u16];
    fn deref(&self) -> &[u16] {
        &self.0
    }
}
impl std::ops::DerefMut for SecExt {
    fn deref_mut(&mut self) -> &mut [u16] {
        &mut self.0
    }
}

/// Multiplies each of the four byte lanes by x in GF(256).
#[inline(always)]
fn xtime4(v: u32) -> u32 {
    let msb = v & 0x8080_8080;
    let shifted = (v & 0x7f7f_7f7f) << 1;
    shifted ^ ((msb - (msb >> 7)) & 0x1b1b_1b1b)
}

/// Lane-wise GF(256) multiplication of four byte pairs (SWAR, constant time).
#[inline(always)]
fn gf256_mult4(x: u32, y: u32) -> u32 {
    let mut acc = 0u32;
    let mut a = x;
    for i in 0..8 {
        let mut m = (y >> i) & 0x0101_0101;
        m |= (m << 1) & 0xFEFE_FEFE;
        m |= (m << 2) & 0xFCFC_FCFC;
        m |= (m << 4) & 0xF0F0_F0F0;
        acc ^= a & m;
        a = xtime4(a);
    }
    acc
}

/// Multiplication in GF(256^2) (and, for operands below 256, in GF(256)).
#[inline]
pub fn ext_mul(a: u16, b: u16) -> u16 {
    let (a0, a1) = ((a & 0xff) as u32, (a >> 8) as u32);
    let (b0, b1) = ((b & 0xff) as u32, (b >> 8) as u32);
    let r = gf256_mult4(
        (a1 << 16) | (a0 << 8) | (a0 ^ a1),
        (b1 << 16) | (b0 << 8) | (b0 ^ b1),
    );
    let a1b1 = (r >> 16) & 0xff;
    let a0b0 = (r >> 8) & 0xff;
    let cross = r & 0xff;
    // a1b1 * 32 = a1b1 * x^5
    let t = xtime4(xtime4(xtime4(xtime4(xtime4(a1b1))))) & 0xff;
    let c0 = a0b0 ^ t;
    let c1 = a0b0 ^ cross;
    ((c1 << 8) | c0) as u16
}

/// Embeds a GF(16) element into GF(256) (branch-free).
#[inline]
fn gf16_lift(a: u8) -> u8 {
    let bit = |i: u8| 0u8.wrapping_sub((a >> i) & 1);
    (a & 1) ^ (bit(1) & 0xE0) ^ (bit(2) & 0x5D) ^ (bit(3) & 0xB0)
}

/// Returns element `i` of a packed base-field vector, embedded into the extension field.
/// The index is public; the value is handled without branches.
#[inline]
pub fn base_lift_at(p: &Params, v: &[u8], i: usize) -> u16 {
    if p.base_log == 1 {
        ((v[i / 8] >> (i % 8)) & 1) as u16
    } else {
        gf16_lift((v[i / 2] >> (4 * (i % 2))) & 0x0F) as u16
    }
}

/// Embeds a packed base-field vector of `num` elements into the extension field.
pub fn base_lift_vec(p: &Params, v: &[u8], num: usize) -> SecExt {
    let mut out = SecExt::new(num);
    for (i, o) in out.iter_mut().enumerate() {
        *o = base_lift_at(p, v, i);
    }
    out
}

/// Parses `out.len()` extension-field elements (little endian for GF(256^2)).
pub fn ext_parse(p: &Params, bytes: &[u8], out: &mut [u16]) {
    if p.ext_log == 8 {
        for (o, b) in out.iter_mut().zip(bytes) {
            *o = *b as u16;
        }
    } else {
        for (o, b) in out.iter_mut().zip(bytes.chunks_exact(2)) {
            *o = u16::from_le_bytes([b[0], b[1]]);
        }
    }
}

/// Serializes extension-field elements.
pub fn ext_serialize(p: &Params, elts: &[u16], out: &mut [u8]) {
    if p.ext_log == 8 {
        for (o, e) in out.iter_mut().zip(elts) {
            *o = *e as u8;
        }
    } else {
        for (o, e) in out.chunks_exact_mut(2).zip(elts) {
            o.copy_from_slice(&e.to_le_bytes());
        }
    }
}

/// Inner product of two extension-field vectors.
#[inline]
pub fn ext_dot(a: &[u16], b: &[u16]) -> u16 {
    let mut r = 0u16;
    for (x, y) in a.iter().zip(b) {
        r ^= ext_mul(*x, *y);
    }
    r
}

/// `y = A * v` for a lower-triangular n x n matrix stored row-major with n entries per row.
pub fn tri_inf_mat_mul(a: &[u16], v: &[u16], y: &mut [u16], n: usize) {
    for (i, yi) in y.iter_mut().enumerate().take(n) {
        *yi = ext_dot(&a[n * i..n * i + i + 1], &v[..i + 1]);
    }
}

/// The evaluation point of leaf `i`: its Gray code, read as an extension-field element.
#[inline]
pub fn evaluation_point(i: u16) -> u16 {
    i ^ (i >> 1)
}
