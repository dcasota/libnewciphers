//! Arithmetic in GF(2^8) = GF(2)[x] / (x^8 + x^4 + x^3 + x + 1) (`upstream/ref/gf.c`),
//! primitive element alpha = 0x03.
//!
//! Constant time: the multiplication is a windowed carry-less multiplication in which the
//! window lookups are masked selections over all four entries (no secret index, no branch);
//! the selection masks pass through a value barrier like `CT_OPAQUE` in the C code.

use nc_common::ct::value_barrier_u32;

/// The primitive element alpha.
pub(crate) const GF_ALPHA: u16 = 0x03;

const PARAM_M: u32 = 8;

/// Reduces a polynomial of degree <= 14 modulo x^8 + x^4 + x^3 + x + 1.
fn gf_reduce(mut x: u16) -> u16 {
    // For deg(x) = 2 * (8 - 1) = 14, reduce twice to bring the degree below 8.
    for _ in 0..2 {
        let mut m = (x >> PARAM_M) as u64; // upper bits
        x &= (1 << PARAM_M) - 1; // lower bits
        x ^= m as u16; // tap 0
                       // taps 1, 3, 4 (distances 1, 2, 1)
        for dist in [1u32, 2, 1] {
            m <<= dist;
            x ^= m as u16;
        }
    }
    x
}

/// 0xFFFF if `window == i`, else 0; hidden from the optimizer.
#[inline(always)]
fn select_mask(window: u16, i: u32) -> u16 {
    let tmp2 = (window as u32).wrapping_sub(i);
    let m = 0u32.wrapping_sub(1 - ((tmp2 | tmp2.wrapping_neg()) >> 31));
    value_barrier_u32(m) as u16
}

/// Carry-less multiplication of two bytes; returns the 15-bit product.
fn gf_carryless_mul(a: u8, b: u8) -> u16 {
    let (a16, b16) = (a as u16, b as u16);
    let mut u = [0u16; 4];
    u[1] = b16 & 0x7f;
    u[2] = u[1] << 1;
    u[3] = u[2] ^ u[1];

    let mut g = 0u16;
    let w = a16 & 3;
    for (i, ui) in u.iter().enumerate() {
        g ^= ui & select_mask(w, i as u32);
    }
    let mut l = g;
    let mut h = 0u16;

    let mut i = 2u32;
    while i < 8 {
        g = 0;
        let w = (a16 >> i) & 3;
        for (j, uj) in u.iter().enumerate() {
            g ^= uj & select_mask(w, j as u32);
        }
        l ^= g << i;
        h ^= g >> (8 - i);
        i += 2;
    }

    let mask = 0u16.wrapping_sub((b16 >> 7) & 1);
    l ^= (a16 << 7) & mask;
    h ^= (a16 >> 1) & mask;
    // c[0] = (uint8_t)l, c[1] = (uint8_t)h
    (l & 0xff) ^ ((h & 0xff) << 8)
}

/// Multiplies two elements of GF(2^8) (only the low 8 bits of the arguments are used).
pub(crate) fn gf_mul(a: u16, b: u16) -> u16 {
    gf_reduce(gf_carryless_mul(a as u8, b as u8))
}

/// Squares an element of GF(2^8).
pub(crate) fn gf_square(a: u16) -> u16 {
    let mut b = a as u32;
    let mut s = b & 1;
    for i in 1..PARAM_M {
        b <<= 1;
        s ^= b & (1 << (2 * i));
    }
    gf_reduce(s as u16)
}

/// Inverse of an element of GF(2^8) as a^254 (0 maps to 0).
pub(crate) fn gf_inverse(a: u16) -> u16 {
    let mut inv = gf_square(a); // a^2
    let mut tmp1 = gf_mul(inv, a); // a^3
    inv = gf_square(inv); // a^4
    let tmp2 = gf_mul(inv, tmp1); // a^7
    tmp1 = gf_mul(inv, tmp2); // a^11
    inv = gf_mul(tmp1, inv); // a^15
    inv = gf_square(inv); // a^30
    inv = gf_square(inv); // a^60
    inv = gf_square(inv); // a^120
    inv = gf_mul(inv, tmp2); // a^127
    gf_square(inv) // a^254
}

/// The table `gf_exp` of the C code: alpha^i for i = 0..=257 (public values).
pub(crate) fn gf_exp_table() -> [u16; 258] {
    let mut exp = [0u16; 258];
    let mut elt = 1u16;
    for e in exp.iter_mut() {
        *e = elt;
        elt = gf_mul(elt, GF_ALPHA);
    }
    exp
}
