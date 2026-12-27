//! Secret and public inputs in the ranges the library produces or accepts. Every mapping is
//! branch-free and division-free, so that the driver itself adds no finding; every value of
//! the range is reachable, so that BINSEC considers all of them.
//!
//! The 0/1 masks go through `black_box`: without it rustc 1.100.1 compiles
//! `x - 9 * ((8 - x) >> 31)` to a conditional branch on x86-64 (first run of the workflow,
//! finding in `secret_eta_code`), which would be a finding of the driver, not of the library.

use crate::harness::{PrivateRng, PublicRng};
use crate::params::{Params, SEEDBYTES, TRBYTES};
use crate::poly::{Poly, Q, ZERO};
use core::hint::black_box;

/// One secret byte.
#[inline(always)]
pub fn secret_u8() -> u32 {
    crate::harness::__checkct_private_rand() as u32
}

/// The skEncode value `eta - c` of a coefficient `c` in `[-eta, eta]`: `0..=2 * eta`.
#[inline(always)]
pub fn secret_eta_code(eta: u32) -> u32 {
    if eta == 2 {
        let x = secret_u8() & 7; // 0..=7, 5..=7 folded onto 0..=2
        x - 5 * black_box(4u32.wrapping_sub(x) >> 31)
    } else {
        let x = secret_u8() & 15; // 0..=15, 9..=15 folded onto 0..=6
        x - 9 * black_box(8u32.wrapping_sub(x) >> 31)
    }
}

/// A secret polynomial with coefficients in `[-eta, eta]` (the output of RejBoundedPoly).
pub fn secret_eta_poly(eta: u32) -> Poly {
    let mut a = ZERO;
    for c in a.iter_mut() {
        *c = eta as i32 - secret_eta_code(eta) as i32;
    }
    a
}

/// A secret polynomial with coefficients in `[0, q)`.
pub fn secret_mod_q_poly() -> Poly {
    let mut a = ZERO;
    for c in a.iter_mut() {
        let x = (PrivateRng.next_u32() & 0x7f_ffff) as i32; // 0..2^23
        *c = x - (Q & black_box((Q - 1 - x) >> 31)); // minus q if x >= q
    }
    a
}

/// A secret polynomial with coefficients in `(-2^(D-1), 2^(D-1)]` (t0).
pub fn secret_t0_poly() -> Poly {
    let mut a = ZERO;
    for c in a.iter_mut() {
        *c = (1 << 12) - (PrivateRng.next_u32() & 0x1fff) as i32;
    }
    a
}

/// A secret polynomial with coefficients in `(-gamma1, gamma1]` (the output of ExpandMask).
pub fn secret_mask_poly(gamma1_bits: u32) -> Poly {
    let mut a = ZERO;
    let gamma1 = 1i32 << gamma1_bits;
    for c in a.iter_mut() {
        *c = gamma1 - (PrivateRng.next_u32() & ((2u32 << gamma1_bits) - 1)) as i32;
    }
    a
}

/// A public polynomial with small coefficients (`-1..=2`), standing for the challenge `c`.
/// SampleInBall itself is not run on a symbolic public input: its rejection loop would give
/// BINSEC an unbounded number of paths.
pub fn public_small_poly() -> Poly {
    let mut a = ZERO;
    for c in a.iter_mut() {
        *c = (PublicRng.next_u32() & 3) as i32 - 1;
    }
    a
}

/// The fixed public seed `rho` of the probes. A concrete value makes ExpandA a concrete
/// computation; a symbolic one would make its rejection loop a path explosion.
pub const RHO: [u8; SEEDBYTES] = [0x2a; SEEDBYTES];

/// A secret key in the FIPS 204 encoding `rho || K || tr || s1 || s2 || t0` with
/// - `rho` = [`RHO`] (public: it is the first field of the public key),
/// - `K` secret,
/// - `tr` public (it is `H(pk)`),
/// - `s1`, `s2` secret, every coefficient in `[-eta, eta]` (a key that passes the range check
///   of the signing functions; for another key the verdict of that check is the result),
/// - `t0` secret, any 13-bit value (every value is a valid encoding).
pub fn secret_key(p: &Params) -> Vec<u8> {
    let mut sk = vec![0u8; p.sk_bytes()];
    sk[..SEEDBYTES].copy_from_slice(&RHO);
    PrivateRng.fill_bytes(&mut sk[SEEDBYTES..2 * SEEDBYTES]);
    PublicRng.fill_bytes(&mut sk[2 * SEEDBYTES..2 * SEEDBYTES + TRBYTES]);
    let off_s = 2 * SEEDBYTES + TRBYTES;
    let s = &mut sk[off_s..off_s + (p.k + p.l) * p.eta_bytes()];
    if p.eta == 2 {
        // 8 values of 3 bits in 3 bytes
        for ch in s.chunks_exact_mut(3) {
            let mut v = 0u32;
            for j in 0..8 {
                v |= secret_eta_code(2) << (3 * j);
            }
            ch[0] = v as u8;
            ch[1] = (v >> 8) as u8;
            ch[2] = (v >> 16) as u8;
        }
    } else {
        for b in s.iter_mut() {
            *b = (secret_eta_code(4) | secret_eta_code(4) << 4) as u8;
        }
    }
    let off_t0 = off_s + (p.k + p.l) * p.eta_bytes();
    PrivateRng.fill_bytes(&mut sk[off_t0..]);
    debug_assert_eq!(sk.len(), off_t0 + p.k * 416);
    sk
}
