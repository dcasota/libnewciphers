//! Ed25519, Ed25519ctx and Ed25519ph (RFC 8032, January 2017): EdDSA on edwards25519.
//!
//! Native Rust port of `../../src/ed25519` (C API: `include/nc_ed25519.h`). Ed25519 is a
//! **classical** signature scheme: a quantum computer running Shor's algorithm recovers the
//! private key from the public key. It is not part of CNSA 2.0.
//!
//! Field arithmetic: the machine-verified code of the fiat-crypto project, the unchanged
//! files that `nc_x25519` vendors (`../nc_x25519/src/fiat/curve25519_64.rs` with `u128`
//! products on 64-bit targets, `curve25519_32.rs` with `u64` products elsewhere; MIT /
//! Apache-2.0 / BSD-1-Clause). They are compiled into this crate as private modules; there is
//! one copy of the files in the workspace. The group law (RFC 8032 Sec. 5.1.4), the scalar
//! multiplication, the arithmetic modulo the group order, the encodings and the API are
//! written for libnewciphers and mirror the C code.
//!
//! # The private key
//!
//! The private key is the 32-byte **seed** of RFC 8032 Sec. 5.1.5 (the `CurvePrivateKey` of
//! RFC 8410). The signing functions derive the secret scalar, the prefix and the public key
//! from it on every call; no function takes a public key next to the private key.
//!
//! # Verification rules
//!
//! The same as in C and Python (`include/nc_ed25519.h` has the full text). A signature
//! `R || S` on `M` under `A` is accepted iff: it is 64 bytes; `S < L`; `A` decodes strictly
//! (RFC 8032 Sec. 5.1.3: canonical y, on the curve, not "x = 0 with sign bit 1"); `A` is not of
//! small order; `R` decodes strictly and is not of small order; and the **cofactorless**
//! equation `[S]B = R + [k]A` holds. Signatures that only a cofactored verifier accepts are
//! rejected.
//!
//! # Constant time
//!
//! Same structure as the C code: 64 fixed 4-bit windows per scalar multiplication, the table
//! entry selected by reading all 16 entries under a mask (the mask passes through
//! `nc_common::ct::value_barrier_*`), complete addition and doubling formulas, 260 identical
//! steps for a reduction modulo L, fixed inversion chain, branch-free encoding. Secret
//! temporaries are wiped with `nc_common::ct::wipe` (best effort: safe Rust may leave moved
//! copies on the stack). Verification is variable time (public data). The Rust port has NOT
//! been checked with Valgrind or dudect.

#![forbid(unsafe_code)]

use nc_common::sha2::Sha512;
use nc_common::{randombytes, NcError};

/// The fiat-crypto field arithmetic: the unchanged upstream files vendored by `nc_x25519`
/// (see `../nc_x25519/src/fiat/README.md` for source, commit and hashes).
#[allow(dead_code, clippy::all, rustdoc::all, missing_docs)]
#[path = "../../nc_x25519/src/fiat/curve25519_32.rs"]
mod fiat_curve25519_32;
#[allow(dead_code, clippy::all, rustdoc::all, missing_docs)]
#[path = "../../nc_x25519/src/fiat/curve25519_64.rs"]
mod fiat_curve25519_64;

/// Size of a public key (an encoded point, RFC 8032 Sec. 5.1.2).
pub const PUBLICKEYBYTES: usize = 32;
/// Size of a private key (the seed of RFC 8032 Sec. 5.1.5).
pub const SECRETKEYBYTES: usize = 32;
/// Size of the seed argument of [`keypair_derand`].
pub const SEEDBYTES: usize = 32;
/// Size of a signature (`R || S`).
pub const BYTES: usize = 64;
/// Maximum length of a context (Ed25519ctx, Ed25519ph).
pub const CTX_MAXBYTES: usize = 255;

// Curve constants of RFC 8032 Sec. 5.1 as canonical little-endian byte strings (one set for
// both field implementations): 2d with d = -121665/121666, d, sqrt(-1) = 2^((p-1)/4), and the
// base point B = (BX, BY).
const ED_D: [u8; 32] = [
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
];
const ED_D2: [u8; 32] = [
    0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb, 0x56, 0xb1, 0x83, 0x82, 0x9a, 0x14, 0xe0, 0x00,
    0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80, 0x8e, 0x19, 0xe7, 0xfc, 0xdf, 0x56, 0xdc, 0xd9, 0x06, 0x24,
];
const ED_SQRTM1: [u8; 32] = [
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
];
const ED_BX: [u8; 32] = [
    0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7, 0x2c, 0x69,
    0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36, 0x69, 0x21,
];
const ED_BY: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// The group arithmetic, once per field implementation. The expansion site provides the
/// fiat-crypto functions and types (glob import), `Limb`, `LIMBS` and `barrier`.
///
/// Field elements are always kept "tight" (fiat-crypto bounds): every helper below ends with
/// a multiplication, a squaring or a carry. The C code feeds some loose sums directly into a
/// multiplication to save carries; the values are the same.
macro_rules! group_impl {
    () => {
        type Fe = fiat_25519_tight_field_element;
        type Loose = fiat_25519_loose_field_element;

        const FE0: Fe = fiat_25519_tight_field_element([0; LIMBS]);
        const L0: Loose = fiat_25519_loose_field_element([0; LIMBS]);

        #[inline]
        fn fe_one() -> Fe {
            let mut r = FE0;
            r.0[0] = 1;
            r
        }

        /// `s` must be below 2^255 (bit 255 clear).
        #[inline]
        fn fe_frombytes(s: &[u8; 32]) -> Fe {
            let mut r = FE0;
            fiat_25519_from_bytes(&mut r, s);
            r
        }

        /// The canonical encoding: fully reduced modulo p, no branch.
        #[inline]
        fn fe_tobytes(f: &Fe) -> [u8; 32] {
            let mut s = [0u8; 32];
            fiat_25519_to_bytes(&mut s, f);
            s
        }

        #[inline]
        fn fe_mul(f: &Fe, g: &Fe) -> Fe {
            let (mut lf, mut lg, mut r) = (L0, L0, FE0);
            fiat_25519_relax(&mut lf, f);
            fiat_25519_relax(&mut lg, g);
            fiat_25519_carry_mul(&mut r, &lf, &lg);
            r
        }

        #[inline]
        fn fe_sq(f: &Fe) -> Fe {
            let (mut lf, mut r) = (L0, FE0);
            fiat_25519_relax(&mut lf, f);
            fiat_25519_carry_square(&mut r, &lf);
            r
        }

        #[inline]
        fn fe_add(f: &Fe, g: &Fe) -> Fe {
            let (mut l, mut r) = (L0, FE0);
            fiat_25519_add(&mut l, f, g);
            fiat_25519_carry(&mut r, &l);
            r
        }

        #[inline]
        fn fe_sub(f: &Fe, g: &Fe) -> Fe {
            let (mut l, mut r) = (L0, FE0);
            fiat_25519_sub(&mut l, f, g);
            fiat_25519_carry(&mut r, &l);
            r
        }

        #[inline]
        fn fe_neg(f: &Fe) -> Fe {
            let (mut l, mut r) = (L0, FE0);
            fiat_25519_opp(&mut l, f);
            fiat_25519_carry(&mut r, &l);
            r
        }

        /// a^(2^n), n >= 1 (n is a public constant).
        fn fe_sqn(a: &Fe, n: usize) -> Fe {
            let mut r = fe_sq(a);
            for _ in 1..n {
                r = fe_sq(&r);
            }
            r
        }

        /// `(z^(2^250 - 1), z^11)`: the common part of the inversion and of the square-root
        /// exponentiation. Fixed chain (249 squarings, 10 multiplications), as in C.
        fn fe_pow_2_250_1(z: &Fe) -> (Fe, Fe) {
            let mut z2 = fe_sq(z); // 2
            let mut t = fe_sqn(&z2, 2); // 8
            let mut z9 = fe_mul(&t, z); // 9
            let z11 = fe_mul(&z9, &z2); // 11
            t = fe_sq(&z11); // 22
            let mut z_5_0 = fe_mul(&t, &z9); // 2^5 - 2^0
            t = fe_sqn(&z_5_0, 5); // 2^10 - 2^5
            let mut z_10_0 = fe_mul(&t, &z_5_0); // 2^10 - 2^0
            t = fe_sqn(&z_10_0, 10); // 2^20 - 2^10
            let mut z_20_0 = fe_mul(&t, &z_10_0); // 2^20 - 2^0
            t = fe_sqn(&z_20_0, 20); // 2^40 - 2^20
            t = fe_mul(&t, &z_20_0); // 2^40 - 2^0
            t = fe_sqn(&t, 10); // 2^50 - 2^10
            let mut z_50_0 = fe_mul(&t, &z_10_0); // 2^50 - 2^0
            t = fe_sqn(&z_50_0, 50); // 2^100 - 2^50
            let mut z_100_0 = fe_mul(&t, &z_50_0); // 2^100 - 2^0
            t = fe_sqn(&z_100_0, 100); // 2^200 - 2^100
            t = fe_mul(&t, &z_100_0); // 2^200 - 2^0
            t = fe_sqn(&t, 50); // 2^250 - 2^50
            let out = fe_mul(&t, &z_50_0); // 2^250 - 2^0
            for v in [
                &mut z2, &mut z9, &mut z_5_0, &mut z_10_0, &mut z_20_0, &mut z_50_0, &mut z_100_0,
                &mut t,
            ] {
                wipe(&mut v.0);
            }
            (out, z11)
        }

        /// z^(p-2) = z^(2^255 - 21): the inverse of z (0 for z = 0).
        fn fe_invert(z: &Fe) -> Fe {
            let (mut t, mut z11) = fe_pow_2_250_1(z);
            let mut u = fe_sqn(&t, 5); // 2^255 - 2^5
            let out = fe_mul(&u, &z11); // 2^255 - 21
            wipe(&mut t.0);
            wipe(&mut z11.0);
            wipe(&mut u.0);
            out
        }

        /// z^((p-5)/8) = z^(2^252 - 3).
        fn fe_pow22523(z: &Fe) -> Fe {
            let (t, _z11) = fe_pow_2_250_1(z);
            let u = fe_sqn(&t, 2); // 2^252 - 2^2
            fe_mul(&u, z) // 2^252 - 3
        }

        /// A point in extended homogeneous coordinates (X, Y, Z, T), x = X/Z, y = Y/Z,
        /// x*y = T/Z (RFC 8032 Sec. 5.1.4).
        #[derive(Clone, Copy)]
        struct Ge {
            x: Fe,
            y: Fe,
            z: Fe,
            t: Fe,
        }

        fn ge_wipe(p: &mut Ge) {
            wipe(&mut p.x.0);
            wipe(&mut p.y.0);
            wipe(&mut p.z.0);
            wipe(&mut p.t.0);
        }

        fn ge_identity() -> Ge {
            Ge { x: FE0, y: fe_one(), z: fe_one(), t: FE0 }
        }

        fn ge_base() -> Ge {
            let x = fe_frombytes(&crate::ED_BX);
            let y = fe_frombytes(&crate::ED_BY);
            Ge { x, y, z: fe_one(), t: fe_mul(&x, &y) }
        }

        /// p + q: the complete addition of RFC 8032 Sec. 5.1.4 (no exceptional case).
        fn ge_add(p: &Ge, q: &Ge, d2: &Fe) -> Ge {
            let mut a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x)); // A = (Y1-X1)*(Y2-X2)
            let mut b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x)); // B = (Y1+X1)*(Y2+X2)
            let mut c = fe_mul(&fe_mul(&p.t, &q.t), d2); // C = T1*2*d*T2
            let mut d = fe_mul(&p.z, &q.z);
            d = fe_add(&d, &d); // D = Z1*2*Z2
            let mut e = fe_sub(&b, &a); // E = B-A
            let mut f = fe_sub(&d, &c); // F = D-C
            let mut g = fe_add(&d, &c); // G = D+C
            let mut h = fe_add(&b, &a); // H = B+A
            let r = Ge {
                x: fe_mul(&e, &f), // X3 = E*F
                y: fe_mul(&g, &h), // Y3 = G*H
                z: fe_mul(&f, &g), // Z3 = F*G
                t: fe_mul(&e, &h), // T3 = E*H
            };
            for v in [&mut a, &mut b, &mut c, &mut d, &mut e, &mut f, &mut g, &mut h] {
                wipe(&mut v.0);
            }
            r
        }

        /// 2p: the doubling of RFC 8032 Sec. 5.1.4 (valid for every point).
        fn ge_double(p: &Ge) -> Ge {
            let mut a = fe_sq(&p.x); // A = X1^2
            let mut b = fe_sq(&p.y); // B = Y1^2
            let mut c = fe_sq(&p.z);
            c = fe_add(&c, &c); // C = 2*Z1^2
            let mut h = fe_add(&a, &b); // H = A+B
            let mut e = fe_sub(&h, &fe_sq(&fe_add(&p.x, &p.y))); // E = H-(X1+Y1)^2
            let mut g = fe_sub(&a, &b); // G = A-B
            let mut f = fe_add(&c, &g); // F = C+G
            let r = Ge {
                x: fe_mul(&e, &f), // X3 = E*F
                y: fe_mul(&g, &h), // Y3 = G*H
                z: fe_mul(&f, &g), // Z3 = F*G
                t: fe_mul(&e, &h), // T3 = E*H
            };
            for v in [&mut a, &mut b, &mut c, &mut e, &mut f, &mut g, &mut h] {
                wipe(&mut v.0);
            }
            r
        }

        fn ge_neg(p: &Ge) -> Ge {
            Ge { x: fe_neg(&p.x), y: p.y, z: p.z, t: fe_neg(&p.t) }
        }

        /// `tab[w]` for a SECRET index `w` in 0..=15: every entry is read, the wanted one is
        /// kept under a mask that passes through the value barrier. No memory access and no
        /// branch depends on `w`.
        fn ge_select(tab: &[Ge; 16], w: u32) -> Ge {
            let mut out = Ge { x: FE0, y: FE0, z: FE0, t: FE0 };
            for (j, e) in tab.iter().enumerate() {
                // x = j ^ w is in 0..=15: (x - 1) has bit 31 set exactly when x == 0
                let x = (j as u32) ^ w;
                let eq = (x.wrapping_sub(1) >> 31) as Limb;
                let mask = barrier(eq.wrapping_neg());
                for i in 0..LIMBS {
                    out.x.0[i] |= e.x.0[i] & mask;
                    out.y.0[i] |= e.y.0[i] & mask;
                    out.z.0[i] |= e.z.0[i] & mask;
                    out.t.0[i] |= e.t.0[i] & mask;
                }
            }
            out
        }

        /// `[s]P` for a 256-bit little-endian scalar (not reduced). `s` is SECRET: 64 windows
        /// of 4 bits from the top, each "4 doublings, 1 addition of the selected entry".
        fn ge_scalarmult(s: &[u8; 32], p: &Ge) -> Ge {
            let d2 = fe_frombytes(&crate::ED_D2);
            let mut tab = [ge_identity(); 16];
            tab[1] = *p;
            for i in 2..16 {
                tab[i] = ge_add(&tab[i - 1], p, &d2);
            }
            let mut acc = ge_identity();
            for i in (0..64usize).rev() {
                let w = ((s[i >> 1] >> ((i & 1) << 2)) & 15) as u32; // index i is public
                acc = ge_double(&acc);
                acc = ge_double(&acc);
                acc = ge_double(&acc);
                acc = ge_double(&acc);
                let mut sel = ge_select(&tab, w);
                acc = ge_add(&acc, &sel, &d2);
                ge_wipe(&mut sel);
            }
            let r = acc;
            for e in tab.iter_mut() {
                ge_wipe(e);
            }
            ge_wipe(&mut acc);
            r
        }

        /// Encoding of RFC 8032 Sec. 5.1.2. Constant time.
        fn ge_tobytes(p: &Ge) -> [u8; 32] {
            let mut zinv = fe_invert(&p.z);
            let mut x = fe_mul(&p.x, &zinv);
            let mut y = fe_mul(&p.y, &zinv);
            let mut s = fe_tobytes(&y);
            let mut xb = fe_tobytes(&x);
            s[31] ^= (xb[0] & 1) << 7;
            wipe(&mut zinv.0);
            wipe(&mut x.0);
            wipe(&mut y.0);
            wipe(&mut xb);
            s
        }

        // ---- the functions below serve verification only: PUBLIC data, VARIABLE time ----

        fn fe_equal_vartime(f: &Fe, g: &Fe) -> bool {
            fe_tobytes(f) == fe_tobytes(g)
        }

        /// Decoding of RFC 8032 Sec. 5.1.3, strictly: `None` if the y-coordinate is not below
        /// p, if no x-coordinate exists, or if x = 0 and the sign bit is 1.
        fn ge_frombytes_strict(s: &[u8; 32]) -> Option<Ge> {
            let sign = s[31] >> 7;
            let mut yb = *s;
            yb[31] &= 127;
            let y = fe_frombytes(&yb);
            if fe_tobytes(&y) != yb {
                return None; // y >= p
            }
            let d = fe_frombytes(&crate::ED_D);
            let one = fe_one();
            let y2 = fe_sq(&y);
            let u = fe_sub(&y2, &one); // u = y^2 - 1
            let v = fe_add(&fe_mul(&y2, &d), &one); // v = d*y^2 + 1
            let v3 = fe_mul(&fe_sq(&v), &v); // v^3
            let v7 = fe_mul(&fe_sq(&v3), &v); // v^7
            // candidate root x = u*v^3*(u*v^7)^((p-5)/8)
            let mut x = fe_mul(&fe_mul(&u, &v3), &fe_pow22523(&fe_mul(&u, &v7)));
            let vxx = fe_mul(&fe_sq(&x), &v); // v*x^2
            if !fe_equal_vartime(&vxx, &u) {
                if !fe_equal_vartime(&vxx, &fe_neg(&u)) {
                    return None; // not a square: no point with this y
                }
                x = fe_mul(&x, &fe_frombytes(&crate::ED_SQRTM1));
            }
            let xb = fe_tobytes(&x);
            if (xb[0] & 1) != sign {
                if xb == [0u8; 32] {
                    return None; // x = 0 with sign bit 1
                }
                x = fe_neg(&x);
            }
            Some(Ge { x, y, z: one, t: fe_mul(&x, &y) })
        }

        /// `true` if `[8]p` is the neutral element.
        fn ge_is_small_order(p: &Ge) -> bool {
            let q = ge_double(&ge_double(&ge_double(p)));
            fe_equal_vartime(&q.x, &FE0) && fe_equal_vartime(&q.y, &q.z)
        }

        /// The encoding of `[s]B`. `s` is secret; constant time.
        pub(crate) fn base_mult(s: &[u8; 32]) -> [u8; 32] {
            let mut p = ge_scalarmult(s, &ge_base());
            let out = ge_tobytes(&p);
            ge_wipe(&mut p);
            out
        }

        /// Rules 3 to 6 of the verification: `a` and `r` decode strictly and are not of small
        /// order, and `[s]B - [k]A` encodes to the bytes `r`. Public data, variable time.
        pub(crate) fn check_equation(a: &[u8; 32], r: &[u8; 32], s: &[u8; 32], k: &[u8; 32]) -> bool {
            let pa = match ge_frombytes_strict(a) {
                Some(p) if !ge_is_small_order(&p) => p,
                _ => return false,
            };
            match ge_frombytes_strict(r) {
                Some(p) if !ge_is_small_order(&p) => {}
                _ => return false,
            }
            let d2 = fe_frombytes(&crate::ED_D2);
            let sb = ge_scalarmult(s, &ge_base());
            let ka = ge_scalarmult(k, &ge_neg(&pa));
            ge_tobytes(&ge_add(&sb, &ka, &d2)) == *r
        }
    };
}

/// 5 limbs of 51 bits, `u128` products (64-bit targets).
#[allow(dead_code)]
mod fe64 {
    use crate::fiat_curve25519_64::*;
    use nc_common::ct::{value_barrier_u64 as barrier, wipe};
    type Limb = u64;
    const LIMBS: usize = 5;
    group_impl!();
}

/// 10 limbs of 25.5 bits, `u64` products (other targets).
#[allow(dead_code)]
mod fe32 {
    use crate::fiat_curve25519_32::*;
    use nc_common::ct::{value_barrier_u32 as barrier, wipe};
    type Limb = u32;
    const LIMBS: usize = 10;
    group_impl!();
}

/// The group operations EdDSA needs, on one of the two field implementations.
trait Group {
    fn base_mult(s: &[u8; 32]) -> [u8; 32];
    fn check_equation(a: &[u8; 32], r: &[u8; 32], s: &[u8; 32], k: &[u8; 32]) -> bool;
}

struct G64;
impl Group for G64 {
    fn base_mult(s: &[u8; 32]) -> [u8; 32] {
        fe64::base_mult(s)
    }
    fn check_equation(a: &[u8; 32], r: &[u8; 32], s: &[u8; 32], k: &[u8; 32]) -> bool {
        fe64::check_equation(a, r, s, k)
    }
}

struct G32;
impl Group for G32 {
    fn base_mult(s: &[u8; 32]) -> [u8; 32] {
        fe32::base_mult(s)
    }
    fn check_equation(a: &[u8; 32], r: &[u8; 32], s: &[u8; 32], k: &[u8; 32]) -> bool {
        fe32::check_equation(a, r, s, k)
    }
}

#[cfg(target_pointer_width = "64")]
type Native = G64;
#[cfg(not(target_pointer_width = "64"))]
type Native = G32;

// ---- scalars modulo L = 2^252 + 27742317777372353535851937790883648493 (8 limbs of 32 bits) ----

const SC_L: [u32; 8] = [
    0x5cf5_d3ed, 0x5812_631a, 0xa2f7_9cd6, 0x14de_f9de, 0x0000_0000, 0x0000_0000, 0x0000_0000,
    0x1000_0000,
];

/// `inp mod L` for a 512-bit little-endian value. Constant time: r starts as the top 252 bits
/// of the input (a value below 2^252 < L); then, for each of the remaining 260 bits from the
/// top, r = 2r + bit, L is subtracted and the difference is kept under a mask if it did not
/// borrow (the same steps as `sc_reduce512` in C).
fn sc_reduce512(inp: &[u8; 64]) -> [u32; 8] {
    let mut r = [0u32; 8];
    for j in 0..7 {
        // r = inp >> 260: bits 260 .. 511
        r[j] = (load32_le(&inp[32 + 4 * j..36 + 4 * j]) >> 4) | (load32_le(&inp[36 + 4 * j..40 + 4 * j]) << 28);
    }
    r[7] = load32_le(&inp[60..64]) >> 4;
    let mut t = [0u32; 8];
    for i in (0..260usize).rev() {
        let mut carry = ((inp[i >> 3] >> (i & 7)) & 1) as u32; // index i is public
        for limb in r.iter_mut() {
            let v = *limb;
            *limb = (v << 1) | carry;
            carry = v >> 31;
        }
        let mut borrow = 0u32;
        for j in 0..8 {
            let dd = (r[j] as u64).wrapping_sub(SC_L[j] as u64).wrapping_sub(borrow as u64);
            t[j] = dd as u32;
            borrow = (dd >> 63) as u32;
        }
        // all ones: r < L, keep r; zero: take r - L
        let keep = nc_common::ct::value_barrier_u32(borrow.wrapping_neg());
        for j in 0..8 {
            r[j] = (r[j] & keep) | (t[j] & !keep);
        }
    }
    nc_common::ct::wipe(&mut t);
    r
}

fn sc_tobytes(r: &[u32; 8]) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (c, w) in s.chunks_exact_mut(4).zip(r.iter()) {
        c.copy_from_slice(&w.to_le_bytes());
    }
    s
}

fn load32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// `(r + k*a) mod L`, with `k` and `r` reduced and `a` any 256-bit little-endian value.
/// Constant time: fixed 8x8 schoolbook multiplication, then [`sc_reduce512`].
fn sc_muladd(k: &[u32; 8], a: &[u8; 32], r: &[u32; 8]) -> [u8; 32] {
    let mut al = [0u32; 8];
    for (j, limb) in al.iter_mut().enumerate() {
        *limb = load32_le(&a[4 * j..4 * j + 4]);
    }
    let mut prod = [0u32; 16];
    for i in 0..8 {
        let mut carry = 0u64;
        for j in 0..8 {
            // (2^32-1)^2 + 2*(2^32-1) = 2^64 - 1: no overflow
            let t = (k[i] as u64) * (al[j] as u64) + (prod[i + j] as u64) + carry;
            prod[i + j] = t as u32;
            carry = t >> 32;
        }
        prod[i + 8] = carry as u32;
    }
    let mut carry = 0u64;
    for i in 0..16 {
        let add = if i < 8 { r[i] } else { 0 }; // i is public
        let t = (prod[i] as u64) + (add as u64) + carry;
        prod[i] = t as u32;
        carry = t >> 32;
    }
    let mut wide = [0u8; 64];
    for (c, w) in wide.chunks_exact_mut(4).zip(prod.iter()) {
        c.copy_from_slice(&w.to_le_bytes());
    }
    let mut s = sc_reduce512(&wide);
    let out = sc_tobytes(&s);
    nc_common::ct::wipe(&mut al);
    nc_common::ct::wipe(&mut prod);
    nc_common::ct::wipe(&mut s);
    nc_common::ct::memzero(&mut wide);
    out
}

/// `true` if the 256-bit little-endian value `s` is below L (S of a signature: public).
fn sc_is_canonical(s: &[u8; 32]) -> bool {
    let mut borrow = 0u64;
    for j in 0..8 {
        let dd = (load32_le(&s[4 * j..4 * j + 4]) as u64).wrapping_sub(SC_L[j] as u64).wrapping_sub(borrow);
        borrow = dd >> 63;
    }
    borrow == 1
}

// ---- EdDSA ----

/// Which scheme of RFC 8032 Sec. 5.1.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    /// Ed25519: dom2 is empty.
    Pure,
    /// Ed25519ctx: phflag = 0.
    Ctx,
    /// Ed25519ph: phflag = 1, the message is hashed with SHA-512 first.
    Ph,
}

/// dom2(phflag, ctx) of RFC 8032 Sec. 2 (empty for pure Ed25519). `ctx.len() <= 255` is
/// checked by the callers.
fn dom2(variant: Variant, ctx: &[u8]) -> Vec<u8> {
    let phflag = match variant {
        Variant::Pure => return Vec::new(),
        Variant::Ctx => 0u8,
        Variant::Ph => 1u8,
    };
    let mut d = Vec::with_capacity(34 + ctx.len());
    d.extend_from_slice(b"SigEd25519 no Ed25519 collisions");
    d.push(phflag);
    d.push(ctx.len() as u8);
    d.extend_from_slice(ctx);
    d
}

/// SHA-512 of the concatenation of the parts.
fn hash_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// RFC 8032 Sec. 5.1.5: `(s, prefix, pk)` from the seed; `s` is the pruned first half of
/// SHA-512(seed) as 32 little-endian bytes. Everything but `pk` is secret.
fn expand<G: Group>(seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut h = hash_parts(&[seed]);
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    let (mut scalar, mut prefix) = ([0u8; 32], [0u8; 32]);
    scalar.copy_from_slice(&h[..32]);
    prefix.copy_from_slice(&h[32..]);
    nc_common::ct::memzero(&mut h);
    let pk = G::base_mult(&scalar);
    (scalar, prefix, pk)
}

/// RFC 8032 Sec. 5.1.6 with a prepared dom2 string and PH(M) = `m`.
fn sign_core<G: Group>(m: &[u8], sk: &[u8; 32], dom: &[u8]) -> [u8; 64] {
    let (mut scalar, mut prefix, pk) = expand::<G>(sk);
    // r = SHA-512(dom2 || prefix || PH(M)) mod L
    let mut hash = hash_parts(&[dom, &prefix, m]);
    let mut r = sc_reduce512(&hash);
    let mut rb = sc_tobytes(&r);
    // R = [r]B
    let renc = G::base_mult(&rb);
    // k = SHA-512(dom2 || R || A || PH(M)) mod L
    nc_common::ct::memzero(&mut hash);
    hash = hash_parts(&[dom, &renc, &pk, m]);
    let mut k = sc_reduce512(&hash);
    // S = (r + k*s) mod L
    let s = sc_muladd(&k, &scalar, &r);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&renc);
    sig[32..].copy_from_slice(&s);
    nc_common::ct::memzero(&mut scalar);
    nc_common::ct::memzero(&mut prefix);
    nc_common::ct::memzero(&mut hash);
    nc_common::ct::memzero(&mut rb);
    nc_common::ct::wipe(&mut r);
    nc_common::ct::wipe(&mut k);
    sig
}

/// RFC 8032 Sec. 5.1.7 under the rules at the top of this file. Public data, variable time.
fn verify_core<G: Group>(sig: &[u8; 64], m: &[u8], pk: &[u8; 32], dom: &[u8]) -> bool {
    let (mut rbytes, mut sbytes) = ([0u8; 32], [0u8; 32]);
    rbytes.copy_from_slice(&sig[..32]);
    sbytes.copy_from_slice(&sig[32..]);
    if !sc_is_canonical(&sbytes) {
        return false; // rule 2: S >= L
    }
    let hash = hash_parts(&[dom, &rbytes, pk, m]);
    let k = sc_tobytes(&sc_reduce512(&hash));
    G::check_equation(pk, &rbytes, &sbytes, &k) // rules 3 to 6
}

fn arr32(x: &[u8]) -> Result<&[u8; 32], NcError> {
    x.try_into().map_err(|_| NcError::InvalidLength)
}

fn ctx_ok(variant: Variant, ctx: &[u8]) -> bool {
    ctx.len() <= CTX_MAXBYTES && !(variant == Variant::Ctx && ctx.is_empty())
}

fn sign_api<G: Group>(m: &[u8], ctx: &[u8], sk: &[u8], variant: Variant) -> Result<Vec<u8>, NcError> {
    let sk = arr32(sk)?;
    if !ctx_ok(variant, ctx) {
        return Err(NcError::InvalidLength);
    }
    let dom = dom2(variant, ctx);
    let sig = if variant == Variant::Ph {
        let mut ph = hash_parts(&[m]);
        let sig = sign_core::<G>(&ph, sk, &dom);
        nc_common::ct::memzero(&mut ph);
        sig
    } else {
        sign_core::<G>(m, sk, &dom)
    };
    Ok(sig.to_vec())
}

fn verify_api<G: Group>(sig: &[u8], m: &[u8], ctx: &[u8], pk: &[u8], variant: Variant) -> bool {
    let (sig, pk): (&[u8; 64], &[u8; 32]) = match (sig.try_into(), pk.try_into()) {
        (Ok(s), Ok(p)) => (s, p),
        _ => return false,
    };
    if !ctx_ok(variant, ctx) {
        return false;
    }
    let dom = dom2(variant, ctx);
    if variant == Variant::Ph {
        verify_core::<G>(sig, &hash_parts(&[m]), pk, &dom)
    } else {
        verify_core::<G>(sig, m, pk, &dom)
    }
}

/// The public key of the private key (seed) `sk` (RFC 8032 Sec. 5.1.5). Constant time with
/// respect to `sk`. `Err(NcError::InvalidLength)` unless `sk` is 32 bytes.
pub fn public_from_private(sk: &[u8]) -> Result<Vec<u8>, NcError> {
    let (mut scalar, mut prefix, pk) = expand::<Native>(arr32(sk)?);
    nc_common::ct::memzero(&mut scalar);
    nc_common::ct::memzero(&mut prefix);
    Ok(pk.to_vec())
}

/// `(pk, sk)` from a given 32-byte seed, without randomness: `sk` is the seed.
pub fn keypair_derand(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let pk = public_from_private(seed)?;
    Ok((pk, seed.to_vec()))
}

/// Generates a key pair `(pk, sk)`: `sk` is 32 bytes from `nc_common::randombytes` (the seed).
/// `Err(NcError::Rng)` if the random number generator fails.
pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let mut seed = [0u8; SEEDBYTES];
    if let Err(e) = randombytes(&mut seed) {
        nc_common::ct::memzero(&mut seed);
        return Err(e);
    }
    let r = keypair_derand(&seed);
    nc_common::ct::memzero(&mut seed);
    r
}

/// Ed25519 signature (64 bytes) of `msg` under the private key (seed) `sk`. Deterministic;
/// constant time with respect to `sk`. `Err(NcError::InvalidLength)` unless `sk` is 32 bytes.
pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    sign_api::<Native>(msg, &[], sk, Variant::Pure)
}

/// Verifies an Ed25519 signature under the rules described at the top of this crate.
/// `false` for a signature or public key of the wrong length. Variable time (public data).
pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    verify_api::<Native>(sig, msg, &[], pk, Variant::Pure)
}

/// Ed25519ctx signature: Ed25519 with a context of 1 to 255 bytes that both sides must use
/// (an empty or longer context gives `Err(NcError::InvalidLength)`).
pub fn sign_ctx(msg: &[u8], ctx: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    sign_api::<Native>(msg, ctx, sk, Variant::Ctx)
}

/// Verifies an Ed25519ctx signature (`false` for an empty or too long context).
pub fn verify_ctx(sig: &[u8], msg: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
    verify_api::<Native>(sig, msg, ctx, pk, Variant::Ctx)
}

/// Ed25519ph signature: `msg` is hashed with SHA-512 by this function and the digest is signed
/// with the context (0 to 255 bytes).
pub fn sign_ph(msg: &[u8], ctx: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    sign_api::<Native>(msg, ctx, sk, Variant::Ph)
}

/// Verifies an Ed25519ph signature of the message `msg` (hashed by this function).
pub fn verify_ph(sig: &[u8], msg: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
    verify_api::<Native>(sig, msg, ctx, pk, Variant::Ph)
}

/// Test access to both field implementations regardless of the target (not part of the API).
#[doc(hidden)]
pub mod test_backends {
    use super::{expand, sign_api, verify_api, Variant, G32, G64};
    use nc_common::NcError;

    /// Public key on the 64-bit field code (5 x 51-bit limbs).
    pub fn public_from_private_fe64(sk: &[u8; 32]) -> [u8; 32] {
        expand::<G64>(sk).2
    }
    /// Public key on the 32-bit field code (10 x 25.5-bit limbs).
    pub fn public_from_private_fe32(sk: &[u8; 32]) -> [u8; 32] {
        expand::<G32>(sk).2
    }
    /// Ed25519 signature on the 64-bit field code.
    pub fn sign_fe64(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
        sign_api::<G64>(msg, &[], sk, Variant::Pure)
    }
    /// Ed25519 signature on the 32-bit field code.
    pub fn sign_fe32(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
        sign_api::<G32>(msg, &[], sk, Variant::Pure)
    }
    /// Ed25519 verification on the 64-bit field code.
    pub fn verify_fe64(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
        verify_api::<G64>(sig, msg, &[], pk, Variant::Pure)
    }
    /// Ed25519 verification on the 32-bit field code.
    pub fn verify_fe32(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
        verify_api::<G32>(sig, msg, &[], pk, Variant::Pure)
    }
}
