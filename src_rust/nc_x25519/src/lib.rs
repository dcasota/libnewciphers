//! X25519 (RFC 7748, January 2016): Diffie-Hellman on Curve25519.
//!
//! Native Rust port of `../../src/x25519` (C API: `include/nc_x25519.h`). X25519 is the
//! **classical** half of the hybrid key exchanges of libnewciphers (X-Wing, X25519MLKEM768).
//! On its own it is broken by a quantum computer (Shor's algorithm).
//!
//! Field arithmetic: the machine-verified code of the fiat-crypto project, taken unchanged
//! (`src/fiat/curve25519_64.rs` with `u128` products on 64-bit targets,
//! `src/fiat/curve25519_32.rs` with `u64` products elsewhere; MIT / Apache-2.0 /
//! BSD-1-Clause, licence files next to them). The Montgomery ladder, the conditional swap,
//! the inversion chain and the API are written for libnewciphers and mirror the C code.
//!
//! # Which shared-secret function to call
//!
//! | Function | All-zero result (low-order peer key) |
//! |---|---|
//! | [`shared_secret`] | **rejected**: `Err(NcError::InvalidInput)`, nothing returned (RFC 7748 Sec. 6.1 check) |
//! | [`shared_secret_raw`] | **returned**: `Ok([0u8; 32])` |
//! | [`scalarmult`] | returned (`X25519(k, u)` of RFC 7748 Sec. 5; same computation as `_raw`) |
//! | [`check_nonzero`] | the check alone: `false` for 32 zero bytes |
//!
//! Use [`shared_secret`] for plain ECDH and wherever a protocol demands the check; use
//! [`shared_secret_raw`] only where a specification defines the shared secret as the bare
//! X25519 output.
//!
//! # Constant time
//!
//! Same structure as the C code: 255 ladder steps for every scalar, the scalar bit is used
//! only as the mask of a conditional swap (passed through `nc_common::ct::value_barrier_*`),
//! the inversion is a fixed chain of 254 squarings and 11 multiplications, the encoding is
//! the branch-free fiat-crypto `to_bytes`. Secret temporaries are wiped with
//! `nc_common::ct::wipe` (best effort: Rust may leave moved copies on the stack). The Rust
//! port has NOT been checked with Valgrind or dudect.

#![forbid(unsafe_code)]

use nc_common::{randombytes, NcError};

/// The fiat-crypto field arithmetic, unchanged upstream files (see `src/fiat/README.md`).
/// Excluded from rustfmt: the files must stay byte-identical to upstream (SHA-256 in that README).
#[rustfmt::skip]
#[allow(dead_code, clippy::all, rustdoc::all, missing_docs)]
mod fiat {
    pub mod curve25519_32;
    pub mod curve25519_64;
}

/// Size of a public key (a u-coordinate, little-endian).
pub const PUBLICKEYBYTES: usize = 32;
/// Size of a private key (32 random bytes, stored unclamped).
pub const SECRETKEYBYTES: usize = 32;
/// Size of a shared secret.
pub const BYTES: usize = 32;
/// Size of the scalar argument of [`scalarmult`].
pub const SCALARBYTES: usize = 32;

/// The ladder, once per field implementation. The expansion site provides:
/// the fiat-crypto functions and types (glob import), `Limb`, `LIMBS` and `barrier`.
macro_rules! ladder_impl {
    () => {
        type Tight = fiat_25519_tight_field_element;
        type Loose = fiat_25519_loose_field_element;
        // fiat-crypto bounds: carry_mul / carry_square / carry_scmul_121666 take loose (or,
        // through relax, tight) inputs and return tight outputs; add / sub take tight inputs
        // and return loose outputs. The two types keep the compiler checking that rule.

        const T0: Tight = fiat_25519_tight_field_element([0; LIMBS]);
        const L0: Loose = fiat_25519_loose_field_element([0; LIMBS]);

        /// Swap `a` and `b` if `swap == 1`, leave them if `swap == 0`; `swap` is secret.
        #[inline]
        fn cswap(a: &mut Tight, b: &mut Tight, swap: Limb) {
            // optimisation barrier on the mask, as X25519_CT_OPAQUE in the C code
            let mask = barrier(swap.wrapping_neg());
            for i in 0..LIMBS {
                let t = mask & (a.0[i] ^ b.0[i]);
                a.0[i] ^= t;
                b.0[i] ^= t;
            }
        }

        /// out = a * b for tight operands.
        #[inline]
        fn mul_t(out: &mut Tight, a: &Tight, b: &Tight, l1: &mut Loose, l2: &mut Loose) {
            fiat_25519_relax(l1, a);
            fiat_25519_relax(l2, b);
            fiat_25519_carry_mul(out, l1, l2);
        }

        /// x = x^(2^n) (n is a public constant).
        #[inline]
        fn sqn(x: &mut Tight, n: usize, l: &mut Loose) {
            for _ in 0..n {
                fiat_25519_relax(l, x);
                fiat_25519_carry_square(x, l);
            }
        }

        /// out = z^(p-2) = z^(2^255 - 21): the inverse, and 0 for z = 0. Fixed addition
        /// chain (254 squarings, 11 multiplications), the same as `fe_invert` in C.
        fn invert(out: &mut Tight, z: &Tight) {
            let (mut l1, mut l2) = (L0, L0);
            let (mut z9, mut z11) = (T0, T0);
            let (mut z_5_0, mut z_10_0, mut z_20_0, mut z_50_0, mut z_100_0) = (T0, T0, T0, T0, T0);
            let mut s = T0;

            let mut t = *z;
            sqn(&mut t, 1, &mut l1); // 2
            let mut z2 = t;
            sqn(&mut t, 2, &mut l1); // 8
            mul_t(&mut z9, &t, z, &mut l1, &mut l2); // 9
            mul_t(&mut z11, &z9, &z2, &mut l1, &mut l2); // 11
            t = z11;
            sqn(&mut t, 1, &mut l1); // 22
            mul_t(&mut z_5_0, &t, &z9, &mut l1, &mut l2); // 2^5 - 2^0
            t = z_5_0;
            sqn(&mut t, 5, &mut l1); // 2^10 - 2^5
            mul_t(&mut z_10_0, &t, &z_5_0, &mut l1, &mut l2); // 2^10 - 2^0
            t = z_10_0;
            sqn(&mut t, 10, &mut l1); // 2^20 - 2^10
            mul_t(&mut z_20_0, &t, &z_10_0, &mut l1, &mut l2); // 2^20 - 2^0
            t = z_20_0;
            sqn(&mut t, 20, &mut l1); // 2^40 - 2^20
            mul_t(&mut s, &t, &z_20_0, &mut l1, &mut l2); // 2^40 - 2^0
            sqn(&mut s, 10, &mut l1); // 2^50 - 2^10
            mul_t(&mut z_50_0, &s, &z_10_0, &mut l1, &mut l2); // 2^50 - 2^0
            t = z_50_0;
            sqn(&mut t, 50, &mut l1); // 2^100 - 2^50
            mul_t(&mut z_100_0, &t, &z_50_0, &mut l1, &mut l2); // 2^100 - 2^0
            t = z_100_0;
            sqn(&mut t, 100, &mut l1); // 2^200 - 2^100
            mul_t(&mut s, &t, &z_100_0, &mut l1, &mut l2); // 2^200 - 2^0
            sqn(&mut s, 50, &mut l1); // 2^250 - 2^50
            mul_t(&mut t, &s, &z_50_0, &mut l1, &mut l2); // 2^250 - 2^0
            sqn(&mut t, 5, &mut l1); // 2^255 - 2^5
            mul_t(out, &t, &z11, &mut l1, &mut l2); // 2^255 - 21

            for v in [
                &mut z2,
                &mut z9,
                &mut z11,
                &mut z_5_0,
                &mut z_10_0,
                &mut z_20_0,
                &mut z_50_0,
                &mut z_100_0,
                &mut s,
                &mut t,
            ] {
                wipe(&mut v.0);
            }
            wipe(&mut l1.0);
            wipe(&mut l2.0);
        }

        /// `X25519(k, u)` of RFC 7748 Sec. 5.
        pub(crate) fn scalarmult(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
            // decodeScalar25519: clamp a copy
            let mut e = *scalar;
            e[0] &= 248;
            e[31] &= 127;
            e[31] |= 64;

            // decodeUCoordinate: ignore bit 255. Values 2^255 - 19 .. 2^255 - 1 are valid
            // tight inputs of the field code and are reduced by it.
            let mut ub = *u;
            ub[31] &= 127;
            let mut x1t = T0;
            fiat_25519_from_bytes(&mut x1t, &ub);
            let mut x1 = L0;
            fiat_25519_relax(&mut x1, &x1t);

            let mut x2 = T0;
            x2.0[0] = 1; // x_2 = 1
            let mut z2 = T0; // z_2 = 0
            let mut x3 = x1t; // x_3 = u
            let mut z3 = T0;
            z3.0[0] = 1; // z_3 = 1

            let (mut a, mut b, mut c, mut d, mut ee, mut t) = (L0, L0, L0, L0, L0, L0);
            let (mut l1, mut l2) = (L0, L0);
            let (mut aa, mut bb, mut da, mut cb, mut tt) = (T0, T0, T0, T0, T0);
            let mut swap: Limb = 0;

            // For t = bits-1 down to 0 with bits = 255: always 255 steps
            for pos in (0..255usize).rev() {
                let k_t = ((e[pos >> 3] >> (pos & 7)) & 1) as Limb; // index is public
                swap ^= k_t;
                cswap(&mut x2, &mut x3, swap);
                cswap(&mut z2, &mut z3, swap);
                swap = k_t;

                fiat_25519_add(&mut a, &x2, &z2); // A  = x_2 + z_2
                fiat_25519_sub(&mut b, &x2, &z2); // B  = x_2 - z_2
                fiat_25519_add(&mut c, &x3, &z3); // C  = x_3 + z_3
                fiat_25519_sub(&mut d, &x3, &z3); // D  = x_3 - z_3
                fiat_25519_carry_square(&mut aa, &a); // AA = A^2
                fiat_25519_carry_square(&mut bb, &b); // BB = B^2
                fiat_25519_carry_mul(&mut da, &d, &a); // DA = D * A
                fiat_25519_carry_mul(&mut cb, &c, &b); // CB = C * B
                fiat_25519_add(&mut t, &da, &cb);
                fiat_25519_carry_square(&mut x3, &t); // x_3 = (DA + CB)^2
                fiat_25519_sub(&mut t, &da, &cb);
                fiat_25519_carry_square(&mut tt, &t);
                fiat_25519_relax(&mut l1, &tt);
                fiat_25519_carry_mul(&mut z3, &x1, &l1); // z_3 = x_1 * (DA - CB)^2
                fiat_25519_relax(&mut l1, &aa);
                fiat_25519_relax(&mut l2, &bb);
                fiat_25519_carry_mul(&mut x2, &l1, &l2); // x_2 = AA * BB
                fiat_25519_sub(&mut ee, &aa, &bb); // E  = AA - BB
                                                   // z_2 = E * (AA + 121665 * E) = E * (BB + 121666 * E)
                fiat_25519_carry_scmul_121666(&mut tt, &ee);
                fiat_25519_add(&mut t, &bb, &tt);
                fiat_25519_carry_mul(&mut z2, &ee, &t);
            }
            cswap(&mut x2, &mut x3, swap);
            cswap(&mut z2, &mut z3, swap);

            let mut zinv = T0;
            invert(&mut zinv, &z2);
            mul_t(&mut tt, &x2, &zinv, &mut l1, &mut l2); // x_2 * z_2^(p-2)
            let mut out = [0u8; 32];
            fiat_25519_to_bytes(&mut out, &tt); // canonical: fully reduced mod p

            wipe(&mut e);
            wipe(&mut ub);
            for v in [
                &mut x1t, &mut x2, &mut z2, &mut x3, &mut z3, &mut aa, &mut bb, &mut da, &mut cb,
                &mut tt, &mut zinv,
            ] {
                wipe(&mut v.0);
            }
            for v in [
                &mut x1, &mut a, &mut b, &mut c, &mut d, &mut ee, &mut t, &mut l1, &mut l2,
            ] {
                wipe(&mut v.0);
            }
            out
        }
    };
}

/// 5 limbs of 51 bits, `u128` products (64-bit targets).
#[allow(dead_code)]
mod fe64 {
    use crate::fiat::curve25519_64::*;
    use nc_common::ct::{value_barrier_u64 as barrier, wipe};
    type Limb = u64;
    const LIMBS: usize = 5;
    ladder_impl!();
}

/// 10 limbs of 25.5 bits, `u64` products (other targets).
#[allow(dead_code)]
mod fe32 {
    use crate::fiat::curve25519_32::*;
    use nc_common::ct::{value_barrier_u32 as barrier, wipe};
    type Limb = u32;
    const LIMBS: usize = 10;
    ladder_impl!();
}

#[cfg(not(target_pointer_width = "64"))]
use fe32::scalarmult as ladder;
#[cfg(target_pointer_width = "64")]
use fe64::scalarmult as ladder;

fn arr32(x: &[u8]) -> Result<&[u8; 32], NcError> {
    x.try_into().map_err(|_| NcError::InvalidLength)
}

/// 1 if `ss` is not all zero, 0 if it is; no branch, no early exit.
fn nonzero_bit(ss: &[u8; 32]) -> u8 {
    let mut acc: u32 = 0;
    for &b in ss.iter() {
        acc |= b as u32;
    }
    // acc is in 0..=255: (0 - acc) has bit 31 set exactly when acc != 0
    (acc.wrapping_neg() >> 31) as u8
}

/// `X25519(scalar, u)` as defined in RFC 7748 Sec. 5: the scalar is clamped
/// (`decodeScalar25519`), bit 255 of `u` is ignored, `u` is reduced mod 2^255 - 19, the result
/// is the canonical little-endian u-coordinate. **No all-zero check.** `scalar` is secret.
///
/// `Err(NcError::InvalidLength)` unless both inputs are 32 bytes.
pub fn scalarmult(scalar: &[u8], u: &[u8]) -> Result<[u8; BYTES], NcError> {
    Ok(ladder(arr32(scalar)?, arr32(u)?))
}

/// `X25519(sk, 9)`: the public key of the private key `sk` (base-point multiplication).
pub fn public_from_private(sk: &[u8]) -> Result<[u8; PUBLICKEYBYTES], NcError> {
    let mut base = [0u8; 32];
    base[0] = 9;
    Ok(ladder(arr32(sk)?, &base))
}

/// Generates a key pair `(pk, sk)`: `sk` is 32 bytes from `nc_common::randombytes`, stored
/// exactly as drawn (the clamping of RFC 7748 is applied inside every scalar multiplication);
/// `pk = X25519(sk, 9)`. `Err(NcError::Rng)` if the random number generator fails.
pub fn keypair() -> Result<([u8; PUBLICKEYBYTES], [u8; SECRETKEYBYTES]), NcError> {
    let mut sk = [0u8; SECRETKEYBYTES];
    if let Err(e) = randombytes(&mut sk) {
        nc_common::ct::memzero(&mut sk);
        return Err(e);
    }
    let pk = public_from_private(&sk)?;
    Ok((pk, sk))
}

/// `X25519(sk, peer_pk)` **without** the all-zero check: a low-order `peer_pk` yields
/// `Ok([0u8; 32])`. For constructions whose specification defines the shared secret as the
/// bare X25519 output; the caller is then responsible for what the protocol says about the
/// all-zero value ([`check_nonzero`]).
pub fn shared_secret_raw(sk: &[u8], peer_pk: &[u8]) -> Result<[u8; BYTES], NcError> {
    Ok(ladder(arr32(sk)?, arr32(peer_pk)?))
}

/// `X25519(sk, peer_pk)` **with** the all-zero check of RFC 7748 Sec. 6.1: if the result is
/// all zero (`peer_pk` is a low-order point, in any encoding) the function returns
/// `Err(NcError::InvalidInput)` and no secret. The check is computed without a
/// secret-dependent branch; only its verdict is acted on.
///
/// `peer_pk` is accepted as RFC 7748 Sec. 5 demands (bit 255 ignored, non-canonical values
/// reduced); there is no other validation.
pub fn shared_secret(sk: &[u8], peer_pk: &[u8]) -> Result<[u8; BYTES], NcError> {
    let mut ss = ladder(arr32(sk)?, arr32(peer_pk)?);
    let nz = nonzero_bit(&ss);
    let mask = nc_common::ct::ct_mask_u8(nz);
    for b in ss.iter_mut() {
        *b &= mask;
    }
    // public: the verdict of the all-zero check is the documented result of this function
    if nz == 0 {
        return Err(NcError::InvalidInput);
    }
    Ok(ss)
}

/// The check of RFC 7748 Sec. 6.1 on its own, in constant time (OR of all bytes):
/// `true` if `ss` is 32 bytes that are not all zero, `false` if they are all zero or the
/// length is not 32.
pub fn check_nonzero(ss: &[u8]) -> bool {
    match arr32(ss) {
        Ok(a) => nonzero_bit(a) == 1,
        Err(_) => false,
    }
}

/// Test access to both field implementations regardless of the target (not part of the API).
#[doc(hidden)]
pub mod test_backends {
    /// `X25519(scalar, u)` on the 64-bit field code (5 x 51-bit limbs).
    pub fn scalarmult_fe64(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
        crate::fe64::scalarmult(scalar, u)
    }
    /// `X25519(scalar, u)` on the 32-bit field code (10 x 25.5-bit limbs).
    pub fn scalarmult_fe32(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
        crate::fe32::scalarmult(scalar, u)
    }
}
