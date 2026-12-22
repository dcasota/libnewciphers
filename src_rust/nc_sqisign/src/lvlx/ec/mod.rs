//! Elliptic curves in Montgomery x-only form over GF(p^2) (C: `src/ec/ref`: `ec.h`, `isog.h`,
//! `biextension.h`, `lvlx/{ec,basis,biextension,isog,normalize}.c`).
//!
//! Everything public of the sub-files is re-exported flat. The C code uses `ibz_t` temporaries in a few
//! places (`xDBLMUL`, `ec_biscalar_mul_verif`, `fp2_dlog_2e`); here they are replaced by a private
//! fixed-width unsigned integer (`scalar.rs`) with identical values, so this layer does not depend on
//! the `mp` layer.
#![allow(
    non_snake_case,
    clippy::too_many_arguments,
    unused_assignments,
    unused_parens,
    unused_mut,
    unused_variables,
    clippy::needless_return
)]

use super::gf::*;

mod basis;
mod biextension;
#[allow(clippy::module_inception)] // the file names follow the C sources (`ec.c`)
mod ec;
mod isog;
mod normalize;
mod precomp;
pub(crate) mod scalar;

pub use basis::*;
#[allow(unused_imports)] // used by the signing layers only
pub use biextension::*;
pub use ec::*;
pub use isog::*;
pub use normalize::*;
pub use precomp::*;

/// Projective point on the Kummer line E/pm 1 in Montgomery coordinates (C: `ec_point_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EcPoint {
    pub x: Fp2,
    pub z: Fp2,
}

/// Barycentric coordinates (C: `ec_bary_coordinates_t`): P+Q = (u-v:w) and P-Q = (u+v:w).
#[derive(Clone, Copy, Debug, Default)]
pub struct EcBaryCoordinates {
    pub u: Fp2,
    pub v: Fp2,
    pub w: Fp2,
}

/// A basis of a torsion subgroup (C: `ec_basis_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EcBasis {
    pub P: EcPoint,
    pub Q: EcPoint,
    pub PmQ: EcPoint,
}

/// An elliptic curve in projective Montgomery form (C: `ec_curve_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EcCurve {
    pub A: Fp2,
    /// cannot be 0
    pub C: Fp2,
    /// the point (A+2 : 4C)
    pub A24: EcPoint,
    /// says if A24 has been computed and normalized
    pub is_A24_computed_and_normalized: bool,
}

/// A 2x2 matrix used for dim 1 basis change of coordinates (C: `ec_change_coord_matrix_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EcChangeCoordMatrix {
    pub a: Fp2,
    pub b: Fp2,
    pub c: Fp2,
    pub d: Fp2,
}

/// C: `ec_kps4_t`.
#[derive(Clone, Copy, Debug, Default)]
pub struct EcKps4 {
    pub K: [Fp2; 3],
}

/// An isogeny of degree a power of 2 (C: `ec_isog_even_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EcIsogEven {
    /// The domain curve
    pub curve: EcCurve,
    /// A kernel generator
    pub kernel: EcPoint,
    /// The length as a 2-isogeny walk
    pub length: u32,
}

/// C: `pairing_params_t`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PairingParams {
    pub e: u32,
    pub P: EcPoint,
    pub Q: EcPoint,
    pub PQ: EcPoint,
    pub ixP: Fp2,
    pub ixQ: Fp2,
    pub A24: EcPoint,
}

/// C: `pairing_dlog_diff_points_t`: x(P - R), x(P - S), x(R - Q), x(S - Q).
#[derive(Clone, Copy, Debug, Default)]
pub struct PairingDlogDiffPoints {
    pub PmR: EcPoint,
    pub PmS: EcPoint,
    pub RmQ: EcPoint,
    pub SmQ: EcPoint,
}

/// C: `pairing_dlog_params_t`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PairingDlogParams {
    pub e: u32,
    pub PQ: EcBasis,
    pub RS: EcBasis,
    pub diff: PairingDlogDiffPoints,
    pub ixP: Fp2,
    pub ixQ: Fp2,
    pub ixR: Fp2,
    pub ixS: Fp2,
    pub A24: EcPoint,
}

// Copying points, bases and curves
#[inline]
pub fn ec_copy_point(P: &mut EcPoint, Q: &EcPoint) {
    *P = *Q;
}

#[inline]
pub fn ec_copy_basis(B1: &mut EcBasis, B0: &EcBasis) {
    *B1 = *B0;
}

#[inline]
pub fn ec_copy_curve(E1: &mut EcCurve, E2: &EcCurve) {
    *E1 = *E2;
}

/// Checks whether a point (X : Z) has order exactly 2^t (C: debug helper `test_point_order_twof`).
/// Returns 0xFFFFFFFF if the order is correct, 0 otherwise.
pub fn test_point_order_twof(P: &EcPoint, E: &EcCurve, t: i32) -> u32 {
    let mut test = *P;
    let mut curve = *E;
    if ec_is_zero(&test) != 0 {
        return 0;
    }
    // Scale point by 2^(t-1)
    let c = test;
    ec_dbl_iter(&mut test, t - 1, &c, &mut curve);
    // If it's zero now, it doesnt have order 2^t
    if ec_is_zero(&test) != 0 {
        return 0;
    }
    // Ensure [2^t] P = 0
    let c = test;
    ec_dbl(&mut test, &c, &curve);
    ec_is_zero(&test)
}

/// Checks whether the basis points (P, Q, PmQ) all have order exactly 2^t (C: `test_basis_order_twof`).
pub fn test_basis_order_twof(B: &EcBasis, E: &EcCurve, t: i32) -> u32 {
    let check_P = test_point_order_twof(&B.P, E, t);
    let check_Q = test_point_order_twof(&B.Q, E, t);
    let check_PmQ = test_point_order_twof(&B.PmQ, E, t);
    check_P & check_Q & check_PmQ
}
