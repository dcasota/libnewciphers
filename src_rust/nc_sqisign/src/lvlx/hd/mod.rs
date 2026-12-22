//! Isogenies between abelian surfaces in the theta model: (2^n, 2^n)-isogeny chains between products
//! of elliptic curves (C: `src/hd/ref`: `hd.h`, `lvlx/{hd,gluing,splitting,theta_isogenies,theta_structure}.c`
//! and the private headers `gluing.h`, `splitting.h`, `theta_structure.h`).
#![allow(
    non_snake_case,
    clippy::too_many_arguments,
    unused_assignments,
    unused_parens,
    unused_mut,
    unused_variables,
    clippy::needless_return
)]

use super::ec::*;
use super::gf::*;

mod gluing;
#[allow(clippy::module_inception)] // the file names follow the C sources (`hd.c`)
mod hd;
mod splitting;
mod theta_isogenies;
mod theta_structure;

pub use gluing::*;
pub use hd::*;
pub use splitting::*;
pub use theta_isogenies::*;
pub use theta_structure::*;

/// A couple of points on a product of elliptic curves (C: `theta_couple_point_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ThetaCouplePoint {
    pub P1: EcPoint,
    pub P2: EcPoint,
}

/// C: `theta_kernel_couple_points_t`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ThetaKernelCouplePoints {
    pub T1: ThetaCouplePoint,
    pub T2: ThetaCouplePoint,
}

/// A product of two elliptic curves (C: `theta_couple_curve_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ThetaCoupleCurve {
    pub E1: EcCurve,
    pub E2: EcCurve,
}

/// C: `theta_couple_curve_with_basis_t`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ThetaCoupleCurveWithBasis {
    pub E1: EcCurve,
    pub E2: EcCurve,
    pub B1: EcBasis,
    pub B2: EcBasis,
}

/// A theta point of level 2 in dimension 2 (C: `theta_point_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ThetaPoint {
    pub x: Fp2,
    pub y: Fp2,
    pub z: Fp2,
    pub t: Fp2,
}

/// C: `theta_structure_t`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ThetaStructure {
    pub inv_dual_null_point: ThetaPoint,
    pub dbl_data: ThetaPoint,
    pub inv_sqr_null_point: ThetaPoint,
    pub precomputation: bool,
}

/// A (2,2)-isogeny in the theta model (C: `theta_isogeny_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ThetaIsogeny {
    pub codomain: ThetaStructure,
}

/// C: `gluing_symmetric_element_t`.
#[derive(Clone, Copy, Debug, Default)]
pub struct GluingSymmetricElement {
    pub s00: Fp2,
    pub s01: Fp2,
    pub s10: Fp2,
}

/// C: `gluing_symmetric_element_basis_t`.
#[derive(Clone, Copy, Debug, Default)]
pub struct GluingSymmetricElementBasis {
    pub delta: Fp2,
    pub g1: GluingSymmetricElement,
    pub g2: GluingSymmetricElement,
    pub g3: GluingSymmetricElement,
}

/// C: `gluing_change_coord_matrix_t`.
#[derive(Clone, Copy, Debug, Default)]
pub struct GluingChangeCoordMatrix {
    pub m: [[Fp2; 4]; 4],
}

/// The gluing isogeny from an elliptic product (C: `theta_gluing_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ThetaGluing {
    pub inv_imageK1_8: ThetaPoint,
    pub inv_imageK2_8: ThetaPoint,
    pub M: GluingChangeCoordMatrix,
    pub inv_dual_theta_null: ThetaPoint,
    pub codomain: ThetaPoint,
}

/// C: debug helper `test_couple_point_order_twof`.
pub fn test_couple_point_order_twof(T: &ThetaCouplePoint, E: &ThetaCoupleCurve, t: u16) -> u32 {
    let check_P1 = test_point_order_twof(&T.P1, &E.E1, t as i32);
    let check_P2 = test_point_order_twof(&T.P2, &E.E2, t as i32);
    check_P1 & check_P2
}
