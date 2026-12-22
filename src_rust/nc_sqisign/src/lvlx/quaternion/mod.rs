//! Quaternion algebra layer (C: `src/quaternion/ref/lvlx`).
//!
//! Owner of this file and of algebra/dim2/dim4/integers/lattice/finit/lll*: the "quat-base" port.
//! Owner of ideal/qlapoty/stdorder/protocol/consts: the "quat-top" port (feature `quat2`).

#[cfg(feature = "quat2")]
pub mod consts;
#[cfg(feature = "quat2")]
pub mod ideal;
#[cfg(feature = "quat2")]
pub mod protocol;
#[cfg(feature = "quat2")]
pub mod qlapoty;
#[cfg(feature = "quat2")]
pub mod stdorder;
#[cfg(feature = "quat2")]
#[allow(unused_imports)]
pub use self::{consts::*, ideal::*, protocol::*, qlapoty::*, stdorder::*};

// ---- quat-base port: types of quaternion.h and `pub use` of the base modules go below ----

mod algebra;
mod dim2;
mod dim4;
mod integers;
mod lattice;
mod lll;
mod lll_applications;

#[allow(unused_imports)]
pub use self::algebra::*;
#[allow(unused_imports)]
pub use self::dim2::*;
#[allow(unused_imports)]
pub use self::dim4::*;
#[allow(unused_imports)]
pub use self::integers::*;
#[allow(unused_imports)]
pub use self::lattice::*;
#[allow(unused_imports)]
pub use self::lll::*;
#[allow(unused_imports)]
pub use self::lll_applications::*;

#[cfg(test)]
mod tests_base;

use super::mp::*;
// Only the names needed here: a glob import of `params` would make the raw precomputed tables
// (e.g. `QUATALG_PINFTY`) ambiguous with the typed constants of the quat-top `consts` module.
use super::params::IBZ_NLIMBS;

/// C `ibz_t x = { 0 };`: all-zero object (bound 0), used for scratch values that are fully written
/// before they are read.
const QB_IBZ_ZEROED: Ibz = Ibz {
    bitlen: 0,
    limbs: [0; IBZ_NLIMBS],
};

/// `a = a + b` (C: `ibz_add(&a, &a, &b)`).
#[inline]
fn qb_add_to(a: &mut Ibz, b: &Ibz) {
    let t = *a;
    ibz_add(a, &t, b);
}
/// `a = a - b` (C: `ibz_sub(&a, &a, &b)`).
#[inline]
fn qb_sub_from(a: &mut Ibz, b: &Ibz) {
    let t = *a;
    ibz_sub(a, &t, b);
}
/// `a = a * b` (C: `ibz_mul(&a, &a, &b)`).
#[inline]
fn qb_mul_by(a: &mut Ibz, b: &Ibz) {
    let t = *a;
    ibz_mul(a, &t, b);
}
/// `a = a + b` with bound (C: `ibz_add_and_set_bound(&a, &a, &b, bound)`).
#[inline]
fn qb_add_bound_to(a: &mut Ibz, b: &Ibz, bound: i32) {
    let t = *a;
    ibz_add_and_set_bound(a, &t, b, bound);
}
/// `a = a * m` with bound (C: `ibz_mul_by_int_and_set_bound(&a, &a, m, bound)`).
#[inline]
fn qb_mul_int_bound_by(a: &mut Ibz, m: i32, bound: i32) {
    let t = *a;
    ibz_mul_by_int_and_set_bound(a, &t, m, bound);
}
/// `a = mask ? -a : a` (C: `ibz_cneg(&a, &a, mask)`).
#[inline]
fn qb_cneg_inplace(a: &mut Ibz, mask: u64) {
    let t = *a;
    ibz_cneg(a, &t, mask);
}
/// C `~ibz_is_positive(x)` converted to `digit_t`: all-ones iff `x < 0`.
#[inline]
fn qb_neg_mask(x: &Ibz) -> u64 {
    !(ibz_is_positive(x) as i64 as u64)
}
/// The algebra `QUATALG_PINFTY` rebuilt from the generated table (`bitlen` followed by the limbs).
fn qb_quatalg_pinfty() -> QuatAlg {
    let raw = &super::params::QUATALG_PINFTY;
    let mut p = Ibz {
        bitlen: raw[0] as i32,
        limbs: [0; IBZ_NLIMBS],
    };
    p.limbs.copy_from_slice(&raw[1..1 + IBZ_NLIMBS]);
    QuatAlg { p }
}

/// C `ibz_init` state: value 0 with bound 1 (`ibz_set(x, 0, 0)`).
const QB_IBZ_INIT: Ibz = Ibz {
    bitlen: 1,
    limbs: [0; IBZ_NLIMBS],
};
/// Value 1 with bound 2 (`ibz_set(x, 1, 2)`), the initial denominator of elements and lattices.
const QB_IBZ_ONE: Ibz = {
    let mut limbs = [0u64; IBZ_NLIMBS];
    limbs[0] = 1;
    Ibz { bitlen: 2, limbs }
};

/// C `ibz_vec_2_t`.
#[derive(Clone, Copy, Debug)]
pub struct IbzVec2 {
    pub v: [Ibz; 2],
}

/// C `ibz_vec_4_t`.
#[derive(Clone, Copy, Debug)]
pub struct IbzVec4 {
    pub v: [Ibz; 4],
}

/// C `ibz_mat_2x2_t`.
#[derive(Clone, Copy, Debug)]
pub struct IbzMat2x2 {
    pub m: [[Ibz; 2]; 2],
}

/// C `ibz_mat_4x4_t`.
#[derive(Clone, Copy, Debug)]
pub struct IbzMat4x4 {
    pub m: [[Ibz; 4]; 4],
}

/// C `quat_alg_t`: the quaternion algebra ramified at p = 3 mod 4 and infinity.
#[derive(Clone, Copy, Debug)]
pub struct QuatAlg {
    pub p: Ibz,
}

/// C `quat_alg_elem_t`: `coord / denom` in the basis (1, i, j, ij).
#[derive(Clone, Copy, Debug)]
pub struct QuatAlgElem {
    pub denom: Ibz,
    pub coord: IbzVec4,
}

/// C `quat_lattice_t`: columns of `basis` divided by `denom`.
#[derive(Clone, Copy, Debug)]
pub struct QuatLattice {
    pub denom: Ibz,
    pub basis: IbzMat4x4,
}

/// C `quat_ideal_t`: left O0-ideal in inert HNF.
#[derive(Clone, Copy, Debug)]
pub struct QuatIdeal {
    pub x: Ibz,
    pub y: Ibz,
    pub norm: Ibz,
}

impl Default for IbzVec2 {
    /// C `ibz_vec_2_init`.
    fn default() -> Self {
        IbzVec2 {
            v: [QB_IBZ_INIT; 2],
        }
    }
}
impl Default for IbzVec4 {
    /// C `ibz_vec_4_init`.
    fn default() -> Self {
        IbzVec4 {
            v: [QB_IBZ_INIT; 4],
        }
    }
}
impl Default for IbzMat2x2 {
    /// C `ibz_mat_2x2_init`.
    fn default() -> Self {
        IbzMat2x2 {
            m: [[QB_IBZ_INIT; 2]; 2],
        }
    }
}
impl Default for IbzMat4x4 {
    /// C `ibz_mat_4x4_init`.
    fn default() -> Self {
        IbzMat4x4 {
            m: [[QB_IBZ_INIT; 4]; 4],
        }
    }
}
impl Default for QuatAlg {
    /// Zero-initialised algebra (C has no plain init; see `quat_alg_init_set`).
    fn default() -> Self {
        QuatAlg { p: QB_IBZ_INIT }
    }
}
impl Default for QuatAlgElem {
    /// C `quat_alg_elem_init`: coordinates 0 (bound 1), denominator 1 (bound 2).
    fn default() -> Self {
        QuatAlgElem {
            denom: QB_IBZ_ONE,
            coord: IbzVec4::default(),
        }
    }
}
impl Default for QuatLattice {
    /// C `quat_lattice_init`: basis 0 (bound 1), denominator 1 (bound 2).
    fn default() -> Self {
        QuatLattice {
            denom: QB_IBZ_ONE,
            basis: IbzMat4x4::default(),
        }
    }
}
impl Default for QuatIdeal {
    /// C `quat_ideal_init`.
    fn default() -> Self {
        QuatIdeal {
            x: QB_IBZ_INIT,
            y: QB_IBZ_INIT,
            norm: QB_IBZ_INIT,
        }
    }
}

/// C `quat_alg_init_set`.
pub fn quat_alg_init_set(alg: &mut QuatAlg, p: &Ibz) {
    alg.p = QB_IBZ_INIT;
    ibz_copy(&mut alg.p, p);
}
/// C `quat_alg_elem_init`.
pub fn quat_alg_elem_init(elem: &mut QuatAlgElem) {
    *elem = QuatAlgElem::default();
}
/// C `ibz_vec_2_init`.
pub fn ibz_vec_2_init(vec: &mut IbzVec2) {
    *vec = IbzVec2::default();
}
/// C `ibz_vec_4_init`.
pub fn ibz_vec_4_init(vec: &mut IbzVec4) {
    *vec = IbzVec4::default();
}
/// C `ibz_mat_2x2_init`.
pub fn ibz_mat_2x2_init(mat: &mut IbzMat2x2) {
    *mat = IbzMat2x2::default();
}
/// C `ibz_mat_4x4_init`.
pub fn ibz_mat_4x4_init(mat: &mut IbzMat4x4) {
    *mat = IbzMat4x4::default();
}
/// C `quat_lattice_init`.
pub fn quat_lattice_init(lat: &mut QuatLattice) {
    *lat = QuatLattice::default();
}
/// C `quat_ideal_init`.
pub fn quat_ideal_init(ideal: &mut QuatIdeal) {
    *ideal = QuatIdeal::default();
}
