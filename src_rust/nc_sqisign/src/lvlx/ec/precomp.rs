//! Typed access to the precomputed curve constants of `params` (C: `e0_basis.c`, `ec_params.c` and the
//! curve/basis part of `endomorphism_action.c`).

use super::super::params;
use super::super::params::NWORDS_FIELD;
use super::*;

/// Number of words of an `ec_point_t` in the generated flat tables.
pub const EC_POINT_WORDS: usize = 4 * NWORDS_FIELD;
/// Number of words of an `ec_curve_t` in the generated flat tables (A, C, A24.x, A24.z, flag).
pub const EC_CURVE_WORDS: usize = 8 * NWORDS_FIELD + 1;
/// Number of words of an `ec_basis_t` in the generated flat tables (P, Q, PmQ).
pub const EC_BASIS_WORDS: usize = 12 * NWORDS_FIELD;
/// Offset of the first `ibz_mat_2x2_t` (`action_i`) inside `params::CURVE_WITH_ENDOMORPHISMS`.
pub const CURVE_WITH_ENDOMORPHISMS_ACTION_OFFSET: usize = EC_CURVE_WORDS + EC_BASIS_WORDS;

/// Rebuilds an `ec_point_t` (x, z) from `EC_POINT_WORDS` words of a generated table.
pub fn ec_point_from_words(w: &[u64]) -> EcPoint {
    EcPoint {
        x: Fp2::from_words(&w[..2 * NWORDS_FIELD]),
        z: Fp2::from_words(&w[2 * NWORDS_FIELD..4 * NWORDS_FIELD]),
    }
}

/// Rebuilds an `ec_curve_t` from `EC_CURVE_WORDS` words of a generated table.
pub fn ec_curve_from_words(w: &[u64]) -> EcCurve {
    let n2 = 2 * NWORDS_FIELD;
    EcCurve {
        A: Fp2::from_words(&w[..n2]),
        C: Fp2::from_words(&w[n2..2 * n2]),
        A24: ec_point_from_words(&w[2 * n2..4 * n2]),
        is_A24_computed_and_normalized: w[4 * n2] != 0,
    }
}

/// Rebuilds an `ec_basis_t` from `EC_BASIS_WORDS` words of a generated table.
pub fn ec_basis_from_words(w: &[u64]) -> EcBasis {
    EcBasis {
        P: ec_point_from_words(&w[..EC_POINT_WORDS]),
        Q: ec_point_from_words(&w[EC_POINT_WORDS..2 * EC_POINT_WORDS]),
        PmQ: ec_point_from_words(&w[2 * EC_POINT_WORDS..3 * EC_POINT_WORDS]),
    }
}

/// C: `CURVE_E0` (`CURVE_WITH_ENDOMORPHISMS.curve`).
pub fn CURVE_E0() -> EcCurve {
    ec_curve_from_words(&params::CURVE_WITH_ENDOMORPHISMS[..EC_CURVE_WORDS])
}

/// C: `BASIS_EVEN` (`CURVE_WITH_ENDOMORPHISMS.basis_even`).
pub fn BASIS_EVEN() -> EcBasis {
    ec_basis_from_words(
        &params::CURVE_WITH_ENDOMORPHISMS[EC_CURVE_WORDS..EC_CURVE_WORDS + EC_BASIS_WORDS],
    )
}

/// C: `BASIS_E0_PX` as a field element (lower-case name: `params::BASIS_E0_PX` is the raw word table).
pub fn basis_e0_px() -> Fp2 {
    Fp2::from_words(&params::BASIS_E0_PX)
}

/// C: `BASIS_E0_QX` as a field element (lower-case name: `params::BASIS_E0_QX` is the raw word table).
pub fn basis_e0_qx() -> Fp2 {
    Fp2::from_words(&params::BASIS_E0_QX)
}
