//! Typed precomputed constants of the quaternion layer and the torsion constants
//! (C: `precomp/ref/<variant>/{quaternion_data.c, torsion_constants.c}`).
//!
//! The generated tables in `params` are flat `[u64; N]` arrays in C initializer order (an `ibz_t` is
//! `bitlen` followed by `IBZ_NLIMBS` limbs). The accessors below rebuild the typed values; they are
//! cheap (plain copies) and return the value by value, so C `&QUATALG_PINFTY` becomes
//! `&quatalg_pinfty()` (or a local `let alg = quatalg_pinfty();`).

use super::super::mp::*;
use super::super::params;
use super::super::params::IBZ_NLIMBS;
use super::{IbzMat4x4, QuatAlg, QuatLattice};

/// C `ibz_init` state (`ibz_set(x, 0, 0)`): value 0 with bound 1. Private to the quat-top files.
pub(super) const QT_IBZ_INIT: Ibz = Ibz {
    bitlen: 1,
    limbs: [0; IBZ_NLIMBS],
};

/// Rebuilds one `ibz_t` from `1 + IBZ_NLIMBS` words (`bitlen`, then the limbs).
fn qt_ibz_from_words(words: &[u64]) -> Ibz {
    debug_assert!(words.len() == 1 + IBZ_NLIMBS);
    let mut limbs = [0u64; IBZ_NLIMBS];
    limbs.copy_from_slice(&words[1..1 + IBZ_NLIMBS]);
    Ibz {
        bitlen: words[0] as i32,
        limbs,
    }
}

/// C: `QUAT_prime_cofactor`.
pub fn quat_prime_cofactor() -> Ibz {
    qt_ibz_from_words(&params::QUAT_prime_cofactor)
}

/// C: `QUATALG_PINFTY` (the algebra ramified at p and infinity).
pub fn quatalg_pinfty() -> QuatAlg {
    QuatAlg {
        p: qt_ibz_from_words(&params::QUATALG_PINFTY),
    }
}

/// C: `MAXORD_O0` (denominator, then `basis.m[0][0]`, `m[0][1]`, ... in row order).
pub fn maxord_o0() -> QuatLattice {
    let w = &params::MAXORD_O0;
    let n = 1 + IBZ_NLIMBS;
    debug_assert!(w.len() == 17 * n);
    let denom = qt_ibz_from_words(&w[0..n]);
    let mut basis = IbzMat4x4 {
        m: [[QT_IBZ_INIT; 4]; 4],
    };
    for (i, row) in basis.m.iter_mut().enumerate() {
        for (j, x) in row.iter_mut().enumerate() {
            let k = 1 + 4 * i + j;
            *x = qt_ibz_from_words(&w[k * n..(k + 1) * n]);
        }
    }
    QuatLattice { denom, basis }
}

/// C: `TWO_TO_SECURITY_BITS`.
pub fn two_to_security_bits() -> Ibz {
    qt_ibz_from_words(&params::TWO_TO_SECURITY_BITS)
}

/// C: `TWO_TO_CHALLENGE_BITS`.
pub fn two_to_challenge_bits() -> Ibz {
    qt_ibz_from_words(&params::TWO_TO_CHALLENGE_BITS)
}

/// C: `TWO_TO_CHALLENGE_PLUS_TWO_BITS`.
pub fn two_to_challenge_plus_two_bits() -> Ibz {
    qt_ibz_from_words(&params::TWO_TO_CHALLENGE_PLUS_TWO_BITS)
}

/// C: `TORSION_PLUS_2POWER`.
pub fn torsion_plus_2power() -> Ibz {
    qt_ibz_from_words(&params::TORSION_PLUS_2POWER)
}

/// C: `SEC_DEGREE`.
pub fn sec_degree() -> Ibz {
    qt_ibz_from_words(&params::SEC_DEGREE)
}

/// C: `COM_DEGREE`.
pub fn com_degree() -> Ibz {
    qt_ibz_from_words(&params::COM_DEGREE)
}
