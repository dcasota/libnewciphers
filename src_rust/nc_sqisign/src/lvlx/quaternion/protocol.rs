//! Functions specific to O0 ideals and the SQIsign protocol (C: `quaternion/ref/lvlx/protocol.c`).
#![allow(non_snake_case)]

use super::super::mp::*;
use super::consts::QT_IBZ_INIT;
use super::*;
use crate::prng::PrngDomain;

/// C: `quat_response_element` (QuaternionResponseComputation).
///
/// `sk_chall_quat` is never `NULL` in the C callers and is a plain `&mut` here. The equivalent-ideal
/// search draws from the default domain (as in C, which passes `&PRNG_default_domain`); only the
/// lattice sampling uses `prng_domain`.
#[allow(clippy::too_many_arguments)]
pub fn quat_response_element(
    sk_chall_ideal: &mut QuatIdeal,
    resp_quat: &mut QuatAlgElem,
    norm: &mut Ibz,
    sk_chall_quat: &mut QuatAlgElem,
    sk_ideal: &QuatIdeal,
    ideal_chall_two: &QuatIdeal,
    chall_split: &QuatAlgElem,
    ideal_commit: &QuatIdeal,
    prng_domain: &mut PrngDomain,
    e: i32,
) {
    // bound on 4th minimum
    let mut lattice_content = QT_IBZ_INIT;
    let mut bound = QT_IBZ_INIT;
    let mut prod = QuatLattice::default();

    // intersection of the sk and chall ideals
    quat_ideal_intersect_O0(sk_chall_ideal, ideal_chall_two, sk_ideal, Some(chall_split));

    // computing an equivalent (smaller) ideal of coprime norm
    let c = *sk_chall_ideal;
    let _resp = quat_ideal_small_equivalent_coprime_default_domain(
        Some(&mut *sk_chall_quat),
        sk_chall_ideal,
        &c,
        Some(&IBZ_CONST_ZERO),
    );
    // keeping track of the isomorphism from the old sk_chall_ideal will be important
    let c = *sk_chall_quat;
    quat_alg_conj(sk_chall_quat, &c);

    // computing the multiplication
    quat_ideal_mul_O0(&mut prod, sk_chall_ideal, ideal_commit);

    ibz_div_2exp(&mut lattice_content, &prod.basis.m[0][0], 1);
    // sample lattice
    {
        ibz_mul_2exp(&mut bound, &IBZ_CONST_ONE, e as _); // e resp length here
        let c = bound;
        ibz_sub(&mut bound, &c, &IBZ_CONST_ONE);
        ibz_set_bound(&mut bound, e + 1);

        let _ok =
            quat_lattice_sample_from_ball(resp_quat, Some(&mut *norm), &prod, &bound, prng_domain);
        ibz_set_bound(norm, e + 1);
    }
}

#[cfg(test)]
#[path = "qt_tests.rs"]
mod qt_tests;
