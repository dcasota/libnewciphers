#![allow(non_snake_case)]
//! Functions related to norm equation solving or O0 (C: `quaternion/ref/lvlx/stdorder.c`).

use super::super::mp::*;
use super::super::params::QUAT_primality_num_iter;
use super::consts::{maxord_o0, quatalg_pinfty, QT_IBZ_INIT};
use super::*;
use crate::prng::PrngDomain;

/// C: `quat_lattice_O0_set`.
pub fn quat_lattice_O0_set(O0: &mut QuatLattice) {
    for i in 0..4 {
        for j in 0..4 {
            ibz_set(&mut O0.basis.m[i][j], 0, 0);
        }
    }
    ibz_set(&mut O0.denom, 2, 3);
    ibz_set(&mut O0.basis.m[0][0], 2, 3);
    ibz_set(&mut O0.basis.m[1][1], 2, 3);
    ibz_set(&mut O0.basis.m[2][2], 1, 2);
    ibz_set(&mut O0.basis.m[1][2], 1, 2);
    ibz_set(&mut O0.basis.m[3][3], 1, 2);
    ibz_set(&mut O0.basis.m[0][3], 1, 2);
}

/// C: `quat_mod_O0`. `red` may be a copy of `x` (the C callee is alias-safe: `x` is only read
/// before `red` is written).
pub fn quat_mod_O0(red: &mut QuatAlgElem, x: &QuatAlgElem, r#mod: &Ibz) {
    let mut coords = IbzVec4::default();
    quat_change_to_O0_basis(&mut coords, x);
    for i in 0..4 {
        let t = coords.v[i];
        ibz_mod(&mut coords.v[i], &t, r#mod);
    }
    let o0 = maxord_o0();
    ibz_copy(&mut red.denom, &o0.denom);
    ibz_mat_4x4_eval(&mut red.coord, &o0.basis, &coords);

    // updating the bounds to account for the reduction mod N
    let len_N = ibz_get_bound(r#mod);
    ibz_set_bound(&mut red.coord.v[0], len_N + 2);
    ibz_set_bound(&mut red.coord.v[1], len_N + 2);
    ibz_set_bound(&mut red.coord.v[2], len_N + 2);
    ibz_set_bound(&mut red.coord.v[3], len_N + 2);
}

/// C: `quat_represent_integer`.
pub fn quat_represent_integer(
    gamma: &mut QuatAlgElem,
    n_gamma: &Ibz,
    prng_domain: &mut PrngDomain,
) -> i32 {
    let alg = quatalg_pinfty();
    let mut found: i32 = 0;
    let mut cornacchia_target = QT_IBZ_INIT;
    let mut bound = QT_IBZ_INIT;
    let mut sq_bound = QT_IBZ_INIT;
    let mut temp = QT_IBZ_INIT;
    let mut coeffs = IbzVec4::default(); // coeffs = [x,y,z,t]

    // bound on the bitlen of n_gamma / p
    let bit_bound = ibz_bitsize(&alg.p);

    // the size of the search space is roughly n_gamma / p
    let mut counter = QT_IBZ_INIT;
    ibz_mul(&mut temp, &alg.p, &alg.p);
    let t = temp;
    ibz_sqrt_floor(&mut temp, &t);
    let t = temp;
    ibz_div(&mut counter, &mut temp, n_gamma, &t);
    ibz_set_bound(&mut counter, bit_bound);

    // computation of the first bound = sqrt (n_gamma / p - 1)
    ibz_div(&mut sq_bound, &mut bound, n_gamma, &alg.p);
    let t = sq_bound;
    ibz_sub(&mut sq_bound, &t, &IBZ_CONST_ONE);
    ibz_set_bound(&mut sq_bound, bit_bound);
    ibz_sqrt_floor(&mut bound, &sq_bound);

    // entering the main loop
    while found == 0 && ibz_cmp(&counter, &IBZ_CONST_ZERO) != 0 {
        // decreasing the counter
        let t = counter;
        ibz_sub(&mut counter, &t, &IBZ_CONST_ONE);
        ibz_set_bound(&mut counter, bit_bound);

        // we start by sampling the first coordinate
        if ibz_rand_interval_with_domain(&mut coeffs.v[2], &IBZ_CONST_ONE, &bound, prng_domain) == 0
        {
            return found;
        }
        // then, we sample the second coordinate
        // computing the second bound in temp as sqrt( (adjust_n_gamma - p*coeffs.v[2]^2)/ p )
        ibz_mul(&mut cornacchia_target, &coeffs.v[2], &coeffs.v[2]);
        ibz_mul(&mut temp, &cornacchia_target, &alg.p);
        let t = temp;
        ibz_sub(&mut temp, n_gamma, &t);
        let t = temp;
        ibz_div(&mut temp, &mut sq_bound, &t, &alg.p);
        ibz_set_bound(&mut temp, bit_bound);
        let t = temp;
        ibz_sqrt_floor(&mut temp, &t);

        if ibz_cmp(&temp, &IBZ_CONST_ZERO) == 0 {
            continue;
        }
        // sampling the second value
        if ibz_rand_interval_with_domain(&mut coeffs.v[3], &IBZ_CONST_ONE, &temp, prng_domain) == 0
        {
            return found;
        }
        // compute cornacchia_target = n_gamma - p * (z^2 + t^2)
        ibz_mul(&mut temp, &coeffs.v[3], &coeffs.v[3]);
        let t = cornacchia_target;
        ibz_add(&mut cornacchia_target, &t, &temp);
        let t = cornacchia_target;
        ibz_mul(&mut cornacchia_target, &t, &alg.p);
        let t = cornacchia_target;
        ibz_sub(&mut cornacchia_target, n_gamma, &t);
        ibz_set_bound(&mut cornacchia_target, ibz_get_bound(n_gamma));

        // applying cornacchia
        if ibz_probab_prime(&cornacchia_target, QUAT_primality_num_iter as i32) != 0 {
            let (c01, _) = coeffs.v.split_at_mut(2);
            let (c0, c1) = c01.split_at_mut(1);
            found = ibz_cornacchia_prime(&mut c0[0], &mut c1[0], &cornacchia_target);
        } else {
            found = 0;
        }

        if found != 0 {
            for i in 0..2 {
                ibz_set_bound(
                    &mut coeffs.v[i],
                    (ibz_get_bound(&cornacchia_target) / 2) + 2,
                );
            }
        }
    }

    if found != 0 {
        // new gamma
        ibz_copy(&mut gamma.coord.v[0], &coeffs.v[0]);
        ibz_copy(&mut gamma.coord.v[1], &coeffs.v[1]);
        ibz_copy(&mut gamma.coord.v[2], &coeffs.v[2]);
        ibz_copy(&mut gamma.coord.v[3], &coeffs.v[3]);
        ibz_set(&mut gamma.denom, 1, 2);
    }
    // no diagnostics on stderr from library code; `found` is returned

    found
}

/// C: `quat_change_to_O0_basis`.
pub fn quat_change_to_O0_basis(vec: &mut IbzVec4, el: &QuatAlgElem) {
    let mut tmp = QT_IBZ_INIT;
    ibz_copy(&mut vec.v[2], &el.coord.v[2]);
    let t = vec.v[2];
    ibz_mul_2exp(&mut vec.v[2], &t, 1); // double (not optimal if el->denom is even...)
    ibz_copy(&mut vec.v[3], &el.coord.v[3]);
    let t = vec.v[3];
    ibz_mul_2exp(&mut vec.v[3], &t, 1); // double (not optimal if el->denom is even...)
    ibz_sub(&mut vec.v[0], &el.coord.v[0], &el.coord.v[3]);
    ibz_sub(&mut vec.v[1], &el.coord.v[1], &el.coord.v[2]);

    for i in 0..4 {
        let t = vec.v[i];
        ibz_div(&mut vec.v[i], &mut tmp, &t, &el.denom);
    }
}
