//! Qlapoty: norm equation `n(I1) + n(I2) = 2^e` for ideals equivalent to a given one
//! (C: `quaternion/ref/lvlx/qlapoty.c`).
//!
//! `(ibz_vec_2_t *)&elem.coord.v[0]` views of C are copied out and, where C writes through them, copied back.
#![allow(non_snake_case)]

use super::super::mp::*;
use super::super::params::{QUAT_primality_num_iter, QUAT_qlapoty_used_power_of_two};
use super::consts::{quatalg_pinfty, QT_IBZ_INIT};
use super::ideal::qt_vec2_of;
use super::*;

/// C: `quat_qlapoty_dim2_reduce_last_step`. Reduce a lattice such that we know its first line is in fact
/// the first minima. `red` may be a copy of `ipt` (C writes `red` only at the end).
pub fn quat_qlapoty_dim2_reduce_last_step(red: &mut IbzMat2x2, ipt: &IbzMat2x2) {
    let mut mat = IbzMat2x2::default();
    let mut n0 = QT_IBZ_INIT;
    let mut t = QT_IBZ_INIT;
    let mut tmp = QT_IBZ_INIT;
    ibz_sum_two_squares(&mut n0, &ipt.m[0][0], &ipt.m[1][0]);
    ibz_mul(&mut tmp, &ipt.m[0][0], &ipt.m[0][1]);
    ibz_mul(&mut t, &ipt.m[1][0], &ipt.m[1][1]);
    let c = t;
    ibz_add(&mut t, &tmp, &c);
    ibz_rounded_div(&mut tmp, &t, &n0);
    ibz_copy(&mut mat.m[0][0], &ipt.m[0][0]);
    ibz_copy(&mut mat.m[1][0], &ipt.m[1][0]);
    ibz_mul(&mut mat.m[0][1], &tmp, &ipt.m[0][0]);
    let c = mat.m[0][1];
    ibz_sub(&mut mat.m[0][1], &ipt.m[0][1], &c);
    ibz_mul(&mut mat.m[1][1], &tmp, &ipt.m[1][0]);
    let c = mat.m[1][1];
    ibz_sub(&mut mat.m[1][1], &ipt.m[1][1], &c);
    ibz_mat_2x2_copy(red, &mat);
}

/// C: `quat_qlapoty_gen_to_dim2_lattice`. `target == None` is C `NULL`.
pub fn quat_qlapoty_gen_to_dim2_lattice(
    lat: &mut IbzMat2x2,
    target: Option<&mut IbzVec2>,
    gen: &QuatAlgElem,
    N: &Ibz,
) {
    let mut uv = IbzVec2::default();
    let mut ab = IbzVec2::default();
    let mut kl = IbzVec2::default();
    let mut c = QT_IBZ_INIT;
    let mut gcd = QT_IBZ_INIT;
    let mut N4div = QT_IBZ_INIT;
    let mut N4 = QT_IBZ_INIT;
    let mut r = QT_IBZ_INIT;
    ibz_copy(&mut ab.v[0], &gen.coord.v[0]);
    ibz_copy(&mut ab.v[1], &gen.coord.v[1]);
    ibz_mul_2exp(&mut N4, N, 2);
    // set gcd and Bezout coefficients
    ibz_gcd(&mut gcd, &ab.v[0], &N4);
    ibz_div(&mut N4div, &mut r, &N4, &gcd);
    ibz_div(&mut c, &mut r, &ab.v[0], &gcd);
    // compute c
    let t = c;
    ibz_invmod(&mut c, &t, &N4div);
    let t = c;
    ibz_mul(&mut c, &t, &ab.v[1]);
    let t = c;
    ibz_neg(&mut c, &t);
    let t = c;
    ibz_mod(&mut c, &t, &N4div);
    // copy into basis
    ibz_copy(&mut lat.m[0][0], &c);
    ibz_copy(&mut lat.m[1][0], &gcd);
    ibz_copy(&mut lat.m[0][1], &N4div);
    ibz_copy(&mut lat.m[1][1], &IBZ_CONST_ZERO);
    // set target
    if let Some(target) = target {
        {
            let (u0, u1) = uv.v.split_at_mut(1);
            ibz_xgcd(&mut gcd, &mut u0[0], &mut u1[0], &ab.v[0], &ab.v[1]);
        }
        {
            let t = gcd;
            let (k0, k1) = kl.v.split_at_mut(1);
            ibz_xgcd(&mut gcd, &mut k0[0], &mut k1[0], &t, &N4);
        }
        {
            let (u0, u1) = uv.v.split_at_mut(1);
            ibz_xgcd(&mut gcd, &mut u0[0], &mut u1[0], &ab.v[0], &ab.v[1]);
        }
        ibz_mul(&mut target.v[0], &kl.v[0], &uv.v[0]);
        ibz_mul(&mut target.v[1], &kl.v[0], &uv.v[1]);
        let t = target.v[0];
        ibz_mod(&mut target.v[0], &t, &N4);
        let t = target.v[1];
        ibz_mod(&mut target.v[1], &t, &N4);
    }
}

/// C: `quat_qlapoty_dim2_ct_reduce` (static). norm/det must be bounded by 4N.
fn quat_qlapoty_dim2_ct_reduce(Li: &mut IbzMat2x2, N: &Ibz) {
    let mut tmp = QT_IBZ_INIT;

    // column swap
    ibz_copy(&mut tmp, &Li.m[0][0]);
    let c = Li.m[0][1];
    ibz_copy(&mut Li.m[0][0], &c);
    ibz_copy(&mut Li.m[0][1], &tmp);
    ibz_copy(&mut tmp, &Li.m[1][0]);
    let c = Li.m[1][1];
    ibz_copy(&mut Li.m[1][0], &c);
    ibz_copy(&mut Li.m[1][1], &tmp);

    // bounds
    let det_bits = ibz_get_bound(N) + 2;
    let c = *Li;
    quat_lll_dim2_short_basis(Li, &c, det_bits);
}

/// C: `quat_qlapoty_get_short_basis`.
pub fn quat_qlapoty_get_short_basis(
    basis: &mut IbzMat2x2,
    target: Option<&mut IbzVec2>,
    st: &IbzVec2,
    alpha0: &QuatAlgElem,
    N: &Ibz,
) {
    let mut gcd = QT_IBZ_INIT;
    let mut N4 = QT_IBZ_INIT;
    let mut tmp = QT_IBZ_INIT;
    let mut r = QT_IBZ_INIT;
    let mut Nmod = QT_IBZ_INIT;
    let mut c = QT_IBZ_INIT;
    let mut omega = IbzVec2::default();
    let mut xy = IbzMat2x2::default();

    // setup
    ibz_mul_2exp(&mut N4, N, 2);
    ibz_vec_2_copy(&mut omega, st);
    quat_qlapoty_gen_to_dim2_lattice(basis, target, alpha0, N);
    //  copies
    ibz_copy(&mut c, &basis.m[0][0]);
    ibz_copy(&mut gcd, &basis.m[1][0]);
    ibz_copy(&mut Nmod, &basis.m[0][1]);
    // a1
    ibz_vec_2_copy(&mut omega, st);
    ibz_div(&mut xy.m[0][0], &mut r, &omega.v[1], &gcd);
    // a2
    ibz_mul(&mut xy.m[1][0], &c, &omega.v[1]);
    ibz_mul(&mut tmp, &gcd, &omega.v[0]);
    let t = xy.m[1][0];
    ibz_sub(&mut xy.m[1][0], &tmp, &t);
    let t = xy.m[1][0];
    ibz_div(&mut xy.m[1][0], &mut r, &t, &N4);
    // a3 a4
    {
        let (a, b) = (xy.m[0][0], xy.m[1][0]);
        let (row0, row1) = xy.m.split_at_mut(1);
        ibz_xgcd(&mut r, &mut row1[0][1], &mut row0[0][1], &a, &b);
    }
    let t = xy.m[0][1];
    ibz_neg(&mut xy.m[0][1], &t);
    // basis
    let t = *basis;
    ibz_mat_2x2_mul(basis, &t, &xy);
    let N_len = ibz_get_bound(N);

    ibz_set_bound(&mut basis.m[0][0], N_len + 10); // 10 is somewhat arbitrary, it is just to have a bit of margin
    ibz_set_bound(&mut basis.m[0][1], N_len + 10);
    ibz_set_bound(&mut basis.m[1][0], N_len + 10);
    ibz_set_bound(&mut basis.m[1][1], N_len + 10);
    let t = *basis;
    quat_qlapoty_dim2_reduce_last_step(basis, &t);
}

/// C: `quat_qlapoty_initialize_bounds`.
///
/// f and big interval needs to be of length 2; 2d lattice Li should already be reduced; C=1;
/// gen canonical generator (x+yi+j)/2.
pub fn quat_qlapoty_initialize_bounds(
    ab: &mut IbzVec2,
    omega: &mut IbzVec2,
    gen: &mut QuatAlgElem,
    f_and_big_interval: &mut [u32; 2],
    N: &Ibz,
    Li: &IbzMat2x2,
    twoe: &Ibz,
) -> i32 {
    let alg = quatalg_pinfty();
    let mut B = IbzVec2::default();
    let mut fivevec = QuatAlgElem::default();
    let mut li = QT_IBZ_INIT;
    let mut Ba = QT_IBZ_INIT;
    let mut gcd = QT_IBZ_INIT;
    let mut cst = QT_IBZ_INIT;
    let mut cst2 = QT_IBZ_INIT;
    let mut tmp = QT_IBZ_INIT;
    let mut r = QT_IBZ_INIT;
    let mut fivef = QT_IBZ_INIT;
    // get min
    ibz_copy(&mut omega.v[0], &Li.m[0][0]);
    ibz_copy(&mut omega.v[1], &Li.m[1][0]);
    ibz_sum_two_squares(&mut li, &omega.v[0], &omega.v[1]);
    // B2 (N) <- sqrt(5N/2) , B1 (N ) = sqrt(N/2)
    // but square everything
    ibz_set(&mut tmp, 5, 4);
    ibz_mul(&mut B.v[1], N, &tmp);
    let t = B.v[1];
    ibz_div_2exp(&mut B.v[1], &t, 1); // B2^2  = 5*N/2
    ibz_div_2exp(&mut B.v[0], N, 1); // B1^2  = N/2
                                     //  Ba =  sqrt((2 ^(e+3) N ) - 16N 2 )/p), here also compute square
    ibz_mul_2exp(&mut Ba, twoe, 3);
    ibz_mul_2exp(&mut tmp, N, 4);
    let t = Ba;
    ibz_sub(&mut Ba, &t, &tmp);
    let t = Ba;
    ibz_mul(&mut Ba, &t, N);
    let t = Ba;
    ibz_div(&mut Ba, &mut r, &t, &alg.p);
    // if li <= 2B[0] /Ba: Return failure
    ibz_mul(&mut r, &li, &Ba);
    ibz_mul_2exp(&mut tmp, &B.v[0], 1);
    if ibz_cmp(&r, &tmp) <= 0 {
        // no diagnostics on stderr from library code; the failure is returned
        return 0;
    }
    // a = B[0]/li
    ibz_div(&mut ab.v[0], &mut r, &B.v[0], &li);
    if ibz_is_zero(&r) == 0 {
        let t = ab.v[0];
        ibz_add(&mut ab.v[0], &t, &IBZ_CONST_ONE);
    }
    // b = min Ba/2, B[1]/li
    ibz_div(&mut ab.v[1], &mut r, &B.v[1], &li);
    ibz_div_2exp(&mut tmp, &Ba, 1);
    if ibz_cmp(&ab.v[1], &tmp) > 0 {
        ibz_copy(&mut ab.v[1], &tmp);
    }
    // assume log in base 2, and C=1
    ibz_sub(&mut tmp, &ab.v[1], &ab.v[0]);
    ibz_set(&mut cst, ibz_bitsize(N) as _, 32);
    let t = cst;
    ibz_mul(&mut cst, &t, &t);
    f_and_big_interval[1] = (ibz_cmp(&tmp, &cst) > 0) as u32;
    if f_and_big_interval[1] == 0 {
        ibz_gcd(&mut gcd, &omega.v[0], &omega.v[1]);
        f_and_big_interval[0] = 0;
        ibz_set(&mut tmp, 5, 4);
        ibz_set(&mut fivef, 1, 2);
        ibz_mul(&mut cst2, &cst, &cst);
        // is there a faster way to do this pecisely enough?
        while ibz_divides(&gcd, &tmp) != 0 && (ibz_cmp(&fivef, &cst2) < 0) {
            let t = gcd;
            ibz_div(&mut gcd, &mut r, &t, &tmp);
            let t = fivef;
            ibz_mul(&mut fivef, &t, &tmp);
            f_and_big_interval[0] += 1;
        }
        if f_and_big_interval[0] != 0 {
            let t = omega.v[0];
            ibz_div(&mut omega.v[0], &mut r, &t, &fivef);
            let t = omega.v[1];
            ibz_div(&mut omega.v[1], &mut r, &t, &fivef);
            ibz_mul_2exp(&mut r, &omega.v[0], 1);
            let t = r;
            ibz_sub(&mut r, &t, &omega.v[1]);
            // r needed for test in 2 lines
            quat_alg_elem_set(&mut fivevec, 1, 2, 1, 0, 0);
            // tmp is still 5
            if ibz_divides(&r, &tmp) != 0 {
                let t = fivevec.coord.v[1];
                ibz_neg(&mut fivevec.coord.v[1], &t);
            }
            // maybe implement fast exponentiation if needed
            for _i in 1..f_and_big_interval[0] {
                let v = qt_vec2_of(&fivevec.coord, 0);
                let mut out = v;
                ibz_vec_2_gaussian_mul(&mut out, &v, &v);
                fivevec.coord.v[0] = out.v[0];
                fivevec.coord.v[1] = out.v[1];
            }
            let t = *omega;
            ibz_vec_2_gaussian_mul(omega, &qt_vec2_of(&fivevec.coord, 0), &t);
            let t = *gen;
            quat_alg_mul(gen, &fivevec, &t, &alg);
        }
        // set ouput
        let t = ab.v[0];
        ibz_mul(&mut ab.v[0], &fivef, &t);
        let t = ab.v[1];
        ibz_mul(&mut ab.v[1], &fivef, &t);
        ibz_sub(&mut tmp, &ab.v[1], &ab.v[0]);
        f_and_big_interval[1] = (ibz_cmp(&tmp, &cst) > 0) as u32;
    } else {
        f_and_big_interval[0] = 0;
    }

    1
}

/// C: `quat_qlapoty_loop_one`. big_interval is 1 if b-a>=ClogN^2. Draws from the default domain.
#[allow(clippy::too_many_arguments)]
pub fn quat_qlapoty_loop_one(
    alpha0: &mut QuatAlgElem,
    short_solution: &mut IbzVec2,
    gen: &QuatAlgElem,
    N: &Ibz,
    absq: &IbzVec2,
    omega: &IbzVec2,
    f: u32,
    big_interval: i32,
) {
    let alg = quatalg_pinfty();
    let pbits = ibz_bitsize(&alg.p);
    let mut size_k: i32;
    let mut k = IbzVec2::default();
    let mut onebounds = IbzVec2::default();
    let mut twobounds = IbzVec2::default();
    let mut gamma = IbzVec2::default();
    let mut st = IbzVec2::default();
    let mut tmp = QT_IBZ_INIT;
    let mut r = QT_IBZ_INIT;
    let mut sum = QT_IBZ_INIT;
    let mut ksq = QT_IBZ_INIT;
    let mut ngamma = QT_IBZ_INIT;
    let mut gcdomega = QT_IBZ_INIT;
    let mut work = QuatAlgElem::default();

    // sampling bounds for k1
    // gcd omega
    ibz_gcd(&mut gcdomega, &omega.v[0], &omega.v[1]);

    // sqrt{5^fa^2/2}
    ibz_div_2exp(&mut tmp, &absq.v[0], 1);
    ibz_sqrt_floor(&mut onebounds.v[0], &tmp);
    // rounding up
    ibz_mul(&mut sum, &onebounds.v[0], &onebounds.v[0]);
    if !(ibz_cmp(&sum, &tmp) == 0) && ibz_is_even(&absq.v[0]) != 0 {
        let t = onebounds.v[0];
        ibz_add(&mut onebounds.v[0], &t, &IBZ_CONST_ONE);
    }

    // bsqrt{5^f} with sqrt rounded up this time
    ibz_sqrt_floor(&mut onebounds.v[1], &absq.v[1]);

    let mut need_random_sampling = true; // boolean indicating the need to sample randomly or not.
    ibz_set(&mut tmp, 11, 5);
    if ibz_cmp(&onebounds.v[1], &tmp) != 1 {
        // bounds_1 <= 11 < sqrt(5^3):  sol = (4 + 3i)
        ibz_set(&mut k.v[0], 4, 4);
        ibz_set(&mut k.v[1], 3, 4);
        need_random_sampling = false;
    }
    ibz_set(&mut tmp, 4, 4);
    if ibz_cmp(&onebounds.v[1], &tmp) != 1 {
        // bounds_1 <= 4 < 5:  sol = (2 + i)
        ibz_set(&mut k.v[0], 2, 3);
        ibz_set(&mut k.v[1], 1, 3);
        need_random_sampling = false;
    }
    ibz_set(&mut tmp, 2, 3);
    if ibz_cmp(&onebounds.v[1], &tmp) != 1 {
        // bounds_1 <= 2 < sqrt(5):  sol = 1
        ibz_set(&mut k.v[0], 1, 2);
        ibz_set(&mut k.v[1], 0, 2);
        need_random_sampling = false;
    }

    loop {
        if need_random_sampling {
            // sample k1
            ibz_rand_interval(&mut k.v[0], &onebounds.v[0], &onebounds.v[1]);
            // sqrt(max (0,(a^2-k1^2)) rounded up
            ibz_mul(&mut ksq, &k.v[0], &k.v[0]);
            if ibz_cmp(&absq.v[0], &ksq) > 0 {
                ibz_sub(&mut tmp, &absq.v[0], &ksq);
                ibz_sqrt_floor(&mut twobounds.v[0], &tmp);
                ibz_mul(&mut sum, &twobounds.v[0], &twobounds.v[0]);
                if ibz_cmp(&sum, &tmp) < 0 {
                    let t = twobounds.v[0];
                    ibz_add(&mut twobounds.v[0], &t, &IBZ_CONST_ONE);
                }
            } else {
                ibz_set(&mut twobounds.v[0], 0, 0);
            }
            // sqrt(b^2-k1^2) rounded down
            ibz_sub(&mut tmp, &absq.v[1], &ksq);
            ibz_sqrt_floor(&mut twobounds.v[1], &tmp);

            // in case somehow the value of k1 we choose was too small to permit the existence of a solution we retry
            if ibz_cmp(&twobounds.v[0], &twobounds.v[1]) > 0 {
                continue;
            }

            // sample k2
            ibz_rand_interval(&mut k.v[1], &twobounds.v[0], &twobounds.v[1]);
            // end samping
        }
        if ibz_is_even(&k.v[0]) == ibz_is_even(&k.v[1]) {
            continue;
        }
        ibz_gcd(&mut tmp, &k.v[1], &k.v[0]);
        if ibz_is_one(&tmp) == 0 {
            continue;
        }
        ibz_mul(&mut tmp, &k.v[1], &k.v[1]);
        ibz_mul(&mut ksq, &k.v[0], &k.v[0]);
        let t = tmp;
        ibz_add(&mut tmp, &ksq, &t);

        if big_interval != 0 {
            let t = tmp;
            ibz_gcd(&mut tmp, &t, N);
            if ibz_is_one(&tmp) == 0 {
                continue;
            }
        } else {
            let t = tmp;
            ibz_gcd(&mut tmp, &t, &gcdomega);
            if ibz_is_one(&tmp) == 0 {
                continue;
            }
        }
        if ibz_is_odd(&k.v[0]) != 0 {
            let (k0, k1) = k.v.split_at_mut(1);
            ibz_swap(&mut k0[0], &mut k1[0]);
        }
        if f & 1 != 0 {
            {
                let (k0, k1) = k.v.split_at_mut(1);
                ibz_swap(&mut k0[0], &mut k1[0]);
            }
            let t = k.v[0];
            ibz_neg(&mut k.v[0], &t);
        }

        // gaussian gcd (continue line 9)

        let t = k.v[1];
        ibz_neg(&mut k.v[1], &t);
        ibz_vec_2_gaussian_gcd(&mut gamma, &k, omega);
        let t = k.v[1];
        ibz_neg(&mut k.v[1], &t);
        // ngamma
        ibz_sum_two_squares(&mut ngamma, &gamma.v[0], &gamma.v[1]);

        size_k = 2 * ibz_get_bound(&k.v[0]);
        if size_k < 2 * ibz_get_bound(&k.v[1]) {
            size_k = 2 * ibz_get_bound(&k.v[1]);
        }

        while ibz_is_one(&ngamma) == 0 {
            // update k
            let t = gamma;
            ibz_vec_2_gaussian_mul(&mut gamma, &t, &t);
            let t = k;
            ibz_vec_2_gaussian_mul(&mut k, &t, &gamma);
            let t = k.v[0];
            ibz_div(&mut k.v[0], &mut r, &t, &ngamma);
            let t = k.v[1];
            ibz_div(&mut k.v[1], &mut r, &t, &ngamma);

            ibz_set_bound(&mut k.v[0], size_k);
            ibz_set_bound(&mut k.v[1], size_k);

            // prepare for next test
            let t = k.v[1];
            ibz_neg(&mut k.v[1], &t);
            ibz_vec_2_gaussian_gcd(&mut gamma, &k, omega);
            let t = k.v[1];
            ibz_neg(&mut k.v[1], &t);

            // ngamma
            ibz_sum_two_squares(&mut ngamma, &gamma.v[0], &gamma.v[1]);
        }
        let t = gamma;
        ibz_vec_2_gaussian_mul(&mut gamma, &t, &t);
        let t = k;
        ibz_vec_2_gaussian_mul(&mut k, &t, &gamma);

        let t = k.v[0];
        ibz_div(&mut k.v[0], &mut r, &t, &ngamma);
        let t = k.v[1];
        ibz_div(&mut k.v[1], &mut r, &t, &ngamma);

        ibz_set_bound(&mut k.v[0], (ibz_get_bound(N) + pbits) / 2);
        ibz_set_bound(&mut k.v[1], (ibz_get_bound(N) + pbits) / 2);

        // alpha0
        quat_alg_elem_set(&mut work, 1, 0, 0, 0, 0);
        ibz_copy(&mut work.coord.v[0], &k.v[0]);
        ibz_copy(&mut work.coord.v[1], &k.v[1]);

        let t = work;
        quat_alg_mul(&mut work, &t, gen, &alg);
        ibz_gcd(&mut tmp, &work.coord.v[0], &work.coord.v[1]);
        let t = tmp;
        ibz_gcd(&mut tmp, N, &t);
        if ibz_is_one(&tmp) == 0 {
            continue;
        }
        break;
    }
    ibz_vec_2_gaussian_mul(&mut st, &k, omega);
    quat_alg_elem_copy(alpha0, &work);
    ibz_vec_2_copy(short_solution, &st);
}

/// C: `quat_qlapoty_loop_two`.
#[allow(clippy::too_many_arguments)]
pub fn quat_qlapoty_loop_two(
    l: &mut Ibz,
    s: &mut Ibz,
    t: &mut Ibz,
    sc: &mut Ibz,
    tc: &mut Ibz,
    alpha0: &QuatAlgElem,
    r: &Ibz,
    st0: &IbzVec2,
    N: &Ibz,
    twoe: &Ibz,
) -> i32 {
    let mut found: i32 = 0;
    let mut lambda = QT_IBZ_INIT;
    let mut lambdainv = QT_IBZ_INIT;
    let mut k = QT_IBZ_INIT;
    let mut tmp = QT_IBZ_INIT;
    let mut rtwo = QT_IBZ_INIT;
    let mut twoemdN = QT_IBZ_INIT;
    let mut quadN = QT_IBZ_INIT;
    let mut sum = QT_IBZ_INIT;
    let mut z = QT_IBZ_INIT;
    let mut bound = QT_IBZ_INIT;
    let mut Rdet = QT_IBZ_INIT;
    let mut deltaN = QT_IBZ_INIT;
    let mut target = IbzVec2::default();
    let mut target0 = IbzVec2::default();
    let mut targetl = IbzVec2::default();
    let mut R = IbzMat2x2::default();
    let mut Rinv = IbzMat2x2::default();
    // Delta seems opposite to note, check what is right
    ibz_set(&mut deltaN, (1 + 2 * (ibz_is_odd(r) == 0) as i32) as _, 3);
    let c = deltaN;
    ibz_mul(&mut deltaN, &c, N);
    // setup lattices
    quat_qlapoty_get_short_basis(&mut R, Some(&mut target0), st0, alpha0, N);
    ibz_mat_2x2_inv_with_det_as_denom(Some(&mut Rinv), Some(&mut Rdet), &R);
    let c = target0.v[0];
    ibz_neg(&mut target0.v[0], &c);
    let c = target0.v[1];
    ibz_neg(&mut target0.v[1], &c);

    let N_len = ibz_get_bound(N);
    let e = ibz_get_bound(twoe);

    ibz_set_bound(&mut target0.v[0], 2 * N_len + 10); // 10 is somewhat arbitrary, just to give a bit of margin
    ibz_set_bound(&mut target0.v[1], 2 * N_len + 10);

    ibz_set(&mut lambda, 1, 2);
    let c = lambda;
    ibz_neg(&mut lambda, &c);
    ibz_mul_2exp(&mut rtwo, r, 1);

    ibz_sub(&mut twoemdN, twoe, &deltaN); // 2^e - delta N
    ibz_mul_2exp(&mut quadN, N, 2); // 4N
    ibz_div(&mut bound, &mut z, twoe, r);
    let c = bound;
    ibz_sqrt_floor(&mut bound, &c);

    while ibz_cmp(&lambda, &bound) <= 0 {
        // get lambda
        let c = lambda;
        ibz_add(&mut lambda, &c, &IBZ_CONST_TWO);
        // the loop would make the size of lambda grow artificially for no reason otherwise,
        // 50 is to have a bit of margin in unlucky cases where we need to try a lot of lambda, the exact values does
        // not matter too much all the values involved are much smaller than the maximal integer bound anyway
        ibz_set_bound(&mut lambda, 50);

        ibz_gcd(&mut tmp, &lambda, &quadN);
        if ibz_is_one(&tmp) == 0 {
            continue;
        }
        // get s,t
        ibz_mul(&mut tmp, &rtwo, &lambda); // tmp = 2 r lambda
        let c = tmp;
        ibz_mul(&mut tmp, &c, &lambda); // tmp = 2 r lambda^2
        ibz_sub(&mut sum, &twoemdN, &tmp); // sum = 2^e-deltaN-2 r lambda^2
        ibz_set_bound(&mut sum, e);

        ibz_invmod(&mut lambdainv, &lambda, &quadN); //  sum = (2^e -deltaN -2r lambda^2 )
        ibz_mul(&mut tmp, &sum, &lambdainv); // tmp =  (2^e -deltaN -2r lambda^2 )(lambda)^{-1})
        let c = tmp;
        ibz_mod(&mut tmp, &c, &quadN); // tmp = (2^e -deltaN -2r lambda^2 )lambdainv mod 4N
        ibz_set_bound(&mut tmp, N_len + 10);
        ibz_mul(&mut targetl.v[0], &target0.v[0], &tmp); // -targetl target0 tmp
        ibz_mul(&mut targetl.v[1], &target0.v[1], &tmp);
        let c = targetl.v[0];
        ibz_neg(&mut targetl.v[0], &c);
        let c = targetl.v[1];
        ibz_neg(&mut targetl.v[1], &c);
        let c = targetl.v[0];
        ibz_mod(&mut targetl.v[0], &c, &quadN);
        let c = targetl.v[1];
        ibz_mod(&mut targetl.v[1], &c, &quadN);

        ibz_mat_2x2_eval(&mut target, &Rinv, &targetl);
        // inv is actually Rinv * 2N (matrix determinant), since it is integer.
        // So divide and round
        let c = target.v[0];
        ibz_rounded_div(&mut target.v[0], &c, &Rdet);
        let c = target.v[1];
        ibz_rounded_div(&mut target.v[1], &c, &Rdet);
        let c = target;
        ibz_mat_2x2_eval(&mut target, &R, &c);
        let c = target.v[0];
        ibz_sub(&mut target.v[0], &targetl.v[0], &c);
        let c = target.v[1];
        ibz_sub(&mut target.v[1], &targetl.v[1], &c);

        ibz_set_bound(&mut target.v[0], 2 * N_len + 10);
        ibz_set_bound(&mut target.v[1], 2 * N_len + 10);

        // Test solution is alternating sign
        if ibz_is_even(&target.v[0]) == ibz_is_even(&target.v[1]) {
            continue;
        }
        // get k
        ibz_add(&mut k, &sum, &deltaN); // k = 2^e-deltaN -2 r lambda^2 + deltaN = 2^e-2r lambda^2
        ibz_mul(&mut tmp, &target.v[0], &alpha0.coord.v[0]); // tmp = 2as
        ibz_mul(&mut sum, &target.v[1], &alpha0.coord.v[1]); // sum=2bt
        let c = sum;
        ibz_add(&mut sum, &tmp, &c); // sum = 2as+2bt
        ibz_mul(&mut tmp, &sum, &lambda); // tmp = 2as lambda +2bt lambda
        ibz_set_bound(&mut tmp, 2 * N_len + 20);
        let c = k;
        ibz_sub(&mut k, &c, &tmp); // k = 2^e-2 r lambda^2- 2as lambda - 2bt lambda
        let c = k;
        ibz_div(&mut k, &mut tmp, &c, N);

        ibz_set_bound(&mut k, e);

        // z
        ibz_add(&mut z, &k, &k);
        ibz_mul(&mut sum, &target.v[0], &target.v[0]);
        ibz_mul(&mut tmp, &target.v[1], &target.v[1]);

        let c = z;
        ibz_sub(&mut z, &c, &tmp);
        let c = z;
        ibz_sub(&mut z, &c, &sum);

        ibz_set_bound(&mut z, 2 * N_len + 10);

        // z size
        if ibz_cmp(&z, &IBZ_CONST_ZERO) < 0 {
            continue;
        }

        // Cornacchia
        if ((ibz_get(&z) & 3) == 1) && ibz_probab_prime(&z, QUAT_primality_num_iter as i32) != 0 {
            found = ibz_cornacchia_prime(sc, tc, &z);
        } else {
            found = 0;
        }
        if found != 0 {
            break;
        }
    }
    if found != 0 {
        ibz_copy(s, &target.v[0]);
        ibz_copy(t, &target.v[1]);
        ibz_set_bound(s, N_len + 10);
        ibz_set_bound(t, N_len + 10);
        ibz_copy(l, &lambda);
    }
    found
}

/// C: `quat_qlapoty_normeq`.
pub fn quat_qlapoty_normeq(
    mu1: &mut QuatAlgElem,
    mu2: &mut QuatAlgElem,
    theta: &mut QuatAlgElem,
    smallest: &mut QuatAlgElem,
    ideal: &QuatIdeal,
) -> i32 {
    let alg = quatalg_pinfty();
    let mut s = QT_IBZ_INIT;
    let mut t = QT_IBZ_INIT;
    let mut sc = QT_IBZ_INIT;
    let mut tc = QT_IBZ_INIT;
    let mut r = QT_IBZ_INIT;
    let mut lambda = QT_IBZ_INIT;
    let mut twoe = QT_IBZ_INIT;
    let mut gen = QuatAlgElem::default();
    let mut temp = QuatAlgElem::default();
    let mut alpha0 = QuatAlgElem::default();
    let mut small = QuatIdeal::default();
    let mut ab = IbzVec2::default();
    let mut omega = IbzVec2::default();
    let mut st0 = IbzVec2::default();
    let mut Li = IbzMat2x2::default();
    let mut f_and_big_interval: [u32; 2] = [0, 0];

    quat_ideal_shortest_equivalent(None, Some(smallest), &mut small, ideal);
    ibz_set_bound(&mut small.norm, ibz_bitsize(&alg.p) / 2 + 10);

    // compute gen
    quat_ideal_odd_inert_gen(&mut gen, &small);
    ibz_set_bound(&mut gen.coord.v[0], ibz_get_bound(&small.norm));
    ibz_set_bound(&mut gen.coord.v[1], ibz_get_bound(&small.norm));
    ibz_set_bound(&mut gen.coord.v[2], 2);
    ibz_set_bound(&mut gen.coord.v[3], 1);
    ibz_set_bound(&mut gen.denom, 3);
    // compute 2d basis and minima
    quat_qlapoty_gen_to_dim2_lattice(&mut Li, None, &gen, &small.norm);
    quat_qlapoty_dim2_ct_reduce(&mut Li, &small.norm);

    // bound adjustment
    ibz_mul_2exp(
        &mut twoe,
        &IBZ_CONST_ONE,
        QUAT_qlapoty_used_power_of_two as _,
    );
    let mut found = quat_qlapoty_initialize_bounds(
        &mut ab,
        &mut omega,
        &mut gen,
        &mut f_and_big_interval,
        &small.norm,
        &Li,
        &twoe,
    );

    if found == 0 {
        return found;
    }

    // find alpha0
    quat_qlapoty_loop_one(
        &mut alpha0,
        &mut st0,
        &gen,
        &small.norm,
        &ab,
        &omega,
        f_and_big_interval[0],
        f_and_big_interval[1] as i32,
    );

    // compute r
    quat_alg_norm(&mut r, &mut t, &alpha0, &alg);
    let c = r;
    ibz_div(&mut r, &mut t, &c, &small.norm);

    // find lambda
    found = quat_qlapoty_loop_two(
        &mut lambda,
        &mut s,
        &mut t,
        &mut sc,
        &mut tc,
        &alpha0,
        &r,
        &st0,
        &small.norm,
        &twoe,
    );
    if found == 0 {
        // no diagnostics on stderr from library code; the failure is returned
        return found;
    }

    if ibz_is_even(&s) != ibz_is_even(&sc) {
        ibz_swap(&mut sc, &mut tc);
    }

    // set output
    quat_alg_elem_set(mu1, 2, 0, 0, 0, 0);
    quat_alg_elem_set(mu2, 2, 0, 0, 0, 0);
    ibz_add(&mut mu1.coord.v[0], &s, &sc);
    ibz_add(&mut mu1.coord.v[1], &t, &tc);
    ibz_sub(&mut mu2.coord.v[0], &s, &sc);
    ibz_sub(&mut mu2.coord.v[1], &t, &tc);
    quat_alg_elem_scalar_mul(&mut temp, &lambda, &alpha0);
    let c = *mu1;
    quat_alg_elem_scalar_mul(mu1, &small.norm, &c);
    let c = *mu2;
    quat_alg_elem_scalar_mul(mu2, &small.norm, &c);
    let c = *mu1;
    quat_alg_add(mu1, &c, &temp);
    let c = *mu2;
    quat_alg_add(mu2, &c, &temp);

    quat_alg_conj(&mut temp, mu1);
    let c = temp.denom;
    ibz_mul(&mut temp.denom, &c, &small.norm);
    quat_alg_mul(theta, mu2, &temp, &alg);

    found
}

/// C: `quat_qlapoty`.
pub fn quat_qlapoty(
    beta1: &mut QuatAlgElem,
    d1: &mut Ibz,
    theta: &mut QuatAlgElem,
    ideal: &QuatIdeal,
) -> i32 {
    let alg = quatalg_pinfty();
    let mut mu1 = QuatAlgElem::default();
    let mut mu2 = QuatAlgElem::default();
    let mut small = QuatAlgElem::default();
    let mut d = QT_IBZ_INIT;
    let mut n = QT_IBZ_INIT;

    let found = quat_qlapoty_normeq(&mut mu1, &mut mu2, theta, &mut small, ideal);

    if found != 0 {
        // theta
        quat_alg_normalize(theta);
        let c = *theta;
        quat_alg_conj(theta, &c);

        // small ideal norm
        quat_alg_norm(&mut n, &mut d, &small, &alg);
        let c = n;
        ibz_div(&mut n, &mut d, &c, &ideal.norm);
        ibz_set_bound(&mut n, (ibz_bitsize(&alg.p) / 2) + 1);

        // norm d1
        quat_alg_norm(d1, &mut d, &mu1, &alg);
        let c = *d1;
        ibz_div(d1, &mut d, &c, &n);
        ibz_set_bound(d1, QUAT_qlapoty_used_power_of_two as i32 + 2);

        // beta1
        quat_alg_mul(beta1, &mu1, &small, &alg);
        let c = beta1.denom;
        ibz_mul(&mut beta1.denom, &c, &n);

        quat_alg_normalize(beta1);

        for i in 0..4 {
            ibz_set_bound(
                &mut beta1.coord.v[i],
                (ibz_get_bound(&ideal.norm) + ibz_get_bound(d1)) / 2 + 3,
            );
        }
        ibz_set_bound(&mut beta1.denom, 3);

        for i in 0..4 {
            ibz_set_bound(
                &mut theta.coord.v[i],
                2 * (ibz_get_bound(&beta1.coord.v[0]) + 1),
            );
        }
        ibz_set_bound(&mut theta.denom, 4);
    }

    found
}
