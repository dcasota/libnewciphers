//! C: `src/ec/ref/lvlx/normalize.c` (theta null point to Montgomery curve, normalised A coefficient).

use super::*;

pub fn ec_apply_isomorphism(P: &mut EcPoint, M: &EcChangeCoordMatrix) {
    let mut x = Fp2::default();
    let mut z = Fp2::default();
    let mut u = Fp2::default();
    let mut v = Fp2::default();
    fp2_mul(&mut x, &P.x, &M.a);
    fp2_mul(&mut z, &P.z, &M.b);
    fp2_mul(&mut u, &P.x, &M.c);
    fp2_mul(&mut v, &P.z, &M.d);
    fp2_add(&mut P.x, &x, &z);
    fp2_add(&mut P.z, &u, &v);
}

pub fn ec_compute_montgomery_coefficient(mont: &mut EcPoint, th: &EcPoint) {
    let mut xx = Fp2::default();
    let mut zz = Fp2::default();

    // xx = x^2, zz = z^2
    fp2_sqr(&mut xx, &th.x);
    fp2_sqr(&mut zz, &th.z);
    // xx = x^4, zz = y^4
    let t1_ = xx;
    fp2_sqr(&mut xx, &t1_);
    let t1_ = zz;
    fp2_sqr(&mut zz, &t1_);

    // A = 2(x^4+z^4)/(x^4-z^4)
    fp2_add(&mut mont.x, &xx, &zz);
    fp2_sub(&mut mont.z, &xx, &zz);
    let t1_ = mont.x;
    let t2_ = mont.x;
    fp2_add(&mut mont.x, &t1_, &t2_);
}

// Given a list of Fp2 element of length len, find max the biggest element and return the index of the maximum in the
// list
pub fn ec_find_max_coefficient_in_list(max: &mut Fp2, list: &[Fp2], len: u8) -> u8 {
    let mut max_index: u32 = 0;
    let mut ctl: u32;
    fp2_copy(max, &list[0]);
    for i in 1..len {
        let i = i as usize;
        ctl = fp2_less_than(max, &list[i]);
        let t1_ = *max;
        fp2_select(max, &t1_, &list[i], ctl);
        max_index ^= (max_index ^ (i as u32)) & ctl;
    }
    return max_index as u8;
}

pub fn ec_theta_to_montgomery(
    E: &mut EcCurve,
    M: Option<&mut EcChangeCoordMatrix>,
    th: &EcPoint,
) -> bool {
    let mut mont1 = EcPoint::default();
    let mut mont2 = EcPoint::default();
    let mut mont3 = EcPoint::default();
    let mut th2 = EcPoint::default();
    let mut th3 = EcPoint::default();
    let mut ma = Fp2::default();
    let mut mb = Fp2::default();
    let mut ia = Fp2::default();
    let mut ib = Fp2::default();
    let mut Montgomery_coefs = [Fp2::default(); 6];

    fp2_neg(&mut ma, &th.x);
    fp2_neg(&mut mb, &th.z);
    fp2_mul_by_i(&mut ia, &th.x, 0);
    fp2_mul_by_i(&mut ib, &th.z, 0);

    ec_curve_init(E);

    ec_compute_montgomery_coefficient(&mut mont1, th);

    // a2,b2 = a+b, a-b
    fp2_add(&mut th2.x, &th.x, &th.z);
    fp2_sub(&mut th2.z, &th.x, &th.z);
    ec_compute_montgomery_coefficient(&mut mont2, &th2);

    // a3,b3 = ia+b, a+ib
    fp2_add(&mut th3.x, &ia, &th.z);
    fp2_add(&mut th3.z, &th.x, &ib);
    ec_compute_montgomery_coefficient(&mut mont3, &th3);

    fp2_copy(&mut Montgomery_coefs[0], &mont1.z);
    fp2_copy(&mut Montgomery_coefs[1], &mont2.z);
    fp2_copy(&mut Montgomery_coefs[2], &mont3.z);
    fp2_batched_inv(&mut Montgomery_coefs, 3);

    // If one of the three Montgomery coefficient is 0, the batched inversion returns only 0
    // At this point we detect that our theta null point was invalid
    let coef_is_zero: u32 = fp2_is_zero(&Montgomery_coefs[0]);
    // Validity check on secret-derived curve coefficients that never fails for honest inputs; only the pass/fail bit is
    // declassified, the coefficients stay tainted
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)
    if coef_is_zero != 0 {
        return false;
    }

    let t1_ = Montgomery_coefs[0];
    fp2_mul(&mut Montgomery_coefs[0], &mont1.x, &t1_); // A1
    let t1_ = Montgomery_coefs[1];
    fp2_mul(&mut Montgomery_coefs[1], &mont2.x, &t1_); // A2
    let t1_ = Montgomery_coefs[2];
    fp2_mul(&mut Montgomery_coefs[2], &mont3.x, &t1_); // A3
    let t1_ = Montgomery_coefs[0];
    fp2_neg(&mut Montgomery_coefs[3], &t1_); // A1'
    let t1_ = Montgomery_coefs[1];
    fp2_neg(&mut Montgomery_coefs[4], &t1_); // A2'
    let t1_ = Montgomery_coefs[2];
    fp2_neg(&mut Montgomery_coefs[5], &t1_); // A3'

    let max: u8 = ec_find_max_coefficient_in_list(&mut E.A, &Montgomery_coefs, 6);
    ec_normalize_curve_and_A24(E);

    // max =
    // 0:  M   = [ b,  a;  b, -a]
    // 1:  M2  = [-a,  b;  b, -a]
    // 2:  M3  = [ia, ib: -b,  a]
    // 3:  M'  = [ b,  a; -b,  a]
    // 4:  M2' = [-a,  b; -b,  a]
    // 5:  M3' = [ia, ib:  b, -a]
    if let Some(M) = M {
        let m14 = 0u32.wrapping_sub(((max == 1) | (max == 4)) as u32);
        let m25 = 0u32.wrapping_sub(((max == 2) | (max == 5)) as u32);
        fp2_select(&mut M.a, &th.z, &ma, m14);
        let t1_ = M.a;
        fp2_select(&mut M.a, &t1_, &ia, m25);

        fp2_select(&mut M.b, &th.x, &th.z, m14);
        let t1_ = M.b;
        fp2_select(&mut M.b, &t1_, &ib, m25);

        fp2_select(
            &mut M.c,
            &th.z,
            &mb,
            0u32.wrapping_sub(((max == 2) | (max == 3) | (max == 4)) as u32),
        );
        fp2_select(
            &mut M.d,
            &th.x,
            &ma,
            0u32.wrapping_sub(((max == 0) | (max == 1) | (max == 5)) as u32),
        );
    }

    return true;
}

pub fn ec_normalize_montgomery(
    E: &mut EcCurve,
    four_torsion: &EcPoint,
    B: Option<&mut EcBasis>,
) -> bool {
    let mut M = EcChangeCoordMatrix::default();

    if !ec_theta_to_montgomery(E, Some(&mut M), four_torsion) {
        return false;
    }

    if let Some(B) = B {
        ec_apply_isomorphism(&mut B.P, &M);
        ec_apply_isomorphism(&mut B.Q, &M);
        ec_apply_isomorphism(&mut B.PmQ, &M);
    }
    return true;
}
