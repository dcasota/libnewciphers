//! C: `src/hd/ref/lvlx/splitting.{h,c}` (from a product theta structure back to elliptic curves).

use super::*;

fn splitting_change_coord_to_product_theta_struct(P: &mut ThetaPoint) {
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();
    let mut t3 = Fp2::default();
    let mut t4 = Fp2::default();

    // t1 = x + z
    fp2_add(&mut t1, &P.x, &P.z);
    // t2 = y + t
    fp2_add(&mut t2, &P.y, &P.t);
    // t3 = y - t
    fp2_sub(&mut t3, &P.y, &P.t);
    // t4 = x - z
    fp2_sub(&mut t4, &P.x, &P.z);

    fp2_copy(&mut P.x, &t1);
    fp2_copy(&mut P.y, &t2);
    fp2_copy(&mut P.z, &t3);
    fp2_copy(&mut P.t, &t4);
}

pub fn splitting_tensor_product_to_couple_point(
    res: &mut ThetaCouplePoint,
    P: &ThetaPoint,
) -> bool {
    // Sanity check
    let is_product: u32 = theta_is_product_theta_point(P);
    // Validity check on secret-derived theta coordinates that never fails for honest inputs; only the pass/fail bit is
    // declassified, the coordinates stay tainted
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)
    if is_product == 0 {
        return false;
    }
    fp2_copy(&mut res.P2.x, &P.x);
    fp2_copy(&mut res.P2.z, &P.y);

    fp2_copy(&mut res.P1.x, &P.x);
    fp2_copy(&mut res.P1.z, &P.z);

    return true;
}

pub fn splitting_check_valid_theta_null_point(th: &EcPoint) -> bool {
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

    return fp2_is_zero(&th.x) == 0 && fp2_is_zero(&th.z) == 0 && fp2_is_equal(&xx, &zz) == 0;
}

pub fn splitting_to_elliptic_product(
    E12: &mut ThetaCoupleCurve,
    P12: &mut [ThetaCouplePoint],
    dual_null_point: &mut ThetaPoint,
    pts: &mut [ThetaPoint],
    numP: usize,
    index: i32,
) -> bool {
    splitting_change_coord_to_product_theta_struct(dual_null_point);

    // A valid elliptic theta null point has no zero coordinate
    let coord_is_zero: u32 = fp2_is_zero(&dual_null_point.x)
        | fp2_is_zero(&dual_null_point.y)
        | fp2_is_zero(&dual_null_point.z)
        | fp2_is_zero(&dual_null_point.t);
    // Validity check on secret-derived theta coordinates that never fails for honest inputs; only the pass/fail bit is
    // declassified, the coordinates stay tainted
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)
    if coord_is_zero != 0 {
        return false;
    }
    let mut th1th2 = ThetaCouplePoint::default();
    if !splitting_tensor_product_to_couple_point(&mut th1th2, dual_null_point) {
        return false;
    }

    for j in 0..numP {
        splitting_change_coord_to_product_theta_struct(&mut pts[j]);
        if !splitting_tensor_product_to_couple_point(&mut P12[j], &pts[j]) {
            return false;
        }
    }

    let mut M = EcChangeCoordMatrix::default();

    // For the verification, the curve is given by th1th2.P1
    // Checking that P1 is valid is done in ec_theta_to_montgomery
    // We still need to check that th1th2.P2 is valid as a sanity verification
    if index == -1 && !splitting_check_valid_theta_null_point(&th1th2.P2) {
        return false;
    }

    if index == 0 || index == 1 || index == -1 {
        if !ec_theta_to_montgomery(&mut E12.E1, Some(&mut M), &th1th2.P1) {
            return false;
        }

        for p in P12[..numP].iter_mut() {
            ec_apply_isomorphism(&mut p.P1, &M);
        }
    }

    if index == 0 || index == 2 {
        if !ec_theta_to_montgomery(&mut E12.E2, Some(&mut M), &th1th2.P2) {
            return false;
        }

        for p in P12[..numP].iter_mut() {
            ec_apply_isomorphism(&mut p.P2, &M);
        }
    }

    return true;
}
