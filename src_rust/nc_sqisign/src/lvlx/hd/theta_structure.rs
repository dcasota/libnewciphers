//! C: `src/hd/ref/lvlx/theta_structure.{h,c}` (theta points, Hadamard transform, doubling).

use super::super::gf::*;
use super::*;

/*
 * @ingroup hd_module
 * @defgroup hd_theta Theta structures
 * @{
 */

/*
 * @brief Perform the theta_hadamard transform on a theta point
 *
 * @param out Output: the theta_point
 * @param in a theta point*
 * in = (x,y,z,t)
 * out = (x+y+z+t, x-y+z-t, x+y-z-t, x-y-z+t)
 *
 */
pub fn theta_hadamard(out: &mut ThetaPoint, in_: &ThetaPoint) {
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();
    let mut t3 = Fp2::default();
    let mut t4 = Fp2::default();

    // t1 = x + y
    fp2_add(&mut t1, &in_.x, &in_.y);
    // t2 = x - y
    fp2_sub(&mut t2, &in_.x, &in_.y);
    // t3 = z + t
    fp2_add(&mut t3, &in_.z, &in_.t);
    // t4 = z - t
    fp2_sub(&mut t4, &in_.z, &in_.t);

    fp2_add(&mut out.x, &t1, &t3);
    fp2_add(&mut out.y, &t2, &t4);
    fp2_sub(&mut out.z, &t1, &t3);
    fp2_sub(&mut out.t, &t2, &t4);
}

/*
 * @brief compute the projective inverse of a point. Assumes it has no zero null coefficient
 *
 * @param inv Output: the inverse theta_point
 * @param in a theta point*
 * in = (x,y,z,t)
 * out = (yzt, xzt, xyt, xyz)
 */
pub fn theta_invert_point(inv: &mut ThetaPoint, in_: &ThetaPoint) {
    let mut a = Fp2::default();
    let mut b = Fp2::default();
    let mut c = Fp2::default();
    let mut d = Fp2::default();
    fp2_mul(&mut a, &in_.x, &in_.y);
    fp2_mul(&mut d, &in_.z, &in_.t);
    fp2_copy(&mut b, &in_.x);
    fp2_copy(&mut c, &in_.z);
    fp2_mul(&mut inv.x, &in_.y, &d);
    fp2_mul(&mut inv.y, &b, &d);
    fp2_mul(&mut inv.z, &in_.t, &a);
    fp2_mul(&mut inv.t, &c, &a);
}

/*
 * @brief Square the coordinates of a theta point
 * @param out Output: the theta_point
 * @param in a theta point*
 * in = (x,y,z,t)
 * out = (x^2, y^2, z^2, t^2)
 *
 */
pub fn pointwise_square(out: &mut ThetaPoint, in_: &ThetaPoint) {
    fp2_sqr(&mut out.x, &in_.x);
    fp2_sqr(&mut out.y, &in_.y);
    fp2_sqr(&mut out.z, &in_.z);
    fp2_sqr(&mut out.t, &in_.t);
}

/*
 * @brief Square the coordinates of a theta point
 * @param out Output: the dot-product of those points
 * @param P a theta point*
 * @param Q a theta point*
 * in = (x,y,z,t), (a,b,c,d)
 * out = (xa, yb, zc, td)
 *
 */
pub fn pointwise_product(out: &mut ThetaPoint, P: &ThetaPoint, Q: &ThetaPoint) {
    fp2_mul(&mut out.x, &P.x, &Q.x);
    fp2_mul(&mut out.y, &P.y, &Q.y);
    fp2_mul(&mut out.z, &P.z, &Q.z);
    fp2_mul(&mut out.t, &P.t, &Q.t);
}

/*
 * @brief Copy a theta point
 * @param out Output: the copy
 * @param in a theta point*
 *
 */
pub fn theta_copy(out: &mut ThetaPoint, in_: &ThetaPoint) {
    fp2_copy(&mut out.x, &in_.x);
    fp2_copy(&mut out.y, &in_.y);
    fp2_copy(&mut out.z, &in_.z);
    fp2_copy(&mut out.t, &in_.t);
}

/*
 * @brief Square the coordinates and then perform the theta_hadamard transform
 *
 * @param out Output: the theta_point
 * @param in a theta point*
 * in = (x,y,z,t)
 * out = (x^2+y^2+z^2+t^2, x^2-y^2+z^2-t^2, x^2+y^2-z^2-t^2, x^2-y^2-z^2+t^2)
 *
 */
pub fn to_squared_theta(out: &mut ThetaPoint, in_: &ThetaPoint) {
    pointwise_square(out, in_);
    let t1_ = *out;
    theta_hadamard(out, &t1_);
}

pub fn theta_extract_dual_null_point(dual_null_point: &mut ThetaPoint, A: &ThetaStructure) {
    // Reminder, inv_dual_null_point is
    // A^{-1} = CzBxDw = (BCD)(xzw)
    // C^{-1} = AzBxDw = (ABD)(xzw)
    // B^{-1} = AxCzDw = (ACD)(xzw)
    // D^{-1} = AxCzBw = (ABC)(xzw)
    // and dbl_data := (Az, Ax, Bx, Bw), so
    // C = AxCzBw = C(ABxzw) = D^{-1}
    // D = AzBxDw = D(ABxzw) = C^{-1}
    // A = AzAxBw = A(ABxzw) = Az * Ax * Bw
    // B = AzBxBw = B(ABxzw) = Az * Bx * Bw

    let mut tmp = Fp2::default();
    fp2_copy(&mut dual_null_point.t, &A.inv_dual_null_point.z);
    fp2_copy(&mut dual_null_point.z, &A.inv_dual_null_point.t);
    fp2_mul(&mut tmp, &A.dbl_data.x, &A.dbl_data.t);
    fp2_mul(&mut dual_null_point.x, &tmp, &A.dbl_data.y);
    fp2_mul(&mut dual_null_point.y, &tmp, &A.dbl_data.z);
}

pub fn theta_precomputation(A: &mut ThetaStructure) {
    if A.precomputation {
        return;
    }

    let mut dual_null_point = ThetaPoint::default();
    theta_extract_dual_null_point(&mut dual_null_point, A);
    let t1_ = dual_null_point;
    to_squared_theta(&mut dual_null_point, &t1_);
    theta_invert_point(&mut A.inv_sqr_null_point, &dual_null_point);

    A.precomputation = true;
}

pub fn theta_DBL(out: &mut ThetaPoint, A: &mut ThetaStructure, in_: &ThetaPoint) {
    if !A.precomputation {
        theta_precomputation(A);
    }
    to_squared_theta(out, in_);
    let t1_ = *out;
    pointwise_square(out, &t1_);

    let t1_ = *out;
    pointwise_product(out, &t1_, &A.inv_sqr_null_point);
    let t1_ = *out;
    theta_hadamard(out, &t1_);
    let t1_ = *out;
    pointwise_product(out, &t1_, &A.inv_dual_null_point);
}

pub fn theta_DBL_iter(out: &mut ThetaPoint, A: &mut ThetaStructure, in_: &ThetaPoint, exp: u16) {
    if exp == 0 {
        *out = *in_;
    } else {
        theta_DBL(out, A, in_);
        for _i in 1..exp {
            let t1_ = *out;
            theta_DBL(out, A, &t1_);
        }
    }
}

pub fn theta_is_product_theta_point(P: &ThetaPoint) -> u32 {
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();
    fp2_mul(&mut t1, &P.x, &P.t);
    fp2_mul(&mut t2, &P.y, &P.z);
    return fp2_is_equal(&t1, &t2);
}
