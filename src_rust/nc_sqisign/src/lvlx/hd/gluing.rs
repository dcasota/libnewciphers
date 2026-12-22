//! C: `src/hd/ref/lvlx/gluing.{h,c}` (the first, "gluing" step from an elliptic product).

use super::*;

// Returns 1 if the basis is as expected and 0 otherwise
// We only expect this to fail for malformed signatures, so
// do not require this to run in constant time.
fn verify_two_torsion(
    K1_2: &ThetaCouplePoint,
    K2_2: &ThetaCouplePoint,
    E12: &ThetaCoupleCurve,
) -> i32 {
    // First check if all points in K1_2 or K2_2 are exactly two torsion
    // if they are not then the points did not have order 8 when we started gluing
    if ec_is_two_torsion(&K1_2.P1, &E12.E1) == 0
        || ec_is_two_torsion(&K1_2.P2, &E12.E2) == 0
        || ec_is_two_torsion(&K2_2.P1, &E12.E1) == 0
        || ec_is_two_torsion(&K2_2.P2, &E12.E2) == 0
    {
        return 0;
    }

    // Now ensure that P1, Q1 and P2, Q2 are independent. For points of order two this means that they're not the same
    if (ec_is_equal(&K1_2.P1, &K2_2.P1) != 0) || (ec_is_equal(&K1_2.P2, &K2_2.P2) != 0) {
        return 0;
    }

    return 1;
}

// xDBLADD function specialised to the gluing. Uses the fact that both A24 and P are normalised
// Input:  projective Montgomery points P=(XP:ZP) and Q=(XQ:ZQ) such that xP=XP/ZP and xQ=XQ/ZQ, the difference
//         PQ=P-Q=(XPQ:1), and the Montgomery curve constants A24 = (A+2C/4C:1).
// Output: projective Montgomery points R <- 2*P = (XR:ZR) such that x(2P)=XR/ZR, and S <- P+Q = (XS:ZS) such that =
//         x(Q+P)=XS/ZS.
fn gluing_special_xDBLADD(
    R: &mut EcPoint,
    S: &mut EcPoint,
    P: &EcPoint,
    Q: &EcPoint,
    PQ: &EcPoint,
    A24: &EcPoint,
) {
    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();

    fp2_add(&mut t0, &P.x, &P.z);
    fp2_sub(&mut t1, &P.x, &P.z);
    fp2_sqr(&mut R.x, &t0);
    fp2_sub(&mut t2, &Q.x, &Q.z);
    fp2_add(&mut S.x, &Q.x, &Q.z);
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, &t2);
    fp2_sqr(&mut R.z, &t1);
    let t1_ = t1;
    fp2_mul(&mut t1, &t1_, &S.x);
    fp2_sub(&mut t2, &R.x, &R.z);
    let t1_ = R.x;
    fp2_mul(&mut R.x, &t1_, &R.z);
    fp2_mul(&mut S.x, &A24.x, &t2);
    fp2_sub(&mut S.z, &t0, &t1);
    let t1_ = R.z;
    fp2_add(&mut R.z, &t1_, &S.x);
    fp2_add(&mut S.x, &t0, &t1);
    let t1_ = R.z;
    fp2_mul(&mut R.z, &t1_, &t2);
    let t1_ = S.z;
    fp2_sqr(&mut S.z, &t1_);
    let t1_ = S.x;
    fp2_sqr(&mut S.x, &t1_);
    let t1_ = S.z;
    fp2_mul(&mut S.z, &t1_, &PQ.x);
}

// batch normalize ec points
// assume no one is 0 (i.e.z = 0).
fn batch_ec_normalise_points(Pts: &mut [EcPoint], len: u8) {
    let mut mem = vec![Fp2::default(); len as usize];
    for i in 0..len as usize {
        fp2_copy(&mut mem[i], &Pts[i].z);
    }
    fp2_batched_inv(&mut mem, len as i32);
    for i in 0..len as usize {
        let t1_ = Pts[i].x;
        fp2_mul(&mut Pts[i].x, &t1_, &mem[i]);
        fp2_set_one(&mut Pts[i].z);
    }
}

pub fn gluing_ladder(
    Reven: &mut EcPoint,
    Rodd: &mut EcPoint,
    P: &EcPoint,
    Q: &EcPoint,
    PmQ: &EcPoint,
    pow2: i32,
    curve: &EcCurve,
) {
    // Montgomery ladder adapted to compute a ladder used during gluing.
    // Input: projective Montgomery point P, Q, PmQ, pow2 a power of 2, and
    //        the Montgomery curve constants (A:C) (or A24 = (A+2C/4C:1) if normalized).
    // Output: projective Montgomery points Rodd <- [2^pow2-1]*P  and Reven <- [2^pow2]*P.
    let mut R0 = EcPoint::default();
    let mut R1 = EcPoint::default();

    // assume the curve is normalised

    // R0 <- (1:0), R1 <- P
    fp2_copy(&mut R1.x, &P.x);
    fp2_copy(&mut R1.z, &P.z);
    fp2_copy(&mut R0.x, &Q.x);
    fp2_copy(&mut R0.z, &Q.z);

    // Main loop
    for _i in 0..pow2 {
        let t1_ = R1;
        let t2_ = R0;
        gluing_special_xDBLADD(&mut R1, &mut R0, &t1_, &t2_, PmQ, &curve.A24);
    }

    fp2_copy(&mut Reven.x, &R1.x);
    fp2_copy(&mut Reven.z, &R1.z);
    fp2_copy(&mut Rodd.x, &R0.x);
    fp2_copy(&mut Rodd.z, &R0.z);
}

/*
 * @brief Given in=(P1,P2) such that P1-P2 = diff and pow2, compute out= ([2^pow2]P1,[2^pow2]P1 - P2). This is a
 * technical function used to compute gluing without using the xz-coordinates.
 *
 * @param out Output: the lifted points
 * @param in: the input points
 * @param diff : the difference between points in the input-
 * @param pow2 the desired power of 2
 * @param E an elliptic curve. We assume that A24 is computed and normalised.
 */
fn gluing_double_kernel_couple_points(
    out: &mut ThetaCouplePoint,
    in_: &ThetaCouplePoint,
    diff: &EcPoint,
    pow2: i32,
    E: &EcCurve,
) {
    gluing_ladder(&mut out.P1, &mut out.P2, &in_.P1, &in_.P2, diff, pow2, E);
}

// Apply the change of theta coordinates to a point P.
fn gluing_apply_change_coord(
    res: &mut ThetaPoint,
    M: &GluingChangeCoordMatrix,
    P: &ThetaPoint,
    Pt_not_zero: bool,
) {
    let mut x1 = Fp2::default();
    let mut temp = ThetaPoint::default();

    fp2_mul(&mut temp.x, &P.x, &M.m[0][0]);
    fp2_mul(&mut x1, &P.y, &M.m[0][1]);
    let t1_ = temp.x;
    fp2_add(&mut temp.x, &t1_, &x1);
    fp2_mul(&mut x1, &P.z, &M.m[0][2]);
    let t1_ = temp.x;
    fp2_add(&mut temp.x, &t1_, &x1);

    fp2_mul(&mut temp.y, &P.x, &M.m[1][0]);
    fp2_mul(&mut x1, &P.y, &M.m[1][1]);
    let t1_ = temp.y;
    fp2_add(&mut temp.y, &t1_, &x1);
    fp2_mul(&mut x1, &P.z, &M.m[1][2]);
    let t1_ = temp.y;
    fp2_add(&mut temp.y, &t1_, &x1);

    fp2_mul(&mut temp.z, &P.x, &M.m[2][0]);
    fp2_mul(&mut x1, &P.y, &M.m[2][1]);
    let t1_ = temp.z;
    fp2_add(&mut temp.z, &t1_, &x1);
    fp2_mul(&mut x1, &P.z, &M.m[2][2]);
    let t1_ = temp.z;
    fp2_add(&mut temp.z, &t1_, &x1);

    fp2_mul(&mut temp.t, &P.x, &M.m[3][0]);
    fp2_mul(&mut x1, &P.y, &M.m[3][1]);
    let t1_ = temp.t;
    fp2_add(&mut temp.t, &t1_, &x1);
    fp2_mul(&mut x1, &P.z, &M.m[3][2]);
    let t1_ = temp.t;
    fp2_add(&mut temp.t, &t1_, &x1);

    if Pt_not_zero {
        fp2_mul(&mut x1, &P.t, &M.m[0][3]);
        let t1_ = temp.x;
        fp2_add(&mut temp.x, &t1_, &x1);

        fp2_mul(&mut x1, &P.t, &M.m[1][3]);
        let t1_ = temp.y;
        fp2_add(&mut temp.y, &t1_, &x1);

        fp2_mul(&mut x1, &P.t, &M.m[2][3]);
        let t1_ = temp.z;
        fp2_add(&mut temp.z, &t1_, &x1);

        fp2_mul(&mut x1, &P.t, &M.m[3][3]);
        let t1_ = temp.t;
        fp2_add(&mut temp.t, &t1_, &x1);
    }

    fp2_copy(&mut res.x, &temp.x);
    fp2_copy(&mut res.y, &temp.y);
    fp2_copy(&mut res.z, &temp.z);
    fp2_copy(&mut res.t, &temp.t);
}

// compute the theta_point corresponding to the couple of point T on an elliptic product
pub fn gluing_couple_point_to_theta(
    out: &mut ThetaPoint,
    M: &GluingChangeCoordMatrix,
    T: &ThetaCouplePoint,
) {
    let mut null_point = ThetaPoint::default();

    // null_point = (a : b : c : d)
    // a = P1.x P2.x, b = P1.x P2.z, c = P1.z P2.x, d = P1.z P2.z
    fp2_mul(&mut null_point.x, &T.P1.x, &T.P2.x);
    fp2_mul(&mut null_point.y, &T.P1.x, &T.P2.z);
    fp2_mul(&mut null_point.z, &T.P2.x, &T.P1.z);
    fp2_mul(&mut null_point.t, &T.P1.z, &T.P2.z);

    // Apply the basis change
    gluing_apply_change_coord(out, M, &null_point, true);
}

// Branchless equality mask: all-ones iff a == b. The callers below select on the secret index
// pos; a short-circuit `pos == a || pos == b` may compile to a conditional jump on pos, so the
// selection masks are computed with pure bit arithmetic instead.
fn ct_eq_mask(a: u32, b: u32) -> u32 {
    let d: u32 = a ^ b;
    return ((d | d.wrapping_neg()) >> 31).wrapping_sub(1);
}

/*
 * @brief Given T1 and T2 a basis of E[4], compute the symetric ellements above T1, T2 and T1*T2 that can be used to
 * compute the theta structure induced by T1 and T2.
 *
 * @param basis Output: the symetric ellement basis of T1, T2
 * @param T1_4 a point in E[4]
 * @param T2_4 a point in E[4]
 *
 */
fn compute_symmetric_element(
    basis: &mut GluingSymmetricElementBasis,
    T1_4: &EcPoint,
    T2_4: &EcPoint,
) {
    let mut r1 = Fp2::default();
    let mut r2 = Fp2::default();
    let mut s1 = Fp2::default();
    let mut s2 = Fp2::default();
    let mut tmp1 = Fp2::default();
    let mut tmp2 = Fp2::default();
    let mut pos: u32 = 255;

    // Test if T1_4 or T2_4 is canonical one
    fp2_add(&mut r1, &T1_4.x, &T1_4.z);
    fp2_sub(&mut s1, &T1_4.x, &T1_4.z);
    fp2_add(&mut r2, &T2_4.x, &T2_4.z);
    fp2_sub(&mut s2, &T2_4.x, &T2_4.z);

    pos ^= (pos ^ 0) & fp2_is_zero(&s1);
    pos ^= (pos ^ 1) & fp2_is_zero(&r1);
    pos ^= (pos ^ 2) & fp2_is_zero(&s2);
    pos ^= (pos ^ 3) & fp2_is_zero(&r2);

    // Test if T1_4 + T2_4 is canonical point
    let t1_ = s2;
    fp2_mul(&mut s2, &r1, &t1_); // s2 =  (x1 + z1)(x2 - z2)
    fp2_mul_by_i(&mut r1, &s2, 1); // r1 = i(x1 + z1)(x2 - z2)
    let t1_ = r2;
    fp2_mul(&mut r2, &t1_, &s1); // r2 =  (x1 - z1)(x2 + z2)

    fp2_add(&mut s1, &r1, &r2);
    fp2_sub(&mut s2, &r1, &r2);
    pos ^= (pos ^ 4) & fp2_is_zero(&s1);
    pos ^= (pos ^ 5) & fp2_is_zero(&s2);

    fp2_copy(&mut tmp1, &T1_4.x);
    fp2_copy(&mut tmp2, &T1_4.z);
    let t1_ = tmp1;
    fp2_select(&mut tmp1, &t1_, &T2_4.x, ct_eq_mask(pos >> 1, 0)); // pos == 0 or 1
    let t1_ = tmp2;
    fp2_select(&mut tmp2, &t1_, &T2_4.z, ct_eq_mask(pos >> 1, 0));
    fp2_sqr(&mut s1, &tmp1);
    fp2_sqr(&mut s2, &tmp2);
    fp2_sub(&mut basis.delta, &s1, &s2); // delta = x2^2 - z2^2
    fp2_add(&mut r1, &s1, &s2); // r1 = x2^2 +z2^2
    fp2_mul(&mut r2, &tmp1, &tmp2);
    let t1_ = r2;
    let t2_ = r2;
    fp2_add(&mut r2, &t1_, &t2_); // r2 = 2x2z2

    // g1 = (-r1,-r2),(r2,r1)
    fp2_neg(&mut basis.g1.s00, &r1);
    fp2_copy(&mut basis.g1.s01, &r2);
    fp2_neg(&mut basis.g1.s10, &r2);

    // g2 = (0,-d),(-d,0)
    fp2_set_zero(&mut basis.g2.s00);
    fp2_neg(&mut basis.g2.s01, &basis.delta);
    // g2 = (0,d),(d,0)
    let t1_ = basis.g2.s01;
    fp2_select(
        &mut basis.g2.s01,
        &t1_,
        &basis.delta,
        (pos & 1).wrapping_neg(),
    );
    fp2_copy(&mut basis.g2.s10, &basis.g2.s01);

    // g1 = (-r1,-r2), (r2,r1); g2 = (0,-d),(-d,0)
    fp2_cswap(
        &mut basis.g1.s00,
        &mut basis.g2.s00,
        ct_eq_mask(pos >> 1, 0),
    ); // pos == 0 or 1
    fp2_cswap(
        &mut basis.g1.s01,
        &mut basis.g2.s01,
        ct_eq_mask(pos >> 1, 0),
    );
    fp2_cswap(
        &mut basis.g1.s10,
        &mut basis.g2.s10,
        ct_eq_mask(pos >> 1, 0),
    );

    // g3 = (ir2,ir1),(-ir1,-ir2)
    let flg1: u32 = (ct_eq_mask(pos, 0) | ct_eq_mask(pos, 3) | ct_eq_mask(pos, 4)) & 1;
    // g3 = (-ir2,-ir1),(ir1,ir2)
    let flg2: u32 = (ct_eq_mask(pos, 1) | ct_eq_mask(pos, 2) | ct_eq_mask(pos, 5)) & 1;
    fp2_mul_by_i(&mut basis.g3.s00, &r2, flg1);
    fp2_mul_by_i(&mut basis.g3.s01, &r1, flg2);
    fp2_mul_by_i(&mut basis.g3.s10, &r1, flg1);

    // g2 = (-ir2,-ir1),(ir1,ir2); g3 = (0,-d),(-d,0)
    fp2_cswap(
        &mut basis.g2.s00,
        &mut basis.g3.s00,
        ct_eq_mask(pos >> 1, 2),
    ); // pos == 4 or 5
    fp2_cswap(
        &mut basis.g2.s01,
        &mut basis.g3.s01,
        ct_eq_mask(pos >> 1, 2),
    );
    fp2_cswap(
        &mut basis.g2.s10,
        &mut basis.g3.s10,
        ct_eq_mask(pos >> 1, 2),
    );
}

// Given the appropriate four torsion, computes the change of basis to compute the correct theta null point.
pub fn gluing_basis_compute(
    M: &mut GluingChangeCoordMatrix,
    K1_4: &ThetaCouplePoint,
    K2_4: &ThetaCouplePoint,
) {
    // Compute the four 2x2 matrices for the action by translation on the four points:
    let mut Basis_1 = GluingSymmetricElementBasis::default();
    let mut Basis_2 = GluingSymmetricElementBasis::default();
    let mut delta12 = Fp2::default();
    let mut tmp1 = Fp2::default();

    compute_symmetric_element(&mut Basis_1, &K1_4.P1, &K2_4.P1);
    compute_symmetric_element(&mut Basis_2, &K1_4.P2, &K2_4.P2);

    fp2_mul(&mut delta12, &Basis_1.delta, &Basis_2.delta);

    // Compute the first row
    fp2_copy(&mut M.m[0][0], &delta12);
    fp2_mul(&mut tmp1, &Basis_1.g1.s00, &Basis_2.g1.s00);
    let t1_ = M.m[0][0];
    fp2_add(&mut M.m[0][0], &t1_, &tmp1);
    fp2_mul(&mut tmp1, &Basis_1.g2.s00, &Basis_2.g2.s00);
    let t1_ = M.m[0][0];
    fp2_add(&mut M.m[0][0], &t1_, &tmp1);
    fp2_mul(&mut tmp1, &Basis_1.g3.s00, &Basis_2.g3.s00);
    let t1_ = M.m[0][0];
    fp2_sub(&mut M.m[0][0], &t1_, &tmp1);

    fp2_mul(&mut M.m[0][1], &Basis_1.g1.s00, &Basis_2.g1.s01);
    fp2_mul(&mut tmp1, &Basis_1.g2.s00, &Basis_2.g2.s01);
    let t1_ = M.m[0][1];
    fp2_add(&mut M.m[0][1], &t1_, &tmp1);
    fp2_mul(&mut tmp1, &Basis_1.g3.s00, &Basis_2.g3.s01);
    let t1_ = M.m[0][1];
    fp2_sub(&mut M.m[0][1], &t1_, &tmp1);

    fp2_mul(&mut M.m[0][2], &Basis_1.g1.s01, &Basis_2.g1.s00);
    fp2_mul(&mut tmp1, &Basis_1.g2.s01, &Basis_2.g2.s00);
    let t1_ = M.m[0][2];
    fp2_add(&mut M.m[0][2], &t1_, &tmp1);
    fp2_mul(&mut tmp1, &Basis_1.g3.s01, &Basis_2.g3.s00);
    let t1_ = M.m[0][2];
    fp2_sub(&mut M.m[0][2], &t1_, &tmp1);

    fp2_mul(&mut M.m[0][3], &Basis_1.g1.s01, &Basis_2.g1.s01);
    fp2_mul(&mut tmp1, &Basis_1.g2.s01, &Basis_2.g2.s01);
    let t1_ = M.m[0][3];
    fp2_add(&mut M.m[0][3], &t1_, &tmp1);
    fp2_mul(&mut tmp1, &Basis_1.g3.s01, &Basis_2.g3.s01);
    let t1_ = M.m[0][3];
    fp2_sub(&mut M.m[0][3], &t1_, &tmp1);

    // Compute the second row
    let t1_ = M.m[0][0];
    fp2_mul(&mut M.m[1][0], &Basis_2.g2.s00, &t1_);
    fp2_mul(&mut tmp1, &Basis_2.g2.s10, &M.m[0][1]);
    let t1_ = M.m[1][0];
    fp2_add(&mut M.m[1][0], &t1_, &tmp1);

    let t1_ = M.m[0][0];
    fp2_mul(&mut M.m[1][1], &Basis_2.g2.s01, &t1_);
    fp2_mul(&mut tmp1, &Basis_2.g2.s00, &M.m[0][1]);
    let t1_ = M.m[1][1];
    fp2_sub(&mut M.m[1][1], &t1_, &tmp1);

    let t1_ = M.m[0][2];
    fp2_mul(&mut M.m[1][2], &Basis_2.g2.s00, &t1_);
    fp2_mul(&mut tmp1, &Basis_2.g2.s10, &M.m[0][3]);
    let t1_ = M.m[1][2];
    fp2_add(&mut M.m[1][2], &t1_, &tmp1);

    let t1_ = M.m[0][2];
    fp2_mul(&mut M.m[1][3], &Basis_2.g2.s01, &t1_);
    fp2_mul(&mut tmp1, &Basis_2.g2.s00, &M.m[0][3]);
    let t1_ = M.m[1][3];
    fp2_sub(&mut M.m[1][3], &t1_, &tmp1);

    // Compute the third row
    let t1_ = M.m[0][0];
    fp2_mul(&mut M.m[2][0], &Basis_1.g1.s00, &t1_);
    fp2_mul(&mut tmp1, &Basis_1.g1.s10, &M.m[0][2]);
    let t1_ = M.m[2][0];
    fp2_add(&mut M.m[2][0], &t1_, &tmp1);

    let t1_ = M.m[0][1];
    fp2_mul(&mut M.m[2][1], &Basis_1.g1.s00, &t1_);
    fp2_mul(&mut tmp1, &Basis_1.g1.s10, &M.m[0][3]);
    let t1_ = M.m[2][1];
    fp2_add(&mut M.m[2][1], &t1_, &tmp1);

    let t1_ = M.m[0][0];
    fp2_mul(&mut M.m[2][2], &Basis_1.g1.s01, &t1_);
    fp2_mul(&mut tmp1, &Basis_1.g1.s00, &M.m[0][2]);
    let t1_ = M.m[2][2];
    fp2_sub(&mut M.m[2][2], &t1_, &tmp1);

    let t1_ = M.m[0][1];
    fp2_mul(&mut M.m[2][3], &Basis_1.g1.s01, &t1_);
    fp2_mul(&mut tmp1, &Basis_1.g1.s00, &M.m[0][3]);
    let t1_ = M.m[2][3];
    fp2_sub(&mut M.m[2][3], &t1_, &tmp1);

    // Compute the last row
    let t1_ = M.m[1][0];
    fp2_mul(&mut M.m[3][0], &Basis_1.g1.s00, &t1_);
    fp2_mul(&mut tmp1, &Basis_1.g1.s10, &M.m[1][2]);
    let t1_ = M.m[3][0];
    fp2_add(&mut M.m[3][0], &t1_, &tmp1);

    let t1_ = M.m[1][1];
    fp2_mul(&mut M.m[3][1], &Basis_1.g1.s00, &t1_);
    fp2_mul(&mut tmp1, &Basis_1.g1.s10, &M.m[1][3]);
    let t1_ = M.m[3][1];
    fp2_add(&mut M.m[3][1], &t1_, &tmp1);

    let t1_ = M.m[1][0];
    fp2_mul(&mut M.m[3][2], &Basis_1.g1.s01, &t1_);
    fp2_mul(&mut tmp1, &Basis_1.g1.s00, &M.m[1][2]);
    let t1_ = M.m[3][2];
    fp2_sub(&mut M.m[3][2], &t1_, &tmp1);

    let t1_ = M.m[1][1];
    fp2_mul(&mut M.m[3][3], &Basis_1.g1.s01, &t1_);
    fp2_mul(&mut tmp1, &Basis_1.g1.s00, &M.m[1][3]);
    let t1_ = M.m[3][3];
    fp2_sub(&mut M.m[3][3], &t1_, &tmp1);

    // scalar realignement:
    for i in 0..4 {
        let t1_ = M.m[0][i];
        fp2_mul(&mut M.m[0][i], &t1_, &delta12);
        let t1_ = M.m[1][i];
        fp2_mul(&mut M.m[1][i], &t1_, &Basis_1.delta);
        let t1_ = M.m[2][i];
        fp2_mul(&mut M.m[2][i], &t1_, &Basis_2.delta);
    }
}

/*
 * @brief Compute the gluing isogeny from an elliptic product
 *
 * @param out Output: the theta_gluing
 * @param K1_8 a couple point
 * @param E12 an elliptic curve product
 * @param K2_8 a point in E2[8]
 *
 * out : E1xE2 . A of kernel [4](K1_8,K2_8)
 * if the kernel supplied has the incorrect order, or gluing seems malformed, returns 0, otherwise returns 1.
 */
pub fn gluing_compute(
    out: &mut ThetaGluing,
    E12: &ThetaCoupleCurve,
    K1_8: &ThetaCouplePoint,
    K2_8: &ThetaCouplePoint,
    dual_codomain_bool: bool,
    verify: bool,
) -> i32 {
    // Ensure that we have been given the eight torsion

    // Given points in E[8] x E[8] we need the four torsion below
    let mut K1_4 = ThetaCouplePoint::default();
    let mut K2_4 = ThetaCouplePoint::default();
    let mut K1_2 = ThetaCouplePoint::default();
    let mut K2_2 = ThetaCouplePoint::default();

    theta_DBL_couple_point(&mut K1_4, K1_8, E12);
    theta_DBL_couple_point(&mut K2_4, K2_8, E12);
    theta_DBL_couple_point(&mut K1_2, &K1_4, E12);
    theta_DBL_couple_point(&mut K2_2, &K2_4, E12);

    if verify {
        if verify_two_torsion(&K1_2, &K2_2, E12) == 0 {
            return 0;
        }
    }
    gluing_basis_compute(&mut out.M, &K1_4, &K2_4);

    // apply the base change to the kernel
    let mut TT1 = ThetaPoint::default();
    let mut TT2 = ThetaPoint::default();

    gluing_couple_point_to_theta(&mut TT1, &out.M, K1_8);
    gluing_couple_point_to_theta(&mut TT2, &out.M, K2_8);

    // compute the codomain
    let t1_ = TT1;
    to_squared_theta(&mut TT1, &t1_);
    let t1_ = TT2;
    to_squared_theta(&mut TT2, &t1_);

    // If the kernel is well formed then TT1.t and TT2.t are zero
    // if they are not, we exit early as the signature we are validating is probably malformed
    let t_coords_zero: u32 = fp2_is_zero(&TT1.t) & fp2_is_zero(&TT2.t);
    // Validity check on secret-derived theta coordinates that never fails for honest inputs; only the pass/fail bit is
    // declassified, the coordinates stay tainted
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)
    if t_coords_zero == 0 {
        return 0;
    }
    // Test our projective factors are non zero
    let proj_factor_zero: u32 = fp2_is_zero(&TT1.x)
        | fp2_is_zero(&TT2.x)
        | fp2_is_zero(&TT1.y)
        | fp2_is_zero(&TT2.z)
        | fp2_is_zero(&TT1.z);
    // Same rationale as above
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)
    if proj_factor_zero != 0 {
        return 0; // invalid input
    }

    // Projective factor: Ax
    fp2_mul(&mut out.codomain.x, &TT1.x, &TT2.x);
    fp2_mul(&mut out.codomain.y, &TT1.y, &TT2.x);
    fp2_mul(&mut out.codomain.z, &TT1.x, &TT2.z);
    fp2_set_zero(&mut out.codomain.t);
    // Projective factor: ABCxz
    fp2_mul(&mut out.inv_dual_theta_null.x, &TT1.y, &TT2.z);
    fp2_copy(&mut out.inv_dual_theta_null.y, &out.codomain.z);
    fp2_copy(&mut out.inv_dual_theta_null.z, &out.codomain.y);
    fp2_set_zero(&mut out.inv_dual_theta_null.t);

    // Compute the two components of phi(K1_8) = (x:x:y:y), so inv is (y:y:x:x).
    fp2_mul(&mut out.inv_imageK1_8.x, &TT1.z, &out.inv_dual_theta_null.z);
    fp2_mul(&mut out.inv_imageK1_8.z, &TT1.x, &out.inv_dual_theta_null.x);
    fp2_copy(&mut out.inv_imageK1_8.y, &out.inv_imageK1_8.x);
    fp2_copy(&mut out.inv_imageK1_8.t, &out.inv_imageK1_8.z);

    // Compute the two components of phi(K2_8) = (z:w:z:w), so inv is (w:z:w:z)
    fp2_mul(&mut out.inv_imageK2_8.x, &TT2.y, &out.inv_dual_theta_null.y);
    fp2_mul(&mut out.inv_imageK2_8.y, &TT2.x, &out.inv_dual_theta_null.x);
    fp2_copy(&mut out.inv_imageK2_8.z, &out.inv_imageK2_8.x);
    fp2_copy(&mut out.inv_imageK2_8.t, &out.inv_imageK2_8.y);

    // compute the final codomain
    if !dual_codomain_bool {
        let t1_ = out.codomain;
        theta_hadamard(&mut out.codomain, &t1_);
    }
    return 1;
}

/*
 * @brief Evaluate a gluing isogeny from an elliptic product on a basis
 *
 * @param image1 Output: the theta_point of the image of the first couple of points
 * @param image2 Output : the theta point of the image of the second couple of points
 * @param xyT1: A pair of points (X : Y : Z) on E1E2 to glue using phi
 * @param xyT2: A pair of points (X : Y : Z) on E1E2 to glue using phi
 * @param phi : a gluing isogeny E1 x E2 . A
 *
 **/
pub fn gluing_eval_point_bary(
    image: &mut ThetaPoint,
    add_comp1: &EcBaryCoordinates,
    add_comp2: &EcBaryCoordinates,
    phi: &ThetaGluing,
    aux_point_inv: &ThetaPoint,
    dual_codomain_bool: bool,
) {
    let mut T1 = ThetaPoint::default();
    let mut T2 = ThetaPoint::default();

    // Compute T1 and T2 derived from the cross addition components.
    fp2_mul(&mut T1.x, &add_comp1.u, &add_comp2.u); // T1x = u1u2
    fp2_mul(&mut T2.t, &add_comp1.v, &add_comp2.v); // T2t = v1v2
    let t1_ = T1.x;
    fp2_add(&mut T1.x, &t1_, &T2.t); // T1x = u1u2 + v1v2
    fp2_mul(&mut T1.y, &add_comp1.u, &add_comp2.w); // T1y = u1w2
    fp2_mul(&mut T1.z, &add_comp1.w, &add_comp2.u); // T1z = w1u2
    fp2_mul(&mut T1.t, &add_comp1.w, &add_comp2.w); // T1t = w1w2
    fp2_add(&mut T2.x, &add_comp1.u, &add_comp1.v); // T2x = (u1+v1)
    fp2_add(&mut T2.y, &add_comp2.u, &add_comp2.v); // T2y = (u2+v2)
    let t1_ = T2.x;
    fp2_mul(&mut T2.x, &t1_, &T2.y); // T2x = (u1+v1)(u2+v2)
    let t1_ = T2.x;
    fp2_sub(&mut T2.x, &t1_, &T1.x); // T1x = v1u2 + u1v2
    fp2_mul(&mut T2.y, &add_comp1.v, &add_comp2.w); // T2y = v1w2
    fp2_mul(&mut T2.z, &add_comp1.w, &add_comp2.v); // T2z = w1v2
    fp2_set_zero(&mut T2.t); // T2t = 0

    // Apply the basis change and compute their respective square
    // theta(P+Q) = M.T1 - M.T2 and theta(P-Q) = M.T1 + M.T2
    let t1_ = T1;
    gluing_apply_change_coord(&mut T1, &phi.M, &t1_, true);
    let t1_ = T2;
    gluing_apply_change_coord(&mut T2, &phi.M, &t1_, false);
    let t1_ = T1;
    pointwise_square(&mut T1, &t1_);
    let t1_ = T2;
    pointwise_square(&mut T2, &t1_);

    // the difference between the two is therefore theta(P+Q)theta(P-Q) whose theta_hadamard transform is then the
    // product of the dual theta_points of phi(P) and phi(Q).
    let t1_ = T1.x;
    fp2_sub(&mut T1.x, &t1_, &T2.x);
    let t1_ = T1.y;
    fp2_sub(&mut T1.y, &t1_, &T2.y);
    let t1_ = T1.z;
    fp2_sub(&mut T1.z, &t1_, &T2.z);
    let t1_ = T1.t;
    fp2_sub(&mut T1.t, &t1_, &T2.t);
    let t1_ = T1;
    theta_hadamard(&mut T1, &t1_);

    // Compute (x, y, z, t)
    // As imageK1_8 = (x:x:y:y), its inverse is (y:y:x:x).
    fp2_mul(&mut image.x, &T1.x, &aux_point_inv.x);
    fp2_mul(&mut image.y, &T1.y, &aux_point_inv.y);
    fp2_mul(&mut image.z, &T1.z, &aux_point_inv.z);
    fp2_mul(&mut image.t, &T1.t, &aux_point_inv.t);

    if !dual_codomain_bool {
        let t1_ = *image;
        theta_hadamard(image, &t1_);
    }
}

// Same as gluing_eval_point but in the very special case where we already know that the point will have a zero
// coordinate at the place where the zero coordinate of the dual_theta_nullpoint would have made the computation
// difficult
pub fn gluing_eval_point_special_case(
    image: &mut ThetaPoint,
    P: &ThetaCouplePoint,
    phi: &ThetaGluing,
    dual_codomain_bool: bool,
) -> i32 {
    let mut T = ThetaPoint::default();

    // Apply the basis change
    gluing_couple_point_to_theta(&mut T, &phi.M, P);

    // Apply the to_squared_theta transform
    let t1_ = T;
    to_squared_theta(&mut T, &t1_);

    // This coordinate should always be 0 in a gluing because D=0. If this is not the case, something went very wrong,
    // so reject
    let t_coord_zero: u32 = fp2_is_zero(&T.t);
    // Validity check on secret-derived theta coordinates that never fails for honest inputs; only the pass/fail bit is
    // declassified, the coordinates stay tainted
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)
    if t_coord_zero == 0 {
        return 0;
    }
    // Compute (x, y, z, t)
    fp2_mul(&mut image.x, &T.x, &phi.inv_dual_theta_null.x);
    fp2_mul(&mut image.y, &T.y, &phi.inv_dual_theta_null.y);
    fp2_mul(&mut image.z, &T.z, &phi.inv_dual_theta_null.z);
    fp2_set_zero(&mut image.t);

    if !dual_codomain_bool {
        let t1_ = *image;
        theta_hadamard(image, &t1_);
    }
    return 1;
}

/// Return value of [`gluing_start_chain`] when the gluing isogeny could not be computed: distinct from
/// every valid strategy index (which is >= -1). (C: `GLUING_START_CHAIN_FAILED`.)
pub const GLUING_START_CHAIN_FAILED: i32 = -2;

pub fn gluing_start_chain(
    first_step: &mut ThetaGluing,
    thetaQ1: &mut [ThetaPoint],
    thetaQ2: &mut [ThetaPoint],
    pts: &mut [ThetaPoint],
    todo: &mut [u16],
    space: u8,
    numP: u8,
    E12: &ThetaCoupleCurve,
    P12: &[ThetaCouplePoint],
    ker: &ThetaKernelCouplePoints,
    mode: i8,
) -> i32 {
    let mut current: usize = 0;

    // T_11, T_21 are both over E1, T_12, T_22 are over E2
    let mut T_11 = vec![ThetaCouplePoint::default(); space as usize];
    let mut T_12 = vec![ThetaCouplePoint::default(); space as usize];
    let mut T_21 = vec![ThetaCouplePoint::default(); space as usize];
    let mut T_22 = vec![ThetaCouplePoint::default(); space as usize];

    // normalise points
    {
        let mut ker_pts = [EcPoint::default(); 4];
        ec_copy_point(&mut ker_pts[0], &ker.T1.P1);
        ec_copy_point(&mut ker_pts[1], &ker.T1.P2);
        ec_copy_point(&mut ker_pts[2], &ker.T2.P1);
        ec_copy_point(&mut ker_pts[3], &ker.T2.P2);
        batch_ec_normalise_points(&mut ker_pts, 4);

        // init couple point to (P,0)
        ec_copy_point(&mut T_11[0].P1, &ker_pts[0]);
        ec_point_init(&mut T_11[0].P2);
        ec_copy_point(&mut T_12[0].P1, &ker_pts[1]);
        ec_point_init(&mut T_12[0].P2);
        ec_copy_point(&mut T_21[0].P1, &ker_pts[2]);
        ec_point_init(&mut T_21[0].P2);
        ec_copy_point(&mut T_22[0].P1, &ker_pts[3]);
        ec_point_init(&mut T_22[0].P2);
    }

    while todo[current] != 1 {
        current += 1;
        // the gluing isogeny is quite a bit more expensive than the others, so we adjust the usual splitting rule here
        // a little bit: towards the end of the doubling chain it will be cheaper to recompute the doublings after
        // evaluation than to push the intermediate points.
        let num_dbls: u16 = if todo[current - 1] >= 16 {
            todo[current - 1] / 2
        } else {
            todo[current - 1] - 1
        };
        let t1_ = T_11[current - 1];
        let t2_ = T_11[0].P1;
        gluing_double_kernel_couple_points(
            &mut T_11[current],
            &t1_,
            &t2_,
            num_dbls as i32,
            &E12.E1,
        );
        let t1_ = T_12[current - 1];
        let t2_ = T_12[0].P1;
        gluing_double_kernel_couple_points(
            &mut T_12[current],
            &t1_,
            &t2_,
            num_dbls as i32,
            &E12.E2,
        );
        let t1_ = T_21[current - 1];
        let t2_ = T_21[0].P1;
        gluing_double_kernel_couple_points(
            &mut T_21[current],
            &t1_,
            &t2_,
            num_dbls as i32,
            &E12.E1,
        );
        let t1_ = T_22[current - 1];
        let t2_ = T_22[0].P1;
        gluing_double_kernel_couple_points(
            &mut T_22[current],
            &t1_,
            &t2_,
            num_dbls as i32,
            &E12.E2,
        );

        todo[current] = todo[current - 1] - num_dbls;
    }

    // kernel points for the remaining isogeny steps
    {
        // compute the gluing isogeny
        let mut K1_8 = ThetaCouplePoint::default();
        let mut K2_8 = ThetaCouplePoint::default();
        ec_copy_point(&mut K1_8.P1, &T_11[current].P1);
        ec_copy_point(&mut K1_8.P2, &T_12[current].P1);
        ec_copy_point(&mut K2_8.P1, &T_21[current].P1);
        ec_copy_point(&mut K2_8.P2, &T_22[current].P1);

        // Upstream returned 0 on failure here and below, which is also the legitimate value of `current`
        // after a successful start; see GLUING_START_CHAIN_FAILED.
        if gluing_compute(first_step, E12, &K1_8, &K2_8, false, (mode == -1)) == 0 {
            return GLUING_START_CHAIN_FAILED;
        }

        // evaluate special points
        for j in 0..numP as usize {
            if gluing_eval_point_special_case(&mut pts[j], &P12[j], first_step, false) == 0 {
                return GLUING_START_CHAIN_FAILED;
            }
        }

        // push kernel points through gluing isogeny
        let mut add_comp1 = EcBaryCoordinates::default();
        let mut add_comp2 = EcBaryCoordinates::default();

        // compute the first point
        ec_points_to_bary_coordinates(&mut add_comp1, &K1_8.P1, &T_11[0].P1, &T_11[current].P2); // [2^{f-3}]P, P, [2^{f-3}-1]P
        ec_points_to_bary_coordinates(&mut add_comp2, &K1_8.P2, &T_12[0].P1, &T_12[current].P2); // [2^{f-3}]Q, Q, [2^{f-3}-1]Q
        gluing_eval_point_bary(
            &mut thetaQ1[0],
            &add_comp1,
            &add_comp2,
            first_step,
            &first_step.inv_imageK1_8,
            true,
        );
        ec_points_to_bary_coordinates(&mut add_comp1, &K2_8.P1, &T_21[0].P1, &T_21[current].P2); // [2^{f-3}]P, P, [2^{f-3}-1]P
        ec_points_to_bary_coordinates(&mut add_comp2, &K2_8.P2, &T_22[0].P1, &T_22[current].P2); // [2^{f-3}]Q, Q, [2^{f-3}-1]Q
        gluing_eval_point_bary(
            &mut thetaQ2[0],
            &add_comp1,
            &add_comp2,
            first_step,
            &first_step.inv_imageK2_8,
            true,
        );
        todo[0] -= 1;
        // compute the inverse of both points

        let mut inv_phiK1 = ThetaPoint::default();
        let mut inv_phiK2 = ThetaPoint::default();
        theta_invert_point(&mut inv_phiK1, &thetaQ1[0]);
        theta_invert_point(&mut inv_phiK2, &thetaQ2[0]);
        let t1_ = thetaQ1[0];
        theta_hadamard(&mut thetaQ1[0], &t1_);
        let t1_ = thetaQ2[0];
        theta_hadamard(&mut thetaQ2[0], &t1_);

        for j in 1..current {
            ec_points_to_bary_coordinates(&mut add_comp1, &T_11[j].P1, &T_11[0].P1, &T_11[j].P2); //[2^x]P, P, [2^x-1]P
            ec_points_to_bary_coordinates(&mut add_comp2, &T_12[j].P1, &T_12[0].P1, &T_12[j].P2); //[2^x]Q, Q, [2^x-1]Q
            gluing_eval_point_bary(
                &mut thetaQ1[j],
                &add_comp1,
                &add_comp2,
                first_step,
                &inv_phiK1,
                false,
            );
            ec_points_to_bary_coordinates(&mut add_comp1, &T_21[j].P1, &T_21[0].P1, &T_21[j].P2); //[2^x]P, P, [2^x-1]P
            ec_points_to_bary_coordinates(&mut add_comp2, &T_22[j].P1, &T_22[0].P1, &T_22[j].P2); //[2^x]Q, Q, [2^x-1]Q
            gluing_eval_point_bary(
                &mut thetaQ2[j],
                &add_comp1,
                &add_comp2,
                first_step,
                &inv_phiK2,
                false,
            );
            todo[j] -= 1;
        }

        return current as i32 - 1;
    }
}
