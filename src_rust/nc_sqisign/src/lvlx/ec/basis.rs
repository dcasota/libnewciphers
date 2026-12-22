//! C: `src/ec/ref/lvlx/basis.c` (deterministic 2^f-torsion bases with hints).

use super::super::params::{p_cofactor_for_2f, P_COFACTOR_FOR_2F_BITLENGTH, TORSION_EVEN_POWER};
use super::*;

fn difference_point(
    PQ: &mut EcPoint,
    PmQ: &mut EcPoint,
    P: &EcPoint,
    Q: &EcPoint,
    curve: &EcCurve,
) {
    // Given P,Q in projective x-only, computes a deterministic choice for (P-Q)
    // Based on Proposition 3 of https://eprint.iacr.org/2017/518.pdf

    let mut Bxx = Fp2::default();
    let mut Bxz = Fp2::default();
    let mut Bzz = Fp2::default();
    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();

    fp2_mul(&mut t0, &P.x, &Q.x);
    fp2_mul(&mut t1, &P.z, &Q.z);
    fp2_sub(&mut Bxx, &t0, &t1);
    let t1_ = Bxx;
    fp2_sqr(&mut Bxx, &t1_);
    let t1_ = Bxx;
    fp2_mul(&mut Bxx, &t1_, &curve.C); // C*(P.x*Q.x-P.z*Q.z)^2
    fp2_add(&mut Bxz, &t0, &t1);
    fp2_mul(&mut t0, &P.x, &Q.z);
    fp2_mul(&mut t1, &P.z, &Q.x);
    fp2_add(&mut Bzz, &t0, &t1);
    let t1_ = Bxz;
    fp2_mul(&mut Bxz, &t1_, &Bzz); // (P.x*Q.x+P.z*Q.z)(P.x*Q.z+P.z*Q.x)
    fp2_sub(&mut Bzz, &t0, &t1);
    let t1_ = Bzz;
    fp2_sqr(&mut Bzz, &t1_);
    let t1_ = Bzz;
    fp2_mul(&mut Bzz, &t1_, &curve.C); // C*(P.x*Q.z-P.z*Q.x)^2
    let t1_ = Bxz;
    fp2_mul(&mut Bxz, &t1_, &curve.C); // C*(P.x*Q.x+P.z*Q.z)(P.x*Q.z+P.z*Q.x)
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, &t1);
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, &curve.A);
    let t1_ = t0;
    let t2_ = t0;
    fp2_add(&mut t0, &t1_, &t2_);
    let t1_ = Bxz;
    fp2_add(&mut Bxz, &t1_, &t0); // C*(P.x*Q.x+P.z*Q.z)(P.x*Q.z+P.z*Q.x) + 2*A*P.x*Q.z*P.z*Q.x

    // To ensure that the denominator is a fourth power in Fp, we normalize by C*C_bar^2*(P.x*Q.z-P.z*Q.x)bar^2
    fp_copy(&mut t0.re, &curve.C.re);
    fp_neg(&mut t0.im, &curve.C.im);
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, &curve.C); // C * C_bar

    fp_copy(&mut t1.re, &Bzz.re);
    fp_neg(&mut t1.im, &Bzz.im);
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, &t1); // C*C_bar^2*(P.x*Q.z-P.z*Q.x)bar^2

    let t1_ = Bxx;
    fp2_mul(&mut Bxx, &t1_, &t0);
    let t1_ = Bxz;
    fp2_mul(&mut Bxz, &t1_, &t0);
    let t1_ = Bzz;
    fp2_mul(&mut Bzz, &t1_, &t0);

    // Solving quadratic equation
    fp2_sqr(&mut t0, &Bxz);
    fp2_mul(&mut t1, &Bxx, &Bzz);
    let t1_ = t0;
    fp2_sub(&mut t0, &t1_, &t1);
    // No need to check if t0 is square, as per the entangled basis algorithm.
    fp2_sqrt(&mut t0);
    fp2_add(&mut PQ.x, &Bxz, &t0);
    fp2_sub(&mut PmQ.x, &Bxz, &t0);
    fp2_copy(&mut PQ.z, &Bzz);
    fp2_copy(&mut PmQ.z, &Bzz);
}

// Given an x-coordinate, determines if this is a valid point on the curve. Assumes C=1.
fn is_on_curve(x: &Fp2, curve: &EcCurve) -> u32 {
    let mut t0 = Fp2::default();

    fp2_add(&mut t0, x, &curve.A); // x + (A/C)
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, x); // x^2 + (A/C)*x
    let t1_ = t0;
    fp2_add_one(&mut t0, &t1_); // x^2 + (A/C)*x + 1
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, x); // x^3 + (A/C)*x^2 + x

    return fp2_is_square(&t0);
}

// Helper function which given a point of order k*2^n with n maximal and k odd, computes a point of order 2^f
fn clear_cofactor_for_maximal_even_order(P: &mut EcPoint, curve: &mut EcCurve, f: i32) {
    // clear out the odd cofactor to get a point of order 2^n
    let t1_ = *P;
    ec_mul(
        P,
        &p_cofactor_for_2f,
        P_COFACTOR_FOR_2F_BITLENGTH as i32,
        &t1_,
        curve,
    );

    // clear the power of two to get a point of order 2^f
    for _i in 0..(TORSION_EVEN_POWER as i32 - f) {
        let t1_ = *P;
        ec_xDBL_A24(P, &t1_, &curve.A24, curve.is_A24_computed_and_normalized);
    }
}

// Helper function which finds an NQR -1 / (1 + i*b) for entangled basis generation
fn find_nqr_factor(P: &mut EcPoint, curve: &EcCurve, start: u8) -> u8 {
    // factor = -1/(1 + i*b) for b in Fp will be NQR whenever 1 + b^2 is NQR in Fp, so we find one of these and then
    // invert (1 + i*b). We store b as a u8 hint to save time in verification.

    // We return the hint as a u8, but use (uint16_t)n to give 2^16 - 1 to make failure cryptographically negligible,
    // with a fallback when n > 128 is required.
    let hint: u8;
    let mut found: bool;
    let mut n: u16 = start as u16;

    let mut qr_b: bool = true;
    let mut b = Fp::default();
    let mut tmp = Fp::default();
    let mut z = Fp2::default();
    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();

    loop {
        while qr_b {
            // find b with 1 + b^2 a non-quadratic residue
            fp_set_small(
                &mut tmp,
                ((n as u32).wrapping_mul(n as u32).wrapping_add(1)) as u64,
            );
            qr_b = fp_is_square(&tmp) != 0;
            n = n.wrapping_add(1); // keeps track of b = n - 1
        }

        // for Px := -A/(1 + i*b) to be on the curve is equivalent to A^2*(z-1) - z^2 NQR for z = 1 + i*b
        // thus prevents unnecessary inversion pre-check

        // t0 = z - 1 = i*b
        // t1 = z = 1 + i*b
        fp_set_small(&mut b, ((n as u32).wrapping_sub(1)) as u64);
        fp2_set_zero(&mut t0);
        fp2_set_one(&mut z);
        fp_copy(&mut z.im, &b);
        fp_copy(&mut t0.im, &b);

        // A^2*(z-1) - z^2
        fp2_sqr(&mut t1, &curve.A);
        let t1_ = t0;
        fp2_mul(&mut t0, &t1_, &t1); // A^2 * (z - 1)
        fp2_sqr(&mut t1, &z);
        let t1_ = t0;
        fp2_sub(&mut t0, &t1_, &t1); // A^2 * (z - 1) - z^2
        found = fp2_is_square(&t0) == 0;
        // The search trajectory (and the accepted b) is the published basis hint, so the found bit is public;
        // the curve itself stays tainted
        // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)

        qr_b = true;
        // public: see above
        if found {
            break;
        }
    }

    // set P to -A : (1 + i*b)
    fp2_copy(&mut P.x, &curve.A);
    let t1_ = P.x;
    fp2_neg(&mut P.x, &t1_);
    fp2_copy(&mut P.z, &z);

    /*
     * With very low probability n will not fit in 7 bits.
     * We set hint = 0 which signals failure and the need
     * to generate a value on the fly during verification
     */
    hint = if n <= 128 { (n - 1) as u8 } else { 0 };

    return hint;
}

// Helper function which sets P, Q using that A is a nqr
fn PQ_from_nqr(P: &mut EcPoint, Q: &mut EcPoint, curve: &EcCurve, start: u8) -> u8 {
    let hint: u8 = find_nqr_factor(P, curve, start);

    // Q has x-coordinate -(x(P) + A) which we set projectively as Q = (-(xP + A*zP) : zP)
    fp2_mul(&mut Q.x, &curve.A, &P.z);
    let t1_ = Q.x;
    fp2_add(&mut Q.x, &t1_, &P.x);
    let t1_ = Q.x;
    fp2_neg(&mut Q.x, &t1_);
    fp2_copy(&mut Q.z, &P.z);

    return hint;
}

// Helper function which finds a point x(P) = n * A
fn find_nA_x_coord(x: &mut Fp2, curve: &EcCurve, start: u8) -> u8 {
    // The hint claims A is a NQR but is untrusted; a wrong claim is rejected later.

    // when A is NQR we allow x(P) to be a multiple n*A of A
    let mut n: u8 = start;
    if n == 1 {
        fp2_copy(x, &curve.A);
    } else {
        fp2_mul_small(x, &curve.A, n as u32);
    }

    loop {
        let on_curve: u32 = is_on_curve(x, curve);
        // The search trajectory (and the accepted n) is the published basis hint, so this bit is public;
        // the curve itself stays tainted
        // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)
        if on_curve != 0 {
            break;
        }
        let t1_ = *x;
        fp2_add(x, &t1_, &curve.A);
        n = n.wrapping_add(1);
    }

    /*
     * With very low probability (1/2^128), n will not fit in 7 bits. In this case, we set hint = 0 which signals
     * failure and the need to generate a value on the fly during verification
     */
    let hint: u8 = if n < 128 { n } else { 0 };
    return hint;
}

// Helper function which sets P, Q using that A is a qr
fn PQ_from_qr(P: &mut EcPoint, Q: &mut EcPoint, curve: &EcCurve, start: u8) -> u8 {
    let hint: u8 = find_nA_x_coord(&mut P.x, curve, start);
    fp2_set_one(&mut P.z);

    // Q = (-(A + xP) : 1)
    fp2_add(&mut Q.x, &curve.A, &P.x);
    let t1_ = Q.x;
    fp2_neg(&mut Q.x, &t1_);
    fp2_set_one(&mut Q.z);

    return hint;
}

// The entangled basis generation does not allow A = 0 so we simply return the one we have already precomputed
fn ec_basis_E0_2f(PQ2: &mut EcBasis, curve: &EcCurve, f: i32) {
    let mut P = EcPoint::default();
    let mut Q = EcPoint::default();

    // Set P, Q to precomputed (X : 1) values
    fp2_copy(&mut P.x, &basis_e0_px());
    fp2_copy(&mut Q.x, &basis_e0_qx());
    fp2_set_one(&mut P.z);
    fp2_set_one(&mut Q.z);

    // clear the power of two to get a point of order 2^f
    for _i in 0..(TORSION_EVEN_POWER as i32 - f) {
        let t1_ = P;
        ec_xDBL_E0(&mut P, &t1_);
        let t1_ = Q;
        ec_xDBL_E0(&mut Q, &t1_);
    }

    // Set P, Q in the basis and compute x(P - Q)
    ec_copy_point(&mut PQ2.P, &P);
    ec_copy_point(&mut PQ2.Q, &Q);
    difference_point(&mut P, &mut PQ2.PmQ, &PQ2.P, &PQ2.Q, curve);
}

// Computes a basis E[2^f] = <P, Q> where the point Q is above (0 : 0) and
// stores hints as an array for faster recomputation at a later point.
// The parameter e, if not 0, is here if the recomputation in
// ec_curve_to_basis_2f_from_hint only needs points of order 2^e rather
// than 2^f. In that case, to ensure we get the same point, we need to
// normalize the points of order 2^e in this function (in a way compatible
// with difference_point which will be called by
// ec_curve_to_basis_2f_from_hint)
pub fn ec_curve_to_basis_2f_to_hint(PQ2: &mut EcBasis, curve: &mut EcCurve, f: i32, e: i32) -> u8 {
    // Normalise (A/C : 1) and ((A + 2)/4 : 1)
    ec_normalize_curve_and_A24(curve);

    let a_is_zero: u32 = fp2_is_zero(&curve.A);
    // Whether A == 0 and whether A is a QR are public properties of the curve (the latter is the LSB of the published
    // hint); the curve itself stays tainted
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)
    if a_is_zero != 0 {
        ec_basis_E0_2f(PQ2, curve, f);
        return 0;
    }

    let hint: u8;
    let hint_A: bool = fp2_is_square(&curve.A) != 0;
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)

    // Compute the points P, Q
    let mut P = EcPoint::default();
    let mut Q = EcPoint::default();

    if !hint_A {
        // when A is NQR we allow x(P) to be a multiple n*A of A
        hint = PQ_from_qr(&mut P, &mut Q, curve, 1);
    } else {
        // when A is QR we instead have to find (1 + b^2) a NQR such that P = (-A : (1 + i*b))
        hint = PQ_from_nqr(&mut P, &mut Q, curve, 1);
    }

    // clear out the odd cofactor to get a point of order 2^f
    clear_cofactor_for_maximal_even_order(&mut P, curve, f);
    clear_cofactor_for_maximal_even_order(&mut Q, curve, f);

    // compute PmQ, set PmQ to Q to ensure Q above (0,0)
    ec_copy_point(&mut PQ2.P, &P);
    ec_copy_point(&mut PQ2.PmQ, &Q);
    difference_point(&mut P, &mut PQ2.Q, &PQ2.P, &PQ2.PmQ, curve);

    if e > 0 {
        // warning: Q and PmQ are permuted above...
        let mut Q2 = EcPoint::default();

        // &PQ2.Q store our P-Q candidate, and we stored P+Q in P above
        // Q stores 2^{e-f} (P-Q), and Q2 2^{e-f} (P+Q)
        ec_dbl_iter(&mut Q, f - e, &PQ2.Q, curve);
        ec_dbl_iter(&mut Q2, f - e, &P, curve);

        let mut t0 = Fp2::default();
        let mut t1 = Fp2::default();
        let mut t2 = Fp2::default();

        // Compute (Q.x Q2.z - Q2.x Q.x) Qbar.z Q2bar.z N(Q.z) N(Q2.z)$
        fp2_mul(&mut t0, &Q.x, &Q2.z);
        fp2_mul(&mut t1, &Q2.x, &Q.z);
        let t1_ = t0;
        fp2_sub(&mut t0, &t1_, &t1); // Q.x Q2.z - Q2.x Q.x

        fp2_mul(&mut t1, &Q.z, &Q2.z);
        fp_copy(&mut t2.re, &t1.re);
        fp_neg(&mut t2.im, &t1.im);
        let t1_ = t2;
        fp2_sqr(&mut t2, &t1_);
        let t1_ = t1;
        fp2_mul(&mut t1, &t1_, &t2); // Qbar.z Q2bar.z N(Q.z) N(Q2.z)$
        let t1_ = t0;
        fp2_mul(&mut t0, &t1_, &t1);

        fp2_sqr(&mut t1, &t0);
        fp2_sqrt(&mut t1);
        let t1_ = PQ2.Q.x;
        fp2_select(&mut PQ2.Q.x, &t1_, &P.x, fp2_is_equal(&t0, &t1));
    }

    // Finally, we compress hint_A and hint into a single bytes. We choose to set the LSB of hint to hint_A
    return (hint << 1) | (hint_A as u8);
}

// Computes a basis E[2^f] = <P, Q> where the point Q is above (0 : 0)
// given the hints as an array for faster basis computation
// The bool normalize should be set to true if we want to use
// difference_point_normalized rather than difference_point.
// This is needed when this function is called as
//    ec_curve_to_basis_2f_from_hint(&B, E, e, 1);
// while the hint function was called as
//    ec_curve_to_basis_2f_to_hint(&B, E, f, e);
// with e<f.
pub fn ec_curve_to_basis_2f_from_hint(
    PQ2: &mut EcBasis,
    curve: &mut EcCurve,
    f: i32,
    hint: u8,
) -> i32 {
    // Normalise (A/C : 1) and ((A + 2)/4 : 1)
    ec_normalize_curve_and_A24(curve);

    let a_is_zero: u32 = fp2_is_zero(&curve.A);
    // Whether A == 0 is a public property of the curve, and the hint is a published signature/public-key field;
    // the curve itself stays tainted
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)
    if a_is_zero != 0 {
        ec_basis_E0_2f(PQ2, curve, f);
        return 1;
    }

    // The LSB of hint encodes whether A is a QR
    // The remaining 7-bits are used to find a valid x(P)
    let hint_A: bool = (hint & 1) != 0;
    let hint_P: u8 = hint >> 1;
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)
    // public: declassified in the C code (CT_TESTING_MAKE_PUBLIC)

    // Compute the points P, Q
    let mut P = EcPoint::default();
    let mut Q = EcPoint::default();

    if hint_P == 0 {
        // When hint_P = 0 it means we did not find a point in 128 attempts
        // this is very rare and we almost never expect to need this fallback
        // In either case, we can start with b = 128 to skip testing the known
        // values which will not work
        if !hint_A {
            PQ_from_qr(&mut P, &mut Q, curve, 128);
        } else {
            PQ_from_nqr(&mut P, &mut Q, curve, 128);
        }
    } else {
        // Otherwise we use the hint to directly find x(P) based on hint_A
        if !hint_A {
            // when A is NQR, we have found n such that x(P) = n*A
            fp2_mul_small(&mut P.x, &curve.A, hint_P as u32);
            fp2_set_one(&mut P.z);

            // set xQ to -(xP + A)
            fp2_add(&mut Q.x, &curve.A, &P.x);
            let t1_ = Q.x;
            fp2_neg(&mut Q.x, &t1_);
            fp2_set_one(&mut Q.z);
        } else {
            // when A is QR we have found b such that (1 + b^2) is a NQR in Fp, so we must compute x(P) = -A / (1 + i*b)
            fp_set_one(&mut P.z.re);
            fp_set_small(&mut P.z.im, hint_P as u64);

            fp2_copy(&mut P.x, &curve.A);
            let t1_ = P.x;
            fp2_neg(&mut P.x, &t1_);

            fp2_mul(&mut Q.x, &curve.A, &P.z);
            let t1_ = Q.x;
            fp2_add(&mut Q.x, &t1_, &P.x);
            let t1_ = Q.x;
            fp2_neg(&mut Q.x, &t1_);
            fp2_copy(&mut Q.z, &P.z);
        }
    }

    // clear out the odd cofactor to get a point of order 2^f
    clear_cofactor_for_maximal_even_order(&mut P, curve, f);
    clear_cofactor_for_maximal_even_order(&mut Q, curve, f);

    // compute PmQ, set PmQ to Q to ensure Q above (0,0)
    ec_copy_point(&mut PQ2.P, &P);
    ec_copy_point(&mut PQ2.PmQ, &Q);
    difference_point(&mut P, &mut PQ2.Q, &PQ2.P, &PQ2.PmQ, curve);

    return 1;
}
