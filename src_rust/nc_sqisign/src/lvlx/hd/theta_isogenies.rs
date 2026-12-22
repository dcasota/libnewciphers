//! C: `src/hd/ref/lvlx/theta_isogenies.c` ((2^n, 2^n)-isogeny chains in the theta model).

use super::*;

/*
 * @brief Compute a (2,2) isogeny in dimension 2 in the theta_model
 *
 * @param out Output: the theta_isogeny
 * @param T1_8 a point in A[8]
 * @param T2_8 a point in A[8]
 * @param dual_domain_bool a boolean used for the last two steps of the chain
 *
 * out : A . B of kernel [4](T1_8,T2_8)
 * theta_hadamard_bool_1 controls if the domain is in standard or dual coordinates
 * theta_hadamard_bool_2 controls if the codomain is in standard or dual coordinates
 * verify: add extra sanity check to ensure our 8-torsion points are coherent with the isogeny
 *
 */
fn theta_isogeny_compute(
    out: &mut ThetaIsogeny,
    T1_8: &ThetaPoint,
    T2_8: &ThetaPoint,
    dual_domain_bool: bool,
    verify: bool,
) -> i32 {
    out.codomain.precomputation = false;

    let mut TT1 = ThetaPoint::default();
    let mut TT2 = ThetaPoint::default();

    if dual_domain_bool {
        theta_hadamard(&mut TT1, T1_8);
        let t1_ = TT1;
        to_squared_theta(&mut TT1, &t1_);
        theta_hadamard(&mut TT2, T2_8);
        let t1_ = TT2;
        to_squared_theta(&mut TT2, &t1_);
    } else {
        to_squared_theta(&mut TT1, T1_8);
        to_squared_theta(&mut TT2, T2_8);
    }

    // Test that our projective factor ABCDxzw is non zero, where
    // TT1=(Ax, Bx, Cy, Dy), TT2=(Az, Bw, Cz, Dw)
    // But ABCDxzw=0 can only happen if we had an unexpected splitting in
    // the isogeny chain. In either case reject
    // (this is not strictly necessary, we could just return (0:0:0:0))
    if verify
        && (fp2_is_zero(&TT2.x)
            | fp2_is_zero(&TT2.y)
            | fp2_is_zero(&TT2.z)
            | fp2_is_zero(&TT2.t)
            | fp2_is_zero(&TT1.x)
            | fp2_is_zero(&TT1.y))
            != 0
    {
        return 0;
    }
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();

    // compute inverse dual theta null point
    fp2_mul(&mut t1, &TT1.y, &TT2.t); // BxDw
    fp2_mul(&mut t2, &TT1.x, &TT2.z); // AxCz

    fp2_mul(&mut out.codomain.inv_dual_null_point.x, &t1, &TT2.z); // A^{-1} = CzBxDw = (BCD)(xzw)
    fp2_mul(&mut out.codomain.inv_dual_null_point.z, &t1, &TT2.x); // C^{-1} = AzBxDw = (ABD)(xzw)
    fp2_mul(&mut out.codomain.inv_dual_null_point.y, &t2, &TT2.t); // B^{-1} = AxCzDw = (ACD)(xzw)
    fp2_mul(&mut out.codomain.inv_dual_null_point.t, &t2, &TT2.y); // D^{-1} = AxCzBw = (ABC)(xzw)

    // Keep in memory intermediary values to compute dual theta null point faster if necessary.
    // C = AxCzBw = C(ABxzw) = inv_dual_null_point.t
    // D = AzBxDw = D(ABxzw) = inv_dual_null_point.z
    // A = AzAxBw = A(ABxzw) = TT2.x * TT1.x * TT2.y
    // B = AzBxBw = B(ABxzw) = TT2.x * TT1.y * TT2.y
    fp2_copy(&mut out.codomain.dbl_data.x, &TT2.x);
    fp2_copy(&mut out.codomain.dbl_data.y, &TT1.x);
    fp2_copy(&mut out.codomain.dbl_data.z, &TT1.y);
    fp2_copy(&mut out.codomain.dbl_data.t, &TT2.y);

    // If T1_8 and T2_8 are our 8-torsion points, this ensures that the
    // 4-torsion points 2T1_8 and 2T2_8 are isotropic.
    // All 3 others equalities are a natural consequence of the interpolation formula.

    if verify {
        fp2_mul(&mut t1, &TT1.z, &out.codomain.inv_dual_null_point.z);
        fp2_mul(&mut t2, &TT1.t, &out.codomain.inv_dual_null_point.t);
        if (fp2_is_equal(&t1, &t2) == 0) {
            return 0;
        }
    }

    return 1;
}

fn theta_isogeny_eval(
    out: &mut ThetaPoint,
    phi: &ThetaIsogeny,
    P: &ThetaPoint,
    dual_domain_bool: bool,
) {
    if dual_domain_bool {
        theta_hadamard(out, P);
        let t1_ = *out;
        to_squared_theta(out, &t1_);
    } else {
        to_squared_theta(out, P);
    }
    let t1_ = out.x;
    fp2_mul(&mut out.x, &t1_, &phi.codomain.inv_dual_null_point.x);
    let t1_ = out.y;
    fp2_mul(&mut out.y, &t1_, &phi.codomain.inv_dual_null_point.y);
    let t1_ = out.z;
    fp2_mul(&mut out.z, &t1_, &phi.codomain.inv_dual_null_point.z);
    let t1_ = out.t;
    fp2_mul(&mut out.t, &t1_, &phi.codomain.inv_dual_null_point.t);
}

fn theta_chain_compute_impl(
    n: u16,
    E12: &mut ThetaCoupleCurve,
    ker: &ThetaKernelCouplePoints,
    E34: &mut ThetaCoupleCurve,
    P12: &mut [ThetaCouplePoint],
    numP: u8,
    mode: i8,
) -> i32 {
    ec_curve_normalize_A24(&mut E12.E1);
    ec_curve_normalize_A24(&mut E12.E2);

    // points to evaluate throughout the chain
    let mut pts = vec![ThetaPoint::default(); if numP != 0 { numP as usize } else { 1 }];

    // init chain
    let mut space: u8 = 1;
    let mut i: u16 = 1;
    while i < n {
        space += 1;
        i = i.wrapping_mul(2);
    }

    let mut todo = vec![0u16; space as usize];
    todo[0] = n;

    // kernel points for the remaining isogeny steps
    // (zero-initialised here; C leaves them uninitialised, which only matters when the gluing fails, see below)
    let mut thetaQ1 = vec![ThetaPoint::default(); space as usize];
    let mut thetaQ2 = vec![ThetaPoint::default(); space as usize];

    //-------------- GLUING STEP --------------------
    // start new gluing
    let mut first_step = ThetaGluing::default();

    // Reject at once if the gluing step failed. Upstream's helper returned 0 both for failure and for the valid
    // position 0, so its chain continued on unset data (uninitialised stack in C, all-zero in the first version
    // of this port). This is reachable from verification with a malformed signature.
    let mut current: i8 = gluing_start_chain(
        &mut first_step,
        &mut thetaQ1,
        &mut thetaQ2,
        &mut pts,
        &mut todo,
        space,
        numP,
        E12,
        P12,
        ker,
        mode,
    ) as i8;
    if current as i32 == GLUING_START_CHAIN_FAILED {
        return 0;
    }

    //-------------- GENERIC STEPS --------------------
    let mut step = ThetaIsogeny::default();
    let mut ret: i32;
    let mut is_not_step2: bool;

    // set-up the generic theta_structure for the chain
    // here, we are not in dual but in regular mode (done to avoid zero in DBL formula)
    theta_invert_point(&mut step.codomain.inv_dual_null_point, &first_step.codomain);
    to_squared_theta(&mut step.codomain.inv_sqr_null_point, &first_step.codomain);
    let t1_ = step.codomain.inv_sqr_null_point;
    theta_invert_point(&mut step.codomain.inv_sqr_null_point, &t1_);
    step.codomain.precomputation = true;

    // The generic steps
    let mut i: u16 = 1;
    while current >= 0 && todo[current as usize] != 0 {
        is_not_step2 = (i != 1);
        while todo[current as usize] != 1 {
            current += 1;
            let c = current as usize;
            let num_dbls: u16 = todo[c - 1] / 2;
            let t1_ = thetaQ1[c - 1];
            theta_DBL_iter(&mut thetaQ1[c], &mut step.codomain, &t1_, num_dbls);
            let t1_ = thetaQ2[c - 1];
            theta_DBL_iter(&mut thetaQ2[c], &mut step.codomain, &t1_, num_dbls);
            todo[c] = todo[c - 1] - num_dbls;
        }
        let c = current as usize;

        // computing the next step
        if (i as i32) == (n as i32) - 1 {
            // ultimate step
            ret = theta_isogeny_compute(&mut step, &thetaQ1[c], &thetaQ2[c], is_not_step2, false);
        } else {
            ret = theta_isogeny_compute(
                &mut step,
                &thetaQ1[c],
                &thetaQ2[c],
                is_not_step2,
                (mode == -1),
            );
        }
        if ret == 0 {
            // failure of the codomain computation during the HD chain
            return 0;
        }
        // pushing the points
        for pt in pts[..numP as usize].iter_mut() {
            let t1_ = *pt;
            theta_isogeny_eval(pt, &step, &t1_, is_not_step2);
        }

        // pushing the kernel
        for j in 0..c {
            let t1_ = thetaQ1[j];
            theta_isogeny_eval(&mut thetaQ1[j], &step, &t1_, is_not_step2);
            let t1_ = thetaQ2[j];
            theta_isogeny_eval(&mut thetaQ2[j], &step, &t1_, is_not_step2);
            todo[j] -= 1;
        }
        current -= 1;
        i = i.wrapping_add(1);
    }

    //-------------- SPLITTING STEP --------------------
    let mut dual_null_pt = ThetaPoint::default();
    theta_extract_dual_null_point(&mut dual_null_pt, &step.codomain);
    if !splitting_to_elliptic_product(
        E34,
        P12,
        &mut dual_null_pt,
        &mut pts,
        numP as usize,
        mode as i32,
    ) {
        return 0;
    }

    return 1;
}

pub fn theta_chain_compute_and_eval(
    n: u16,
    E12: &mut ThetaCoupleCurve,
    ker: &ThetaKernelCouplePoints,
    E34: &mut ThetaCoupleCurve,
    P12: &mut [ThetaCouplePoint],
    numP: u8,
) -> i32 {
    return theta_chain_compute_impl(n, E12, ker, E34, P12, numP, 0);
}

pub fn theta_chain_compute_and_eval_E1(
    n: u16,
    E12: &mut ThetaCoupleCurve,
    ker: &ThetaKernelCouplePoints,
    E34: &mut ThetaCoupleCurve,
    P12: &mut [ThetaCouplePoint],
    numP: u8,
) -> i32 {
    return theta_chain_compute_impl(n, E12, ker, E34, P12, numP, 1);
}

pub fn theta_chain_compute_and_eval_E2(
    n: u16,
    E12: &mut ThetaCoupleCurve,
    ker: &ThetaKernelCouplePoints,
    E34: &mut ThetaCoupleCurve,
    P12: &mut [ThetaCouplePoint],
    numP: u8,
) -> i32 {
    return theta_chain_compute_impl(n, E12, ker, E34, P12, numP, 2);
}

// Like theta_chain_compute_and_eval, adding extra verification checks;
// used in the signature verification
pub fn theta_chain_compute_and_eval_verify(
    n: u16,
    E12: &mut ThetaCoupleCurve,
    ker: &ThetaKernelCouplePoints,
    E34: &mut ThetaCoupleCurve,
    P12: &mut [ThetaCouplePoint],
    numP: u8,
) -> i32 {
    return theta_chain_compute_impl(n, E12, ker, E34, P12, numP, -1);
}
