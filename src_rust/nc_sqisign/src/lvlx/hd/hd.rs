//! C: `src/hd/ref/lvlx/hd.c` (couple points on a product of elliptic curves).

use super::*;

pub fn theta_DBL_couple_point(
    out: &mut ThetaCouplePoint,
    in_: &ThetaCouplePoint,
    E1E2: &ThetaCoupleCurve,
) {
    ec_dbl(&mut out.P1, &in_.P1, &E1E2.E1);
    ec_dbl(&mut out.P2, &in_.P2, &E1E2.E2);
}

pub fn theta_DBL_couple_point_iter(
    out: &mut ThetaCouplePoint,
    n: u16,
    in_: &ThetaCouplePoint,
    E1E2: &ThetaCoupleCurve,
) {
    if n == 0 {
        *out = *in_;
    } else {
        theta_DBL_couple_point(out, in_, E1E2);
        for _i in 0..n - 1 {
            let t1_ = *out;
            theta_DBL_couple_point(out, &t1_, E1E2);
        }
    }
}

pub fn theta_copy_bases_to_kernel(ker: &mut ThetaKernelCouplePoints, B1: &EcBasis, B2: &EcBasis) {
    // Copy the basis on E1 to (P, _) on T1, T2
    ec_copy_point(&mut ker.T1.P1, &B1.P);
    ec_copy_point(&mut ker.T2.P1, &B1.Q);

    // Copy the basis on E2 to (_, P) on T1, T2
    ec_copy_point(&mut ker.T1.P2, &B2.P);
    ec_copy_point(&mut ker.T2.P2, &B2.Q);
}
