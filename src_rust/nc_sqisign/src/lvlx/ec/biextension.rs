//! C: `src/ec/ref/lvlx/biextension.c` (Tate pairings via cubical arithmetic, 2^e discrete logarithms).

use super::super::params::{p_cofactor_for_2f, NWORDS_ORDER, TORSION_EVEN_POWER};
use super::scalar::*;
use super::*;

/*
 * We implement the biextension arithmetic by using the cubical torsor representation. For now only implement the
 * 2^e-ladder.
 *
 * Warning: cubicalADD is off by a factor x4 with respect to the correct cubical arithmetic. This does not affect the
 * Weil pairing or the Tate pairing over F_{p^2} (due to the final exponentiation), but would give the wrong result if
 * we compute the Tate pairing over F_p.
 */

// this would be exactly like xADD if PQ was 'antinormalised' as (1,z)
// Cost: 3M + 2S + 3a + 3s
// Note: if needed, cubicalDBL is simply xDBL_A24 normalized and
// costs 3M + 2S + 2a + 2s

fn cubicalADD(R: &mut EcPoint, P: &EcPoint, Q: &EcPoint, ixPQ: &Fp2) {
    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();
    let mut t3 = Fp2::default();

    fp2_add(&mut t0, &P.x, &P.z);
    fp2_sub(&mut t1, &P.x, &P.z);
    fp2_add(&mut t2, &Q.x, &Q.z);
    fp2_sub(&mut t3, &Q.x, &Q.z);
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, &t3);
    let t1_ = t1;
    fp2_mul(&mut t1, &t1_, &t2);
    fp2_add(&mut t2, &t0, &t1);
    fp2_sub(&mut t3, &t0, &t1);
    fp2_sqr(&mut R.z, &t3);
    let t1_ = t2;
    fp2_sqr(&mut t2, &t1_);
    fp2_mul(&mut R.x, ixPQ, &t2);
}

// Given cubical reps of P, Q and x(P - Q) = (1 : ixPQ) compute P + Q, [2]Q
// Cost: 6M + 4S + 4a + 4s
fn cubicalDBLADD(
    PpQ: &mut EcPoint,
    QQ: &mut EcPoint,
    P: &EcPoint,
    Q: &EcPoint,
    ixPQ: &Fp2,
    A24: &EcPoint,
) {
    // A24 = (A+2C/4C: 1)

    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();
    let mut t3 = Fp2::default();

    fp2_add(&mut t0, &P.x, &P.z);
    fp2_sub(&mut t1, &P.x, &P.z);
    fp2_add(&mut PpQ.x, &Q.x, &Q.z);
    fp2_sub(&mut t3, &Q.x, &Q.z);
    fp2_sqr(&mut t2, &PpQ.x);
    fp2_sqr(&mut QQ.z, &t3);
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, &t3);
    let t1_ = t1;
    fp2_mul(&mut t1, &t1_, &PpQ.x);
    fp2_add(&mut PpQ.x, &t0, &t1);
    fp2_sub(&mut t3, &t0, &t1);
    fp2_sqr(&mut PpQ.z, &t3);
    let t1_ = PpQ.x;
    fp2_sqr(&mut PpQ.x, &t1_);
    let t1_ = PpQ.x;
    fp2_mul(&mut PpQ.x, ixPQ, &t1_);
    fp2_sub(&mut t3, &t2, &QQ.z);
    fp2_mul(&mut QQ.x, &t2, &QQ.z);
    fp2_mul(&mut t0, &t3, &A24.x);
    let t1_ = t0;
    fp2_add(&mut t0, &t1_, &QQ.z);
    fp2_mul(&mut QQ.z, &t0, &t3);
}

// iterative biextension doubling
fn biext_ladder_2e(
    e: u32,
    PnQ: &mut EcPoint,
    nQ: &mut EcPoint,
    PQ: &EcPoint,
    Q: &EcPoint,
    ixP: &Fp2,
    A24: &EcPoint,
) {
    ec_copy_point(PnQ, PQ);
    ec_copy_point(nQ, Q);
    for _i in 0..e {
        let t1_ = *PnQ;
        let t2_ = *nQ;
        cubicalDBLADD(PnQ, nQ, &t1_, &t2_, ixP, A24);
    }
}

// Compute the monodromy ratio X/Z above as a (X:Z) point to avoid a division
// We implicitly use (1,0) as a cubical point above 0_E
fn point_ratio(R: &mut EcPoint, PnQ: &EcPoint, nQ: &EcPoint, P: &EcPoint) {
    // Sanity tests

    fp2_mul(&mut R.x, &nQ.x, &P.x);
    fp2_copy(&mut R.z, &PnQ.x);
}

// Compute the cubical translation of P by a point of 2-torsion T
fn translate(P: &mut EcPoint, T: &EcPoint) {
    // When we translate, the following three things can happen:
    // T = (A : 0) then the translation of P should be P
    // T = (0 : B) then the translation of P = (X : Z) should be (Z : X)
    // Otherwise T = (A : B) and P translates to (AX - BZ : BX - AZ)
    // We compute this in constant time by computing the generic case and then using constant time swaps.
    let mut PX_new = Fp2::default();
    let mut PZ_new = Fp2::default();

    {
        let mut t0 = Fp2::default();
        let mut t1 = Fp2::default();

        // PX_new = AX - BZ
        fp2_mul(&mut t0, &T.x, &P.x);
        fp2_mul(&mut t1, &T.z, &P.z);
        fp2_sub(&mut PX_new, &t0, &t1);

        // PZ_new = BX - AZ
        fp2_mul(&mut t0, &T.z, &P.x);
        fp2_mul(&mut t1, &T.x, &P.z);
        fp2_sub(&mut PZ_new, &t0, &t1);
    }

    // When we have A zero we should return (Z : X)
    let TA_is_zero: u32 = fp2_is_zero(&T.x);
    let t1_ = PX_new;
    fp2_select(&mut PX_new, &t1_, &P.z, TA_is_zero);
    let t1_ = PZ_new;
    fp2_select(&mut PZ_new, &t1_, &P.x, TA_is_zero);

    // When we have B zero we should return (X : Z)
    let TB_is_zero: u32 = fp2_is_zero(&T.z);
    let t1_ = PX_new;
    fp2_select(&mut PX_new, &t1_, &P.x, TB_is_zero);
    let t1_ = PZ_new;
    fp2_select(&mut PZ_new, &t1_, &P.z, TB_is_zero);

    // Set the point to the desired result
    fp2_copy(&mut P.x, &PX_new);
    fp2_copy(&mut P.z, &PZ_new);
}

// Compute the biextension monodromy g_P,Q^{2^g} (in level 1) via the
// cubical arithmetic of P+2^e Q.
// The suffix _i means that we are given 1/x(P) as parameter. Warning: to get meaningful result when using the monodromy
// to compute pairings, we need P, Q, PQ, A24 to be normalised (this is not strictly necessary, but care need to be
// taken when they are not normalised. Only handle the normalised case for now)
fn monodromy_i(R: &mut EcPoint, pairing_data: &PairingParams, swap_PQ: bool) {
    let mut ixP = Fp2::default();
    let mut P = EcPoint::default();
    let mut Q = EcPoint::default();
    let mut PnQ = EcPoint::default();
    let mut nQ = EcPoint::default();

    // When we compute the Weil pairing we need both P + [2^e]Q and Q + [2^e]P which we can do easily with
    // biext_ladder_2e() below we use a bool to decide wether to use Q, ixP or P, ixQ in the ladder and P or Q in
    // translation.
    if !swap_PQ {
        ec_copy_point(&mut P, &pairing_data.P);
        ec_copy_point(&mut Q, &pairing_data.Q);
        fp2_copy(&mut ixP, &pairing_data.ixP);
    } else {
        ec_copy_point(&mut P, &pairing_data.Q);
        ec_copy_point(&mut Q, &pairing_data.P);
        fp2_copy(&mut ixP, &pairing_data.ixQ);
    }

    // Compute the biextension ladder P + [2^e]Q
    biext_ladder_2e(
        pairing_data.e - 1,
        &mut PnQ,
        &mut nQ,
        &pairing_data.PQ,
        &Q,
        &ixP,
        &pairing_data.A24,
    );
    translate(&mut PnQ, &nQ);
    let t1_ = nQ;
    translate(&mut nQ, &t1_);
    point_ratio(R, &PnQ, &nQ, &P);
}

// Normalize the points and also store 1/x(P), 1/x(Q)
fn cubical_normalization(pairing_data: &mut PairingParams, P: &EcPoint, Q: &EcPoint) {
    let mut t = [Fp2::default(); 4];
    fp2_copy(&mut t[0], &P.x);
    fp2_copy(&mut t[1], &P.z);
    fp2_copy(&mut t[2], &Q.x);
    fp2_copy(&mut t[3], &Q.z);
    fp2_batched_inv(&mut t, 4);

    // Store PZ / PX and QZ / QX
    fp2_mul(&mut pairing_data.ixP, &P.z, &t[0]);
    fp2_mul(&mut pairing_data.ixQ, &Q.z, &t[2]);

    // Store x(P), x(Q) normalised to (X/Z : 1)
    fp2_mul(&mut pairing_data.P.x, &P.x, &t[1]);
    fp2_mul(&mut pairing_data.Q.x, &Q.x, &t[3]);
    fp2_set_one(&mut pairing_data.P.z);
    fp2_set_one(&mut pairing_data.Q.z);
}

// two helper functions for reducing the tate pairing
// clear_cofac clears (p + 1) // 2^f for an Fp2 value
fn clear_cofac(r: &mut Fp2, a: &Fp2) {
    // the cofactor is public, so vartime is fine
    let cof = &p_cofactor_for_2f;
    fp2_pow_vartime(r, a, cof, cof.len() as i32);
}

// reduced Tate pairing, normalizes the points, assumes PQ is P+Q in (X:Z) coordinates. Computes 1/x(P) and 1/x(Q) for
// efficient cubical ladder
pub fn pairing_reduced_tate(
    r: &mut Fp2,
    e: u32,
    P: &EcPoint,
    Q: &EcPoint,
    PQ: &EcPoint,
    E: &mut EcCurve,
) {
    let e_full: u32 = TORSION_EVEN_POWER as u32;
    let e_diff: u32 = e_full - e;
    let mut R = EcPoint::default();
    let mut pairing_data = PairingParams::default();

    // Construct the structure for the Weil pairing
    // Set (PX/PZ : 1), (QX : QZ : 1), PZ/PX and QZ/QX
    pairing_data.e = e;
    cubical_normalization(&mut pairing_data, P, Q);
    ec_copy_point(&mut pairing_data.PQ, PQ);

    // Ensure the input curve has A24 normalised and store in a struct
    ec_curve_normalize_A24(E);
    ec_copy_point(&mut pairing_data.A24, &E.A24);

    monodromy_i(&mut R, &pairing_data, true);

    // we get unreduced tate as R.X, R.Z
    // reduced tate is -(R.Z/R.X)^((p^2 - 1) div 2^f)
    //  we reuse R.X and R.Z to split reduction step ^(p-1) into frobenius and ^-1
    let mut frob = Fp2::default();
    let mut tmp = Fp2::default();
    fp2_copy(&mut tmp, &R.x);
    fp2_frob(&mut frob, &R.x);
    fp2_mul(&mut R.x, &R.z, &frob);
    fp2_frob(&mut frob, &R.z);
    fp2_mul(&mut R.z, &tmp, &frob);
    fp2_inv(&mut R.x);
    fp2_mul(r, &R.x, &R.z);

    let t1_ = *r;
    clear_cofac(r, &t1_);
    // clear remaining 2^e_diff
    for _j in 0..e_diff {
        let t1_ = *r;
        fp2_sqr(r, &t1_);
    }
}

// Functions to compute discrete logs by computing the Weil pairing of points followed by computing the dlog in Fp^2
// (If we work with full order points, it would be faster to use the Tate pairings rather than the Weil pairings; this
// is not implemented yet)

// recursive dlog function
fn fp2_dlog_2e_rec(
    a: &mut Scal,
    len: i64,
    pows_f: &mut [Fp2],
    pows_g: &mut [Fp2],
    stacklen: i64,
) -> bool {
    // (C accumulates the result in an ibz_t; the fixed-width `Scal` holds the same value.)
    let sl = stacklen as usize;
    if len == 0 {
        // *a = 0;
        *a = [0u64; SCAL_N];
        return true;
    } else if len == 1 {
        let f_is_one: u32 = fp2_is_one(&pows_f[sl - 1]);
        let f_equals_g: u32 = fp2_is_equal(&pows_f[sl - 1], &pows_g[sl - 1]);
        *a = [0u64; SCAL_N];
        // fp2_is_one() returns 0 or 0xFF..FF. In the latter case, we want the increment to wrapround to 0.
        a[0] = f_is_one.wrapping_add(1) as u64; // bit = 1 iff f != 1
        for i in 0..sl - 1 {
            let mut fg = Fp2::default();
            fp2_mul(&mut fg, &pows_f[i], &pows_g[i]); // always computed
            let t1_ = pows_f[i];
            fp2_select(&mut pows_f[i], &t1_, &fg, !f_is_one); // f = bit ? f*g : f
            let t1_ = pows_g[i];
            fp2_sqr(&mut pows_g[i], &t1_); // g = g^2
        }
        // Only the validity bit is branched on (by the recursive callers); it fails only on invalid input, so rejection
        // is public and honest inputs always pass. The dlog digit itself is computed branchlessly and stays secret
        let valid: u32 = f_is_one | f_equals_g;
        // public: validity bit
        return valid != 0;
    } else {
        let right: i64 = len / 2; // C: (double)len * 0.5
        let left: i64 = len - right;
        pows_f[sl] = pows_f[sl - 1];
        pows_g[sl] = pows_g[sl - 1];
        for _i in 0..left {
            let t1_ = pows_f[sl];
            fp2_sqr(&mut pows_f[sl], &t1_);
            let t1_ = pows_g[sl];
            fp2_sqr(&mut pows_g[sl], &t1_);
        }
        let mut dlp1: Scal = [0u64; SCAL_N];
        let mut dlp2: Scal = [0u64; SCAL_N];
        let mut ok: bool;
        ok = fp2_dlog_2e_rec(&mut dlp1, right, pows_f, pows_g, stacklen + 1);
        if !ok {
            return false;
        }
        ok = fp2_dlog_2e_rec(&mut dlp2, left, pows_f, pows_g, stacklen);
        if !ok {
            return false;
        }
        // a = dlp1 + 2^right * dlp2
        let d2 = scal_shl(&dlp2, right as u32);
        *a = scal_add(&d2, &dlp1);
        return true;
    }
}

// compute DLP: compute scal such that f = g^scal with f, 1/g as input
fn fp2_dlog_2e(scal: &mut [u64], f: &Fp2, g_inverse: &Fp2, e: i32) -> bool {
    let mut ibz_scal: Scal = [0u64; SCAL_N];
    let mut log: usize = 0;
    let mut len: i64 = e as i64;
    while len > 1 {
        log += 1;
        len >>= 1;
    }
    log += 1;

    let mut pows_f = vec![Fp2::default(); log];
    let mut pows_g = vec![Fp2::default(); log];
    pows_f[0] = *f;
    pows_g[0] = *g_inverse;

    for limb in scal.iter_mut().take(NWORDS_ORDER) {
        *limb = 0;
    }

    let ok: bool = fp2_dlog_2e_rec(&mut ibz_scal, e as i64, &mut pows_f, &mut pows_g, 1);
    scal[..NWORDS_ORDER].copy_from_slice(&ibz_scal[..NWORDS_ORDER]);

    return ok;
}

// Normalize the bases (P, Q), (R, S) and store their inverse and additionally normalise the curve to (A/C : 1)
fn cubical_normalization_dlog(pairing_dlog_data: &mut PairingDlogParams, curve: &mut EcCurve) {
    let PairingDlogParams {
        PQ,
        RS,
        diff,
        ixP,
        ixQ,
        ..
    } = pairing_dlog_data;
    let PairingDlogDiffPoints { PmR, PmS, RmQ, SmQ } = diff;

    let mut t = [Fp2::default(); 12];
    fp2_copy(&mut t[0], &curve.C);
    fp2_copy(&mut t[1], &PQ.P.x);
    fp2_copy(&mut t[2], &PQ.Q.x);
    fp2_copy(&mut t[3], &PQ.P.z);
    fp2_copy(&mut t[4], &PQ.Q.z);
    fp2_copy(&mut t[5], &RS.P.z);
    fp2_copy(&mut t[6], &RS.Q.z);
    fp2_copy(&mut t[7], &PQ.PmQ.z);
    fp2_copy(&mut t[8], &PmR.z);
    fp2_copy(&mut t[9], &PmS.z);
    fp2_copy(&mut t[10], &RmQ.z);
    fp2_copy(&mut t[11], &SmQ.z);
    fp2_batched_inv(&mut t, 12);

    let t1_ = curve.A;
    fp2_mul(&mut curve.A, &t1_, &t[0]);
    fp2_set_one(&mut curve.C);

    fp2_mul(ixP, &PQ.P.z, &t[1]);
    fp2_mul(ixQ, &PQ.Q.z, &t[2]);

    let t1_ = PQ.P.x;
    fp2_mul(&mut PQ.P.x, &t1_, &t[3]);
    fp2_set_one(&mut PQ.P.z);

    let t1_ = PQ.Q.x;
    fp2_mul(&mut PQ.Q.x, &t1_, &t[4]);
    fp2_set_one(&mut PQ.Q.z);

    let t1_ = RS.P.x;
    fp2_mul(&mut RS.P.x, &t1_, &t[5]);
    fp2_set_one(&mut RS.P.z);

    let t1_ = RS.Q.x;
    fp2_mul(&mut RS.Q.x, &t1_, &t[6]);
    fp2_set_one(&mut RS.Q.z);

    let t1_ = PQ.PmQ.x;
    fp2_mul(&mut PQ.PmQ.x, &t1_, &t[7]);
    fp2_set_one(&mut PQ.PmQ.z);

    let t1_ = PmR.x;
    fp2_mul(&mut PmR.x, &t1_, &t[8]);
    fp2_set_one(&mut PmR.z);

    let t1_ = PmS.x;
    fp2_mul(&mut PmS.x, &t1_, &t[9]);
    fp2_set_one(&mut PmS.z);

    let t1_ = RmQ.x;
    fp2_mul(&mut RmQ.x, &t1_, &t[10]);
    fp2_set_one(&mut RmQ.z);

    let t1_ = SmQ.x;
    fp2_mul(&mut SmQ.x, &t1_, &t[11]);
    fp2_set_one(&mut SmQ.z);
}

fn compute_kappa(
    k00: &mut Fp2,
    k01: &mut Fp2,
    k11: &mut Fp2,
    P: &EcPoint,
    Q: &EcPoint,
    E: &EcCurve,
) {
    let mut xP1xP2 = Fp2::default();
    let mut xP1zP2 = Fp2::default();
    let mut zP1xP2 = Fp2::default();
    let mut zP1zP2 = Fp2::default();
    fp2_mul(&mut xP1xP2, &P.x, &Q.x);
    fp2_mul(&mut xP1zP2, &P.x, &Q.z);
    fp2_mul(&mut zP1xP2, &P.z, &Q.x);
    fp2_mul(&mut zP1zP2, &P.z, &Q.z);

    fp2_sub(k00, &xP1xP2, &zP1zP2);
    let t1_ = *k00;
    fp2_sqr(k00, &t1_);
    // k00=(XP1*XP2-ZP1*ZP2)**2

    fp2_sub(k11, &xP1zP2, &zP1xP2);
    let t1_ = *k11;
    fp2_sqr(k11, &t1_);
    // k11=(XP1*ZP2-XP2*ZP1)**2

    fp2_mul(k01, &xP1xP2, &zP1zP2);
    let t1_ = *k01;
    fp2_mul(k01, &t1_, &E.A);
    let t1_ = *k01;
    let t2_ = *k01;
    fp2_add(k01, &t1_, &t2_);

    let t1_ = xP1xP2;
    fp2_add(&mut xP1xP2, &t1_, &zP1zP2);
    let t1_ = xP1zP2;
    fp2_add(&mut xP1zP2, &t1_, &zP1xP2);
    let t1_ = xP1xP2;
    fp2_mul(&mut xP1xP2, &t1_, &xP1zP2);
    let t1_ = xP1xP2;
    fp2_mul(&mut xP1xP2, &t1_, &E.C);
    let t1_ = *k01;
    fp2_add(k01, &t1_, &xP1xP2);
    let t1_ = *k01;
    let t2_ = *k01;
    fp2_add(k01, &t1_, &t2_);
    // k01=2*((XP1*XP2+ZP1*ZP2)*(XP1*ZP2+XP2*ZP1)*C+2*A*XP1*XP2*ZP1*ZP2)
}

fn shared_difference_point(
    P1mP2: &mut EcPoint,
    P1: &EcPoint,
    P2: &EcPoint,
    P1Q: &EcPoint,
    P2Q: &EcPoint,
    curve: &EcCurve,
) {
    let mut k00 = Fp2::default();
    let mut k01 = Fp2::default();
    let mut k11 = Fp2::default();
    let mut k00b = Fp2::default();
    let mut k01b = Fp2::default();
    let mut k11b = Fp2::default();
    compute_kappa(&mut k00, &mut k01, &mut k11, P1, P2, curve);
    compute_kappa(&mut k00b, &mut k01b, &mut k11b, P1Q, P2Q, curve);

    // The common root is:
    // XP1mP2=k01b*k00-k01*k00b
    // ZP1mP2=(k11b*k00-k11*k00b)*C
    let mut t = Fp2::default();
    fp2_mul(&mut t, &k01, &k00b);
    fp2_mul(&mut P1mP2.x, &k01b, &k00);
    let t1_ = P1mP2.x;
    fp2_sub(&mut P1mP2.x, &t1_, &t);

    fp2_mul(&mut t, &k11, &k00b);
    fp2_mul(&mut P1mP2.z, &k11b, &k00);
    let t1_ = P1mP2.z;
    fp2_sub(&mut P1mP2.z, &t1_, &t);
    let t1_ = P1mP2.z;
    fp2_mul(&mut P1mP2.z, &t1_, &curve.C);
}

// Given two bases <P, Q> and basis = <R, S> compute x(P - R), x(P - S), x(R - Q), x(S - Q)
fn compute_shared_difference_points(pairing_dlog_data: &mut PairingDlogParams, curve: &EcCurve) {
    let mut k00 = Fp2::default();
    let mut k01 = Fp2::default();
    let mut k11 = Fp2::default();
    compute_kappa(
        &mut k00,
        &mut k01,
        &mut k11,
        &pairing_dlog_data.PQ.P,
        &pairing_dlog_data.RS.P,
        curve,
    );

    //(X:Z) is solution of k11 X^2 - k01 XZ + k00 Z^2=0
    // delta=k01^2 - 4 k00 k11
    let PmR = &mut pairing_dlog_data.diff.PmR;
    fp2_mul(&mut PmR.z, &k00, &k11);
    let t1_ = PmR.z;
    let t2_ = PmR.z;
    fp2_add(&mut PmR.z, &t1_, &t2_);
    let t1_ = PmR.z;
    let t2_ = PmR.z;
    fp2_add(&mut PmR.z, &t1_, &t2_);
    fp2_sqr(&mut PmR.x, &k01);
    let t1_ = PmR.x;
    fp2_sub(&mut PmR.x, &t1_, &PmR.z); // k01^2-4k00 k11
    fp2_sqrt_verify(&mut PmR.x);
    let t1_ = PmR.x;
    fp2_add(&mut PmR.x, &k01, &t1_); // k01+sqrt(k01^2-4k00 k11)
    fp2_add(&mut PmR.z, &k11, &k11); // 2k11

    // Q-R = (P-R) - (P-Q)
    shared_difference_point(
        &mut pairing_dlog_data.diff.RmQ,
        &pairing_dlog_data.RS.P,
        &pairing_dlog_data.PQ.Q,
        PmR,
        &pairing_dlog_data.PQ.PmQ,
        curve,
    );
    // S-P = (R-P) - (R-S)
    shared_difference_point(
        &mut pairing_dlog_data.diff.PmS,
        &pairing_dlog_data.PQ.P,
        &pairing_dlog_data.RS.Q,
        PmR,
        &pairing_dlog_data.RS.PmQ,
        curve,
    );
    // Q-S = (P-S) - (P-Q)
    shared_difference_point(
        &mut pairing_dlog_data.diff.SmQ,
        &pairing_dlog_data.RS.Q,
        &pairing_dlog_data.PQ.Q,
        &pairing_dlog_data.diff.PmS,
        &pairing_dlog_data.PQ.PmQ,
        curve,
    );
}

// Inline all the Tate pairing computations needed for pairing_dlog_2_tate including reduction, assumes a bases PQ of
// the full E[2^e_full] torsion and a bases RS of smaller E[2^e] torsion
fn tate_dlog_partial(
    r1: &mut [u64],
    r2: &mut [u64],
    s1: &mut [u64],
    s2: &mut [u64],
    pairing_dlog_data: &PairingDlogParams,
) {
    let e_full: u32 = TORSION_EVEN_POWER as u32;
    let e_diff: u32 = e_full - pairing_dlog_data.e;

    let mut nP = EcPoint::default();
    let mut nR = EcPoint::default();
    let mut nS = EcPoint::default();
    let mut nPQ = EcPoint::default();
    let mut PnR = EcPoint::default();
    let mut PnS = EcPoint::default();
    let mut nRQ = EcPoint::default();
    let mut nSQ = EcPoint::default();

    ec_copy_point(&mut nP, &pairing_dlog_data.PQ.P);
    ec_copy_point(&mut nR, &pairing_dlog_data.RS.P);
    ec_copy_point(&mut nS, &pairing_dlog_data.RS.Q);
    ec_copy_point(&mut nPQ, &pairing_dlog_data.PQ.PmQ);
    ec_copy_point(&mut PnR, &pairing_dlog_data.diff.PmR);
    ec_copy_point(&mut PnS, &pairing_dlog_data.diff.PmS);
    ec_copy_point(&mut nRQ, &pairing_dlog_data.diff.RmQ);
    ec_copy_point(&mut nSQ, &pairing_dlog_data.diff.SmQ);

    for _i in 0..e_full - 1 {
        let t1_ = nPQ;
        let t2_ = nP;
        cubicalDBLADD(
            &mut nPQ,
            &mut nP,
            &t1_,
            &t2_,
            &pairing_dlog_data.ixQ,
            &pairing_dlog_data.A24,
        );
    }

    for _i in 0..pairing_dlog_data.e - 1 {
        let t1_ = PnR;
        cubicalADD(&mut PnR, &t1_, &nR, &pairing_dlog_data.ixP);
        let t1_ = nRQ;
        let t2_ = nR;
        cubicalDBLADD(
            &mut nRQ,
            &mut nR,
            &t1_,
            &t2_,
            &pairing_dlog_data.ixQ,
            &pairing_dlog_data.A24,
        );

        let t1_ = PnS;
        cubicalADD(&mut PnS, &t1_, &nS, &pairing_dlog_data.ixP);
        let t1_ = nSQ;
        let t2_ = nS;
        cubicalDBLADD(
            &mut nSQ,
            &mut nS,
            &t1_,
            &t2_,
            &pairing_dlog_data.ixQ,
            &pairing_dlog_data.A24,
        );
    }

    translate(&mut nPQ, &nP);
    translate(&mut PnR, &nR);
    translate(&mut nRQ, &nR);
    translate(&mut PnS, &nS);
    translate(&mut nSQ, &nS);

    let t1_ = nP;
    translate(&mut nP, &t1_);
    let t1_ = nR;
    translate(&mut nR, &t1_);
    let t1_ = nS;
    translate(&mut nS, &t1_);

    // computation of the reference Tate pairing
    let mut T0 = EcPoint::default();
    let mut w1 = [Fp2::default(); 5];
    let mut w2 = [Fp2::default(); 5];

    // t(P, Q)^(2^e_diff) = w0
    point_ratio(&mut T0, &nPQ, &nP, &pairing_dlog_data.PQ.Q);
    fp2_copy(&mut w1[0], &T0.x);
    fp2_copy(&mut w2[0], &T0.z);

    // t(R,P) = w0^r2
    point_ratio(&mut T0, &PnR, &nR, &pairing_dlog_data.PQ.P);
    fp2_copy(&mut w1[1], &T0.x);
    fp2_copy(&mut w2[1], &T0.z);

    // t(R,Q) = w0^r1
    point_ratio(&mut T0, &nRQ, &nR, &pairing_dlog_data.PQ.Q);
    fp2_copy(&mut w2[2], &T0.x);
    fp2_copy(&mut w1[2], &T0.z);

    // t(S,P) = w0^s2
    point_ratio(&mut T0, &PnS, &nS, &pairing_dlog_data.PQ.P);
    fp2_copy(&mut w1[3], &T0.x);
    fp2_copy(&mut w2[3], &T0.z);

    // t(S,Q) = w0^s1
    point_ratio(&mut T0, &nSQ, &nS, &pairing_dlog_data.PQ.Q);
    fp2_copy(&mut w2[4], &T0.x);
    fp2_copy(&mut w1[4], &T0.z);

    // batched reduction using projective representation
    for i in 0..5 {
        let mut frob = Fp2::default();
        let mut tmp = Fp2::default();
        fp2_copy(&mut tmp, &w1[i]);
        // inline frobenius for ^p
        // multiply by inverse to get ^(p-1)
        fp2_frob(&mut frob, &w1[i]);
        fp2_mul(&mut w1[i], &w2[i], &frob);

        // repeat for denom
        fp2_frob(&mut frob, &w2[i]);
        fp2_mul(&mut w2[i], &tmp, &frob);
    }

    // batched normalization
    fp2_batched_inv(&mut w2, 5);
    for i in 0..5 {
        let t1_ = w1[i];
        fp2_mul(&mut w1[i], &t1_, &w2[i]);
    }

    for i in 0..5 {
        let t1_ = w1[i];
        clear_cofac(&mut w1[i], &t1_);

        // removes 2^e_diff
        for _j in 0..e_diff {
            let t1_ = w1[i];
            fp2_sqr(&mut w1[i], &t1_);
        }
    }

    fp2_dlog_2e(r2, &w1[1], &w1[0], pairing_dlog_data.e as i32);
    fp2_dlog_2e(r1, &w1[2], &w1[0], pairing_dlog_data.e as i32);
    fp2_dlog_2e(s2, &w1[3], &w1[0], pairing_dlog_data.e as i32);
    fp2_dlog_2e(s1, &w1[4], &w1[0], pairing_dlog_data.e as i32);
}

pub fn pairing_dlog_2_tate(
    r1: &mut [u64],
    r2: &mut [u64],
    s1: &mut [u64],
    s2: &mut [u64],
    PQ: &EcBasis,
    RS: &EcBasis,
    curve: &mut EcCurve,
    e: i32,
) {
    // assume PQ is a full torsion basis
    // returns a, b, c, d such that R = [a]P + [b]Q, S = [c]P + [d]Q

    // precomputing the correct curve data
    ec_curve_normalize_A24(curve);

    let mut pairing_dlog_data = PairingDlogParams::default();
    pairing_dlog_data.e = e as u32;
    pairing_dlog_data.PQ = *PQ;
    pairing_dlog_data.RS = *RS;
    pairing_dlog_data.A24 = curve.A24;

    compute_shared_difference_points(&mut pairing_dlog_data, curve);
    cubical_normalization_dlog(&mut pairing_dlog_data, curve);
    tate_dlog_partial(r1, r2, s1, s2, &pairing_dlog_data);
}
