//! C: `src/ec/ref/lvlx/ec.c` (point and curve arithmetic, ladders).

use super::super::params::NWORDS_ORDER;
use super::scalar::*;
use super::*;

pub fn ec_point_init(P: &mut EcPoint) {
    // Initialize point as identity element (1:0)
    fp2_set_one(&mut P.x);
    fp2_set_zero(&mut P.z);
}

pub fn ec_curve_init(E: &mut EcCurve) {
    // Initialize the curve struct
    // Initialize the constants
    fp2_set_zero(&mut E.A);
    fp2_set_one(&mut E.C);

    // Initialize the point (A+2 : 4C)
    ec_point_init(&mut E.A24);

    // Set the bool to be false by default
    E.is_A24_computed_and_normalized = false;
}

fn select_point(Q: &mut EcPoint, P1: &EcPoint, P2: &EcPoint, option: u64) {
    // Select points in constant time
    // If option = 0 then Q <- P1, else if option = 0xFF...FF then Q <- P2
    fp2_select(&mut Q.x, &P1.x, &P2.x, option as u32);
    fp2_select(&mut Q.z, &P1.z, &P2.z, option as u32);
}

fn swap_points(P: &mut EcPoint, Q: &mut EcPoint) {
    let mut temp = EcPoint::default();
    ec_copy_point(&mut temp, P);
    ec_copy_point(P, Q);
    ec_copy_point(Q, &temp);
}

fn cswap_points(P: &mut EcPoint, Q: &mut EcPoint, option: u64) {
    // Swap points in constant time
    // If option = 0 then P <- P and Q <- Q, else if option = 0xFF...FF then P <- Q and Q <- P
    fp2_cswap(&mut P.x, &mut Q.x, option as u32);
    fp2_cswap(&mut P.z, &mut Q.z, option as u32);
}

pub fn ec_normalize_point(P: &mut EcPoint) {
    fp2_inv(&mut P.z);
    let t1_ = P.x;
    fp2_mul(&mut P.x, &t1_, &P.z);
    fp2_set_one(&mut P.z);
}

pub fn ec_normalize_curve(E: &mut EcCurve) {
    fp2_inv(&mut E.C);
    let t1_ = E.A;
    fp2_mul(&mut E.A, &t1_, &E.C);
    fp2_set_one(&mut E.C);
}

pub fn ec_curve_normalize_A24(E: &mut EcCurve) {
    if !E.is_A24_computed_and_normalized {
        // A24 = (A+2C : 4C)
        fp2_add(&mut E.A24.z, &E.C, &E.C);
        fp2_add(&mut E.A24.x, &E.A, &E.A24.z);
        let t1_ = E.A24.z;
        let t2_ = E.A24.z;
        fp2_add(&mut E.A24.z, &t1_, &t2_);

        ec_normalize_point(&mut E.A24);
        E.is_A24_computed_and_normalized = true;
    }
}

pub fn ec_normalize_curve_and_A24(E: &mut EcCurve) {
    // Neither the curve or A24 are guaranteed to be normalized.
    // First we normalize (A/C : 1) and conditionally compute
    if (fp2_is_one(&E.C) == 0) {
        ec_normalize_curve(E);
    }

    if !E.is_A24_computed_and_normalized {
        // Now compute A24 = ((A + 2) / 4 : 1)
        fp2_add_one(&mut E.A24.x, &E.A); // re(A24.x) = re(A) + 1
        let t1_ = E.A24.x;
        fp2_add_one(&mut E.A24.x, &t1_); // re(A24.x) = re(A) + 2
        fp_copy(&mut E.A24.x.im, &E.A.im); // im(A24.x) = im(A)

        let t1_ = E.A24.x;
        fp2_half(&mut E.A24.x, &t1_); // (A + 2) / 2
        let t1_ = E.A24.x;
        fp2_half(&mut E.A24.x, &t1_); // (A + 2) / 4
        fp2_set_one(&mut E.A24.z);

        E.is_A24_computed_and_normalized = true;
    }
}

pub fn ec_is_zero(P: &EcPoint) -> u32 {
    return fp2_is_zero(&P.z);
}

pub fn ec_has_zero_coordinate(P: &EcPoint) -> u32 {
    return fp2_is_zero(&P.x) | fp2_is_zero(&P.z);
}

pub fn ec_is_equal(P: &EcPoint, Q: &EcPoint) -> u32 {
    // Evaluate if two points in Montgomery coordinates (X:Z) are equal
    // Returns 0xFFFFFFFF (true) if P=Q, 0 (false) otherwise
    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();

    // Check if P, Q are the points at infinity
    let mut l_zero: u32 = ec_is_zero(P);
    let mut r_zero: u32 = ec_is_zero(Q);

    // Check if PX * QZ = QX * PZ
    fp2_mul(&mut t0, &P.x, &Q.z);
    fp2_mul(&mut t1, &P.z, &Q.x);
    let mut lr_equal: u32 = fp2_is_equal(&t0, &t1);

    // Points are equal if
    // - Both are zero, or
    // - neither are zero AND PX * QZ = QX * PZ
    // NB: as in C, `~r_zero * lr_equal` is a product: equal non-zero points give 1, not 0xFFFFFFFF
    return (l_zero & r_zero) | (!l_zero & (!r_zero).wrapping_mul(lr_equal));
}

pub fn ec_is_two_torsion(P: &EcPoint, E: &EcCurve) -> u32 {
    if (ec_is_zero(P) != 0) {
        return 0;
    }

    let x_is_zero: u32;
    let tmp_is_zero: u32;
    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();
    fp2_add(&mut t0, &P.x, &P.z);
    let t1_ = t0;
    fp2_sqr(&mut t0, &t1_);
    fp2_sub(&mut t1, &P.x, &P.z);
    let t1_ = t1;
    fp2_sqr(&mut t1, &t1_);
    fp2_sub(&mut t2, &t0, &t1);
    let t1_ = t1;
    fp2_add(&mut t1, &t0, &t1_);
    let t1_ = t2;
    fp2_mul(&mut t2, &t1_, &E.A);
    let t1_ = t1;
    fp2_mul(&mut t1, &t1_, &E.C);
    let t1_ = t1;
    let t2_ = t1;
    fp2_add(&mut t1, &t1_, &t2_);
    fp2_add(&mut t0, &t1, &t2); // 4 (CX^2+CZ^2+AXZ)

    x_is_zero = fp2_is_zero(&P.x);
    tmp_is_zero = fp2_is_zero(&t0);

    // two torsion if x or x^2 + Ax + 1 is zero
    return x_is_zero | tmp_is_zero;
}

pub fn ec_is_four_torsion(P: &EcPoint, E: &EcCurve) -> u32 {
    let mut test = EcPoint::default();
    ec_xDBL_A24(&mut test, P, &E.A24, E.is_A24_computed_and_normalized);
    return ec_is_two_torsion(&test, E);
}

pub fn ec_curve_verify_A(A: &Fp2) -> i32 {
    // Verify the Montgomery coefficient A is valid (A^2-4 \ne 0)
    // Return 1 if curve is valid, 0 otherwise
    let mut t = Fp2::default();
    fp2_set_one(&mut t);
    let t1_ = t.re;
    let t2_ = t.re;
    fp_add(&mut t.re, &t1_, &t2_); // t=2
    if (fp2_is_equal(A, &t) != 0) {
        return 0;
    }
    let t1_ = t.re;
    fp_neg(&mut t.re, &t1_); // t=-2
    if (fp2_is_equal(A, &t) != 0) {
        return 0;
    }
    return 1;
}

pub fn ec_curve_init_from_A(E: &mut EcCurve, A: &Fp2) -> i32 {
    // Initialize the curve from the A coefficient and check it is valid
    // Return 1 if curve is valid, 0 otherwise
    ec_curve_init(E);
    fp2_copy(&mut E.A, A); // Set A
    return ec_curve_verify_A(A);
}

pub fn ec_xDBL_E0(Q: &mut EcPoint, P: &EcPoint) {
    // Doubling of a Montgomery point in projective coordinates (X:Z) on the curve E0 with (A:C) = (0:1).
    // Input: projective Montgomery x-coordinates P = (XP:ZP), where xP=XP/ZP, and Montgomery curve constants (A:C) =
    // (0:1). Output: projective Montgomery x-coordinates Q <- 2*P = (XQ:ZQ) such that x(2P)=XQ/ZQ.
    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();

    fp2_add(&mut t0, &P.x, &P.z);
    let t1_ = t0;
    fp2_sqr(&mut t0, &t1_);
    fp2_sub(&mut t1, &P.x, &P.z);
    let t1_ = t1;
    fp2_sqr(&mut t1, &t1_);
    fp2_sub(&mut t2, &t0, &t1);
    let t1_ = t1;
    let t2_ = t1;
    fp2_add(&mut t1, &t1_, &t2_);
    fp2_mul(&mut Q.x, &t0, &t1);
    fp2_add(&mut Q.z, &t1, &t2);
    let t1_ = Q.z;
    fp2_mul(&mut Q.z, &t1_, &t2);
}

pub fn ec_xDBL(Q: &mut EcPoint, P: &EcPoint, AC: &EcPoint) {
    // Doubling of a Montgomery point in projective coordinates (X:Z). Computation of coefficient values A+2C and 4C
    // on-the-fly.
    // Input: projective Montgomery x-coordinates P = (XP:ZP), where xP=XP/ZP, and Montgomery curve constants (A:C).
    // Output: projective Montgomery x-coordinates Q <- 2*P = (XQ:ZQ) such that x(2P)=XQ/ZQ.
    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();
    let mut t3 = Fp2::default();

    fp2_add(&mut t0, &P.x, &P.z);
    let t1_ = t0;
    fp2_sqr(&mut t0, &t1_);
    fp2_sub(&mut t1, &P.x, &P.z);
    let t1_ = t1;
    fp2_sqr(&mut t1, &t1_);
    fp2_sub(&mut t2, &t0, &t1);
    fp2_add(&mut t3, &AC.z, &AC.z);
    let t1_ = t1;
    fp2_mul(&mut t1, &t1_, &t3);
    let t1_ = t1;
    let t2_ = t1;
    fp2_add(&mut t1, &t1_, &t2_);
    fp2_mul(&mut Q.x, &t0, &t1);
    fp2_add(&mut t0, &t3, &AC.x);
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, &t2);
    let t1_ = t0;
    fp2_add(&mut t0, &t1_, &t1);
    fp2_mul(&mut Q.z, &t0, &t2);
}

pub fn ec_xDBL_A24(Q: &mut EcPoint, P: &EcPoint, A24: &EcPoint, A24_normalized: bool) {
    // Doubling of a Montgomery point in projective coordinates (X:Z).
    // Input: projective Montgomery x-coordinates P = (XP:ZP), where xP=XP/ZP, and
    //        the Montgomery curve constants A24 = (A+2C:4C) (or A24 = (A+2C/4C:1) if normalized).
    // Output: projective Montgomery x-coordinates Q <- 2*P = (XQ:ZQ) such that x(2P)=XQ/ZQ.
    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();

    fp2_add(&mut t0, &P.x, &P.z);
    let t1_ = t0;
    fp2_sqr(&mut t0, &t1_);
    fp2_sub(&mut t1, &P.x, &P.z);
    let t1_ = t1;
    fp2_sqr(&mut t1, &t1_);
    fp2_sub(&mut t2, &t0, &t1);
    if !A24_normalized {
        let t1_ = t1;
        fp2_mul(&mut t1, &t1_, &A24.z);
    }
    fp2_mul(&mut Q.x, &t0, &t1);
    fp2_mul(&mut t0, &t2, &A24.x);
    let t1_ = t0;
    fp2_add(&mut t0, &t1_, &t1);
    fp2_mul(&mut Q.z, &t0, &t2);
}

pub fn ec_xADD(R: &mut EcPoint, P: &EcPoint, Q: &EcPoint, PQ: &EcPoint) {
    // Differential addition of Montgomery points in projective coordinates (X:Z).
    // Input: projective Montgomery points P=(XP:ZP) and Q=(XQ:ZQ) such that xP=XP/ZP and xQ=XQ/ZQ, and difference
    //        PQ=P-Q=(XPQ:ZPQ).
    // Output: projective Montgomery point R <- P+Q = (XR:ZR) such that x(P+Q)=XR/ZR.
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
    let t1_ = t2;
    fp2_sqr(&mut t2, &t1_);
    let t1_ = t3;
    fp2_sqr(&mut t3, &t1_);
    let t1_ = t2;
    fp2_mul(&mut t2, &PQ.z, &t1_);
    fp2_mul(&mut R.z, &PQ.x, &t3);
    fp2_copy(&mut R.x, &t2);
}

pub fn ec_xDBLADD(
    R: &mut EcPoint,
    S: &mut EcPoint,
    P: &EcPoint,
    Q: &EcPoint,
    PQ: &EcPoint,
    A24: &EcPoint,
) {
    // Simultaneous doubling and differential addition.
    // Input:  projective Montgomery points P=(XP:ZP) and Q=(XQ:ZQ) such that xP=XP/ZP and xQ=XQ/ZQ, the difference
    //         PQ=P-Q=(XPQ:ZPQ), and the normalised Montgomery curve constants A24 = (A+2C/4C:1).
    // Output: projective Montgomery points R <- 2*P = (XR:ZR) such that x(2P)=XR/ZR, and S <- P+Q = (XS:ZS) such that =
    //         x(Q+P)=XS/ZS.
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
    let t1_ = S.x;
    fp2_mul(&mut S.x, &t1_, &PQ.z);
}

fn xMUL(Q: &mut EcPoint, P: &EcPoint, k: &[u64], kbits: i32, curve: &EcCurve) {
    // The Montgomery ladder
    // Input: projective Montgomery point P=(XP:ZP) such that xP=XP/ZP, a scalar k of bitlength kbits, and
    //        the Montgomery curve constants (A:C) (or A24 = (A+2C/4C:1) if normalized).
    // Output: projective Montgomery points Q <- k*P = (XQ:ZQ) such that x(k*P)=XQ/ZQ.
    let mut R0 = EcPoint::default();
    let mut R1 = EcPoint::default();
    let mut A24 = EcPoint::default();
    let mut mask: u64;
    let mut bit: u32;
    let mut prevbit: u32 = 0;
    let mut swap: u32;

    if !curve.is_A24_computed_and_normalized {
        // Computation of A24=(A+2C:4C)
        fp2_add(&mut A24.x, &curve.C, &curve.C);
        fp2_add(&mut A24.z, &A24.x, &A24.x);
        let t1_ = A24.x;
        fp2_add(&mut A24.x, &t1_, &curve.A);
    } else {
        fp2_copy(&mut A24.x, &curve.A24.x);
        fp2_copy(&mut A24.z, &curve.A24.z);
        // Assert A24 has been normalised
    }

    // R0 <- (1:0), R1 <- P
    ec_point_init(&mut R0);
    fp2_copy(&mut R1.x, &P.x);
    fp2_copy(&mut R1.z, &P.z);

    // Main loop
    for i in (0..kbits).rev() {
        bit = ((k[(i >> 6) as usize] >> (i & 63)) & 1) as u32;
        swap = bit ^ prevbit;
        prevbit = bit;
        mask = 0u64.wrapping_sub(swap as u64);

        cswap_points(&mut R0, &mut R1, mask);
        let t1_ = R0;
        let t2_ = R1;
        ec_xDBLADD(&mut R0, &mut R1, &t1_, &t2_, P, &A24);
    }
    swap = 0 ^ prevbit;
    mask = 0u64.wrapping_sub(swap as u64);
    cswap_points(&mut R0, &mut R1, mask);

    fp2_copy(&mut Q.x, &R0.x);
    fp2_copy(&mut Q.z, &R0.z);
}

fn xDBLMUL(
    S: &mut EcPoint,
    P: &EcPoint,
    k: &Scal,
    Q: &EcPoint,
    l: &Scal,
    PQ: &EcPoint,
    kbits: i32,
    curve: &EcCurve,
) -> i32 {
    // The Montgomery biladder
    // Input:  projective Montgomery points P=(XP:ZP) and Q=(XQ:ZQ) such that xP=XP/ZP and xQ=XQ/ZQ, scalars k and l of
    //         bitlength kbits, the difference PQ=P-Q=(XPQ:ZPQ), and the Montgomery curve constants (A:C).
    // Output: projective Montgomery point S <- k*P + l*Q = (XS:ZS) such that x(k*P + l*Q)=XS/ZS.
    // (C uses ibz_t for the scalars; the fixed-width `Scal` holds the same values.)

    let (mut maskk, maskl, mut temp, mut bs1_ip1, mut bs2_ip1, mut bs1_i, mut bs2_i, mut h): (
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
    );
    let mut sigma = [0u64; 2];
    let mut pre_sigma = 0u64;
    let kb = kbits as usize;
    let mut r = vec![0u64; 2 * kb];
    let (mut DIFF1a, mut DIFF1b, mut DIFF2a, mut DIFF2b) = (
        EcPoint::default(),
        EcPoint::default(),
        EcPoint::default(),
        EcPoint::default(),
    );
    let mut R = [EcPoint::default(); 3];
    let mut T = [EcPoint::default(); 3];

    // differential additions formulas are invalid in this case
    let invalid_input: u32 =
        ec_has_zero_coordinate(P) | ec_has_zero_coordinate(Q) | ec_has_zero_coordinate(PQ);
    // public: validity bit of the input points (the bases fed to the biladder during signing are published in or
    // recomputable from the signature); the coordinates themselves stay secret
    if invalid_input != 0 {
        return 0;
    }

    // Derive sigma according to parity
    let bitk0 = k[0] & 1;
    let bitl0 = l[0] & 1;
    maskk = 0u64.wrapping_sub(bitk0); // Parity masks: 0 if even, otherwise 1...1
    maskl = 0u64.wrapping_sub(bitl0);
    sigma[0] = bitk0 ^ 1;
    sigma[1] = bitl0 ^ 1;
    let evens = sigma[0] + sigma[1]; // Count number of even scalars
    let mevens = 0u64.wrapping_sub(evens & 1); // Mask mevens <- 0 if # even of scalars = 0 or 2, otherwise mevens = 1...1

    // If k and l are both even or both odd, pick sigma = (0,1)
    sigma[0] &= mevens;
    sigma[1] = (sigma[1] & mevens) | (1 & !mevens);

    // Convert even scalars to odd. k - 1 (resp. l - 1) can go negative only when k
    // (resp. l) is 0, in which case we want the kbits-bit wraparound value 2^kbits - 1.
    let mut k_t = scal_sub_one_mod2exp(k, kbits);
    let mut l_t = scal_sub_one_mod2exp(l, kbits);

    let mut tmp = *k;
    scal_cswap(&mut k_t, &mut tmp, maskk);
    tmp = *l;
    scal_cswap(&mut l_t, &mut tmp, maskl);

    // Scalar recoding
    for i in 0..kb {
        // If sigma[0] = 1 swap k_t and l_t
        maskk = 0u64.wrapping_sub(sigma[0] ^ pre_sigma);
        scal_cswap(&mut k_t, &mut l_t, maskk);

        if i == kb - 1 {
            bs1_ip1 = 0;
            bs2_ip1 = 0;
        } else {
            bs1_ip1 = k_t[0] & 1;
            scal_shr1(&mut k_t);
            bs2_ip1 = l_t[0] & 1;
            scal_shr1(&mut l_t);
        }
        bs1_i = k_t[0] & 1;
        bs2_i = l_t[0] & 1;

        r[2 * i] = bs1_i ^ bs1_ip1;
        r[2 * i + 1] = bs2_i ^ bs2_ip1;

        // Revert sigma if second bit, r_(2i+1), is 1
        pre_sigma = sigma[0];
        maskk = 0u64.wrapping_sub(r[2 * i + 1]);
        temp = ((sigma[0] ^ sigma[1]) & maskk) ^ sigma[0];
        sigma[1] = ((sigma[1] ^ sigma[0]) & maskk) ^ sigma[1];
        sigma[0] = temp;
    }

    // Point initialization
    ec_point_init(&mut R[0]);
    maskk = 0u64.wrapping_sub(sigma[0]);
    select_point(&mut R[1], P, Q, maskk);
    select_point(&mut R[2], Q, P, maskk);

    DIFF1a = R[1];
    DIFF1b = R[2];

    // Initialize DIFF2a <- P+Q, DIFF2b <- P-Q
    let (t1_, t2_) = (R[1], R[2]);
    ec_xADD(&mut R[2], &t1_, &t2_, PQ);
    let invalid_sum: u32 = ec_has_zero_coordinate(&R[2]);
    // public: validity bit of P+Q, public for the same reason as the input-validity bit above
    if invalid_sum != 0 {
        return 0; // non valid formulas
    }

    DIFF2a = R[2];
    DIFF2b = *PQ;

    let A_is_zero = fp2_is_zero(&curve.A);
    // public: whether A == 0 is a public property of the curve

    // Main loop
    for i in (0..kb).rev() {
        h = r[2 * i] + r[2 * i + 1]; // in {0, 1, 2}
        maskk = 0u64.wrapping_sub(h & 1);
        select_point(&mut T[0], &R[0], &R[1], maskk);
        maskk = 0u64.wrapping_sub(h >> 1);
        let t1_ = T[0];
        select_point(&mut T[0], &t1_, &R[2], maskk);
        let t1_ = T[0];
        if A_is_zero != 0 {
            ec_xDBL_E0(&mut T[0], &t1_);
        } else {
            ec_xDBL_A24(&mut T[0], &t1_, &curve.A24, true);
        }

        maskk = 0u64.wrapping_sub(r[2 * i + 1]); // in {0, 1}
        select_point(&mut T[1], &R[0], &R[1], maskk);
        select_point(&mut T[2], &R[1], &R[2], maskk);

        cswap_points(&mut DIFF1a, &mut DIFF1b, maskk);
        let (t1_, t2_) = (T[1], T[2]);
        ec_xADD(&mut T[1], &t1_, &t2_, &DIFF1a);
        ec_xADD(&mut T[2], &R[0], &R[2], &DIFF2a);

        // If hw (mod 2) = 1 then swap DIFF2a and DIFF2b
        maskk = 0u64.wrapping_sub(h & 1);
        cswap_points(&mut DIFF2a, &mut DIFF2b, maskk);

        // R <- T
        R = T;
    }

    // Output R[evens]
    select_point(S, &R[0], &R[1], mevens);

    maskk = 0u64.wrapping_sub(bitk0 & bitl0);
    let t1_ = *S;
    select_point(S, &t1_, &R[2], maskk);
    return 1;
}

pub fn ec_ladder3pt(
    R: &mut EcPoint,
    m: &[u64],
    P: &EcPoint,
    Q: &EcPoint,
    PQ: &EcPoint,
    E: &EcCurve,
) -> i32 {
    // The 3-point Montgomery ladder
    // Input:  projective Montgomery points P=(XP:ZP) and Q=(XQ:ZQ) such that xP=XP/ZP and xQ=XQ/ZQ, a scalar k of
    //         bitlength kbits, the difference PQ=P-Q=(XPQ:ZPQ), and the Montgomery curve constants A24 = (A+2C/4C:1).
    // Output: projective Montgomery point R <- P + m*Q = (XR:ZR) such that x(P + m*Q)=XR/ZR.
    if (fp2_is_one(&E.A24.z) == 0) {
        return 0;
    }
    // Formulas are not valid in that case
    if (ec_has_zero_coordinate(PQ) != 0) {
        return 0;
    }

    let mut X0 = EcPoint::default();
    let mut X1 = EcPoint::default();
    let mut X2 = EcPoint::default();
    ec_copy_point(&mut X0, Q);
    ec_copy_point(&mut X1, P);
    ec_copy_point(&mut X2, PQ);

    let mut t: u64;
    for i in 0..NWORDS_ORDER {
        t = 1;
        for _j in 0..64 {
            cswap_points(
                &mut X1,
                &mut X2,
                0u64.wrapping_sub(((t & m[i]) == 0) as u64),
            );
            let t1_ = X0;
            let t2_ = X1;
            ec_xDBLADD(&mut X0, &mut X1, &t1_, &t2_, &X2, &E.A24);
            cswap_points(
                &mut X1,
                &mut X2,
                0u64.wrapping_sub(((t & m[i]) == 0) as u64),
            );
            t <<= 1;
        }
    }
    ec_copy_point(R, &X1);
    return 1;
}

// WRAPPERS to export

pub fn ec_dbl(res: &mut EcPoint, P: &EcPoint, curve: &EcCurve) {
    // If A24 = ((A+2)/4 : 1) we save multiplications
    if curve.is_A24_computed_and_normalized {
        ec_xDBL_A24(res, P, &curve.A24, true);
    } else {
        // Otherwise we compute A24 on the fly for doubling
        ec_xDBL(
            res,
            P,
            &EcPoint {
                x: curve.A,
                z: curve.C,
            },
        );
    }
}

pub fn ec_dbl_iter(res: &mut EcPoint, n: i32, P: &EcPoint, curve: &mut EcCurve) {
    if n == 0 {
        ec_copy_point(res, P);
        return;
    }

    // When the chain is long enough, we should normalise A24
    if n > 50 {
        ec_curve_normalize_A24(curve);
    }

    // When A24 is normalized we can save some multiplications
    if curve.is_A24_computed_and_normalized {
        ec_xDBL_A24(res, P, &curve.A24, true);
        for i in 0..n - 1 {
            let t1_ = *res;
            ec_xDBL_A24(res, &t1_, &curve.A24, true);
        }
    } else {
        // Otherwise we do normal doubling
        ec_xDBL(
            res,
            P,
            &EcPoint {
                x: curve.A,
                z: curve.C,
            },
        );
        for i in 0..n - 1 {
            let t1_ = *res;
            ec_xDBL(
                res,
                &t1_,
                &EcPoint {
                    x: curve.A,
                    z: curve.C,
                },
            );
        }
    }
}

pub fn ec_dbl_iter_basis(res: &mut EcBasis, n: i32, B: &EcBasis, curve: &mut EcCurve) {
    ec_dbl_iter(&mut res.P, n, &B.P, curve);
    ec_dbl_iter(&mut res.Q, n, &B.Q, curve);
    ec_dbl_iter(&mut res.PmQ, n, &B.PmQ, curve);
}

pub fn ec_mul(res: &mut EcPoint, scalar: &[u64], kbits: i32, P: &EcPoint, curve: &mut EcCurve) {
    // For large scalars it's worth normalising anyway
    if kbits > 50 {
        ec_curve_normalize_A24(curve);
    }

    // When A24 is computed and normalized we save some Fp2 multiplications
    xMUL(res, P, scalar, kbits, curve);
}

pub fn ec_biscalar_mul(
    res: &mut EcPoint,
    scalarP: &[u64],
    scalarQ: &[u64],
    kbits: i32,
    PQ: &EcBasis,
    curve: &EcCurve,
) -> i32 {
    let pmq_invalid: u32 = fp2_is_zero(&PQ.PmQ.z);
    // public: validity bit of the basis (the bases used during signing are published in or recomputable from the
    // signature); the coordinates themselves stay secret
    if pmq_invalid != 0 {
        return 0;
    }

    /* Differential additions behave badly when PmQ = (0:1), so we need to treat this case specifically. Since we assume
     * P, Q are a basis, this can happen only if kbits==1 */
    if kbits == 1 {
        // Sanity check: our basis should be given by 2-torsion points
        if ec_is_two_torsion(&PQ.P, curve) == 0
            || ec_is_two_torsion(&PQ.Q, curve) == 0
            || ec_is_two_torsion(&PQ.PmQ, curve) == 0
        {
            return 0;
        }
        // res <- (1:0), P, Q or PmQ according to the scalar parity bits, selected in constant time
        let bP: u64 = scalarP[0] & 1;
        let bQ: u64 = scalarQ[0] & 1;
        let mut T0 = EcPoint::default();
        let mut T1 = EcPoint::default();
        ec_point_init(&mut T0);
        let t1_ = T0;
        select_point(&mut T0, &t1_, &PQ.Q, 0u64.wrapping_sub(bQ)); // bP = 0: (1:0) or Q
        select_point(&mut T1, &PQ.P, &PQ.PmQ, 0u64.wrapping_sub(bQ)); // bP = 1: P or PmQ
        select_point(res, &T0, &T1, 0u64.wrapping_sub(bP));
        return 1;
    } else {
        let mut E = *curve;

        let ibz_scalarP = scal_copy_bits(scalarP, kbits);
        let ibz_scalarQ = scal_copy_bits(scalarQ, kbits);

        let a_is_zero: u32 = fp2_is_zero(&curve.A);
        // public: whether A == 0 is a public property of the curve
        if a_is_zero == 0 {
            // If A is not zero normalize
            ec_curve_normalize_A24(&mut E);
        }
        return xDBLMUL(
            res,
            &PQ.P,
            &ibz_scalarP,
            &PQ.Q,
            &ibz_scalarQ,
            &PQ.PmQ,
            kbits,
            &E,
        );
    }
}

/// Variable-time biscalar multiplication for public inputs (verification).
pub fn ec_biscalar_mul_verif(
    res: &mut EcPoint,
    scalarP: &[u64],
    scalarQ: &[u64],
    kbits: i32,
    PQ: &EcBasis,
    curve: &mut EcCurve,
) -> i32 {
    // Adapted from Algorithm 9 of https://eprint.iacr.org/2017/212.pdf

    let (mut x0, mut x1, mut xdiff, mut xtmp): (EcPoint, EcPoint, EcPoint, EcPoint);

    // Differential addition formulas are invalid when P, Q or P-Q have zero coordinates.
    if (ec_has_zero_coordinate(&PQ.P)
        | ec_has_zero_coordinate(&PQ.Q)
        | ec_has_zero_coordinate(&PQ.PmQ))
        != 0
    {
        return 0;
    }

    let mut s0 = scal_copy_bits(scalarP, kbits);
    let mut s1 = scal_copy_bits(scalarQ, kbits);

    if scal_is_zero(&s0) && scal_is_zero(&s1) {
        return 0;
    }

    x0 = PQ.P;
    x1 = PQ.Q;
    xdiff = PQ.PmQ;

    if fp2_is_zero(&curve.A) == 0 {
        // If A is not zero normalize
        ec_curve_normalize_A24(curve);
    }

    while !scal_is_zero(&s0) {
        if scal_cmp(&s1, &s0) < 0 {
            core::mem::swap(&mut s0, &mut s1);
            swap_points(&mut x0, &mut x1);
        }
        let t0 = scal_shl(&s0, 2); // t0 = 4*s0
        if scal_cmp(&s1, &t0) < 0 {
            s1 = scal_sub(&s1, &s0);
            xtmp = x0;
            let t1_ = x0;
            ec_xADD(&mut x0, &x1, &t1_, &xdiff);
            xdiff = xtmp;
            if ec_has_zero_coordinate(&x0) != 0 {
                // non valid formulas
                return 0;
            }
        } else if scal_is_odd(&s1) == scal_is_odd(&s0) {
            s1 = scal_sub(&s1, &s0);
            scal_shr1(&mut s1);
            let t1_ = x0;
            ec_xADD(&mut x0, &x1, &t1_, &xdiff);
            let t1_ = x1;
            ec_xDBL_A24(
                &mut x1,
                &t1_,
                &curve.A24,
                curve.is_A24_computed_and_normalized,
            );
            if (ec_has_zero_coordinate(&x0) | ec_has_zero_coordinate(&x1)) != 0 {
                // non valid formulas
                return 0;
            }
        } else if !scal_is_odd(&s1) {
            scal_shr1(&mut s1);
            let t1_ = xdiff;
            ec_xADD(&mut xdiff, &x1, &t1_, &x0);
            let t1_ = x1;
            ec_xDBL_A24(
                &mut x1,
                &t1_,
                &curve.A24,
                curve.is_A24_computed_and_normalized,
            );
            if (ec_has_zero_coordinate(&xdiff) | ec_has_zero_coordinate(&x1)) != 0 {
                // non valid formulas
                return 0;
            }
        } else {
            scal_shr1(&mut s0);
            let t1_ = xdiff;
            ec_xADD(&mut xdiff, &x0, &t1_, &x1);
            let t1_ = x0;
            ec_xDBL_A24(
                &mut x0,
                &t1_,
                &curve.A24,
                curve.is_A24_computed_and_normalized,
            );
            if (ec_has_zero_coordinate(&xdiff) | ec_has_zero_coordinate(&x0)) != 0 {
                // non valid formulas
                return 0;
            }
        }
    }

    while !scal_is_odd(&s1) {
        scal_shr1(&mut s1);
        let t1_ = x1;
        ec_xDBL_A24(
            &mut x1,
            &t1_,
            &curve.A24,
            curve.is_A24_computed_and_normalized,
        );
    }

    if !scal_is_one(&s1) {
        let t1_ = x1;
        ec_mul(&mut x1, &s1, kbits, &t1_, curve);
    }

    if ec_has_zero_coordinate(&x1) != 0 {
        // non valid formulas
        return 0;
    }

    *res = x1;
    return 1;
}

// Take P,Q and PmQ in xz-coordinates and outputs the barycentric coordinates.
pub fn ec_points_to_bary_coordinates(
    uvw: &mut EcBaryCoordinates,
    P: &EcPoint,
    Q: &EcPoint,
    PmQ: &EcPoint,
) {
    let mut t0 = Fp2::default();
    let mut t1 = Fp2::default();
    let mut t2 = Fp2::default();
    let mut t3 = Fp2::default();

    fp2_add(&mut t0, &P.x, &P.z); // t0 = xP + zP
    fp2_sub(&mut t1, &P.x, &P.z); // t1 = xP - zP
    fp2_add(&mut t2, &Q.x, &Q.z); // t2 = xQ + zQ
    fp2_sub(&mut t3, &Q.x, &Q.z); // t3 = xQ - zQ
    let t1_ = t0;
    fp2_mul(&mut t0, &t1_, &t3); // t0 = (xP + zP)(xQ - zQ)
    let t1_ = t1;
    fp2_mul(&mut t1, &t1_, &t2); // t1 = (xP - zP)(xQ + zQ)
    fp2_add(&mut t2, &t1, &t0); // t2 = (xP - zP)(xQ + zQ) + (xP + zP)(xQ - zQ) = lambda
    fp2_sub(&mut t3, &t1, &t0); // t3 = (xP - zP)(xQ + zQ) - (xP + zP)(xQ - zQ)  = mu
    fp2_mul(&mut t0, &PmQ.z, &t2); // t0 = lamdba * z_{PmQ}
    let t1_ = t0;
    fp2_sqr(&mut t0, &t1_); // t0 = (lamdba * z_{PmQ})^2
    fp2_mul(&mut t1, &t3, &PmQ.x); // t1 = mu * x_{PmQ}
    fp2_mul(&mut t2, &t3, &PmQ.z); // t2 = mu * z_{PmQ}
    fp2_sqr(&mut t3, &t1); // t3 = (mu * x_{PmQ})^2

    fp2_add(&mut uvw.u, &t3, &t0); // u =  (mu * x_{PmQ})^2 + (lamdba * z_{PmQ})^2
    fp2_sub(&mut uvw.v, &t3, &t0); // v = (mu * x_{PmQ})^2 - (lamdba * z_{PmQ})^2
    fp2_mul(&mut uvw.w, &t1, &t2); // w = mu^2 * z_{PmQ} * x_{PmQ}
    let t1_ = uvw.w;
    let t2_ = uvw.w;
    fp2_add(&mut uvw.w, &t1_, &t2_); // w = 2(mu^2 * z_{PmQ} * x_{PmQ})
}
