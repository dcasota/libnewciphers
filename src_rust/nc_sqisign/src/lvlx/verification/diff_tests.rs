//! Differential tests of the gf / ec / hd / verification layers against the C reference library.
//!
//! `tests/data/ec_<variant>.txt` was produced by the C harness `tests/data/ec_harness.c.txt` (linked
//! against the C reference build of each level, called with pk/sm of the three KAT vectors of the level).
//! The harness draws its inputs from a splitmix64 generator and prints, per test case, an FNV-1a hash of
//! the canonical encodings of all outputs. This test mirrors the harness step by step (same generator,
//! same order of operations) and compares every line. Because all outputs are hashed through `fp_encode`
//! in their projective form, any deviation in a formula, a sign/root choice or a branch is detected.

use super::*;

const NO: usize = NWORDS_ORDER;
const FB: usize = FP_ENCODED_BYTES;
const FNV_INIT: u64 = 0xcbf29ce484222325;

struct Ctx {
    s: u64,
    h: u64,
    lines: Vec<String>,
}

impl Ctx {
    fn new() -> Self {
        Ctx {
            s: 0x5151517369676e21,
            h: FNV_INIT,
            lines: Vec::new(),
        }
    }
    fn rnd64(&mut self) -> u64 {
        self.s = self.s.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn rnd_bytes(&mut self, b: &mut [u8]) {
        for x in b.iter_mut() {
            *x = self.rnd64() as u8;
        }
    }
    fn h_bytes(&mut self, b: &[u8]) {
        for &x in b {
            self.h ^= x as u64;
            self.h = self.h.wrapping_mul(0x100000001b3);
        }
    }
    fn h_u32(&mut self, v: u32) {
        self.h_bytes(&v.to_le_bytes());
    }
    fn h_u64(&mut self, v: u64) {
        self.h_bytes(&v.to_le_bytes());
    }
    fn h_fp(&mut self, a: &Fp) {
        let mut b = [0u8; FB];
        fp_encode(&mut b, a);
        self.h_bytes(&b);
    }
    fn h_fp2(&mut self, a: &Fp2) {
        self.h_fp(&a.re);
        self.h_fp(&a.im);
    }
    fn h_pt(&mut self, p: &EcPoint) {
        self.h_fp2(&p.x);
        self.h_fp2(&p.z);
    }
    fn h_basis(&mut self, b: &EcBasis) {
        self.h_pt(&b.P);
        self.h_pt(&b.Q);
        self.h_pt(&b.PmQ);
    }
    fn h_curve(&mut self, e: &EcCurve) {
        self.h_fp2(&e.A);
        self.h_fp2(&e.C);
        self.h_pt(&e.A24);
        self.h_u32(e.is_A24_computed_and_normalized as u32);
    }
    fn h_scal(&mut self, s: &[u64]) {
        for &x in s.iter().take(NO) {
            self.h_u64(x);
        }
    }
    fn emit(&mut self, label: &str) {
        self.lines.push(format!("{} {:016x}", label, self.h));
        self.h = FNV_INIT;
    }
    fn rnd_fp(&mut self) -> Fp {
        let mut b = [0u8; FB + 8];
        self.rnd_bytes(&mut b);
        let mut a = Fp::default();
        fp_decode_reduce(&mut a, &b);
        a
    }
    fn rnd_fp2(&mut self) -> Fp2 {
        let re = self.rnd_fp();
        let im = self.rnd_fp();
        Fp2 { re, im }
    }
    fn rnd_pt(&mut self) -> EcPoint {
        let x = self.rnd_fp2();
        let z = self.rnd_fp2();
        EcPoint { x, z }
    }
    fn rnd_scal(&mut self) -> [u64; NO] {
        let mut s = [0u64; NO];
        for x in s.iter_mut() {
            *x = self.rnd64();
        }
        s
    }
}

fn mask_scal(s: &mut [u64; NO], bits: usize) {
    for (i, w) in s[..NO].iter_mut().enumerate() {
        if 64 * i >= bits {
            *w = 0;
        } else if 64 * (i + 1) > bits {
            *w &= (1u64 << (bits - 64 * i)) - 1;
        }
    }
}

fn sub_scal(a: &[u64; NO], b: &[u64; NO], bits: usize) -> [u64; NO] {
    let mut r = [0u64; NO];
    let mut bo = 0u64;
    for i in 0..NO {
        let (d, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d.overflowing_sub(bo);
        r[i] = d2;
        bo = (b1 | b2) as u64;
    }
    mask_scal(&mut r, bits);
    r
}

fn pt_init() -> EcPoint {
    let mut p = EcPoint::default();
    ec_point_init(&mut p);
    p
}

fn test_fp(c: &mut Ctx) {
    let mut buf = [0u8; 2 * FB + 64];
    for _ in 0..40 {
        let a = c.rnd_fp();
        let b = c.rnd_fp();
        let mut r = Fp::default();
        fp_add(&mut r, &a, &b);
        c.h_fp(&r);
        fp_sub(&mut r, &a, &b);
        c.h_fp(&r);
        fp_neg(&mut r, &a);
        c.h_fp(&r);
        fp_mul(&mut r, &a, &b);
        c.h_fp(&r);
        fp_sqr(&mut r, &a);
        c.h_fp(&r);
        r = a;
        fp_inv(&mut r);
        c.h_fp(&r);
        // inverse really is the inverse
        let mut chk = Fp::default();
        fp_mul(&mut chk, &r, &a);
        assert!(fp_is_equal(&chk, &ONE) == u32::MAX || fp_is_zero(&a) != 0);
        fp_half(&mut r, &a);
        c.h_fp(&r);
        fp_div3(&mut r, &a);
        c.h_fp(&r);
        fp_exp3div4(&mut r, &a);
        c.h_fp(&r);
        r = a;
        fp_sqrt(&mut r);
        c.h_fp(&r);
        c.h_u32(fp_is_square(&a));
        fp_sqr(&mut r, &a);
        c.h_u32(fp_is_square(&r));
        let x = r;
        fp_neg(&mut r, &x);
        c.h_u32(fp_is_square(&r));
        c.h_u32(fp_is_zero(&a));
        c.h_u32(fp_is_equal(&a, &b));
        r = a;
        c.h_u32(fp_is_equal(&a, &r));
        let v = c.rnd64() as u32;
        fp_mul_small(&mut r, &a, v);
        c.h_fp(&r);
        fp_mul_small(&mut r, &a, v & 0xffff);
        c.h_fp(&r);
        let w = c.rnd64();
        fp_set_small(&mut r, w);
        c.h_fp(&r);
        fp_set_small(&mut r, w & 0x7fffffff);
        c.h_fp(&r);
        fp_select(&mut r, &a, &b, 0);
        c.h_fp(&r);
        fp_select(&mut r, &a, &b, 0xFFFFFFFF);
        c.h_fp(&r);
        let (mut x, mut y) = (a, b);
        fp_cswap(&mut x, &mut y, 0xFFFFFFFF);
        c.h_fp(&x);
        c.h_fp(&y);
        fp_cswap(&mut x, &mut y, 0);
        c.h_fp(&x);
        c.h_fp(&y);
        c.emit("fp");
    }
    let mut sp = [Fp::default(); 4];
    fp_set_zero(&mut sp[0]);
    fp_set_one(&mut sp[1]);
    let mut x = Fp::default();
    fp_set_one(&mut x);
    fp_neg(&mut sp[2], &x);
    fp_set_small(&mut sp[3], 2);
    for a in sp {
        let mut r = a;
        fp_inv(&mut r);
        c.h_fp(&r);
        r = a;
        fp_sqrt(&mut r);
        c.h_fp(&r);
        c.h_u32(fp_is_square(&a));
        c.h_u32(fp_is_zero(&a));
        fp_half(&mut r, &a);
        c.h_fp(&r);
        fp_div3(&mut r, &a);
        c.h_fp(&r);
        fp_encode(&mut buf, &a);
        c.h_bytes(&buf[..FB]);
        c.h_u32(fp_is_equal(&a, &ONE));
        c.emit("fp_special");
    }
    let mut r = Fp::default();
    for i in 0..30 {
        c.rnd_bytes(&mut buf[..FB]);
        if i % 3 == 1 {
            buf[FB - 1] &= 0x01;
        }
        if i % 3 == 2 {
            let a = c.rnd_fp();
            fp_encode(&mut buf, &a);
        }
        let ok = fp_decode(&mut r, &buf);
        c.h_u32(ok);
        c.h_fp(&r);
    }
    c.emit("fp_decode");
    fp_set_one(&mut x);
    let mut a = Fp::default();
    fp_neg(&mut a, &x);
    fp_encode(&mut buf, &a);
    let ok = fp_decode(&mut r, &buf);
    assert_eq!(ok, u32::MAX); // p - 1 is canonical
    c.h_u32(ok);
    c.h_fp(&r);
    buf[0] = buf[0].wrapping_add(1);
    let ok = fp_decode(&mut r, &buf);
    assert_eq!(ok, 0); // p is not
    c.h_u32(ok);
    c.h_fp(&r);
    buf[..FB].fill(0xff);
    let ok = fp_decode(&mut r, &buf);
    c.h_u32(ok);
    c.h_fp(&r);
    buf[..FB].fill(0);
    let ok = fp_decode(&mut r, &buf);
    c.h_u32(ok);
    c.h_fp(&r);
    c.emit("fp_decode_edge");
    let lens = [0, 1, FB - 1, FB, FB + 1, 2 * FB, 2 * FB + 37];
    for len in lens {
        c.rnd_bytes(&mut buf[..len]);
        fp_decode_reduce(&mut r, &buf[..len]);
        c.h_fp(&r);
    }
    buf[..2 * FB].fill(0xff);
    fp_decode_reduce(&mut r, &buf[..2 * FB]);
    c.h_fp(&r);
    c.emit("fp_reduce");
}

fn test_fp2(c: &mut Ctx) {
    let mut buf = [0u8; 2 * FB];
    for _ in 0..30 {
        let x = c.rnd_fp2();
        let y = c.rnd_fp2();
        let mut z = Fp2::default();
        fp2_add(&mut z, &x, &y);
        c.h_fp2(&z);
        fp2_sub(&mut z, &x, &y);
        c.h_fp2(&z);
        fp2_neg(&mut z, &x);
        c.h_fp2(&z);
        fp2_mul(&mut z, &x, &y);
        c.h_fp2(&z);
        fp2_sqr(&mut z, &x);
        c.h_fp2(&z);
        z = x;
        fp2_inv(&mut z);
        c.h_fp2(&z);
        fp2_half(&mut z, &x);
        c.h_fp2(&z);
        fp2_frob(&mut z, &x);
        c.h_fp2(&z);
        fp2_add_one(&mut z, &x);
        c.h_fp2(&z);
        fp2_mul_by_i(&mut z, &x, 0);
        c.h_fp2(&z);
        fp2_mul_by_i(&mut z, &x, 1);
        c.h_fp2(&z);
        c.h_u32(fp2_is_square(&x));
        z = x;
        fp2_sqrt(&mut z);
        c.h_fp2(&z);
        let mut t = Fp2::default();
        fp2_sqr(&mut t, &x);
        c.h_u32(fp2_is_square(&t));
        z = t;
        fp2_sqrt(&mut z);
        c.h_fp2(&z);
        z = x;
        c.h_u32(fp2_sqrt_verify(&mut z));
        c.h_fp2(&z);
        z = t;
        let ok = fp2_sqrt_verify(&mut z);
        assert_eq!(ok, u32::MAX);
        c.h_u32(ok);
        c.h_fp2(&z);
        c.h_u32(fp2_less_than(&x, &y));
        c.h_u32(fp2_less_than(&y, &x));
        c.h_u32(fp2_less_than(&x, &x));
        let mut u = x;
        u.re = y.re;
        c.h_u32(fp2_less_than(&x, &u));
        c.h_u32(fp2_less_than(&u, &x));
        let v = (c.rnd64() as u32) & 0xff;
        fp2_mul_small(&mut z, &x, v);
        c.h_fp2(&z);
        let e = [c.rnd64(), c.rnd64()];
        fp2_pow_vartime(&mut z, &x, &e, 2);
        c.h_fp2(&z);
        fp2_pow_vartime(&mut z, &x, &e, 1);
        c.h_fp2(&z);
        fp2_select(&mut z, &x, &y, 0);
        c.h_fp2(&z);
        fp2_select(&mut z, &x, &y, 0xFFFFFFFF);
        c.h_fp2(&z);
        let (mut t2, mut u2) = (x, y);
        fp2_cswap(&mut t2, &mut u2, 0xFFFFFFFF);
        c.h_fp2(&t2);
        c.h_fp2(&u2);
        fp2_cswap(&mut t2, &mut u2, 0);
        c.h_fp2(&t2);
        c.h_fp2(&u2);
        c.h_u32(fp2_is_zero(&x));
        c.h_u32(fp2_is_one(&x));
        c.h_u32(fp2_is_equal(&x, &y));
        let t3 = x;
        c.h_u32(fp2_is_equal(&x, &t3));
        fp2_encode(&mut buf, &x);
        c.h_bytes(&buf);
        c.h_u32(fp2_decode(&mut z, &buf));
        c.h_fp2(&z);
        c.rnd_bytes(&mut buf);
        buf[FB - 1] &= 1;
        c.h_u32(fp2_decode(&mut z, &buf));
        c.h_fp2(&z);
        c.emit("fp2");
    }
    for _ in 0..6 {
        let mut x = Fp2 {
            re: c.rnd_fp(),
            ..Default::default()
        };
        let mut z = x;
        fp2_sqrt(&mut z);
        c.h_fp2(&z);
        c.h_u32(fp2_is_square(&x));
        let mut y = Fp2::default();
        fp2_neg(&mut y, &x);
        z = y;
        fp2_sqrt(&mut z);
        c.h_fp2(&z);
        x = Fp2::default();
        x.im = c.rnd_fp();
        z = x;
        fp2_sqrt(&mut z);
        c.h_fp2(&z);
        z = x;
        c.h_u32(fp2_sqrt_verify(&mut z));
        c.h_fp2(&z);
        c.emit("fp2_sqrt_special");
    }
    let mut x = Fp2::default();
    let mut z = x;
    fp2_sqrt(&mut z);
    c.h_fp2(&z);
    z = x;
    fp2_inv(&mut z);
    c.h_fp2(&z);
    c.h_u32(fp2_is_square(&x));
    c.h_u32(fp2_is_zero(&x));
    fp2_set_one(&mut x);
    z = x;
    fp2_sqrt(&mut z);
    c.h_fp2(&z);
    c.h_u32(fp2_is_one(&x));
    fp2_set_small(&mut x, 5);
    c.h_fp2(&x);
    c.h_u32(fp2_is_one(&x));
    c.emit("fp2_special");
    let lens = [1usize, 4, 7, 5];
    for (k, &len) in lens.iter().enumerate() {
        let mut arr = [Fp2::default(); 7];
        for a in arr.iter_mut().take(len) {
            *a = c.rnd_fp2();
        }
        if k == 3 {
            fp2_set_zero(&mut arr[2]);
        }
        fp2_batched_inv(&mut arr, len as i32);
        for a in arr.iter().take(len) {
            c.h_fp2(a);
        }
        c.emit("fp2_batched_inv");
    }
}

fn test_ec_formulas(c: &mut Ctx) {
    for i in 0..20 {
        let mut E = EcCurve::default();
        ec_curve_init(&mut E);
        E.A = c.rnd_fp2();
        E.C = c.rnd_fp2();
        if i % 4 == 0 {
            fp2_set_one(&mut E.C);
        }
        let mut E2 = E;
        let E3 = E;
        let P = c.rnd_pt();
        let Q = c.rnd_pt();
        let PQ = c.rnd_pt();
        let mut R = EcPoint::default();
        let mut Sx = EcPoint::default();
        c.h_u32(ec_curve_verify_A(&E.A) as u32);
        let mut A24 = EcPoint { x: E.A, z: E.C };
        ec_xDBL(&mut R, &P, &A24);
        c.h_pt(&R);
        ec_xDBL_E0(&mut R, &P);
        c.h_pt(&R);
        fp2_add(&mut A24.z, &E.C, &E.C);
        let t = A24.z;
        fp2_add(&mut A24.x, &E.A, &t);
        fp2_add(&mut A24.z, &t, &t);
        ec_xDBL_A24(&mut R, &P, &A24, false);
        c.h_pt(&R);
        ec_dbl(&mut R, &P, &E);
        c.h_pt(&R);
        ec_dbl_iter(&mut R, 3, &P, &mut E2);
        c.h_pt(&R);
        c.h_curve(&E2);
        ec_dbl_iter(&mut R, 0, &P, &mut E2);
        c.h_pt(&R);
        ec_dbl_iter(&mut R, 60, &P, &mut E2);
        c.h_pt(&R);
        c.h_curve(&E2);
        ec_curve_normalize_A24(&mut E);
        c.h_curve(&E);
        ec_xDBL_A24(&mut R, &P, &E.A24, true);
        c.h_pt(&R);
        ec_dbl(&mut R, &P, &E);
        c.h_pt(&R);
        ec_xADD(&mut R, &P, &Q, &PQ);
        c.h_pt(&R);
        ec_xDBLADD(&mut R, &mut Sx, &P, &Q, &PQ, &E.A24);
        c.h_pt(&R);
        c.h_pt(&Sx);
        let k = c.rnd_scal();
        let l = c.rnd_scal();
        E2 = E3;
        ec_mul(&mut R, &k, 40, &P, &mut E2);
        c.h_pt(&R);
        c.h_curve(&E2);
        E2 = E3;
        ec_mul(&mut R, &k, TORSION_EVEN_POWER as i32, &P, &mut E2);
        c.h_pt(&R);
        c.h_curve(&E2);
        c.h_u32(ec_ladder3pt(&mut R, &k, &P, &Q, &PQ, &E) as u32);
        c.h_pt(&R);
        c.h_u32(ec_is_zero(&P));
        c.h_u32(ec_is_equal(&P, &Q));
        let lam = c.rnd_fp2();
        let mut T = EcPoint::default();
        fp2_mul(&mut T.x, &P.x, &lam);
        fp2_mul(&mut T.z, &P.z, &lam);
        c.h_u32(ec_is_equal(&P, &T));
        ec_point_init(&mut T);
        c.h_u32(ec_is_zero(&T));
        c.h_u32(ec_is_equal(&T, &T));
        c.h_u32(ec_is_equal(&P, &T));
        c.h_u32(ec_is_two_torsion(&P, &E));
        c.h_u32(ec_is_four_torsion(&P, &E));
        fp2_set_zero(&mut T.x);
        fp2_set_one(&mut T.z);
        c.h_u32(ec_is_two_torsion(&T, &E));
        c.h_u32(ec_is_four_torsion(&T, &E));
        T = P;
        ec_normalize_point(&mut T);
        c.h_pt(&T);
        E2 = E3;
        ec_normalize_curve(&mut E2);
        c.h_curve(&E2);
        E2 = E3;
        ec_normalize_curve_and_A24(&mut E2);
        c.h_curve(&E2);
        let mut uvw = EcBaryCoordinates::default();
        ec_points_to_bary_coordinates(&mut uvw, &P, &Q, &PQ);
        c.h_fp2(&uvw.u);
        c.h_fp2(&uvw.v);
        c.h_fp2(&uvw.w);
        let B = EcBasis { P, Q, PmQ: PQ };
        for cc in 0..6u64 {
            let mut kk = k;
            let mut ll = l;
            if cc < 4 {
                kk[0] = (kk[0] & !1u64) | (cc & 1);
                ll[0] = (ll[0] & !1u64) | (cc >> 1);
            }
            if cc == 4 {
                kk = [0u64; NO];
            }
            if cc == 5 {
                ll = [0u64; NO];
            }
            let kb = if cc % 2 == 1 { 70 } else { 129 };
            R = pt_init();
            c.h_u32(ec_biscalar_mul(&mut R, &kk, &ll, kb, &B, &E3) as u32);
            c.h_pt(&R);
            E2 = E3;
            R = pt_init();
            c.h_u32(ec_biscalar_mul_verif(&mut R, &kk, &ll, kb, &B, &mut E2) as u32);
            c.h_pt(&R);
            c.h_curve(&E2);
        }
        ec_curve_init(&mut E2);
        R = pt_init();
        c.h_u32(ec_biscalar_mul(&mut R, &k, &l, 100, &B, &E2) as u32);
        c.h_pt(&R);
        R = pt_init();
        c.h_u32(ec_biscalar_mul_verif(&mut R, &k, &l, 100, &B, &mut E2) as u32);
        c.h_pt(&R);
        c.emit("ec_formulas");
    }
    let mut A = Fp2::default();
    fp2_set_small(&mut A, 2);
    c.h_u32(ec_curve_verify_A(&A) as u32);
    let t = A;
    fp2_neg(&mut A, &t);
    c.h_u32(ec_curve_verify_A(&A) as u32);
    fp2_set_zero(&mut A);
    c.h_u32(ec_curve_verify_A(&A) as u32);
    let mut E = EcCurve::default();
    c.h_u32(ec_curve_init_from_A(&mut E, &A) as u32);
    c.h_curve(&E);
    c.emit("ec_verify_A");
}

fn test_curve(c: &mut Ctx, E0: &EcCurve, idx: usize) -> EcCurve {
    let f = TORSION_EVEN_POWER as i32;
    let fr = (RESPONSE_BITS + HD_EXTRA_TORSION) as i32;
    let fc = (CHALLENGE_BITS + EC_EXTRA_TORSION) as i32;
    let mut next = EcCurve::default();
    let (mut B, mut B2, mut Bc, mut T2) = (
        EcBasis::default(),
        EcBasis::default(),
        EcBasis::default(),
        EcBasis::default(),
    );
    let mut RS = EcBasis::default();
    let mut RSe = EcBasis::default();
    let mut R = EcPoint::default();

    // bases and hints
    let mut E = *E0;
    let mut hint = ec_curve_to_basis_2f_to_hint(&mut B, &mut E, f, 0);
    c.h_u32(hint as u32);
    c.h_basis(&B);
    c.h_curve(&E);
    // independent sanity check (not part of the C comparison): the basis points have order exactly 2^f
    assert_eq!(test_basis_order_twof(&B, &E, f), u32::MAX);
    let mut E2 = *E0;
    c.h_u32(ec_curve_to_basis_2f_from_hint(&mut B2, &mut E2, f, hint) as u32);
    c.h_basis(&B2);
    c.h_curve(&E2);
    E2 = *E0;
    c.h_u32(ec_curve_to_basis_2f_from_hint(&mut B2, &mut E2, f, hint & 1) as u32);
    c.h_basis(&B2);
    E2 = *E0;
    c.h_u32(ec_curve_to_basis_2f_from_hint(&mut B2, &mut E2, fr, hint ^ 1) as u32);
    c.h_basis(&B2);
    c.emit("basis_full");
    E2 = *E0;
    hint = ec_curve_to_basis_2f_to_hint(&mut Bc, &mut E2, fc, 0);
    c.h_u32(hint as u32);
    c.h_basis(&Bc);
    assert_eq!(test_basis_order_twof(&Bc, &E2, fc), u32::MAX);
    E2 = *E0;
    c.h_u32(ec_curve_to_basis_2f_from_hint(&mut B2, &mut E2, fc, hint) as u32);
    c.h_basis(&B2);
    c.emit("basis_chall");
    E2 = *E0;
    hint = ec_curve_to_basis_2f_to_hint(&mut B2, &mut E2, f, fr);
    c.h_u32(hint as u32);
    c.h_basis(&B2);
    E2 = *E0;
    c.h_u32(ec_curve_to_basis_2f_from_hint(&mut T2, &mut E2, fr, hint) as u32);
    c.h_basis(&T2);
    c.emit("basis_resp");

    // scalar multiplications on the full basis
    let mut a = c.rnd_scal();
    let mut b = c.rnd_scal();
    let mut cc = c.rnd_scal();
    let mut d = c.rnd_scal();
    mask_scal(&mut a, f as usize);
    mask_scal(&mut b, f as usize);
    mask_scal(&mut cc, f as usize);
    mask_scal(&mut d, f as usize);
    c.h_u32(ec_biscalar_mul(&mut RS.P, &a, &b, f, &B, &E) as u32);
    c.h_pt(&RS.P);
    c.h_u32(ec_biscalar_mul(&mut RS.Q, &cc, &d, f, &B, &E) as u32);
    c.h_pt(&RS.Q);
    let mut r1 = sub_scal(&a, &cc, f as usize);
    let mut r2 = sub_scal(&b, &d, f as usize);
    c.h_u32(ec_biscalar_mul(&mut RS.PmQ, &r1, &r2, f, &B, &E) as u32);
    c.h_pt(&RS.PmQ);
    E2 = E;
    c.h_u32(ec_biscalar_mul_verif(&mut R, &a, &b, f, &B, &mut E2) as u32);
    c.h_pt(&R);
    c.h_u32(ec_is_equal(&R, &RS.P));
    E2 = E;
    ec_dbl_iter_basis(&mut T2, f - 1, &B, &mut E2);
    c.h_basis(&T2);
    for k in 0..4u64 {
        let mut u = [0u64; NO];
        let mut v = [0u64; NO];
        u[0] = k & 1;
        v[0] = k >> 1;
        R = pt_init();
        c.h_u32(ec_biscalar_mul(&mut R, &u, &v, 1, &T2, &E) as u32);
        c.h_pt(&R);
    }
    E2 = E;
    ec_mul(&mut R, &a, f, &B.P, &mut E2);
    c.h_pt(&R);
    c.emit("biscalar");

    // pairings and discrete logarithms
    let mut w = Fp2::default();
    E2 = E;
    pairing_reduced_tate(&mut w, f as u32, &B.P, &B.Q, &B.PmQ, &mut E2);
    c.h_fp2(&w);
    E2 = E;
    ec_dbl_iter_basis(&mut T2, f - fr, &B, &mut E2);
    pairing_reduced_tate(&mut w, fr as u32, &T2.P, &T2.Q, &T2.PmQ, &mut E2);
    c.h_fp2(&w);
    c.emit("tate");
    let mut s1 = [0u64; NO];
    let mut s2 = [0u64; NO];
    E2 = E;
    pairing_dlog_2_tate(&mut r1, &mut r2, &mut s1, &mut s2, &B, &RS, &mut E2, f);
    c.h_scal(&r1);
    c.h_scal(&r2);
    c.h_scal(&s1);
    c.h_scal(&s2);
    c.h_curve(&E2);
    // independent sanity check: the logarithms recover the scalars up to a common sign
    {
        let zero = [0u64; NO];
        let same = r1 == a && r2 == b;
        let neg = r1 == sub_scal(&zero, &a, f as usize) && r2 == sub_scal(&zero, &b, f as usize);
        assert!(same || neg, "dlog does not recover the scalars of R");
        let same = s1 == cc && s2 == d;
        let neg = s1 == sub_scal(&zero, &cc, f as usize) && s2 == sub_scal(&zero, &d, f as usize);
        assert!(same || neg, "dlog does not recover the scalars of S");
    }
    c.emit("dlog_full");
    E2 = E;
    ec_dbl_iter_basis(&mut RSe, f - fr, &RS, &mut E2);
    E2 = E;
    pairing_dlog_2_tate(&mut r1, &mut r2, &mut s1, &mut s2, &B, &RSe, &mut E2, fr);
    c.h_scal(&r1);
    c.h_scal(&r2);
    c.h_scal(&s1);
    c.h_scal(&s2);
    c.emit("dlog_resp");
    E2 = E;
    ec_dbl_iter_basis(&mut RSe, f - 7, &RS, &mut E2);
    E2 = E;
    pairing_dlog_2_tate(&mut r1, &mut r2, &mut s1, &mut s2, &B, &RSe, &mut E2, 7);
    c.h_scal(&r1);
    c.h_scal(&r2);
    c.h_scal(&s1);
    c.h_scal(&s2);
    c.emit("dlog_small");

    // isogenies: kernel P + [m]Q of order 2^len
    let lens = [fc, 2 * (5 + idx as i32), 2];
    for (k, &len) in lens.iter().enumerate() {
        let mut phi = EcIsogEven::default();
        let mut img = EcCurve::default();
        let mut K = EcPoint::default();
        let m = c.rnd_scal();
        c.h_u32(ec_ladder3pt(&mut K, &m, &B.P, &B.Q, &B.PmQ, &E) as u32);
        c.h_pt(&K);
        phi.curve = E;
        phi.length = len as u32;
        ec_dbl_iter(&mut phi.kernel, f - len, &K, &mut phi.curve);
        let ret = iso_isogeny_2chain(&mut img, &phi);
        c.h_u32(ret);
        if ret == 0 {
            c.h_curve(&img);
        }
        if k == 0 {
            next = img;
        }
        if k == 1 {
            phi.curve = E;
            ec_dbl_iter(&mut phi.kernel, f - len - 1, &K, &mut phi.curve);
            let ret = iso_isogeny_2chain(&mut img, &phi);
            assert_eq!(ret, u32::MAX);
            c.h_u32(ret);
        }
        c.emit("isogeny");
    }
    next
}

fn test_chain(c: &mut Ctx, pkb: &[u8], sm: &[u8], idx: usize) {
    let mut pk = PublicKey::default();
    let mut sig = Signature::default();
    public_key_from_bytes(&mut pk, pkb);
    signature_from_bytes(&mut sig, sm);
    c.h_curve(&pk.curve);
    c.h_u32(pk.hint_pk as u32);
    c.h_fp2(&sig.E_aux_A);
    for x in sig.mat_Bchall_can_to_B_chall.iter().flatten() {
        c.h_scal(x);
    }
    c.h_scal(&sig.chall_coeff);
    c.h_u32(sig.hint_aux as u32);
    c.h_u32(sig.hint_chall as u32);
    let mut buf = vec![0u8; SIGNATURE_BYTES.max(PUBLICKEY_BYTES)];
    public_key_to_bytes(&mut buf, &pk);
    c.h_bytes(&buf[..PUBLICKEY_BYTES]);
    signature_to_bytes(&mut buf, &sig);
    c.h_bytes(&buf[..SIGNATURE_BYTES]);
    c.emit("decode");

    let fr = (RESPONSE_BITS + HD_EXTRA_TORSION) as i32;
    let fc = (CHALLENGE_BITS + EC_EXTRA_TORSION) as i32;
    let mut E_aux = EcCurve::default();
    let mut bas_EA = EcBasis::default();
    let mut B_chall = EcBasis::default();
    let mut B_aux = EcBasis::default();
    let mut phi = EcIsogEven::default();
    c.h_u32(ec_curve_init_from_A(&mut E_aux, &sig.E_aux_A) as u32);
    phi.curve = pk.curve;
    phi.length = fc as u32;
    c.h_u32(ec_curve_to_basis_2f_from_hint(&mut bas_EA, &mut phi.curve, fc, pk.hint_pk) as u32);
    c.h_u32(ec_ladder3pt(
        &mut phi.kernel,
        &sig.chall_coeff,
        &bas_EA.P,
        &bas_EA.Q,
        &bas_EA.PmQ,
        &phi.curve,
    ) as u32);
    let mut E_chall = phi.curve;
    c.h_u32(iso_isogeny_2chain(&mut E_chall, &phi));
    c.h_curve(&E_chall);
    c.h_u32(ec_curve_to_basis_2f_from_hint(&mut B_chall, &mut E_chall, fr, sig.hint_chall) as u32);
    c.h_u32(ec_curve_to_basis_2f_from_hint(&mut B_aux, &mut E_aux, fr, sig.hint_aux) as u32);
    let tmp = B_chall;
    let m = &sig.mat_Bchall_can_to_B_chall;
    c.h_u32(
        ec_biscalar_mul_verif(&mut B_chall.P, &m[0][0], &m[1][0], fr, &tmp, &mut E_chall) as u32,
    );
    c.h_u32(
        ec_biscalar_mul_verif(&mut B_chall.Q, &m[0][1], &m[1][1], fr, &tmp, &mut E_chall) as u32,
    );
    c.h_basis(&B_chall);
    c.h_basis(&B_aux);
    c.emit("chain_setup");

    let mut ker = ThetaKernelCouplePoints::default();
    theta_copy_bases_to_kernel(&mut ker, &B_chall, &B_aux);
    for mode in 0..4 {
        for np in [0u8, 4] {
            let mut E12 = ThetaCoupleCurve {
                E1: E_chall,
                E2: E_aux,
            };
            let mut E34 = ThetaCoupleCurve::default();
            ec_curve_init(&mut E34.E1);
            ec_curve_init(&mut E34.E2);
            let mut pts = [ThetaCouplePoint::default(); 4];
            pts[0].P1 = tmp.P;
            pts[0].P2 = pt_init();
            pts[1].P1 = pt_init();
            pts[1].P2 = B_aux.PmQ;
            pts[2].P1 = tmp.PmQ;
            pts[2].P2 = pt_init();
            pts[3].P1 = pt_init();
            pts[3].P2 = B_aux.P;
            let n = RESPONSE_BITS as u16;
            let ret = match mode {
                0 => theta_chain_compute_and_eval(n, &mut E12, &ker, &mut E34, &mut pts, np),
                1 => theta_chain_compute_and_eval_E1(n, &mut E12, &ker, &mut E34, &mut pts, np),
                2 => theta_chain_compute_and_eval_E2(n, &mut E12, &ker, &mut E34, &mut pts, np),
                _ => theta_chain_compute_and_eval_verify(n, &mut E12, &ker, &mut E34, &mut pts, np),
            };
            assert_eq!(ret, 1);
            c.h_u32(ret as u32);
            c.h_curve(&E12.E1);
            c.h_curve(&E12.E2);
            if ret != 0 {
                if mode != 2 {
                    c.h_curve(&E34.E1);
                }
                if mode == 0 || mode == 2 {
                    c.h_curve(&E34.E2);
                }
                for p in pts.iter().take(np as usize) {
                    if mode != 2 {
                        c.h_pt(&p.P1);
                    }
                    if mode == 0 || mode == 2 {
                        c.h_pt(&p.P2);
                    }
                }
            }
            c.emit("chain");
        }
    }
    if idx == 0 {
        let mut E12 = ThetaCoupleCurve {
            E1: E_chall,
            E2: E_aux,
        };
        let mut E34 = ThetaCoupleCurve::default();
        let mut ker2 = ThetaKernelCouplePoints::default();
        theta_DBL_couple_point_iter(&mut ker2.T1, 10, &ker.T1, &E12);
        theta_DBL_couple_point_iter(&mut ker2.T2, 10, &ker.T2, &E12);
        c.h_pt(&ker2.T1.P1);
        c.h_pt(&ker2.T2.P2);
        let ret = theta_chain_compute_and_eval(
            (RESPONSE_BITS - 10) as u16,
            &mut E12,
            &ker2,
            &mut E34,
            &mut [],
            0,
        );
        assert_eq!(ret, 0);
        c.h_u32(ret as u32);
        c.emit("chain_short");
    }
}

fn kat_vectors() -> Vec<(Vec<u8>, Vec<u8>)> {
    let name = match VARIANT {
        "p324_3" => "PQCsignKAT_270_SQIsign_p324_3.rsp",
        "p500_27" => "PQCsignKAT_417_SQIsign_p500_27.rsp",
        _ => "PQCsignKAT_549_SQIsign_p664_17.rsp",
    };
    let text = std::fs::read_to_string(format!(
        "{}/../../tests/kat/sqisign/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    ))
    .unwrap();
    let mut pks = Vec::new();
    let mut sms = Vec::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("pk = ") {
            pks.push(nc_common::hex::decode(v.trim()));
        }
        if let Some(v) = line.strip_prefix("sm = ") {
            sms.push(nc_common::hex::decode(v.trim()));
        }
    }
    // the C reference data in tests/data/ec_<variant>.txt was recorded with the first three vectors
    // (the KAT files now hold all 100 upstream vectors)
    pks.into_iter().zip(sms).take(3).collect()
}

fn reference_lines() -> Vec<String> {
    let path = format!(
        "{}/tests/data/ec_{}.txt",
        env!("CARGO_MANIFEST_DIR"),
        VARIANT
    );
    std::fs::read_to_string(path)
        .expect("reference data")
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn compare(lines: &[String], reference: &[String], what: &str) {
    assert_eq!(
        lines.len(),
        reference.len(),
        "{}: number of test cases differs",
        what
    );
    for (i, (a, b)) in lines.iter().zip(reference).enumerate() {
        assert_eq!(
            a, b,
            "{} {}: mismatch against the C reference at case {}",
            VARIANT, what, i
        );
    }
}

/// All hash lines of the C harness (everything except the "flip"/"verify0" lines).
#[test]
fn differential_against_c_reference() {
    let kats = kat_vectors();
    assert_eq!(kats.len(), 3);
    let mut c = Ctx::new();
    test_fp(&mut c);
    test_fp2(&mut c);
    test_ec_formulas(&mut c);

    let mut pkt = PublicKey::default();
    public_key_from_bytes(&mut pkt, &kats[0].0);
    let mut E = pkt.curve;
    for i in 0..3 {
        E = test_curve(&mut c, &E, i);
    }
    {
        let mut E0 = EcCurve::default();
        let A = Fp2::default();
        ec_curve_init_from_A(&mut E0, &A);
        let mut B = EcBasis::default();
        let mut E2 = E0;
        c.h_u32(ec_curve_to_basis_2f_to_hint(&mut B, &mut E2, TORSION_EVEN_POWER as i32, 0) as u32);
        c.h_basis(&B);
        c.h_curve(&E2);
        E2 = E0;
        c.h_u32(
            ec_curve_to_basis_2f_from_hint(&mut B, &mut E2, (RESPONSE_BITS + 2) as i32, 0) as u32,
        );
        c.h_basis(&B);
        E2 = E0;
        ec_curve_to_basis_2f_to_hint(&mut B, &mut E2, TORSION_EVEN_POWER as i32, 0);
        let mut a = c.rnd_scal();
        let mut b = c.rnd_scal();
        mask_scal(&mut a, TORSION_EVEN_POWER);
        mask_scal(&mut b, TORSION_EVEN_POWER);
        let mut R = EcPoint::default();
        c.h_u32(ec_biscalar_mul(&mut R, &a, &b, TORSION_EVEN_POWER as i32, &B, &E2) as u32);
        c.h_pt(&R);
        c.emit("E0");
        // the precomputed tables agree with what the code derives
        let e0 = CURVE_E0();
        assert_eq!(fp2_is_zero(&e0.A), u32::MAX);
        assert_eq!(fp2_is_one(&e0.C), u32::MAX);
        let be = BASIS_EVEN();
        assert_eq!(fp2_is_equal(&be.P.x, &basis_e0_px()), u32::MAX);
        assert_eq!(fp2_is_equal(&be.Q.x, &basis_e0_qx()), u32::MAX);
        assert_eq!(
            test_basis_order_twof(&be, &e0, TORSION_EVEN_POWER as i32),
            u32::MAX
        );
    }
    for (i, (pk, sm)) in kats.iter().enumerate() {
        test_chain(&mut c, pk, sm, i);
    }

    let reference: Vec<String> = reference_lines()
        .into_iter()
        .filter(|l| !l.starts_with("flip ") && !l.starts_with("verify0 "))
        .collect();
    compare(&c.lines, &reference, "gf/ec/hd");
}

/// The verifier accepts exactly the same single-bit modifications of a signature as the C verifier.
/// (The C verifier accepts a handful of flips of top bits of the response matrix, which do not change
/// the kernel of the two-dimensional isogeny; this is a property of the scheme's encoding.)
#[test]
fn signature_bit_flips_match_c_verifier() {
    let kats = kat_vectors();
    let (pk, sm) = &kats[0];
    let (sig, msg) = sm.split_at(SIGNATURE_BYTES);
    let mut lines = Vec::new();
    for i in 0..SIGNATURE_BYTES {
        let allbits = (i >= SIGNATURE_BYTES - 2)
            || ((2 * FB..2 * FB + 4 * RESPONSE_BYTES).contains(&i)
                && ((i - 2 * FB) % RESPONSE_BYTES == RESPONSE_BYTES - 1))
            || i == FB - 1
            || i == 2 * FB - 1;
        for bit in 0..8 {
            if !allbits && bit != (i % 8) {
                continue;
            }
            let mut s = sig.to_vec();
            s[i] ^= 1 << bit;
            lines.push(format!(
                "flip {} {} {}",
                i,
                bit,
                sqisign_verify(&s, msg, pk) as u32
            ));
        }
    }
    lines.push(format!("verify0 {}", sqisign_verify(sig, msg, pk) as u32));
    let reference: Vec<String> = reference_lines()
        .into_iter()
        .filter(|l| l.starts_with("flip ") || l.starts_with("verify0 "))
        .collect();
    compare(&lines, &reference, "bit flips");
}
