//! Higher-level integer helpers (C: `integers.c`).

use super::super::params::QUAT_primality_num_iter;
use super::*;

/// C `ibz_sum_two_squares`.
pub fn ibz_sum_two_squares(sum: &mut Ibz, a: &Ibz, b: &Ibz) {
    let mut prod = QB_IBZ_INIT;
    ibz_mul(&mut prod, b, b);
    ibz_mul(sum, a, a);
    qb_add_to(sum, &prod);
}

/// C `ibz_rounded_div`.
pub fn ibz_rounded_div(q: &mut Ibz, a: &Ibz, b: &Ibz) {
    let mut r = QB_IBZ_INIT;
    let mut sign_q = QB_IBZ_INIT;
    let mut abs_b = QB_IBZ_INIT;

    // ibz_div is assumed to round a/b towards 0 for positive b
    ibz_abs(&mut abs_b, b);
    // q is of same sign as a*b (and 0 if a is 0)
    let sa = 2 * ((ibz_cmp(a, &IBZ_CONST_ZERO) >= 0) as i64) - 1;
    let sb = 2 * ((ibz_cmp(b, &IBZ_CONST_ZERO) >= 0) as i64) - 1;
    ibz_set(&mut sign_q, sa * sb, 2);
    ibz_div(q, &mut r, a, b);
    let t = r;
    ibz_abs(&mut r, &t);
    let t = r;
    ibz_add(&mut r, &t, &t);
    let s = (1 - 2 * ((ibz_cmp(&sign_q, &IBZ_CONST_ZERO) < 0) as i64))
        * ((ibz_cmp(&r, &abs_b) > 0) as i64);
    ibz_set(&mut sign_q, s, 2);
    qb_add_to(q, &sign_q);
}

/// C `ibz_generate_random_prime` (random prime generation for tests; the C progress `printf`
/// is not ported).
pub fn ibz_generate_random_prime(p: &mut Ibz, is3mod4: i32, bitsize: i32) -> i32 {
    debug_assert!(bitsize != 0);
    let mut found: i32 = 0;
    let mut two_pow = QB_IBZ_INIT;
    let mut two_powp = QB_IBZ_INIT;
    let is3 = (0 != is3mod4) as i32;
    ibz_mul_2exp(&mut two_pow, &IBZ_CONST_ONE, ((bitsize - 1) - is3) as u32);
    ibz_mul_2exp(&mut two_powp, &IBZ_CONST_ONE, (bitsize - is3) as u32);

    while found == 0 {
        if ibz_rand_interval(p, &two_pow, &two_powp) == 0 {
            break;
        }
        let t = *p;
        ibz_mul_2exp(p, &t, 1);
        if is3mod4 != 0 {
            let t = *p;
            ibz_mul_2exp(p, &t, 1);
            let t = *p;
            ibz_add(p, &IBZ_CONST_TWO, &t);
        }
        let t = *p;
        ibz_add(p, &IBZ_CONST_ONE, &t);

        found = ibz_probab_prime(p, QUAT_primality_num_iter as i32);
    }

    if found == 0 {
        ibz_set(p, 0, 0);
    }

    found
}

/// C `ibz_cornacchia_prime`: solves x^2 + y^2 == p for positive integers x, y; assumes that p
/// is prime and -1 mod p is a square.
pub fn ibz_cornacchia_prime(x: &mut Ibz, y: &mut Ibz, p: &Ibz) -> i32 {
    let mut x2 = QB_IBZ_INIT;
    let mut y2 = QB_IBZ_INIT;
    let mut root = QB_IBZ_INIT;

    // manage case p = 2 separately
    if ibz_cmp(p, &IBZ_CONST_TWO) == 0 {
        ibz_set(x, 1, 2);
        ibz_set(y, 1, 2);
        return 1;
    }

    // manage case p = 1 separately
    if ibz_cmp(p, &IBZ_CONST_ONE) == 0 {
        ibz_set(x, 0, 0);
        ibz_set(y, 1, 2);
        return 1;
    }

    // For an odd prime, a sum of two squares requires p = 1 mod 4.
    if (ibz_get(p) & 3) != 1 {
        return 0;
    }

    if ibz_sqrt_m1_mod_verified(&mut root, p) == 0 {
        return 0;
    }

    quat_lll_dim2_sumofsquares(x, y, p, &root);
    ibz_mul(&mut x2, x, x);
    ibz_mul(&mut y2, y, y);
    qb_add_to(&mut x2, &y2);
    if ibz_cmp(x, y) > 0 {
        ibz_swap(x, y);
    }

    (ibz_cmp(&x2, p) == 0) as i32
}
