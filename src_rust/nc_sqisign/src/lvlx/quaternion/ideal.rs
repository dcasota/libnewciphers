//! Left O0-ideals in inert HNF (C: `quaternion/ref/lvlx/ideal.c`).
//!
//! Mapping of the C pointers:
//! * nullable outputs / inputs (`gen`, `equiv`, `split_a`, `coprime_to`) are `Option<&mut T>` / `Option<&T>`;
//! * `prng_domain_ctx_t *` is `&mut PrngDomain`. Where C passes `&PRNG_default_domain` from inside this
//!   layer, the `*_default_domain` variants are used: they draw through the default-domain functions of
//!   `mp` (`ibz_rand_interval*` without domain) instead of holding a borrow of the thread-local default
//!   domain (the primality tests inside draw from the same domain, and the borrow must not be nested);
//! * `(ibz_vec_2_t *)&elem.coord.v[k]` views are copied out (and copied back where C writes through them).
#![allow(non_snake_case)]

use super::super::mp::*;
use super::super::params::{QUAT_equiv_bound_coeff, QUAT_primality_num_iter};
use super::consts::{quat_prime_cofactor, quatalg_pinfty, QT_IBZ_INIT};
use super::*;
use crate::prng::PrngDomain;

/// Copy of two consecutive coordinates as a Gaussian integer (C: `(ibz_vec_2_t *)&coord.v[off]`).
pub(super) fn qt_vec2_of(c: &IbzVec4, off: usize) -> IbzVec2 {
    IbzVec2 {
        v: [c.v[off], c.v[off + 1]],
    }
}

/// `ibz_rand_interval_with_domain` on `Some(domain)`, `ibz_rand_interval` (default domain) on `None`.
fn qt_rand_interval(rand: &mut Ibz, a: &Ibz, b: &Ibz, dom: &mut Option<&mut PrngDomain>) -> i32 {
    match dom {
        Some(d) => ibz_rand_interval_with_domain(rand, a, b, d),
        None => ibz_rand_interval(rand, a, b),
    }
}

/// `ibz_rand_interval_minm_m_with_domain` on `Some(domain)`, default domain on `None`.
fn qt_rand_interval_minm_m(rand: &mut Ibz, m: i32, dom: &mut Option<&mut PrngDomain>) -> i32 {
    match dom {
        Some(d) => ibz_rand_interval_minm_m_with_domain(rand, m, d),
        None => ibz_rand_interval_minm_m(rand, m),
    }
}

/// C: `quat_to_lattice`.
pub fn quat_to_lattice(lattice: &mut QuatLattice, ideal: &QuatIdeal) {
    quat_lattice_O0_set(lattice);
    let nb = ibz_get_bound(&ideal.norm) + 1;
    ibz_mul_2exp(&mut lattice.basis.m[0][0], &ideal.norm, 1);
    ibz_set_bound(&mut lattice.basis.m[0][0], nb);
    let t = lattice.basis.m[0][0];
    ibz_copy(&mut lattice.basis.m[1][1], &t);
    ibz_set(&mut lattice.basis.m[2][2], 1, 2);
    ibz_set(&mut lattice.basis.m[2][2], 1, 2);
    ibz_mul_2exp(&mut lattice.basis.m[0][2], &ideal.x, 1);
    ibz_mul_2exp(&mut lattice.basis.m[1][2], &ideal.y, 1);
    ibz_set_bound(&mut lattice.basis.m[0][2], nb);
    ibz_set_bound(&mut lattice.basis.m[1][2], nb);
    let t = lattice.basis.m[1][2];
    ibz_add(&mut lattice.basis.m[1][2], &t, &IBZ_CONST_ONE);
    let t = lattice.basis.m[0][2];
    ibz_copy(&mut lattice.basis.m[1][3], &t);
    let (a, b) = (lattice.basis.m[0][0], lattice.basis.m[1][2]);
    ibz_sub(&mut lattice.basis.m[0][3], &a, &b);
    ibz_set_bound(&mut lattice.basis.m[0][3], nb);
}

/// C: `quat_xyn_to_inert_ideal`.
pub fn quat_xyn_to_inert_ideal(ideal: &mut QuatIdeal, x: &Ibz, y: &Ibz, n: &Ibz) {
    ibz_copy(&mut ideal.norm, n);
    ibz_copy(&mut ideal.x, x);
    ibz_copy(&mut ideal.y, y);
    let b = ibz_get_bound(&ideal.norm);
    ibz_set_bound(&mut ideal.x, b);
    ibz_set_bound(&mut ideal.y, b);
}

/// C: `quat_ideal_odd_inert_gen`.
pub fn quat_ideal_odd_inert_gen(gen: &mut QuatAlgElem, ideal: &QuatIdeal) {
    quat_alg_elem_set(gen, 2, 0, 0, 1, 0);
    ibz_add(&mut gen.coord.v[0], &ideal.x, &ideal.x);
    ibz_add(&mut gen.coord.v[1], &ideal.y, &ideal.y);
    let t = gen.coord.v[1];
    ibz_add(&mut gen.coord.v[1], &t, &IBZ_CONST_ONE);
}

/// C: `quat_ideal_copy`.
pub fn quat_ideal_copy(copy: &mut QuatIdeal, copied: &QuatIdeal) {
    ibz_copy(&mut copy.norm, &copied.norm);
    ibz_copy(&mut copy.x, &copied.x);
    ibz_copy(&mut copy.y, &copied.y);
}

/// C: `quat_ideal_create_O0_inert_odd`.
pub fn quat_ideal_create_O0_inert_odd(ideal: &mut QuatIdeal, gen: &QuatAlgElem, norm: &Ibz) -> i32 {
    let alg = quatalg_pinfty();
    let mut tmp = QT_IBZ_INIT;
    let mut s = QT_IBZ_INIT;
    let mut t = QT_IBZ_INIT;
    let mut x = QT_IBZ_INIT;
    let mut y = QT_IBZ_INIT;
    let mut r = QT_IBZ_INIT;
    let mut q = QT_IBZ_INIT;
    let mut mul_helper = QuatAlgElem::default();
    let mut tmp_g = IbzVec2::default();
    let mut tmp_gen = QuatAlgElem::default();
    quat_alg_elem_copy(&mut tmp_gen, gen);
    quat_alg_normalize(&mut tmp_gen);
    let c = tmp_gen;
    quat_mod_O0(&mut tmp_gen, &c, norm);
    // get coords in Z
    ibz_set(&mut tmp_gen.denom, 1, 2);

    // gen = a,b,c,d, s = c^2+d^2 mod n
    ibz_mul(&mut tmp, &tmp_gen.coord.v[2], &tmp_gen.coord.v[2]);
    ibz_mul(&mut r, &tmp_gen.coord.v[3], &tmp_gen.coord.v[3]);
    let c = tmp;
    ibz_add(&mut tmp, &c, &r);
    ibz_mod(&mut s, &tmp, norm);

    ibz_gcd(&mut tmp, norm, &s);

    // if s=0, get t, reset gen coords
    if ibz_is_one(&tmp) == 0 {
        {
            ibz_copy(&mut q, norm);
            while ibz_is_one(&tmp) == 0 {
                let c = q;
                ibz_div(&mut q, &mut r, &c, &tmp);
                ibz_gcd(&mut tmp, &q, &s);
            }
            quat_alg_elem_set(&mut mul_helper, 1, 0, 0, 1, 0);
            ibz_copy(&mut mul_helper.coord.v[0], &q);
            let c = tmp_gen;
            quat_alg_mul(&mut tmp_gen, &mul_helper, &c, &alg);
            // mod N
            for i in 0..4 {
                let c = tmp_gen.coord.v[i];
                ibz_mod(&mut tmp_gen.coord.v[i], &c, norm);
            }
            quat_alg_normalize(&mut tmp_gen);
        }
        // gen = a,b,c,d, s = c^2+d^2 mod n
        ibz_mul(&mut tmp, &tmp_gen.coord.v[2], &tmp_gen.coord.v[2]);
        ibz_mul(&mut r, &tmp_gen.coord.v[3], &tmp_gen.coord.v[3]);
        ibz_add(&mut s, &tmp, &r);
        ibz_gcd(&mut tmp, &s, norm);
    }
    if ibz_is_one(&tmp) != 0 {
        // t = (2s)^-1 mod n
        ibz_add(&mut tmp, &s, &s);
        ibz_invmod(&mut t, &tmp, norm);
        // x = 2 ((ac + bd)t mod N )
        let c = tmp_gen.coord.v[3];
        ibz_neg(&mut tmp_gen.coord.v[3], &c);
        ibz_vec_2_gaussian_mul(
            &mut tmp_g,
            &qt_vec2_of(&tmp_gen.coord, 0),
            &qt_vec2_of(&tmp_gen.coord, 2),
        );
        let c = tmp_gen.coord.v[3];
        ibz_neg(&mut tmp_gen.coord.v[3], &c);
        let c = tmp_g.v[0];
        ibz_mod(&mut tmp_g.v[0], &c, norm);
        let c = tmp_g.v[1];
        ibz_mod(&mut tmp_g.v[1], &c, norm);
        ibz_mul(&mut tmp, &tmp_g.v[0], &t);
        ibz_mod(&mut x, &tmp, norm);
        //  y = 1 + 2 ((bc - ad - s)t mod N )
        ibz_sub(&mut tmp, &tmp_g.v[1], &s);
        let c = tmp;
        ibz_mod(&mut tmp, &c, norm);
        let c = tmp;
        ibz_mul(&mut tmp, &c, &t);
        ibz_mod(&mut y, &tmp, norm);
        //  Mat_inert
        quat_xyn_to_inert_ideal(ideal, &x, &y, norm);
    }
    1
}

/// C: `quat_ideal_create_O0_odd`. Where C passes the same element as `split_gen` and `gen`, the caller
/// copies `gen` first (C reads `gen` completely before writing `split_gen`).
pub fn quat_ideal_create_O0_odd(
    ideal: &mut QuatIdeal,
    split_gen: &mut QuatAlgElem,
    gen: &QuatAlgElem,
    norm: &Ibz,
) {
    let alg = quatalg_pinfty();
    let mut tmp = QT_IBZ_INIT;
    let mut n = QT_IBZ_INIT;
    let mut n2 = QT_IBZ_INIT;
    let mut uv = IbzVec2::default();
    let mut tmp_gen = QuatAlgElem::default();
    let mut setter = QuatAlgElem::default();
    let mut O0 = QuatLattice::default();
    quat_lattice_O0_set(&mut O0);
    quat_alg_elem_set(&mut tmp_gen, 1, 0, 0, 0, 0);
    quat_alg_elem_set(&mut setter, 1, 0, 0, 0, 0);

    quat_alg_make_primitive(&mut tmp_gen.coord, &mut tmp, gen, &O0);
    let c = tmp_gen;
    quat_mod_O0(&mut tmp_gen, &c, norm);
    let c = tmp;
    ibz_gcd(&mut tmp, &c, norm);

    quat_alg_elem_copy(&mut tmp_gen, gen);
    let c = tmp_gen;
    quat_mod_O0(&mut tmp_gen, &c, norm);
    quat_alg_normalize(&mut tmp_gen);
    ibz_set(&mut tmp_gen.denom, 1, 2);
    // to fix ij -> ji
    let c = tmp_gen.coord.v[3];
    ibz_neg(&mut tmp_gen.coord.v[3], &c);
    ibz_vec_2_gaussian_gcd(
        &mut uv,
        &qt_vec2_of(&tmp_gen.coord, 0),
        &qt_vec2_of(&tmp_gen.coord, 2),
    );
    // to fix ji -> ij
    let c = tmp_gen.coord.v[3];
    ibz_neg(&mut tmp_gen.coord.v[3], &c);

    quat_alg_elem_set(&mut setter, 1, 0, 0, 0, 0);
    ibz_copy(&mut setter.coord.v[0], norm);
    let c = uv;
    ibz_vec_2_gaussian_gcd(&mut uv, &c, &qt_vec2_of(&setter.coord, 0));
    ibz_neg(&mut tmp, &uv.v[1]);
    if ibz_is_zero(&uv.v[0]) != 0 && (ibz_is_one(&tmp) != 0 || ibz_is_one(&uv.v[1]) != 0) {
        ibz_vec_2_set(&mut uv, 1, 0);
    }
    ibz_sum_two_squares(&mut n2, &uv.v[0], &uv.v[1]);
    ibz_div(&mut n, &mut tmp, norm, &n2);
    quat_alg_elem_set(&mut setter, 1, 0, 0, 0, 0);
    ibz_copy(&mut setter.coord.v[0], &uv.v[0]);
    ibz_neg(&mut setter.coord.v[1], &uv.v[1]);
    ibz_copy(&mut setter.denom, &n2);
    let c = tmp_gen;
    quat_alg_mul(&mut tmp_gen, &c, &setter, &alg);
    let c = tmp_gen;
    quat_mod_O0(&mut tmp_gen, &c, norm);
    quat_alg_normalize(&mut tmp_gen);

    // Ideal_inert
    let _inertfound = quat_ideal_create_O0_inert_odd(ideal, &tmp_gen, &n);
    quat_alg_elem_set(split_gen, 1, 1, 0, 0, 0);
    ibz_copy(&mut split_gen.coord.v[0], &uv.v[0]);
    ibz_copy(&mut split_gen.coord.v[1], &uv.v[1]);
}

/// C: `quat_ideal_create_O0_pow_two`.
pub fn quat_ideal_create_O0_pow_two(ideal: &mut QuatIdeal, gen: &QuatAlgElem, norm: &Ibz) -> i32 {
    if ibz_is_one(norm) != 0 {
        ibz_set(&mut ideal.norm, 1, 2);
        ibz_set(&mut ideal.x, 0, 0);
        ibz_set(&mut ideal.y, 1, 2);
    } else {
        let alg = quatalg_pinfty();
        let mut tmp = QT_IBZ_INIT;
        let mut s = QT_IBZ_INIT;
        let mut t = QT_IBZ_INIT;
        let mut x = QT_IBZ_INIT;
        let mut y = QT_IBZ_INIT;
        let mut d2 = QT_IBZ_INIT;
        let mut tmp_gen = QuatAlgElem::default();
        let mut setter = QuatAlgElem::default();
        let mut abcd = IbzVec4::default();
        quat_alg_elem_copy(&mut tmp_gen, gen);
        quat_alg_normalize(&mut tmp_gen);
        let c = tmp_gen;
        quat_mod_O0(&mut tmp_gen, &c, norm);
        // get coords in Z
        quat_change_to_O0_basis(&mut abcd, &tmp_gen);

        if ibz_is_even(&abcd.v[2]) == ibz_is_even(&abcd.v[3]) {
            // need to check the 2nd test is doing what it should again
            if ibz_is_odd(&abcd.v[2]) != 0
                && ibz_is_odd(&abcd.v[3]) != 0
                && (ibz_is_even(&abcd.v[1]) != ibz_is_even(&abcd.v[0]))
            {
                // This multiplication by a constant could avoid the normalize
                quat_alg_elem_set(&mut setter, 2, 0, 1, 1, 0);
                let c = tmp_gen;
                quat_alg_mul(&mut tmp_gen, &setter, &c, &alg);
                quat_alg_normalize(&mut tmp_gen);
                let c = tmp_gen;
                quat_mod_O0(&mut tmp_gen, &c, norm);
                quat_change_to_O0_basis(&mut abcd, &tmp_gen);
            } else {
                return 0;
            }
        }
        if ibz_is_odd(&abcd.v[2]) != 0 {
            quat_alg_elem_set(&mut setter, 1, 0, 1, 0, 0);
            let c = tmp_gen;
            quat_alg_mul(&mut tmp_gen, &setter, &c, &alg);
            let c = tmp_gen;
            quat_mod_O0(&mut tmp_gen, &c, norm);
            quat_change_to_O0_basis(&mut abcd, &tmp_gen);
        }

        // s = d^2+c^2
        ibz_mul(&mut s, &abcd.v[2], &abcd.v[2]);
        ibz_mul(&mut d2, &abcd.v[3], &abcd.v[3]);
        let c = s;
        ibz_add(&mut s, &c, &d2);
        ibz_gcd(&mut tmp, &s, norm);
        // t=s^{-1}[2^e]
        ibz_invmod(&mut t, &s, norm);

        // x =  2 (t(ac + bd + cd) mod 2e )
        ibz_mul(&mut x, &abcd.v[0], &abcd.v[2]);
        ibz_mul(&mut y, &abcd.v[1], &abcd.v[3]);
        let c = x;
        ibz_add(&mut x, &c, &y);
        ibz_mul(&mut y, &abcd.v[2], &abcd.v[3]);
        let c = x;
        ibz_add(&mut x, &c, &y);
        let c = x;
        ibz_mod(&mut x, &c, norm);
        let c = x;
        ibz_mul(&mut x, &t, &c);
        let c = x;
        ibz_mod(&mut x, &c, norm); // This should just be truncation
                                   //  y= 1 + 2 t(bc - da -d^2) mod 2^e
        ibz_mul(&mut y, &abcd.v[1], &abcd.v[2]);
        ibz_mul(&mut tmp, &abcd.v[0], &abcd.v[3]);
        let c = y;
        ibz_sub(&mut y, &c, &tmp);
        let c = y;
        ibz_sub(&mut y, &c, &d2);
        let c = y;
        ibz_mod(&mut y, &c, norm);
        let c = y;
        ibz_mul(&mut y, &c, &t);
        let c = y;
        ibz_mod(&mut y, &c, norm); // This should just be truncation

        // Mat_inert
        quat_xyn_to_inert_ideal(ideal, &x, &y, norm);
    }
    1
}

/// C: `quat_random_ideal_O0_given_prime_norm`.
pub fn quat_random_ideal_O0_given_prime_norm(
    ideal: &mut QuatIdeal,
    norm: &Ibz,
    prng_domain: &mut PrngDomain,
) -> i32 {
    let alg = quatalg_pinfty();
    let mut x = QT_IBZ_INIT;
    let mut y = QT_IBZ_INIT;
    let mut tmp = QT_IBZ_INIT;
    let mut n2 = QT_IBZ_INIT;
    let mut n4 = QT_IBZ_INIT;
    let mut nm1 = QT_IBZ_INIT;
    let mut r4 = QT_IBZ_INIT;
    let mut rp = QT_IBZ_INIT;
    let mut found = false;
    let mut ret: i32 = 1;
    ibz_add(&mut n2, norm, norm);
    ibz_add(&mut n4, &n2, &n2);
    ibz_sub(&mut nm1, norm, &IBZ_CONST_ONE);

    while !found {
        ret = (ret != 0
            && ibz_rand_interval_with_domain(&mut x, &IBZ_CONST_ZERO, &nm1, prng_domain) != 0)
            as i32;
        if ret == 0 {
            return ret;
        }
        let c = x;
        ibz_add(&mut x, &c, &c);
        ibz_mul(&mut tmp, &x, &x);
        let c = tmp;
        ibz_mod(&mut tmp, &c, &n4);
        let c = tmp;
        ibz_add(&mut tmp, &alg.p, &c);
        let c = tmp;
        ibz_neg(&mut tmp, &c);
        let c = tmp;
        ibz_mod(&mut tmp, &c, &n4);
        ibz_mod(&mut rp, &tmp, norm);
        // libnewciphers: '&' instead of a short-circuit '&&' (both operands are side-effect free)
        // public: rejection-sampling flag; each candidate x is fresh randomness and a rejected candidate is
        // discarded, so the number of iterations is independent of the accepted x.
        found = (ibz_legendre(&rp, norm) == 1) & ((ibz_get(&tmp) & 3) < 2);
    }
    let c = rp;
    ibz_sqrt_mod_p(&mut rp, &c, norm);
    ibz_set(&mut r4, (ibz_get(&tmp) & 1) as _, 2);
    ibz_set(&mut y, 4, 4);
    let c = y;
    ibz_crt(&mut y, &r4, &rp, &c, norm);
    ret = (ret != 0
        && ibz_rand_interval_with_domain(&mut r4, &IBZ_CONST_ZERO, &IBZ_CONST_ONE, prng_domain)
            != 0) as i32;
    if ret == 0 {
        return ret;
    }
    let bit = ibz_get(&r4) & 1;
    // libnewciphers: masked conditional negation (upstream branched on the secret random bit)
    let c = y;
    ibz_cneg(&mut y, &c, 0u64.wrapping_sub((bit & 1) as u64));
    let c = y;
    ibz_mod(&mut y, &c, &n2);

    let c = y;
    ibz_sub(&mut y, &c, &IBZ_CONST_ONE);
    let c = y;
    ibz_div_2exp(&mut y, &c, 1);
    let c = x;
    ibz_div_2exp(&mut x, &c, 1);

    quat_xyn_to_inert_ideal(ideal, &x, &y, norm);
    ret
}

/// C: `quat_random_ideal_O0_given_arbitrary_odd_norm`.
pub fn quat_random_ideal_O0_given_arbitrary_odd_norm(
    ideal: &mut QuatIdeal,
    split_gen: &mut QuatAlgElem,
    norm: &Ibz,
    shift_gen: &QuatAlgElem,
    prng_domain: &mut PrngDomain,
) -> i32 {
    let alg = quatalg_pinfty();
    let mut n_temp = QT_IBZ_INIT;
    let mut norm_d = QT_IBZ_INIT;
    let mut disc = QT_IBZ_INIT;
    let mut gen = QuatAlgElem::default();
    let mut gen_rerand = QuatAlgElem::default();
    ibz_set(&mut gen.denom, 1, 2);
    ibz_set(&mut gen_rerand.denom, 1, 2);

    ibz_mul(&mut n_temp, &quat_prime_cofactor(), norm);
    let mut found = quat_represent_integer(&mut gen, &n_temp, prng_domain);
    found = (found != 0 && quat_alg_elem_is_zero(&gen) == 0) as i32;
    if found == 0 {
        return 0;
    }

    // now we just have to rerandomize the class of the ideal generated by gen
    found = 0;
    while found == 0 {
        for i in 0..4 {
            if ibz_rand_interval_with_domain(
                &mut gen_rerand.coord.v[i],
                &IBZ_CONST_ONE,
                norm,
                prng_domain,
            ) == 0
            {
                return 0;
            }
        }
        quat_alg_norm(&mut n_temp, &mut norm_d, &gen_rerand, &alg);
        ibz_gcd(&mut disc, &n_temp, norm);
        found = ibz_is_one(&disc);
        found = (found != 0 && quat_alg_elem_is_zero(&gen_rerand) == 0) as i32;
    }

    let c = gen;
    quat_alg_mul(&mut gen, &c, &gen_rerand, &alg);
    let c = gen;
    quat_mod_O0(&mut gen, &c, norm);
    // applying the multiplication by shift_gen
    quat_alg_elem_copy(&mut gen_rerand, shift_gen);
    let c = gen_rerand;
    quat_mod_O0(&mut gen_rerand, &c, norm);
    let c = gen;
    quat_alg_mul(&mut gen, &c, &gen_rerand, &alg);
    let c = gen;
    quat_mod_O0(&mut gen, &c, norm);

    // in both cases, whether norm is prime or not prime, gen is not divisible by any integer factor of the target norm
    // therefore the call below will yield an ideal of the correct norm
    quat_ideal_create_O0_odd(ideal, split_gen, &gen, norm);
    found
}

/// C: `quat_ideal_intersect_O0`. `split_a == None` is C `NULL` (1 + 0i, i.e. `a` inert).
pub fn quat_ideal_intersect_O0(
    intersection: &mut QuatIdeal,
    a: &QuatIdeal,
    b: &QuatIdeal,
    split_a: Option<&QuatAlgElem>,
) {
    let mut x2 = QT_IBZ_INIT;
    let mut y2 = QT_IBZ_INIT;
    let mut x = QT_IBZ_INIT;
    let mut y = QT_IBZ_INIT;
    let mut t = QT_IBZ_INIT;
    let mut r = QT_IBZ_INIT;
    let mut u2 = QT_IBZ_INIT;
    let mut v2 = QT_IBZ_INIT;
    let mut tmp = IbzVec2::default();
    let mut setter = IbzVec2::default();

    match split_a {
        None => {
            // x2=b[0,2]/2
            ibz_copy(&mut x, &b.x);
            // y2=(b[1,2]-1)/2
            ibz_copy(&mut y, &b.y);
        }
        Some(split_a) => {
            // setter = x2+iy2
            ibz_add(&mut setter.v[0], &b.x, &b.x);
            ibz_add(&mut setter.v[1], &b.y, &b.y);
            let c = setter.v[1];
            ibz_add(&mut setter.v[1], &c, &IBZ_CONST_ONE);

            ibz_copy(&mut tmp.v[0], &split_a.coord.v[0]);
            ibz_neg(&mut tmp.v[1], &split_a.coord.v[1]);
            ibz_add(&mut t, &b.norm, &b.norm);
            let c = tmp;
            ibz_vec_2_gaussian_mul(&mut tmp, &c, &c);
            let c = tmp.v[0];
            ibz_mod(&mut tmp.v[0], &c, &t);
            let c = tmp.v[1];
            ibz_mod(&mut tmp.v[1], &c, &t);
            let c = tmp;
            ibz_vec_2_gaussian_mul(&mut tmp, &setter, &c);
            let c = tmp.v[0];
            ibz_mod(&mut tmp.v[0], &c, &t);
            let c = tmp.v[1];
            ibz_mod(&mut tmp.v[1], &c, &t);

            ibz_mul(&mut u2, &split_a.coord.v[0], &split_a.coord.v[0]);
            ibz_mul(&mut v2, &split_a.coord.v[1], &split_a.coord.v[1]);
            ibz_add(&mut t, &u2, &v2);

            // t = (u^2+v^2)^{-1}mod N2
            let c = t;
            ibz_invmod(&mut t, &c, &b.norm);
            ibz_div_2exp(&mut x, &tmp.v[0], 1);
            // X2 = (X2 / 2) t mod N2
            let c = x;
            ibz_mul(&mut x, &c, &t);
            let c = x;
            ibz_mod(&mut x, &c, &b.norm);
            // Y2 = ((Y2 - u^2 - v^2 ) / 2) t mod N2
            ibz_sub(&mut y, &tmp.v[1], &u2);
            let c = y;
            ibz_sub(&mut y, &c, &v2);
            let c = y;
            ibz_div_2exp(&mut y, &c, 1);
            let c = y;
            ibz_mul(&mut y, &c, &t);
            let c = y;
            ibz_mod(&mut y, &c, &b.norm);
        }
    }

    // x2=a[0,2]/2
    ibz_copy(&mut x2, &a.x);
    // y2=(a[1,2]-1)/2
    ibz_copy(&mut y2, &a.y);

    // x =  CRT([x1 , X2 ], [N1 , N2 ])
    // y =  CRT([y1 , Y2 ], [N1 , N2 ])
    let c = x;
    ibz_crt(&mut x, &x2, &c, &a.norm, &b.norm);
    let c = y;
    ibz_crt(&mut y, &y2, &c, &a.norm, &b.norm);

    ibz_mul(&mut r, &a.norm, &b.norm);
    // inert mat
    quat_xyn_to_inert_ideal(intersection, &x, &y, &r);
}

/// C: `quat_ideal_mul_O0`.
pub fn quat_ideal_mul_O0(prod: &mut QuatLattice, a: &QuatIdeal, b: &QuatIdeal) {
    let mut x1 = QT_IBZ_INIT;
    let mut y1 = QT_IBZ_INIT;
    let mut x2 = QT_IBZ_INIT;
    let mut y2 = QT_IBZ_INIT;
    let mut bn2 = QT_IBZ_INIT;
    let mut an2 = QT_IBZ_INIT;
    let mut u = QT_IBZ_INIT;
    let mut v = QT_IBZ_INIT;
    let mut d = QT_IBZ_INIT;
    let mut tmp = QT_IBZ_INIT;
    ibz_xgcd(&mut d, &mut u, &mut v, &a.norm, &b.norm);
    // X 1 = N 2 (-vx 1 mod (2N 1 ))
    ibz_add(&mut d, &a.x, &a.x);
    let c = d;
    ibz_mul(&mut d, &v, &c);
    let c = d;
    ibz_neg(&mut d, &c);
    ibz_add(&mut an2, &a.norm, &a.norm);
    let c = d;
    ibz_mod(&mut d, &c, &an2);
    ibz_mul(&mut x1, &d, &b.norm);
    // X 2 <- N 1 (ux 2 mod (2N 2 ))
    ibz_add(&mut d, &b.x, &b.x);
    let c = d;
    ibz_mul(&mut d, &u, &c);
    ibz_add(&mut bn2, &b.norm, &b.norm);
    let c = d;
    ibz_mod(&mut d, &c, &bn2);
    ibz_mul(&mut x2, &d, &a.norm);
    // Y 1 <- N 2 (-vy 1 mod (2N 1 ))
    ibz_add(&mut tmp, &a.y, &a.y);
    let c = tmp;
    ibz_add(&mut tmp, &c, &IBZ_CONST_ONE);
    ibz_mul(&mut d, &v, &tmp);
    let c = d;
    ibz_neg(&mut d, &c);
    let c = d;
    ibz_mod(&mut d, &c, &an2);
    ibz_mul(&mut y1, &d, &b.norm);
    // Y 2 <- N 1 (uy 2 mod (2N 2 ))
    ibz_add(&mut tmp, &b.y, &b.y);
    let c = tmp;
    ibz_add(&mut tmp, &c, &IBZ_CONST_ONE);
    ibz_mul(&mut d, &u, &tmp);
    let c = d;
    ibz_mod(&mut d, &c, &bn2);
    ibz_mul(&mut y2, &d, &a.norm);
    // make matrix
    ibz_mul(&mut tmp, &a.norm, &b.norm);
    ibz_set(&mut prod.denom, 2, 3);
    ibz_mat_4x4_identity(&mut prod.basis);
    ibz_add(&mut prod.basis.m[0][0], &tmp, &tmp);
    let c = prod.basis.m[0][0];
    ibz_copy(&mut prod.basis.m[1][1], &c);
    ibz_add(&mut prod.basis.m[0][2], &x2, &x1);
    ibz_sub(&mut prod.basis.m[1][2], &y2, &y1);
    ibz_sub(&mut prod.basis.m[1][3], &x2, &x1);
    ibz_add(&mut prod.basis.m[0][3], &y2, &y1);
    let c = prod.basis.m[0][3];
    ibz_neg(&mut prod.basis.m[0][3], &c);
}

/// C: `quat_ideal_product_gram_matrix`. Assumes `lat` is exactly the one output by `quat_ideal_mul_O0`.
pub fn quat_ideal_product_gram_matrix(gram: &mut IbzMat4x4, lat: &QuatLattice) {
    let alg = quatalg_pinfty();
    let mut tmp = QT_IBZ_INIT;
    let mut r = QT_IBZ_INIT;
    let mut s = QT_IBZ_INIT;
    let mut t = QT_IBZ_INIT;
    let mut ax2 = QT_IBZ_INIT;
    let mut bx2 = QT_IBZ_INIT;
    let mut nanb = QT_IBZ_INIT;
    let mut ay = QT_IBZ_INIT;
    let mut by = QT_IBZ_INIT;
    ibz_mat_4x4_zero(gram);
    // xs
    ibz_sub(&mut ax2, &lat.basis.m[0][2], &lat.basis.m[1][3]);
    ibz_add(&mut bx2, &lat.basis.m[0][2], &lat.basis.m[1][3]);
    let c = ax2;
    ibz_div_2exp(&mut ax2, &c, 1);
    let c = bx2;
    ibz_div_2exp(&mut bx2, &c, 1);
    //  ys
    ibz_add(&mut by, &lat.basis.m[0][3], &lat.basis.m[1][2]);
    let c = by;
    ibz_neg(&mut by, &c);
    ibz_sub(&mut ay, &lat.basis.m[1][2], &lat.basis.m[0][3]);
    let c = ay;
    ibz_div_2exp(&mut ay, &c, 1);
    let c = by;
    ibz_div_2exp(&mut by, &c, 1);
    //  G1,1 <- 2N1 N2
    //  G2,2 <- 2N1 N2
    ibz_div_2exp(&mut nanb, &lat.basis.m[0][0], 1);
    ibz_copy(&mut gram.m[1][1], &lat.basis.m[0][0]);
    let c = gram.m[1][1];
    ibz_copy(&mut gram.m[0][0], &c);
    // G3,3 <- (p + 4(X1 + X2)2 + (Y2 - Y1)^2) / (2N1 N2)
    ibz_add(&mut tmp, &ax2, &bx2);
    ibz_mul(&mut gram.m[2][2], &tmp, &tmp);
    ibz_sub(&mut tmp, &ay, &by);
    let c = tmp;
    ibz_mul(&mut tmp, &c, &c);
    let c = gram.m[2][2];
    ibz_add(&mut gram.m[2][2], &c, &tmp);
    let c = gram.m[2][2];
    ibz_add(&mut gram.m[2][2], &c, &alg.p);
    let c = gram.m[2][2];
    let g00 = gram.m[0][0];
    ibz_div(&mut gram.m[2][2], &mut tmp, &c, &g00);
    // A <- Y1 Y2
    ibz_mul(&mut r, &ay, &by);
    // B <- 4X1 X2
    ibz_mul(&mut s, &ax2, &bx2);
    // C <- (Y1 + 2X1)(Y2 + 2X2)
    ibz_add(&mut tmp, &ax2, &by);
    ibz_add(&mut t, &bx2, &ay);
    let c = t;
    ibz_mul(&mut t, &c, &tmp);
    // G4,4 <- G3,3 + (A - B) / (N1 N2) = G3,3 + (Y1 Y2 - 4X1 X2 )/(N1 N2 )
    ibz_sub(&mut gram.m[3][3], &r, &s);
    let c = gram.m[3][3];
    ibz_div(&mut gram.m[3][3], &mut tmp, &c, &nanb);
    let c = gram.m[3][3];
    ibz_mul_2exp(&mut gram.m[3][3], &c, 1);
    let c = gram.m[3][3];
    let g22 = gram.m[2][2];
    ibz_add(&mut gram.m[3][3], &c, &g22);
    // G3,4 <- (-C + A + B) / (N1 N2)= -2(X2 Y1 + X1 Y2 )/(N1 N2 )
    ibz_add(&mut gram.m[2][3], &r, &s);
    let c = gram.m[2][3];
    ibz_sub(&mut gram.m[2][3], &c, &t);
    let c = gram.m[2][3];
    ibz_div(&mut gram.m[2][3], &mut tmp, &c, &nanb);
    // G1,3 <- 2(X1 + X2)
    ibz_add(&mut gram.m[0][2], &ax2, &bx2);
    // G1,4 <- -(Y1 + Y2)
    ibz_add(&mut gram.m[0][3], &ay, &by);
    let c = gram.m[0][3];
    ibz_neg(&mut gram.m[0][3], &c);
    // G2,3 <- (Y2 - Y1)
    ibz_sub(&mut gram.m[1][2], &ay, &by);
    // G2,4 <- 2(X2 - X1)
    ibz_sub(&mut gram.m[1][3], &bx2, &ax2);
    let norms_bound = ibz_get_bound(&nanb);
    let mut upper = norms_bound;
    if ibz_bitsize(&alg.p) > upper {
        upper = ibz_bitsize(&alg.p);
    }
    for i in 0..4 {
        for j in 0..=i {
            ibz_set_bound(&mut gram.m[j][i], upper + 5);
            if i != j {
                let c = gram.m[j][i];
                ibz_copy(&mut gram.m[i][j], &c);
            }
        }
    }
}

/// C: `quat_ideal_create_O0_inert`.
pub fn quat_ideal_create_O0_inert(ideal: &mut QuatIdeal, gen: &QuatAlgElem, norm: &Ibz) -> i32 {
    let alg = quatalg_pinfty();
    let mut inert_two: i32 = 1;
    let mut n_odd = QT_IBZ_INIT;
    let mut n_even = QT_IBZ_INIT;
    let mut split = QuatAlgElem::default();
    let mut elem = QuatAlgElem::default();
    let mut coeffs = IbzVec4::default();
    let mut even = QuatIdeal::default();
    let mut odd = QuatIdeal::default();
    let val = ibz_two_adic(norm);
    ibz_mul_2exp(&mut n_even, &IBZ_CONST_ONE, val as _);
    ibz_div_2exp(&mut n_odd, norm, val as _);
    quat_alg_elem_copy(&mut elem, gen);
    let c = n_odd;
    quat_ideal_create_O0_odd(&mut odd, &mut split, &elem, &c);
    quat_alg_norm(&mut n_odd, &mut n_even, &split, &alg);
    let inert_odd = ibz_is_one(&n_odd);
    ibz_mul_2exp(&mut n_even, &IBZ_CONST_ONE, val as _);
    if ibz_two_adic(&n_even) > 0 {
        let c = elem;
        quat_mod_O0(&mut elem, &c, &n_even);
        quat_change_to_O0_basis(&mut coeffs, &elem);
        quat_alg_elem_set(&mut split, 2, 1, -1, 0, 0);
        while ibz_is_one(&n_even) == 0
            && (ibz_is_odd(&coeffs.v[2]) == ibz_is_odd(&coeffs.v[3]))
            && ((ibz_is_even(&coeffs.v[1]) == ibz_is_even(&coeffs.v[0]))
                || ibz_is_even(&coeffs.v[3]) != 0)
        {
            inert_two = 0;
            let c = elem;
            quat_alg_mul(&mut elem, &split, &c, &alg);
            let c = elem;
            quat_mod_O0(&mut elem, &c, &n_even);
            quat_change_to_O0_basis(&mut coeffs, &elem);
            let c = n_even;
            ibz_div_2exp(&mut n_even, &c, 1);
        }
    }
    let _check_inert_two = quat_ideal_create_O0_pow_two(&mut even, &elem, &n_even);
    quat_ideal_intersect_O0(ideal, &odd, &even, None);
    (inert_odd != 0 && inert_two != 0) as i32
}

/// C: `quat_ideal_shortest_equivalent`. `gen` / `equiv` may be `None` (C `NULL`); qlapoty needs the
/// `equiv`, other callers the `gen`. Draws (if at all) from the default domain.
pub fn quat_ideal_shortest_equivalent(
    mut gen: Option<&mut QuatAlgElem>,
    mut equiv: Option<&mut QuatAlgElem>,
    red: &mut QuatIdeal,
    ideal: &QuatIdeal,
) {
    let alg = quatalg_pinfty();
    let mut coeffs = IbzVec4::default();
    let mut elem = QuatAlgElem::default();
    let mut tmp = QuatAlgElem::default();
    let mut lat = QuatLattice::default();
    let mut intermediary = QuatIdeal::default();
    let mut gcd = QT_IBZ_INIT;
    let mut n = QT_IBZ_INIT;
    let mut d = QT_IBZ_INIT;
    let mut prod = QT_IBZ_INIT;
    quat_ideal_reduce_basis(&mut lat, ideal);
    ibz_vec_4_set(&mut coeffs, 1, 0, 0, 0);
    ibz_mat_4x4_eval(&mut elem.coord, &lat.basis, &coeffs);
    ibz_copy(&mut elem.denom, &lat.denom);
    let pbits = ibz_bitsize(&alg.p);
    for i in 0..2 {
        ibz_set_bound(
            &mut elem.coord.v[i],
            (pbits / 2 + ibz_get_bound(&ideal.norm)) / 2 + 1,
        );
    }
    for i in 2..4 {
        let mut b = (-pbits / 2 + ibz_get_bound(&ideal.norm)) / 2 + 1;
        if b < 1 {
            // norm below sqrt(p): the shortest vector has no j/k-component at all
            debug_assert!(ibz_is_zero(&elem.coord.v[i]) != 0);
            b = 1;
        }
        ibz_set_bound(&mut elem.coord.v[i], b);
    }
    ibz_set_bound(&mut elem.denom, 3);
    if let Some(equiv) = equiv.as_deref_mut() {
        quat_alg_elem_copy(equiv, &elem);
    }

    quat_alg_norm(&mut n, &mut gcd, &elem, &alg);
    let c = n;
    ibz_div(&mut n, &mut gcd, &c, &ideal.norm);
    ibz_set_bound(&mut n, pbits + 1);
    ibz_gcd(&mut gcd, &n, &ideal.norm);
    ibz_copy(&mut tmp.denom, &lat.denom);

    let c = elem;
    quat_alg_conj(&mut elem, &c);
    if ibz_is_one(&gcd) == 0 {
        ibz_mul(&mut prod, &n, &ideal.norm);
        quat_ideal_small_equivalent_coprime_enumeration_default_domain(
            Some(&mut tmp),
            &mut intermediary,
            &lat,
            &ideal.norm,
            Some(&prod),
        );
        let c = elem;
        quat_alg_mul(&mut elem, &tmp, &c, &alg);
        let c = elem.denom;
        ibz_mul(&mut elem.denom, &c, &ideal.norm);
        quat_alg_normalize(&mut elem);
        let c = elem;
        quat_mod_O0(&mut elem, &c, &n);
    }
    quat_ideal_create_O0_inert(red, &elem, &n);
    // not an issue if it is not inert, since then the inert factor is the shortest equivlent
    if let Some(gen) = gen.as_deref_mut() {
        quat_alg_elem_copy(gen, &elem);
    }

    // make canonical choice despite i
    ibz_mul_2exp(&mut d, &red.x, 1);
    if ibz_cmp(&d, &red.norm) > 0 {
        let c = red.x;
        let nrm = red.norm;
        ibz_sub(&mut red.x, &nrm, &c);
        let c = red.y;
        ibz_sub(&mut red.y, &nrm, &c);
        let c = red.y;
        ibz_sub(&mut red.y, &c, &IBZ_CONST_ONE);
        quat_alg_elem_set(&mut elem, 1, 0, 1, 0, 0);
        if let Some(equiv) = equiv.as_deref_mut() {
            let c = *equiv;
            quat_alg_mul(equiv, &elem, &c, &alg);
        }
        if let Some(gen) = gen.as_deref_mut() {
            let c = *gen;
            quat_alg_mul(gen, &c, &elem, &alg);
        }
    }
}

/// Body of C `quat_ideal_small_equivalent_coprime_enumeration`; `dom == None` is `&PRNG_default_domain`.
fn qt_small_equivalent_coprime_enumeration(
    mut gen: Option<&mut QuatAlgElem>,
    equiv: &mut QuatIdeal,
    ideal: &QuatLattice,
    ideal_norm: &Ibz,
    coprime_to: Option<&Ibz>,
    mut dom: Option<&mut PrngDomain>,
) -> i32 {
    let alg = quatalg_pinfty();
    let pbits = ibz_bitsize(&alg.p);
    let mut ret: i32 = 1;
    let mut found: i32 = 0;
    let prime = match coprime_to {
        None => true,
        Some(c) => ibz_is_zero(c) != 0,
    };
    let add_check = match coprime_to {
        None => true,
        Some(c) => ibz_cmp(c, &IBZ_CONST_TWO) != 0,
    };
    let mut n = QT_IBZ_INIT;
    let mut d = QT_IBZ_INIT;
    let mut gcd = QT_IBZ_INIT;
    let mut coeffs = IbzVec4::default();
    let mut elem = QuatAlgElem::default();
    ibz_copy(&mut elem.denom, &ideal.denom);

    while found == 0 {
        for i in 0..4 {
            ret = (ret != 0
                && qt_rand_interval_minm_m(
                    &mut coeffs.v[i],
                    QUAT_equiv_bound_coeff as i32,
                    &mut dom,
                ) != 0) as i32;
            if ret == 0 {
                return found;
            }
        }
        // public: the rejection flags of this sampler (zero vector, even norm, failed primality/coprimality
        // test) are declassified. Each iteration draws fresh coefficients and a rejected candidate is discarded,
        // so whether / how often candidates are rejected is independent of the accepted one.
        let coeffs_zero = ibz_vec_4_is_zero(&coeffs);
        if coeffs_zero != 0 {
            continue;
        }
        ibz_vec_4_content(&mut n, &coeffs);
        let c = coeffs;
        ibz_vec_4_scalar_div(&mut coeffs, &n, &c);
        ibz_mat_4x4_eval(&mut elem.coord, &ideal.basis, &coeffs);

        let bound = ((QUAT_equiv_bound_coeff as f64).log2() + 1.0) as i32;
        // adjusting the bound as we expect elem to have norm smaller than 4 ideal_norm * p * sampling_bound^2
        let inb = ibz_get_bound(ideal_norm);
        ibz_set_bound(&mut elem.coord.v[0], (inb + bound * 2 + pbits) / 2);
        ibz_set_bound(&mut elem.coord.v[1], (inb + bound * 2 + pbits) / 2);
        ibz_set_bound(&mut elem.coord.v[2], (inb + bound * 2) / 2);
        ibz_set_bound(&mut elem.coord.v[3], (inb + bound * 2) / 2);

        quat_alg_norm(&mut n, &mut d, &elem, &alg);
        let c = n;
        ibz_div(&mut n, &mut d, &c, ideal_norm);
        found = ibz_is_odd(&n);

        if found != 0 && add_check {
            // check a_alpha invertible
            if prime {
                found = ibz_probab_prime(&n, QUAT_primality_num_iter as i32);
            } else if let Some(cp) = coprime_to {
                ibz_gcd(&mut gcd, &n, cp);
                found = ibz_is_one(&gcd);
            }
        }

        if found != 0 {
            ibz_set_bound(&mut n, bound * 2 + pbits + 2);
            if let Some(gen) = gen.as_deref_mut() {
                quat_alg_elem_copy(gen, &elem);
            }
            let c = elem;
            quat_alg_conj(&mut elem, &c);
            let c = elem;
            quat_ideal_create_O0_odd(equiv, &mut elem, &c, &n);
            // factoring out the split part
            if let Some(gen) = gen.as_deref_mut() {
                let c = *gen;
                quat_alg_mul(gen, &elem, &c, &alg);
                quat_alg_norm(&mut n, &mut d, &elem, &alg);
                let c = gen.coord;
                ibz_vec_4_scalar_div(&mut gen.coord, &n, &c);
            }
        }
    }
    found
}

/// C: `quat_ideal_small_equivalent_coprime_enumeration` (requires the basis of `ideal` to be reduced).
/// `coprime_to == None` is C `NULL`.
pub fn quat_ideal_small_equivalent_coprime_enumeration(
    gen: Option<&mut QuatAlgElem>,
    equiv: &mut QuatIdeal,
    ideal: &QuatLattice,
    ideal_norm: &Ibz,
    coprime_to: Option<&Ibz>,
    prng_domain: &mut PrngDomain,
) -> i32 {
    qt_small_equivalent_coprime_enumeration(
        gen,
        equiv,
        ideal,
        ideal_norm,
        coprime_to,
        Some(prng_domain),
    )
}

/// C: `quat_ideal_small_equivalent_coprime_enumeration(..., &PRNG_default_domain)`.
pub fn quat_ideal_small_equivalent_coprime_enumeration_default_domain(
    gen: Option<&mut QuatAlgElem>,
    equiv: &mut QuatIdeal,
    ideal: &QuatLattice,
    ideal_norm: &Ibz,
    coprime_to: Option<&Ibz>,
) -> i32 {
    qt_small_equivalent_coprime_enumeration(gen, equiv, ideal, ideal_norm, coprime_to, None)
}

/// Body of C `quat_ideal_small_equivalent_coprime`; `dom == None` is `&PRNG_default_domain`.
fn qt_small_equivalent_coprime(
    mut gen: Option<&mut QuatAlgElem>,
    equiv: &mut QuatIdeal,
    ideal: &QuatIdeal,
    coprime_to: Option<&Ibz>,
    dom: Option<&mut PrngDomain>,
) -> i32 {
    let alg = quatalg_pinfty();
    let mut n = QT_IBZ_INIT;
    let mut d = QT_IBZ_INIT;
    let mut r#in = QT_IBZ_INIT;
    let mut red = QuatLattice::default();
    let mut elem = QuatAlgElem::default();
    quat_to_lattice(&mut red, ideal);
    quat_ideal_reduce_basis(&mut red, ideal);
    ibz_copy(&mut r#in, &ideal.norm);

    ibz_vec_4_copy_ibz(
        &mut elem.coord,
        &red.basis.m[0][3],
        &red.basis.m[1][3],
        &red.basis.m[2][3],
        &red.basis.m[3][3],
    );
    ibz_copy(&mut elem.denom, &red.denom);
    quat_alg_norm(&mut n, &mut d, &elem, &alg);
    let c = n;
    ibz_div(&mut n, &mut d, &c, &ideal.norm);
    let found = qt_small_equivalent_coprime_enumeration(
        gen.as_deref_mut(),
        equiv,
        &red,
        &ideal.norm,
        coprime_to,
        dom,
    );
    if let Some(gen) = gen.as_deref_mut() {
        quat_alg_normalize(gen);
        for j in 0..4 {
            ibz_set_bound(
                &mut gen.coord.v[j],
                (ibz_get_bound(&r#in) + ibz_get_bound(&equiv.norm)) / 2 + 1,
            );
        }
        ibz_set_bound(&mut gen.denom, 3);
    }
    found
}

/// C: `quat_ideal_small_equivalent_coprime`. `gen` and `coprime_to` may be `None` (C `NULL`).
/// C callers pass the same ideal as `equiv` and `ideal`; in Rust the caller copies `ideal` first
/// (`let t = *id; quat_ideal_small_equivalent_coprime(None, id, &t, ..)`), which gives the same result
/// (`equiv` is only written once the search has succeeded, and `equiv` keeps its old value otherwise).
pub fn quat_ideal_small_equivalent_coprime(
    gen: Option<&mut QuatAlgElem>,
    equiv: &mut QuatIdeal,
    ideal: &QuatIdeal,
    coprime_to: Option<&Ibz>,
    prng_domain: &mut PrngDomain,
) -> i32 {
    qt_small_equivalent_coprime(gen, equiv, ideal, coprime_to, Some(prng_domain))
}

/// C: `quat_ideal_small_equivalent_coprime(..., &PRNG_default_domain)`.
pub fn quat_ideal_small_equivalent_coprime_default_domain(
    gen: Option<&mut QuatAlgElem>,
    equiv: &mut QuatIdeal,
    ideal: &QuatIdeal,
    coprime_to: Option<&Ibz>,
) -> i32 {
    qt_small_equivalent_coprime(gen, equiv, ideal, coprime_to, None)
}
