//! Quaternion algebra elements (C: `algebra.c`).

use super::*;

/// C `quat_alg_init_set_ui`.
pub fn quat_alg_init_set_ui(alg: &mut QuatAlg, p: u32) {
    let mut bp = QB_IBZ_INIT;
    debug_assert!(p <= i32::MAX as u32);
    ibz_set(&mut bp, p as i64, 32);
    quat_alg_init_set(alg, &bp);
}

/// C `quat_alg_coord_mul`.
pub fn quat_alg_coord_mul(res: &mut IbzVec4, a: &IbzVec4, b: &IbzVec4, alg: &QuatAlg) {
    let mut prod = QB_IBZ_INIT;
    let mut sum = IbzVec4::default();
    ibz_set(&mut prod, 0, 0);
    for i in 0..4 {
        ibz_set(&mut sum.v[i], 0, 0);
    }

    // compute 1 coordinate
    ibz_mul(&mut prod, &a.v[2], &b.v[2]);
    qb_sub_from(&mut sum.v[0], &prod);
    ibz_mul(&mut prod, &a.v[3], &b.v[3]);
    qb_sub_from(&mut sum.v[0], &prod);
    qb_mul_by(&mut sum.v[0], &alg.p);
    ibz_mul(&mut prod, &a.v[0], &b.v[0]);
    qb_add_to(&mut sum.v[0], &prod);
    ibz_mul(&mut prod, &a.v[1], &b.v[1]);
    qb_sub_from(&mut sum.v[0], &prod);
    // compute i coordinate
    ibz_mul(&mut prod, &a.v[2], &b.v[3]);
    qb_add_to(&mut sum.v[1], &prod);
    ibz_mul(&mut prod, &a.v[3], &b.v[2]);
    qb_sub_from(&mut sum.v[1], &prod);
    qb_mul_by(&mut sum.v[1], &alg.p);
    ibz_mul(&mut prod, &a.v[0], &b.v[1]);
    qb_add_to(&mut sum.v[1], &prod);
    ibz_mul(&mut prod, &a.v[1], &b.v[0]);
    qb_add_to(&mut sum.v[1], &prod);
    // compute j coordinate
    ibz_mul(&mut prod, &a.v[0], &b.v[2]);
    qb_add_to(&mut sum.v[2], &prod);
    ibz_mul(&mut prod, &a.v[2], &b.v[0]);
    qb_add_to(&mut sum.v[2], &prod);
    ibz_mul(&mut prod, &a.v[1], &b.v[3]);
    qb_sub_from(&mut sum.v[2], &prod);
    ibz_mul(&mut prod, &a.v[3], &b.v[1]);
    qb_add_to(&mut sum.v[2], &prod);
    // compute ij coordinate
    ibz_mul(&mut prod, &a.v[0], &b.v[3]);
    qb_add_to(&mut sum.v[3], &prod);
    ibz_mul(&mut prod, &a.v[3], &b.v[0]);
    qb_add_to(&mut sum.v[3], &prod);
    ibz_mul(&mut prod, &a.v[2], &b.v[1]);
    qb_sub_from(&mut sum.v[3], &prod);
    ibz_mul(&mut prod, &a.v[1], &b.v[2]);
    qb_add_to(&mut sum.v[3], &prod);

    ibz_copy(&mut res.v[0], &sum.v[0]);
    ibz_copy(&mut res.v[1], &sum.v[1]);
    ibz_copy(&mut res.v[2], &sum.v[2]);
    ibz_copy(&mut res.v[3], &sum.v[3]);
}

/// C `quat_alg_equal_denom`.
pub fn quat_alg_equal_denom(
    res_a: &mut QuatAlgElem,
    res_b: &mut QuatAlgElem,
    a: &QuatAlgElem,
    b: &QuatAlgElem,
) {
    let mut gcd = QB_IBZ_INIT;
    let mut r = QB_IBZ_INIT;
    ibz_gcd(&mut gcd, &a.denom, &b.denom);
    // temporarily set res_a.denom to a.denom/gcd, and res_b.denom to b.denom/gcd
    ibz_div(&mut res_a.denom, &mut r, &a.denom, &gcd);
    ibz_div(&mut res_b.denom, &mut r, &b.denom, &gcd);
    for i in 0..4 {
        // multiply coordinates by reduced denominators from the other element
        ibz_mul(&mut res_a.coord.v[i], &a.coord.v[i], &res_b.denom);
        ibz_mul(&mut res_b.coord.v[i], &b.coord.v[i], &res_a.denom);
    }
    // multiply both reduced denominators
    qb_mul_by(&mut res_a.denom, &res_b.denom);
    // multiply them by the gcd to get the new common denominator
    ibz_mul(&mut res_b.denom, &res_a.denom, &gcd);
    qb_mul_by(&mut res_a.denom, &gcd);
}

/// C `quat_alg_add`.
pub fn quat_alg_add(res: &mut QuatAlgElem, a: &QuatAlgElem, b: &QuatAlgElem) {
    let mut res_a = QuatAlgElem::default();
    let mut res_b = QuatAlgElem::default();
    // put both on the same denominator
    quat_alg_equal_denom(&mut res_a, &mut res_b, a, b);
    // then add
    ibz_copy(&mut res.denom, &res_a.denom);
    ibz_vec_4_add(&mut res.coord, &res_a.coord, &res_b.coord);
}

/// C `quat_alg_sub`.
pub fn quat_alg_sub(res: &mut QuatAlgElem, a: &QuatAlgElem, b: &QuatAlgElem) {
    let mut res_a = QuatAlgElem::default();
    let mut res_b = QuatAlgElem::default();
    // put both on the same denominator
    quat_alg_equal_denom(&mut res_a, &mut res_b, a, b);
    // then subtract
    ibz_copy(&mut res.denom, &res_a.denom);
    ibz_vec_4_sub(&mut res.coord, &res_a.coord, &res_b.coord);
}

/// C `quat_alg_mul`.
pub fn quat_alg_mul(res: &mut QuatAlgElem, a: &QuatAlgElem, b: &QuatAlgElem, alg: &QuatAlg) {
    // denominator: product of denominators
    ibz_mul(&mut res.denom, &a.denom, &b.denom);
    quat_alg_coord_mul(&mut res.coord, &a.coord, &b.coord, alg);
}

/// C `quat_alg_norm`.
pub fn quat_alg_norm(res_num: &mut Ibz, res_denom: &mut Ibz, a: &QuatAlgElem, alg: &QuatAlg) {
    let mut r = QB_IBZ_INIT;
    let mut g = QB_IBZ_INIT;
    let mut norm = QB_IBZ_INIT;
    let mut nd = QB_IBZ_INIT;

    ibz_mul(&mut nd, &a.coord.v[2], &a.coord.v[2]);
    ibz_mul(&mut norm, &a.coord.v[3], &a.coord.v[3]);
    qb_add_to(&mut norm, &nd);
    qb_mul_by(&mut norm, &alg.p);
    ibz_mul(&mut nd, &a.coord.v[0], &a.coord.v[0]);
    qb_add_to(&mut norm, &nd);
    ibz_mul(&mut nd, &a.coord.v[1], &a.coord.v[1]);
    qb_add_to(&mut norm, &nd);
    ibz_mul(&mut nd, &a.denom, &a.denom);
    ibz_gcd(&mut g, &norm, &nd);
    ibz_div(res_num, &mut r, &norm, &g);
    ibz_div(res_denom, &mut r, &nd, &g);
    let t = *res_denom;
    ibz_abs(res_denom, &t);
    let t = *res_num;
    ibz_abs(res_num, &t);
    debug_assert!(ibz_cmp(res_denom, &IBZ_CONST_ZERO) > 0);
}

/// C `quat_alg_scalar`.
pub fn quat_alg_scalar(elem: &mut QuatAlgElem, numerator: &Ibz, denominator: &Ibz) {
    ibz_copy(&mut elem.denom, denominator);
    ibz_copy(&mut elem.coord.v[0], numerator);
    ibz_set(&mut elem.coord.v[1], 0, 0);
    ibz_set(&mut elem.coord.v[2], 0, 0);
    ibz_set(&mut elem.coord.v[3], 0, 0);
}

/// C `quat_alg_conj`.
pub fn quat_alg_conj(conj: &mut QuatAlgElem, x: &QuatAlgElem) {
    ibz_copy(&mut conj.denom, &x.denom);
    ibz_copy(&mut conj.coord.v[0], &x.coord.v[0]);
    ibz_neg(&mut conj.coord.v[1], &x.coord.v[1]);
    ibz_neg(&mut conj.coord.v[2], &x.coord.v[2]);
    ibz_neg(&mut conj.coord.v[3], &x.coord.v[3]);
}

/// C `quat_alg_make_primitive`.
pub fn quat_alg_make_primitive(
    primitive_x: &mut IbzVec4,
    content: &mut Ibz,
    x: &QuatAlgElem,
    order: &QuatLattice,
) {
    let ok = quat_lattice_contains(Some(primitive_x), order, x);
    debug_assert!(ok != 0);
    let _ = ok;
    ibz_vec_4_content(content, primitive_x);
    if ibz_is_zero(content) == 0 {
        let mut r = QB_IBZ_INIT;
        for i in 0..4 {
            let t = primitive_x.v[i];
            ibz_div(&mut primitive_x.v[i], &mut r, &t, content);
        }
    }
}

/// C `quat_alg_normalize`.
pub fn quat_alg_normalize(x: &mut QuatAlgElem) {
    let mut gcd = QB_IBZ_INIT;
    let mut sign = QB_IBZ_INIT;
    let mut r = QB_IBZ_INIT;
    ibz_vec_4_content(&mut gcd, &x.coord);
    let t = gcd;
    ibz_gcd(&mut gcd, &t, &x.denom);
    let t = x.denom;
    ibz_div(&mut x.denom, &mut r, &t, &gcd);
    let t = x.coord;
    ibz_vec_4_scalar_div(&mut x.coord, &gcd, &t);
    ibz_set(
        &mut sign,
        (2 * ((0 > ibz_cmp(&IBZ_CONST_ZERO, &x.denom)) as i64)) - 1,
        2,
    );
    let t = x.coord;
    ibz_vec_4_scalar_mul(&mut x.coord, &sign, &t);
    let t = x.denom;
    ibz_mul(&mut x.denom, &sign, &t);
}

/// C `quat_alg_elem_equal`.
pub fn quat_alg_elem_equal(a: &QuatAlgElem, b: &QuatAlgElem) -> i32 {
    let mut diff = QuatAlgElem::default();
    quat_alg_sub(&mut diff, a, b);
    quat_alg_elem_is_zero(&diff)
}

/// C `quat_alg_elem_is_zero`.
pub fn quat_alg_elem_is_zero(x: &QuatAlgElem) -> i32 {
    ibz_vec_4_is_zero(&x.coord)
}

/// C `quat_alg_elem_set`.
pub fn quat_alg_elem_set(
    elem: &mut QuatAlgElem,
    denom: i32,
    coord0: i32,
    coord1: i32,
    coord2: i32,
    coord3: i32,
) {
    debug_assert!(
        denom != i32::MIN
            && coord0 != i32::MIN
            && coord1 != i32::MIN
            && coord2 != i32::MIN
            && coord3 != i32::MIN
    );
    ibz_set(&mut elem.coord.v[0], coord0 as i64, 32);
    ibz_set(&mut elem.coord.v[1], coord1 as i64, 32);
    ibz_set(&mut elem.coord.v[2], coord2 as i64, 32);
    ibz_set(&mut elem.coord.v[3], coord3 as i64, 32);

    ibz_set(&mut elem.denom, denom as i64, 32);
}

/// C `quat_alg_elem_copy`.
pub fn quat_alg_elem_copy(copy: &mut QuatAlgElem, copied: &QuatAlgElem) {
    ibz_copy(&mut copy.denom, &copied.denom);
    ibz_copy(&mut copy.coord.v[0], &copied.coord.v[0]);
    ibz_copy(&mut copy.coord.v[1], &copied.coord.v[1]);
    ibz_copy(&mut copy.coord.v[2], &copied.coord.v[2]);
    ibz_copy(&mut copy.coord.v[3], &copied.coord.v[3]);
}

/// C `quat_alg_elem_copy_ibz`.
pub fn quat_alg_elem_copy_ibz(
    elem: &mut QuatAlgElem,
    denom: &Ibz,
    coord0: &Ibz,
    coord1: &Ibz,
    coord2: &Ibz,
    coord3: &Ibz,
) {
    ibz_copy(&mut elem.coord.v[0], coord0);
    ibz_copy(&mut elem.coord.v[1], coord1);
    ibz_copy(&mut elem.coord.v[2], coord2);
    ibz_copy(&mut elem.coord.v[3], coord3);

    ibz_copy(&mut elem.denom, denom);
}

/// C `quat_alg_elem_scalar_mul`.
pub fn quat_alg_elem_scalar_mul(prod: &mut QuatAlgElem, scalar: &Ibz, elem: &QuatAlgElem) {
    for i in 0..4 {
        ibz_mul(&mut prod.coord.v[i], &elem.coord.v[i], scalar);
    }
    ibz_copy(&mut prod.denom, &elem.denom);
}
