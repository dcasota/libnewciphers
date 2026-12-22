//! 2x2 integer matrices, vectors of 2 integers and Gaussian integers (C: `dim2.c`).

use super::*;

/// C `ibz_vec_2_set`.
pub fn ibz_vec_2_set(vec: &mut IbzVec2, a0: i32, a1: i32) {
    debug_assert!(a0 != i32::MIN && a1 != i32::MIN);
    ibz_set(&mut vec.v[0], a0 as i64, 32);
    ibz_set(&mut vec.v[1], a1 as i64, 32);
}

/// C `ibz_mat_2x2_set`.
pub fn ibz_mat_2x2_set(mat: &mut IbzMat2x2, a00: i32, a01: i32, a10: i32, a11: i32) {
    debug_assert!(a00 != i32::MIN && a01 != i32::MIN && a10 != i32::MIN && a11 != i32::MIN);
    ibz_set(&mut mat.m[0][0], a00 as i64, 32);
    ibz_set(&mut mat.m[0][1], a01 as i64, 32);
    ibz_set(&mut mat.m[1][0], a10 as i64, 32);
    ibz_set(&mut mat.m[1][1], a11 as i64, 32);
}

/// C `ibz_mat_2x2_copy`.
pub fn ibz_mat_2x2_copy(copy: &mut IbzMat2x2, copied: &IbzMat2x2) {
    ibz_copy(&mut copy.m[0][0], &copied.m[0][0]);
    ibz_copy(&mut copy.m[0][1], &copied.m[0][1]);
    ibz_copy(&mut copy.m[1][0], &copied.m[1][0]);
    ibz_copy(&mut copy.m[1][1], &copied.m[1][1]);
}

/// C `ibz_mat_2x2_det_from_ibz`.
pub fn ibz_mat_2x2_det_from_ibz(det: &mut Ibz, a11: &Ibz, a12: &Ibz, a21: &Ibz, a22: &Ibz) {
    let mut prod = QB_IBZ_INIT;
    ibz_mul(&mut prod, a12, a21);
    ibz_mul(det, a11, a22);
    qb_sub_from(det, &prod);
}

/// C `ibz_mat_2x2_eval`.
pub fn ibz_mat_2x2_eval(res: &mut IbzVec2, mat: &IbzMat2x2, vec: &IbzVec2) {
    let mut prod = QB_IBZ_INIT;
    let mut matvec = IbzVec2::default();
    ibz_mul(&mut prod, &mat.m[0][0], &vec.v[0]);
    ibz_copy(&mut matvec.v[0], &prod);
    ibz_mul(&mut prod, &mat.m[0][1], &vec.v[1]);
    qb_add_to(&mut matvec.v[0], &prod);
    ibz_mul(&mut prod, &mat.m[1][0], &vec.v[0]);
    ibz_copy(&mut matvec.v[1], &prod);
    ibz_mul(&mut prod, &mat.m[1][1], &vec.v[1]);
    qb_add_to(&mut matvec.v[1], &prod);
    ibz_copy(&mut res.v[0], &matvec.v[0]);
    ibz_copy(&mut res.v[1], &matvec.v[1]);
}

/// C `ibz_mat_2x2_scalar_mul`.
pub fn ibz_mat_2x2_scalar_mul(prod: &mut IbzMat2x2, scalar: &Ibz, mat: &IbzMat2x2) {
    let mut fact = QB_IBZ_INIT;
    ibz_copy(&mut fact, scalar);
    for i in 0..2 {
        for j in 0..2 {
            ibz_mul(&mut prod.m[i][j], &fact, &mat.m[i][j]);
        }
    }
}

/// C `ibz_mat_2x2_mul`.
pub fn ibz_mat_2x2_mul(prod: &mut IbzMat2x2, mat_a: &IbzMat2x2, mat_b: &IbzMat2x2) {
    let mut mul = QB_IBZ_INIT;
    let mut sums = IbzMat2x2::default();
    for i in 0..2 {
        for j in 0..2 {
            ibz_set(&mut sums.m[i][j], 0, 0);
        }
    }
    for i in 0..2 {
        for j in 0..2 {
            for k in 0..2 {
                ibz_mul(&mut mul, &mat_a.m[i][k], &mat_b.m[k][j]);
                qb_add_to(&mut sums.m[i][j], &mul);
            }
        }
    }
    for i in 0..2 {
        for j in 0..2 {
            ibz_copy(&mut prod.m[i][j], &sums.m[i][j]);
        }
    }
}

/// C `ibz_mat_2x2_inv_with_det_as_denom`. `inv` and `det` may be `None` (C: `NULL`).
pub fn ibz_mat_2x2_inv_with_det_as_denom(
    inv: Option<&mut IbzMat2x2>,
    det: Option<&mut Ibz>,
    mat: &IbzMat2x2,
) -> i32 {
    let mut deti = QB_IBZ_INIT;
    let mut prod = QB_IBZ_INIT;
    ibz_mul(&mut deti, &mat.m[0][0], &mat.m[1][1]);
    ibz_mul(&mut prod, &mat.m[0][1], &mat.m[1][0]);
    qb_sub_from(&mut deti, &prod);
    let res = (0 == ibz_is_zero(&deti)) as i32;
    // compute inverse
    if res != 0 {
        if let Some(inv) = inv {
            ibz_copy(&mut prod, &mat.m[0][0]);
            ibz_copy(&mut inv.m[0][0], &mat.m[1][1]);
            ibz_copy(&mut inv.m[1][1], &prod);
            ibz_neg(&mut inv.m[1][0], &mat.m[1][0]);
            ibz_neg(&mut inv.m[0][1], &mat.m[0][1]);
        }
    }
    if let Some(det) = det {
        ibz_copy(det, &deti);
    }
    res
}

// modular 2x2 operations

/// C `ibz_mat_2x2_mul_mod`.
pub fn ibz_mat_2x2_mul_mod(prod: &mut IbzMat2x2, mat_a: &IbzMat2x2, mat_b: &IbzMat2x2, m: &Ibz) {
    let mut mul = QB_IBZ_INIT;
    let mut sums = IbzMat2x2::default();
    for i in 0..2 {
        for j in 0..2 {
            ibz_set(&mut sums.m[i][j], 0, 0);
        }
    }
    for i in 0..2 {
        for j in 0..2 {
            for k in 0..2 {
                ibz_mul(&mut mul, &mat_a.m[i][k], &mat_b.m[k][j]);
                qb_add_to(&mut sums.m[i][j], &mul);
                let t = sums.m[i][j];
                ibz_mod(&mut sums.m[i][j], &t, m);
            }
        }
    }
    for i in 0..2 {
        for j in 0..2 {
            ibz_copy(&mut prod.m[i][j], &sums.m[i][j]);
        }
    }
}

/// C `ibz_mat_2x2_inv_mod`.
pub fn ibz_mat_2x2_inv_mod(inv: &mut IbzMat2x2, mat: &IbzMat2x2, m: &Ibz) -> i32 {
    let mut det = QB_IBZ_INIT;
    let mut prod = QB_IBZ_INIT;
    ibz_mul(&mut det, &mat.m[0][0], &mat.m[1][1]);
    let t = det;
    ibz_mod(&mut det, &t, m);
    ibz_mul(&mut prod, &mat.m[0][1], &mat.m[1][0]);
    qb_sub_from(&mut det, &prod);
    let t = det;
    ibz_mod(&mut det, &t, m);
    let t = det;
    let res = (ibz_invmod(&mut det, &t, m) != 0) as i32;
    // return 0 matrix if non invertible determinant
    ibz_set(&mut prod, res as i64, 2);
    qb_mul_by(&mut det, &prod);
    // compute inverse
    ibz_copy(&mut prod, &mat.m[0][0]);
    ibz_copy(&mut inv.m[0][0], &mat.m[1][1]);
    ibz_copy(&mut inv.m[1][1], &prod);
    ibz_neg(&mut inv.m[1][0], &mat.m[1][0]);
    ibz_neg(&mut inv.m[0][1], &mat.m[0][1]);
    for i in 0..2 {
        for j in 0..2 {
            qb_mul_by(&mut inv.m[i][j], &det);
            let t = inv.m[i][j];
            ibz_mod(&mut inv.m[i][j], &t, m);
        }
    }
    res
}

/// C `ibz_mat_2x2_normalize`.
pub fn ibz_mat_2x2_normalize(mat: &mut IbzMat2x2, e: i32) {
    let mut tmp = QB_IBZ_ZEROED;
    ibz_mul_2exp(&mut tmp, &IBZ_CONST_ONE, (e - 1) as u32);
    for i in 0..2 {
        for j in 0..2 {
            debug_assert!(ibz_is_positive(&mat.m[i][j]) != 0);
            if ibz_is_zero(&mat.m[i][j]) != 0 {
                continue;
            }
            let r = ibz_cmp(&mat.m[i][j], &tmp);
            if r < 0 {
                return;
            }
            if r > 0 {
                // negate the matrix
                let t = tmp;
                ibz_mul_2exp(&mut tmp, &t, 1);
                for k in 0..2 {
                    for l in 0..2 {
                        let t = mat.m[k][l];
                        ibz_sub(&mut mat.m[k][l], &tmp, &t);
                        debug_assert!(ibz_is_positive(&mat.m[k][l]) != 0);
                    }
                }
                return;
            }
        }
    }
}

// gaussian helpers

/// C `ibz_vec_2_add`.
pub fn ibz_vec_2_add(sum: &mut IbzVec2, a: &IbzVec2, b: &IbzVec2) {
    ibz_add(&mut sum.v[0], &a.v[0], &b.v[0]);
    ibz_add(&mut sum.v[1], &a.v[1], &b.v[1]);
}

/// C `ibz_vec_2_sub`.
pub fn ibz_vec_2_sub(diff: &mut IbzVec2, a: &IbzVec2, b: &IbzVec2) {
    ibz_sub(&mut diff.v[0], &a.v[0], &b.v[0]);
    ibz_sub(&mut diff.v[1], &a.v[1], &b.v[1]);
}

/// C `ibz_vec_2_copy`.
pub fn ibz_vec_2_copy(copy: &mut IbzVec2, copied: &IbzVec2) {
    ibz_copy(&mut copy.v[0], &copied.v[0]);
    ibz_copy(&mut copy.v[1], &copied.v[1]);
}

/// C `ibz_vec_2_is_zero` (returns 1/0).
pub fn ibz_vec_2_is_zero(x: &IbzVec2) -> i32 {
    ((ibz_is_zero(&x.v[0]) & ibz_is_zero(&x.v[1])) != 0) as i32
}

/// C `ibz_vec_2_gaussian_is_unit` (returns the `ibz_is_one` mask of the norm).
pub fn ibz_vec_2_gaussian_is_unit(x: &IbzVec2) -> i32 {
    let mut n = QB_IBZ_INIT;
    ibz_sum_two_squares(&mut n, &x.v[0], &x.v[1]);
    ibz_is_one(&n)
}

/// C `ibz_vec_2_gaussian_mul`.
///
/// Note: C writes `prod->v[0]` before it reads `t`/`s` only (not `a`/`b`), so the function is
/// alias-safe in C; callers that alias `prod` with an input copy that input first.
pub fn ibz_vec_2_gaussian_mul(prod: &mut IbzVec2, a: &IbzVec2, b: &IbzVec2) {
    let mut r = QB_IBZ_INIT;
    let mut s = QB_IBZ_INIT;
    let mut t = QB_IBZ_INIT;
    ibz_add(&mut r, &a.v[0], &a.v[1]);
    ibz_sub(&mut s, &a.v[0], &a.v[1]);
    ibz_add(&mut t, &b.v[0], &b.v[1]);
    qb_mul_by(&mut r, &b.v[0]);
    qb_mul_by(&mut s, &b.v[1]);
    qb_mul_by(&mut t, &a.v[1]);
    ibz_sub(&mut prod.v[0], &r, &t);
    ibz_add(&mut prod.v[1], &t, &s);
}

/// C `ibz_vec_2_gaussian_euclidean_division`. `q` and `r` may be `None` (C: `NULL`).
pub fn ibz_vec_2_gaussian_euclidean_division(
    q: Option<&mut IbzVec2>,
    r: Option<&mut IbzVec2>,
    a: &IbzVec2,
    b: &IbzVec2,
) {
    let mut n = QB_IBZ_INIT;
    let mut tmp_q = IbzVec2::default();
    let mut tmp_r = IbzVec2::default();
    let mut prod = IbzVec2::default();
    ibz_sum_two_squares(&mut n, &b.v[0], &b.v[1]);
    ibz_vec_2_copy(&mut tmp_q, b);
    let t = tmp_q.v[1];
    ibz_neg(&mut tmp_q.v[1], &t);
    let t = tmp_q;
    ibz_vec_2_gaussian_mul(&mut tmp_q, &t, a);
    let t = tmp_q.v[1];
    ibz_rounded_div(&mut tmp_q.v[1], &t, &n);
    let t = tmp_q.v[0];
    ibz_rounded_div(&mut tmp_q.v[0], &t, &n);
    ibz_vec_2_gaussian_mul(&mut prod, &tmp_q, b);
    ibz_vec_2_sub(&mut tmp_r, a, &prod);
    let mut max_a = ibz_get_bound(&a.v[1]);
    if ibz_get_bound(&a.v[0]) > max_a {
        max_a = ibz_get_bound(&a.v[0]);
    }
    ibz_set_bound(&mut tmp_r.v[0], ibz_get_bound(&b.v[0]));
    ibz_set_bound(&mut tmp_r.v[1], ibz_get_bound(&b.v[1]));
    ibz_set_bound(&mut tmp_q.v[0], max_a);
    ibz_set_bound(&mut tmp_q.v[1], max_a);
    if let Some(r) = r {
        ibz_vec_2_copy(r, &tmp_r);
    }
    if let Some(q) = q {
        ibz_vec_2_copy(q, &tmp_q);
    }
}

/// C `ibz_vec_2_gaussian_gcd`.
pub fn ibz_vec_2_gaussian_gcd(gcd: &mut IbzVec2, a: &IbzVec2, b: &IbzVec2) {
    let mut q = IbzVec2::default();
    let mut r = IbzVec2::default();
    ibz_vec_2_copy(&mut r, b);
    ibz_vec_2_copy(&mut q, a);
    if ibz_vec_2_is_zero(a) != 0 {
        ibz_vec_2_copy(&mut r, a);
        ibz_vec_2_copy(&mut q, b);
    }
    while ibz_vec_2_is_zero(&r) == 0 {
        let t = q;
        ibz_vec_2_gaussian_euclidean_division(None, Some(&mut q), &t, &r);
        ibz_swap(&mut q.v[0], &mut r.v[0]);
        ibz_swap(&mut q.v[1], &mut r.v[1]);
    }
    ibz_vec_2_copy(gcd, &q);
}
