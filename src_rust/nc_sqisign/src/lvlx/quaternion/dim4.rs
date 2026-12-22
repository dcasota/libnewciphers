//! 4x4 integer matrices and vectors of 4 integers (C: `dim4.c`).

use super::*;

/// C `ibz_mat_4x4_mul`.
pub fn ibz_mat_4x4_mul(res: &mut IbzMat4x4, a: &IbzMat4x4, b: &IbzMat4x4) {
    let mut mat = IbzMat4x4::default();
    let mut prod = QB_IBZ_INIT;
    for i in 0..4 {
        for j in 0..4 {
            ibz_set(&mut mat.m[i][j], 0, 0);
            for k in 0..4 {
                ibz_mul(&mut prod, &a.m[i][k], &b.m[k][j]);
                qb_add_to(&mut mat.m[i][j], &prod);
            }
        }
    }
    for i in 0..4 {
        for j in 0..4 {
            ibz_copy(&mut res.m[i][j], &mat.m[i][j]);
        }
    }
}

// helper functions for lattices

/// C `ibz_vec_4_set`.
pub fn ibz_vec_4_set(vec: &mut IbzVec4, coord0: i32, coord1: i32, coord2: i32, coord3: i32) {
    debug_assert!(
        coord0 != i32::MIN && coord1 != i32::MIN && coord2 != i32::MIN && coord3 != i32::MIN
    );
    ibz_set(&mut vec.v[0], coord0 as i64, 32);
    ibz_set(&mut vec.v[1], coord1 as i64, 32);
    ibz_set(&mut vec.v[2], coord2 as i64, 32);
    ibz_set(&mut vec.v[3], coord3 as i64, 32);
}

/// C `ibz_vec_4_copy`.
pub fn ibz_vec_4_copy(copy: &mut IbzVec4, copied: &IbzVec4) {
    for i in 0..4 {
        ibz_copy(&mut copy.v[i], &copied.v[i]);
    }
}

/// C `ibz_vec_4_copy_ibz`.
pub fn ibz_vec_4_copy_ibz(
    res: &mut IbzVec4,
    coord0: &Ibz,
    coord1: &Ibz,
    coord2: &Ibz,
    coord3: &Ibz,
) {
    ibz_copy(&mut res.v[0], coord0);
    ibz_copy(&mut res.v[1], coord1);
    ibz_copy(&mut res.v[2], coord2);
    ibz_copy(&mut res.v[3], coord3);
}

/// C `ibz_vec_4_content`.
pub fn ibz_vec_4_content(content: &mut Ibz, v: &IbzVec4) {
    ibz_gcd(content, &v.v[0], &v.v[1]);
    let t = *content;
    ibz_gcd(content, &v.v[2], &t);
    let t = *content;
    ibz_gcd(content, &v.v[3], &t);
}

/// C `ibz_vec_4_add`.
pub fn ibz_vec_4_add(res: &mut IbzVec4, a: &IbzVec4, b: &IbzVec4) {
    ibz_add(&mut res.v[0], &a.v[0], &b.v[0]);
    ibz_add(&mut res.v[1], &a.v[1], &b.v[1]);
    ibz_add(&mut res.v[2], &a.v[2], &b.v[2]);
    ibz_add(&mut res.v[3], &a.v[3], &b.v[3]);
}

/// C `ibz_vec_4_sub`.
pub fn ibz_vec_4_sub(res: &mut IbzVec4, a: &IbzVec4, b: &IbzVec4) {
    ibz_sub(&mut res.v[0], &a.v[0], &b.v[0]);
    ibz_sub(&mut res.v[1], &a.v[1], &b.v[1]);
    ibz_sub(&mut res.v[2], &a.v[2], &b.v[2]);
    ibz_sub(&mut res.v[3], &a.v[3], &b.v[3]);
}

/// C `ibz_vec_4_is_zero` (returns 1/0).
pub fn ibz_vec_4_is_zero(x: &IbzVec4) -> i32 {
    let mut res: i32 = 1;
    for i in 0..4 {
        res &= ibz_is_zero(&x.v[i]);
    }
    res
}

/// C `ibz_vec_4_scalar_mul`.
pub fn ibz_vec_4_scalar_mul(prod: &mut IbzVec4, scalar: &Ibz, vec: &IbzVec4) {
    for i in 0..4 {
        ibz_mul(&mut prod.v[i], &vec.v[i], scalar);
    }
}

/// C `ibz_vec_4_scalar_div`.
pub fn ibz_vec_4_scalar_div(quot: &mut IbzVec4, scalar: &Ibz, vec: &IbzVec4) -> i32 {
    let mut res: i32 = 1;
    let mut r = QB_IBZ_INIT;
    for i in 0..4 {
        ibz_div(&mut quot.v[i], &mut r, &vec.v[i], scalar);
        res = (res != 0 && ibz_is_zero(&r) != 0) as i32;
    }
    res
}

/// C `ibz_mat_4x4_copy`.
pub fn ibz_mat_4x4_copy(copy: &mut IbzMat4x4, copied: &IbzMat4x4) {
    for i in 0..4 {
        for j in 0..4 {
            ibz_copy(&mut copy.m[i][j], &copied.m[i][j]);
        }
    }
}

/// C `ibz_mat_4x4_transpose`.
pub fn ibz_mat_4x4_transpose(transposed: &mut IbzMat4x4, mat: &IbzMat4x4) {
    let mut work = IbzMat4x4::default();
    for i in 0..4 {
        for j in 0..4 {
            ibz_copy(&mut work.m[i][j], &mat.m[j][i]);
        }
    }
    ibz_mat_4x4_copy(transposed, &work);
}

/// C `ibz_mat_4x4_zero`.
pub fn ibz_mat_4x4_zero(zero: &mut IbzMat4x4) {
    for i in 0..4 {
        for j in 0..4 {
            ibz_set(&mut zero.m[i][j], 0, 0);
        }
    }
}

/// C `ibz_mat_4x4_identity`.
pub fn ibz_mat_4x4_identity(id: &mut IbzMat4x4) {
    for i in 0..4 {
        for j in 0..4 {
            ibz_set(&mut id.m[i][j], 0, 0);
        }
        ibz_set(&mut id.m[i][i], 1, 2);
    }
}

/// C `ibz_mat_4x4_equal` (returns 1/0).
pub fn ibz_mat_4x4_equal(mat1: &IbzMat4x4, mat2: &IbzMat4x4) -> i32 {
    let mut res: i32 = 0;
    for i in 0..4 {
        for j in 0..4 {
            res |= ibz_cmp(&mat1.m[i][j], &mat2.m[i][j]);
        }
    }
    (res == 0) as i32
}

/// C `ibz_mat_4x4_scalar_mul`.
pub fn ibz_mat_4x4_scalar_mul(prod: &mut IbzMat4x4, scalar: &Ibz, mat: &IbzMat4x4) {
    for i in 0..4 {
        for j in 0..4 {
            ibz_mul(&mut prod.m[i][j], &mat.m[i][j], scalar);
        }
    }
}

/// C `ibz_mat_4x4_gcd`.
pub fn ibz_mat_4x4_gcd(gcd: &mut Ibz, mat: &IbzMat4x4) {
    let mut d = QB_IBZ_INIT;
    ibz_copy(&mut d, &mat.m[0][0]);
    for i in 0..4 {
        for j in 0..4 {
            let t = d;
            ibz_gcd(&mut d, &t, &mat.m[i][j]);
        }
    }
    ibz_copy(gcd, &d);
}

/// C `ibz_mat_4x4_scalar_div`.
pub fn ibz_mat_4x4_scalar_div(quot: &mut IbzMat4x4, scalar: &Ibz, mat: &IbzMat4x4) -> i32 {
    let mut res: i32 = 1;
    let mut r = QB_IBZ_INIT;
    for i in 0..4 {
        for j in 0..4 {
            ibz_div(&mut quot.m[i][j], &mut r, &mat.m[i][j], scalar);
            res = (res != 0 && ibz_is_zero(&r) != 0) as i32;
        }
    }
    res
}

// 4x4 inversion helper functions

/// C `ibz_mat_4x4_inv_make_coeff_pmp`.
pub fn ibz_mat_4x4_inv_make_coeff_pmp(
    coeff: &mut Ibz,
    a1: &Ibz,
    a2: &Ibz,
    b1: &Ibz,
    b2: &Ibz,
    c1: &Ibz,
    c2: &Ibz,
) {
    let mut prod = QB_IBZ_INIT;
    let mut sum = QB_IBZ_INIT;
    ibz_mul(&mut sum, a1, a2);
    ibz_mul(&mut prod, b1, b2);
    qb_sub_from(&mut sum, &prod);
    ibz_mul(&mut prod, c1, c2);
    ibz_add(coeff, &sum, &prod);
}

/// C `ibz_mat_4x4_inv_make_coeff_mpm`.
pub fn ibz_mat_4x4_inv_make_coeff_mpm(
    coeff: &mut Ibz,
    a1: &Ibz,
    a2: &Ibz,
    b1: &Ibz,
    b2: &Ibz,
    c1: &Ibz,
    c2: &Ibz,
) {
    let mut prod = QB_IBZ_INIT;
    let mut sum = QB_IBZ_INIT;
    ibz_mul(&mut sum, b1, b2);
    ibz_mul(&mut prod, a1, a2);
    qb_sub_from(&mut sum, &prod);
    ibz_mul(&mut prod, c1, c2);
    ibz_sub(coeff, &sum, &prod);
}

/// C `ibz_mat_4x4_inv_with_det_as_denom`. `inv` and `det` may be `None` (C: `NULL`).
///
/// Method from https://www.geometrictools.com/Documentation/LaplaceExpansionTheorem.pdf
pub fn ibz_mat_4x4_inv_with_det_as_denom(
    inv: Option<&mut IbzMat4x4>,
    det: Option<&mut Ibz>,
    mat: &IbzMat4x4,
) -> i32 {
    let mut prod = QB_IBZ_INIT;
    let mut work_det = QB_IBZ_INIT;
    let mut work = IbzMat4x4::default();
    let mut s = [QB_IBZ_INIT; 6];
    let mut c = [QB_IBZ_INIT; 6];

    // compute some 2x2 minors, store them in s and c
    for i in 0..3 {
        ibz_mat_2x2_det_from_ibz(
            &mut s[i],
            &mat.m[0][0],
            &mat.m[0][i + 1],
            &mat.m[1][0],
            &mat.m[1][i + 1],
        );
        ibz_mat_2x2_det_from_ibz(
            &mut c[i],
            &mat.m[2][0],
            &mat.m[2][i + 1],
            &mat.m[3][0],
            &mat.m[3][i + 1],
        );
    }
    for i in 0..2 {
        ibz_mat_2x2_det_from_ibz(
            &mut s[3 + i],
            &mat.m[0][1],
            &mat.m[0][2 + i],
            &mat.m[1][1],
            &mat.m[1][2 + i],
        );
        ibz_mat_2x2_det_from_ibz(
            &mut c[3 + i],
            &mat.m[2][1],
            &mat.m[2][2 + i],
            &mat.m[3][1],
            &mat.m[3][2 + i],
        );
    }
    ibz_mat_2x2_det_from_ibz(
        &mut s[5],
        &mat.m[0][2],
        &mat.m[0][3],
        &mat.m[1][2],
        &mat.m[1][3],
    );
    ibz_mat_2x2_det_from_ibz(
        &mut c[5],
        &mat.m[2][2],
        &mat.m[2][3],
        &mat.m[3][2],
        &mat.m[3][3],
    );

    // compute det
    ibz_set(&mut work_det, 0, 0);
    for i in 0..6 {
        ibz_mul(&mut prod, &s[i], &c[5 - i]);
        if (i != 1) && (i != 4) {
            qb_add_to(&mut work_det, &prod);
        } else {
            qb_sub_from(&mut work_det, &prod);
        }
    }
    // compute transposed adjugate
    for j in 0..4usize {
        let j0 = (j == 0) as usize;
        let j1 = (j == 1) as usize;
        let j2 = (j == 2) as usize;
        let j3 = (j == 3) as usize;
        let jg1 = (j > 1) as usize;
        for k in 0..2usize {
            if (k + j + 1) % 2 == 1 {
                ibz_mat_4x4_inv_make_coeff_pmp(
                    &mut work.m[j][k],
                    &mat.m[1 - k][j0],
                    &c[6 - j - j0],
                    &mat.m[1 - k][2 - jg1],
                    &c[4 - j - j1],
                    &mat.m[1 - k][3 - j3],
                    &c[3 - j - j1 - j2],
                );
            } else {
                ibz_mat_4x4_inv_make_coeff_mpm(
                    &mut work.m[j][k],
                    &mat.m[1 - k][j0],
                    &c[6 - j - j0],
                    &mat.m[1 - k][2 - jg1],
                    &c[4 - j - j1],
                    &mat.m[1 - k][3 - j3],
                    &c[3 - j - j1 - j2],
                );
            }
        }
        for k in 2..4usize {
            let k3 = (k == 3) as usize;
            if (k + j + 1) % 2 == 1 {
                ibz_mat_4x4_inv_make_coeff_pmp(
                    &mut work.m[j][k],
                    &mat.m[3 - k3][j0],
                    &s[6 - j - j0],
                    &mat.m[3 - k3][2 - jg1],
                    &s[4 - j - j1],
                    &mat.m[3 - k3][3 - j3],
                    &s[3 - j - j1 - j2],
                );
            } else {
                ibz_mat_4x4_inv_make_coeff_mpm(
                    &mut work.m[j][k],
                    &mat.m[3 - k3][j0],
                    &s[6 - j - j0],
                    &mat.m[3 - k3][2 - jg1],
                    &s[4 - j - j1],
                    &mat.m[3 - k3][3 - j3],
                    &s[3 - j - j1 - j2],
                );
            }
        }
    }
    let res = (ibz_is_zero(&work_det) == 0) as i32;
    if let Some(inv) = inv {
        // put transposed adjugate in result, or 0 if no inverse
        ibz_set(&mut prod, res as i64, 2);
        ibz_mat_4x4_scalar_mul(inv, &prod, &work);
    }
    // output det
    if let Some(det) = det {
        ibz_copy(det, &work_det);
    }
    res
}

// matrix evaluation

/// C `ibz_mat_4x4_eval`.
pub fn ibz_mat_4x4_eval(res: &mut IbzVec4, mat: &IbzMat4x4, vec: &IbzVec4) {
    let mut sum = IbzVec4::default();
    let mut prod = QB_IBZ_INIT;
    for i in 0..4 {
        ibz_set(&mut sum.v[i], 0, 0);
    }
    for i in 0..4 {
        for j in 0..4 {
            ibz_mul(&mut prod, &mat.m[i][j], &vec.v[j]);
            qb_add_to(&mut sum.v[i], &prod);
        }
    }
    ibz_vec_4_copy(res, &sum);
}

/// C `ibz_mat_4x4_eval_t`.
pub fn ibz_mat_4x4_eval_t(res: &mut IbzVec4, vec: &IbzVec4, mat: &IbzMat4x4) {
    let mut sum = IbzVec4::default();
    let mut prod = QB_IBZ_INIT;
    for i in 0..4 {
        ibz_set(&mut sum.v[i], 0, 0);
    }
    for i in 0..4 {
        for j in 0..4 {
            ibz_mul(&mut prod, &mat.m[j][i], &vec.v[j]);
            qb_add_to(&mut sum.v[i], &prod);
        }
    }
    ibz_vec_4_copy(res, &sum);
}

// quadratic forms

/// C `quat_qf_eval`.
pub fn quat_qf_eval(res: &mut Ibz, qf: &IbzMat4x4, coord: &IbzVec4) {
    let mut sum = IbzVec4::default();
    let mut prod = QB_IBZ_INIT;
    ibz_mat_4x4_eval(&mut sum, qf, coord);
    for i in 0..4 {
        ibz_mul(&mut prod, &sum.v[i], &coord.v[i]);
        if i > 0 {
            qb_add_to(&mut sum.v[0], &prod);
        } else {
            ibz_copy(&mut sum.v[0], &prod);
        }
    }
    ibz_copy(res, &sum.v[0]);
}
