//! Lattices in dimension 4 (C: `lattice.c`).

use super::*;

/// C `ibz_mat_4x4_is_triangular` (returns 1/0).
pub fn ibz_mat_4x4_is_triangular(mat: &IbzMat4x4) -> i32 {
    let mut res = true;
    res = res && ibz_is_zero(&mat.m[1][0]) != 0;
    res = res && ibz_is_zero(&mat.m[2][0]) != 0;
    res = res && ibz_is_zero(&mat.m[2][1]) != 0;
    res = res && ibz_is_zero(&mat.m[3][0]) != 0;
    res = res && ibz_is_zero(&mat.m[3][1]) != 0;
    res = res && ibz_is_zero(&mat.m[3][2]) != 0;
    res as i32
}

/// C `ibz_mat_4x4_is_hnf` (returns 1/0).
pub fn ibz_mat_4x4_is_hnf(mat: &IbzMat4x4) -> i32 {
    let mut res = true;
    let mut found;
    let mut ind = 0usize;
    let mut zero = QB_IBZ_INIT;
    ibz_set(&mut zero, 0, 0);
    // upper triangular
    for (i, row) in mat.m.iter().enumerate() {
        // upper triangular
        for x in &row[..i] {
            res = res && ibz_is_zero(x) != 0;
        }
        // find first non 0 element of line
        found = false;
        for (j, x) in row.iter().enumerate().skip(i) {
            if found {
                // all values are positive, and first non-0 is the largest of that line
                res = res && (ibz_cmp(x, &zero) >= 0);
                res = res && (ibz_cmp(&row[ind], x) > 0);
            } else if ibz_is_zero(x) == 0 {
                found = true;
                ind = j;
                // must be non-negative
                res = res && (ibz_cmp(x, &zero) > 0);
            }
        }
    }
    // check that first non-zero elements index per column is strictly increasing
    let linestart: i32 = -1;
    let mut i: i32 = 0;
    // `i` changes inside the loop, so the row cannot be fixed by an iterator as clippy suggests
    #[allow(clippy::needless_range_loop)]
    for j in 0..4 {
        while (i < 4) && (ibz_is_zero(&mat.m[i as usize][j]) != 0) {
            i += 1;
        }
        if i != 4 {
            res = res && (linestart < i);
        }
        i = 0;
    }
    res as i32
}

/// C `quat_lattice_reduce_denom`.
pub fn quat_lattice_reduce_denom(reduced: &mut QuatLattice, lat: &QuatLattice) {
    let mut gcd = QB_IBZ_INIT;
    ibz_mat_4x4_gcd(&mut gcd, &lat.basis);
    let t = gcd;
    ibz_gcd(&mut gcd, &t, &lat.denom);
    ibz_mat_4x4_scalar_div(&mut reduced.basis, &gcd, &lat.basis);
    // C: ibz_div(&reduced->denom, &gcd, &lat->denom, &gcd) -- the remainder overwrites gcd.
    let t = gcd;
    ibz_div(&mut reduced.denom, &mut gcd, &lat.denom, &t);
    let t = reduced.denom;
    ibz_abs(&mut reduced.denom, &t);
}

/// C `quat_lattice_contains`: checks if `elem` is in `lat` (which must have a triangular basis).
/// `coords` may be `None` (C: `NULL`).
pub fn quat_lattice_contains(
    coords: Option<&mut IbzVec4>,
    lat: &QuatLattice,
    elem: &QuatAlgElem,
) -> i32 {
    debug_assert!(ibz_mat_4x4_is_triangular(&lat.basis) != 0);
    let mut res = true;
    let mut r = QB_IBZ_INIT;
    let mut replace_coords = IbzVec4::default();
    let mut elem_vec = IbzVec4::default();
    let mut tmp = IbzVec4::default();
    let mut prod = IbzMat4x4::default();
    ibz_vec_4_scalar_mul(&mut elem_vec, &lat.denom, &elem.coord);
    ibz_mat_4x4_scalar_mul(&mut prod, &elem.denom, &lat.basis);
    for i in (0..4).rev() {
        ibz_div(
            &mut replace_coords.v[i],
            &mut r,
            &elem_vec.v[i],
            &prod.m[i][i],
        );
        res = res && ibz_is_zero(&r) != 0;
        ibz_vec_4_copy_ibz(
            &mut tmp,
            &prod.m[0][i],
            &prod.m[1][i],
            &prod.m[2][i],
            &prod.m[3][i],
        );
        let t = tmp;
        ibz_vec_4_scalar_mul(&mut tmp, &replace_coords.v[i], &t);
        let t = elem_vec;
        ibz_vec_4_sub(&mut elem_vec, &t, &tmp);
    }
    if let Some(coords) = coords {
        ibz_vec_4_copy(coords, &replace_coords);
    }
    res as i32
}

/// C `quat_lattice_inclusion`: checks `sublat < overlat` (which must have a triangular basis).
pub fn quat_lattice_inclusion(sublat: &QuatLattice, overlat: &QuatLattice) -> i32 {
    let mut res = true;
    let mut elem = QuatAlgElem::default();
    ibz_copy(&mut elem.denom, &sublat.denom);
    for i in 0..4 {
        ibz_vec_4_copy_ibz(
            &mut elem.coord,
            &sublat.basis.m[0][i],
            &sublat.basis.m[1][i],
            &sublat.basis.m[2][i],
            &sublat.basis.m[3][i],
        );
        res = res && quat_lattice_contains(None, overlat, &elem) != 0;
    }
    res as i32
}

/// C `quat_lattice_equal`.
pub fn quat_lattice_equal(a: &QuatLattice, b: &QuatLattice) -> i32 {
    (quat_lattice_inclusion(a, b) != 0 && quat_lattice_inclusion(b, a) != 0) as i32
}

/// C `quat_lattice_gram`.
pub fn quat_lattice_gram(g: &mut IbzMat4x4, lattice: &QuatLattice) {
    let pinfty = qb_quatalg_pinfty();
    let mut tmp = QB_IBZ_INIT;
    for i in 0..4 {
        for j in 0..=i {
            ibz_set(&mut g.m[i][j], 0, 0);
            for (k, row) in lattice.basis.m.iter().enumerate() {
                ibz_mul(&mut tmp, &row[i], &row[j]);
                if k >= 2 {
                    qb_mul_by(&mut tmp, &pinfty.p);
                }
                qb_add_to(&mut g.m[i][j], &tmp);
            }
            qb_mul_by(&mut g.m[i][j], &IBZ_CONST_TWO);
        }
    }
    for i in 0..4 {
        for j in (i + 1)..4 {
            let t = g.m[j][i];
            ibz_copy(&mut g.m[i][j], &t);
        }
    }
}

/// C `quat_lattice_sample_from_ball`. `res_ideal_norm` may be `None` (C: `NULL`).
///
/// Needs `quat_ideal_product_gram_matrix` of the quat-top layer (feature `quat2`).
#[cfg(feature = "quat2")]
pub fn quat_lattice_sample_from_ball(
    res: &mut QuatAlgElem,
    mut res_ideal_norm: Option<&mut Ibz>,
    lattice: &QuatLattice,
    radius: &Ibz,
    prng_domain: &mut crate::prng::PrngDomain,
) -> i32 {
    debug_assert!(ibz_cmp(radius, &IBZ_CONST_ZERO) > 0);

    let mut box_ = IbzVec4::default();
    let mut lat = QuatLattice::default();
    let mut u = IbzMat4x4::default();
    let mut g = IbzMat4x4::default();
    let mut x = IbzVec4::default();
    let mut rad = QB_IBZ_INIT;
    let mut tmp = QB_IBZ_INIT;
    let mut d2 = QB_IBZ_INIT;
    ibz_mat_4x4_copy(&mut lat.basis, &lattice.basis);
    ibz_copy(&mut lat.denom, &lattice.denom);
    ibz_mul(&mut d2, &lat.denom, &lat.denom);

    // Compute the Gram matrix of the lattice
    super::ideal::quat_ideal_product_gram_matrix(&mut g, &lat);
    // Correct by 2 (Gram matrix corresponds to twice the norm)
    ibz_mul_2exp(&mut rad, radius, 1);

    // Compute a bounding parallelogram for the ball, stop if it only
    // contains the origin
    let mut ok = quat_lattice_bound_parallelogram(&mut box_, &mut u, &lat, &rad);
    if ok == 0 {
        return ok;
    }

    // Rejection sampling from the parallelogram
    loop {
        // Sample vector
        for i in 0..4 {
            if ibz_is_zero(&box_.v[i]) != 0 {
                ibz_copy(&mut x.v[i], &IBZ_CONST_ZERO);
            } else {
                ibz_mul_2exp(&mut tmp, &box_.v[i], 1);
                ok &=
                    ibz_rand_interval_with_domain(&mut x.v[i], &IBZ_CONST_ZERO, &tmp, prng_domain);
                qb_sub_from(&mut x.v[i], &box_.v[i]);
                ibz_set_bound(&mut x.v[i], ibz_get_bound(&box_.v[i]));
                if ok == 0 {
                    return ok;
                }
            }
        }
        // Map to parallelogram
        let t = x;
        ibz_mat_4x4_eval_t(&mut x, &t, &u);
        // Evaluate quadratic form
        quat_qf_eval(&mut tmp, &g, &x);

        if !((ibz_get(&tmp) % 4 == 0) || (ibz_cmp(&tmp, &rad) > 0)) {
            break;
        }
    }
    debug_assert!(ibz_is_even(&tmp) != 0);
    if let Some(n) = res_ideal_norm.as_deref_mut() {
        ibz_div_2exp(n, &tmp, 1);
    }

    // Evaluate linear combination
    ibz_mat_4x4_eval(&mut res.coord, &lat.basis, &x);
    ibz_copy(&mut res.denom, &lat.denom);
    quat_alg_normalize(res);
    ibz_set_bound(&mut res.denom, 3);
    for i in 0..4 {
        ibz_set_bound(
            &mut res.coord.v[i],
            (ibz_get_bound(radius) + ibz_get_bound(&lat.basis.m[0][0])) / 2
                + ibz_get_bound(&res.denom)
                + 3,
        );
    }
    if let Some(n) = res_ideal_norm {
        ibz_set_bound(n, ibz_get_bound(radius));
    }

    ok
}
