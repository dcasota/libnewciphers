//! Applications of the lattice reduction (C: `lll_applications.c`).

use super::*;

/// C `quat_ideal_reduce_basis`: reduced basis of an O0-ideal, via constant-time rank-2 Z[i]
/// reduction. Output columns are v1, i*v1, v2, i*v2.
///
/// Needs `quat_to_lattice` of the quat-top layer (feature `quat2`).
#[cfg(feature = "quat2")]
pub fn quat_ideal_reduce_basis(reduced: &mut QuatLattice, ideal: &QuatIdeal) {
    let pinfty = qb_quatalg_pinfty();
    let mut ipt = QuatLattice::default();
    super::ideal::quat_to_lattice(&mut ipt, ideal);

    // set bound on Z-basis entries
    let bound = ibz_get_bound(&ideal.norm) + 2;

    // reduce O0 ideal
    quat_lll_reduce_O0_ideal(reduced, &ipt, &pinfty, bound);
    debug_assert!(ibz_cmp(&reduced.denom, &IBZ_CONST_TWO) == 0);
    ibz_set(&mut reduced.denom, 2, 3);

    // set output bounds similar to L2 case
    for (i, row) in reduced.basis.m.iter_mut().enumerate() {
        for x in row.iter_mut() {
            let b =
                1 + ((((i < 2) as i32) * ibz_bitsize(&pinfty.p) + ibz_get_bound(&ideal.norm)) / 2);
            debug_assert!(ibz_bitsize(x) <= b);
            ibz_set_bound_ct(x, b);
        }
    }
    for row in reduced.basis.m[..2].iter_mut() {
        let b = 1 + ((ibz_bitsize(&pinfty.p) / 2 + ibz_get_bound(&ideal.norm)) / 2) + 1;
        debug_assert!(ibz_bitsize(&row[0]) <= b);
        ibz_set_bound_ct(&mut row[0], b);
    }
    for row in reduced.basis.m[2..].iter_mut() {
        let mut b = 1 + (-ibz_bitsize(&pinfty.p) / 2 + ibz_get_bound(&ideal.norm)) + 1;
        if b < 1 {
            // norm below sqrt(p)
            debug_assert!(ibz_is_zero(&row[0]) != 0);
            b = 1;
        }
        debug_assert!(ibz_bitsize(&row[0]) <= b);
        ibz_set_bound_ct(&mut row[0], b);
    }
}

/// C `quat_lattice_bound_parallelogram`: bounding parallelogram (box) for the ball of radius
/// `radius` in `lat`. The radius is relative to the primal gram matrix of `lat` divided by 2N.
pub fn quat_lattice_bound_parallelogram(
    box_: &mut IbzVec4,
    u: &mut IbzMat4x4,
    lat: &QuatLattice,
    radius: &Ibz,
) -> i32 {
    let pinfty = qb_quatalg_pinfty();
    let mut reduced = QuatLattice::default();
    let mut ainv = IbzMat4x4::default();
    let mut gram_diag = [QB_IBZ_INIT; 4];
    let mut num = QB_IBZ_INIT;
    let mut den = QB_IBZ_INIT;
    let mut rem = QB_IBZ_INIT;

    quat_lll_dual_reduce_ideal(&mut reduced, &mut gram_diag, &mut ainv, lat, &pinfty);

    // U = Ainv^T, quat_lattice_sample_from_ball maps x = U^T y,
    // and since v = y^T B' = (Ainv y)^T B it needs x = Ainv y
    for i in 0..4 {
        for j in 0..4 {
            ibz_copy(&mut u.m[i][j], &ainv.m[j][i]);
        }
    }

    ibz_mul(&mut den, &lat.basis.m[0][0], &pinfty.p);

    let mut trivial: i32 = 1;
    for (g, bx) in gram_diag.iter().zip(box_.v.iter_mut()) {
        ibz_mul(&mut num, g, radius);
        let t = num;
        ibz_div(&mut num, &mut rem, &t, &den);
        ibz_sqrt_floor(bx, &num);
        trivial &= ibz_is_zero(bx);
    }

    for x in u.m.iter_mut().flatten() {
        let b = ibz_bitsize(x) + 1;
        ibz_set_bound(x, b);
    }
    for x in box_.v.iter_mut() {
        let b = ibz_bitsize(x) + 1;
        ibz_set_bound(x, b);
    }
    (trivial == 0) as i32
}
