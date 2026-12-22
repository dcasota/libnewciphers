//! GF(16) arithmetic, nibble-sliced m-vector arithmetic, the constant-time echelon form and
//! the linear-system solver (`simple_arithmetic.h`, `m_vec_arithmetic.h`,
//! `generic_arithmetic.h`, `echelon_form.h`, `arithmetic.c` of the C library, generic backend).

use crate::params::Params;
use nc_common::ct::{memzero, wipe};
use std::hint::black_box;

const LSB: u64 = 0x1111_1111_1111_1111;

/// GF(16) multiplication mod x^4 + x + 1 (branch-free).
#[inline]
pub(crate) fn mul_f(a: u8, b: u8) -> u8 {
    let a = black_box(a);
    let mut p = (a & 1).wrapping_mul(b);
    p ^= (a & 2).wrapping_mul(b);
    p ^= (a & 4).wrapping_mul(b);
    p ^= (a & 8).wrapping_mul(b);
    let top = p & 0xf0;
    (p ^ (top >> 4) ^ (top >> 3)) & 0x0f
}

/// Multiplies the eight GF(16) elements in the bytes of `b` by `a`.
#[inline]
fn mul_fx8(a: u8, b: u64) -> u64 {
    let a = a as u64;
    let mut p = (a & 1).wrapping_mul(b);
    p ^= (a & 2).wrapping_mul(b);
    p ^= (a & 4).wrapping_mul(b);
    p ^= (a & 8).wrapping_mul(b);
    let top = p & 0xf0f0_f0f0_f0f0_f0f0;
    (p ^ (top >> 4) ^ (top >> 3)) & 0x0f0f_0f0f_0f0f_0f0f
}

/// GF(16) inverse as `a^14` (0 maps to 0); no table.
#[inline]
fn inverse_f(a: u8) -> u8 {
    let a2 = mul_f(a, a);
    let a4 = mul_f(a2, a2);
    let a8 = mul_f(a4, a4);
    let a6 = mul_f(a2, a4);
    mul_f(a8, a6)
}

/// The four products `b * x^i` packed into one word.
#[inline]
fn mul_table(b: u8) -> u32 {
    let x = (b as u32).wrapping_mul(0x0804_0201);
    let high_half = x & 0xf0f0_f0f0;
    x ^ (high_half >> 4) ^ (high_half >> 3)
}

/// `acc += a * input` on nibble-packed limbs.
#[inline]
pub(crate) fn vec_mul_add(input: &[u64], a: u8, acc: &mut [u64]) {
    let tab = mul_table(a);
    let t0 = (tab & 0xff) as u64;
    let t1 = ((tab >> 8) & 0xf) as u64;
    let t2 = ((tab >> 16) & 0xf) as u64;
    let t3 = ((tab >> 24) & 0xf) as u64;
    for (x, y) in input.iter().zip(acc.iter_mut()) {
        *y ^= (x & LSB).wrapping_mul(t0)
            ^ ((x >> 1) & LSB).wrapping_mul(t1)
            ^ ((x >> 2) & LSB).wrapping_mul(t2)
            ^ ((x >> 3) & LSB).wrapping_mul(t3);
    }
}

#[inline]
pub(crate) fn vec_add(input: &[u64], acc: &mut [u64]) {
    for (x, y) in input.iter().zip(acc.iter_mut()) {
        *y ^= x;
    }
}

/// `bins[dst] += x * bins[src]` for one m-vector inside the bin array.
#[inline]
fn bins_mul_add_x(bins: &mut [u64], mvl: usize, src: usize, dst: usize) {
    const MSB: u64 = 0x8888_8888_8888_8888;
    for i in 0..mvl {
        let v = bins[src * mvl + i];
        let t = v & MSB;
        bins[dst * mvl + i] ^= ((v ^ t) << 1) ^ ((t >> 3).wrapping_mul(3));
    }
}

/// `bins[dst] += x^-1 * bins[src]`.
#[inline]
fn bins_mul_add_x_inv(bins: &mut [u64], mvl: usize, src: usize, dst: usize) {
    for i in 0..mvl {
        let v = bins[src * mvl + i];
        let t = v & LSB;
        bins[dst * mvl + i] ^= ((v ^ t) >> 1) ^ t.wrapping_mul(9);
    }
}

/// Combines the 16 bins (`bins[j]` collects the m-vectors to be multiplied by `j`) into `out`.
fn multiply_bins(mvl: usize, bins: &mut [u64], out: &mut [u64]) {
    bins_mul_add_x_inv(bins, mvl, 5, 10);
    bins_mul_add_x(bins, mvl, 11, 12);
    bins_mul_add_x_inv(bins, mvl, 10, 7);
    bins_mul_add_x(bins, mvl, 12, 6);
    bins_mul_add_x_inv(bins, mvl, 7, 14);
    bins_mul_add_x(bins, mvl, 6, 3);
    bins_mul_add_x_inv(bins, mvl, 14, 15);
    bins_mul_add_x(bins, mvl, 3, 8);
    bins_mul_add_x_inv(bins, mvl, 15, 13);
    bins_mul_add_x(bins, mvl, 8, 4);
    bins_mul_add_x_inv(bins, mvl, 13, 9);
    bins_mul_add_x(bins, mvl, 4, 2);
    bins_mul_add_x_inv(bins, mvl, 9, 1);
    bins_mul_add_x(bins, mvl, 2, 1);
    out[..mvl].copy_from_slice(&bins[mvl..2 * mvl]);
}

/// `acc += bs_mat * mat` for m upper-triangular (or full) matrices `bs_mat`.
#[allow(clippy::too_many_arguments)] // the signature of the C function of the same name
fn mul_add_m_upper_triangular_mat_x_mat(
    mvl: usize,
    bs_mat: &[u64],
    mat: &[u8],
    acc: &mut [u64],
    bs_mat_rows: usize,
    bs_mat_cols: usize,
    mat_cols: usize,
    triangular: bool,
) {
    let mut used = 0;
    for r in 0..bs_mat_rows {
        let start = if triangular { r } else { 0 };
        for c in start..bs_mat_cols {
            let src = &bs_mat[mvl * used..mvl * (used + 1)];
            for k in 0..mat_cols {
                let d = mvl * (r * mat_cols + k);
                vec_mul_add(src, mat[c * mat_cols + k], &mut acc[d..d + mvl]);
            }
            used += 1;
        }
    }
}

/// `acc += mat^t * bs_mat`.
fn mul_add_mat_trans_x_m_mat(
    mvl: usize,
    mat: &[u8],
    bs_mat: &[u64],
    acc: &mut [u64],
    mat_rows: usize,
    mat_cols: usize,
    bs_mat_cols: usize,
) {
    for r in 0..mat_cols {
        for c in 0..mat_rows {
            for k in 0..bs_mat_cols {
                let s = mvl * (c * bs_mat_cols + k);
                let d = mvl * (r * bs_mat_cols + k);
                vec_mul_add(
                    &bs_mat[s..s + mvl],
                    mat[c * mat_cols + r],
                    &mut acc[d..d + mvl],
                );
            }
        }
    }
}

/// `acc += mat * bs_mat`.
fn mul_add_mat_x_m_mat(
    mvl: usize,
    mat: &[u8],
    bs_mat: &[u64],
    acc: &mut [u64],
    mat_rows: usize,
    mat_cols: usize,
    bs_mat_cols: usize,
) {
    for r in 0..mat_rows {
        for c in 0..mat_cols {
            for k in 0..bs_mat_cols {
                let s = mvl * (c * bs_mat_cols + k);
                let d = mvl * (r * bs_mat_cols + k);
                vec_mul_add(
                    &bs_mat[s..s + mvl],
                    mat[r * mat_cols + c],
                    &mut acc[d..d + mvl],
                );
            }
        }
    }
}

/// `P3 = O^t * (P1*O + P2)`; `P2` is replaced by `P1*O + P2`.
pub(crate) fn compute_p3(p: &Params, p1: &[u64], p2: &mut [u64], o: &[u8], p3: &mut [u64]) {
    let mvl = p.m_vec_limbs;
    mul_add_m_upper_triangular_mat_x_mat(mvl, p1, o, p2, p.v, p.v, p.o, true);
    mul_add_mat_trans_x_m_mat(mvl, o, p2, p3, p.v, p.o, p.o);
}

/// `out = Upper(in)` for a `size x size` matrix of m-vectors.
pub(crate) fn m_upper(p: &Params, input: &[u64], out: &mut [u64], size: usize) {
    let mvl = p.m_vec_limbs;
    let mut stored = 0;
    for r in 0..size {
        for c in r..size {
            let d = mvl * stored;
            let s = mvl * (r * size + c);
            out[d..d + mvl].copy_from_slice(&input[s..s + mvl]);
            if r != c {
                let s2 = mvl * (c * size + r);
                vec_add(&input[s2..s2 + mvl], &mut out[d..d + mvl]);
            }
            stored += 1;
        }
    }
}

/// One signing attempt (implicit `L`): `M = V * ((P1 + P1^t) * O + P2)` with the lambda
/// corrections of block 0, and all `v_i P1 v_j` (plus `Lambda(v_i)` in column 0) in `vpv`.
/// `m_out` and `vpv` must be zero on entry.
#[allow(clippy::too_many_arguments)] // the inputs of the C compute_M_and_VPV_implicit
pub(crate) fn calculate_m_and_vpv(
    p: &Params,
    p1: &[u64],
    p2: &[u64],
    o: &[u8],
    vdec: &[u8],
    lambda: &[u64],
    m_out: &mut [u64],
    vpv: &mut [u64],
) {
    let (k, v, po, mvl) = (p.k, p.v, p.o, p.m_vec_limbs);
    let mut pv = vec![0u64; v * k * mvl]; // P1 * V^t
    let mut pt = vec![0u64; v * k * mvl]; // P1^t * V^t

    let mut used = 0;
    for r in 0..v {
        for c in r..v {
            let src = &p1[mvl * used..mvl * (used + 1)];
            for j in 0..k {
                let d = mvl * (r * k + j);
                vec_mul_add(src, vdec[j * v + c], &mut pv[d..d + mvl]);
                let d = mvl * (c * k + j);
                vec_mul_add(src, vdec[j * v + r], &mut pt[d..d + mvl]);
            }
            used += 1;
        }
    }

    // lambda into column 0 of P1 * V^t
    for r in 0..v {
        let d = r * k * mvl;
        vec_add(&lambda[r * mvl..(r + 1) * mvl], &mut pv[d..d + mvl]);
    }

    mul_add_mat_x_m_mat(mvl, vdec, &pv, vpv, k, v, k);

    for (x, y) in pv.iter_mut().zip(pt.iter()) {
        *x ^= *y;
    }

    // M = V * (P1 + P1^t) * O
    for r in 0..v {
        for j in 0..k {
            let s = mvl * (r * k + j);
            for l in 0..po {
                let d = mvl * (j * po + l);
                vec_mul_add(&pv[s..s + mvl], o[r * po + l], &mut m_out[d..d + mvl]);
            }
        }
    }
    // M += V * P2
    mul_add_mat_x_m_mat(mvl, vdec, p2, m_out, k, v, po);

    // the oil half of lambda goes straight into block 0 of M
    for c in 0..po {
        let s = (v + c) * mvl;
        vec_add(&lambda[s..s + mvl], &mut m_out[c * mvl..(c + 1) * mvl]);
    }
    wipe(&mut pv);
    wipe(&mut pt);
}

/// `SPS = S * P * S^t` with lambda added to column 0 of `P * S^t` (verification; `s` is public).
pub(crate) fn calculate_ps_sps(
    p: &Params,
    p1: &[u64],
    p2: &[u64],
    p3: &[u64],
    s: &[u8],
    lambda: &[u64],
    sps: &mut [u64],
) {
    let (n, v, o, k, mvl) = (p.n, p.v, p.o, p.k, p.m_vec_limbs);
    let mut ps = vec![0u64; n * k * mvl];
    let mut bins = vec![0u64; 16 * mvl * k];
    let (mut p1_used, mut p3_used) = (0usize, 0usize);
    for row in 0..n {
        bins.iter_mut().for_each(|x| *x = 0);
        if row < v {
            for j in row..v {
                let src = &p1[p1_used * mvl..(p1_used + 1) * mvl];
                for col in 0..k {
                    // public: s is the signature
                    let d = (col * 16 + s[col * n + j] as usize) * mvl;
                    vec_add(src, &mut bins[d..d + mvl]);
                }
                p1_used += 1;
            }
            for j in 0..o {
                let src = &p2[(row * o + j) * mvl..(row * o + j + 1) * mvl];
                for col in 0..k {
                    let d = (col * 16 + s[col * n + j + v] as usize) * mvl;
                    vec_add(src, &mut bins[d..d + mvl]);
                }
            }
        } else {
            for j in row..n {
                let src = &p3[p3_used * mvl..(p3_used + 1) * mvl];
                for col in 0..k {
                    let d = (col * 16 + s[col * n + j] as usize) * mvl;
                    vec_add(src, &mut bins[d..d + mvl]);
                }
                p3_used += 1;
            }
        }
        for col in 0..k {
            let d = (row * k + col) * mvl;
            multiply_bins(
                mvl,
                &mut bins[col * 16 * mvl..(col + 1) * 16 * mvl],
                &mut ps[d..d + mvl],
            );
        }
    }

    for r in 0..n {
        let d = r * k * mvl;
        vec_add(&lambda[r * mvl..(r + 1) * mvl], &mut ps[d..d + mvl]);
    }

    let mut acc = vec![0u64; 16 * mvl * k * k];
    for row in 0..k {
        for j in 0..n {
            for col in 0..k {
                let s_ = (j * k + col) * mvl;
                let d = ((row * k + col) * 16 + s[row * n + j] as usize) * mvl;
                vec_add(&ps[s_..s_ + mvl], &mut acc[d..d + mvl]);
            }
        }
    }
    for i in 0..k * k {
        multiply_bins(
            mvl,
            &mut acc[i * 16 * mvl..(i + 1) * 16 * mvl],
            &mut sps[i * mvl..(i + 1) * mvl],
        );
    }
}

// ---- constant-time comparisons -------------------------------------------------------------

/// `0` if `a == b`, all ones otherwise.
#[inline]
fn ct_compare_64(a: i64, b: i64) -> u64 {
    black_box((((a ^ b).wrapping_neg()) >> 63) as u64)
}

/// All ones if `a > b`, `0` otherwise.
#[inline]
fn ct_64_is_greater_than(a: i64, b: i64) -> u64 {
    black_box(((b - a) >> 63) as u64)
}

/// `0x00` if `a == b`, `0xFF` otherwise.
#[inline]
fn ct_compare_8(a: u8, b: u8) -> u8 {
    black_box(((((a ^ b) as i32).wrapping_neg()) >> 31) as u8)
}

#[inline]
fn extract_element(input: &[u64], index: usize) -> u8 {
    ((input[index / 16] >> ((index % 16) * 4)) & 0xF) as u8
}

/// Puts `A` (`nrows x ncols`, one element per byte) in row echelon form with leading ones,
/// in constant time: the pivot rows are secret, the pivot columns are not.
fn ef(a: &mut [u8], nrows: usize, ncols: usize) {
    let row_len = ncols.div_ceil(16);
    let mut pivot_row_v = vec![0u64; row_len];
    let mut pivot_row2 = vec![0u64; row_len];
    let mut packed = vec![0u64; row_len * nrows];

    for i in 0..nrows {
        for j in 0..ncols {
            packed[i * row_len + j / 16] |= ((a[i * ncols + j] & 0xF) as u64) << ((j % 16) * 4);
        }
    }

    let mut pivot_row: i64 = 0; // secret
    for pivot_col in 0..ncols {
        let lower = (pivot_col + nrows).saturating_sub(ncols);
        let upper = (nrows - 1).min(pivot_col);

        pivot_row_v.iter_mut().for_each(|x| *x = 0);
        pivot_row2.iter_mut().for_each(|x| *x = 0);

        let mut pivot = 0u8;
        let mut pivot_is_zero = u64::MAX;
        for row in lower..=(nrows - 1).min(upper + 32) {
            let is_pivot_row = !ct_compare_64(row as i64, pivot_row);
            let below_pivot_row = ct_64_is_greater_than(row as i64, pivot_row);
            let mask = is_pivot_row | (below_pivot_row & pivot_is_zero);
            for j in 0..row_len {
                pivot_row_v[j] ^= mask & packed[row * row_len + j];
            }
            pivot = extract_element(&pivot_row_v, pivot_col);
            pivot_is_zero = !ct_compare_64(pivot as i64, 0);
        }

        let inverse = inverse_f(pivot);
        vec_mul_add(&pivot_row_v, inverse, &mut pivot_row2);

        for row in lower..=upper {
            let do_copy = !ct_compare_64(row as i64, pivot_row) & !pivot_is_zero;
            let do_not_copy = !do_copy;
            for col in 0..row_len {
                let x = &mut packed[row * row_len + col];
                *x = (do_not_copy & *x).wrapping_add(do_copy & pivot_row2[col]);
            }
        }

        for row in lower..nrows {
            // 0xFF if row > pivot_row
            let below_pivot = ct_64_is_greater_than(row as i64, pivot_row) as u8;
            let elt = extract_element(&packed[row * row_len..(row + 1) * row_len], pivot_col);
            vec_mul_add(
                &pivot_row2,
                below_pivot & elt,
                &mut packed[row * row_len..(row + 1) * row_len],
            );
        }

        // +1 if a pivot was found
        pivot_row += ((!pivot_is_zero) & 1) as i64;
    }

    for i in 0..nrows {
        for j in 0..ncols {
            a[i * ncols + j] = extract_element(&packed[i * row_len..(i + 1) * row_len], j);
        }
    }
    wipe(&mut pivot_row_v);
    wipe(&mut pivot_row2);
    wipe(&mut packed);
}

/// Samples a solution `x` of `A x = y` with `r` as randomness. `a` has `m` rows of
/// `k*o + 1` columns (plus slack rows, see the caller). Returns `false` when `A` does not
/// have full rank, which is the only fact about the secret system that is made public.
pub(crate) fn sample_solution(p: &Params, a: &mut [u8], y: &[u8], r: &[u8], x: &mut [u8]) -> bool {
    let (k, o, m, a_cols) = (p.k, p.o, p.m, p.a_cols());

    x[..k * o].copy_from_slice(&r[..k * o]);

    let mut ar = vec![0u8; m];
    for i in 0..m {
        a[k * o + i * a_cols] = 0;
    }
    for i in 0..m {
        let mut acc = 0u8;
        for j in 0..a_cols {
            acc ^= mul_f(a[i * a_cols + j], r[j]);
        }
        ar[i] = acc;
    }
    for i in 0..m {
        a[k * o + i * a_cols] = y[i] ^ ar[i];
    }
    memzero(&mut ar);

    ef(a, m, a_cols);

    let mut full_rank = 0u8;
    for i in 0..a_cols - 1 {
        full_rank |= a[(m - 1) * a_cols + i];
    }
    // Reduce the OR of the (secret) last row to one bit without branching.
    let rank_ok = black_box(((0u32.wrapping_sub(full_rank as u32)) >> 31) as u8);
    // public: only the restart decision (does the system have full rank) is declassified;
    // leaking the number of retries is covered by the MAYO security argument.
    if rank_ok == 0 {
        return false;
    }

    // back substitution in constant time: the index of the first nonzero entry of each row
    // is secret
    for row in (0..m).rev() {
        let mut finished = 0u8;
        let col_upper_bound = (row + 32 / (m - row)).min(k * o);
        for col in row..=col_upper_bound {
            let correct_column = ct_compare_8(a[row * a_cols + col], 0) & !finished;
            let u = correct_column & a[row * a_cols + a_cols - 1];
            x[col] ^= u;

            let mut i = 0;
            while i < row {
                let mut tmp = 0u64;
                for b in 0..8 {
                    tmp ^= (a[(i + b) * a_cols + col] as u64) << (8 * b);
                }
                tmp = mul_fx8(u, tmp);
                for b in 0..8 {
                    a[(i + b) * a_cols + a_cols - 1] ^= ((tmp >> (8 * b)) & 0xf) as u8;
                }
                i += 8;
            }
            finished |= correct_column;
        }
    }
    true
}

/// `c = A * b` for an `rows x cols` byte matrix and a vector.
pub(crate) fn mat_vec_mul(a: &[u8], b: &[u8], c: &mut [u8], cols: usize, rows: usize) {
    for i in 0..rows {
        let mut acc = 0u8;
        for j in 0..cols {
            acc ^= mul_f(a[i * cols + j], b[j]);
        }
        c[i] = acc;
    }
}

/// Transposes, in place, the 16x16 nibble matrix held in 16 limbs.
pub(crate) fn transpose_16x16_nibbles(m: &mut [u64]) {
    const EVEN_NIBBLES: u64 = 0x0f0f_0f0f_0f0f_0f0f;
    const EVEN_BYTES: u64 = 0x00ff_00ff_00ff_00ff;
    const EVEN_2BYTES: u64 = 0x0000_ffff_0000_ffff;
    const EVEN_HALF: u64 = 0x0000_0000_ffff_ffff;

    for i in (0..16).step_by(2) {
        let t = ((m[i] >> 4) ^ m[i + 1]) & EVEN_NIBBLES;
        m[i] ^= t << 4;
        m[i + 1] ^= t;
    }
    for i in (0..16).step_by(4) {
        let t0 = ((m[i] >> 8) ^ m[i + 2]) & EVEN_BYTES;
        let t1 = ((m[i + 1] >> 8) ^ m[i + 3]) & EVEN_BYTES;
        m[i] ^= t0 << 8;
        m[i + 1] ^= t1 << 8;
        m[i + 2] ^= t0;
        m[i + 3] ^= t1;
    }
    for i in 0..4 {
        let t0 = ((m[i] >> 16) ^ m[i + 4]) & EVEN_2BYTES;
        let t1 = ((m[i + 8] >> 16) ^ m[i + 12]) & EVEN_2BYTES;
        m[i] ^= t0 << 16;
        m[i + 8] ^= t1 << 16;
        m[i + 4] ^= t0;
        m[i + 12] ^= t1;
    }
    for i in 0..8 {
        let t = ((m[i] >> 32) ^ m[i + 8]) & EVEN_HALF;
        m[i] ^= t << 32;
        m[i + 8] ^= t;
    }
}

/// `dst[i] ^= c * src[i]` on nibble-packed words, for a public constant `c`.
pub(crate) fn gf16_mulc_xor(dst: &mut [u64], src: &[u64], c: u8) {
    let f0 = mul_f(c, 1) as u64;
    let f1 = mul_f(c, 2) as u64;
    let f2 = mul_f(c, 4) as u64;
    let f3 = mul_f(c, 8) as u64;
    for (d, v) in dst.iter_mut().zip(src.iter()) {
        *d ^= (v & LSB).wrapping_mul(f0)
            ^ ((v >> 1) & LSB).wrapping_mul(f1)
            ^ ((v >> 2) & LSB).wrapping_mul(f2)
            ^ ((v >> 3) & LSB).wrapping_mul(f3);
    }
}
