//! Constant-time LU decomposition and solver of the `m x m` oil system (`linsys.c` of the C
//! library, which is itself a constant-time rewrite of the upstream reference code).
//!
//! Every column is processed in a public loop with a secret running rank; pivot search, row
//! swap, normalisation and elimination are masked, and all later accesses through the secret
//! row permutation and pivot columns are masked gathers and scatters over all `m` positions.
//! Physical row `k` of `mat` is upstream's `eqn[k]`, `orig[k]` its original row index.

use crate::gf::*;
use crate::params::Params;
use nc_common::ct::memzero;
use std::marker::PhantomData;

pub(crate) struct Echelon<P: Params> {
    /// `m x m`, row-permuted in place: `U` above the diagonal band, multipliers of `L` below.
    pub mat: Vec<u8>,
    pub orig: Vec<u8>,
    consistency_cache: Vec<u8>,
    pub index: Vec<u8>,
    /// Secret until the caller declassifies it (or the bit `rank == m`).
    pub rank: usize,
    has_consistency_cache: bool,
    _p: PhantomData<P>,
}

impl<P: Params> Drop for Echelon<P> {
    fn drop(&mut self) {
        memzero(&mut self.mat);
        memzero(&mut self.orig);
        memzero(&mut self.consistency_cache);
        memzero(&mut self.index);
        self.rank = 0;
    }
}

impl<P: Params> Echelon<P> {
    /// LU-decomposes `mat` (`m x m`, row-major), taking ownership of it.
    pub fn lu_decompose(mat: Vec<u8>) -> Self {
        let m = P::MQ;
        let mut e = Echelon::<P> {
            mat,
            orig: (0..m).map(|k| k as u8).collect(),
            consistency_cache: Vec::new(),
            index: vec![0xff; m],
            rank: 0,
            has_consistency_cache: false,
            _p: PhantomData,
        };
        let mut row_i = vec![0u8; m];
        let mut row_j = vec![0u8; m];
        let mut pv = vec![0u8; m];
        let mut rank = 0u32; // secret while the decomposition runs

        for c in 0..m {
            // j = first row >= rank with a nonzero entry in column c; found = all ones if any
            let (mut found, mut j) = (0u32, 0u32);
            for r in 0..m {
                let cand = ct_nonzero_mask(e.mat[r * m + c] as u32)
                    & !ct_lt_mask(ct_barrier(r as u32), rank)
                    & !found;
                j = (r as u32 & cand) | (j & !cand);
                found |= cand;
            }

            // gather rows `rank` and `j` (and their original ids)
            let (mut oi, mut oj) = (0u32, 0u32);
            row_i.iter_mut().for_each(|x| *x = 0);
            row_j.iter_mut().for_each(|x| *x = 0);
            for r in 0..m {
                let src = &e.mat[r * m..(r + 1) * m];
                let mi = ct_eq_mask(r as u32, rank) as u8;
                let mj = ct_eq_mask(r as u32, j) as u8;
                for k in 0..m {
                    row_i[k] |= src[k] & mi;
                    row_j[k] |= src[k] & mj;
                }
                oi |= (e.orig[r] & mi) as u32;
                oj |= (e.orig[r] & mj) as u32;
            }

            // new pivot row = old row j: entry (rank) = pivot, entries k > c times pivot^-1
            let pivot = row_j[c];
            let pinv = inv::<P>(pivot);
            for k in 0..m {
                let v = ct_sel8(ct_eq_mask(k as u32, rank), pivot as u32, row_j[k] as u32);
                // public: k and c
                pv[k] = if k > c { mul::<P>(pinv, v) } else { v };
            }

            // row swap (rank <-> j) + pivot row write-back, only if a pivot exists
            for r in 0..m {
                let mr = ct_eq_mask(r as u32, rank) & found;
                let mj = ct_eq_mask(r as u32, j) & found & !mr;
                let dst = &mut e.mat[r * m..(r + 1) * m];
                for k in 0..m {
                    let v = ct_sel8(mj, row_i[k] as u32, dst[k] as u32);
                    dst[k] = ct_sel8(mr, pv[k] as u32, v as u32);
                }
                let o = ct_sel8(mj, oi, e.orig[r] as u32);
                e.orig[r] = ct_sel8(mr, oj, o as u32);
            }

            // eliminate column c from rows r > rank, storing the multiplier at column `rank`
            for r in 0..m {
                let mrow = found & ct_lt_mask(rank, r as u32);
                let dst = &mut e.mat[r * m..(r + 1) * m];
                let mulv = dst[c] as u32;
                let m_mul = mulv ^ P::Q; // q - mul, as q = 2^k - 1
                for (k, d) in dst[..=c].iter_mut().enumerate() {
                    *d = ct_sel8(mrow & ct_eq_mask(k as u32, rank), mulv, *d as u32);
                }
                for k in c + 1..m {
                    let nv = reduce::<P>(dst[k] as u32 + m_mul * pv[k] as u32);
                    dst[k] = ct_sel8(mrow, nv as u32, dst[k] as u32);
                }
            }

            for (k, idx) in e.index[..m].iter_mut().enumerate() {
                *idx = ct_sel8(ct_eq_mask(k as u32, rank) & found, c as u32, *idx as u32);
            }
            rank += found & 1;
        }

        e.rank = rank as usize;
        memzero(&mut row_i);
        memzero(&mut row_j);
        memzero(&mut pv);
        e
    }

    /// `rank == m` as a 0/1 value, computed without branching. The caller declassifies it.
    pub fn full_rank_bit(&self) -> u32 {
        ct_eq_mask(self.rank as u32, P::MQ as u32) & 1
    }

    /// Spec-exact path only (the rank is public there).
    fn build_consistency_cache(&mut self) {
        let m = P::MQ;
        let rank = self.rank;
        let mut cache = vec![0u8; (m - rank) * m];
        let mut pivot_inv = vec![0u8; m];
        let mut qv = vec![0u8; m];

        for (k, pi) in pivot_inv[..rank].iter_mut().enumerate() {
            *pi = inv::<P>(self.mat[k * m + k]);
        }
        for h in 0..m - rank {
            let s = rank + h;
            qv.iter_mut().for_each(|x| *x = 0);
            // P A = L U. For a dependent row s, build the lower row of L^-1 P in original-row
            // order, so that consistency of A x = b is exactly row . b == 0.
            for k in (0..rank).rev() {
                let mut acc = self.mat[s * m + k] as u32;
                for (p, &q) in qv[..rank].iter().enumerate().skip(k + 1) {
                    acc += q as u32 * self.mat[p * m + k] as u32;
                }
                let tmp = reduce::<P>(acc);
                qv[k] = sub::<P>(0, mul::<P>(tmp, pivot_inv[k]));
            }
            // row[orig[k]] = qv[k] (k < rank), row[orig[s]] = 1: masked scatter
            let row = &mut cache[h * m..(h + 1) * m];
            for (t, out) in row.iter_mut().enumerate() {
                let mut v = ct_eq_mask(self.orig[s] as u32, t as u32) & 1;
                for (&o, &q) in self.orig[..rank].iter().zip(&qv[..rank]) {
                    v |= ct_eq_mask(o as u32, t as u32) & q as u32;
                }
                *out = v as u8;
            }
        }
        memzero(&mut qv);
        memzero(&mut pivot_inv);
        self.consistency_cache = cache;
        self.has_consistency_cache = true;
    }

    /// Spec-exact path only: `rhs[h] = cache_row_h . u`.
    pub fn prepare_consistency(&mut self, u: &[u8], rhs: &mut [u8]) {
        let m = P::MQ;
        rhs[..m].iter_mut().for_each(|x| *x = 0);
        if self.rank == m {
            return;
        }
        if !self.has_consistency_cache {
            self.build_consistency_cache();
        }
        for (h, r) in rhs[..m - self.rank].iter_mut().enumerate() {
            *r = dotprod::<P>(&self.consistency_cache[h * m..(h + 1) * m], &u[..m]);
        }
    }

    /// Spec-exact path only: is the target `t` consistent with the rank-deficient system?
    /// Returns the verdict as a 0/1 value; the caller declassifies it.
    pub fn check_prepared_consistency(&mut self, rhs: &[u8], t: &[u8]) -> u32 {
        let m = P::MQ;
        if self.rank == m {
            return 1;
        }
        if !self.has_consistency_cache {
            self.build_consistency_cache();
        }
        let mut ok = !0u32;
        for (h, &r) in rhs[..m - self.rank].iter().enumerate() {
            let d = dotprod::<P>(&self.consistency_cache[h * m..(h + 1) * m], &t[..m]);
            ok &= ct_eq_mask(d as u32, r as u32);
        }
        ok & 1
    }

    /// Solves the decomposed system for the right-hand side `b`, filling free variables from
    /// `free_x`. `self.rank` is public here (the constant `m` in the default mode).
    pub fn sample_solution(&self, b: &[u8], free_x: &[u8], x: &mut [u8]) {
        let m = P::MQ;
        let rank = self.rank;
        let mut b2 = vec![0u8; m];
        let mut prow = vec![0u8; m];

        // forward substitution: b2[i] = (b[orig[i]] - L_i . b2) / U_ii
        for i in 0..rank {
            let mut rhs = 0u32;
            for (t, &bt) in b[..m].iter().enumerate() {
                rhs |= ct_eq_mask(self.orig[i] as u32, t as u32) & bt as u32;
            }
            let row = &self.mat[i * m..(i + 1) * m];
            let tmp = sub::<P>(rhs as u8, dotprod::<P>(&row[..i], &b2[..i]));
            b2[i] = mul::<P>(tmp, inv::<P>(row[i]));
        }

        // back substitution over columns m-1..0; whether `col` is a pivot column and which
        // pivot / free variable it consumes are secret, so both candidates are computed and
        // selected with masks.
        let mut pidx1 = rank as u32; // upstream pivot_idx + 1
        let mut free_pos = 0u32;
        for col in (0..m).rev() {
            let pidx = pidx1.wrapping_sub(1); // 0xffffffff when exhausted: never matches
            let (mut idx, mut bv, mut fv) = (0u32, 0u32, 0u32);
            prow.iter_mut().for_each(|v| *v = 0);
            for k in 0..m {
                let mk = ct_eq_mask(k as u32, pidx);
                idx |= self.index[k] as u32 & mk;
                bv |= b2[k] as u32 & mk;
                fv |= free_x[k] as u32 & ct_eq_mask(k as u32, free_pos);
                let row = &self.mat[k * m..(k + 1) * m];
                let mk8 = mk as u8;
                for t in col + 1..m {
                    prow[t] |= row[t] & mk8;
                }
            }
            let is_piv = ct_nonzero_mask(pidx1) & ct_eq_mask(idx, col as u32);
            let pval = sub::<P>(bv as u8, dotprod::<P>(&prow[col + 1..], &x[col + 1..m]));
            x[col] = ct_sel8(is_piv, pval as u32, fv);
            pidx1 = pidx1.wrapping_sub(is_piv & 1);
            free_pos += !is_piv & 1;
        }
        memzero(&mut b2);
        memzero(&mut prow);
    }
}
