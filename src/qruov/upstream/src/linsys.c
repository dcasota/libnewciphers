/*
 * libnewciphers: constant-time rewrite of upstream linsys.c (same outputs, bit for bit).
 *
 * Upstream LU decomposition searched pivots with data-dependent loops, swapped row pointers
 * and indexed by the secret pivot positions. This version
 *   - walks every column c = 0..m-1 (public loop) with a secret running rank i; a column
 *     whose rows i..m-1 are all zero is exactly a column upstream skips, and the first
 *     nonzero row j >= i is exactly upstream's pivot row, so the sequence of writes is
 *     identical; every row is read/written with masks (swap, normalize, eliminate);
 *   - performs all later accesses through the secret permutation / pivot columns by masked
 *     gathers and scatters over all m positions.
 * Declassified (NC_CT_DECLASSIFY), each with the reason at the call site:
 *   - the final rank (QR-UOV's analogue of UOV's "vinegar system singular -> retry" bit);
 *   - the per-salt consistency verdict when the system is rank deficient.
 */
#include <string.h>
#include "qruov.h"
#include "util.h"
#include "linsys.h"
#include "gf.h"
#include "fastop.h"
#include "nc_ct.h"

#define ROW(E, K) (&(E)->mat[(size_t)(K) * QRUOV_m])

static inline uint8_t ct_sel8(uint32_t mask, uint32_t a, uint32_t b)   /* mask ? a : b */
{
    return (uint8_t)((a & mask) | (b & ~mask));
}

void linsys_lu_decompose(uint8_t *mat, linsys_echelon *echelon)
{
    uint8_t row_i[QRUOV_m], row_j[QRUOV_m], pv[QRUOV_m];
    uint32_t rank = 0;   /* secret while the decomposition runs */

    echelon->mat = mat;
    for (int k = 0; k < QRUOV_m; k++) {
        echelon->orig[k] = (uint8_t)k;
        echelon->index[k] = 0xff;
    }
    echelon->has_consistency_cache = 0;

    for (uint32_t c = 0; c < QRUOV_m; c++) {
        /* j = first row >= rank with a nonzero entry in column c; found = all-ones if any */
        uint32_t found = 0, j = 0;
        for (uint32_t r = 0; r < QRUOV_m; r++) {
            /* barrier: stops gcc from rewriting the loop counter as (r - rank), which would make
             * the (fixed-count) loop exit test depend on the secret rank */
            uint32_t cand = gf_ct_nonzero_mask(ROW(echelon, r)[c]) & ~gf_ct_lt_mask(gf_ct_barrier(r), rank) & ~found;
            j = (r & cand) | (j & ~cand);
            found |= cand;
        }

        /* gather rows `rank` and `j` (and their original ids) */
        uint32_t oi = 0, oj = 0;
        memset(row_i, 0, sizeof(row_i));
        memset(row_j, 0, sizeof(row_j));
        for (uint32_t r = 0; r < QRUOV_m; r++) {
            const uint8_t *src = ROW(echelon, r);
            uint8_t mi = (uint8_t)gf_ct_eq_mask(r, rank), mj = (uint8_t)gf_ct_eq_mask(r, j);
            for (int k = 0; k < QRUOV_m; k++) {
                row_i[k] |= src[k] & mi;
                row_j[k] |= src[k] & mj;
            }
            oi |= echelon->orig[r] & mi;
            oj |= echelon->orig[r] & mj;
        }

        /* new pivot row = old row j: EQN(i,i) = pivot, EQN(i,k) *= pivot^-1 for k > c */
        uint8_t pivot = row_j[c];
        uint8_t inv = gf_inv(pivot);
        for (uint32_t k = 0; k < QRUOV_m; k++) {
            uint8_t v = ct_sel8(gf_ct_eq_mask(k, rank), pivot, row_j[k]);
            pv[k] = (k > c) ? gf_mul(inv, v) : v;   /* k, c public */
        }

        /* row swap (rank <-> j) + pivot row write-back, only if a pivot exists */
        for (uint32_t r = 0; r < QRUOV_m; r++) {
            uint8_t *dst = ROW(echelon, r);
            uint32_t mr = gf_ct_eq_mask(r, rank) & found;
            uint32_t mj = gf_ct_eq_mask(r, j) & found & ~mr;
            for (int k = 0; k < QRUOV_m; k++) {
                uint8_t v = ct_sel8(mj, row_i[k], dst[k]);
                dst[k] = ct_sel8(mr, pv[k], v);
            }
            uint8_t o = ct_sel8(mj, oi, echelon->orig[r]);
            echelon->orig[r] = ct_sel8(mr, oj, o);
        }

        /* eliminate column c from rows r > rank, storing the multiplier at column `rank` */
        for (uint32_t r = 0; r < QRUOV_m; r++) {
            uint8_t *dst = ROW(echelon, r);
            uint32_t mrow = found & gf_ct_lt_mask(rank, r);
            uint8_t mul = dst[c];
            uint32_t m_mul = (uint32_t)(mul ^ QRUOV_q);
            for (uint32_t k = 0; k <= c; k++) {
                dst[k] = ct_sel8(mrow & gf_ct_eq_mask(k, rank), mul, dst[k]);
            }
            for (uint32_t k = c + 1; k < QRUOV_m; k++) {
                dst[k] = ct_sel8(mrow, gf_reduce((uint32_t)dst[k] + m_mul * pv[k]), dst[k]);
            }
        }

        for (uint32_t k = 0; k < QRUOV_m; k++) {
            echelon->index[k] = ct_sel8(gf_ct_eq_mask(k, rank) & found, c, echelon->index[k]);
        }
        rank += found & 1u;
    }

    echelon->rank = (int)rank;
    /*
     * Public: the rank of the oil system. Rank deficiency is QR-UOV's counterpart of UOV's
     * "vinegar system singular -> retry" event and is inherently observable anyway: the
     * signer must try q^(m-rank) salts on average (and fails if rank < m - delta), so the
     * number of hash evaluations reveals it. Nothing else about the matrix is declassified.
     */
#if defined(NC_QRUOV_SPEC_COMPAT)
    NC_CT_DECLASSIFY(&echelon->rank, sizeof echelon->rank);
#endif
    /* Default (leak-free) mode: the rank stays secret; qruov_common_sign_solve_oil() declassifies
     * only the single bit "rank == m" and never uses a rank-deficient system. */
    secure_zero(row_i, sizeof(row_i));
    secure_zero(row_j, sizeof(row_j));
    secure_zero(pv, sizeof(pv));
}

static void linsys_build_consistency_cache(linsys_echelon *echelon)
{
    uint8_t *cache = echelon->consistency_cache;
    uint8_t pivot_inv[QRUOV_m];
    uint8_t qv[QRUOV_m];

    for (int k = 0; k < echelon->rank; k++) {
        pivot_inv[k] = gf_inv(ROW(echelon, k)[k]);
    }

    for (int h = 0; h < QRUOV_m - echelon->rank; h++) {
        int s = echelon->rank + h;
        uint8_t *row = &cache[h * QRUOV_m];
        memset(qv, 0, sizeof(qv));

        /*
         * The decomposition stores P A = L U.  For a dependent row s, this
         * builds the lower row of L^{-1} P directly in original-row order, so
         * consistency of A x = b is exactly row . b == 0.
         */
        for (int k = echelon->rank - 1; k >= 0; k--) {
            uint32_t acc = ROW(echelon, s)[k];
            for (int p = k + 1; p < echelon->rank; p++) {
                acc += (uint32_t)qv[p] * ROW(echelon, p)[k];
            }
            uint8_t tmp = gf_reduce(acc);
            qv[k] = gf_sub(0, gf_mul(tmp, pivot_inv[k]));
        }

        /* row[orig[k]] = qv[k] (k < rank), row[orig[s]] = 1: masked scatter */
        for (int t = 0; t < QRUOV_m; t++) {
            uint32_t v = gf_ct_eq_mask(echelon->orig[s], (uint32_t)t) & 1u;
            for (int k = 0; k < echelon->rank; k++) {
                v |= gf_ct_eq_mask(echelon->orig[k], (uint32_t)t) & qv[k];
            }
            row[t] = (uint8_t)v;
        }
    }

    secure_zero(qv, sizeof(qv));
    secure_zero(pivot_inv, sizeof(pivot_inv));
    echelon->has_consistency_cache = 1;
}

/*
 * Public: whether the current target is consistent with a rank-deficient system. Each salt
 * gives a fresh uniform target that is accepted with probability exactly q^-(m-rank),
 * independent of the secret system once the (public) rank is fixed; rejected targets/salts
 * are never output, so the verdict only reveals the number of retries, which timing shows
 * anyway.
 */
static int declassify_verdict(uint32_t ok_mask)
{
    int ok = (int)(ok_mask & 1u);
    NC_CT_DECLASSIFY(&ok, sizeof ok);
    return ok;
}

int linsys_check_consistency(linsys_echelon *echelon, const uint8_t *b)
{
    if (echelon->rank == QRUOV_m) return 1;
    if (!echelon->has_consistency_cache) linsys_build_consistency_cache(echelon);

    uint32_t ok = ~0u;
    for (int h = 0; h < QRUOV_m - echelon->rank; h++) {
        const uint8_t *row = &echelon->consistency_cache[h * QRUOV_m];
        ok &= ~gf_ct_nonzero_mask(fastop_dotprod(QRUOV_m, row, b));
    }
    return declassify_verdict(ok);
}

void linsys_prepare_consistency(linsys_echelon *echelon, const uint8_t *u, uint8_t *rhs)
{
    memset(rhs, 0, QRUOV_m);
    if (echelon->rank == QRUOV_m) return;
    if (!echelon->has_consistency_cache) linsys_build_consistency_cache(echelon);

    for (int h = 0; h < QRUOV_m - echelon->rank; h++) {
        const uint8_t *row = &echelon->consistency_cache[h * QRUOV_m];
        rhs[h] = fastop_dotprod(QRUOV_m, row, u);
    }
}

int linsys_check_prepared_consistency(linsys_echelon *echelon, const uint8_t *rhs, const uint8_t *t)
{
    if (echelon->rank == QRUOV_m) return 1;
    if (!echelon->has_consistency_cache) linsys_build_consistency_cache(echelon);

    uint32_t ok = ~0u;
    for (int h = 0; h < QRUOV_m - echelon->rank; h++) {
        const uint8_t *row = &echelon->consistency_cache[h * QRUOV_m];
        ok &= gf_ct_eq_mask(fastop_dotprod(QRUOV_m, row, t), rhs[h]);
    }
    return declassify_verdict(ok);
}

void linsys_sample_solution(const linsys_echelon *echelon, const uint8_t *b, const uint8_t *free_x, uint8_t *x)
{
    uint8_t b2[QRUOV_m];
    uint8_t prow[QRUOV_m];
    memset(b2, 0, sizeof(b2));

    /* forward substitution: b2[i] = (b[orig[i]] - L_i . b2) / U_ii */
    for (int i = 0; i < echelon->rank; i++) {
        uint32_t rhs = 0;
        for (int t = 0; t < QRUOV_m; t++) {
            rhs |= gf_ct_eq_mask(echelon->orig[i], (uint32_t)t) & b[t];
        }
        uint8_t tmp = gf_sub((uint8_t)rhs, fastop_dotprod((unsigned int)i, ROW(echelon, i), b2));
        b2[i] = gf_mul(tmp, gf_inv(ROW(echelon, i)[i]));
    }

    /*
     * back substitution over columns m-1..0; whether `col` is a pivot column and which
     * pivot / free variable it consumes are secret, so both candidates are computed and
     * selected with masks (rows / b2 / free_x read by masked gathers).
     */
    uint32_t pidx1 = (uint32_t)echelon->rank;   /* upstream pivot_idx + 1 */
    uint32_t free_pos = 0;
    for (int col = QRUOV_m - 1; col >= 0; col--) {
        uint32_t pidx = pidx1 - 1u;                  /* 0xffffffff when exhausted: never matches */
        uint32_t idx = 0, bv = 0, fv = 0;
        memset(prow, 0, sizeof(prow));
        for (uint32_t k = 0; k < QRUOV_m; k++) {
            uint32_t mk = gf_ct_eq_mask(k, pidx);
            idx |= echelon->index[k] & mk;
            bv |= b2[k] & mk;
            fv |= free_x[k] & gf_ct_eq_mask(k, free_pos);
            for (int t = col + 1; t < QRUOV_m; t++) {
                prow[t] |= (uint8_t)(ROW(echelon, k)[t] & mk);
            }
        }
        uint32_t is_piv = gf_ct_nonzero_mask(pidx1) & gf_ct_eq_mask(idx, (uint32_t)col);
        uint8_t pval = gf_sub((uint8_t)bv,
                              fastop_dotprod((unsigned int)(QRUOV_m - (col + 1)),
                                             &prow[col + 1], &x[col + 1]));
        x[col] = ct_sel8(is_piv, pval, fv);
        pidx1 -= is_piv & 1u;
        free_pos += ~is_piv & 1u;
    }

    secure_zero(b2, sizeof(b2));
    secure_zero(prow, sizeof(prow));
}
