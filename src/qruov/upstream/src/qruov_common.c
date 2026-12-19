#include "qruov_common.h"

#include <string.h>

#include "fql.h"
#include "gf.h"
#include "linsys.h"
#include "qrop.h"
#include "util.h"

static void fql_sub_V(uint8_t *dst, const uint8_t *x_V, const uint8_t *y_V)
{
    for (int i = 0; i < QRUOV_V; i++) {
        fql_sub(&dst[i * QRUOV_L], &x_V[i * QRUOV_L], &y_V[i * QRUOV_L]);
    }
}

/*
 * libnewciphers: branch-free versions (same results). In signing, sig_s is secret until it
 * is output; the canonical-sign decision is computed with masks over all coefficients.
 */
static uint32_t qruov_common_canonical_mask(const SIG_S sig_s)
{
    uint32_t done = 0, res = ~0u;   /* all-zero vector is canonical */
    for (int i = 0; i < SIG_S_COEFF_LEN; i++) {
        uint32_t a = sig_s[i];
        uint32_t nz = gf_ct_nonzero_mask(a);
        uint32_t take = nz & ~done;
        uint32_t le = ~gf_ct_lt_mask((QRUOV_q - 1) / 2, a);   /* a <= (q-1)/2 */
        res = (res & ~take) | (le & take);
        done |= nz;
    }
    return res;
}

int qruov_common_is_canonical_s(const SIG_S sig_s)
{
    return (int)(qruov_common_canonical_mask(sig_s) & 1u);
}

void qruov_common_canonicalize_s(SIG_S sig_s)
{
    uint32_t neg = ~qruov_common_canonical_mask(sig_s);
    for (int i = 0; i < SIG_S_COEFF_LEN; i++) {
        uint32_t a = sig_s[i];
        uint32_t m = neg & gf_ct_nonzero_mask(a);
        sig_s[i] = (uint8_t)((((uint32_t)QRUOV_q - a) & m) | (a & ~m));
    }
}

static void sign_build_system(uint8_t eqn_out[QRUOV_m * QRUOV_m],
                              uint8_t u_out[QRUOV_m],
                              const uint8_t sdt[QRUOV_M * QRUOV_V * QRUOV_L],
                              const uint8_t y[QRUOV_V * QRUOV_L],
                              const SEED_PK seed_pk, qruov_ws *ws)
{
    const int perm0 = QRUOV_perm(0);
    prg pk_prg;
    uint8_t pi1_y[QRUOV_V * QRUOV_L];
    uint8_t y_pi1_y[QRUOV_L];
    uint8_t y_pi1_sd[QRUOV_M * QRUOV_L];
    uint8_t y_pi2[QRUOV_M * QRUOV_L];
    uint8_t y_fi2[QRUOV_M * QRUOV_L];
    prg_init(&pk_prg, seed_pk);
    for (int eq = 0; eq < QRUOV_m; eq++) {
        uint8_t *pi1 = ws->pi1;   /* libnewciphers: heap, see qruov_ws */
        uint8_t pi2t[QRUOV_M * QRUOV_V * QRUOV_L];
        prepare_pi1_from_prg(pi1, &pk_prg, (uint16_t)eq, ws->pi1_coeffs);
        prepare_pi2t_from_prg(pi2t, &pk_prg, (uint16_t)eq);
        fql_mul_VxV_V(pi1_y, pi1, y);
        fql_dot_V(y_pi1_y, y, pi1_y);
        fql_mul_MxV_V(y_pi1_sd, sdt, pi1_y);
        fql_mul_MxV_V(y_pi2, pi2t, y);
        fql_sub_M(y_fi2, y_pi2, y_pi1_sd);
        fql_add_M(y_fi2, y_fi2, y_fi2);
        fql_perm_M(&eqn_out[eq * QRUOV_m], y_fi2);
        u_out[eq] = y_pi1_y[perm0];
    }
    prg_free(&pk_prg);
    secure_zero(y_fi2, sizeof(y_fi2));
    secure_zero(y_pi2, sizeof(y_pi2));
    secure_zero(y_pi1_sd, sizeof(y_pi1_sd));
    secure_zero(y_pi1_y, sizeof(y_pi1_y));
    secure_zero(pi1_y, sizeof(pi1_y));
}

void qruov_common_sig_s(SIG_S sig_s,
                        const uint8_t sd[QRUOV_tau_n2],
                        const uint8_t y[QRUOV_V * QRUOV_L],
                        const uint8_t oil[QRUOV_m])
{
    uint8_t sd_o[QRUOV_V * QRUOV_L];
    fql_mul_VxM_M(sd_o, sd, oil);
    fql_sub_V(sig_s, y, sd_o);
    memcpy(&sig_s[QRUOV_V * QRUOV_L], oil, QRUOV_M * QRUOV_L);
    qruov_common_canonicalize_s(sig_s);
    secure_zero(sd_o, sizeof(sd_o));
}

int qruov_common_sign_solve_oil(uint8_t oil_out[QRUOV_m], SALT sig_r_out,
                                uint8_t eqn[QRUOV_m * QRUOV_m],
                                const uint8_t u[QRUOV_m],
                                const SEED_PK seed_pk, const SEED_SK seed_r,
                                const SEED_SK seed_sol, const uint8_t *msg,
                                size_t msg_len)
{
    int ret = 1;
    uint8_t mu[64];
    compute_mu(mu, seed_pk, msg, msg_len);
    uint8_t free_oil[QRUOV_m];
    prepare_sol_from_seed(free_oil, seed_sol);
    uint8_t t[QRUOV_m];
    uint8_t rhs[QRUOV_m];
    uint8_t consistency_rhs[QRUOV_m];
    linsys_echelon echelon;
    linsys_lu_decompose(eqn, &echelon);
#if !defined(NC_QRUOV_SPEC_COMPAT)
    /*
     * libnewciphers leak-free mode (deviation from the QR-UOV round-3 signing procedure).
     * Upstream continues with a rank-deficient oil system and searches for a salt whose target
     * is consistent with it; the rank and the number of salts tried are then visible through
     * timing, and the published signature is tied to a rank-deficient (secret) system.
     * Here a rank-deficient system is never used: only the bit "rank == m" is made public, and
     * on 0 the caller discards the vinegar and samples a fresh one (as UOV does when its
     * vinegar system is singular). Discarded vinegar is never output. With full rank the first
     * salt is always consistent, so no salt-dependent check remains. Signatures are ordinary
     * QR-UOV signatures and verify with the unchanged (spec) verifier.
     */
    {
        uint32_t full = gf_ct_eq_mask((uint32_t)echelon.rank, (uint32_t)QRUOV_m) & 1u;
        NC_CT_DECLASSIFY(&full, sizeof full);
        if (!full) {
            ret = 2; /* NC_QRUOV_RESAMPLE_VINEGAR */
            goto cleanup_nostream;
        }
        echelon.rank = QRUOV_m; /* now public: equal to the constant m */
    }
#endif
    int rank = echelon.rank;
    if (rank < QRUOV_m - QRUOV_delta) {
        goto cleanup;
    }
    if (rank < QRUOV_m) {
        linsys_prepare_consistency(&echelon, u, consistency_rhs);
    }
    shake256 r_stream;
    shake256_init(&r_stream);
    shake256_update(&r_stream, seed_r, SEED_SK_LEN);
    for (;;) {
        shake256_squeeze(&r_stream, sig_r_out, SALT_LEN);
        compute_hash(t, mu, sig_r_out);
        if (rank == QRUOV_m || linsys_check_prepared_consistency(&echelon, consistency_rhs, t)) {
            for (int i = 0; i < QRUOV_m; i++) rhs[i] = gf_sub(t[i], u[i]);
            linsys_sample_solution(&echelon, rhs, free_oil, oil_out);
            ret = 0;
            break;
        }
    }
    shake256_free(&r_stream);
cleanup:
#if !defined(NC_QRUOV_SPEC_COMPAT)
cleanup_nostream:
#endif
    secure_zero(consistency_rhs, sizeof(consistency_rhs));
    secure_zero(rhs, sizeof(rhs));
    secure_zero(t, sizeof(t));
    secure_zero(&echelon, sizeof(echelon));
    secure_zero(free_oil, sizeof(free_oil));
    secure_zero(mu, sizeof(mu));
    return ret;
}

int qruov_common_sign_scalar(const SEED_PK seed_pk, const SEED_SK seed_sk,
                             const SEED_SK seed_y, const SEED_SK seed_r,
                             const SEED_SK seed_sol, const uint8_t msg[],
                             size_t msg_len, SALT sig_r, SIG_S sig_s)
{
    uint8_t sd[QRUOV_tau_n2];
    uint8_t sdt[QRUOV_M * QRUOV_V * QRUOV_L];
    uint8_t y[QRUOV_V * QRUOV_L];   // vinegar
    uint8_t eqn[QRUOV_m * QRUOV_m]; // L
    uint8_t u[QRUOV_m];
    qruov_ws ws;
    if (qruov_ws_alloc(&ws) != 0) {
        return -1;   /* libnewciphers: out of memory is an error return */
    }
    prepare_sd_from_seed(sd, seed_sk, ws.work);
    prepare_sdt_from_sd(sdt, sd);
    prepare_y_from_seed(y, seed_y);
    sign_build_system(eqn, u, sdt, y, seed_pk, &ws);
    qruov_ws_free(&ws);
    uint8_t oil[QRUOV_m];
    int ret = qruov_common_sign_solve_oil(oil, sig_r, eqn, u, seed_pk, seed_r,
                                          seed_sol, msg, msg_len);
    if (ret == 0) {
        qruov_common_sig_s(sig_s, sd, y, oil);
    }
    secure_zero(oil, sizeof(oil));
    secure_zero(y, sizeof(y));
    secure_zero(u, sizeof(u));
    secure_zero(sd, sizeof(sd));
    secure_zero(sdt, sizeof(sdt));
    secure_zero(eqn, sizeof(eqn));
    return ret;
}
