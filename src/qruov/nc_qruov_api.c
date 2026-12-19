/* libnewciphers - QR-UOV public API wrapper (detached signatures).
 * Compiled once per parameter set with NC_QRUOV_PS (e.g. 1q127l3_aes) and NC_QRUOV_PSU
 * (e.g. 1Q127L3_AES) plus upstream's QRUOV_PARAM_<..> / PRG_IS_AES macros.
 * sign/verify mirror upstream sign.c crypto_sign()/crypto_sign_open() (sm = sig || m), but
 * without the message copy. The KAT test checks equivalence against upstream's .rsp hashes. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "nc_qruov.h"
#include "api.h"
#include "qruov.h"
#include "qrop.h"
#include "util.h"
#include "rng.h"

#define NC_QRUOV_CAT3_(a, b, c) a##b##c
#define NC_QRUOV_CAT3(a, b, c) NC_QRUOV_CAT3_(a, b, c)
#define NC_QRUOV_FN(name) NC_QRUOV_CAT3(nc_qruov_, NC_QRUOV_PS, name)
#define NC_QRUOV_MACRO(name) NC_QRUOV_CAT3(NC_QRUOV_, NC_QRUOV_PSU, name)

_Static_assert(NC_QRUOV_MACRO(_PUBLICKEYBYTES) == CRYPTO_PUBLICKEYBYTES, "pk size mismatch");
_Static_assert(NC_QRUOV_MACRO(_SECRETKEYBYTES) == CRYPTO_SECRETKEYBYTES, "sk size mismatch");
_Static_assert(NC_QRUOV_MACRO(_BYTES) == CRYPTO_BYTES, "sig size mismatch");

int NC_QRUOV_FN(_keypair)(uint8_t *pk, uint8_t *sk) {
    if (pk == NULL || sk == NULL) return NC_ERR;
    return crypto_sign_keypair(pk, sk) == 0 ? NC_OK : NC_ERR;
}

int NC_QRUOV_FN(_sign)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk) {
    int ret = NC_ERR;
    SEED_PK seed_pk;
    SEED_SK seed_sk, seed_y, seed_r, seed_sol;
    SALT sig_r;
    SIG_S sig_s;
    if (siglen) *siglen = 0;
    if (sig == NULL || sk == NULL || (m == NULL && mlen != 0)) return NC_ERR;
    memset(seed_y, 0, sizeof(seed_y));
    memset(seed_r, 0, sizeof(seed_r));
    memset(seed_sol, 0, sizeof(seed_sol));
    memset(sig_s, 0, sizeof(sig_s));
    memcpy(seed_sk, sk, SEED_SK_LEN);
    prepare_seed_pk_from_seed(seed_pk, seed_sk);
    /* RNG failure is an error return (the seeds drawn so far are wiped at cleanup) */
    if (randombytes(seed_y, SEED_SK_LEN) != 0 || randombytes(seed_r, SEED_SK_LEN) != 0 ||
        randombytes(seed_sol, SEED_SK_LEN) != 0) goto cleanup;
    qruov_init();
#if defined(NC_QRUOV_SPEC_COMPAT)
    if (qruov_sign(seed_pk, seed_sk, seed_y, seed_r, seed_sol, m, mlen, sig_r, sig_s) != 0) goto cleanup;
#else
    /* Leak-free mode: return code 2 = the oil system for this vinegar is rank-deficient ->
     * discard the vinegar and draw a fresh one. The probability of one more round is about 1/q
     * per attempt; 64 consecutive rank-deficient draws (<= 7^-64) are treated as an RNG failure. */
    {
        int r, attempt = 0;
        while ((r = qruov_sign(seed_pk, seed_sk, seed_y, seed_r, seed_sol, m, mlen, sig_r, sig_s)) == 2) {
            if (++attempt >= 64) goto cleanup;
            if (randombytes(seed_y, SEED_SK_LEN) != 0) goto cleanup;
        }
        if (r != 0) goto cleanup;
    }
#endif
    memcpy(sig, sig_r, SALT_LEN);
    store_fq(sig + SALT_LEN, sig_s, SIG_S_COEFF_LEN);
    if (siglen) *siglen = QRUOV_SIG_LEN;
    ret = NC_OK;
cleanup:
    secure_zero(seed_sk, sizeof(seed_sk));
    secure_zero(seed_y, sizeof(seed_y));
    secure_zero(seed_r, sizeof(seed_r));
    secure_zero(seed_sol, sizeof(seed_sol));
    secure_zero(sig_s, sizeof(sig_s));
    return ret;
}

int NC_QRUOV_FN(_verify)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk) {
    SEED_PK seed_pk;
    SALT sig_r;
    SIG_S sig_s;
    if (sig == NULL || pk == NULL || (m == NULL && mlen != 0)) return NC_ERR;
    if (siglen != QRUOV_SIG_LEN) return NC_ERR;
    memcpy(seed_pk, pk, SEED_PK_LEN);
    memcpy(sig_r, sig, SALT_LEN);
    if (!load_fq_checked(sig_s, sig + SALT_LEN, SIG_S_COEFF_LEN)) return NC_ERR;
    qruov_init();
    if (!qruov_verify(seed_pk, pk + SEED_PK_LEN, m, mlen, sig_r, sig_s)) return NC_ERR;
    return NC_OK;
}
