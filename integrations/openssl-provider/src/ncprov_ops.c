/* ncprovider - key encapsulation (OSSL_OP_KEM) and signatures (OSSL_OP_SIGNATURE). */
#include "ncprov.h"

/* ==== KEM ================================================================================== */

typedef struct {
    NCPROV_CTX *provctx;
    NCPROV_KEY *key;
} NCPROV_KEM_CTX;

static void *kem_newctx(void *provctx)
{
    NCPROV_KEM_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx != NULL)
        ctx->provctx = provctx;
    return ctx;
}

static void kem_freectx(void *vctx)
{
    NCPROV_KEM_CTX *ctx = vctx;

    if (ctx == NULL)
        return;
    ncprov_key_free(ctx->key);
    OPENSSL_free(ctx);
}

static int kem_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    NCPROV_KEM_CTX *ctx = vctx;
    NCPROV_KEY *key = vkey;

    (void)params;
    if (ctx == NULL || key == NULL || key->alg->kind != NCPROV_KIND_KEM) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        return 0;
    }
    if (!ncprov_key_up_ref(key))
        return 0;
    ncprov_key_free(ctx->key);
    ctx->key = key;
    return 1;
}

static int kem_encapsulate(void *vctx, unsigned char *out, size_t *outlen,
                           unsigned char *secret, size_t *secretlen)
{
    NCPROV_KEM_CTX *ctx = vctx;
    const NCPROV_ALG *alg;

    if (ctx == NULL || ctx->key == NULL || ctx->key->pk == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    alg = ctx->key->alg;
    if (out == NULL) {
        if (outlen != NULL)
            *outlen = alg->out_len;
        if (secretlen != NULL)
            *secretlen = alg->ss_len;
        return 1;
    }
    if (secret == NULL || outlen == NULL || secretlen == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (*outlen < alg->out_len || *secretlen < alg->ss_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }
    if (alg->encaps(out, secret, ctx->key->pk) != 0) {
        /* peer's public value rejected (public verdict) or RNG failure: no partial output */
        OPENSSL_cleanse(out, alg->out_len);
        OPENSSL_cleanse(secret, alg->ss_len);
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        return 0;
    }
    *outlen = alg->out_len;
    *secretlen = alg->ss_len;
    ncprov_count(ctx->provctx, NCPROV_STAT_ENCAPS);
    return 1;
}

static int kem_decapsulate(void *vctx, unsigned char *out, size_t *outlen,
                           const unsigned char *in, size_t inlen)
{
    NCPROV_KEM_CTX *ctx = vctx;
    const NCPROV_ALG *alg;

    if (ctx == NULL || ctx->key == NULL || ctx->key->sk == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    alg = ctx->key->alg;
    if (out == NULL) {
        if (outlen != NULL)
            *outlen = alg->ss_len;
        return 1;
    }
    if (outlen == NULL || in == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    /* The ciphertext comes from the peer: the library function takes exactly out_len bytes. */
    if (inlen != alg->out_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_LENGTH);
        return 0;
    }
    if (*outlen < alg->ss_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }
    if (alg->decaps(out, in, ctx->key->sk) != 0) {
        OPENSSL_cleanse(out, alg->ss_len);
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_DECRYPT);
        return 0;
    }
    *outlen = alg->ss_len;
    ncprov_count(ctx->provctx, NCPROV_STAT_DECAPS);
    return 1;
}

const OSSL_DISPATCH ncprov_kem_functions[] = {
    { OSSL_FUNC_KEM_NEWCTX, (void (*)(void))kem_newctx },
    { OSSL_FUNC_KEM_FREECTX, (void (*)(void))kem_freectx },
    { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (void (*)(void))kem_init },
    { OSSL_FUNC_KEM_ENCAPSULATE, (void (*)(void))kem_encapsulate },
    { OSSL_FUNC_KEM_DECAPSULATE_INIT, (void (*)(void))kem_init },
    { OSSL_FUNC_KEM_DECAPSULATE, (void (*)(void))kem_decapsulate },
    { 0, NULL }
};

#define NCPROV_KEM_ALG(idx, id, names) { names, NCPROV_PROPERTY, ncprov_kem_functions, NULL },
const OSSL_ALGORITHM ncprov_kem_algs[] = {
    NCPROV_KEM_LIST(NCPROV_KEM_ALG)
    { NULL, NULL, NULL, NULL }
};
const OSSL_ALGORITHM ncprov_kem_extra_algs[] = {
    NCPROV_EXTRA_LIST(NCPROV_KEM_ALG)
    { NULL, NULL, NULL, NULL }
};

/* ==== signatures =========================================================================== */

#define NCPROV_SIG_CTX_MAX 255         /* FIPS 204 / FIPS 205 context string */
#define NCPROV_SIG_MSG_MAX ((size_t)1 << 30) /* bound of the buffered streaming interface */

typedef struct {
    NCPROV_CTX *provctx;
    NCPROV_KEY *key;
    uint8_t ctxstr[NCPROV_SIG_CTX_MAX];
    size_t ctxlen;
    int deterministic;
    /* message buffer of the update/final interface: the schemes sign the whole message, there
     * is no digest to carry the state */
    uint8_t *msg;
    size_t msglen, msgcap;
} NCPROV_SIG_CTX;

static void *sig_newctx(void *provctx, const char *propq)
{
    NCPROV_SIG_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    (void)propq;
    if (ctx != NULL)
        ctx->provctx = provctx;
    return ctx;
}

static void sig_reset_msg(NCPROV_SIG_CTX *ctx)
{
    OPENSSL_clear_free(ctx->msg, ctx->msgcap);
    ctx->msg = NULL;
    ctx->msglen = ctx->msgcap = 0;
}

static void sig_freectx(void *vctx)
{
    NCPROV_SIG_CTX *ctx = vctx;

    if (ctx == NULL)
        return;
    sig_reset_msg(ctx);
    ncprov_key_free(ctx->key);
    OPENSSL_free(ctx);
}

static void *sig_dupctx(void *vctx)
{
    NCPROV_SIG_CTX *src = vctx, *dst;

    if (src == NULL)
        return NULL;
    dst = OPENSSL_memdup(src, sizeof(*src));
    if (dst == NULL)
        return NULL;
    dst->msg = NULL;
    dst->key = NULL;
    if (src->msg != NULL && (dst->msg = OPENSSL_memdup(src->msg, src->msgcap)) == NULL)
        goto err;
    if (src->key != NULL) {
        if (!ncprov_key_up_ref(src->key))
            goto err;
        dst->key = src->key;
    }
    return dst;
 err:
    OPENSSL_clear_free(dst->msg, dst->msgcap);
    OPENSSL_free(dst);
    return NULL;
}

static int sig_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    NCPROV_SIG_CTX *ctx = vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return 0;
    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING);
    if (p != NULL) {
        if (p->data_type != OSSL_PARAM_OCTET_STRING || p->data_size > NCPROV_SIG_CTX_MAX
            || (p->data == NULL && p->data_size != 0)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DATA);
            return 0;
        }
        if (p->data_size != 0)
            memcpy(ctx->ctxstr, p->data, p->data_size);
        ctx->ctxlen = p->data_size;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DETERMINISTIC);
    if (p != NULL && !OSSL_PARAM_get_int(p, &ctx->deterministic))
        return 0;
    return 1;
}

static const OSSL_PARAM sig_settable[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
    OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *sig_settable_ctx_params(void *vctx, void *provctx)
{
    (void)vctx;
    (void)provctx;
    return sig_settable;
}

static const OSSL_PARAM sig_gettable[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *sig_gettable_ctx_params(void *vctx, void *provctx)
{
    (void)vctx;
    (void)provctx;
    return sig_gettable;
}

/* X.509: the AlgorithmIdentifier that goes into certificates and requests. */
static int sig_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    NCPROV_SIG_CTX *ctx = vctx;
    OSSL_PARAM *p;
    uint8_t aid[32];
    size_t aidlen = 0;

    if (ctx == NULL)
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);
    if (p != NULL) {
        if (ctx->key == NULL || !ncprov_algorithm_id(ctx->key->alg, aid, sizeof(aid), &aidlen)
            || !OSSL_PARAM_set_octet_string(p, aid, aidlen))
            return 0;
    }
    return 1;
}

static int sig_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    NCPROV_SIG_CTX *ctx = vctx;
    NCPROV_KEY *key = vkey;

    if (ctx == NULL)
        return 0;
    if (key != NULL) {
        if (key->alg->kind != NCPROV_KIND_SIG) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
            return 0;
        }
        if (!ncprov_key_up_ref(key))
            return 0;
        ncprov_key_free(ctx->key);
        ctx->key = key;
    } else if (ctx->key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NO_KEY_SET);
        return 0;
    }
    sig_reset_msg(ctx);
    return sig_set_ctx_params(ctx, params);
}

static int sig_digest_init(void *vctx, const char *mdname, void *vkey, const OSSL_PARAM params[])
{
    /* The schemes hash internally; an external digest cannot be combined with them here. */
    if (mdname != NULL && mdname[0] != '\0') {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST);
        return 0;
    }
    return sig_init(vctx, vkey, params);
}

static int sig_sign(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize,
                    const unsigned char *tbs, size_t tbslen)
{
    NCPROV_SIG_CTX *ctx = vctx;
    const NCPROV_ALG *alg;
    size_t len = 0;
    int rc;

    if (ctx == NULL || ctx->key == NULL || ctx->key->sk == NULL || siglen == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    alg = ctx->key->alg;
    if (sig == NULL) {
        *siglen = alg->out_len;
        return 1;
    }
    if (sigsize < alg->out_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }
    rc = (ctx->deterministic ? alg->sign_det : alg->sign)(sig, &len, tbs, tbslen, ctx->ctxstr,
                                                          ctx->ctxlen, ctx->key->sk);
    if (rc != 0 || len != alg->out_len) {
        OPENSSL_cleanse(sig, alg->out_len);
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SIGN);
        return 0;
    }
    *siglen = len;
    ncprov_count(ctx->provctx, NCPROV_STAT_SIGN);
    return 1;
}

static int sig_verify(void *vctx, const unsigned char *sig, size_t siglen,
                      const unsigned char *tbs, size_t tbslen)
{
    NCPROV_SIG_CTX *ctx = vctx;
    const NCPROV_ALG *alg;

    if (ctx == NULL || ctx->key == NULL || ctx->key->pk == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    alg = ctx->key->alg;
    if (sig == NULL || siglen != alg->out_len)
        return 0;
    if (alg->verify(sig, siglen, tbs, tbslen, ctx->ctxstr, ctx->ctxlen, ctx->key->pk) != 0)
        return 0;
    ncprov_count(ctx->provctx, NCPROV_STAT_VERIFY);
    return 1;
}

static int sig_update(void *vctx, const unsigned char *data, size_t datalen)
{
    NCPROV_SIG_CTX *ctx = vctx;

    if (ctx == NULL)
        return 0;
    if (datalen == 0)
        return 1;
    if (data == NULL || datalen > NCPROV_SIG_MSG_MAX - ctx->msglen) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DATA);
        return 0;
    }
    if (ctx->msglen + datalen > ctx->msgcap) {
        size_t cap = ctx->msgcap < 1024 ? 1024 : ctx->msgcap;
        uint8_t *tmp;

        while (cap < ctx->msglen + datalen)
            cap *= 2;
        tmp = OPENSSL_clear_realloc(ctx->msg, ctx->msgcap, cap);
        if (tmp == NULL)
            return 0;
        ctx->msg = tmp;
        ctx->msgcap = cap;
    }
    memcpy(ctx->msg + ctx->msglen, data, datalen);
    ctx->msglen += datalen;
    return 1;
}

static int sig_digest_sign_final(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize)
{
    NCPROV_SIG_CTX *ctx = vctx;

    if (ctx == NULL)
        return 0;
    return sig_sign(ctx, sig, siglen, sigsize, ctx->msg, ctx->msglen);
}

static int sig_digest_verify_final(void *vctx, const unsigned char *sig, size_t siglen)
{
    NCPROV_SIG_CTX *ctx = vctx;

    if (ctx == NULL)
        return 0;
    return sig_verify(ctx, sig, siglen, ctx->msg, ctx->msglen);
}

const OSSL_DISPATCH ncprov_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))sig_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))sig_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))sig_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))sig_init },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))sig_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))sig_init },
    { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))sig_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))sig_digest_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (void (*)(void))sig_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (void (*)(void))sig_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))sig_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))sig_digest_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (void (*)(void))sig_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (void (*)(void))sig_digest_verify_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))sig_verify },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))sig_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))sig_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))sig_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))sig_settable_ctx_params },
    { 0, NULL }
};

#define NCPROV_SIG_ALG(idx, id, names) \
    { names, NCPROV_PROPERTY, ncprov_signature_functions, NULL },
const OSSL_ALGORITHM ncprov_signature_algs[] = {
    NCPROV_SIG_LIST(NCPROV_SIG_ALG)
    { NULL, NULL, NULL, NULL }
};
