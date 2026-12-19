/* ncprovider tests - shared helpers. */
#ifndef NCPROV_TEST_COMMON_H
#define NCPROV_TEST_COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#define NC_PROP  "provider=ncprovider"
#define NC_PREF  "?provider=ncprovider"
#define DEF_PROP "provider=default"

static int t_fail = 0, t_checks = 0, t_skips = 0;

#define CHECK(cond)                                                                          \
    do {                                                                                     \
        t_checks++;                                                                          \
        if (!(cond)) {                                                                       \
            t_fail++;                                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            ERR_print_errors_fp(stderr);                                                     \
        }                                                                                    \
        ERR_clear_error();                                                                   \
    } while (0)

#define SKIP(msg)                                                                            \
    do {                                                                                     \
        t_skips++;                                                                           \
        printf("SKIP: %s\n", msg);                                                           \
    } while (0)

/* Load ncprovider with the configuration parameter overlap = <overlap> (NULL: no parameter,
 * the provider decides). Parameters at load time need OpenSSL >= 3.2; older versions have
 * nothing that overlaps and the provider offers everything anyway. */
static OSSL_PROVIDER *t_load_nc(OSSL_LIB_CTX *ctx, const char *overlap)
{
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    OSSL_PARAM params[2];

    if (overlap != NULL) {
        params[0] = OSSL_PARAM_construct_utf8_string("overlap", (char *)overlap, 0);
        params[1] = OSSL_PARAM_construct_end();
        return OSSL_PROVIDER_load_ex(ctx, "ncprovider", params);
    }
#else
    (void)overlap;
#endif
    return OSSL_PROVIDER_load(ctx, "ncprovider");
}

/* A library context with the default provider and ncprovider (from moddir), all algorithms.
 * Free it with t_libctx_free(), which also unloads the providers. */
#define T_MAX_CTX 4
static struct {
    OSSL_LIB_CTX *ctx;
    OSSL_PROVIDER *def, *nc;
} t_ctxs[T_MAX_CTX];

static OSSL_LIB_CTX *t_libctx_new(const char *moddir, int with_nc, OSSL_PROVIDER **ncprov)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *def = NULL, *nc = NULL;
    int i;

    if (ctx == NULL)
        return NULL;
    if ((def = OSSL_PROVIDER_load(ctx, "default")) == NULL)
        goto err;
    if (with_nc) {
        if (!OSSL_PROVIDER_set_default_search_path(ctx, moddir))
            goto err;
        nc = t_load_nc(ctx, "on");
        if (nc == NULL)
            goto err;
        if (ncprov != NULL)
            *ncprov = nc;
    }
    for (i = 0; i < T_MAX_CTX; i++) {
        if (t_ctxs[i].ctx == NULL) {
            t_ctxs[i].ctx = ctx;
            t_ctxs[i].def = def;
            t_ctxs[i].nc = nc;
            return ctx;
        }
    }
 err:
    ERR_print_errors_fp(stderr);
    if (nc != NULL)
        OSSL_PROVIDER_unload(nc);
    if (def != NULL)
        OSSL_PROVIDER_unload(def);
    OSSL_LIB_CTX_free(ctx);
    return NULL;
}

static void t_libctx_free(OSSL_LIB_CTX *ctx)
{
    int i;

    for (i = 0; i < T_MAX_CTX; i++) {
        if (ctx != NULL && t_ctxs[i].ctx == ctx) {
            if (t_ctxs[i].nc != NULL)
                OSSL_PROVIDER_unload(t_ctxs[i].nc);
            OSSL_PROVIDER_unload(t_ctxs[i].def);
            t_ctxs[i].ctx = NULL;
        }
    }
    OSSL_LIB_CTX_free(ctx);
}

static int t_stat(OSSL_PROVIDER *prov, const char *name)
{
    int v = -1;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_int(name, &v);
    params[1] = OSSL_PARAM_construct_end();
    if (!OSSL_PROVIDER_get_params(prov, params))
        return -1;
    return v;
}

static int t_is_from(const EVP_PKEY *pkey, const char *provname)
{
    const OSSL_PROVIDER *p = pkey != NULL ? EVP_PKEY_get0_provider(pkey) : NULL;

    return p != NULL && strcmp(OSSL_PROVIDER_get0_name(p), provname) == 0;
}

static EVP_PKEY *t_keygen(OSSL_LIB_CTX *libctx, const char *alg, const char *propq)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(libctx, alg, propq);
    EVP_PKEY *pkey = NULL;

    if (pctx != NULL && EVP_PKEY_keygen_init(pctx) > 0)
        (void)EVP_PKEY_keygen(pctx, &pkey);
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

/* Does the default provider of this OpenSSL have the algorithm (keymgmt)? */
static int t_native_has(OSSL_LIB_CTX *libctx, const char *alg)
{
    EVP_KEYMGMT *km;

    ERR_set_mark();
    km = EVP_KEYMGMT_fetch(libctx, alg, DEF_PROP);
    ERR_pop_to_mark();
    EVP_KEYMGMT_free(km);
    return km != NULL;
}

static int t_summary(const char *name)
{
    printf("%s: %d checks, %d failed, %d skipped parts (OpenSSL %s)\n", name, t_checks, t_fail,
           t_skips, OpenSSL_version(OPENSSL_VERSION_STRING));
    return t_fail == 0 ? 0 : 1;
}

#endif
