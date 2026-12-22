/* ncprovider - key management (OSSL_OP_KEYMGMT) for every algorithm. */
#include "ncprov.h"

/* CMS KEMRecipientInfo (RFC 9629) for ML-KEM keys: OpenSSL 3.6 and later ask the key which
 * RecipientInfo type it supports and for the default key-derivation function. Offered, like
 * OpenSSL's own ML-KEM key management, only when the headers have the two parameter names and
 * CMS is not disabled. */
#if defined(OSSL_PKEY_PARAM_CMS_RI_TYPE) && defined(OSSL_PKEY_PARAM_CMS_KEMRI_KDF_ALGORITHM)
# include <openssl/opensslconf.h>
# ifndef OPENSSL_NO_CMS
#  include <openssl/cms.h>
#  define NCPROV_HAVE_KEMRI 1
# endif
#endif

#ifdef NCPROV_HAVE_KEMRI
/* DER AlgorithmIdentifier of id-alg-hkdf-with-sha256 (1.2.840.113549.1.9.16.3.28, RFC 8619),
 * parameters absent: SEQUENCE { OID }. The same bytes as OpenSSL's ML-KEM
 * (providers/implementations/keymgmt/ml_kem_kmgmt.c, ossl_der_oid_id_alg_hkdf_with_sha256);
 * the evp test compares them. */
static const unsigned char kemri_kdf_hkdf_sha256[] = {
    0x30, 0x0d, 0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x1c
};

static int km_is_mlkem(const NCPROV_ALG *alg)
{
    return alg->keys_alg == NC_KEYS_ALG_MLKEM_512 || alg->keys_alg == NC_KEYS_ALG_MLKEM_768
           || alg->keys_alg == NC_KEYS_ALG_MLKEM_1024;
}
#endif

typedef struct {
    NCPROV_CTX *provctx;
    const NCPROV_ALG *alg;
    int selection;
    int have_seed;
    uint8_t seed[64];
} NCPROV_GEN_CTX;

static void *km_new(void *provctx, size_t idx)
{
    return ncprov_key_new(provctx, &ncprov_algs[idx]);
}

static void km_free(void *keydata)
{
    ncprov_key_free(keydata);
}

static int km_has(const void *keydata, int selection)
{
    const NCPROV_KEY *key = keydata;

    if (key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->pk == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->sk == NULL)
        return 0;
    return 1;
}

static int km_match(const void *keydata1, const void *keydata2, int selection)
{
    const NCPROV_KEY *a = keydata1, *b = keydata2;

    if (a == NULL || b == NULL || a->alg != b->alg)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && a->pk != NULL && b->pk != NULL)
        return CRYPTO_memcmp(a->pk, b->pk, a->alg->pk_len) == 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && a->sk != NULL && b->sk != NULL)
        return CRYPTO_memcmp(a->sk, b->sk, a->alg->sk_len) == 0;
    return 0;
}

static int km_validate(const void *keydata, int selection, int checktype)
{
    (void)checktype;
    /* Everything that can be checked was checked when the key was set. */
    return km_has(keydata, selection);
}

/* ---- parameters ---- */

#ifdef OSSL_PKEY_PARAM_SECURITY_CATEGORY /* OpenSSL >= 3.6 */
# define NCPROV_KM_GETTABLE_CATEGORY OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_CATEGORY, NULL),
#else
# define NCPROV_KM_GETTABLE_CATEGORY
#endif
#define NCPROV_KM_GETTABLE_COMMON                                                            \
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),                                              \
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),                                     \
    NCPROV_KM_GETTABLE_CATEGORY                                                              \
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),                                          \
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),                               \
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),                              \
    OSSL_PARAM_octet_string(NCPROV_PKEY_PARAM_SEED, NULL, 0),                                \
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),                    \
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),

static const OSSL_PARAM km_gettable[] = {
    NCPROV_KM_GETTABLE_COMMON
    OSSL_PARAM_END
};

#ifdef NCPROV_HAVE_KEMRI
static const OSSL_PARAM km_gettable_mlkem[] = {
    NCPROV_KM_GETTABLE_COMMON
    OSSL_PARAM_int(OSSL_PKEY_PARAM_CMS_RI_TYPE, NULL),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_CMS_KEMRI_KDF_ALGORITHM, NULL, 0),
    OSSL_PARAM_END
};
#endif

static const OSSL_PARAM *km_gettable_params(size_t idx)
{
#ifdef NCPROV_HAVE_KEMRI
    if (km_is_mlkem(&ncprov_algs[idx]))
        return km_gettable_mlkem;
#else
    (void)idx;
#endif
    return km_gettable;
}

static int km_get_params(void *keydata, OSSL_PARAM params[])
{
    const NCPROV_KEY *key = keydata;
    const NCPROV_ALG *alg;
    OSSL_PARAM *p;

    if (key == NULL)
        return 0;
    alg = key->alg;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, (int)(alg->pk_len * 8)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, alg->secbits))
        return 0;
#ifdef OSSL_PKEY_PARAM_SECURITY_CATEGORY
    /* NIST post-quantum security category (EVP_PKEY_get_security_category()); the values and
     * their sources are at the algorithm table in ncprov_algs.c. With the headers of an
     * OpenSSL older than 3.6 the parameter does not exist and is not offered. */
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_CATEGORY)) != NULL
        && !OSSL_PARAM_set_int(p, alg->category))
        return 0;
#endif
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL
        && !OSSL_PARAM_set_int(p, (int)alg->out_len))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL
        && (key->pk == NULL || !OSSL_PARAM_set_octet_string(p, key->pk, alg->pk_len)))
        return 0;
    if (alg->kind == NCPROV_KIND_KEM
        && (p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) != NULL
        && (key->pk == NULL || !OSSL_PARAM_set_octet_string(p, key->pk, alg->pk_len)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY)) != NULL
        && (key->sk == NULL || !OSSL_PARAM_set_octet_string(p, key->sk, alg->sk_len)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, NCPROV_PKEY_PARAM_SEED)) != NULL
        && (key->seed == NULL || !OSSL_PARAM_set_octet_string(p, key->seed, alg->seed_len)))
        return 0;
    /* Signature schemes of this provider sign the message itself: there is no digest. */
    if (alg->kind == NCPROV_KIND_SIG
        && (p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, ""))
        return 0;
#ifdef NCPROV_HAVE_KEMRI
    /* CMS: an ML-KEM key is used through KEMRecipientInfo, by default with HKDF-SHA256 (the
     * values of OpenSSL's own ML-KEM). Not offered for the other KEMs: no CMS specification. */
    if (km_is_mlkem(alg)) {
        if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_CMS_RI_TYPE)) != NULL
            && !OSSL_PARAM_set_int(p, CMS_RECIPINFO_KEM))
            return 0;
        if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_CMS_KEMRI_KDF_ALGORITHM)) != NULL
            && !OSSL_PARAM_set_octet_string(p, kemri_kdf_hkdf_sha256,
                                            sizeof(kemri_kdf_hkdf_sha256)))
            return 0;
    }
#endif
    return 1;
}

static const OSSL_PARAM km_settable[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *km_settable_params(void *provctx)
{
    (void)provctx;
    return km_settable;
}

/* TLS: the peer's key share arrives here. Its length is checked before anything else, then
 * the share is validated (FIPS 203 encapsulation-key check, point validation): a failure
 * makes libssl send illegal_parameter. */
static int km_set_params(void *keydata, const OSSL_PARAM params[])
{
    NCPROV_KEY *key = keydata;
    const OSSL_PARAM *p;

    if (key == NULL)
        return 0;
    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p != NULL) {
        if (key->alg->kind != NCPROV_KIND_KEM || p->data_type != OSSL_PARAM_OCTET_STRING) {
            ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);
            return 0;
        }
        if (!ncprov_key_set_public(key, p->data, p->data_size))
            return 0;
    }
    return 1;
}

/* ---- generation ---- */

static void *km_gen_init(void *provctx, size_t idx, int selection, const OSSL_PARAM params[]);

static const OSSL_PARAM km_gen_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
    OSSL_PARAM_octet_string(NCPROV_PKEY_PARAM_SEED, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *km_gen_settable_params(void *genctx, void *provctx)
{
    (void)genctx;
    (void)provctx;
    return km_gen_settable;
}

static int km_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    NCPROV_GEN_CTX *gctx = genctx;
    const OSSL_PARAM *p;

    if (gctx == NULL)
        return 0;
    if (params == NULL)
        return 1;
    /* OSSL_PKEY_PARAM_GROUP_NAME (set by libssl for TLS groups) is accepted and ignored: the
     * algorithm is the group. */
    p = OSSL_PARAM_locate_const(params, NCPROV_PKEY_PARAM_SEED);
    if (p != NULL) {
        if (gctx->alg->keypair_seed == NULL || p->data_type != OSSL_PARAM_OCTET_STRING
            || p->data_size != gctx->alg->seed_len || p->data_size > sizeof(gctx->seed)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_SEED_LENGTH);
            return 0;
        }
        memcpy(gctx->seed, p->data, p->data_size);
        gctx->have_seed = 1;
    }
    return 1;
}

static void km_gen_cleanup(void *genctx)
{
    OPENSSL_clear_free(genctx, sizeof(NCPROV_GEN_CTX));
}

static void *km_gen_init(void *provctx, size_t idx, int selection, const OSSL_PARAM params[])
{
    NCPROV_GEN_CTX *gctx = OPENSSL_zalloc(sizeof(*gctx));

    if (gctx == NULL)
        return NULL;
    gctx->provctx = provctx;
    gctx->alg = &ncprov_algs[idx];
    gctx->selection = selection;
    if (!km_gen_set_params(gctx, params)) {
        km_gen_cleanup(gctx);
        return NULL;
    }
    return gctx;
}

static void *km_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg)
{
    NCPROV_GEN_CTX *gctx = genctx;
    NCPROV_KEY *key;

    (void)cb;
    (void)cbarg;
    if (gctx == NULL)
        return NULL;
    key = ncprov_key_new(gctx->provctx, gctx->alg);
    if (key == NULL)
        return NULL;
    /* Parameter generation (libssl, for the peer's share): an empty key of this type. */
    if ((gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return key;
    if (!ncprov_key_generate(key, gctx->have_seed ? gctx->seed : NULL)) {
        ncprov_key_free(key);
        return NULL;
    }
    return key;
}

/* ---- import / export ---- */

static const OSSL_PARAM km_key_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(NCPROV_PKEY_PARAM_SEED, NULL, 0),
    OSSL_PARAM_END
};
static const OSSL_PARAM km_no_types[] = { OSSL_PARAM_END };

static const OSSL_PARAM *km_imexport_types(int selection)
{
    return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0 ? km_key_types : km_no_types;
}

static int get_octets(const OSSL_PARAM params[], const char *name, const uint8_t **p, size_t *n)
{
    const OSSL_PARAM *prm = OSSL_PARAM_locate_const(params, name);

    *p = NULL;
    *n = 0;
    if (prm == NULL)
        return 1;
    if (prm->data_type != OSSL_PARAM_OCTET_STRING || prm->data == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    *p = prm->data;
    *n = prm->data_size;
    return 1;
}

static int km_import(void *keydata, int selection, const OSSL_PARAM params[])
{
    NCPROV_KEY *key = keydata;
    const uint8_t *pk = NULL, *sk = NULL, *seed = NULL;
    size_t pklen = 0, sklen = 0, seedlen = 0;

    if (key == NULL || params == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1; /* there are no domain parameters */
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0
        && !get_octets(params, OSSL_PKEY_PARAM_PUB_KEY, &pk, &pklen))
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
        && (!get_octets(params, OSSL_PKEY_PARAM_PRIV_KEY, &sk, &sklen)
            || !get_octets(params, NCPROV_PKEY_PARAM_SEED, &seed, &seedlen)))
        return 0;
    if (sk != NULL || seed != NULL)
        return ncprov_key_set_private(key, seed, seedlen, sk, sklen, pk, pklen);
    if (pk != NULL)
        return ncprov_key_set_public(key, pk, pklen);
    ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
    return 0;
}

static int km_export(void *keydata, int selection, OSSL_CALLBACK *param_cb, void *cbarg)
{
    const NCPROV_KEY *key = keydata;
    OSSL_PARAM params[4];
    size_t n = 0;

    if (key == NULL || param_cb == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->pk != NULL)
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, key->pk,
                                                        key->alg->pk_len);
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        if (key->sk != NULL)
            params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, key->sk,
                                                            key->alg->sk_len);
        if (key->seed != NULL)
            params[n++] = OSSL_PARAM_construct_octet_string(NCPROV_PKEY_PARAM_SEED, key->seed,
                                                            key->alg->seed_len);
    }
    if (n == 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    params[n] = OSSL_PARAM_construct_end();
    /* The parameters point at the key itself; nothing to wipe here. */
    return param_cb(params, cbarg);
}

static void *km_load(const void *reference, size_t reference_sz)
{
    NCPROV_KEY *key = NULL;

    if (reference == NULL || reference_sz != sizeof(key))
        return NULL;
    /* The decoder hands over its reference; take it and detach it from the decoder. */
    key = *(NCPROV_KEY **)reference;
    *(NCPROV_KEY **)reference = NULL;
    return key;
}

static void *km_dup(const void *keydata, int selection)
{
    const NCPROV_KEY *key = keydata;
    const NCPROV_ALG *alg;
    NCPROV_KEY *dup;

    if (key == NULL)
        return NULL;
    alg = key->alg;
    dup = ncprov_key_new(key->provctx, alg);
    if (dup == NULL)
        return NULL;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->pk != NULL
        && (dup->pk = OPENSSL_memdup(key->pk, alg->pk_len)) == NULL)
        goto err;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        if (key->sk != NULL && (dup->sk = ncprov_secure_dup(key->sk, alg->sk_len)) == NULL)
            goto err;
        if (key->seed != NULL
            && (dup->seed = ncprov_secure_dup(key->seed, alg->seed_len)) == NULL)
            goto err;
    }
    return dup;
 err:
    ncprov_key_free(dup);
    return NULL;
}

/* ---- one dispatch table per algorithm (only new, gen_init and gettable_params differ) ---- */

#define NCPROV_KEYMGMT(idx, id, names)                                                       \
    static void *km_new_##id(void *provctx)                                                  \
    {                                                                                        \
        return km_new(provctx, idx);                                                         \
    }                                                                                        \
    static void *km_gen_init_##id(void *provctx, int selection, const OSSL_PARAM params[])   \
    {                                                                                        \
        return km_gen_init(provctx, idx, selection, params);                                 \
    }                                                                                        \
    static const OSSL_PARAM *km_gettable_params_##id(void *provctx)                          \
    {                                                                                        \
        (void)provctx;                                                                       \
        return km_gettable_params(idx);                                                      \
    }                                                                                        \
    static const OSSL_DISPATCH km_functions_##id[] = {                                       \
        { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))km_new_##id },                              \
        { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))km_free },                                 \
        { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))km_has },                                   \
        { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))km_match },                               \
        { OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))km_validate },                         \
        { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))km_get_params },                     \
        { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))km_gettable_params_##id },      \
        { OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))km_set_params },                     \
        { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS, (void (*)(void))km_settable_params },           \
        { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))km_gen_init_##id },                    \
        { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))km_gen_set_params },             \
        { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))km_gen_settable_params },   \
        { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))km_gen },                                   \
        { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))km_gen_cleanup },                   \
        { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))km_import },                             \
        { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))km_imexport_types },               \
        { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))km_export },                             \
        { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))km_imexport_types },               \
        { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))km_load },                                 \
        { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))km_dup },                                   \
        { 0, NULL }                                                                          \
    };
NCPROV_ALL_LIST(NCPROV_KEYMGMT)

#define NCPROV_KEYMGMT_ALG(idx, id, names) { names, NCPROV_PROPERTY, km_functions_##id, NULL },
const OSSL_ALGORITHM ncprov_keymgmt_algs[] = {
    NCPROV_ALL_LIST(NCPROV_KEYMGMT_ALG)
    { NULL, NULL, NULL, NULL }
};
const OSSL_ALGORITHM ncprov_keymgmt_extra_algs[] = {
    NCPROV_EXTRA_LIST(NCPROV_KEYMGMT_ALG)
    { NULL, NULL, NULL, NULL }
};
