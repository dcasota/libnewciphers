/* ncprovider - OpenSSL 3 provider that exposes libnewciphers through the EVP API and in
 * TLS 1.3 / DTLS 1.3: provider entry point, parameters, capabilities, object identifiers.
 *
 * State: one NCPROV_CTX per loaded provider instance (per library context). There is no
 * global mutable state in the provider; libnewciphers has none either.
 */
#include "ncprov.h"

#include <stdlib.h>

#include <openssl/objects.h>
#include <openssl/prov_ssl.h>

#ifndef NCPROV_BUILDINFO
# define NCPROV_BUILDINFO "libnewciphers"
#endif

void ncprov_count(NCPROV_CTX *ctx, int which)
{
    int r;

    if (ctx != NULL && which >= 0 && which < NCPROV_STAT_COUNT)
        (void)CRYPTO_atomic_add(&ctx->stat[which], 1, &r, ctx->lock);
}

static int ncprov_stat(NCPROV_CTX *ctx, int which)
{
    int r = 0;

    (void)CRYPTO_atomic_add(&ctx->stat[which], 0, &r, ctx->lock);
    return r;
}

/* ---- provider parameters ---- */

static const OSSL_PARAM ncprov_param_types[] = {
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_BUILDINFO, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_STATUS, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_DEFN(NCPROV_PARAM_OVERLAP, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_DEFN(NCPROV_PARAM_STAT_KEYGEN, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_DEFN(NCPROV_PARAM_STAT_ENCAPS, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_DEFN(NCPROV_PARAM_STAT_DECAPS, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_DEFN(NCPROV_PARAM_STAT_SIGN, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_DEFN(NCPROV_PARAM_STAT_VERIFY, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *ncprov_gettable_params(void *provctx)
{
    (void)provctx;
    return ncprov_param_types;
}

static int ncprov_get_params(void *provctx, OSSL_PARAM params[])
{
    static const char *const stat_names[NCPROV_STAT_COUNT] = {
        NCPROV_PARAM_STAT_KEYGEN, NCPROV_PARAM_STAT_ENCAPS, NCPROV_PARAM_STAT_DECAPS,
        NCPROV_PARAM_STAT_SIGN, NCPROV_PARAM_STAT_VERIFY
    };
    NCPROV_CTX *ctx = provctx;
    OSSL_PARAM *p;
    int i;

    if (ctx == NULL)
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME)) != NULL
        && !OSSL_PARAM_set_utf8_ptr(p, NCPROV_FULLNAME))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION)) != NULL
        && !OSSL_PARAM_set_utf8_ptr(p, NCPROV_VERSION))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO)) != NULL
        && !OSSL_PARAM_set_utf8_ptr(p, NCPROV_VERSION " (" NCPROV_BUILDINFO ")"))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS)) != NULL
        && !OSSL_PARAM_set_int(p, 1))
        return 0;
    if ((p = OSSL_PARAM_locate(params, NCPROV_PARAM_OVERLAP)) != NULL
        && !OSSL_PARAM_set_int(p, ctx->overlap))
        return 0;
    for (i = 0; i < NCPROV_STAT_COUNT; i++) {
        if ((p = OSSL_PARAM_locate(params, stat_names[i])) != NULL
            && !OSSL_PARAM_set_int(p, ncprov_stat(ctx, i)))
            return 0;
    }
    return 1;
}

/* ---- algorithms ---- */

static const OSSL_ALGORITHM *ncprov_query(void *provctx, int operation_id, int *no_cache)
{
    const NCPROV_CTX *ctx = provctx;
    int all = ctx != NULL && ctx->overlap;

    if (no_cache != NULL)
        *no_cache = 0;
    /* Without "overlap" only HQC and X-Wing exist: no signature scheme, and nothing that
     * has a standard encoding, so no encoders or decoders either. */
    switch (operation_id) {
    case OSSL_OP_KEYMGMT:
        return all ? ncprov_keymgmt_algs : ncprov_keymgmt_extra_algs;
    case OSSL_OP_KEM:
        return all ? ncprov_kem_algs : ncprov_kem_extra_algs;
    case OSSL_OP_SIGNATURE:
        return all ? ncprov_signature_algs : NULL;
    case OSSL_OP_ENCODER:
        return all ? ncprov_encoder_algs : NULL;
    case OSSL_OP_DECODER:
        return all ? ncprov_decoder_algs : NULL;
    default:
        return NULL;
    }
}

/* ---- capabilities: TLS 1.3 groups (RFC 10024) and signature algorithms ---- */

typedef struct {
    unsigned int id;        /* IANA TLS Supported Groups / SignatureScheme code point */
    unsigned int secbits;
    int min_tls, max_tls, min_dtls, max_dtls;
    unsigned int is_kem;
} NCPROV_TLS_CONST;

/* TLS: 1.3 only (max 0 = no upper bound).
 * DTLS: 1.3 only, where the OpenSSL the module is built for knows that version, i.e. where
 * <openssl/prov_ssl.h> defines DTLS1_3_VERSION (OpenSSL 4.1 and later). These are the values
 * OpenSSL 4.1 registers for its own X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024
 * and ML-DSA entries (providers/common/capabilities.c). With older headers the entries stay
 * "never in DTLS" (-1): those versions have no DTLS 1.3, and KEM groups and these signature
 * algorithms do not exist in DTLS 1.2. */
#ifdef DTLS1_3_VERSION
# define NCPROV_MIN_DTLS DTLS1_3_VERSION
# define NCPROV_MAX_DTLS 0
#else
# define NCPROV_MIN_DTLS (-1)
# define NCPROV_MAX_DTLS (-1)
#endif

static const NCPROV_TLS_CONST tls_group_const[3] = {
    { 0x11EC, 192, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 1 }, /* X25519MLKEM768 */
    { 0x11EB, 192, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 1 }, /* SecP256r1MLKEM768 */
    { 0x11ED, 256, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 1 }, /* SecP384r1MLKEM1024 */
};

#define NCPROV_TLS_GROUP(name, i)                                                            \
    {                                                                                        \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME, name, sizeof(name)),          \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME_INTERNAL, name, sizeof(name)), \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_ALG, name, sizeof(name)),           \
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_ID,                                        \
                        (unsigned int *)&tls_group_const[i].id),                             \
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_SECURITY_BITS,                             \
                        (unsigned int *)&tls_group_const[i].secbits),                        \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_TLS, (int *)&tls_group_const[i].min_tls), \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_TLS, (int *)&tls_group_const[i].max_tls), \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_DTLS,                                   \
                       (int *)&tls_group_const[i].min_dtls),                                 \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_DTLS,                                   \
                       (int *)&tls_group_const[i].max_dtls),                                 \
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_IS_KEM,                                    \
                        (unsigned int *)&tls_group_const[i].is_kem),                         \
        OSSL_PARAM_END                                                                       \
    }

static const OSSL_PARAM tls_group_params[3][11] = {
    NCPROV_TLS_GROUP("X25519MLKEM768", 0),
    NCPROV_TLS_GROUP("SecP256r1MLKEM768", 1),
    NCPROV_TLS_GROUP("SecP384r1MLKEM1024", 2),
};

#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME /* OpenSSL >= 3.2 */
/* ML-DSA in TLS 1.3: SignatureScheme code points mldsa44 0x0904, mldsa65 0x0905,
 * mldsa87 0x0906 (the values OpenSSL 3.5 uses for its own ML-DSA).
 *
 * SLH-DSA in TLS 1.3: the twelve SignatureScheme code points 0x0911 .. 0x091C of
 * draft-reddy-tls-slhdsa-02 ("Use of SLH-DSA in TLS 1.3", 18 November 2025, an individual
 * Internet-Draft that expired on 22 May 2026), Section 3 and Section 6. They are in the IANA
 * "TLS SignatureScheme" registry (Recommended: N, reference draft-reddy-tls-slhdsa-01; seen
 * 2026-12-20) and are the values of OpenSSL 4.1 (include/internal/tlssigalgs.h,
 * TLSEXT_SIGALG_slhdsa_*, and providers/common/capabilities.c; added by OpenSSL commit
 * 4a08aa1346). PROVISIONAL: not an RFC; the names and values follow the draft and may change
 * with it. The signature is the pure variant with an empty context string over the TLS 1.3
 * CertificateVerify content (RFC 8446 Sec. 4.4.3); the draft forbids the schemes in TLS 1.2.
 * Names, object identifiers and security bits are those of OpenSSL 4.1's own entries. */
#define NCPROV_TLS_SIGALG_COUNT 15
static const NCPROV_TLS_CONST tls_sigalg_const[NCPROV_TLS_SIGALG_COUNT] = {
    { 0x0904, 128, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* mldsa44 */
    { 0x0905, 192, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* mldsa65 */
    { 0x0906, 256, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* mldsa87 */
    { 0x0911, 128, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_sha2_128s */
    { 0x0912, 128, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_sha2_128f */
    { 0x0913, 192, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_sha2_192s */
    { 0x0914, 192, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_sha2_192f */
    { 0x0915, 256, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_sha2_256s */
    { 0x0916, 256, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_sha2_256f */
    { 0x0917, 128, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_shake_128s */
    { 0x0918, 128, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_shake_128f */
    { 0x0919, 192, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_shake_192s */
    { 0x091A, 192, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_shake_192f */
    { 0x091B, 256, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_shake_256s */
    { 0x091C, 256, TLS1_3_VERSION, 0, NCPROV_MIN_DTLS, NCPROV_MAX_DTLS, 0 }, /* slhdsa_shake_256f */
};

/* The DTLS range of a signature algorithm is an optional part of the capability (libssl
 * takes "not in DTLS" when it is absent). It is only given where it says something else. */
# if defined(DTLS1_3_VERSION) && defined(OSSL_CAPABILITY_TLS_SIGALG_MIN_DTLS)
#  define NCPROV_TLS_SIGALG_DTLS(i)                                                           \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_DTLS,                                  \
                       (int *)&tls_sigalg_const[i].min_dtls),                                \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_DTLS,                                  \
                       (int *)&tls_sigalg_const[i].max_dtls),
# else
#  define NCPROV_TLS_SIGALG_DTLS(i)
# endif

# define NCPROV_TLS_SIGALG(iana, name, oid, i)                                               \
    {                                                                                        \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME, iana, sizeof(iana)),    \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_NAME, name, sizeof(name)),         \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_OID, oid, sizeof(oid)),            \
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT,                               \
                        (unsigned int *)&tls_sigalg_const[i].id),                            \
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_SECURITY_BITS,                            \
                        (unsigned int *)&tls_sigalg_const[i].secbits),                       \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_TLS,                                   \
                       (int *)&tls_sigalg_const[i].min_tls),                                 \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_TLS,                                   \
                       (int *)&tls_sigalg_const[i].max_tls),                                 \
        NCPROV_TLS_SIGALG_DTLS(i)                                                            \
        OSSL_PARAM_END                                                                       \
    }

static const OSSL_PARAM tls_sigalg_params[NCPROV_TLS_SIGALG_COUNT][10] = {
    NCPROV_TLS_SIGALG("mldsa44", "ML-DSA-44", "2.16.840.1.101.3.4.3.17", 0),
    NCPROV_TLS_SIGALG("mldsa65", "ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1),
    NCPROV_TLS_SIGALG("mldsa87", "ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2),
    NCPROV_TLS_SIGALG("slhdsa_sha2_128s", "SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", 3),
    NCPROV_TLS_SIGALG("slhdsa_sha2_128f", "SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.21", 4),
    NCPROV_TLS_SIGALG("slhdsa_sha2_192s", "SLH-DSA-SHA2-192s", "2.16.840.1.101.3.4.3.22", 5),
    NCPROV_TLS_SIGALG("slhdsa_sha2_192f", "SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.23", 6),
    NCPROV_TLS_SIGALG("slhdsa_sha2_256s", "SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.24", 7),
    NCPROV_TLS_SIGALG("slhdsa_sha2_256f", "SLH-DSA-SHA2-256f", "2.16.840.1.101.3.4.3.25", 8),
    NCPROV_TLS_SIGALG("slhdsa_shake_128s", "SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.26", 9),
    NCPROV_TLS_SIGALG("slhdsa_shake_128f", "SLH-DSA-SHAKE-128f", "2.16.840.1.101.3.4.3.27", 10),
    NCPROV_TLS_SIGALG("slhdsa_shake_192s", "SLH-DSA-SHAKE-192s", "2.16.840.1.101.3.4.3.28", 11),
    NCPROV_TLS_SIGALG("slhdsa_shake_192f", "SLH-DSA-SHAKE-192f", "2.16.840.1.101.3.4.3.29", 12),
    NCPROV_TLS_SIGALG("slhdsa_shake_256s", "SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.30", 13),
    NCPROV_TLS_SIGALG("slhdsa_shake_256f", "SLH-DSA-SHAKE-256f", "2.16.840.1.101.3.4.3.31", 14),
};
#endif

int ncprov_get_capabilities(void *provctx, const char *capability, OSSL_CALLBACK *cb, void *arg)
{
    const NCPROV_CTX *ctx = provctx;
    size_t i;

    if (capability == NULL || cb == NULL)
        return 0;
    if (ctx == NULL || !ctx->overlap)
        return 0;
    if (strcmp(capability, "TLS-GROUP") == 0) {
        for (i = 0; i < 3; i++) {
            if (!cb(tls_group_params[i], arg))
                return 0;
        }
        return 1;
    }
#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
    if (strcmp(capability, "TLS-SIGALG") == 0) {
        for (i = 0; i < NCPROV_TLS_SIGALG_COUNT; i++) {
            if (!cb(tls_sigalg_params[i], arg))
                return 0;
        }
        return 1;
    }
#endif
    return 0;
}

/* ---- object identifiers ----
 * X.509 code looks signature algorithms up by OID and needs the (signature, digest, key type)
 * triple. OpenSSL 3.5 knows the ML-KEM / ML-DSA / SLH-DSA OIDs itself; older versions learn
 * them here. Registration goes through the core's upcalls when it offers them (3.1+),
 * otherwise through libcrypto directly. Creating an object that already exists is a no-op. */
int ncprov_register_objects(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in)
{
    int (*obj_create)(const OSSL_CORE_HANDLE *, const char *, const char *, const char *) = NULL;
    int (*obj_add_sigid)(const OSSL_CORE_HANDLE *, const char *, const char *,
                         const char *) = NULL;
    size_t i;

#if defined(OSSL_FUNC_CORE_OBJ_CREATE) && defined(OSSL_FUNC_CORE_OBJ_ADD_SIGID)
    for (; in != NULL && in->function_id != 0; in++) {
        if (in->function_id == OSSL_FUNC_CORE_OBJ_CREATE)
            obj_create = OSSL_FUNC_core_obj_create(in);
        else if (in->function_id == OSSL_FUNC_CORE_OBJ_ADD_SIGID)
            obj_add_sigid = OSSL_FUNC_core_obj_add_sigid(in);
    }
#else
    (void)in;
#endif
    for (i = 0; i < ncprov_alg_count; i++) {
        const NCPROV_ALG *alg = &ncprov_algs[i];
        const nc_keys_alg_info *info = nc_keys_alg_get(alg->keys_alg);
        const char *oid;

        if (info == NULL || info->oid_text == NULL)
            continue;
        oid = info->oid_text;
        if (obj_create != NULL) {
            if (!obj_create(handle, oid, alg->name, alg->name))
                return 0;
        } else if (OBJ_txt2nid(oid) == NID_undef
                   && OBJ_create(oid, alg->name, alg->name) == NID_undef) {
            return 0;
        }
        if (alg->kind != NCPROV_KIND_SIG)
            continue;
        /* signature OID = key OID, no separate digest */
        if (obj_add_sigid != NULL) {
            if (!obj_add_sigid(handle, oid, "", oid))
                return 0;
        } else {
            int nid = OBJ_txt2nid(oid);

            if (!OBJ_find_sigid_algs(nid, NULL, NULL) && !OBJ_add_sigid(nid, NID_undef, nid))
                return 0;
        }
    }
    return 1;
}

/* ---- configuration ----
 * OpenSSL 3.5 and later have ML-KEM, ML-DSA, SLH-DSA and the three hybrid TLS groups
 * themselves. Offering the same algorithms from a second provider is only well defined for
 * callers that select one with a property query: without one, OpenSSL does not specify which
 * implementation a fetch returns or which decoder reads a key. So that merely loading this
 * provider never changes what such an OpenSSL does, the overlapping algorithms are offered
 *   - always when the libcrypto that loads the provider is older than 3.5 (nothing overlaps),
 *   - with 3.5 and later only on request: "overlap = on" in the provider's configuration
 *     section (or as a parameter of OSSL_PROVIDER_load_ex), or, if that parameter is absent,
 *     the environment variable NCPROVIDER_OVERLAP=on (for "openssl ... -provider ncprovider").
 * "overlap = off" hides them on every version. HQC and X-Wing are always offered. */
static int parse_switch(const char *v, int *out)
{
    static const char *const on[] = { "on", "yes", "true", "1" };
    static const char *const off[] = { "off", "no", "false", "0" };
    size_t i;

    for (i = 0; i < sizeof(on) / sizeof(on[0]); i++) {
        if (strcmp(v, on[i]) == 0) {
            *out = 1;
            return 1;
        }
        if (strcmp(v, off[i]) == 0) {
            *out = 0;
            return 1;
        }
    }
    return strcmp(v, "auto") == 0; /* *out keeps the automatic value */
}

static int ncprov_read_config(NCPROV_CTX *ctx, const OSSL_DISPATCH *in)
{
    OSSL_FUNC_core_get_params_fn *get_params = NULL;
    const char *value = NULL;
    OSSL_PARAM params[2];

    ctx->overlap = OPENSSL_version_major() == 3 && OPENSSL_version_minor() < 5;
    for (; in != NULL && in->function_id != 0; in++) {
        if (in->function_id == OSSL_FUNC_CORE_GET_PARAMS)
            get_params = OSSL_FUNC_core_get_params(in);
    }
    if (get_params != NULL) {
        params[0] = OSSL_PARAM_construct_utf8_ptr(NCPROV_CONF_OVERLAP, (char **)&value, 0);
        params[1] = OSSL_PARAM_construct_end();
        if (!get_params(ctx->handle, params))
            value = NULL;
    }
    if (value == NULL)
        value = getenv(NCPROV_ENV_OVERLAP);
    if (value != NULL && !parse_switch(value, &ctx->overlap)) {
        /* a misspelt switch must not silently select the other behaviour */
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                       "ncprovider: overlap must be on, off or auto");
        return 0;
    }
    return 1;
}

/* ---- entry point ---- */

static void ncprov_teardown(void *provctx)
{
    NCPROV_CTX *ctx = provctx;

    if (ctx == NULL)
        return;
    CRYPTO_THREAD_lock_free(ctx->lock);
    OPENSSL_free(ctx);
}

static const OSSL_DISPATCH ncprov_dispatch[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))ncprov_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))ncprov_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))ncprov_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))ncprov_query },
    { OSSL_FUNC_PROVIDER_GET_CAPABILITIES, (void (*)(void))ncprov_get_capabilities },
    { 0, NULL }
};

#if defined(_WIN32)
# define NCPROV_EXPORT __declspec(dllexport)
#elif defined(__GNUC__)
# define NCPROV_EXPORT __attribute__((visibility("default")))
#else
# define NCPROV_EXPORT
#endif

NCPROV_EXPORT int OSSL_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                                     const OSSL_DISPATCH **out, void **provctx);

NCPROV_EXPORT int OSSL_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                                     const OSSL_DISPATCH **out, void **provctx)
{
    NCPROV_CTX *ctx;
    const OSSL_DISPATCH *d;

    if (handle == NULL || out == NULL || provctx == NULL || !ncprov_selfcheck())
        return 0;
    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return 0;
    ctx->handle = handle;
    ctx->lock = CRYPTO_THREAD_lock_new();
    if (ctx->lock == NULL)
        goto err;
    for (d = in; d != NULL && d->function_id != 0; d++) {
        switch (d->function_id) {
        case OSSL_FUNC_BIO_READ_EX:
            ctx->bio_read_ex = OSSL_FUNC_BIO_read_ex(d);
            break;
        case OSSL_FUNC_BIO_WRITE_EX:
            ctx->bio_write_ex = OSSL_FUNC_BIO_write_ex(d);
            break;
        default:
            break;
        }
    }
    if (!ncprov_read_config(ctx, in))
        goto err;
    if (ctx->overlap && !ncprov_register_objects(handle, in))
        goto err;
    *out = ncprov_dispatch;
    *provctx = ctx;
    return 1;
 err:
    ncprov_teardown(ctx);
    return 0;
}
