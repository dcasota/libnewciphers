/* Offered-surface probe: what ncprovider offers next to what OpenSSL's default provider
 * offers for the same algorithm names, as the running libcrypto reports it.
 *
 *   surface_probe <directory of ncprovider.so>   > surface.tsv
 *
 * Built and run by scripts/ossl_matrix.sh against every OpenSSL of the matrix; compared by
 * scripts/surface_diff.py. Nothing is written but standard output. One line per fact,
 * tab-separated:
 *
 *   meta      openssl-version  <text>
 *   keymgmt   <provider> <algorithm> <list> <parameter> <data type>
 *   kem       <provider> <algorithm> <list> <parameter> <data type>
 *   signature <provider> <algorithm> <list> <parameter> <data type>
 *   tls-group  <provider> <group name> <field> <value>
 *   tls-sigalg <provider> <sigalg name> <field> <value>
 *   missing   <provider> <operation> <algorithm>        (the default provider lacks it)
 *
 * <provider> is "ncprovider" or "default". The algorithms are those ncprovider registers
 * (with the overlap switch on, so that the algorithms OpenSSL >= 3.5 has itself are offered
 * too); for each, the same name is fetched from the default provider. The lists are those of
 * the EVP fetch objects (gettable, settable, gen_settable, import and export types for key
 * management; gettable / settable context parameters for KEM and signature), i.e. what an
 * application can query without a key. Capabilities are read with
 * OSSL_PROVIDER_get_capabilities for "TLS-GROUP" and "TLS-SIGALG". */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

static const char *type_name(unsigned int t)
{
    switch (t) {
    case OSSL_PARAM_INTEGER: return "int";
    case OSSL_PARAM_UNSIGNED_INTEGER: return "uint";
    case OSSL_PARAM_REAL: return "real";
    case OSSL_PARAM_UTF8_STRING: return "utf8";
    case OSSL_PARAM_OCTET_STRING: return "octets";
    case OSSL_PARAM_UTF8_PTR: return "utf8-ptr";
    case OSSL_PARAM_OCTET_PTR: return "octets-ptr";
    default: return "other";
    }
}

static void print_list(const char *op, const char *prov, const char *alg, const char *list,
                       const OSSL_PARAM *p)
{
    if (p == NULL)
        return;
    for (; p->key != NULL; p++)
        printf("%s\t%s\t%s\t%s\t%s\t%s\n", op, prov, alg, list, p->key, type_name(p->data_type));
}

/* the primary name: the first of the colon-separated names */
static void primary(const char *names, char *out, size_t cap)
{
    size_t n = strcspn(names, ":");

    if (n >= cap)
        n = cap - 1;
    memcpy(out, names, n);
    out[n] = '\0';
}

static void probe_keymgmt(OSSL_LIB_CTX *ctx, const char *alg)
{
    static const char *const provs[2] = { "ncprovider", "default" };
    int i;

    for (i = 0; i < 2; i++) {
        char q[64];
        EVP_KEYMGMT *km;

        snprintf(q, sizeof(q), "provider=%s", provs[i]);
        km = EVP_KEYMGMT_fetch(ctx, alg, q);
        if (km == NULL) {
            printf("missing\t%s\tkeymgmt\t%s\n", provs[i], alg);
            ERR_clear_error();
            continue;
        }
        print_list("keymgmt", provs[i], alg, "gettable", EVP_KEYMGMT_gettable_params(km));
        print_list("keymgmt", provs[i], alg, "settable", EVP_KEYMGMT_settable_params(km));
        print_list("keymgmt", provs[i], alg, "gen_settable", EVP_KEYMGMT_gen_settable_params(km));
        print_list("keymgmt", provs[i], alg, "import", EVP_KEYMGMT_import_types(km, OSSL_KEYMGMT_SELECT_ALL));
        print_list("keymgmt", provs[i], alg, "export", EVP_KEYMGMT_export_types(km, OSSL_KEYMGMT_SELECT_ALL));
        EVP_KEYMGMT_free(km);
    }
}

static void probe_kem(OSSL_LIB_CTX *ctx, const char *alg)
{
    static const char *const provs[2] = { "ncprovider", "default" };
    int i;

    for (i = 0; i < 2; i++) {
        char q[64];
        EVP_KEM *k;

        snprintf(q, sizeof(q), "provider=%s", provs[i]);
        k = EVP_KEM_fetch(ctx, alg, q);
        if (k == NULL) {
            printf("missing\t%s\tkem\t%s\n", provs[i], alg);
            ERR_clear_error();
            continue;
        }
        print_list("kem", provs[i], alg, "gettable_ctx", EVP_KEM_gettable_ctx_params(k));
        print_list("kem", provs[i], alg, "settable_ctx", EVP_KEM_settable_ctx_params(k));
        EVP_KEM_free(k);
    }
}

static void probe_signature(OSSL_LIB_CTX *ctx, const char *alg)
{
    static const char *const provs[2] = { "ncprovider", "default" };
    int i;

    for (i = 0; i < 2; i++) {
        char q[64];
        EVP_SIGNATURE *s;

        snprintf(q, sizeof(q), "provider=%s", provs[i]);
        s = EVP_SIGNATURE_fetch(ctx, alg, q);
        if (s == NULL) {
            printf("missing\t%s\tsignature\t%s\n", provs[i], alg);
            ERR_clear_error();
            continue;
        }
        print_list("signature", provs[i], alg, "gettable_ctx", EVP_SIGNATURE_gettable_ctx_params(s));
        print_list("signature", provs[i], alg, "settable_ctx", EVP_SIGNATURE_settable_ctx_params(s));
        EVP_SIGNATURE_free(s);
    }
}

struct cap_arg {
    const char *what;   /* "tls-group" / "tls-sigalg" */
    const char *prov;
    const char *name_key;
};

static int cap_cb(const OSSL_PARAM params[], void *varg)
{
    const struct cap_arg *a = varg;
    const OSSL_PARAM *p;
    const char *name = NULL;

    p = OSSL_PARAM_locate_const(params, a->name_key);
    if (p == NULL || !OSSL_PARAM_get_utf8_string_ptr(p, &name))
        return 1;
    for (p = params; p->key != NULL; p++) {
        if (p->data_type == OSSL_PARAM_UTF8_STRING) {
            const char *s = NULL;

            if (OSSL_PARAM_get_utf8_string_ptr(p, &s))
                printf("%s\t%s\t%s\t%s\t%s\n", a->what, a->prov, name, p->key, s);
        } else if (p->data_type == OSSL_PARAM_INTEGER || p->data_type == OSSL_PARAM_UNSIGNED_INTEGER) {
            long long v = 0;
            int iv;
            unsigned int uv;

            if (p->data_type == OSSL_PARAM_INTEGER && OSSL_PARAM_get_int(p, &iv))
                v = iv;
            else if (p->data_type == OSSL_PARAM_UNSIGNED_INTEGER && OSSL_PARAM_get_uint(p, &uv))
                v = uv;
            else
                continue;
            printf("%s\t%s\t%s\t%s\t%lld\n", a->what, a->prov, name, p->key, v);
        }
    }
    return 1;
}

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *ctx;
    OSSL_PROVIDER *nc, *def;
    const OSSL_ALGORITHM *algs;
    int no_cache = 0;
    char name[256];
    size_t i;
    struct cap_arg a;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <directory of the ncprovider module>\n", argv[0]);
        return 2;
    }
    /* Offer the algorithms that OpenSSL >= 3.5 has itself as well (README "overlap"). */
#ifdef _WIN32
    _putenv_s("NCPROVIDER_OVERLAP", "on");
#else
    setenv("NCPROVIDER_OVERLAP", "on", 1);
#endif
    ctx = OSSL_LIB_CTX_new();
    if (ctx == NULL || !OSSL_PROVIDER_set_default_search_path(ctx, argv[1]))
        return 1;
    def = OSSL_PROVIDER_load(ctx, "default");
    nc = OSSL_PROVIDER_load(ctx, "ncprovider");
    if (def == NULL || nc == NULL) {
        fprintf(stderr, "surface_probe: cannot load the providers from %s\n", argv[1]);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    printf("meta\topenssl-version\t%s\n", OpenSSL_version(OPENSSL_VERSION));

    algs = OSSL_PROVIDER_query_operation(nc, OSSL_OP_KEYMGMT, &no_cache);
    for (i = 0; algs != NULL && algs[i].algorithm_names != NULL; i++) {
        primary(algs[i].algorithm_names, name, sizeof(name));
        probe_keymgmt(ctx, name);
    }
    algs = OSSL_PROVIDER_query_operation(nc, OSSL_OP_KEM, &no_cache);
    for (i = 0; algs != NULL && algs[i].algorithm_names != NULL; i++) {
        primary(algs[i].algorithm_names, name, sizeof(name));
        probe_kem(ctx, name);
    }
    algs = OSSL_PROVIDER_query_operation(nc, OSSL_OP_SIGNATURE, &no_cache);
    for (i = 0; algs != NULL && algs[i].algorithm_names != NULL; i++) {
        primary(algs[i].algorithm_names, name, sizeof(name));
        probe_signature(ctx, name);
    }

    a.what = "tls-group";
    a.name_key = OSSL_CAPABILITY_TLS_GROUP_NAME;
    a.prov = "ncprovider";
    OSSL_PROVIDER_get_capabilities(nc, "TLS-GROUP", cap_cb, &a);
    a.prov = "default";
    OSSL_PROVIDER_get_capabilities(def, "TLS-GROUP", cap_cb, &a);
#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
    a.what = "tls-sigalg";
    a.name_key = OSSL_CAPABILITY_TLS_SIGALG_NAME;
    a.prov = "ncprovider";
    OSSL_PROVIDER_get_capabilities(nc, "TLS-SIGALG", cap_cb, &a);
    a.prov = "default";
    OSSL_PROVIDER_get_capabilities(def, "TLS-SIGALG", cap_cb, &a);
#endif
    ERR_clear_error();
    OSSL_PROVIDER_unload(nc);
    OSSL_PROVIDER_unload(def);
    OSSL_LIB_CTX_free(ctx);
    return fflush(stdout) == 0 ? 0 : 1;
}
