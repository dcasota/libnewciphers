/* ncprovider - encoders and decoders (OSSL_OP_ENCODER / OSSL_OP_DECODER).
 *
 * Formats: SubjectPublicKeyInfo and unencrypted PKCS#8 PrivateKeyInfo, DER and PEM, written
 * and parsed by nc_keys (RFC 9935 ML-KEM, RFC 9881 ML-DSA, RFC 9909 SLH-DSA), plus a plain
 * text dump. Only algorithms with a standard object identifier have them.
 *
 * Private key output: the seed form if the seed is known (the format RFC 9935 / RFC 9881
 * recommend), otherwise the expanded key. Input: all three forms (seed, expandedKey, both);
 * for "both" the expanded key must be the expansion of the seed.
 * Not implemented: EncryptedPrivateKeyInfo output. A request for a cipher is REFUSED with an
 * error: without that, OpenSSL versions that leave the encryption to the encoder would write
 * the key in clear although the caller asked for encryption. Legacy "type-specific" formats
 * are not implemented either.
 */
#include "ncprov.h"

#include <stdio.h>

#define NCPROV_DER_MAX 65536u /* larger than any key structure of this provider */

static int bio_write_all(NCPROV_CTX *provctx, OSSL_CORE_BIO *out, const void *data, size_t len)
{
    const unsigned char *p = data;
    size_t done = 0;

    if (provctx->bio_write_ex == NULL)
        return 0;
    while (len > 0) {
        if (!provctx->bio_write_ex(out, p, len, &done) || done == 0 || done > len)
            return 0;
        p += done;
        len -= done;
    }
    return 1;
}

static int bio_read_exact(NCPROV_CTX *provctx, OSSL_CORE_BIO *in, unsigned char *buf, size_t len)
{
    size_t done = 0;

    if (provctx->bio_read_ex == NULL)
        return 0;
    while (len > 0) {
        if (!provctx->bio_read_ex(in, buf, len, &done) || done == 0 || done > len)
            return 0;
        buf += done;
        len -= done;
    }
    return 1;
}

/* ==== encoders ============================================================================= */

typedef struct {
    NCPROV_CTX *provctx;
    int cipher_requested; /* the caller asked for an encrypted private key */
} NCPROV_ENC_CTX;

static void *enc_newctx(void *provctx)
{
    NCPROV_ENC_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx != NULL)
        ctx->provctx = provctx;
    return ctx;
}

static void enc_freectx(void *ctx)
{
    OPENSSL_free(ctx);
}

static const OSSL_PARAM enc_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_ENCODER_PARAM_CIPHER, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ENCODER_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *enc_settable_ctx_params(void *provctx)
{
    (void)provctx;
    return enc_settable;
}

/* The cipher is only recorded: see the note on EncryptedPrivateKeyInfo at the top. */
static int enc_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    NCPROV_ENC_CTX *ctx = vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return 0;
    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OSSL_ENCODER_PARAM_CIPHER);
    if (p != NULL) {
        if (p->data_type != OSSL_PARAM_UTF8_STRING)
            return 0;
        ctx->cipher_requested = p->data != NULL && ((const char *)p->data)[0] != '\0';
    }
    return 1;
}

/* Same decision rule as OpenSSL's own encoders: look at the selection bits in the order
 * private, public, parameters and answer for the first one that is set. */
static int selection_matches(int selection, int mask)
{
    static const int checks[] = {
        OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
        OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
        OSSL_KEYMGMT_SELECT_ALL_PARAMETERS
    };
    size_t i;

    if (selection == 0)
        return 1;
    for (i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
        if ((selection & checks[i]) != 0)
            return (mask & checks[i]) != 0;
    }
    return 0;
}

static int enc_priv_does_selection(void *provctx, int selection)
{
    (void)provctx;
    return selection_matches(selection, OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
}

static int enc_pub_does_selection(void *provctx, int selection)
{
    (void)provctx;
    return selection_matches(selection, OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
}

static int enc_text_does_selection(void *provctx, int selection)
{
    (void)provctx;
    (void)selection;
    return 1;
}

/* DER of the key: PKCS#8 (is_private) or SubjectPublicKeyInfo. The buffer is from the secure
 * heap; the caller frees it with OPENSSL_secure_clear_free(*der, *cap). */
static int key_to_der(const NCPROV_KEY *key, int is_private, uint8_t **der, size_t *cap,
                      size_t *len)
{
    const NCPROV_ALG *alg = key->alg;
    const nc_keys_alg_info *info = nc_keys_alg_get(alg->keys_alg);
    nc_keys_private priv;
    int rc;

    *der = NULL;
    *cap = *len = 0;
    if (info == NULL || info->oid == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_UNSUPPORTED);
        return 0;
    }
    if (is_private) {
        if (key->sk == NULL) {
            ERR_raise(ERR_LIB_PROV, PROV_R_NOT_A_PRIVATE_KEY);
            return 0;
        }
        memset(&priv, 0, sizeof(priv));
        priv.alg = alg->keys_alg;
        if (info->sk_format == NC_KEYS_SKFMT_SEED_CHOICE) {
            if (key->seed != NULL) {
                priv.form = NC_KEYS_FORM_SEED;
                priv.seed = key->seed;
                priv.seed_len = alg->seed_len;
            } else {
                priv.form = NC_KEYS_FORM_EXPANDED;
                priv.key = key->sk;
                priv.key_len = alg->sk_len;
            }
        } else {
            priv.form = NC_KEYS_FORM_RAW;
            priv.key = key->sk;
            priv.key_len = alg->sk_len;
        }
        *cap = nc_keys_pkcs8_len(&priv);
    } else {
        if (key->pk == NULL) {
            ERR_raise(ERR_LIB_PROV, PROV_R_NOT_A_PUBLIC_KEY);
            return 0;
        }
        *cap = nc_keys_spki_len(alg->keys_alg);
    }
    if (*cap == 0) {
        ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
        return 0;
    }
    *der = OPENSSL_secure_malloc(*cap);
    if (*der == NULL)
        return 0;
    if (is_private)
        rc = nc_keys_pkcs8_encode(&priv, *der, *cap, len);
    else
        rc = nc_keys_spki_encode(alg->keys_alg, key->pk, alg->pk_len, *der, *cap, len);
    if (rc != 0) {
        OPENSSL_secure_clear_free(*der, *cap);
        *der = NULL;
        ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
        return 0;
    }
    return 1;
}

static int encode_key(void *vctx, OSSL_CORE_BIO *out, const void *vkey,
                      const OSSL_PARAM key_abstract[], int is_private, int pem)
{
    NCPROV_ENC_CTX *ctx = vctx;
    NCPROV_CTX *provctx;
    const NCPROV_KEY *key = vkey;
    uint8_t *der = NULL;
    char *text = NULL;
    size_t dercap = 0, derlen = 0, textcap = 0, textlen = 0;
    int ok = 0;

    /* Only keys of this provider: there is no import_object function. */
    if (ctx == NULL || key == NULL || key_abstract != NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    provctx = ctx->provctx;
    if (is_private && ctx->cipher_requested) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_UNSUPPORTED,
                       "ncprovider does not write encrypted private keys");
        return 0;
    }
    if (!key_to_der(key, is_private, &der, &dercap, &derlen))
        return 0;
    if (!pem) {
        ok = bio_write_all(provctx, out, der, derlen);
    } else {
        const char *label = is_private ? NC_KEYS_PEM_PRIVATE : NC_KEYS_PEM_PUBLIC;

        textcap = nc_keys_pem_len(label, derlen);
        if (textcap != 0 && (text = OPENSSL_secure_malloc(textcap + 1)) != NULL
            && nc_keys_pem_encode(label, der, derlen, text, textcap + 1, &textlen) == 0)
            ok = bio_write_all(provctx, out, text, textlen);
        if (text != NULL)
            OPENSSL_secure_clear_free(text, textcap + 1);
    }
    OPENSSL_secure_clear_free(der, dercap);
    if (!ok)
        ERR_raise(ERR_LIB_PROV, ERR_R_BIO_LIB);
    return ok;
}

#define NCPROV_ENCODE_FN(name, is_private, pem)                                              \
    static int name(void *ctx, OSSL_CORE_BIO *out, const void *key,                          \
                    const OSSL_PARAM key_abstract[], int selection,                          \
                    OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg)                               \
    {                                                                                        \
        (void)cb;                                                                            \
        (void)cbarg;                                                                         \
        if (!selection_matches(selection, (is_private) ? OSSL_KEYMGMT_SELECT_PRIVATE_KEY     \
                                                       : OSSL_KEYMGMT_SELECT_PUBLIC_KEY)) {  \
            ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);                          \
            return 0;                                                                        \
        }                                                                                    \
        return encode_key(ctx, out, key, key_abstract, is_private, pem);                     \
    }
NCPROV_ENCODE_FN(enc_priv_der, 1, 0)
NCPROV_ENCODE_FN(enc_priv_pem, 1, 1)
NCPROV_ENCODE_FN(enc_pub_der, 0, 0)
NCPROV_ENCODE_FN(enc_pub_pem, 0, 1)

/* Text: algorithm name and the public key in hex. Private key material is never printed in
 * full: only the fact that it is present and its form. */
static int enc_text(void *vctx, OSSL_CORE_BIO *out, const void *vkey,
                    const OSSL_PARAM key_abstract[], int selection,
                    OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg)
{
    NCPROV_ENC_CTX *ctx = vctx;
    NCPROV_CTX *provctx;
    const NCPROV_KEY *key = vkey;
    char line[128];
    size_t i, n;
    int len;

    (void)cb;
    (void)cbarg;
    if (ctx == NULL || key == NULL || key_abstract != NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    provctx = ctx->provctx;
    len = snprintf(line, sizeof(line), "%s %s Key (%s):\n", key->alg->name,
                   ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->sk != NULL)
                       ? "Private" : "Public",
                   NCPROV_NAME);
    if (len < 0 || !bio_write_all(provctx, out, line, (size_t)len))
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->sk != NULL) {
        len = snprintf(line, sizeof(line), "priv: <%s, not shown>\n",
                       key->seed != NULL ? "seed and expanded key" : "expanded key");
        if (len < 0 || !bio_write_all(provctx, out, line, (size_t)len))
            return 0;
    }
    if (key->pk == NULL)
        return 1;
    if (!bio_write_all(provctx, out, "pub:\n", 5))
        return 0;
    for (i = 0; i < key->alg->pk_len; i += 15) {
        size_t pos = 0, j;

        n = key->alg->pk_len - i < 15 ? key->alg->pk_len - i : 15;
        memcpy(line, "    ", 4);
        pos = 4;
        for (j = 0; j < n; j++) {
            static const char hex[] = "0123456789abcdef";

            line[pos++] = hex[key->pk[i + j] >> 4];
            line[pos++] = hex[key->pk[i + j] & 15];
            if (i + j + 1 < key->alg->pk_len)
                line[pos++] = ':';
        }
        line[pos++] = '\n';
        if (!bio_write_all(provctx, out, line, pos))
            return 0;
    }
    return 1;
}

#define NCPROV_ENCODER_FUNCTIONS(name, does_sel, encode)                                     \
    static const OSSL_DISPATCH name[] = {                                                    \
        { OSSL_FUNC_ENCODER_NEWCTX, (void (*)(void))enc_newctx },                            \
        { OSSL_FUNC_ENCODER_FREECTX, (void (*)(void))enc_freectx },                                  { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS, (void (*)(void))enc_settable_ctx_params },          { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (void (*)(void))enc_set_ctx_params },            \
        { OSSL_FUNC_ENCODER_DOES_SELECTION, (void (*)(void))does_sel },                      \
        { OSSL_FUNC_ENCODER_ENCODE, (void (*)(void))encode },                                \
        { 0, NULL }                                                                          \
    };
NCPROV_ENCODER_FUNCTIONS(enc_priv_der_functions, enc_priv_does_selection, enc_priv_der)
NCPROV_ENCODER_FUNCTIONS(enc_priv_pem_functions, enc_priv_does_selection, enc_priv_pem)
NCPROV_ENCODER_FUNCTIONS(enc_pub_der_functions, enc_pub_does_selection, enc_pub_der)
NCPROV_ENCODER_FUNCTIONS(enc_pub_pem_functions, enc_pub_does_selection, enc_pub_pem)
NCPROV_ENCODER_FUNCTIONS(enc_text_functions, enc_text_does_selection, enc_text)

#define NCPROV_ENCODER_ALG(idx, id, names)                                                   \
    { names, NCPROV_PROPERTY ",output=der,structure=PrivateKeyInfo",                         \
      enc_priv_der_functions, NULL },                                                        \
    { names, NCPROV_PROPERTY ",output=pem,structure=PrivateKeyInfo",                         \
      enc_priv_pem_functions, NULL },                                                        \
    { names, NCPROV_PROPERTY ",output=der,structure=SubjectPublicKeyInfo",                   \
      enc_pub_der_functions, NULL },                                                         \
    { names, NCPROV_PROPERTY ",output=pem,structure=SubjectPublicKeyInfo",                   \
      enc_pub_pem_functions, NULL },                                                         \
    { names, NCPROV_PROPERTY ",output=text", enc_text_functions, NULL },
const OSSL_ALGORITHM ncprov_encoder_algs[] = {
    NCPROV_ENCODABLE_LIST(NCPROV_ENCODER_ALG)
    { NULL, NULL, NULL, NULL }
};

/* ==== decoders ============================================================================= */

typedef struct {
    NCPROV_CTX *provctx;
    const NCPROV_ALG *alg;
    int is_private;
} NCPROV_DEC_CTX;

static void *dec_newctx(void *provctx, size_t idx, int is_private)
{
    NCPROV_DEC_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx != NULL) {
        ctx->provctx = provctx;
        ctx->alg = &ncprov_algs[idx];
        ctx->is_private = is_private;
    }
    return ctx;
}

static void dec_freectx(void *ctx)
{
    OPENSSL_free(ctx);
}

/* Read one DER element (a SEQUENCE) from the BIO: the header first, then exactly the announced
 * number of content octets, bounded by NCPROV_DER_MAX. Returns a secure-heap buffer. */
static uint8_t *read_der(NCPROV_CTX *provctx, OSSL_CORE_BIO *in, size_t *len)
{
    uint8_t hdr[6];
    uint8_t *buf;
    size_t hlen = 2, clen, i, nlen;

    if (!bio_read_exact(provctx, in, hdr, 2) || hdr[0] != NC_KEYS_DER_SEQUENCE)
        return NULL;
    if ((hdr[1] & 0x80) == 0) {
        clen = hdr[1];
    } else {
        nlen = hdr[1] & 0x7f;
        if (nlen == 0 || nlen > 3 || !bio_read_exact(provctx, in, hdr + 2, nlen))
            return NULL;
        clen = 0;
        for (i = 0; i < nlen; i++)
            clen = (clen << 8) | hdr[2 + i];
        hlen += nlen;
    }
    if (clen > NCPROV_DER_MAX)
        return NULL;
    buf = OPENSSL_secure_malloc(hlen + clen);
    if (buf == NULL)
        return NULL;
    memcpy(buf, hdr, hlen);
    if (!bio_read_exact(provctx, in, buf + hlen, clen)) {
        OPENSSL_secure_clear_free(buf, hlen + clen);
        return NULL;
    }
    *len = hlen + clen;
    return buf;
}

static int dec_priv_does_selection(void *provctx, int selection)
{
    (void)provctx;
    return selection_matches(selection, OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
}

static int dec_pub_does_selection(void *provctx, int selection)
{
    (void)provctx;
    return selection_matches(selection, OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
}

/* Return value: 1 = finished without a hard error (a key was passed on, or the input is not
 * for this decoder and the next one may try), 0 = the input is a key of this algorithm but is
 * invalid. */
static int dec_decode(void *vctx, OSSL_CORE_BIO *in, int selection, OSSL_CALLBACK *data_cb,
                      void *data_cbarg, OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    NCPROV_DEC_CTX *ctx = vctx;
    const NCPROV_ALG *alg;
    NCPROV_KEY *key = NULL;
    uint8_t *der;
    size_t derlen = 0;
    int ok = 1;

    (void)pw_cb;
    (void)pw_cbarg;
    if (ctx == NULL)
        return 0;
    alg = ctx->alg;
    if (!selection_matches(selection, ctx->is_private ? OSSL_KEYMGMT_SELECT_PRIVATE_KEY
                                                      : OSSL_KEYMGMT_SELECT_PUBLIC_KEY))
        return 1;
    ERR_set_mark();
    der = read_der(ctx->provctx, in, &derlen);
    ERR_pop_to_mark();
    if (der == NULL)
        return 1;

    if (ctx->is_private) {
        nc_keys_private priv;

        if (nc_keys_pkcs8_decode(der, derlen, &priv) == 0 && priv.alg == alg->keys_alg) {
            key = ncprov_key_new(ctx->provctx, alg);
            if (key == NULL
                || !ncprov_key_set_private(key, priv.seed, priv.seed_len, priv.key,
                                           priv.key_len, priv.pub, priv.pub_len)) {
                ncprov_key_free(key);
                key = NULL;
                ok = 0;
            }
        }
        nc_memzero(&priv, sizeof(priv));
    } else {
        nc_keys_alg id = NC_KEYS_ALG_NONE;
        const uint8_t *pk = NULL;
        size_t pklen = 0;

        if (nc_keys_spki_decode(der, derlen, &id, &pk, &pklen) == 0 && id == alg->keys_alg) {
            key = ncprov_key_new(ctx->provctx, alg);
            if (key == NULL || !ncprov_key_set_public(key, pk, pklen)) {
                ncprov_key_free(key);
                key = NULL;
                ok = 0;
            }
        }
    }
    OPENSSL_secure_clear_free(der, derlen);

    if (key != NULL) {
        OSSL_PARAM params[4];
        int object_type = OSSL_OBJECT_PKEY;

        params[0] = OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &object_type);
        params[1] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE,
                                                     (char *)alg->name, 0);
        /* The key travels by reference; keymgmt load takes it and clears our pointer. */
        params[2] = OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_REFERENCE, &key,
                                                      sizeof(key));
        params[3] = OSSL_PARAM_construct_end();
        ok = data_cb(params, data_cbarg);
        ncprov_key_free(key);
    }
    return ok;
}

#define NCPROV_DECODER(idx, id, names)                                                       \
    static void *dec_newctx_priv_##id(void *provctx)                                         \
    {                                                                                        \
        return dec_newctx(provctx, idx, 1);                                                  \
    }                                                                                        \
    static void *dec_newctx_pub_##id(void *provctx)                                          \
    {                                                                                        \
        return dec_newctx(provctx, idx, 0);                                                  \
    }                                                                                        \
    static const OSSL_DISPATCH dec_priv_functions_##id[] = {                                 \
        { OSSL_FUNC_DECODER_NEWCTX, (void (*)(void))dec_newctx_priv_##id },                  \
        { OSSL_FUNC_DECODER_FREECTX, (void (*)(void))dec_freectx },                          \
        { OSSL_FUNC_DECODER_DOES_SELECTION, (void (*)(void))dec_priv_does_selection },       \
        { OSSL_FUNC_DECODER_DECODE, (void (*)(void))dec_decode },                            \
        { 0, NULL }                                                                          \
    };                                                                                       \
    static const OSSL_DISPATCH dec_pub_functions_##id[] = {                                  \
        { OSSL_FUNC_DECODER_NEWCTX, (void (*)(void))dec_newctx_pub_##id },                   \
        { OSSL_FUNC_DECODER_FREECTX, (void (*)(void))dec_freectx },                          \
        { OSSL_FUNC_DECODER_DOES_SELECTION, (void (*)(void))dec_pub_does_selection },        \
        { OSSL_FUNC_DECODER_DECODE, (void (*)(void))dec_decode },                            \
        { 0, NULL }                                                                          \
    };
NCPROV_ENCODABLE_LIST(NCPROV_DECODER)

#define NCPROV_DECODER_ALG(idx, id, names)                                                   \
    { names, NCPROV_PROPERTY ",input=der,structure=PrivateKeyInfo",                          \
      dec_priv_functions_##id, NULL },                                                       \
    { names, NCPROV_PROPERTY ",input=der,structure=SubjectPublicKeyInfo",                    \
      dec_pub_functions_##id, NULL },
const OSSL_ALGORITHM ncprov_decoder_algs[] = {
    NCPROV_ENCODABLE_LIST(NCPROV_DECODER_ALG)
    { NULL, NULL, NULL, NULL }
};
