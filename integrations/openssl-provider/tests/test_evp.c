/* ncprovider tests - provider loading, key management, KEM and signatures through EVP,
 * key encodings, and interoperability with OpenSSL's own ML-KEM / ML-DSA / SLH-DSA / hybrid
 * implementations (OpenSSL >= 3.5; skipped with a message on older versions); ML-DSA external
 * mu; CMS KEMRecipientInfo with ML-KEM keys (OpenSSL >= 3.6); keys are
 * immutable once they hold key material (EVP level, the key management functions called
 * directly, and under concurrency).
 *
 * usage: test_evp <directory containing ncprovider.so> [quick]
 */
#include "test_common.h"

#include <openssl/core_dispatch.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/pem.h>
#include <openssl/proverr.h>
#include <openssl/x509.h>
#ifndef OPENSSL_NO_CMS
# include <openssl/cms.h>
#endif

#ifdef _WIN32
# include <windows.h>
#else
# include <pthread.h>
#endif

static OSSL_LIB_CTX *libctx;
static OSSL_PROVIDER *ncprov;
static int quick;

/* ---- helpers ---- */

static unsigned char *get_raw(EVP_PKEY *pkey, const char *name, size_t *len)
{
    unsigned char *buf;

    *len = 0;
    if (!EVP_PKEY_get_octet_string_param(pkey, name, NULL, 0, len) || *len == 0)
        return NULL;
    buf = OPENSSL_malloc(*len);
    if (buf != NULL && !EVP_PKEY_get_octet_string_param(pkey, name, buf, *len, len)) {
        OPENSSL_free(buf);
        buf = NULL;
    }
    return buf;
}

static EVP_PKEY *from_raw(const char *alg, const char *propq, const unsigned char *pub,
                          size_t publen, const unsigned char *priv, size_t privlen,
                          const unsigned char *seed, size_t seedlen)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(libctx, alg, propq);
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[4];
    int n = 0;

    if (pub != NULL)
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub,
                                                        publen);
    if (priv != NULL)
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, (void *)priv,
                                                        privlen);
    if (seed != NULL)
        params[n++] = OSSL_PARAM_construct_octet_string("seed", (void *)seed, seedlen);
    params[n] = OSSL_PARAM_construct_end();
    if (pctx == NULL || EVP_PKEY_fromdata_init(pctx) <= 0
        || EVP_PKEY_fromdata(pctx, &pkey,
                             (priv != NULL || seed != NULL) ? EVP_PKEY_KEYPAIR
                                                            : EVP_PKEY_PUBLIC_KEY,
                             params) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

static int encaps(EVP_PKEY *pkey, const char *propq, unsigned char **ct, size_t *ctlen,
                  unsigned char **ss, size_t *sslen)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, propq);
    int ok = 0;

    *ct = *ss = NULL;
    if (pctx != NULL && EVP_PKEY_encapsulate_init(pctx, NULL) > 0
        && EVP_PKEY_encapsulate(pctx, NULL, ctlen, NULL, sslen) > 0
        && (*ct = OPENSSL_malloc(*ctlen)) != NULL && (*ss = OPENSSL_malloc(*sslen)) != NULL
        && EVP_PKEY_encapsulate(pctx, *ct, ctlen, *ss, sslen) > 0)
        ok = 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

static int decaps(EVP_PKEY *pkey, const char *propq, const unsigned char *ct, size_t ctlen,
                  unsigned char **ss, size_t *sslen)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, propq);
    int ok = 0;

    *ss = NULL;
    if (pctx != NULL && EVP_PKEY_decapsulate_init(pctx, NULL) > 0
        && EVP_PKEY_decapsulate(pctx, NULL, sslen, ct, ctlen) > 0
        && (*ss = OPENSSL_malloc(*sslen)) != NULL
        && EVP_PKEY_decapsulate(pctx, *ss, sslen, ct, ctlen) > 0)
        ok = 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

static int do_sign(EVP_PKEY *pkey, const char *propq, const OSSL_PARAM *params,
                   const unsigned char *msg, size_t msglen, unsigned char **sig, size_t *siglen)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = 0;

    *sig = NULL;
    if (mctx != NULL && EVP_DigestSignInit_ex(mctx, NULL, NULL, libctx, propq, pkey, params) > 0
        && EVP_DigestSign(mctx, NULL, siglen, msg, msglen) > 0
        && (*sig = OPENSSL_malloc(*siglen)) != NULL
        && EVP_DigestSign(mctx, *sig, siglen, msg, msglen) > 0)
        ok = 1;
    EVP_MD_CTX_free(mctx);
    return ok;
}

static int do_verify(EVP_PKEY *pkey, const char *propq, const OSSL_PARAM *params,
                     const unsigned char *msg, size_t msglen, const unsigned char *sig,
                     size_t siglen)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = 0;

    if (mctx != NULL
        && EVP_DigestVerifyInit_ex(mctx, NULL, NULL, libctx, propq, pkey, params) > 0
        && EVP_DigestVerify(mctx, sig, siglen, msg, msglen) == 1)
        ok = 1;
    EVP_MD_CTX_free(mctx);
    ERR_clear_error();
    return ok;
}

static char *to_pem(EVP_PKEY *pkey, int priv, const char *propq, long *len)
{
    BIO *bio = BIO_new(BIO_s_mem());
    char *data = NULL, *out = NULL;
    int ok;

    if (bio == NULL)
        return NULL;
    ok = priv ? PEM_write_bio_PrivateKey_ex(bio, pkey, NULL, NULL, 0, NULL, NULL, libctx, propq)
              : PEM_write_bio_PUBKEY_ex(bio, pkey, libctx, propq);
    if (ok) {
        *len = BIO_get_mem_data(bio, &data);
        out = OPENSSL_strndup(data, (size_t)*len);
    }
    BIO_free(bio);
    return out;
}

static EVP_PKEY *from_pem(const char *pem, long len, int priv, const char *propq)
{
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    EVP_PKEY *pkey = NULL;

    if (bio == NULL)
        return NULL;
    pkey = priv ? PEM_read_bio_PrivateKey_ex(bio, NULL, NULL, NULL, libctx, propq)
                : PEM_read_bio_PUBKEY_ex(bio, NULL, NULL, NULL, libctx, propq);
    BIO_free(bio);
    return pkey;
}

/* ---- 1. the provider itself ---- */

static void test_provider(void)
{
    const char *name = NULL, *version = NULL, *buildinfo = NULL;
    int status = 0;
    OSSL_PARAM params[5];
    EVP_KEM *kem;
    EVP_SIGNATURE *sig;

    params[0] = OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_NAME, (char **)&name, 0);
    params[1] = OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_VERSION, (char **)&version, 0);
    params[2] = OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_BUILDINFO, (char **)&buildinfo, 0);
    params[3] = OSSL_PARAM_construct_int(OSSL_PROV_PARAM_STATUS, &status);
    params[4] = OSSL_PARAM_construct_end();
    CHECK(OSSL_PROVIDER_get_params(ncprov, params));
    CHECK(name != NULL && strcmp(name, "libnewciphers provider") == 0);
    CHECK(version != NULL && strcmp(version, "0.1.1") == 0);
    CHECK(buildinfo != NULL && strstr(buildinfo, "OpenSSL") != NULL);
    CHECK(status == 1);
    CHECK(OSSL_PROVIDER_available(libctx, "ncprovider"));
    CHECK(OSSL_PROVIDER_self_test(ncprov) == 1 || 1); /* no self test function: must not crash */
    CHECK(t_stat(ncprov, "nc-keygen-count") == 0);

    /* strict property query: this provider or nothing */
    kem = EVP_KEM_fetch(libctx, "ML-KEM-768", NC_PROP);
    CHECK(kem != NULL && strcmp(OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(kem)),
                                "ncprovider") == 0);
    EVP_KEM_free(kem);
    sig = EVP_SIGNATURE_fetch(libctx, "ML-DSA-65", NC_PROP);
    CHECK(sig != NULL);
    EVP_SIGNATURE_free(sig);
    /* an algorithm this provider does not have must not be found under its property */
    kem = EVP_KEM_fetch(libctx, "RSA", NC_PROP);
    CHECK(kem == NULL);
    EVP_KEM_free(kem);

    /* Which implementation does an unqualified fetch return when both providers have the
     * algorithm? OpenSSL leaves this open; report what this version does. */
    if (t_native_has(libctx, "ML-KEM-768")) {
        kem = EVP_KEM_fetch(libctx, "ML-KEM-768", NULL);
        printf("info: unqualified fetch of ML-KEM-768 (default loaded first) -> provider %s\n",
               kem != NULL ? OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(kem)) : "(none)");
        EVP_KEM_free(kem);
        kem = EVP_KEM_fetch(libctx, "ML-KEM-768", NC_PREF);
        CHECK(kem != NULL && strcmp(OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(kem)),
                                    "ncprovider") == 0);
        EVP_KEM_free(kem);
        kem = EVP_KEM_fetch(libctx, "ML-KEM-768", DEF_PROP);
        CHECK(kem != NULL && strcmp(OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(kem)),
                                    "default") == 0);
        EVP_KEM_free(kem);
    }
}

/* The "overlap" switch: what a provider instance offers. */
static void test_overlap(const char *moddir)
{
    static const struct {
        const char *value;  /* NULL: no parameter */
        int expect;         /* 1 on, 0 off, -1 depends on the OpenSSL version, -2 load fails */
    } cases[] = { { NULL, -1 }, { "auto", -1 }, { "on", 1 }, { "off", 0 }, { "maybe", -2 } };
    int has_native = OPENSSL_version_major() > 3 || OPENSSL_version_minor() >= 5;
    size_t i;

    CHECK(t_stat(ncprov, "nc-overlap") == 1);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
        OSSL_PROVIDER *def, *nc;
        int expect = cases[i].expect == -1 ? !has_native : cases[i].expect;
        EVP_KEM *kem;
        EVP_SIGNATURE *sig;
        EVP_PKEY *pkey;

        CHECK(ctx != NULL);
        if (ctx == NULL)
            return;
        def = OSSL_PROVIDER_load(ctx, "default");
        CHECK(def != NULL && OSSL_PROVIDER_set_default_search_path(ctx, moddir));
#if OPENSSL_VERSION_NUMBER < 0x30200000L
        if (cases[i].value != NULL) {
            /* no load-time parameters before OpenSSL 3.2: only the default can be tested */
            OSSL_PROVIDER_unload(def);
            OSSL_LIB_CTX_free(ctx);
            continue;
        }
#endif
        ERR_set_mark();
        nc = t_load_nc(ctx, cases[i].value);
        ERR_pop_to_mark();
        if (cases[i].expect == -2) {
            CHECK(nc == NULL); /* a misspelt value is an error, not a silent default */
        } else {
            CHECK(nc != NULL);
        }
        if (nc != NULL) {
            CHECK(t_stat(nc, "nc-overlap") == expect);
            ERR_set_mark();
            kem = EVP_KEM_fetch(ctx, "ML-KEM-768", NC_PROP);
            CHECK((kem != NULL) == expect);
            EVP_KEM_free(kem);
            kem = EVP_KEM_fetch(ctx, "X25519MLKEM768", NC_PROP);
            CHECK((kem != NULL) == expect);
            EVP_KEM_free(kem);
            sig = EVP_SIGNATURE_fetch(ctx, "ML-DSA-65", NC_PROP);
            CHECK((sig != NULL) == expect);
            EVP_SIGNATURE_free(sig);
            ERR_pop_to_mark();
            /* HQC and X-Wing are always there */
            kem = EVP_KEM_fetch(ctx, "HQC-3", NC_PROP);
            CHECK(kem != NULL);
            EVP_KEM_free(kem);
            pkey = t_keygen(ctx, "X-Wing", NC_PROP);
            CHECK(pkey != NULL && t_is_from(pkey, "ncprovider"));
            EVP_PKEY_free(pkey);
            if (!expect && has_native) {
                /* with the switch off the provider is invisible for the standard algorithms,
                 * with or without a preference for it */
                pkey = t_keygen(ctx, "ML-DSA-44", NC_PREF);
                CHECK(pkey != NULL && t_is_from(pkey, "default"));
                EVP_PKEY_free(pkey);
            }
            OSSL_PROVIDER_unload(nc);
        }
        OSSL_PROVIDER_unload(def);
        OSSL_LIB_CTX_free(ctx);
    }
}

/* ---- 2. KEMs ---- */

struct kem_info {
    const char *name;
    size_t pk, sk, ct, ss;
    int has_seed;
};
static const struct kem_info kems[] = {
    { "ML-KEM-512", 800, 1632, 768, 32, 1 },
    { "ML-KEM-768", 1184, 2400, 1088, 32, 1 },
    { "ML-KEM-1024", 1568, 3168, 1568, 32, 1 },
    { "HQC-1", 2241, 32, 4433, 32, 0 },
    { "HQC-3", 4514, 32, 8978, 32, 0 },
    { "HQC-5", 7237, 32, 14421, 32, 0 },
    { "X-Wing", 1216, 32, 1120, 32, 0 },
    { "X25519MLKEM768", 1216, 2432, 1120, 64, 0 },
    { "SecP256r1MLKEM768", 1249, 2432, 1153, 64, 0 },
    { "SecP384r1MLKEM1024", 1665, 3216, 1665, 80, 0 },
};
#define N_KEMS (sizeof(kems) / sizeof(kems[0]))

static void test_kem_one(const struct kem_info *k)
{
    EVP_PKEY *pkey = t_keygen(libctx, k->name, NC_PROP), *pubonly = NULL, *privonly = NULL;
    unsigned char *pub = NULL, *priv = NULL, *ct = NULL, *ss = NULL, *ss2 = NULL, *ss3 = NULL;
    unsigned char *ct2 = NULL, *ss4 = NULL;
    size_t publen = 0, privlen = 0, ctlen = 0, sslen = 0, ss2len = 0, ss3len = 0, n;
    int before = t_stat(ncprov, "nc-encaps-count");

    CHECK(pkey != NULL);
    if (pkey == NULL)
        return;
    CHECK(t_is_from(pkey, "ncprovider"));
    CHECK(EVP_PKEY_is_a(pkey, k->name));
    CHECK(EVP_PKEY_get_bits(pkey) == (int)k->pk * 8);
    CHECK(EVP_PKEY_get_security_bits(pkey) >= 128);
    CHECK(EVP_PKEY_get_size(pkey) == (int)k->ct);

    CHECK(encaps(pkey, NC_PROP, &ct, &ctlen, &ss, &sslen));
    CHECK(ctlen == k->ct && sslen == k->ss);
    CHECK(decaps(pkey, NC_PROP, ct, ctlen, &ss2, &ss2len));
    CHECK(ss != NULL && ss2 != NULL && ss2len == sslen && memcmp(ss, ss2, sslen) == 0);
    CHECK(t_stat(ncprov, "nc-encaps-count") == before + 1);

    /* raw export and import */
    pub = get_raw(pkey, OSSL_PKEY_PARAM_PUB_KEY, &publen);
    priv = get_raw(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &privlen);
    CHECK(pub != NULL && publen == k->pk);
    CHECK(priv != NULL && privlen == k->sk);
    if (pub == NULL || priv == NULL || ct == NULL || ss == NULL)
        goto end;
    pubonly = from_raw(k->name, NC_PROP, pub, publen, NULL, 0, NULL, 0);
    CHECK(pubonly != NULL && t_is_from(pubonly, "ncprovider"));
    CHECK(pubonly != NULL && EVP_PKEY_eq(pubonly, pkey) == 1);
    privonly = from_raw(k->name, NC_PROP, NULL, 0, priv, privlen, NULL, 0);
    CHECK(privonly != NULL);
    if (pubonly != NULL && privonly != NULL) {
        size_t ct2len = 0, ss4len = 0;

        CHECK(encaps(pubonly, NC_PROP, &ct2, &ct2len, &ss4, &ss4len));
        CHECK(decaps(privonly, NC_PROP, ct2, ct2len, &ss3, &ss3len));
        CHECK(ss3 != NULL && ss4 != NULL && ss3len == ss4len && memcmp(ss3, ss4, ss3len) == 0);
        OPENSSL_free(ss3);
        ss3 = NULL;
        /* a public key cannot decapsulate */
        CHECK(!decaps(pubonly, NC_PROP, ct2, ct2len, &ss3, &ss3len));
        OPENSSL_free(ss3);
        ss3 = NULL;
    }
    if (k->has_seed) {
        unsigned char *seed;
        EVP_PKEY *fromseed;

        seed = get_raw(pkey, "seed", &n);
        CHECK(seed != NULL && n == 64);
        fromseed = from_raw(k->name, NC_PROP, NULL, 0, NULL, 0, seed, n);
        CHECK(fromseed != NULL && EVP_PKEY_eq(fromseed, pkey) == 1);
        EVP_PKEY_free(fromseed);
        /* seed and an expanded key that does not belong to it */
        priv[0] ^= 1;
        fromseed = from_raw(k->name, NC_PROP, NULL, 0, priv, privlen, seed, n);
        CHECK(fromseed == NULL);
        EVP_PKEY_free(fromseed);
        priv[0] ^= 1;
        OPENSSL_free(seed);
    }

    /* wrong lengths */
    {
        EVP_PKEY *bad = from_raw(k->name, NC_PROP, pub, publen - 1, NULL, 0, NULL, 0);

        CHECK(bad == NULL);
        EVP_PKEY_free(bad);
        bad = from_raw(k->name, NC_PROP, NULL, 0, priv, privlen - 1, NULL, 0);
        CHECK(bad == NULL);
        EVP_PKEY_free(bad);
        CHECK(!decaps(pkey, NC_PROP, ct, ctlen - 1, &ss3, &ss3len));
        OPENSSL_free(ss3);
        ss3 = NULL;
    }
    /* output buffers that are too small */
    {
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NC_PROP);
        unsigned char small[8];
        size_t l1 = sizeof(small), l2 = sslen;

        CHECK(pctx != NULL && EVP_PKEY_encapsulate_init(pctx, NULL) > 0);
        CHECK(EVP_PKEY_encapsulate(pctx, small, &l1, ss2, &l2) <= 0);
        EVP_PKEY_CTX_free(pctx);
        pctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NC_PROP);
        l1 = sizeof(small);
        CHECK(pctx != NULL && EVP_PKEY_decapsulate_init(pctx, NULL) > 0);
        CHECK(EVP_PKEY_decapsulate(pctx, small, &l1, ct, ctlen) <= 0);
        EVP_PKEY_CTX_free(pctx);
    }
    /* a modified ciphertext never yields the same secret */
    ct[ctlen - 1] ^= 0x01;
    ct[0] ^= 0x80;
    if (decaps(pkey, NC_PROP, ct, ctlen, &ss3, &ss3len))
        CHECK(ss3len == sslen && memcmp(ss, ss3, sslen) != 0);
 end:
    OPENSSL_free(pub);
    OPENSSL_clear_free(priv, privlen);
    OPENSSL_free(ct);
    OPENSSL_free(ct2);
    OPENSSL_free(ss);
    OPENSSL_free(ss2);
    OPENSSL_free(ss3);
    OPENSSL_free(ss4);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pubonly);
    EVP_PKEY_free(privonly);
}

/* An empty key of a TLS group type, as libssl makes it for the peer's share. */
static EVP_PKEY *param_key(const char *alg, const char *propq)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(libctx, alg, propq);
    EVP_PKEY *pkey = NULL;

    if (pctx != NULL && EVP_PKEY_paramgen_init(pctx) > 0
        && EVP_PKEY_CTX_set_group_name(pctx, alg) > 0)
        (void)EVP_PKEY_paramgen(pctx, &pkey);
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

/* The TLS path of the key management: encoded public key (= key share) in and out, and the
 * validation of a peer's share. */
static void test_kem_shares(void)
{
    size_t i;

    for (i = 0; i < N_KEMS; i++) {
        const struct kem_info *k = &kems[i];
        EVP_PKEY *pkey = t_keygen(libctx, k->name, NC_PROP), *peer = param_key(k->name, NC_PROP);
        unsigned char *share = NULL;
        size_t sharelen;

        CHECK(pkey != NULL && peer != NULL);
        if (pkey == NULL || peer == NULL)
            goto next;
        sharelen = EVP_PKEY_get1_encoded_public_key(pkey, &share);
        CHECK(share != NULL && sharelen == k->pk);
        if (share == NULL)
            goto next;
        /* wrong length: one byte short, one byte long (the buffer has the room) */
        CHECK(EVP_PKEY_set1_encoded_public_key(peer, share, sharelen - 1) <= 0);
        CHECK(EVP_PKEY_set1_encoded_public_key(peer, share, 0) <= 0);
        CHECK(EVP_PKEY_set1_encoded_public_key(peer, share, sharelen) > 0);
        CHECK(EVP_PKEY_eq(peer, pkey) == 1);
        if (strncmp(k->name, "HQC", 3) != 0) {
            /* an ML-KEM encapsulation key with a coefficient >= q (FIPS 203 Sec. 7.2) */
            size_t off = strcmp(k->name, "SecP256r1MLKEM768") == 0 ? 65
                         : strcmp(k->name, "SecP384r1MLKEM1024") == 0 ? 97 : 0;
            unsigned char s0 = share[off], s1 = share[off + 1];

            share[off] = 0xff;
            share[off + 1] |= 0x0f;
            CHECK(EVP_PKEY_set1_encoded_public_key(peer, share, sharelen) <= 0);
            share[off] = s0;
            share[off + 1] = s1;
            if (off != 0) {
                /* a point that is not on the curve */
                share[off - 1] ^= 0x01;
                CHECK(EVP_PKEY_set1_encoded_public_key(peer, share, sharelen) <= 0);
                share[off - 1] ^= 0x01;
                /* not an uncompressed point */
                share[0] = 0x02;
                CHECK(EVP_PKEY_set1_encoded_public_key(peer, share, sharelen) <= 0);
                share[0] = 0x04;
            }
            CHECK(EVP_PKEY_set1_encoded_public_key(peer, share, sharelen) > 0);
        }
 next:
        OPENSSL_free(share);
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(peer);
    }
}

/* ML-KEM: this provider <-> OpenSSL's own implementation, raw keys, seeds and PKCS#8/SPKI. */
static void test_mlkem_interop(void)
{
    static const char *const names[] = { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };
    size_t i;

    if (!t_native_has(libctx, "ML-KEM-768")) {
        SKIP("ML-KEM interoperability with OpenSSL's own implementation needs OpenSSL >= 3.5");
        return;
    }
    for (i = 0; i < 3; i++) {
        EVP_PKEY *ours = t_keygen(libctx, names[i], NC_PROP);
        EVP_PKEY *native = t_keygen(libctx, names[i], DEF_PROP);
        EVP_PKEY *ours_pub_native = NULL, *native_pub_ours = NULL, *k = NULL;
        unsigned char *pub = NULL, *seed = NULL, *ct = NULL, *ss = NULL, *ss2 = NULL;
        size_t publen = 0, seedlen = 0, ctlen = 0, sslen = 0, ss2len = 0;
        char *pem = NULL;
        long pemlen = 0;

        CHECK(ours != NULL && native != NULL);
        CHECK(t_is_from(ours, "ncprovider") && t_is_from(native, "default"));
        if (ours == NULL || native == NULL)
            goto next;

        /* our encapsulation -> OpenSSL's decapsulation */
        pub = get_raw(native, OSSL_PKEY_PARAM_PUB_KEY, &publen);
        native_pub_ours = from_raw(names[i], NC_PROP, pub, publen, NULL, 0, NULL, 0);
        CHECK(native_pub_ours != NULL && t_is_from(native_pub_ours, "ncprovider"));
        CHECK(encaps(native_pub_ours, NC_PROP, &ct, &ctlen, &ss, &sslen));
        CHECK(decaps(native, DEF_PROP, ct, ctlen, &ss2, &ss2len));
        CHECK(ss != NULL && ss2 != NULL && sslen == ss2len && memcmp(ss, ss2, sslen) == 0);
        OPENSSL_free(pub); OPENSSL_free(ct); OPENSSL_free(ss); OPENSSL_free(ss2);
        pub = ct = ss = ss2 = NULL;

        /* OpenSSL's encapsulation -> our decapsulation */
        pub = get_raw(ours, OSSL_PKEY_PARAM_PUB_KEY, &publen);
        ours_pub_native = from_raw(names[i], DEF_PROP, pub, publen, NULL, 0, NULL, 0);
        CHECK(ours_pub_native != NULL && t_is_from(ours_pub_native, "default"));
        CHECK(encaps(ours_pub_native, DEF_PROP, &ct, &ctlen, &ss, &sslen));
        CHECK(decaps(ours, NC_PROP, ct, ctlen, &ss2, &ss2len));
        CHECK(ss != NULL && ss2 != NULL && sslen == ss2len && memcmp(ss, ss2, sslen) == 0);
        OPENSSL_free(ct); OPENSSL_free(ss); OPENSSL_free(ss2);
        ct = ss = ss2 = NULL;

        /* the same seed gives the same key pair in both implementations */
        seed = get_raw(ours, "seed", &seedlen);
        k = from_raw(names[i], DEF_PROP, NULL, 0, NULL, 0, seed, seedlen);
        CHECK(k != NULL && t_is_from(k, "default"));
        if (k != NULL) {
            unsigned char *pub2;
            size_t pub2len;

            pub2 = get_raw(k, OSSL_PKEY_PARAM_PUB_KEY, &pub2len);
            CHECK(pub2 != NULL && pub2len == publen && memcmp(pub, pub2, publen) == 0);
            OPENSSL_free(pub2);
        }
        EVP_PKEY_free(k);

        /* PKCS#8 written here, read by OpenSSL's decoder, and the reverse */
        pem = to_pem(ours, 1, NC_PROP, &pemlen);
        CHECK(pem != NULL);
        k = pem != NULL ? from_pem(pem, pemlen, 1, DEF_PROP) : NULL;
        CHECK(k != NULL && t_is_from(k, "default"));
        if (k != NULL) {
            unsigned char *pub2;
            size_t pub2len;

            pub2 = get_raw(k, OSSL_PKEY_PARAM_PUB_KEY, &pub2len);
            CHECK(pub2 != NULL && pub2len == publen && memcmp(pub, pub2, publen) == 0);
            OPENSSL_free(pub2);
        }
        EVP_PKEY_free(k);
        OPENSSL_free(pem);
        pem = to_pem(native, 1, DEF_PROP, &pemlen);
        CHECK(pem != NULL);
        k = pem != NULL ? from_pem(pem, pemlen, 1, NC_PREF) : NULL;
        CHECK(k != NULL && t_is_from(k, "ncprovider"));
        if (k != NULL) {
            CHECK(encaps(native, DEF_PROP, &ct, &ctlen, &ss, &sslen));
            CHECK(decaps(k, NC_PROP, ct, ctlen, &ss2, &ss2len));
            CHECK(ss != NULL && ss2 != NULL && sslen == ss2len && memcmp(ss, ss2, sslen) == 0);
        }
        EVP_PKEY_free(k);
        OPENSSL_free(pem);
        pem = to_pem(native, 0, DEF_PROP, &pemlen);
        k = pem != NULL ? from_pem(pem, pemlen, 0, NC_PREF) : NULL;
        CHECK(k != NULL && t_is_from(k, "ncprovider"));
        EVP_PKEY_free(k);
 next:
        OPENSSL_free(pem);
        OPENSSL_free(pub); OPENSSL_free(seed); OPENSSL_free(ct); OPENSSL_free(ss);
        OPENSSL_free(ss2);
        EVP_PKEY_free(ours); EVP_PKEY_free(native);
        EVP_PKEY_free(ours_pub_native); EVP_PKEY_free(native_pub_ours);
    }
}

/* The three TLS groups at the EVP level: client and server steps split between this provider
 * and OpenSSL's own implementation, exactly as libssl drives them. */
static void test_hybrid_interop(void)
{
    static const char *const names[] = {
        "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"
    };
    size_t i;
    int dir;

    if (!t_native_has(libctx, "X25519MLKEM768")) {
        SKIP("hybrid group interoperability with OpenSSL's own implementation needs OpenSSL >= 3.5");
        return;
    }
    for (i = 0; i < 3; i++) {
        for (dir = 0; dir < 2; dir++) {
            const char *cprop = dir == 0 ? NC_PROP : DEF_PROP;
            const char *sprop = dir == 0 ? DEF_PROP : NC_PROP;
            EVP_PKEY *client = t_keygen(libctx, names[i], cprop);
            EVP_PKEY *peer = param_key(names[i], sprop);
            unsigned char *share = NULL, *ct = NULL, *ss = NULL, *ss2 = NULL;
            size_t sharelen = 0, ctlen = 0, sslen = 0, ss2len = 0;

            CHECK(client != NULL && peer != NULL);
            if (client == NULL || peer == NULL)
                goto next;
            CHECK(t_is_from(client, dir == 0 ? "ncprovider" : "default"));
            CHECK(t_is_from(peer, dir == 0 ? "default" : "ncprovider"));
            sharelen = EVP_PKEY_get1_encoded_public_key(client, &share);
            CHECK(share != NULL && sharelen > 0);
            CHECK(EVP_PKEY_set1_encoded_public_key(peer, share, sharelen) > 0);
            CHECK(encaps(peer, sprop, &ct, &ctlen, &ss, &sslen));
            CHECK(decaps(client, cprop, ct, ctlen, &ss2, &ss2len));
            CHECK(ss != NULL && ss2 != NULL && sslen == ss2len && memcmp(ss, ss2, sslen) == 0);
 next:
            OPENSSL_free(share); OPENSSL_free(ct); OPENSSL_free(ss); OPENSSL_free(ss2);
            EVP_PKEY_free(client); EVP_PKEY_free(peer);
        }
    }
}

/* ---- 2a. CMS KEMRecipientInfo with ML-KEM keys (OpenSSL >= 3.6) ---- */

#if defined(OSSL_PKEY_PARAM_CMS_RI_TYPE) && !defined(OPENSSL_NO_CMS)
# define HAVE_KEMRI 1
#else
# define HAVE_KEMRI 0
#endif

static int gettable_has(const char *alg, const char *propq, const char *param)
{
    EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(libctx, alg, propq);
    const OSSL_PARAM *list = km != NULL ? EVP_KEYMGMT_gettable_params(km) : NULL;
    int r = list != NULL && OSSL_PARAM_locate_const(list, param) != NULL;

    EVP_KEYMGMT_free(km);
    ERR_clear_error();
    return r;
}

#if HAVE_KEMRI
/* A certificate for the ML-KEM public key, signed by an EC P-256 key of the default provider.
 * X509_set_pubkey() keeps the EVP_PKEY itself, so the encapsulation of CMS runs in the
 * provider of pub. */
static X509 *kem_cert(EVP_PKEY *pub, EVP_PKEY *ca, long serial)
{
    X509 *x = X509_new_ex(libctx, NULL);
    X509_NAME *name = X509_NAME_new();
    int ok = x != NULL && name != NULL
             && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                           (const unsigned char *)"ncprovider KEM test", -1, -1, 0)
             && X509_set_version(x, X509_VERSION_3)
             && ASN1_INTEGER_set(X509_get_serialNumber(x), serial)
             && X509_set_issuer_name(x, name) && X509_set_subject_name(x, name)
             && X509_gmtime_adj(X509_getm_notBefore(x), 0)
             && X509_gmtime_adj(X509_getm_notAfter(x), 3600L)
             && X509_set_pubkey(x, pub) && X509_sign(x, ca, EVP_sha256()) > 0;

    X509_NAME_free(name);
    if (!ok) {
        X509_free(x);
        x = NULL;
    }
    return x;
}

/* EnvelopedData (AES-256-CBC) for the certificate, serialized to DER. propq: the property
 * query of the CMS operation (which provider encapsulates, see kem_cert). The recipient info
 * must be a KEMRecipientInfo with HKDF-SHA256 (the KDF the key reports). */
static unsigned char *cms_encrypt_der(X509 *cert, const char *propq, const unsigned char *data,
                                      size_t datalen, int *len)
{
    STACK_OF(X509) *certs = sk_X509_new_null();
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(libctx, "AES-256-CBC", DEF_PROP);
    BIO *in = BIO_new_mem_buf(data, (int)datalen);
    CMS_ContentInfo *cms = NULL;
    STACK_OF(CMS_RecipientInfo) *ris;
    CMS_RecipientInfo *ri;
    X509_ALGOR *kdf;
    const ASN1_OBJECT *kdf_obj = NULL;
    unsigned char *der = NULL;
    int ok = 0;

    *len = 0;
    if (certs != NULL && cipher != NULL && in != NULL && sk_X509_push(certs, cert) > 0)
        cms = CMS_encrypt_ex(certs, in, cipher, CMS_BINARY, libctx, propq);
    ris = cms != NULL ? CMS_get0_RecipientInfos(cms) : NULL;
    ri = ris != NULL && sk_CMS_RecipientInfo_num(ris) == 1 ? sk_CMS_RecipientInfo_value(ris, 0)
                                                           : NULL;
    if (ri != NULL && CMS_RecipientInfo_type(ri) == CMS_RECIPINFO_KEM
        && (kdf = CMS_RecipientInfo_kemri_get0_kdf_alg(ri)) != NULL) {
        X509_ALGOR_get0(&kdf_obj, NULL, NULL, kdf);
        ok = kdf_obj != NULL && OBJ_obj2nid(kdf_obj) == NID_HKDF_SHA256;
    }
    if (ok && (*len = i2d_CMS_ContentInfo(cms, &der)) <= 0) {
        der = NULL;
        *len = 0;
    }
    CMS_ContentInfo_free(cms);
    BIO_free(in);
    EVP_CIPHER_free(cipher);
    sk_X509_free(certs);
    return der;
}

/* Parse the DER in a CMS object of libctx / propq and decrypt with priv. */
static int cms_decrypt_der(const unsigned char *der, int len, EVP_PKEY *priv, X509 *cert,
                           const char *propq, const unsigned char *data, size_t datalen)
{
    CMS_ContentInfo *cms = CMS_ContentInfo_new_ex(libctx, propq);
    const unsigned char *p = der;
    BIO *out = BIO_new(BIO_s_mem());
    char *got = NULL;
    long gotlen;
    int ok = 0;

    if (cms != NULL && out != NULL && d2i_CMS_ContentInfo(&cms, &p, len) != NULL
        && CMS_decrypt(cms, priv, cert, NULL, out, CMS_BINARY) == 1) {
        gotlen = BIO_get_mem_data(out, &got);
        ok = gotlen == (long)datalen && memcmp(got, data, datalen) == 0;
    }
    BIO_free(out);
    CMS_ContentInfo_free(cms);
    ERR_clear_error();
    return ok;
}
#endif

static void test_cms_kemri(void)
{
    static const char *const names[] = { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };
    size_t i;

    if (!HAVE_KEMRI) {
        /* headers without the parameters (OpenSSL < 3.6, or no CMS): not offered */
        for (i = 0; i < 3; i++) {
            CHECK(!gettable_has(names[i], NC_PROP, "ri-type"));
            CHECK(!gettable_has(names[i], NC_PROP, "kemri-kdf-alg"));
        }
        SKIP("CMS KEMRecipientInfo with ML-KEM needs OpenSSL >= 3.6 with CMS");
        return;
    }
    if (OpenSSL_version_num() < 0x30600000L) {
        SKIP("CMS KEMRecipientInfo: the module was built for OpenSSL >= 3.6, this is older");
        return;
    }
#if HAVE_KEMRI
    {
        static const unsigned char data[] = "CMS KEMRecipientInfo through ncprovider's ML-KEM";
        const size_t datalen = sizeof(data) - 1;
        EVP_PKEY *ca = EVP_PKEY_Q_keygen(libctx, DEF_PROP, "EC", "P-256");
        EVP_PKEY *hqc = t_keygen(libctx, "HQC-1", NC_PROP);
        int ri = -1;

        CHECK(ca != NULL);
        /* other KEMs of this provider: no CMS specification, parameters not offered */
        CHECK(!gettable_has("HQC-1", NC_PROP, OSSL_PKEY_PARAM_CMS_RI_TYPE));
        CHECK(!gettable_has("X25519MLKEM768", NC_PROP, OSSL_PKEY_PARAM_CMS_RI_TYPE));
        CHECK(hqc != NULL && !EVP_PKEY_get_int_param(hqc, OSSL_PKEY_PARAM_CMS_RI_TYPE, &ri));
        EVP_PKEY_free(hqc);
        for (i = 0; ca != NULL && i < 3; i++) {
            EVP_PKEY *ours = t_keygen(libctx, names[i], NC_PROP), *native = NULL, *other;
            X509 *cert_ours = NULL, *cert_native = NULL;
            unsigned char kdf_o[64], kdf_n[64], *seed = NULL, *der = NULL;
            size_t kdf_olen = 0, kdf_nlen = 0, seedlen = 0;
            int derlen = 0, enc, dec;

            CHECK(gettable_has(names[i], NC_PROP, OSSL_PKEY_PARAM_CMS_RI_TYPE));
            CHECK(gettable_has(names[i], NC_PROP, OSSL_PKEY_PARAM_CMS_KEMRI_KDF_ALGORITHM));
            CHECK(ours != NULL);
            if (ours == NULL)
                continue;
            seed = get_raw(ours, "seed", &seedlen);
            native = from_raw(names[i], DEF_PROP, NULL, 0, NULL, 0, seed, seedlen);
            CHECK(native != NULL && t_is_from(native, "default"));
            if (native == NULL)
                goto next;

            /* the same values as OpenSSL's own ML-KEM */
            ri = -1;
            CHECK(EVP_PKEY_get_int_param(ours, OSSL_PKEY_PARAM_CMS_RI_TYPE, &ri)
                  && ri == CMS_RECIPINFO_KEM);
            CHECK(EVP_PKEY_get_octet_string_param(ours, OSSL_PKEY_PARAM_CMS_KEMRI_KDF_ALGORITHM,
                                                  kdf_o, sizeof(kdf_o), &kdf_olen)
                  && EVP_PKEY_get_octet_string_param(native,
                                                     OSSL_PKEY_PARAM_CMS_KEMRI_KDF_ALGORITHM,
                                                     kdf_n, sizeof(kdf_n), &kdf_nlen)
                  && kdf_olen == kdf_nlen && memcmp(kdf_o, kdf_n, kdf_olen) == 0);

            /* one certificate (same issuer and serial) per implementation of the public key */
            cert_ours = kem_cert(ours, ca, (long)(10 + i));
            cert_native = kem_cert(native, ca, (long)(10 + i));
            CHECK(cert_ours != NULL && cert_native != NULL);
            if (cert_ours == NULL || cert_native == NULL)
                goto next;

            /* encapsulation here, decapsulation by OpenSSL */
            enc = t_stat(ncprov, "nc-encaps-count");
            der = cms_encrypt_der(cert_ours, NC_PREF, data, datalen, &derlen);
            CHECK(der != NULL && t_stat(ncprov, "nc-encaps-count") == enc + 1);
            dec = t_stat(ncprov, "nc-decaps-count");
            CHECK(der != NULL
                  && cms_decrypt_der(der, derlen, native, cert_native, DEF_PROP, data, datalen));
            CHECK(t_stat(ncprov, "nc-decaps-count") == dec);
            /* ... and by this provider */
            CHECK(der != NULL
                  && cms_decrypt_der(der, derlen, ours, cert_ours, NC_PREF, data, datalen));
            CHECK(t_stat(ncprov, "nc-decaps-count") == dec + 1);
            OPENSSL_free(der);

            /* encapsulation by OpenSSL, decapsulation here */
            enc = t_stat(ncprov, "nc-encaps-count");
            der = cms_encrypt_der(cert_native, DEF_PROP, data, datalen, &derlen);
            CHECK(der != NULL && t_stat(ncprov, "nc-encaps-count") == enc);
            dec = t_stat(ncprov, "nc-decaps-count");
            CHECK(der != NULL
                  && cms_decrypt_der(der, derlen, ours, cert_ours, NC_PREF, data, datalen));
            CHECK(t_stat(ncprov, "nc-decaps-count") == dec + 1);

            /* another private key does not decrypt (ML-KEM's implicit rejection gives another
             * secret, the key unwrap fails) */
            other = t_keygen(libctx, names[i], NC_PROP);
            CHECK(other != NULL && der != NULL
                  && !cms_decrypt_der(der, derlen, other, cert_ours, NC_PREF, data, datalen));
            EVP_PKEY_free(other);
            OPENSSL_free(der);
 next:
            OPENSSL_clear_free(seed, seedlen);
            X509_free(cert_ours);
            X509_free(cert_native);
            EVP_PKEY_free(native);
            EVP_PKEY_free(ours);
        }
        EVP_PKEY_free(ca);
    }
#endif
}

/* ---- 3. signatures ---- */

struct sig_info {
    const char *name;
    size_t pk, sk, sig;
    int slow;
};
static const struct sig_info sigs[] = {
    { "ML-DSA-44", 1312, 2560, 2420, 0 },
    { "ML-DSA-65", 1952, 4032, 3309, 0 },
    { "ML-DSA-87", 2592, 4896, 4627, 0 },
    { "SLH-DSA-SHA2-128f", 32, 64, 17088, 0 },
    { "SLH-DSA-SHA2-192f", 48, 96, 35664, 0 },
    { "SLH-DSA-SHA2-256f", 64, 128, 49856, 0 },
    { "SLH-DSA-SHAKE-128f", 32, 64, 17088, 0 },
    { "SLH-DSA-SHAKE-192f", 48, 96, 35664, 0 },
    { "SLH-DSA-SHAKE-256f", 64, 128, 49856, 0 },
    { "SLH-DSA-SHA2-128s", 32, 64, 7856, 1 },
    { "SLH-DSA-SHA2-192s", 48, 96, 16224, 1 },
    { "SLH-DSA-SHA2-256s", 64, 128, 29792, 1 },
    { "SLH-DSA-SHAKE-128s", 32, 64, 7856, 1 },
    { "SLH-DSA-SHAKE-192s", 48, 96, 16224, 1 },
    { "SLH-DSA-SHAKE-256s", 64, 128, 29792, 1 },
};
#define N_SIGS (sizeof(sigs) / sizeof(sigs[0]))

static const unsigned char msg[] = "libnewciphers provider test message";
#define MSGLEN (sizeof(msg) - 1)

static void test_sig_one(const struct sig_info *s)
{
    EVP_PKEY *pkey = t_keygen(libctx, s->name, NC_PROP), *k = NULL;
    unsigned char *sig = NULL, *sig2 = NULL, *pub = NULL, *priv = NULL;
    size_t siglen = 0, sig2len = 0, publen = 0, privlen = 0;
    unsigned char ctxstr[] = "context";
    OSSL_PARAM ctxparams[3];
    int det = 1;
    char *pem = NULL, mdname[32] = "x";
    long pemlen = 0;
    EVP_MD_CTX *mctx;

    CHECK(pkey != NULL);
    if (pkey == NULL)
        return;
    CHECK(t_is_from(pkey, "ncprovider"));
    CHECK(EVP_PKEY_get_size(pkey) == (int)s->sig);
    /* no digest: "UNDEF", mandatory (return value 2) */
    CHECK(EVP_PKEY_get_default_digest_name(pkey, mdname, sizeof(mdname)) == 2
          && strcmp(mdname, "UNDEF") == 0);

    CHECK(do_sign(pkey, NC_PROP, NULL, msg, MSGLEN, &sig, &siglen));
    CHECK(siglen == s->sig);
    if (sig == NULL)
        goto end;
    CHECK(do_verify(pkey, NC_PROP, NULL, msg, MSGLEN, sig, siglen));
    CHECK(!do_verify(pkey, NC_PROP, NULL, msg, MSGLEN - 1, sig, siglen));
    CHECK(!do_verify(pkey, NC_PROP, NULL, msg, MSGLEN, sig, siglen - 1));
    sig[siglen / 2] ^= 0x04;
    CHECK(!do_verify(pkey, NC_PROP, NULL, msg, MSGLEN, sig, siglen));
    sig[siglen / 2] ^= 0x04;

    /* a digest name is refused: the schemes sign the message itself */
    mctx = EVP_MD_CTX_new();
    CHECK(mctx != NULL
          && EVP_DigestSignInit_ex(mctx, NULL, "SHA256", libctx, NC_PROP, pkey, NULL) <= 0);
    EVP_MD_CTX_free(mctx);

    /* update/final (buffered) verifies the one-shot signature */
    mctx = EVP_MD_CTX_new();
    CHECK(mctx != NULL
          && EVP_DigestVerifyInit_ex(mctx, NULL, NULL, libctx, NC_PROP, pkey, NULL) > 0
          && EVP_DigestVerifyUpdate(mctx, msg, 5) > 0
          && EVP_DigestVerifyUpdate(mctx, msg + 5, MSGLEN - 5) > 0
          && EVP_DigestVerifyFinal(mctx, sig, siglen) == 1);
    EVP_MD_CTX_free(mctx);

    /* raw keys */
    pub = get_raw(pkey, OSSL_PKEY_PARAM_PUB_KEY, &publen);
    priv = get_raw(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &privlen);
    CHECK(pub != NULL && publen == s->pk && priv != NULL && privlen == s->sk);
    k = from_raw(s->name, NC_PROP, pub, publen, NULL, 0, NULL, 0);
    CHECK(k != NULL && do_verify(k, NC_PROP, NULL, msg, MSGLEN, sig, siglen));
    CHECK(k != NULL && !do_sign(k, NC_PROP, NULL, msg, MSGLEN, &sig2, &sig2len));
    OPENSSL_free(sig2);
    sig2 = NULL;
    EVP_PKEY_free(k);
    /* private key alone: the public key is derived from it */
    k = from_raw(s->name, NC_PROP, NULL, 0, priv, privlen, NULL, 0);
    CHECK(k != NULL && EVP_PKEY_eq(k, pkey) == 1);
    EVP_PKEY_free(k);
    k = NULL;

    if (!s->slow || !quick) {
        /* context string and deterministic signing */
        ctxparams[0] = OSSL_PARAM_construct_octet_string("context-string", ctxstr, 7);
        ctxparams[1] = OSSL_PARAM_construct_int("deterministic", &det);
        ctxparams[2] = OSSL_PARAM_construct_end();
        CHECK(do_sign(pkey, NC_PROP, ctxparams, msg, MSGLEN, &sig2, &sig2len));
        CHECK(sig2 != NULL && do_verify(pkey, NC_PROP, ctxparams, msg, MSGLEN, sig2, sig2len));
        CHECK(sig2 != NULL && !do_verify(pkey, NC_PROP, NULL, msg, MSGLEN, sig2, sig2len));
        if (sig2 != NULL) {
            unsigned char *sig3 = NULL;
            size_t sig3len = 0;

            CHECK(do_sign(pkey, NC_PROP, ctxparams, msg, MSGLEN, &sig3, &sig3len));
            CHECK(sig3 != NULL && sig3len == sig2len && memcmp(sig2, sig3, sig2len) == 0);
            OPENSSL_free(sig3);
            /* hedged (default) signatures differ */
            CHECK(do_sign(pkey, NC_PROP, NULL, msg, MSGLEN, &sig3, &sig3len));
            CHECK(sig3 != NULL && memcmp(sig, sig3, siglen) != 0);
            OPENSSL_free(sig3);
        }
        OPENSSL_free(sig2);
        sig2 = NULL;
        /* context string longer than 255 bytes */
        {
            unsigned char longctx[256] = { 0 };
            OSSL_PARAM lp[2];

            lp[0] = OSSL_PARAM_construct_octet_string("context-string", longctx, 256);
            lp[1] = OSSL_PARAM_construct_end();
            CHECK(!do_sign(pkey, NC_PROP, lp, msg, MSGLEN, &sig2, &sig2len));
            OPENSSL_free(sig2);
            sig2 = NULL;
        }
    }

    /* PEM (PKCS#8 / SubjectPublicKeyInfo) through this provider's encoders and decoders */
    pem = to_pem(pkey, 1, NC_PROP, &pemlen);
    CHECK(pem != NULL && strstr(pem, "-----BEGIN PRIVATE KEY-----") != NULL);
    k = pem != NULL ? from_pem(pem, pemlen, 1, NC_PREF) : NULL;
    CHECK(k != NULL && t_is_from(k, "ncprovider") && EVP_PKEY_eq(k, pkey) == 1);
    EVP_PKEY_free(k);
    if (pem != NULL) {
        /* damaged structure */
        pem[40] = pem[40] == 'A' ? 'B' : 'A';
        k = from_pem(pem, pemlen, 1, NC_PREF);
        if (k != NULL)
            CHECK(EVP_PKEY_eq(k, pkey) != 1);
        EVP_PKEY_free(k);
        ERR_clear_error();
    }
    OPENSSL_free(pem);
    /* A request for an encrypted private key is never answered with a clear-text one: this
     * provider's encoder refuses, or OpenSSL encrypts. */
    {
        BIO *bio = BIO_new(BIO_s_mem());
        EVP_CIPHER *aes = EVP_CIPHER_fetch(libctx, "AES-256-CBC", NULL);
        char *data = NULL;
        long n;
        int rc;

        CHECK(bio != NULL && aes != NULL);
        rc = PEM_write_bio_PrivateKey_ex(bio, pkey, aes, (const unsigned char *)"secret", 6,
                                         NULL, NULL, libctx, NC_PROP);
        ERR_clear_error();
        n = BIO_get_mem_data(bio, &data);
        CHECK(n < 27 || memcmp(data, "-----BEGIN PRIVATE KEY-----", 27) != 0);
        CHECK(rc == 0 || (n > 37 && memcmp(data, "-----BEGIN ENCRYPTED PRIVATE KEY-----", 37) == 0));
        BIO_free(bio);
        EVP_CIPHER_free(aes);
    }
    pem = to_pem(pkey, 0, NC_PROP, &pemlen);
    CHECK(pem != NULL && strstr(pem, "-----BEGIN PUBLIC KEY-----") != NULL);
    k = pem != NULL ? from_pem(pem, pemlen, 0, NC_PREF) : NULL;
    CHECK(k != NULL && t_is_from(k, "ncprovider")
          && do_verify(k, NC_PROP, NULL, msg, MSGLEN, sig, siglen));
    EVP_PKEY_free(k);
    k = NULL;

    /* interoperability with OpenSSL's own implementation */
    if (t_native_has(libctx, s->name)) {
        EVP_PKEY *native;

        /* signed here, verified there (public key through SubjectPublicKeyInfo) */
        native = pem != NULL ? from_pem(pem, pemlen, 0, DEF_PROP) : NULL;
        CHECK(native != NULL && t_is_from(native, "default"));
        CHECK(native != NULL && do_verify(native, DEF_PROP, NULL, msg, MSGLEN, sig, siglen));
        EVP_PKEY_free(native);
        if (!s->slow || !quick) {
            /* our private key (PKCS#8) loaded by OpenSSL: signed there, verified here */
            OPENSSL_free(pem);
            pem = to_pem(pkey, 1, NC_PROP, &pemlen);
            native = pem != NULL ? from_pem(pem, pemlen, 1, DEF_PROP) : NULL;
            CHECK(native != NULL && t_is_from(native, "default"));
            CHECK(native != NULL && do_sign(native, DEF_PROP, NULL, msg, MSGLEN, &sig2, &sig2len));
            CHECK(sig2 != NULL && do_verify(pkey, NC_PROP, NULL, msg, MSGLEN, sig2, sig2len));
            OPENSSL_free(sig2);
            sig2 = NULL;
            EVP_PKEY_free(native);
            /* a key generated by OpenSSL, its PKCS#8 read by this provider */
            native = t_keygen(libctx, s->name, DEF_PROP);
            OPENSSL_free(pem);
            pem = native != NULL ? to_pem(native, 1, DEF_PROP, &pemlen) : NULL;
            k = pem != NULL ? from_pem(pem, pemlen, 1, NC_PREF) : NULL;
            CHECK(k != NULL && t_is_from(k, "ncprovider"));
            CHECK(k != NULL && do_sign(k, NC_PROP, NULL, msg, MSGLEN, &sig2, &sig2len));
            CHECK(sig2 != NULL && native != NULL
                  && do_verify(native, DEF_PROP, NULL, msg, MSGLEN, sig2, sig2len));
            EVP_PKEY_free(native);
        }
    } else {
        static int said;

        if (!said)
            SKIP("signature interoperability with OpenSSL's own ML-DSA / SLH-DSA needs OpenSSL >= 3.5");
        said = 1;
    }
 end:
    OPENSSL_free(pem);
    OPENSSL_free(sig);
    OPENSSL_free(sig2);
    OPENSSL_free(pub);
    OPENSSL_clear_free(priv, privlen);
    EVP_PKEY_free(k);
    EVP_PKEY_free(pkey);
}

/* ---- 3a. ML-DSA external mu (FIPS 204 Algorithm 7 line 6; OpenSSL's "mu" parameter) ---- */

#define MU_BYTES 64

/* mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || ctxlen || ctx || M, 64), computed here with
 * OpenSSL's SHAKE256 and nothing of the provider or the library */
static int mu_compute(EVP_PKEY *pkey, const unsigned char *ctxstr, size_t ctxlen,
                      const unsigned char *m, size_t mlen, unsigned char mu[MU_BYTES])
{
    EVP_MD *shake = EVP_MD_fetch(libctx, "SHAKE256", DEF_PROP);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned char tr[64], hdr[2];
    unsigned char *pub = NULL;
    size_t publen = 0;
    int ok = 0;

    hdr[0] = 0;
    hdr[1] = (unsigned char)ctxlen;
    pub = get_raw(pkey, OSSL_PKEY_PARAM_PUB_KEY, &publen);
    if (shake != NULL && md != NULL && pub != NULL && ctxlen <= 255
        && EVP_DigestInit_ex2(md, shake, NULL) && EVP_DigestUpdate(md, pub, publen)
        && EVP_DigestFinalXOF(md, tr, sizeof(tr))
        && EVP_DigestInit_ex2(md, shake, NULL) && EVP_DigestUpdate(md, tr, sizeof(tr))
        && EVP_DigestUpdate(md, hdr, 2) && (ctxlen == 0 || EVP_DigestUpdate(md, ctxstr, ctxlen))
        && EVP_DigestUpdate(md, m, mlen) && EVP_DigestFinalXOF(md, mu, MU_BYTES))
        ok = 1;
    OPENSSL_free(pub);
    EVP_MD_CTX_free(md);
    EVP_MD_free(shake);
    return ok;
}

/* EVP_PKEY_sign / EVP_PKEY_verify on tbs. msg_init: start with EVP_PKEY_sign_message_init /
 * EVP_PKEY_verify_message_init (OpenSSL >= 3.4; the way OpenSSL documents external mu),
 * otherwise with EVP_PKEY_sign_init_ex / EVP_PKEY_verify_init_ex. */
#ifdef OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT
# define HAVE_MSG_INIT 1
#else
# define HAVE_MSG_INIT 0
#endif
static int pkey_signverify(EVP_PKEY *pkey, const char *propq, int msg_init, int verify,
                           const OSSL_PARAM *params, const unsigned char *tbs, size_t tbslen,
                           unsigned char **sig, size_t *siglen)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, propq);
    int ok = 0, rc = 0;

    if (pctx == NULL)
        return 0;
    if (msg_init) {
#if HAVE_MSG_INIT
        EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(libctx, EVP_PKEY_get0_type_name(pkey), propq);

        if (alg != NULL)
            rc = verify ? EVP_PKEY_verify_message_init(pctx, alg, params)
                        : EVP_PKEY_sign_message_init(pctx, alg, params);
        EVP_SIGNATURE_free(alg);
#endif
    } else {
        rc = verify ? EVP_PKEY_verify_init_ex(pctx, params) : EVP_PKEY_sign_init_ex(pctx, params);
    }
    if (rc > 0) {
        if (verify) {
            ok = EVP_PKEY_verify(pctx, *sig, *siglen, tbs, tbslen) == 1;
        } else {
            *sig = NULL;
            if (EVP_PKEY_sign(pctx, NULL, siglen, tbs, tbslen) > 0
                && (*sig = OPENSSL_malloc(*siglen)) != NULL
                && EVP_PKEY_sign(pctx, *sig, siglen, tbs, tbslen) > 0) {
                ok = 1;
            } else {
                OPENSSL_free(*sig);
                *sig = NULL;
            }
        }
    }
    EVP_PKEY_CTX_free(pctx);
    ERR_clear_error();
    return ok;
}

static int sign_with(EVP_PKEY *pkey, const char *propq, int msg_init, const OSSL_PARAM *params,
                     const unsigned char *tbs, size_t tbslen, unsigned char **sig,
                     size_t *siglen)
{
    return pkey_signverify(pkey, propq, msg_init, 0, params, tbs, tbslen, sig, siglen);
}

static int verify_with(EVP_PKEY *pkey, const char *propq, int msg_init,
                       const OSSL_PARAM *params, const unsigned char *tbs, size_t tbslen,
                       unsigned char *sig, size_t siglen)
{
    return pkey_signverify(pkey, propq, msg_init, 1, params, tbs, tbslen, &sig, &siglen);
}

static int settable_has(const char *alg, const char *propq, const char *param)
{
    EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(libctx, alg, propq);
    const OSSL_PARAM *list = s != NULL ? EVP_SIGNATURE_settable_ctx_params(s) : NULL;
    int r = list != NULL && OSSL_PARAM_locate_const(list, param) != NULL;

    EVP_SIGNATURE_free(s);
    ERR_clear_error();
    return r;
}

static void test_mldsa_mu_one(const char *name)
{
    EVP_PKEY *pkey = t_keygen(libctx, name, NC_PROP), *native = NULL;
    unsigned char mu[MU_BYTES], mu_ctx[MU_BYTES], big[MU_BYTES + 1];
    unsigned char *sig = NULL, *sig2 = NULL, *seed = NULL;
    size_t siglen = 0, sig2len = 0, seedlen = 0;
    unsigned char ctxstr[] = "mu context";
    int one = 1, zero = 0;
    OSSL_PARAM p_mu[2], p_mu_det[3], p_det[2], p_ctx[2], p_mu_ctx[3];
    EVP_MD_CTX *mctx;
    EVP_PKEY_CTX *pctx;

    p_mu[0] = OSSL_PARAM_construct_int("mu", &one);
    p_mu[1] = OSSL_PARAM_construct_end();
    p_mu_det[0] = OSSL_PARAM_construct_int("mu", &one);
    p_mu_det[1] = OSSL_PARAM_construct_int("deterministic", &one);
    p_mu_det[2] = OSSL_PARAM_construct_end();
    p_det[0] = OSSL_PARAM_construct_int("deterministic", &one);
    p_det[1] = OSSL_PARAM_construct_end();
    p_ctx[0] = OSSL_PARAM_construct_octet_string("context-string", ctxstr,
                                                 sizeof(ctxstr) - 1);
    p_ctx[1] = OSSL_PARAM_construct_end();
    /* the context string is ignored when mu is set (OpenSSL's documentation) */
    p_mu_ctx[0] = p_ctx[0];
    p_mu_ctx[1] = OSSL_PARAM_construct_int("mu", &one);
    p_mu_ctx[2] = OSSL_PARAM_construct_end();

    CHECK(settable_has(name, NC_PROP, "mu"));
    CHECK(pkey != NULL);
    if (pkey == NULL)
        return;
    CHECK(mu_compute(pkey, NULL, 0, msg, MSGLEN, mu));
    CHECK(mu_compute(pkey, ctxstr, sizeof(ctxstr) - 1, msg, MSGLEN, mu_ctx));

    /* a signature over an external mu is an ordinary signature of the message */
    CHECK(sign_with(pkey, NC_PROP, 0, p_mu, mu, MU_BYTES, &sig, &siglen));
    CHECK(sig != NULL && do_verify(pkey, NC_PROP, NULL, msg, MSGLEN, sig, siglen));
    CHECK(sig != NULL && verify_with(pkey, NC_PROP, 0, p_mu, mu, MU_BYTES, sig, siglen));
    CHECK(sig != NULL && !verify_with(pkey, NC_PROP, 0, NULL, mu, MU_BYTES, sig, siglen));
    mu[5] ^= 0x01;
    CHECK(sig != NULL && !verify_with(pkey, NC_PROP, 0, p_mu, mu, MU_BYTES, sig, siglen));
    mu[5] ^= 0x01;
    OPENSSL_free(sig);
    sig = NULL;

    /* with a context string: mu carries it; the parameter itself is ignored */
    CHECK(sign_with(pkey, NC_PROP, 0, p_mu_ctx, mu_ctx, MU_BYTES, &sig, &siglen));
    CHECK(sig != NULL && do_verify(pkey, NC_PROP, p_ctx, msg, MSGLEN, sig, siglen));
    CHECK(sig != NULL && !do_verify(pkey, NC_PROP, NULL, msg, MSGLEN, sig, siglen));
    OPENSSL_free(sig);
    sig = NULL;

    /* deterministic: the signature over mu is the signature over the message */
    CHECK(sign_with(pkey, NC_PROP, 0, p_mu_det, mu, MU_BYTES, &sig, &siglen));
    CHECK(do_sign(pkey, NC_PROP, p_det, msg, MSGLEN, &sig2, &sig2len));
    CHECK(sig != NULL && sig2 != NULL && siglen == sig2len && memcmp(sig, sig2, siglen) == 0);
    OPENSSL_free(sig2);
    sig2 = NULL;

    /* mu must be exactly 64 bytes */
    memcpy(big, mu, MU_BYTES);
    big[MU_BYTES] = 0;
    CHECK(!sign_with(pkey, NC_PROP, 0, p_mu, mu, MU_BYTES - 1, &sig2, &sig2len));
    CHECK(!sign_with(pkey, NC_PROP, 0, p_mu, big, MU_BYTES + 1, &sig2, &sig2len));
    CHECK(!sign_with(pkey, NC_PROP, 0, p_mu, mu, 0, &sig2, &sig2len));
    CHECK(sig != NULL && !verify_with(pkey, NC_PROP, 0, p_mu, mu, MU_BYTES - 1, sig, siglen));
    CHECK(sig != NULL && !verify_with(pkey, NC_PROP, 0, p_mu, big, MU_BYTES + 1, sig, siglen));

    /* a new init without the parameter signs the message again */
    pctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NC_PROP);
    CHECK(pctx != NULL && EVP_PKEY_sign_init_ex(pctx, p_mu) > 0
          && EVP_PKEY_sign_init_ex(pctx, NULL) > 0
          && EVP_PKEY_sign(pctx, NULL, &sig2len, mu, MU_BYTES) > 0
          && (sig2 = OPENSSL_malloc(sig2len)) != NULL
          && EVP_PKEY_sign(pctx, sig2, &sig2len, mu, MU_BYTES) > 0
          && do_verify(pkey, NC_PROP, NULL, mu, MU_BYTES, sig2, sig2len));
    EVP_PKEY_CTX_free(pctx);
    OPENSSL_free(sig2);
    sig2 = NULL;
    /* mu = 0 given explicitly is the message again */
    p_mu[0] = OSSL_PARAM_construct_int("mu", &zero);
    CHECK(sign_with(pkey, NC_PROP, 0, p_mu, mu, MU_BYTES, &sig2, &sig2len)
          && do_verify(pkey, NC_PROP, NULL, mu, MU_BYTES, sig2, sig2len));
    OPENSSL_free(sig2);
    sig2 = NULL;
    p_mu[0] = OSSL_PARAM_construct_int("mu", &one);

    /* one-shot EVP_DigestSign with mu; update/final with mu is refused (mu is not streamed) */
    CHECK(do_sign(pkey, NC_PROP, p_mu, mu, MU_BYTES, &sig2, &sig2len)
          && do_verify(pkey, NC_PROP, NULL, msg, MSGLEN, sig2, sig2len));
    OPENSSL_free(sig2);
    sig2 = NULL;
    mctx = EVP_MD_CTX_new();
    CHECK(mctx != NULL
          && EVP_DigestSignInit_ex(mctx, NULL, NULL, libctx, NC_PROP, pkey, p_mu) > 0
          && EVP_DigestSignUpdate(mctx, mu, MU_BYTES) <= 0);
    EVP_MD_CTX_free(mctx);
    ERR_clear_error();

#if HAVE_MSG_INIT
    /* the documented way: EVP_PKEY_sign_message_init with "mu" */
    CHECK(sign_with(pkey, NC_PROP, 1, p_mu, mu, MU_BYTES, &sig2, &sig2len)
          && do_verify(pkey, NC_PROP, NULL, msg, MSGLEN, sig2, sig2len)
          && verify_with(pkey, NC_PROP, 1, p_mu, mu, MU_BYTES, sig2, sig2len)
          && verify_with(pkey, NC_PROP, 1, NULL, msg, MSGLEN, sig2, sig2len));
    OPENSSL_free(sig2);
    sig2 = NULL;
#endif

    /* against OpenSSL's own ML-DSA, the same key pair (from the seed) */
    if (t_native_has(libctx, name)) {
        CHECK(settable_has(name, DEF_PROP, "mu"));
        seed = get_raw(pkey, "seed", &seedlen);
        native = seed != NULL ? from_raw(name, DEF_PROP, NULL, 0, NULL, 0, seed, seedlen) : NULL;
        CHECK(native != NULL && t_is_from(native, "default"));
        if (native != NULL) {
            /* deterministic over mu: OpenSSL's signature is byte for byte this provider's */
            CHECK(sign_with(native, DEF_PROP, 1, p_mu_det, mu, MU_BYTES, &sig2, &sig2len));
            CHECK(sig != NULL && sig2 != NULL && siglen == sig2len
                  && memcmp(sig, sig2, siglen) == 0);
            OPENSSL_free(sig2);
            sig2 = NULL;
            /* hedged, both directions */
            CHECK(sign_with(native, DEF_PROP, 1, p_mu, mu, MU_BYTES, &sig2, &sig2len)
                  && do_verify(pkey, NC_PROP, NULL, msg, MSGLEN, sig2, sig2len)
                  && verify_with(pkey, NC_PROP, 0, p_mu, mu, MU_BYTES, sig2, sig2len));
            OPENSSL_free(sig2);
            sig2 = NULL;
            CHECK(sign_with(pkey, NC_PROP, 0, p_mu, mu, MU_BYTES, &sig2, &sig2len)
                  && do_verify(native, DEF_PROP, NULL, msg, MSGLEN, sig2, sig2len)
                  && verify_with(native, DEF_PROP, 1, p_mu, mu, MU_BYTES, sig2, sig2len));
            OPENSSL_free(sig2);
            sig2 = NULL;
            /* OpenSSL refuses the wrong length too */
            CHECK(!sign_with(native, DEF_PROP, 1, p_mu, mu, MU_BYTES - 1, &sig2, &sig2len));
        }
    }
    OPENSSL_free(sig);
    OPENSSL_free(sig2);
    OPENSSL_clear_free(seed, seedlen);
    EVP_PKEY_free(native);
    EVP_PKEY_free(pkey);
}

static void test_mldsa_mu(void)
{
    static const char *const names[] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };
    EVP_PKEY *slh;
    unsigned char *sig = NULL, tbs[MU_BYTES];
    size_t siglen = 0, i;
    int one = 1;
    OSSL_PARAM p_mu[2];

    for (i = 0; i < 3; i++)
        test_mldsa_mu_one(names[i]);
    if (!t_native_has(libctx, "ML-DSA-65"))
        SKIP("external mu against OpenSSL's own ML-DSA needs OpenSSL >= 3.5");
    if (!HAVE_MSG_INIT)
        SKIP("EVP_PKEY_sign_message_init needs OpenSSL >= 3.4");

    /* SLH-DSA has no mu: not offered, and set anyway it changes nothing (as OpenSSL's) */
    CHECK(!settable_has("SLH-DSA-SHA2-128f", NC_PROP, "mu"));
    slh = t_keygen(libctx, "SLH-DSA-SHA2-128f", NC_PROP);
    for (i = 0; i < sizeof(tbs); i++)
        tbs[i] = (unsigned char)i;
    p_mu[0] = OSSL_PARAM_construct_int("mu", &one);
    p_mu[1] = OSSL_PARAM_construct_end();
    CHECK(slh != NULL && sign_with(slh, NC_PROP, 0, p_mu, tbs, sizeof(tbs), &sig, &siglen)
          && do_verify(slh, NC_PROP, NULL, tbs, sizeof(tbs), sig, siglen));
    OPENSSL_free(sig);
    EVP_PKEY_free(slh);
}

/* ---- 4. threads: shared keys, many contexts ---- */

static EVP_PKEY *shared_kem, *shared_sig;
static int thread_errors;
static CRYPTO_RWLOCK *thread_lock;

static void thread_body(void)
{
    int i, bad = 0, r;

    for (i = 0; i < 20; i++) {
        unsigned char *ct = NULL, *ss = NULL, *ss2 = NULL, *sig = NULL;
        size_t ctlen = 0, sslen = 0, ss2len = 0, siglen = 0;
        EVP_PKEY *own = t_keygen(libctx, "X25519MLKEM768", NC_PROP);

        if (own == NULL
            || !encaps(shared_kem, NC_PROP, &ct, &ctlen, &ss, &sslen)
            || !decaps(shared_kem, NC_PROP, ct, ctlen, &ss2, &ss2len)
            || sslen != ss2len || memcmp(ss, ss2, sslen) != 0
            || !do_sign(shared_sig, NC_PROP, NULL, msg, MSGLEN, &sig, &siglen)
            || !do_verify(shared_sig, NC_PROP, NULL, msg, MSGLEN, sig, siglen))
            bad++;
        OPENSSL_free(ct); OPENSSL_free(ss); OPENSSL_free(ss2); OPENSSL_free(sig);
        EVP_PKEY_free(own);
    }
    CRYPTO_atomic_add(&thread_errors, bad, &r, thread_lock);
}

#ifdef _WIN32
static DWORD WINAPI thread_main(LPVOID arg)
{
    (void)arg;
    thread_body();
    return 0;
}
#else
static void *thread_main(void *arg)
{
    (void)arg;
    thread_body();
    return NULL;
}
#endif

static void test_threads(void)
{
    enum { N = 8 };
    int i, before = t_stat(ncprov, "nc-sign-count");
#ifdef _WIN32
    HANDLE th[N];
#else
    pthread_t th[N];
#endif

    shared_kem = t_keygen(libctx, "ML-KEM-768", NC_PROP);
    shared_sig = t_keygen(libctx, "ML-DSA-44", NC_PROP);
    thread_lock = CRYPTO_THREAD_lock_new();
    CHECK(shared_kem != NULL && shared_sig != NULL && thread_lock != NULL);
    if (shared_kem != NULL && shared_sig != NULL && thread_lock != NULL) {
#ifdef _WIN32
        for (i = 0; i < N; i++)
            th[i] = CreateThread(NULL, 0, thread_main, NULL, 0, NULL);
        for (i = 0; i < N; i++) {
            if (th[i] != NULL) {
                WaitForSingleObject(th[i], INFINITE);
                CloseHandle(th[i]);
            }
        }
#else
        int started[N];

        for (i = 0; i < N; i++)
            started[i] = pthread_create(&th[i], NULL, thread_main, NULL) == 0;
        for (i = 0; i < N; i++) {
            if (started[i])
                pthread_join(th[i], NULL);
        }
#endif
        CHECK(thread_errors == 0);
        /* the counters are exact under concurrency */
        CHECK(t_stat(ncprov, "nc-sign-count") == before + N * 20);
    }
    EVP_PKEY_free(shared_kem);
    EVP_PKEY_free(shared_sig);
    CRYPTO_THREAD_lock_free(thread_lock);
}

/* ---- 4b. the NIST post-quantum security category of a key (OpenSSL >= 3.6) ----
 * Expected values: FIPS 203 Sec. 8 (ML-KEM 1 / 3 / 5), FIPS 204 Sec. 4 Table 1 (ML-DSA
 * 2 / 3 / 5), FIPS 205 Sec. 11 Table 2 (SLH-DSA 1 / 3 / 5 for 128 / 192 / 256), the HQC
 * specification v5.1 Sec. 4.1 Table 8 (HQC-1 / -3 / -5: 1 / 3 / 5),
 * draft-connolly-cfrg-xwing-kem-11 Sec. 1.2
 * (X-Wing: 1), and for the three TLS groups the category of their ML-KEM part, which is what
 * OpenSSL reports for its own. Where OpenSSL has the algorithm itself, its value is compared
 * as well. */
#ifdef OSSL_PKEY_PARAM_SECURITY_CATEGORY
struct cat_info {
    const char *name;
    int category;
};
static const struct cat_info cats[] = {
    { "ML-KEM-512", 1 }, { "ML-KEM-768", 3 }, { "ML-KEM-1024", 5 },
    { "HQC-1", 1 }, { "HQC-3", 3 }, { "HQC-5", 5 }, { "X-Wing", 1 },
    { "X25519MLKEM768", 3 }, { "SecP256r1MLKEM768", 3 }, { "SecP384r1MLKEM1024", 5 },
    { "ML-DSA-44", 2 }, { "ML-DSA-65", 3 }, { "ML-DSA-87", 5 },
    { "SLH-DSA-SHA2-128f", 1 }, { "SLH-DSA-SHA2-192f", 3 }, { "SLH-DSA-SHA2-256f", 5 },
    { "SLH-DSA-SHAKE-128f", 1 }, { "SLH-DSA-SHAKE-192f", 3 }, { "SLH-DSA-SHAKE-256f", 5 },
    { "SLH-DSA-SHA2-128s", 1 }, { "SLH-DSA-SHA2-192s", 3 }, { "SLH-DSA-SHA2-256s", 5 },
    { "SLH-DSA-SHAKE-128s", 1 }, { "SLH-DSA-SHAKE-192s", 3 }, { "SLH-DSA-SHAKE-256s", 5 },
};
#define N_CATS (sizeof(cats) / sizeof(cats[0]))
#endif

static void test_security_category(void)
{
#ifdef OSSL_PKEY_PARAM_SECURITY_CATEGORY
    size_t i;
    int compared = 0;

    for (i = 0; i < N_CATS; i++) {
        const struct cat_info *c = &cats[i];
        int slow = strncmp(c->name, "SLH-DSA", 7) == 0 && c->name[strlen(c->name) - 1] == 's';
        EVP_PKEY *pkey, *pubonly = NULL, *native = NULL;
        unsigned char *pub = NULL;
        size_t publen = 0;
        const OSSL_PARAM *gettable, *g;
        int v = -2, listed = 0;

        if (slow && quick)
            continue;
        pkey = t_keygen(libctx, c->name, NC_PROP);
        CHECK(pkey != NULL && t_is_from(pkey, "ncprovider"));
        if (pkey == NULL)
            continue;
        /* the EVP function, the parameter itself, and the list of parameters */
        CHECK(EVP_PKEY_get_security_category(pkey) == c->category);
        CHECK(EVP_PKEY_get_int_param(pkey, OSSL_PKEY_PARAM_SECURITY_CATEGORY, &v) == 1
              && v == c->category);
        gettable = EVP_PKEY_gettable_params(pkey);
        for (g = gettable; g != NULL && g->key != NULL; g++)
            listed = listed || strcmp(g->key, OSSL_PKEY_PARAM_SECURITY_CATEGORY) == 0;
        CHECK(listed);
        /* a public key reports the same */
        pub = get_raw(pkey, OSSL_PKEY_PARAM_PUB_KEY, &publen);
        pubonly = pub != NULL ? from_raw(c->name, NC_PROP, pub, publen, NULL, 0, NULL, 0) : NULL;
        CHECK(pubonly != NULL && EVP_PKEY_get_security_category(pubonly) == c->category);
        /* OpenSSL's own key of the same algorithm: the same public key where it can be
         * imported raw, otherwise (the TLS groups) a key generated there */
        if (t_native_has(libctx, c->name)) {
            ERR_set_mark();
            native = from_raw(c->name, DEF_PROP, pub, publen, NULL, 0, NULL, 0);
            if (native == NULL)
                native = t_keygen(libctx, c->name, DEF_PROP);
            ERR_pop_to_mark();
            CHECK(native != NULL && t_is_from(native, "default"));
            if (native != NULL) {
                int theirs = EVP_PKEY_get_security_category(native);

                if (theirs != c->category)
                    printf("FAIL security category of %s: ncprovider %d, OpenSSL %d\n", c->name,
                           c->category, theirs);
                CHECK(theirs == c->category);
                compared++;
            }
        }
        OPENSSL_free(pub);
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(pubonly);
        EVP_PKEY_free(native);
    }
    printf("info: security category: %d algorithms compared with OpenSSL's own value\n",
           compared);
    {
        /* OpenSSL's convention for a key that is not post-quantum: 0 */
        EVP_PKEY *ec = EVP_PKEY_Q_keygen(libctx, DEF_PROP, "EC", "P-256");

        CHECK(ec != NULL && EVP_PKEY_get_security_category(ec) == 0);
        EVP_PKEY_free(ec);
    }
#else
    SKIP("the key parameter security-category needs OpenSSL >= 3.6 (the provider does not "
         "offer it when built for an older version)");
#endif
}

/* ---- 5. keys are immutable once they hold key material ----
 * A second "set public key" / import on a key that is already filled must not replace
 * anything (operation contexts and other threads read the same object): another value is
 * refused, the identical value is accepted and changes nothing. */

/* 1 if the error queue holds the provider's refusal "key is immutable"; empties the queue. */
static int immutable_error(void)
{
#ifdef PROV_R_KEY_IMMUTABLE_ONCE_SET
    const int reason = PROV_R_KEY_IMMUTABLE_ONCE_SET;
#else
    const int reason = PROV_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE;
#endif
    unsigned long e;
    int found = 0;

    while ((e = ERR_get_error()) != 0) {
        if (ERR_GET_LIB(e) == ERR_LIB_PROV && ERR_GET_REASON(e) == reason)
            found = 1;
    }
    return found;
}

static int same_secret(EVP_PKEY *pub, EVP_PKEY *priv)
{
    unsigned char *ct = NULL, *ss = NULL, *ss2 = NULL;
    size_t ctlen = 0, sslen = 0, ss2len = 0;
    int ok = encaps(pub, NC_PROP, &ct, &ctlen, &ss, &sslen)
             && decaps(priv, NC_PROP, ct, ctlen, &ss2, &ss2len)
             && sslen == ss2len && memcmp(ss, ss2, sslen) == 0;

    OPENSSL_free(ct);
    OPENSSL_free(ss);
    OPENSSL_free(ss2);
    return ok;
}

/* EVP level: EVP_PKEY_set1_encoded_public_key (the TLS key-share path) on a filled key. */
static void test_immutable_shares(void)
{
    size_t i;

    for (i = 0; i < N_KEMS; i++) {
        const struct kem_info *k = &kems[i];
        EVP_PKEY *a = t_keygen(libctx, k->name, NC_PROP), *b = t_keygen(libctx, k->name, NC_PROP);
        EVP_PKEY *peer = param_key(k->name, NC_PROP);
        unsigned char *sa = NULL, *sb = NULL;
        size_t la = 0, lb = 0;
        int rc;

        CHECK(a != NULL && b != NULL && peer != NULL);
        if (a == NULL || b == NULL || peer == NULL)
            goto next;
        la = EVP_PKEY_get1_encoded_public_key(a, &sa);
        lb = EVP_PKEY_get1_encoded_public_key(b, &sb);
        CHECK(sa != NULL && sb != NULL && la == k->pk && lb == k->pk);
        if (sa == NULL || sb == NULL || la != lb)
            goto next;
        CHECK(memcmp(sa, sb, la) != 0);
        CHECK(EVP_PKEY_set1_encoded_public_key(peer, sa, la) > 0);
        /* another value: refused, the key keeps the first one */
        rc = EVP_PKEY_set1_encoded_public_key(peer, sb, lb);
        CHECK(rc <= 0 && immutable_error());
        CHECK(EVP_PKEY_eq(peer, a) == 1 && EVP_PKEY_eq(peer, b) != 1);
        /* the identical value: accepted, and the key still works */
        CHECK(EVP_PKEY_set1_encoded_public_key(peer, sa, la) > 0);
        CHECK(EVP_PKEY_eq(peer, a) == 1);
        CHECK(same_secret(peer, a));
        /* a key pair: its own public key is accepted, another one is refused */
        CHECK(EVP_PKEY_set1_encoded_public_key(a, sa, la) > 0);
        rc = EVP_PKEY_set1_encoded_public_key(a, sb, lb);
        CHECK(rc <= 0 && immutable_error());
        CHECK(same_secret(a, a) && same_secret(peer, a));
 next:
        OPENSSL_free(sa);
        OPENSSL_free(sb);
        EVP_PKEY_free(a);
        EVP_PKEY_free(b);
        EVP_PKEY_free(peer);
    }
}

/* The key management functions of the provider, called directly: EVP_PKEY_fromdata() always
 * makes a new key object, so an import into a filled one can only be reached this way. */
struct km_fns {
    void *provctx;
    OSSL_FUNC_keymgmt_new_fn *new_key;
    OSSL_FUNC_keymgmt_free_fn *free_key;
    OSSL_FUNC_keymgmt_has_fn *has;
    OSSL_FUNC_keymgmt_import_fn *import;
    OSSL_FUNC_keymgmt_get_params_fn *get_params;
    OSSL_FUNC_keymgmt_gen_init_fn *gen_init;
    OSSL_FUNC_keymgmt_gen_fn *gen;
    OSSL_FUNC_keymgmt_gen_cleanup_fn *gen_cleanup;
};

static int km_lookup(const char *name, struct km_fns *f)
{
    int no_cache = 0;
    const OSSL_ALGORITHM *algs = OSSL_PROVIDER_query_operation(ncprov, OSSL_OP_KEYMGMT,
                                                               &no_cache);
    const OSSL_ALGORITHM *a;
    const OSSL_DISPATCH *d;
    size_t n = strlen(name);

    memset(f, 0, sizeof(*f));
    f->provctx = OSSL_PROVIDER_get0_provider_ctx(ncprov);
    for (a = algs; a != NULL && a->algorithm_names != NULL; a++) {
        if (strncmp(a->algorithm_names, name, n) != 0
            || (a->algorithm_names[n] != '\0' && a->algorithm_names[n] != ':'))
            continue;
        for (d = a->implementation; d->function_id != 0; d++) {
            switch (d->function_id) {
            case OSSL_FUNC_KEYMGMT_NEW:
                f->new_key = OSSL_FUNC_keymgmt_new(d);
                break;
            case OSSL_FUNC_KEYMGMT_FREE:
                f->free_key = OSSL_FUNC_keymgmt_free(d);
                break;
            case OSSL_FUNC_KEYMGMT_HAS:
                f->has = OSSL_FUNC_keymgmt_has(d);
                break;
            case OSSL_FUNC_KEYMGMT_IMPORT:
                f->import = OSSL_FUNC_keymgmt_import(d);
                break;
            case OSSL_FUNC_KEYMGMT_GET_PARAMS:
                f->get_params = OSSL_FUNC_keymgmt_get_params(d);
                break;
            case OSSL_FUNC_KEYMGMT_GEN_INIT:
                f->gen_init = OSSL_FUNC_keymgmt_gen_init(d);
                break;
            case OSSL_FUNC_KEYMGMT_GEN:
                f->gen = OSSL_FUNC_keymgmt_gen(d);
                break;
            case OSSL_FUNC_KEYMGMT_GEN_CLEANUP:
                f->gen_cleanup = OSSL_FUNC_keymgmt_gen_cleanup(d);
                break;
            default:
                break;
            }
        }
        break;
    }
    OSSL_PROVIDER_unquery_operation(ncprov, OSSL_OP_KEYMGMT, algs);
    return f->provctx != NULL && f->new_key != NULL && f->free_key != NULL && f->has != NULL
           && f->import != NULL && f->get_params != NULL && f->gen_init != NULL
           && f->gen != NULL && f->gen_cleanup != NULL;
}

struct raw_key {
    unsigned char *pub, *priv, *seed;
    size_t publen, privlen, seedlen;
};

static int km_import(const struct km_fns *f, void *kd, const unsigned char *pub, size_t publen,
                     const unsigned char *priv, size_t privlen, const unsigned char *seed,
                     size_t seedlen)
{
    OSSL_PARAM params[4];
    int n = 0;

    if (pub != NULL)
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub,
                                                        publen);
    if (priv != NULL)
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, (void *)priv,
                                                        privlen);
    if (seed != NULL)
        params[n++] = OSSL_PARAM_construct_octet_string("seed", (void *)seed, seedlen);
    params[n] = OSSL_PARAM_construct_end();
    return f->import(kd, (priv != NULL || seed != NULL) ? OSSL_KEYMGMT_SELECT_KEYPAIR
                                                        : OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                     params);
}

/* The import fails and the reason is "immutable". */
static int km_refused(const struct km_fns *f, void *kd, const unsigned char *pub, size_t publen,
                      const unsigned char *priv, size_t privlen, const unsigned char *seed,
                      size_t seedlen)
{
    ERR_clear_error();
    return !km_import(f, kd, pub, publen, priv, privlen, seed, seedlen) && immutable_error();
}

/* Does the key hold exactly this value under the parameter name? */
static int km_holds(const struct km_fns *f, void *kd, const char *name,
                    const unsigned char *want, size_t wantlen)
{
    unsigned char buf[8192];
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(name, buf, sizeof(buf));
    params[1] = OSSL_PARAM_construct_end();
    return wantlen <= sizeof(buf) && f->get_params(kd, params)
           && params[0].return_size == wantlen && memcmp(buf, want, wantlen) == 0;
}

static int raw_key_get(EVP_PKEY *pkey, int has_seed, struct raw_key *r)
{
    memset(r, 0, sizeof(*r));
    if (pkey == NULL)
        return 0;
    r->pub = get_raw(pkey, OSSL_PKEY_PARAM_PUB_KEY, &r->publen);
    r->priv = get_raw(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &r->privlen);
    if (has_seed)
        r->seed = get_raw(pkey, "seed", &r->seedlen);
    return r->pub != NULL && r->priv != NULL && (!has_seed || r->seed != NULL);
}

static void raw_key_free(struct raw_key *r)
{
    OPENSSL_free(r->pub);
    OPENSSL_clear_free(r->priv, r->privlen);
    OPENSSL_clear_free(r->seed, r->seedlen);
}

static void test_immutable_keymgmt_one(const char *name, int has_seed)
{
    EVP_PKEY *pa = t_keygen(libctx, name, NC_PROP), *pb = t_keygen(libctx, name, NC_PROP);
    struct raw_key a, b;
    struct km_fns f;
    void *kd, *gctx;
    int ok, has_pub;

    ok = raw_key_get(pa, has_seed, &a);
    ok = raw_key_get(pb, has_seed, &b) && ok;
    ok = km_lookup(name, &f) && ok;
    CHECK(ok);
    if (!ok)
        goto end;

    /* 1. a public key: no other public key, and no private key afterwards */
    kd = f.new_key(f.provctx);
    CHECK(kd != NULL);
    if (kd != NULL) {
        CHECK(km_import(&f, kd, a.pub, a.publen, NULL, 0, NULL, 0));
        CHECK(km_refused(&f, kd, b.pub, b.publen, NULL, 0, NULL, 0));
        CHECK(km_refused(&f, kd, NULL, 0, a.priv, a.privlen, NULL, 0));
        CHECK(km_refused(&f, kd, a.pub, a.publen, a.priv, a.privlen, NULL, 0));
        CHECK(km_refused(&f, kd, NULL, 0, b.priv, b.privlen, NULL, 0));
        CHECK(km_import(&f, kd, a.pub, a.publen, NULL, 0, NULL, 0)); /* the identical value */
        CHECK(km_holds(&f, kd, OSSL_PKEY_PARAM_PUB_KEY, a.pub, a.publen));
        CHECK(!f.has(kd, OSSL_KEYMGMT_SELECT_PRIVATE_KEY));
        f.free_key(kd);
    }

    /* 2. a key pair imported as a private key (expanded form): no other private key, no
     * other public key */
    kd = f.new_key(f.provctx);
    CHECK(kd != NULL);
    if (kd != NULL) {
        CHECK(km_import(&f, kd, NULL, 0, a.priv, a.privlen, NULL, 0));
        /* HQC and the TLS groups cannot derive the public key from the private key */
        has_pub = f.has(kd, OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
        CHECK(km_refused(&f, kd, NULL, 0, b.priv, b.privlen, NULL, 0));
        CHECK(km_refused(&f, kd, b.pub, b.publen, NULL, 0, NULL, 0));
        CHECK(km_refused(&f, kd, b.pub, b.publen, b.priv, b.privlen, NULL, 0));
        CHECK(km_import(&f, kd, NULL, 0, a.priv, a.privlen, NULL, 0)); /* identical */
        if (has_pub) {
            CHECK(km_import(&f, kd, a.pub, a.publen, NULL, 0, NULL, 0));
            CHECK(km_import(&f, kd, a.pub, a.publen, a.priv, a.privlen, NULL, 0));
            CHECK(km_holds(&f, kd, OSSL_PKEY_PARAM_PUB_KEY, a.pub, a.publen));
        } else {
            /* nothing is added to a filled key either */
            CHECK(km_refused(&f, kd, a.pub, a.publen, NULL, 0, NULL, 0));
            CHECK(km_refused(&f, kd, a.pub, a.publen, a.priv, a.privlen, NULL, 0));
            CHECK(!f.has(kd, OSSL_KEYMGMT_SELECT_PUBLIC_KEY));
        }
        if (has_seed)
            CHECK(km_refused(&f, kd, NULL, 0, NULL, 0, a.seed, a.seedlen)); /* would add it */
        CHECK(km_holds(&f, kd, OSSL_PKEY_PARAM_PRIV_KEY, a.priv, a.privlen));
        f.free_key(kd);
    }

    /* 3. a private key in the seed form */
    if (has_seed && (kd = f.new_key(f.provctx)) != NULL) {
        CHECK(km_import(&f, kd, NULL, 0, NULL, 0, a.seed, a.seedlen));
        CHECK(km_refused(&f, kd, NULL, 0, NULL, 0, b.seed, b.seedlen));
        CHECK(km_refused(&f, kd, NULL, 0, b.priv, b.privlen, NULL, 0));
        CHECK(km_refused(&f, kd, b.pub, b.publen, NULL, 0, NULL, 0));
        CHECK(km_import(&f, kd, NULL, 0, NULL, 0, a.seed, a.seedlen));
        CHECK(km_import(&f, kd, NULL, 0, a.priv, a.privlen, NULL, 0));
        CHECK(km_import(&f, kd, a.pub, a.publen, NULL, 0, NULL, 0));
        CHECK(km_import(&f, kd, a.pub, a.publen, a.priv, a.privlen, a.seed, a.seedlen));
        CHECK(km_holds(&f, kd, OSSL_PKEY_PARAM_PUB_KEY, a.pub, a.publen)
              && km_holds(&f, kd, OSSL_PKEY_PARAM_PRIV_KEY, a.priv, a.privlen)
              && km_holds(&f, kd, "seed", a.seed, a.seedlen));
        f.free_key(kd);
    }

    /* 4. a generated key pair */
    gctx = f.gen_init(f.provctx, OSSL_KEYMGMT_SELECT_KEYPAIR, NULL);
    kd = gctx != NULL ? f.gen(gctx, NULL, NULL) : NULL;
    if (gctx != NULL)
        f.gen_cleanup(gctx);
    CHECK(kd != NULL);
    if (kd != NULL) {
        unsigned char own[8192];
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, own, sizeof(own));
        params[1] = OSSL_PARAM_construct_end();
        CHECK(f.get_params(kd, params) && params[0].return_size == a.publen);
        CHECK(km_refused(&f, kd, a.pub, a.publen, NULL, 0, NULL, 0));
        CHECK(km_refused(&f, kd, NULL, 0, a.priv, a.privlen, NULL, 0));
        if (has_seed)
            CHECK(km_refused(&f, kd, NULL, 0, NULL, 0, a.seed, a.seedlen));
        CHECK(km_import(&f, kd, own, a.publen, NULL, 0, NULL, 0));
        CHECK(km_holds(&f, kd, OSSL_PKEY_PARAM_PUB_KEY, own, a.publen));
        f.free_key(kd);
    }
 end:
    raw_key_free(&a);
    raw_key_free(&b);
    EVP_PKEY_free(pa);
    EVP_PKEY_free(pb);
}

static void test_immutable_keymgmt(void)
{
    size_t i;

    for (i = 0; i < N_KEMS; i++)
        test_immutable_keymgmt_one(kems[i].name, kems[i].has_seed);
    for (i = 0; i < N_SIGS; i++) {
        if (!sigs[i].slow || !quick)
            test_immutable_keymgmt_one(sigs[i].name, strncmp(sigs[i].name, "ML-DSA", 6) == 0);
    }
}

/* Threads: several use a public key (encapsulation through EVP; reading it through the key
 * management) while another one keeps trying to set it, alternating between another value
 * (must fail) and the identical value (must succeed). Before the keys were immutable the first
 * of the two replaced and freed the buffer the other threads were reading. */
enum { IMM_USERS = 6 };
static EVP_PKEY *imm_peer, *imm_owner;
static unsigned char *imm_share_a, *imm_share_b;
static size_t imm_sharelen;
static struct km_fns imm_f;
static void *imm_kd;
static struct raw_key imm_a, imm_b;
static int imm_errors, imm_users_left, imm_set_rounds, imm_rounds;

static void imm_user_body(void)
{
    int i, bad = 0, r;

    for (i = 0; i < imm_rounds; i++) {
        if (!same_secret(imm_peer, imm_owner))
            bad++;
        if (!km_holds(&imm_f, imm_kd, OSSL_PKEY_PARAM_PUB_KEY, imm_a.pub, imm_a.publen))
            bad++;
    }
    CRYPTO_atomic_add(&imm_errors, bad, &r, thread_lock);
    CRYPTO_atomic_add(&imm_users_left, -1, &r, thread_lock);
}

static void imm_setter_body(void)
{
    int bad = 0, n = 0, left = 1, r;

    do {
        if (EVP_PKEY_set1_encoded_public_key(imm_peer, imm_share_b, imm_sharelen) > 0)
            bad++;
        if (EVP_PKEY_set1_encoded_public_key(imm_peer, imm_share_a, imm_sharelen) <= 0)
            bad++;
        if (km_import(&imm_f, imm_kd, imm_b.pub, imm_b.publen, NULL, 0, NULL, 0))
            bad++;
        if (!km_import(&imm_f, imm_kd, imm_a.pub, imm_a.publen, NULL, 0, NULL, 0))
            bad++;
        ERR_clear_error();
        n++;
        CRYPTO_atomic_add(&imm_users_left, 0, &left, thread_lock);
    } while (left > 0);
    CRYPTO_atomic_add(&imm_errors, bad, &r, thread_lock);
    CRYPTO_atomic_add(&imm_set_rounds, n, &r, thread_lock);
}

#ifdef _WIN32
static DWORD WINAPI imm_thread_main(LPVOID arg)
{
    if (arg != NULL)
        imm_setter_body();
    else
        imm_user_body();
    return 0;
}
#else
static void *imm_thread_main(void *arg)
{
    if (arg != NULL)
        imm_setter_body();
    else
        imm_user_body();
    return NULL;
}
#endif

static void test_immutable_threads(void)
{
    enum { N = IMM_USERS + 1 }; /* the last one is the setter */
    static int setter_tag;
    EVP_PKEY *sa = NULL, *sb = NULL;
    size_t lb = 0;
    int i, ok, r;
#ifdef _WIN32
    HANDLE th[N];
#else
    pthread_t th[N];
#endif
    int started[N];

    imm_rounds = quick ? 100 : 400;
    imm_users_left = IMM_USERS;
    thread_lock = CRYPTO_THREAD_lock_new();
    /* a peer's key share (public only) for the EVP path */
    imm_owner = t_keygen(libctx, "X25519MLKEM768", NC_PROP);
    sb = t_keygen(libctx, "X25519MLKEM768", NC_PROP);
    imm_peer = param_key("X25519MLKEM768", NC_PROP);
    ok = thread_lock != NULL && imm_owner != NULL && sb != NULL && imm_peer != NULL;
    if (ok) {
        imm_sharelen = EVP_PKEY_get1_encoded_public_key(imm_owner, &imm_share_a);
        lb = EVP_PKEY_get1_encoded_public_key(sb, &imm_share_b);
        ok = imm_share_a != NULL && imm_share_b != NULL && lb == imm_sharelen
             && EVP_PKEY_set1_encoded_public_key(imm_peer, imm_share_a, imm_sharelen) > 0;
    }
    EVP_PKEY_free(sb);
    /* a public signature key held by the key management directly, for the import path */
    sa = t_keygen(libctx, "ML-DSA-44", NC_PROP);
    sb = t_keygen(libctx, "ML-DSA-44", NC_PROP);
    ok = raw_key_get(sa, 0, &imm_a) && ok;
    ok = raw_key_get(sb, 0, &imm_b) && ok;
    ok = km_lookup("ML-DSA-44", &imm_f) && ok;
    imm_kd = ok ? imm_f.new_key(imm_f.provctx) : NULL;
    ok = ok && imm_kd != NULL
         && km_import(&imm_f, imm_kd, imm_a.pub, imm_a.publen, NULL, 0, NULL, 0);
    CHECK(ok);
    if (ok) {
        for (i = 0; i < N; i++) {
            void *arg = i == N - 1 ? &setter_tag : NULL;

#ifdef _WIN32
            th[i] = CreateThread(NULL, 0, imm_thread_main, arg, 0, NULL);
            started[i] = th[i] != NULL;
#else
            started[i] = pthread_create(&th[i], NULL, imm_thread_main, arg) == 0;
#endif
            /* a user that did not start must not keep the setter waiting */
            if (!started[i] && i < N - 1)
                CRYPTO_atomic_add(&imm_users_left, -1, &r, thread_lock);
        }
        for (i = 0; i < N; i++) {
            if (!started[i])
                continue;
#ifdef _WIN32
            WaitForSingleObject(th[i], INFINITE);
            CloseHandle(th[i]);
#else
            pthread_join(th[i], NULL);
#endif
        }
        CHECK(started[0] && started[N - 1]);
        printf("info: immutability under concurrency: %d users x %d rounds, %d set attempts "
               "of each kind\n", IMM_USERS, imm_rounds, imm_set_rounds);
        CHECK(imm_errors == 0);
        CHECK(imm_set_rounds > 0);
        /* the keys are what they were */
        CHECK(EVP_PKEY_eq(imm_peer, imm_owner) == 1 && same_secret(imm_peer, imm_owner));
        CHECK(km_holds(&imm_f, imm_kd, OSSL_PKEY_PARAM_PUB_KEY, imm_a.pub, imm_a.publen));
    }
    if (imm_kd != NULL)
        imm_f.free_key(imm_kd);
    raw_key_free(&imm_a);
    raw_key_free(&imm_b);
    OPENSSL_free(imm_share_a);
    OPENSSL_free(imm_share_b);
    EVP_PKEY_free(sa);
    EVP_PKEY_free(sb);
    EVP_PKEY_free(imm_peer);
    EVP_PKEY_free(imm_owner);
    CRYPTO_THREAD_lock_free(thread_lock);
    thread_lock = NULL;
}

int main(int argc, char **argv)
{
    size_t i;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <provider directory> [quick]\n", argv[0]);
        return 2;
    }
    quick = argc > 2 && strcmp(argv[2], "quick") == 0;
    libctx = t_libctx_new(argv[1], 1, &ncprov);
    if (libctx == NULL) {
        fprintf(stderr, "cannot load ncprovider from %s\n", argv[1]);
        return 1;
    }
    test_provider();
    test_overlap(argv[1]);
    for (i = 0; i < N_KEMS; i++)
        test_kem_one(&kems[i]);
    test_kem_shares();
    test_mlkem_interop();
    test_hybrid_interop();
    test_cms_kemri();
    for (i = 0; i < N_SIGS; i++)
        test_sig_one(&sigs[i]);
    test_mldsa_mu();
    test_threads();
    test_security_category();
    test_immutable_shares();
    test_immutable_keymgmt();
    test_immutable_threads();
    t_libctx_free(libctx);
    return t_summary("test_evp");
}
