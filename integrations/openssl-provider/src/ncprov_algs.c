/* ncprovider - algorithm table and the key object. */
#include "ncprov.h"

#include "nc_hqc.h"
#include "nc_hybrid.h"
#include "nc_mldsa.h"
#include "nc_mlkem.h"
#include "nc_ecdh.h"
#include "nc_slhdsa.h"

/* ---- per-family helpers ------------------------------------------------------------------ */

/* X-Wing: the private key is the 32-byte seed; the public key is recomputed from it. */
static int xwing_pk_from_sk(uint8_t *pk, const uint8_t *sk)
{
    uint8_t tmp[NC_HYBRID_XWING_SECRETKEYBYTES];
    int rc = nc_hybrid_xwing_keypair_derand(pk, tmp, sk);

    nc_memzero(tmp, sizeof(tmp));
    return rc;
}

static int xwing_check_pk(const uint8_t *pk)
{
    return nc_mlkem_768_check_pk(pk);
}

/* TLS groups: validation of a client key share (RFC 10024 Sec. 4.2): FIPS 203 Sec. 7.2 check
 * of the encapsulation key and, for the SecP groups, full validation of the point. These are
 * checks on public values received from the peer. */
static int x25519mlkem768_check_pk(const uint8_t *pk)
{
    return nc_mlkem_768_check_pk(pk);
}

static int secp256r1mlkem768_check_pk(const uint8_t *pk)
{
    if (nc_ecdh_p256_validate_public(pk) != 0)
        return -1;
    return nc_mlkem_768_check_pk(pk + NC_ECDH_P256_PUBLICKEYBYTES);
}

static int secp384r1mlkem1024_check_pk(const uint8_t *pk)
{
    if (nc_ecdh_p384_validate_public(pk) != 0)
        return -1;
    return nc_mlkem_1024_check_pk(pk + NC_ECDH_P384_PUBLICKEYBYTES);
}

/* ---- the table (order = NCPROV_ALL_LIST) -------------------------------------------------
 *
 * "cat" is the NIST post-quantum security category (1 .. 5) that the key parameter
 * "security-category" reports (OpenSSL >= 3.6). Where each value is from:
 *   ML-KEM-512 / -768 / -1024: 1 / 3 / 5. FIPS 203, Section 8 ("ML-KEM-512 is claimed to be in
 *     security category 1, ML-KEM-768 ... 3, and ML-KEM-1024 ... 5").
 *   ML-DSA-44 / -65 / -87: 2 / 3 / 5. FIPS 204, Section 4, Table 1, "Claimed security
 *     strength".
 *   SLH-DSA: 1 for the 128s / 128f sets, 3 for 192s / 192f, 5 for 256s / 256f. FIPS 205,
 *     Section 11, Table 2, column "security category".
 *   HQC-1 / -3 / -5: 1 / 3 / 5. HQC specification, version 5.1 (2026/11/09,
 *     hqc_specifications_v5.1.pdf on pqc-hqc.org), Section 4.1, Table 8 "Parameter sets for
 *     HQC", column "Security": NIST-1 / NIST-3 / NIST-5. Not a final standard: FIPS 207 is not
 *     published.
 *   X-Wing: 1. draft-connolly-cfrg-xwing-kem-11, Section 1.2: "We aim for "128 bits" security
 *     (NIST PQC level 1)". Where the governing document claims a category, that claim is
 *     reported and not a higher value derived from a component. This is why X-Wing reports 1
 *     while X25519MLKEM768, built from the same two primitives, reports 3 (next entry).
 *   X25519MLKEM768, SecP256r1MLKEM768: 3; SecP384r1MLKEM1024: 5. RFC 10024 defines no
 *     category for the hybrid groups. OpenSSL reports the category of the ML-KEM part for its
 *     own implementation of these groups (providers/implementations/keymgmt/mlx_kmgmt.c);
 *     the same is done here, and the tests compare the two.
 * OpenSSL's convention for keys that are not post-quantum (RSA, EC, X25519, ...) is 0; the
 * provider has no such key type. */

#define MLKEM(ps, names, sec, cat, k)                                                        \
    { names, "ML-KEM-" #ps, "libnewciphers ML-KEM-" #ps " (FIPS 203)", NCPROV_KIND_KEM,      \
      NC_KEYS_ALG_MLKEM_##ps, sec, cat,                                                      \
      NC_MLKEM_##ps##_PUBLICKEYBYTES, NC_MLKEM_##ps##_SECRETKEYBYTES,                        \
      NC_MLKEM_KEYPAIR_SEEDBYTES, NC_MLKEM_##ps##_CIPHERTEXTBYTES, NC_MLKEM_##ps##_BYTES,    \
      1, 384 * (k),                                                                          \
      nc_mlkem_##ps##_keypair, nc_mlkem_##ps##_keypair_derand, NULL,                         \
      nc_mlkem_##ps##_check_pk, nc_mlkem_##ps##_check_sk,                                    \
      nc_mlkem_##ps##_encaps, nc_mlkem_##ps##_decaps, NULL, NULL, NULL, NULL, NULL, NULL }

#define HQC(ps, sec)                                                                         \
    { "HQC-" #ps, "HQC-" #ps, "libnewciphers HQC-" #ps " (round-4 submission, draft FIPS 207)", \
      NCPROV_KIND_KEM, NC_KEYS_ALG_NONE, sec, ps,                                            \
      NC_HQC_##ps##_PUBLICKEYBYTES, NC_HQC_##ps##_SECRETKEYBYTES, 0,                         \
      NC_HQC_##ps##_CIPHERTEXTBYTES, NC_HQC_##ps##_BYTES, 0, 0,                              \
      nc_hqc_##ps##_keypair, NULL, NULL, NULL, NULL,                                         \
      nc_hqc_##ps##_encaps, nc_hqc_##ps##_decaps, NULL, NULL, NULL, NULL, NULL, NULL }

#define TLSGROUP(NAME, lname, text, sec, cat)                                                \
    { text, text, "libnewciphers " text " (RFC 10024 TLS 1.3 hybrid group)",                 \
      NCPROV_KIND_KEM, NC_KEYS_ALG_NONE, sec, cat,                                           \
      NC_HYBRID_##NAME##_PUBLICKEYBYTES, NC_HYBRID_##NAME##_SECRETKEYBYTES, 0,               \
      NC_HYBRID_##NAME##_CIPHERTEXTBYTES, NC_HYBRID_##NAME##_BYTES, 0, 0,                    \
      nc_hybrid_##lname##_keypair, NULL, NULL, lname##_check_pk, NULL,                       \
      nc_hybrid_##lname##_encaps, nc_hybrid_##lname##_decaps, NULL, NULL, NULL, NULL, NULL,   \
      NULL }

#define MLDSA(ps, names, sec, cat)                                                           \
    { names, "ML-DSA-" #ps, "libnewciphers ML-DSA-" #ps " (FIPS 204)", NCPROV_KIND_SIG,      \
      NC_KEYS_ALG_MLDSA_##ps, sec, cat,                                                      \
      NC_MLDSA_##ps##_PUBLICKEYBYTES, NC_MLDSA_##ps##_SECRETKEYBYTES, NC_MLDSA_SEEDBYTES,    \
      NC_MLDSA_##ps##_BYTES, 0, 0, 0,                                                        \
      nc_mldsa_##ps##_keypair, nc_mldsa_##ps##_keypair_internal, nc_mldsa_##ps##_pk_from_sk, \
      NULL, NULL, NULL, NULL,                                                                \
      nc_mldsa_##ps##_sign_ctx, nc_mldsa_##ps##_sign_ctx_deterministic,                      \
      nc_mldsa_##ps##_verify_ctx,                                                            \
      nc_mldsa_##ps##_sign_extmu, nc_mldsa_##ps##_sign_extmu_deterministic,                  \
      nc_mldsa_##ps##_verify_extmu }

/* SLH-DSA: security bits 128 / 192 / 256 <-> category 1 / 3 / 5 */
#define SLHDSA(PS, ps, text, names, sec)                                                     \
    { names, text, "libnewciphers " text " (FIPS 205)", NCPROV_KIND_SIG,                     \
      NC_KEYS_ALG_SLHDSA_##PS, sec, (sec) == 128 ? 1 : (sec) == 192 ? 3 : 5,                 \
      NC_SLHDSA_##PS##_PUBLICKEYBYTES, NC_SLHDSA_##PS##_SECRETKEYBYTES, 0,                   \
      NC_SLHDSA_##PS##_BYTES, 0, 1, 2 * NC_SLHDSA_##PS##_N,                                  \
      nc_slhdsa_##ps##_keypair, NULL, NULL, NULL, NULL, NULL, NULL,                          \
      nc_slhdsa_##ps##_sign_ctx, nc_slhdsa_##ps##_sign_ctx_deterministic,                    \
      nc_slhdsa_##ps##_verify_ctx, NULL, NULL, NULL }

const NCPROV_ALG ncprov_algs[NCPROV_ALG_COUNT] = {
    /* 0 */ MLKEM(512, "ML-KEM-512:MLKEM512:id-alg-ml-kem-512:2.16.840.1.101.3.4.4.1", 128, 1, 2),
    /* 1 */ MLKEM(768, "ML-KEM-768:MLKEM768:id-alg-ml-kem-768:2.16.840.1.101.3.4.4.2", 192, 3, 3),
    /* 2 */ MLKEM(1024, "ML-KEM-1024:MLKEM1024:id-alg-ml-kem-1024:2.16.840.1.101.3.4.4.3", 256, 5, 4),
    /* 3 */ HQC(1, 128),
    /* 4 */ HQC(3, 192),
    /* 5 */ HQC(5, 256),
    /* 6 */ { "X-Wing", "X-Wing",
              "libnewciphers X-Wing (PROVISIONAL: draft-connolly-cfrg-xwing-kem-11)",
              NCPROV_KIND_KEM, NC_KEYS_ALG_NONE, 128, 1,
              NC_HYBRID_XWING_PUBLICKEYBYTES, NC_HYBRID_XWING_SECRETKEYBYTES, 0,
              NC_HYBRID_XWING_CIPHERTEXTBYTES, NC_HYBRID_XWING_BYTES, 0, 0,
              nc_hybrid_xwing_keypair, NULL, xwing_pk_from_sk, xwing_check_pk, NULL,
              nc_hybrid_xwing_encaps, nc_hybrid_xwing_decaps, NULL, NULL, NULL, NULL, NULL, NULL },
    /* 7 */ TLSGROUP(X25519MLKEM768, x25519mlkem768, "X25519MLKEM768", 192, 3),
    /* 8 */ TLSGROUP(SECP256R1MLKEM768, secp256r1mlkem768, "SecP256r1MLKEM768", 192, 3),
    /* 9 */ TLSGROUP(SECP384R1MLKEM1024, secp384r1mlkem1024, "SecP384r1MLKEM1024", 256, 5),
    /* 10 */ MLDSA(44, "ML-DSA-44:MLDSA44:2.16.840.1.101.3.4.3.17:id-ml-dsa-44", 128, 2),
    /* 11 */ MLDSA(65, "ML-DSA-65:MLDSA65:2.16.840.1.101.3.4.3.18:id-ml-dsa-65", 192, 3),
    /* 12 */ MLDSA(87, "ML-DSA-87:MLDSA87:2.16.840.1.101.3.4.3.19:id-ml-dsa-87", 256, 5),
    /* 13 */ SLHDSA(SHA2_128S, sha2_128s, "SLH-DSA-SHA2-128s",
                    "SLH-DSA-SHA2-128s:id-slh-dsa-sha2-128s:2.16.840.1.101.3.4.3.20", 128),
    /* 14 */ SLHDSA(SHA2_128F, sha2_128f, "SLH-DSA-SHA2-128f",
                    "SLH-DSA-SHA2-128f:id-slh-dsa-sha2-128f:2.16.840.1.101.3.4.3.21", 128),
    /* 15 */ SLHDSA(SHA2_192S, sha2_192s, "SLH-DSA-SHA2-192s",
                    "SLH-DSA-SHA2-192s:id-slh-dsa-sha2-192s:2.16.840.1.101.3.4.3.22", 192),
    /* 16 */ SLHDSA(SHA2_192F, sha2_192f, "SLH-DSA-SHA2-192f",
                    "SLH-DSA-SHA2-192f:id-slh-dsa-sha2-192f:2.16.840.1.101.3.4.3.23", 192),
    /* 17 */ SLHDSA(SHA2_256S, sha2_256s, "SLH-DSA-SHA2-256s",
                    "SLH-DSA-SHA2-256s:id-slh-dsa-sha2-256s:2.16.840.1.101.3.4.3.24", 256),
    /* 18 */ SLHDSA(SHA2_256F, sha2_256f, "SLH-DSA-SHA2-256f",
                    "SLH-DSA-SHA2-256f:id-slh-dsa-sha2-256f:2.16.840.1.101.3.4.3.25", 256),
    /* 19 */ SLHDSA(SHAKE_128S, shake_128s, "SLH-DSA-SHAKE-128s",
                    "SLH-DSA-SHAKE-128s:id-slh-dsa-shake-128s:2.16.840.1.101.3.4.3.26", 128),
    /* 20 */ SLHDSA(SHAKE_128F, shake_128f, "SLH-DSA-SHAKE-128f",
                    "SLH-DSA-SHAKE-128f:id-slh-dsa-shake-128f:2.16.840.1.101.3.4.3.27", 128),
    /* 21 */ SLHDSA(SHAKE_192S, shake_192s, "SLH-DSA-SHAKE-192s",
                    "SLH-DSA-SHAKE-192s:id-slh-dsa-shake-192s:2.16.840.1.101.3.4.3.28", 192),
    /* 22 */ SLHDSA(SHAKE_192F, shake_192f, "SLH-DSA-SHAKE-192f",
                    "SLH-DSA-SHAKE-192f:id-slh-dsa-shake-192f:2.16.840.1.101.3.4.3.29", 192),
    /* 23 */ SLHDSA(SHAKE_256S, shake_256s, "SLH-DSA-SHAKE-256s",
                    "SLH-DSA-SHAKE-256s:id-slh-dsa-shake-256s:2.16.840.1.101.3.4.3.30", 256),
    /* 24 */ SLHDSA(SHAKE_256F, shake_256f, "SLH-DSA-SHAKE-256f",
                    "SLH-DSA-SHAKE-256f:id-slh-dsa-shake-256f:2.16.840.1.101.3.4.3.31", 256),
};
const size_t ncprov_alg_count = NCPROV_ALG_COUNT;

/* The external-mu functions take NCPROV_MU_BYTES bytes. */
typedef char ncprov_mu_bytes_check[(NCPROV_MU_BYTES == NC_MLDSA_MUBYTES) ? 1 : -1];

/* The X-macro lists in ncprov.h and the table above must agree: compare index and names. The
 * ML-DSA entries, and only they, have the external-mu functions (the signature dispatch
 * table of ML-DSA offers the parameter "mu", ncprov_ops.c). */
#define NCPROV_CHECK_ENTRY(i, id, names_) \
    if (strcmp(ncprov_algs[i].names, names_) != 0) return 0;
#define NCPROV_CHECK_MU(i, id, names_)                                                        \
    if (ncprov_algs[i].sign_mu == NULL || ncprov_algs[i].sign_mu_det == NULL                 \
        || ncprov_algs[i].verify_mu == NULL) return 0;
#define NCPROV_CHECK_NO_MU(i, id, names_)                                                     \
    if (ncprov_algs[i].sign_mu != NULL || ncprov_algs[i].sign_mu_det != NULL                 \
        || ncprov_algs[i].verify_mu != NULL) return 0;
int ncprov_selfcheck(void)
{
    NCPROV_ALL_LIST(NCPROV_CHECK_ENTRY)
    NCPROV_MLDSA_LIST(NCPROV_CHECK_MU)
    NCPROV_KEM_LIST(NCPROV_CHECK_NO_MU)
    NCPROV_SLHDSA_LIST(NCPROV_CHECK_NO_MU)
    return 1;
}

/* ---- key object -------------------------------------------------------------------------- */

void *ncprov_secure_dup(const uint8_t *p, size_t n)
{
    void *r = OPENSSL_secure_malloc(n);

    if (r != NULL)
        memcpy(r, p, n);
    return r;
}

NCPROV_KEY *ncprov_key_new(NCPROV_CTX *provctx, const NCPROV_ALG *alg)
{
    NCPROV_KEY *key;

    if (provctx == NULL || alg == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
        return NULL;
    }
    key = OPENSSL_zalloc(sizeof(*key));
    if (key == NULL)
        return NULL;
    key->alg = alg;
    key->provctx = provctx;
    key->refcnt = 1;
    return key;
}

int ncprov_key_up_ref(NCPROV_KEY *key)
{
    int r = 0;

    if (key == NULL)
        return 0;
    if (!CRYPTO_atomic_add(&key->refcnt, 1, &r, key->provctx->lock))
        return 0;
    return r > 1;
}

static void key_clear(NCPROV_KEY *key)
{
    OPENSSL_free(key->pk);
    OPENSSL_secure_clear_free(key->sk, key->alg->sk_len);
    OPENSSL_secure_clear_free(key->seed, key->alg->seed_len);
    key->pk = key->sk = key->seed = NULL;
}

void ncprov_key_free(NCPROV_KEY *key)
{
    int r = 0;

    if (key == NULL)
        return;
    if (!CRYPTO_atomic_add(&key->refcnt, -1, &r, key->provctx->lock) || r > 0)
        return;
    key_clear(key);
    OPENSSL_free(key);
}

/* ---- immutability ----
 * A key object is written once. As soon as it holds a public or a private key, nothing in it
 * is replaced, freed or added any more: operation contexts and other threads hold references
 * to the same object and read key->pk / key->sk without a lock. A later call that brings
 * exactly the material that is already there succeeds and writes nothing; every other call
 * fails. (An empty key that is still being filled must not be shared between threads; libssl
 * and the EVP layer do not do that.) */
static int key_is_set(const NCPROV_KEY *key)
{
    return key->pk != NULL || key->sk != NULL;
}

static int key_immutable(void)
{
    ERR_raise_data(ERR_LIB_PROV, NCPROV_R_KEY_IMMUTABLE,
                   "ncprovider: keys are immutable once key material has been set");
    return 0;
}

int ncprov_key_generate(NCPROV_KEY *key, const uint8_t *seed_in)
{
    const NCPROV_ALG *alg = key->alg;
    uint8_t *pk = NULL, *sk = NULL, *seed = NULL;
    int rc;

    if (key_is_set(key))
        return key_immutable();
    pk = OPENSSL_malloc(alg->pk_len);
    sk = OPENSSL_secure_malloc(alg->sk_len);
    if (pk == NULL || sk == NULL)
        goto err;
    if (alg->keypair_seed != NULL) {
        /* Keep the seed: it is the recommended private-key format of RFC 9935 / RFC 9881. */
        seed = OPENSSL_secure_malloc(alg->seed_len);
        if (seed == NULL)
            goto err;
        if (seed_in != NULL) {
            memcpy(seed, seed_in, alg->seed_len);
        } else if (nc_randombytes(seed, alg->seed_len) != 0) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GENERATE_KEY);
            goto err;
        }
        rc = alg->keypair_seed(pk, sk, seed);
    } else {
        rc = alg->keypair(pk, sk);
    }
    if (rc != 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GENERATE_KEY);
        goto err;
    }
    key->pk = pk;
    key->sk = sk;
    key->seed = seed;
    ncprov_count(key->provctx, NCPROV_STAT_KEYGEN);
    return 1;
 err:
    OPENSSL_free(pk);
    OPENSSL_secure_clear_free(sk, alg->sk_len);
    OPENSSL_secure_clear_free(seed, alg->seed_len);
    return 0;
}

int ncprov_key_set_public(NCPROV_KEY *key, const uint8_t *pk, size_t pklen)
{
    const NCPROV_ALG *alg = key->alg;
    uint8_t *copy;

    if (pk == NULL || pklen != alg->pk_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return 0;
    }
    if (key_is_set(key)) {
        /* Only the value that is already there is accepted; it is compared in place and
         * nothing is written, freed or allocated. A private key without a public key does
         * not get one afterwards either. */
        if (key->pk != NULL && CRYPTO_memcmp(key->pk, pk, pklen) == 0)
            return 1;
        return key_immutable();
    }
    if (alg->check_pk != NULL && alg->check_pk(pk) != 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        return 0;
    }
    copy = OPENSSL_memdup(pk, pklen);
    if (copy == NULL)
        return 0;
    key->pk = copy;
    return 1;
}

int ncprov_key_set_private(NCPROV_KEY *key, const uint8_t *seed, size_t seedlen,
                           const uint8_t *sk_in, size_t sklen,
                           const uint8_t *pk_in, size_t pklen)
{
    const NCPROV_ALG *alg = key->alg;
    uint8_t *pk = NULL, *sk = NULL, *sd = NULL;
    int have_pk = 0;

    if (seed == NULL && sk_in == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    if ((seed != NULL && (alg->keypair_seed == NULL || seedlen != alg->seed_len))
        || (sk_in != NULL && sklen != alg->sk_len)
        || (pk_in != NULL && pklen != alg->pk_len)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return 0;
    }
    /* A public key does not get a private key afterwards. */
    if (key->sk == NULL && key->pk != NULL)
        return key_immutable();
    pk = OPENSSL_zalloc(alg->pk_len);
    sk = OPENSSL_secure_malloc(alg->sk_len);
    if (pk == NULL || sk == NULL)
        goto err;

    if (seed != NULL) {
        sd = ncprov_secure_dup(seed, seedlen);
        if (sd == NULL)
            goto err;
        if (alg->keypair_seed(pk, sk, sd) != 0)
            goto invalid;
        have_pk = 1;
        /* seed and expanded key given: they must be the same key (constant-time compare;
         * the verdict "inconsistent" is public) */
        if (sk_in != NULL && CRYPTO_memcmp(sk, sk_in, sklen) != 0)
            goto invalid;
    } else {
        memcpy(sk, sk_in, sklen);
        if (alg->check_sk != NULL && alg->check_sk(sk) != 0)
            goto invalid;
        if (alg->pk_in_sk) {
            memcpy(pk, sk + alg->pk_off, alg->pk_len);
            have_pk = 1;
        } else if (alg->pk_from_sk != NULL) {
            if (alg->pk_from_sk(pk, sk) != 0)
                goto invalid;
            have_pk = 1;
        }
    }
    if (pk_in != NULL) {
        if (alg->check_pk != NULL && alg->check_pk(pk_in) != 0)
            goto invalid;
        if (have_pk) {
            if (CRYPTO_memcmp(pk, pk_in, pklen) != 0)
                goto invalid;
        } else {
            memcpy(pk, pk_in, pklen);
            have_pk = 1;
        }
    }
    if (key->sk != NULL) {
        /* The key already has a private key: the call succeeds only if every part it brings
         * (private key, public key, seed) is present in the key with the same value. The
         * comparisons are constant-time, their verdict is public. The key is only read. */
        int same = CRYPTO_memcmp(key->sk, sk, alg->sk_len) == 0;

        if (have_pk)
            same = same && key->pk != NULL && CRYPTO_memcmp(key->pk, pk, alg->pk_len) == 0;
        if (sd != NULL)
            same = same && key->seed != NULL
                   && CRYPTO_memcmp(key->seed, sd, alg->seed_len) == 0;
        OPENSSL_free(pk);
        OPENSSL_secure_clear_free(sk, alg->sk_len);
        OPENSSL_secure_clear_free(sd, alg->seed_len);
        return same ? 1 : key_immutable();
    }
    if (have_pk) {
        key->pk = pk;
    } else {
        OPENSSL_free(pk);
    }
    key->sk = sk;
    key->seed = sd;
    return 1;
 invalid:
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
 err:
    OPENSSL_free(pk);
    OPENSSL_secure_clear_free(sk, alg->sk_len);
    OPENSSL_secure_clear_free(sd, alg->seed_len);
    return 0;
}

int ncprov_algorithm_id(const NCPROV_ALG *alg, uint8_t *out, size_t outcap, size_t *outlen)
{
    const nc_keys_alg_info *info = nc_keys_alg_get(alg->keys_alg);
    size_t pos = 0;

    if (info == NULL || info->oid == NULL)
        return 0;
    if (nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_SEQUENCE,
                               nc_keys_der_tlv_len(info->oid_len)) != 0
        || nc_keys_der_put_header(out, outcap, &pos, NC_KEYS_DER_OID, info->oid_len) != 0
        || nc_keys_der_put_bytes(out, outcap, &pos, info->oid, info->oid_len) != 0)
        return 0;
    *outlen = pos;
    return 1;
}
