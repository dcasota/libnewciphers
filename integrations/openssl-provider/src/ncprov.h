/* ncprovider - OpenSSL 3 provider for libnewciphers: internal declarations.
 *
 * The provider is glue. It marshals OSSL_PARAMs, checks lengths and calls the fixed-length
 * functions of libnewciphers; it performs no arithmetic on secrets and takes no branch that
 * depends on a secret value. What it branches on: lengths, the presence of key parts, the
 * library's public verdicts (peer value rejected, signature invalid, RNG failure).
 */
#ifndef NCPROV_H
#define NCPROV_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/proverr.h>

#include "nc_common.h"
#include "nc_keys.h"

#define NCPROV_NAME      "ncprovider"
#define NCPROV_FULLNAME  "libnewciphers provider"
#define NCPROV_VERSION   "0.1.1"
#define NCPROV_PROPERTY  "provider=ncprovider"

/* Parameter names that older <openssl/core_names.h> do not have (same strings as OpenSSL 3.5). */
#ifndef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
# define OSSL_SIGNATURE_PARAM_CONTEXT_STRING "context-string"
#endif
#ifndef OSSL_SIGNATURE_PARAM_DETERMINISTIC
# define OSSL_SIGNATURE_PARAM_DETERMINISTIC "deterministic"
#endif
#ifndef OSSL_SIGNATURE_PARAM_MU /* OpenSSL >= 3.5 */
# define OSSL_SIGNATURE_PARAM_MU "mu"
#endif
#define NCPROV_PKEY_PARAM_SEED "seed" /* OSSL_PKEY_PARAM_ML_KEM_SEED / OSSL_PKEY_PARAM_ML_DSA_SEED */
/* ML-DSA external mu (FIPS 204 Algorithm 7 line 6): 64 bytes */
#define NCPROV_MU_BYTES 64

/* Reason code for an attempt to change a key that already holds key material. OpenSSL has a
 * code of its own for this since the release that made its post-quantum keys immutable;
 * older headers get the nearest existing one. */
#ifdef PROV_R_KEY_IMMUTABLE_ONCE_SET
# define NCPROV_R_KEY_IMMUTABLE PROV_R_KEY_IMMUTABLE_ONCE_SET
#else
# define NCPROV_R_KEY_IMMUTABLE PROV_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE
#endif

/* ---- operation counters (per provider instance; read through OSSL_PROVIDER_get_params) ---- */
enum {
    NCPROV_STAT_KEYGEN = 0,
    NCPROV_STAT_ENCAPS,
    NCPROV_STAT_DECAPS,
    NCPROV_STAT_SIGN,
    NCPROV_STAT_VERIFY,
    NCPROV_STAT_COUNT
};
#define NCPROV_PARAM_STAT_KEYGEN "nc-keygen-count"
#define NCPROV_PARAM_STAT_ENCAPS "nc-encaps-count"
#define NCPROV_PARAM_STAT_DECAPS "nc-decaps-count"
#define NCPROV_PARAM_STAT_SIGN   "nc-sign-count"
#define NCPROV_PARAM_STAT_VERIFY "nc-verify-count"
/* Provider parameter (read-only, int): 1 if the overlapping algorithms are offered. */
#define NCPROV_PARAM_OVERLAP "nc-overlap"
/* Configuration parameter of the provider section (or OSSL_PROVIDER_load_ex): on|off|auto. */
#define NCPROV_CONF_OVERLAP "overlap"
#define NCPROV_ENV_OVERLAP  "NCPROVIDER_OVERLAP"

typedef struct ncprov_ctx {
    const OSSL_CORE_HANDLE *handle;
    OSSL_FUNC_BIO_read_ex_fn *bio_read_ex;
    OSSL_FUNC_BIO_write_ex_fn *bio_write_ex;
    int overlap;                   /* 1: also offer what OpenSSL >= 3.5 has itself */
    CRYPTO_RWLOCK *lock;           /* fallback lock of CRYPTO_atomic_add() */
    int stat[NCPROV_STAT_COUNT];   /* successful operations; wraps around */
} NCPROV_CTX;

void ncprov_count(NCPROV_CTX *ctx, int which);

/* ---- algorithm descriptors ---- */
#define NCPROV_KIND_KEM 1
#define NCPROV_KIND_SIG 2

typedef struct ncprov_alg {
    const char *names;      /* OpenSSL algorithm names, colon separated; the first is primary */
    const char *name;       /* primary name */
    const char *desc;
    int kind;               /* NCPROV_KIND_* */
    nc_keys_alg keys_alg;   /* NC_KEYS_ALG_NONE: no standard key encoding (no encoders) */
    int secbits;
    int category;           /* NIST post-quantum security category, 1 .. 5 (see ncprov_algs.c) */
    size_t pk_len;
    size_t sk_len;
    size_t seed_len;        /* 0: the private key has no seed form */
    size_t out_len;         /* KEM: ciphertext length; signature scheme: signature length */
    size_t ss_len;          /* KEM: shared secret length */
    int pk_in_sk;           /* 1: the public key is stored in the private key at pk_off */
    size_t pk_off;
    int (*keypair)(uint8_t *pk, uint8_t *sk);
    int (*keypair_seed)(uint8_t *pk, uint8_t *sk, const uint8_t *seed); /* NULL if seed_len == 0 */
    int (*pk_from_sk)(uint8_t *pk, const uint8_t *sk);  /* NULL: not derivable (or pk_in_sk) */
    int (*check_pk)(const uint8_t *pk);                 /* NULL: no check defined; 0 = valid */
    int (*check_sk)(const uint8_t *sk);                 /* NULL: no check defined; 0 = valid */
    /* KEM */
    int (*encaps)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    int (*decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    /* signature (pure variant with context string) */
    int (*sign)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
    int (*sign_det)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                    const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
    int (*verify)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                  const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
    /* signature from an external mu (NCPROV_MU_BYTES); NULL: the scheme has no mu (SLH-DSA) */
    int (*sign_mu)(uint8_t *sig, size_t *siglen, const uint8_t *mu, const uint8_t *sk);
    int (*sign_mu_det)(uint8_t *sig, size_t *siglen, const uint8_t *mu, const uint8_t *sk);
    int (*verify_mu)(const uint8_t *sig, size_t siglen, const uint8_t *mu, const uint8_t *pk);
} NCPROV_ALG;

extern const NCPROV_ALG ncprov_algs[];
extern const size_t ncprov_alg_count;
/* 1 if the algorithm table agrees with the X-macro lists below (checked once at load). */
int ncprov_selfcheck(void);

/* ---- key object ---- */
typedef struct ncprov_key {
    const NCPROV_ALG *alg;
    NCPROV_CTX *provctx;
    int refcnt;
    uint8_t *pk;    /* alg->pk_len bytes or NULL */
    uint8_t *sk;    /* alg->sk_len bytes or NULL (secure heap if enabled) */
    uint8_t *seed;  /* alg->seed_len bytes or NULL */
} NCPROV_KEY;

NCPROV_KEY *ncprov_key_new(NCPROV_CTX *provctx, const NCPROV_ALG *alg);
int ncprov_key_up_ref(NCPROV_KEY *key);
void ncprov_key_free(NCPROV_KEY *key);
/* A key object is immutable once it holds key material (see ncprov_algs.c): the three
 * functions below fill an empty key. On a key that already has a public or a private key they
 * change nothing; they succeed if the call brings exactly what is there (generate: never) and
 * fail with NCPROV_R_KEY_IMMUTABLE otherwise.
 *
 * Generate a key pair; seed (alg->seed_len bytes) may be NULL. */
int ncprov_key_generate(NCPROV_KEY *key, const uint8_t *seed);
/* Set the public key (length and validity checked). */
int ncprov_key_set_public(NCPROV_KEY *key, const uint8_t *pk, size_t pklen);
/* Set the private key from a seed and/or an expanded key and an optional public key; checks
 * lengths and the consistency of everything that is given, derives the public key if the
 * algorithm allows it. Pass NULL for absent parts. */
int ncprov_key_set_private(NCPROV_KEY *key, const uint8_t *seed, size_t seedlen,
                           const uint8_t *sk, size_t sklen,
                           const uint8_t *pk, size_t pklen);

void *ncprov_secure_dup(const uint8_t *p, size_t n);

/* ---- dispatch tables ---- */
extern const OSSL_ALGORITHM ncprov_keymgmt_algs[];
extern const OSSL_ALGORITHM ncprov_kem_algs[];
/* the "extra" algorithms only (overlap off, see ncprov.c) */
extern const OSSL_ALGORITHM ncprov_keymgmt_extra_algs[];
extern const OSSL_ALGORITHM ncprov_kem_extra_algs[];
extern const OSSL_ALGORITHM ncprov_signature_algs[];
extern const OSSL_ALGORITHM ncprov_encoder_algs[];
extern const OSSL_ALGORITHM ncprov_decoder_algs[];

/* The algorithms, X(index into ncprov_algs, identifier, OpenSSL names). The names of the
 * algorithms OpenSSL 3.5 has itself are exactly OpenSSL's (same aliases), so that both
 * implementations share one identity in the library context's name map and the property
 * query alone decides which one is fetched. HQC and X-Wing are not in OpenSSL 3.5. */
#define NCPROV_MLKEM_LIST(X) \
    X(0, mlkem512,  "ML-KEM-512:MLKEM512:id-alg-ml-kem-512:2.16.840.1.101.3.4.4.1") \
    X(1, mlkem768,  "ML-KEM-768:MLKEM768:id-alg-ml-kem-768:2.16.840.1.101.3.4.4.2") \
    X(2, mlkem1024, "ML-KEM-1024:MLKEM1024:id-alg-ml-kem-1024:2.16.840.1.101.3.4.4.3")
/* the algorithms OpenSSL 3.5 does not have ("extra"): always offered */
#define NCPROV_EXTRA_LIST(X) \
    X(3, hqc1, "HQC-1") \
    X(4, hqc3, "HQC-3") \
    X(5, hqc5, "HQC-5") \
    X(6, xwing, "X-Wing")
#define NCPROV_TLSGROUP_LIST(X) \
    X(7, x25519mlkem768, "X25519MLKEM768") \
    X(8, secp256r1mlkem768, "SecP256r1MLKEM768") \
    X(9, secp384r1mlkem1024, "SecP384r1MLKEM1024")
#define NCPROV_MLDSA_LIST(X) \
    X(10, mldsa44, "ML-DSA-44:MLDSA44:2.16.840.1.101.3.4.3.17:id-ml-dsa-44") \
    X(11, mldsa65, "ML-DSA-65:MLDSA65:2.16.840.1.101.3.4.3.18:id-ml-dsa-65") \
    X(12, mldsa87, "ML-DSA-87:MLDSA87:2.16.840.1.101.3.4.3.19:id-ml-dsa-87")
#define NCPROV_SLHDSA_LIST(X) \
    X(13, slh_sha2_128s, "SLH-DSA-SHA2-128s:id-slh-dsa-sha2-128s:2.16.840.1.101.3.4.3.20") \
    X(14, slh_sha2_128f, "SLH-DSA-SHA2-128f:id-slh-dsa-sha2-128f:2.16.840.1.101.3.4.3.21") \
    X(15, slh_sha2_192s, "SLH-DSA-SHA2-192s:id-slh-dsa-sha2-192s:2.16.840.1.101.3.4.3.22") \
    X(16, slh_sha2_192f, "SLH-DSA-SHA2-192f:id-slh-dsa-sha2-192f:2.16.840.1.101.3.4.3.23") \
    X(17, slh_sha2_256s, "SLH-DSA-SHA2-256s:id-slh-dsa-sha2-256s:2.16.840.1.101.3.4.3.24") \
    X(18, slh_sha2_256f, "SLH-DSA-SHA2-256f:id-slh-dsa-sha2-256f:2.16.840.1.101.3.4.3.25") \
    X(19, slh_shake_128s, "SLH-DSA-SHAKE-128s:id-slh-dsa-shake-128s:2.16.840.1.101.3.4.3.26") \
    X(20, slh_shake_128f, "SLH-DSA-SHAKE-128f:id-slh-dsa-shake-128f:2.16.840.1.101.3.4.3.27") \
    X(21, slh_shake_192s, "SLH-DSA-SHAKE-192s:id-slh-dsa-shake-192s:2.16.840.1.101.3.4.3.28") \
    X(22, slh_shake_192f, "SLH-DSA-SHAKE-192f:id-slh-dsa-shake-192f:2.16.840.1.101.3.4.3.29") \
    X(23, slh_shake_256s, "SLH-DSA-SHAKE-256s:id-slh-dsa-shake-256s:2.16.840.1.101.3.4.3.30") \
    X(24, slh_shake_256f, "SLH-DSA-SHAKE-256f:id-slh-dsa-shake-256f:2.16.840.1.101.3.4.3.31")
#define NCPROV_SIG_LIST(X) NCPROV_MLDSA_LIST(X) NCPROV_SLHDSA_LIST(X)
#define NCPROV_ALG_COUNT 25
#define NCPROV_KEM_LIST(X) NCPROV_MLKEM_LIST(X) NCPROV_EXTRA_LIST(X) NCPROV_TLSGROUP_LIST(X)
#define NCPROV_ALL_LIST(X) NCPROV_KEM_LIST(X) NCPROV_SIG_LIST(X)
/* algorithms with a standard object identifier and key encoding */
#define NCPROV_ENCODABLE_LIST(X) NCPROV_MLKEM_LIST(X) NCPROV_SIG_LIST(X)

extern const OSSL_DISPATCH ncprov_kem_functions[];
extern const OSSL_DISPATCH ncprov_mldsa_signature_functions[];
extern const OSSL_DISPATCH ncprov_slhdsa_signature_functions[];

/* capabilities (TLS-GROUP, TLS-SIGALG) */
int ncprov_get_capabilities(void *provctx, const char *capability, OSSL_CALLBACK *cb, void *arg);
/* object identifiers and signature ids of the algorithms that have them */
int ncprov_register_objects(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in);

/* DER AlgorithmIdentifier (SEQUENCE { OID }) of an algorithm with a standard OID. */
int ncprov_algorithm_id(const NCPROV_ALG *alg, uint8_t *out, size_t outcap, size_t *outlen);

#endif
