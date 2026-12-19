/* libnewciphers - nc_keys: ML-DSA private-key import with consistency checks
 * (RFC 9881 section 8.2). Optional library libnc_keys_mldsa: the only part of nc_keys that
 * links nc_mldsa. */
#include "nc_keys.h"
#include "nc_mldsa.h"
#include "nc_keys_check_util.h"

#define MAX_PK NC_MLDSA_87_PUBLICKEYBYTES
#define MAX_SK NC_MLDSA_87_SECRETKEYBYTES

typedef struct {
    nc_keys_alg alg;
    size_t pk, sk;
    int (*keypair_internal)(uint8_t *, uint8_t *, const uint8_t *);
    int (*pk_from_sk)(uint8_t *, const uint8_t *);
} mldsa_ps;

#define PS(n)                                                                                   \
    {NC_KEYS_ALG_MLDSA_##n, NC_MLDSA_##n##_PUBLICKEYBYTES, NC_MLDSA_##n##_SECRETKEYBYTES,         \
     nc_mldsa_##n##_keypair_internal, nc_mldsa_##n##_pk_from_sk}
static const mldsa_ps SETS[3] = {PS(44), PS(65), PS(87)};

int nc_keys_mldsa_import(const nc_keys_private *key, uint8_t *pk_out, uint8_t *sk_out)
{
    const mldsa_ps *p = NULL;
    uint8_t pk[MAX_PK], sk[MAX_SK];
    int rc = NC_KEYS_ERR_ARG, has_seed, has_key;
    size_t i;

    if (key == NULL) goto done;
    for (i = 0; i < 3; i++)
        if (SETS[i].alg == key->alg) p = &SETS[i];
    if (p == NULL) goto done;
    has_seed = key->form == NC_KEYS_FORM_SEED || key->form == NC_KEYS_FORM_BOTH;
    has_key = key->form == NC_KEYS_FORM_EXPANDED || key->form == NC_KEYS_FORM_BOTH;
    if (!has_seed && !has_key) goto done;
    if ((has_seed && key->seed == NULL) || (has_key && key->key == NULL)) goto done;
    rc = NC_KEYS_ERR_LENGTH;
    if (has_seed && key->seed_len != NC_MLDSA_SEEDBYTES) goto done;
    if (has_key && key->key_len != p->sk) goto done;
    if (key->pub != NULL && key->pub_len != p->pk) goto done;

    if (has_seed) {
        /* ML-DSA.KeyGen_internal(xi) */
        if (p->keypair_internal(pk, sk, key->seed) != 0) { rc = NC_KEYS_ERR_MISMATCH; goto done; }
        /* RFC 9881 section 8.2: seed consistency check, bytewise */
        if (has_key && nc_keys_differ(sk, key->key, p->sk)) { rc = NC_KEYS_ERR_MISMATCH; goto done; }
    } else {
        /* no seed: recompute t = A*s1 + s2, compare t0 and tr = H(pk), check the ranges */
        if (p->pk_from_sk(pk, key->key) != 0) { rc = NC_KEYS_ERR_MISMATCH; goto done; }
        nc_keys_copy(sk, key->key, p->sk);
    }
    if (key->pub != NULL && nc_keys_differ(pk, key->pub, p->pk)) { rc = NC_KEYS_ERR_MISMATCH; goto done; }
    nc_keys_copy(pk_out, pk, p->pk);
    nc_keys_copy(sk_out, sk, p->sk);
    rc = NC_OK;
done:
    if (rc != NC_OK && p != NULL) {
        if (pk_out != NULL) nc_memzero(pk_out, p->pk);
        if (sk_out != NULL) nc_memzero(sk_out, p->sk);
    }
    nc_memzero(pk, sizeof pk);
    nc_memzero(sk, sizeof sk);
    return rc;
}
