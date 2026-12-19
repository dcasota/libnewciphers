/* libnewciphers - nc_keys: SLH-DSA private-key import with a consistency check (FIPS 205;
 * RFC 9909 defines none). Optional library libnc_keys_slhdsa: the only part of nc_keys that
 * links nc_slhdsa. */
#include "nc_keys.h"
#include "nc_slhdsa.h"
#include "nc_keys_check_util.h"

#define MAX_N 32

typedef struct {
    nc_keys_alg alg;
    size_t n;
    int (*keypair_internal)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *);
} slhdsa_ps;

#define PS(U, l) {NC_KEYS_ALG_SLHDSA_##U, NC_SLHDSA_##U##_N, nc_slhdsa_##l##_keypair_internal}
static const slhdsa_ps SETS[12] = {
    PS(SHA2_128S, sha2_128s),   PS(SHA2_128F, sha2_128f),   PS(SHA2_192S, sha2_192s),
    PS(SHA2_192F, sha2_192f),   PS(SHA2_256S, sha2_256s),   PS(SHA2_256F, sha2_256f),
    PS(SHAKE_128S, shake_128s), PS(SHAKE_128F, shake_128f), PS(SHAKE_192S, shake_192s),
    PS(SHAKE_192F, shake_192f), PS(SHAKE_256S, shake_256s), PS(SHAKE_256F, shake_256f),
};

int nc_keys_slhdsa_import(const nc_keys_private *key, uint8_t *pk_out, uint8_t *sk_out)
{
    const slhdsa_ps *p = NULL;
    uint8_t pk[2 * MAX_N], sk[4 * MAX_N];
    int rc = NC_KEYS_ERR_ARG;
    size_t i, n = 0;

    if (key == NULL) goto done;
    for (i = 0; i < 12; i++)
        if (SETS[i].alg == key->alg) p = &SETS[i];
    if (p == NULL) goto done;
    n = p->n;
    if (key->form != NC_KEYS_FORM_RAW || key->key == NULL) goto done;
    rc = NC_KEYS_ERR_LENGTH;
    if (key->key_len != 4 * n) goto done;
    if (key->pub != NULL && key->pub_len != 2 * n) goto done;

    /* sk = SK.seed || SK.prf || PK.seed || PK.root; recompute PK.root (slh_keygen_internal) */
    if (p->keypair_internal(pk, sk, key->key, key->key + n, key->key + 2 * n) != 0) {
        rc = NC_KEYS_ERR_MISMATCH;
        goto done;
    }
    if (nc_keys_differ(sk, key->key, 4 * n)) { rc = NC_KEYS_ERR_MISMATCH; goto done; }
    if (key->pub != NULL && nc_keys_differ(pk, key->pub, 2 * n)) { rc = NC_KEYS_ERR_MISMATCH; goto done; }
    nc_keys_copy(pk_out, pk, 2 * n);
    nc_keys_copy(sk_out, sk, 4 * n);
    rc = NC_OK;
done:
    if (rc != NC_OK && p != NULL) {
        if (pk_out != NULL) nc_memzero(pk_out, 2 * n);
        if (sk_out != NULL) nc_memzero(sk_out, 4 * n);
    }
    nc_memzero(pk, sizeof pk);
    nc_memzero(sk, sizeof sk);
    return rc;
}
