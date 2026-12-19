/* libnewciphers - nc_keys: ML-KEM private-key import with consistency checks
 * (RFC 9935 section 8, FIPS 203 section 7.3). Optional library libnc_keys_mlkem: the only
 * part of nc_keys that links nc_mlkem. */
#include "nc_keys.h"
#include "nc_mlkem.h"
#include "nc_keys_check_util.h"

#define MAX_PK NC_MLKEM_1024_PUBLICKEYBYTES
#define MAX_SK NC_MLKEM_1024_SECRETKEYBYTES
#define MAX_CT NC_MLKEM_1024_CIPHERTEXTBYTES

typedef struct {
    nc_keys_alg alg;
    size_t pk, sk;
    int (*keypair_derand)(uint8_t *, uint8_t *, const uint8_t *);
    int (*check_sk)(const uint8_t *);
    int (*encaps)(uint8_t *, uint8_t *, const uint8_t *);
    int (*decaps)(uint8_t *, const uint8_t *, const uint8_t *);
} mlkem_ps;

#define PS(n)                                                                                   \
    {NC_KEYS_ALG_MLKEM_##n, NC_MLKEM_##n##_PUBLICKEYBYTES, NC_MLKEM_##n##_SECRETKEYBYTES,         \
     nc_mlkem_##n##_keypair_derand, nc_mlkem_##n##_check_sk, nc_mlkem_##n##_encaps,               \
     nc_mlkem_##n##_decaps}
static const mlkem_ps SETS[3] = {PS(512), PS(768), PS(1024)};

int nc_keys_mlkem_import(const nc_keys_private *key, uint8_t *pk_out, uint8_t *sk_out)
{
    const mlkem_ps *p = NULL;
    uint8_t pk[MAX_PK], sk[MAX_SK], ct[MAX_CT], ss1[32], ss2[32];
    int rc = NC_KEYS_ERR_ARG, r, has_seed, has_key;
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
    if (has_seed && key->seed_len != NC_MLKEM_KEYPAIR_SEEDBYTES) goto done;
    if (has_key && key->key_len != p->sk) goto done;
    if (key->pub != NULL && key->pub_len != p->pk) goto done;

    if (has_seed) {
        /* ML-KEM.KeyGen_internal(d, z), seed = d || z */
        r = p->keypair_derand(pk, sk, key->seed);
        if (r != 0) { rc = r == NC_MLKEM_ERR_PCT_FAIL ? NC_KEYS_ERR_MISMATCH : NC_KEYS_ERR_ARG; goto done; }
        /* RFC 9935 section 8: seed consistency check, bytewise */
        if (has_key && nc_keys_differ(sk, key->key, p->sk)) { rc = NC_KEYS_ERR_MISMATCH; goto done; }
    } else {
        /* FIPS 203 section 7.3: hash check H(ek) on the decapsulation key */
        if (p->check_sk(key->key) != 0) { rc = NC_KEYS_ERR_MISMATCH; goto done; }
        nc_keys_copy(sk, key->key, p->sk);
        /* dk = dk_PKE || ek || H(ek) || z: the encapsulation key is embedded */
        nc_keys_copy(pk, key->key + (p->sk - 64 - p->pk), p->pk);
        /* pairwise consistency: without the seed this is the only way to see that dk_PKE and
         * ek belong together (RFC 9935 appendix C.4.1, second example) */
        r = p->encaps(ct, ss1, pk);
        if (r != 0) { rc = r == NC_MLKEM_ERR_RNG_FAIL ? NC_KEYS_ERR_RNG : NC_KEYS_ERR_MISMATCH; goto done; }
        if (p->decaps(ss2, ct, sk) != 0) { rc = NC_KEYS_ERR_MISMATCH; goto done; }
        if (nc_keys_differ(ss1, ss2, 32)) { rc = NC_KEYS_ERR_MISMATCH; goto done; }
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
    nc_memzero(ct, sizeof ct);
    nc_memzero(ss1, sizeof ss1);
    nc_memzero(ss2, sizeof ss2);
    return rc;
}
