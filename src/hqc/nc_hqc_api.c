/* libnewciphers - HQC public API wrapper. Compiled once per parameter set
 * with -DNC_HQC_LEVEL=<1|3|5>; the upstream hqc-kem.h of that level is on the
 * include path. */
#include "hqc-kem.h"
#include "nc_hqc.h"

#define NC_HQC_CHK_(L, X) NC_HQC_##L##_##X
#define NC_HQC_CHK(L, X) NC_HQC_CHK_(L, X)
_Static_assert(CRYPTO_PUBLICKEYBYTES == NC_HQC_CHK(NC_HQC_LEVEL, PUBLICKEYBYTES), "pk size");
_Static_assert(CRYPTO_SECRETKEYBYTES == NC_HQC_CHK(NC_HQC_LEVEL, SECRETKEYBYTES), "sk size");
_Static_assert(CRYPTO_CIPHERTEXTBYTES == NC_HQC_CHK(NC_HQC_LEVEL, CIPHERTEXTBYTES), "ct size");
_Static_assert(CRYPTO_BYTES == NC_HQC_CHK(NC_HQC_LEVEL, BYTES), "ss size");

int NC_HQC_NS(keypair)(uint8_t *pk, uint8_t *sk) {
    return hqc_kem_keygen(pk, sk) == 0 ? NC_OK : NC_ERR;
}

int NC_HQC_NS(encaps)(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    /* upstream argument order: (K, c_kem, ek_kem) */
    return hqc_kem_encaps(ss, ct, pk) == 0 ? NC_OK : NC_ERR;
}

int NC_HQC_NS(decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    /* upstream argument order: (K', dk_kem, c_kem) */
    return hqc_kem_decaps(ss, sk, ct) == 0 ? NC_OK : NC_ERR;
}
