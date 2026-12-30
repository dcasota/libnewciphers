/* libnewciphers - FrodoKEM public API wrapper. Compiled once per parameter set with
 * -DNC_FRODOKEM_SET=<n>_<aes|shake> and -DNC_FRODOKEM_N=<640|976|1344>; the upstream API header
 * of that size declares the (namespaced) crypto_kem_* functions of the set. */
#include "nc_frodokem.h"

#if NC_FRODOKEM_N == 640
#include "api_frodo640.h"
#define NC_FRODOKEM_UP(x) x##_Frodo640
#elif NC_FRODOKEM_N == 976
#include "api_frodo976.h"
#define NC_FRODOKEM_UP(x) x##_Frodo976
#elif NC_FRODOKEM_N == 1344
#include "api_frodo1344.h"
#define NC_FRODOKEM_UP(x) x##_Frodo1344
#else
#error "NC_FRODOKEM_N must be 640, 976 or 1344"
#endif

/* NC_FRODOKEM_<N>_<GEN>_<X>: the public sizes of this set */
#define NC_FRODOKEM_PUB(x) NC_FRODOKEM_CAT(NC_FRODOKEM_, NC_FRODOKEM_SETU, x)
_Static_assert(CRYPTO_PUBLICKEYBYTES == NC_FRODOKEM_PUB(PUBLICKEYBYTES), "pk size");
_Static_assert(CRYPTO_SECRETKEYBYTES == NC_FRODOKEM_PUB(SECRETKEYBYTES), "sk size");
_Static_assert(CRYPTO_CIPHERTEXTBYTES == NC_FRODOKEM_PUB(CIPHERTEXTBYTES), "ct size");
_Static_assert(CRYPTO_BYTES == NC_FRODOKEM_PUB(BYTES), "ss size");

/* On failure nothing usable is returned: the outputs are wiped. */
int NC_FRODOKEM_NS(keypair)(uint8_t *pk, uint8_t *sk) {
    if (NC_FRODOKEM_UP(crypto_kem_keypair)(pk, sk) == 0) return NC_OK;
    nc_memzero(pk, CRYPTO_PUBLICKEYBYTES);
    nc_memzero(sk, CRYPTO_SECRETKEYBYTES);
    return NC_ERR;
}

int NC_FRODOKEM_NS(encaps)(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    if (NC_FRODOKEM_UP(crypto_kem_enc)(ct, ss, pk) == 0) return NC_OK;
    nc_memzero(ct, CRYPTO_CIPHERTEXTBYTES);
    nc_memzero(ss, CRYPTO_BYTES);
    return NC_ERR;
}

int NC_FRODOKEM_NS(decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    if (NC_FRODOKEM_UP(crypto_kem_dec)(ss, ct, sk) == 0) return NC_OK;
    nc_memzero(ss, CRYPTO_BYTES);
    return NC_ERR;
}
