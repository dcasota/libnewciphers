/* libnewciphers - UOV public API wrapper.
 * Compiled once per parameter set with NC_UOV_PS (lower-case suffix, e.g. ip_pkc) and
 * NC_UOV_PSU (upper-case suffix, e.g. IP_PKC) plus the upstream param/variant macros. */
#include <stddef.h>
#include <stdint.h>
#include "nc_uov.h"
#include "api.h"

#define NC_UOV_CAT3_(a, b, c) a##b##c
#define NC_UOV_CAT3(a, b, c) NC_UOV_CAT3_(a, b, c)
#define NC_UOV_FN(name) NC_UOV_CAT3(nc_uov_, NC_UOV_PS, name)
#define NC_UOV_MACRO(name) NC_UOV_CAT3(NC_UOV_, NC_UOV_PSU, name)

_Static_assert(NC_UOV_MACRO(_PUBLICKEYBYTES) == CRYPTO_PUBLICKEYBYTES, "pk size mismatch");
_Static_assert(NC_UOV_MACRO(_SECRETKEYBYTES) == CRYPTO_SECRETKEYBYTES, "sk size mismatch");
_Static_assert(NC_UOV_MACRO(_BYTES) == CRYPTO_BYTES, "sig size mismatch");

int NC_UOV_FN(_keypair)(uint8_t *pk, uint8_t *sk) {
    if (pk == NULL || sk == NULL) {
        return NC_ERR;
    }
    return crypto_sign_keypair(pk, sk) == 0 ? NC_OK : NC_ERR;
}

int NC_UOV_FN(_sign)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk) {
    unsigned long long sl = 0;
    int r;
    if (siglen) {
        *siglen = 0;
    }
    if (sig == NULL || sk == NULL || (m == NULL && mlen != 0)) {
        return NC_ERR;
    }
    r = crypto_sign_signature(sig, &sl, m, (unsigned long long)mlen, sk);
    if (siglen) {
        *siglen = (r == 0) ? (size_t)sl : 0;
    }
    return r == 0 ? NC_OK : NC_ERR;
}

int NC_UOV_FN(_verify)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk) {
    if (sig == NULL || pk == NULL || (m == NULL && mlen != 0)) {
        return NC_ERR;
    }
    return crypto_sign_verify(sig, (unsigned long long)siglen, m, (unsigned long long)mlen, pk) == 0 ? NC_OK : NC_ERR;
}
