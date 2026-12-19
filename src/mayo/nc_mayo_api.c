/* libnewciphers wrapper: compiled once per parameter set with
 * -DMAYO_VARIANT=MAYO_x -DNC_MAYO_PS=mayo_x -DNC_MAYO_PSU=MAYO_x */
#include "nc_mayo.h"
#include <mayo.h>

#define NC_J3_(a, b, c) a##b##c
#define NC_J3(a, b, c) NC_J3_(a, b, c)
#define NC_FN(s) NC_J3(nc_mayo_, NC_MAYO_PS, _##s)
#define NC_CONST(s) NC_J3(NC_MAYO_, NC_MAYO_PSU, _##s)

/* compile-time check that the public header matches upstream's constants */
typedef char nc_mayo_chk_pk[(NC_CONST(PUBLICKEYBYTES) == PARAM_NAME(cpk_bytes)) ? 1 : -1];
typedef char nc_mayo_chk_sk[(NC_CONST(SECRETKEYBYTES) == PARAM_NAME(csk_bytes)) ? 1 : -1];
typedef char nc_mayo_chk_sig[(NC_CONST(BYTES) == PARAM_NAME(sig_bytes)) ? 1 : -1];

int NC_FN(keypair)(uint8_t *pk, uint8_t *sk) {
    if (pk == NULL || sk == NULL) {
        return NC_ERR;
    }
    return mayo_keypair(0, pk, sk) == MAYO_OK ? NC_OK : NC_ERR;
}

int NC_FN(sign)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk) {
    size_t sl = 0;
    int r;
    if (siglen != NULL) {
        *siglen = 0;
    }
    if (sig == NULL || sk == NULL || (m == NULL && mlen != 0)) {
        return NC_ERR;
    }
    r = mayo_sign_signature(0, sig, &sl, m, mlen, sk);
    if (r != MAYO_OK) {
        return NC_ERR;
    }
    if (siglen != NULL) {
        *siglen = sl;
    }
    return NC_OK;
}

int NC_FN(verify)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk) {
    if (sig == NULL || pk == NULL || (m == NULL && mlen != 0)) {
        return NC_ERR;
    }
    if (siglen != (size_t)NC_CONST(BYTES)) {
        return NC_ERR;
    }
    return mayo_verify(0, m, mlen, sig, pk) == MAYO_OK ? NC_OK : NC_ERR;
}
