/* libnewciphers - SQIsign public API wrapper, compiled once per parameter set
 * (NC_SQISIGN_PS = lvl1/lvl3/lvl5, SQISIGN_VARIANT = p324_3/p500_27/p664_17). */
#include <stdint.h>
#include <stddef.h>
#include <sig.h>
#include <encoded_sizes.h>
#include "nc_sqisign.h"

#define NC_SQ_API_(ps, s) nc_sqisign_##ps##_##s
#define NC_SQ_API(ps, s) NC_SQ_API_(ps, s)
#define NC_SQ_FN(s) NC_SQ_API(NC_SQISIGN_PS, s)
#define NC_SQ_C_(ps, s) NC_SQISIGN_##ps##_##s
#define NC_SQ_C(ps, s) NC_SQ_C_(ps, s)

#define NC_SQ_UP_lvl1 LVL1
#define NC_SQ_UP_lvl3 LVL3
#define NC_SQ_UP_lvl5 LVL5
#define NC_SQ_UP_(ps) NC_SQ_UP_##ps
#define NC_SQ_UP(ps) NC_SQ_UP_(ps)
#define NC_SQ_PS_UP NC_SQ_UP(NC_SQISIGN_PS)

_Static_assert(NC_SQ_C(NC_SQ_PS_UP, PUBLICKEYBYTES) == PUBLICKEY_BYTES, "nc_sqisign.h pk size mismatch");
_Static_assert(NC_SQ_C(NC_SQ_PS_UP, SECRETKEYBYTES) == SECRETKEY_BYTES, "nc_sqisign.h sk size mismatch");
_Static_assert(NC_SQ_C(NC_SQ_PS_UP, BYTES) == SIGNATURE_BYTES, "nc_sqisign.h signature size mismatch");

int NC_SQ_FN(keypair)(uint8_t *pk, uint8_t *sk)
{
    return sqisign_keypair(pk, sk) == 0 ? 0 : -1;
}

int NC_SQ_FN(sign)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk)
{
    unsigned long long sl = SIGNATURE_BYTES;
    int r = sqisign_sign_signature(sig, &sl, m, (unsigned long long)mlen, sk);
    if (siglen)
        *siglen = (size_t)sl;
    return r == 0 ? 0 : -1;
}

int NC_SQ_FN(verify)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk)
{
    if (siglen != SIGNATURE_BYTES)
        return -1;
    return sqisign_verify(sig, (unsigned long long)siglen, m, (unsigned long long)mlen, pk) == 0 ? 0 : -1;
}
