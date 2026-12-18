/* libnewciphers - Ascon public API (wraps the ascon-c ref implementations). */
#include <string.h>

#include "nc_ascon.h"
#include "nc_ct.h"

/* renamed upstream entry points (see nc_ascon_namespace.h) */
int nc_ascon_ref_aead128_encrypt(unsigned char *c, unsigned long long *clen,
                                 const unsigned char *m, unsigned long long mlen,
                                 const unsigned char *ad, unsigned long long adlen,
                                 const unsigned char *nsec, const unsigned char *npub,
                                 const unsigned char *k);
int nc_ascon_ref_aead128_decrypt(unsigned char *m, unsigned long long *mlen,
                                 unsigned char *nsec, const unsigned char *c,
                                 unsigned long long clen, const unsigned char *ad,
                                 unsigned long long adlen, const unsigned char *npub,
                                 const unsigned char *k);
int nc_ascon_ref_hash256(unsigned char *out, const unsigned char *in, unsigned long long inlen);
int nc_ascon_ref_xof128(unsigned char *out, unsigned long long outlen,
                        const unsigned char *in, unsigned long long inlen);
int nc_ascon_ref_cxof128(unsigned char *out, unsigned long long outlen,
                         const unsigned char *in, unsigned long long inlen,
                         const unsigned char *cs, unsigned long long cslen);

static const uint8_t nc_ascon_empty[1] = {0};
#define NONNULL(p) ((p) ? (p) : nc_ascon_empty)

int nc_ascon_aead128_encrypt(uint8_t *c, size_t *clen, const uint8_t *m, size_t mlen,
                             const uint8_t *ad, size_t adlen, const uint8_t *npub,
                             const uint8_t *k) {
    unsigned long long cl = 0;
    if (!c || !npub || !k || (mlen && !m) || (adlen && !ad)) return NC_ERR;
    if (mlen > SIZE_MAX - NC_ASCON_AEAD128_TAGBYTES) return NC_ERR;
    if (nc_ascon_ref_aead128_encrypt(c, &cl, NONNULL(m), mlen, NONNULL(ad), adlen, NULL, npub, k) != 0)
        return NC_ERR;
    if (clen) *clen = (size_t)cl;
    return NC_OK;
}

int nc_ascon_aead128_decrypt(uint8_t *m, size_t *mlen, const uint8_t *c, size_t clen,
                             const uint8_t *ad, size_t adlen, const uint8_t *npub,
                             const uint8_t *k) {
    unsigned long long ml = 0;
    uint8_t dummy[1];
    if (!c || !npub || !k || (adlen && !ad)) return NC_ERR;
    if (clen < NC_ASCON_AEAD128_TAGBYTES) return NC_ERR;
    if (clen > NC_ASCON_AEAD128_TAGBYTES && !m) return NC_ERR;
    int r = nc_ascon_ref_aead128_decrypt(m ? m : dummy, &ml, NULL, c, clen, NONNULL(ad), adlen, npub,
                                         k);
    /* The tag comparison inside upstream is constant time (OR-accumulated XOR, branch-free
     * mapping to 0/-1). Only its final verdict (accept/reject) is declassified: it is public by
     * design, since the caller learns it from the return value anyway. */
    NC_CT_DECLASSIFY(&r, sizeof r);
    if (r != 0) {
        if (m && clen > NC_ASCON_AEAD128_TAGBYTES) {
            volatile uint8_t *vm = m;
            size_t i;
            for (i = 0; i < clen - NC_ASCON_AEAD128_TAGBYTES; i++) vm[i] = 0;
        }
        if (mlen) *mlen = 0;
        return NC_ERR;
    }
    if (mlen) *mlen = (size_t)ml;
    return NC_OK;
}

int nc_ascon_hash256(uint8_t out[NC_ASCON_HASH256_BYTES], const uint8_t *in, size_t inlen) {
    if (!out || (inlen && !in)) return NC_ERR;
    return nc_ascon_ref_hash256(out, NONNULL(in), inlen) == 0 ? NC_OK : NC_ERR;
}

int nc_ascon_xof128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    if ((outlen && !out) || (inlen && !in)) return NC_ERR;
    if (outlen == 0) return NC_OK;
    return nc_ascon_ref_xof128(out, outlen, NONNULL(in), inlen) == 0 ? NC_OK : NC_ERR;
}

int nc_ascon_cxof128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen,
                     const uint8_t *cs, size_t cslen) {
    if ((outlen && !out) || (inlen && !in) || (cslen && !cs)) return NC_ERR;
    if (cslen > NC_ASCON_CXOF128_MAX_CUSTOMBYTES) return NC_ERR;
    if (outlen == 0) return NC_OK;
    return nc_ascon_ref_cxof128(out, outlen, NONNULL(in), inlen, NONNULL(cs), cslen) == 0 ? NC_OK
                                                                                        : NC_ERR;
}
