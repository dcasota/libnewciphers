/* libnewciphers - LMS / HSS signature verification (RFC 8554, NIST SP 800-208).
 * Verification only; see include/nc_lms.h for why there is no signing.
 *
 * Written for libnewciphers from RFC 8554 (Algorithms 2, 4b, 6, 6a; Section 6.3) and
 * SP 800-208 Section 4. The hash functions are those of nc_hash (SHA-256, SHAKE256).
 * Every input is public: no constant-time measures. Every read of an input buffer is preceded
 * by a check, in terms of the remaining length, that the bytes are there. */
#include "nc_lms.h"
#include "nc_hash.h"

#include <string.h>

/* hash function families of SP 800-208 Section 2.3 */
enum { FAM_SHA256 = 0, FAM_SHA256_192 = 1, FAM_SHAKE_256 = 2, FAM_SHAKE_192 = 3 };

typedef struct {
    uint8_t fam, n, w, ls;
    uint16_t p;
} ots_param;

typedef struct {
    uint8_t fam, m, h;
} lms_param;

/* LM-OTS typecodes 1..16: RFC 8554 Table 1, SP 800-208 Sections 4.2 to 4.4 */
static const ots_param OTS[16] = {
    {FAM_SHA256, 32, 1, 7, 265},     {FAM_SHA256, 32, 2, 6, 133},
    {FAM_SHA256, 32, 4, 4, 67},      {FAM_SHA256, 32, 8, 0, 34},
    {FAM_SHA256_192, 24, 1, 8, 200}, {FAM_SHA256_192, 24, 2, 6, 101},
    {FAM_SHA256_192, 24, 4, 4, 51},  {FAM_SHA256_192, 24, 8, 0, 26},
    {FAM_SHAKE_256, 32, 1, 7, 265},  {FAM_SHAKE_256, 32, 2, 6, 133},
    {FAM_SHAKE_256, 32, 4, 4, 67},   {FAM_SHAKE_256, 32, 8, 0, 34},
    {FAM_SHAKE_192, 24, 1, 8, 200},  {FAM_SHAKE_192, 24, 2, 6, 101},
    {FAM_SHAKE_192, 24, 4, 4, 51},   {FAM_SHAKE_192, 24, 8, 0, 26},
};

/* LMS typecodes 5..24: RFC 8554 Table 2, SP 800-208 Sections 4.2 to 4.4 */
static const lms_param LMS[20] = {
    {FAM_SHA256, 32, 5},      {FAM_SHA256, 32, 10},     {FAM_SHA256, 32, 15},
    {FAM_SHA256, 32, 20},     {FAM_SHA256, 32, 25},     {FAM_SHA256_192, 24, 5},
    {FAM_SHA256_192, 24, 10}, {FAM_SHA256_192, 24, 15}, {FAM_SHA256_192, 24, 20},
    {FAM_SHA256_192, 24, 25}, {FAM_SHAKE_256, 32, 5},   {FAM_SHAKE_256, 32, 10},
    {FAM_SHAKE_256, 32, 15},  {FAM_SHAKE_256, 32, 20},  {FAM_SHAKE_256, 32, 25},
    {FAM_SHAKE_192, 24, 5},   {FAM_SHAKE_192, 24, 10},  {FAM_SHAKE_192, 24, 15},
    {FAM_SHAKE_192, 24, 20},  {FAM_SHAKE_192, 24, 25},
};

#define LMS_ID_LEN 16
#define LMS_MAX_N  32

static const uint8_t D_PBLC[2] = {0x80, 0x80};
static const uint8_t D_MESG[2] = {0x81, 0x81};
static const uint8_t D_LEAF[2] = {0x82, 0x82};
static const uint8_t D_INTR[2] = {0x83, 0x83};

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | (uint32_t)p[3];
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static const ots_param *ots_get(uint32_t t)
{
    return (t >= 1 && t <= 16) ? &OTS[t - 1] : NULL;
}

static const lms_param *lms_get(uint32_t t)
{
    return (t >= 5 && t <= 24) ? &LMS[t - 5] : NULL;
}

/* ---- the hash function H of a family: SHA-256 truncated to n bytes, or SHAKE256 with n
 * bytes of output (SP 800-208 Section 2.3) */
typedef struct {
    nc_hash_ctx c;
    uint8_t fam;
} hctx;

static int h_init(hctx *h, uint8_t fam)
{
    h->fam = fam;
    return nc_hash_init(&h->c, (fam == FAM_SHA256 || fam == FAM_SHA256_192) ? NC_HASH_SHA256 : NC_HASH_SHAKE256);
}

static int h_update(hctx *h, const uint8_t *in, size_t len)
{
    return len ? nc_hash_update(&h->c, in, len) : NC_OK;
}

/* writes n bytes (24 or 32) */
static int h_final(hctx *h, uint8_t *out, size_t n)
{
    int r;
    if (h->fam == FAM_SHA256 || h->fam == FAM_SHA256_192) {
        uint8_t d[NC_HASH_SHA256_BYTES] = {0};
        r = nc_hash_final(&h->c, d);
        memcpy(out, d, n);
        return r;
    }
    r = nc_hash_squeeze(&h->c, out, n);
    nc_hash_clear(&h->c);
    return r;
}

/* coef(S, i, w) of RFC 8554 Section 3.1.3 */
static unsigned coef(const uint8_t *s, unsigned i, unsigned w)
{
    return ((1u << w) - 1u) & ((unsigned)s[(i * w) / 8] >> (8 - (w * (i % (8 / w)) + w)));
}

/* ---- lengths of the structures at the start of a buffer; 0 if the bytes cannot be one */

/* An LMS public key: known LMS and LM-OTS typecodes of the same hash function, 24 + m bytes. */
static size_t lms_pub_len(const uint8_t *p, size_t len)
{
    const lms_param *lp;
    const ots_param *op;
    if (len < 8) return 0;
    lp = lms_get(get_u32(p));
    op = ots_get(get_u32(p + 4));
    if (!lp || !op || lp->fam != op->fam) return 0;
    if (len - 8 < (size_t)LMS_ID_LEN + lp->m) return 0;
    return 8 + LMS_ID_LEN + (size_t)lp->m;
}

/* An LMS signature: u32 q || u32 otstype || C || y[p] || u32 lmstype || path[h], with known
 * typecodes. Whether they match a public key is checked by lms_verify_one. */
static size_t lms_sig_len(const uint8_t *p, size_t len)
{
    const ots_param *op;
    const lms_param *lp;
    size_t ots, path;
    if (len < 8) return 0;
    op = ots_get(get_u32(p + 4));
    if (!op) return 0;
    ots = (size_t)op->n * ((size_t)op->p + 1);      /* C and y[0..p-1] */
    if (len - 8 < ots + 4) return 0;
    lp = lms_get(get_u32(p + 8 + ots));
    if (!lp) return 0;
    path = (size_t)lp->h * lp->m;
    if (len - 8 - ots - 4 < path) return 0;
    return 8 + ots + 4 + path;
}

/* ---- Algorithm 4b: candidate LM-OTS public key Kc (n bytes) from the LM-OTS signature at
 * ots (u32 type || C || y[p]; its length was checked), the identifier I and the index q. */
static int ots_candidate(uint8_t *kc, const ots_param *op, const uint8_t *ots, const uint8_t *ident,
                         uint32_t q, const uint8_t *m, size_t mlen)
{
    const size_t n = op->n;
    const unsigned w = op->w, top = (1u << w) - 1u;
    uint8_t pre[LMS_ID_LEN + 4], qc[LMS_MAX_N + 2], tmp[LMS_MAX_N], ij[3];
    unsigned i, j, sum = 0;
    hctx h, k;
    int r = 0;

    memcpy(pre, ident, LMS_ID_LEN);
    put_u32(pre + LMS_ID_LEN, q);
    /* Q = H(I || u32str(q) || u16str(D_MESG) || C || message) */
    r |= h_init(&h, op->fam);
    r |= h_update(&h, pre, sizeof pre);
    r |= h_update(&h, D_MESG, 2);
    r |= h_update(&h, ots + 4, n);
    r |= h_update(&h, m, mlen);
    r |= h_final(&h, qc, n);
    /* Q || Cksm(Q) (Algorithm 2) */
    for (i = 0; i < (unsigned)(n * 8 / w); i++) sum += top - coef(qc, i, w);
    sum <<= op->ls;
    qc[n] = (uint8_t)(sum >> 8);
    qc[n + 1] = (uint8_t)sum;

    /* Kc = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1]) */
    r |= h_init(&k, op->fam);
    r |= h_update(&k, pre, sizeof pre);
    r |= h_update(&k, D_PBLC, 2);
    for (i = 0; i < op->p; i++) {
        unsigned a = coef(qc, i, w);
        memcpy(tmp, ots + 4 + n * (i + 1), n);
        ij[0] = (uint8_t)(i >> 8);
        ij[1] = (uint8_t)i;
        for (j = a; j < top; j++) {
            /* tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp) */
            ij[2] = (uint8_t)j;
            r |= h_init(&h, op->fam);
            r |= h_update(&h, pre, sizeof pre);
            r |= h_update(&h, ij, 3);
            r |= h_update(&h, tmp, n);
            r |= h_final(&h, tmp, n);
        }
        r |= h_update(&k, tmp, n);
    }
    r |= h_final(&k, kc, n);
    return r ? NC_ERR : NC_OK;
}

/* ---- Algorithms 6 and 6a: one LMS signature of exactly siglen bytes (lms_sig_len) under
 * one LMS public key of exactly lms_pub_len bytes. */
static int lms_verify_one(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk)
{
    const uint32_t pubtype = get_u32(pk), otstype = get_u32(pk + 4);
    const lms_param *lp = lms_get(pubtype);
    const ots_param *op = ots_get(otstype);
    const uint8_t *ident = pk + 8, *path;
    uint8_t kc[LMS_MAX_N], tmp[LMS_MAX_N], node[LMS_ID_LEN + 4];
    size_t ots;
    uint32_t q, num;
    unsigned i;
    hctx h;
    int r = 0;

    if (!lp || !op) return NC_ERR;
    /* the LM-OTS type of the signature is the one of the public key */
    if (get_u32(sig + 4) != otstype) return NC_ERR;
    ots = (size_t)op->n * ((size_t)op->p + 1);
    /* and so is its LMS type; then the length is that of these types */
    if (get_u32(sig + 8 + ots) != pubtype) return NC_ERR;
    if (siglen != 8 + ots + 4 + (size_t)lp->h * lp->m) return NC_ERR;
    q = get_u32(sig);
    if (q >= ((uint32_t)1 << lp->h)) return NC_ERR;

    if (ots_candidate(kc, op, sig + 4, ident, q, m, mlen) != NC_OK) return NC_ERR;

    /* node_num = 2^h + q; tmp = H(I || u32str(node_num) || u16str(D_LEAF) || Kc) */
    num = ((uint32_t)1 << lp->h) + q;
    memcpy(node, ident, LMS_ID_LEN);
    put_u32(node + LMS_ID_LEN, num);
    r |= h_init(&h, lp->fam);
    r |= h_update(&h, node, sizeof node);
    r |= h_update(&h, D_LEAF, 2);
    r |= h_update(&h, kc, lp->m);
    r |= h_final(&h, tmp, lp->m);
    path = sig + 8 + ots + 4;
    for (i = 0; i < lp->h; i++) {
        const uint8_t *sib = path + (size_t)i * lp->m;
        put_u32(node + LMS_ID_LEN, num >> 1);
        r |= h_init(&h, lp->fam);
        r |= h_update(&h, node, sizeof node);
        r |= h_update(&h, D_INTR, 2);
        if (num & 1) {
            r |= h_update(&h, sib, lp->m);
            r |= h_update(&h, tmp, lp->m);
        } else {
            r |= h_update(&h, tmp, lp->m);
            r |= h_update(&h, sib, lp->m);
        }
        r |= h_final(&h, tmp, lp->m);
        num >>= 1;
    }
    if (r) return NC_ERR;
    return memcmp(tmp, pk + 8 + LMS_ID_LEN, lp->m) == 0 ? NC_OK : NC_ERR;
}

int nc_lms_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                  const uint8_t *pk, size_t pklen)
{
    size_t n;
    if (!sig || !pk || (!m && mlen)) return NC_ERR;
    n = lms_pub_len(pk, pklen);
    if (n == 0 || n != pklen) return NC_ERR;
    n = lms_sig_len(sig, siglen);
    if (n == 0 || n != siglen) return NC_ERR;
    return lms_verify_one(sig, siglen, m, mlen, pk);
}

int nc_lms_hss_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                      const uint8_t *pk, size_t pklen)
{
    /* offsets and lengths of the signatures and signed public keys of the levels */
    size_t soff[NC_LMS_HSS_MAX_LEVELS], slen[NC_LMS_HSS_MAX_LEVELS];
    size_t poff[NC_LMS_HSS_MAX_LEVELS], plen[NC_LMS_HSS_MAX_LEVELS];
    const uint8_t *key;
    uint32_t levels, i;
    uint8_t fam;
    size_t off, n;

    if (!sig || !pk || (!m && mlen)) return NC_ERR;
    if (pklen < 4) return NC_ERR;
    levels = get_u32(pk);
    if (levels < 1 || levels > NC_LMS_HSS_MAX_LEVELS) return NC_ERR;
    n = lms_pub_len(pk + 4, pklen - 4);
    if (n == 0 || n != pklen - 4) return NC_ERR;
    fam = lms_get(get_u32(pk + 4))->fam;
    /* Nspk = L - 1 (levels >= 1, so no overflow) */
    if (siglen < 4 || get_u32(sig) != levels - 1) return NC_ERR;

    /* The whole signature is parsed before any hash is computed: Nspk pairs of an LMS
     * signature and an LMS public key, then the last LMS signature, which must end exactly at
     * siglen. (RFC 8554 Section 6.3 parses and verifies level by level; the result is the same,
     * a malformed signature is just rejected sooner.) */
    off = 4;
    for (i = 0; i < levels; i++) {
        soff[i] = off;
        slen[i] = lms_sig_len(sig + off, siglen - off);
        if (slen[i] == 0) return NC_ERR;
        off += slen[i];
        if (i + 1 == levels) break;
        poff[i] = off;
        plen[i] = lms_pub_len(sig + off, siglen - off);
        if (plen[i] == 0) return NC_ERR;
        /* every level uses the hash function of the top level (SP 800-208 Section 4) */
        if (lms_get(get_u32(sig + off))->fam != fam) return NC_ERR;
        off += plen[i];
    }
    if (off != siglen) return NC_ERR;

    key = pk + 4;
    for (i = 0; i + 1 < levels; i++) {
        /* the signed public key of the next level is the message of this signature */
        if (lms_verify_one(sig + soff[i], slen[i], sig + poff[i], plen[i], key) != NC_OK) return NC_ERR;
        key = sig + poff[i];
    }
    return lms_verify_one(sig + soff[levels - 1], slen[levels - 1], m, mlen, key);
}
