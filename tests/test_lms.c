/* libnewciphers - tests of nc_lms (LMS / HSS signature verification, RFC 8554, SP 800-208).
 *
 * Vector files (tests/kat/lms, README.md there; converted by tools/convert_lms.py):
 *   rfc8554_testcases.txt                  RFC 8554 Appendix F: 2 HSS signatures (L = 2)
 *   draft_fluhrer_lms_more_parm_sets_19.txt  draft-fluhrer-lms-more-parm-sets-19 Appendix A:
 *                                          4 HSS signatures (L = 1): SHA-256/192, SHAKE256/192,
 *                                          SHAKE256/256, SHA-256/192 with h = 20
 *   acvp_lms_sigver.txt, acvp_lms_sigver_sp800208.txt   NIST ACVP LMS sigVer: 16 tests,
 *                                          valid ones and three kinds of modification
 *   acvp_lms_siggen.txt, acvp_lms_siggen_sp800208.txt   NIST ACVP LMS sigGen: 62 signatures,
 *                                          each verified under the public key of its group
 * Every vector runs through both functions: an LMS signature also as an HSS signature with
 * L = 1, an HSS signature with L = 1 also as the LMS signature inside it, and the signed
 * public keys of the RFC's two-level signatures as LMS signatures of their own.
 *
 * Further tests, all by construction from these vectors: every truncation and extension of
 * the signatures and public keys; every typecode field set to every other value; LMS and
 * LM-OTS types that do not match the public key or each other; q = 2^h; HSS levels 0, 9 and
 * levels that do not match Nspk; flipped bits; NULL arguments; and a deterministic mutation
 * fuzzer whose inputs are copied into buffers of exactly their length (so that a sanitizer
 * build sees any read beyond them).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_lms.h"
#include "nc_test_records.h"

static int failures = 0;
static long checks = 0;

#define CHECK(cond, ...)                                              \
    do {                                                              \
        checks++;                                                     \
        if (!(cond)) {                                                \
            failures++;                                               \
            if (failures <= 20) {                                     \
                printf("FAIL %s:%d: ", __FILE__, __LINE__);           \
                printf(__VA_ARGS__);                                  \
                printf("\n");                                         \
            }                                                         \
        }                                                             \
    } while (0)

/* ---- an independent table of the parameter sets (RFC 8554 Tables 1 and 2, SP 800-208
 * Sections 4.1 to 4.4), only to find the parts of a signature */
static int ots_n(uint32_t t) { return t >= 1 && t <= 16 ? ((t - 1) / 4 % 2 ? 24 : 32) : 0; }
static int ots_w(uint32_t t) { return t >= 1 && t <= 16 ? 1 << ((t - 1) % 4) : 0; }
static int lms_m(uint32_t t) { return t >= 5 && t <= 24 ? ((t - 5) / 5 % 2 ? 24 : 32) : 0; }
static int lms_h(uint32_t t) { return t >= 5 && t <= 24 ? 5 * (int)((t - 5) % 5 + 1) : 0; }
static int fam_ots(uint32_t t) { return (int)(t - 1) / 4; }
static int fam_lms(uint32_t t) { return (int)(t - 5) / 5; }

/* p and ls from n and w by the formulas of RFC 8554 Appendix B */
static void ots_p_ls(int n, int w, int *p, int *ls)
{
    int u = (8 * n + w - 1) / w, bits = 0, v, x = ((1 << w) - 1) * u;
    while (x >> bits) bits++;             /* floor(lg(x)) + 1 */
    v = (bits + w - 1) / w;
    *ls = 16 - v * w;
    *p = u + v;
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* length of an LMS signature of the given types */
static size_t sig_len_of(uint32_t lmstype, uint32_t otstype)
{
    int p, ls;
    ots_p_ls(ots_n(otstype), ots_w(otstype), &p, &ls);
    return 4 + 4 + (size_t)ots_n(otstype) * (size_t)(p + 1) + 4 + (size_t)lms_h(lmstype) * (size_t)lms_m(lmstype);
}

/* offsets of the typecode fields of an LMS signature at s (its own length is known) */
static size_t sig_lmstype_off(const uint8_t *s)
{
    int p, ls;
    uint32_t t = rd32(s + 4);
    ots_p_ls(ots_n(t), ots_w(t), &p, &ls);
    return 8 + (size_t)ots_n(t) * (size_t)(p + 1);
}

/* the two functions on exact-length heap copies */
static int v_lms(const uint8_t *s, size_t sn, const uint8_t *m, size_t mn, const uint8_t *k, size_t kn)
{
    uint8_t *a = malloc(sn ? sn : 1), *b = malloc(mn ? mn : 1), *c = malloc(kn ? kn : 1);
    int r;
    if (!a || !b || !c) {
        free(a); free(b); free(c);
        return -2;
    }
    if (sn) memcpy(a, s, sn);
    if (mn) memcpy(b, m, mn);
    if (kn) memcpy(c, k, kn);
    r = nc_lms_verify(a, sn, b, mn, c, kn);
    free(a); free(b); free(c);
    return r;
}

static int v_hss(const uint8_t *s, size_t sn, const uint8_t *m, size_t mn, const uint8_t *k, size_t kn)
{
    uint8_t *a = malloc(sn ? sn : 1), *b = malloc(mn ? mn : 1), *c = malloc(kn ? kn : 1);
    int r;
    if (!a || !b || !c) {
        free(a); free(b); free(c);
        return -2;
    }
    if (sn) memcpy(a, s, sn);
    if (mn) memcpy(b, m, mn);
    if (kn) memcpy(c, k, kn);
    r = nc_lms_hss_verify(a, sn, b, mn, c, kn);
    free(a); free(b); free(c);
    return r;
}

/* HSS form of an LMS signature / key: 4 bytes in front */
static uint8_t *prefixed(uint32_t v, const uint8_t *x, size_t n)
{
    uint8_t *o = malloc(n + 4);
    if (!o) return NULL;
    wr32(o, v);
    memcpy(o + 4, x, n);
    return o;
}

/* ---- negative tests derived from one valid LMS signature (sig, pk exact) ---- */
static long n_neg = 0;
static void lms_negatives(const char *what, const uint8_t *sig, size_t sn, const uint8_t *msg, size_t mn,
                          const uint8_t *pk, size_t pn)
{
    uint8_t *s = malloc(sn + 64), *k = malloc(pn + 64);
    size_t i, at = sig_lmstype_off(sig);
    uint32_t t, lt = rd32(pk), ot = rd32(pk + 4), q = rd32(sig);
    if (!s || !k) {
        CHECK(0, "out of memory");
        free(s); free(k);
        return;
    }
    memcpy(s, sig, sn);
    memcpy(k, pk, pn);
    /* every truncation and some extensions */
    for (i = 0; i < sn; i++) CHECK(v_lms(sig, i, msg, mn, pk, pn) != 0, "%s: signature cut to %zu bytes", what, i);
    for (i = 0; i < pn; i++) CHECK(v_lms(sig, sn, msg, mn, pk, i) != 0, "%s: key cut to %zu bytes", what, i);
    memset(s + sn, 0, 64);
    memset(k + pn, 0, 64);
    for (i = 1; i <= 64; i *= 2) {
        CHECK(v_lms(s, sn + i, msg, mn, pk, pn) != 0, "%s: %zu bytes after the signature", what, i);
        CHECK(v_lms(sig, sn, msg, mn, k, pn + i) != 0, "%s: %zu bytes after the key", what, i);
    }
    /* every other value of each typecode field: 0..30 and a few large ones */
    for (t = 0; t < 36; t++) {
        uint32_t v = t <= 30 ? t : (t == 31 ? 0x100u : t == 32 ? 0x10000u : t == 33 ? 0x7fffffffu : t == 34 ? 0x80000005u : 0xffffffffu);
        if (v != ot) {
            wr32(s + 4, v);
            CHECK(v_lms(s, sn, msg, mn, pk, pn) != 0, "%s: signature LM-OTS type %u", what, (unsigned)v);
            wr32(s + 4, ot);
            wr32(k + 4, v);
            CHECK(v_lms(sig, sn, msg, mn, k, pn) != 0, "%s: key LM-OTS type %u", what, (unsigned)v);
            wr32(k + 4, ot);
        }
        if (v != lt) {
            wr32(s + at, v);
            CHECK(v_lms(s, sn, msg, mn, pk, pn) != 0, "%s: signature LMS type %u", what, (unsigned)v);
            wr32(s + at, lt);
            wr32(k, v);
            CHECK(v_lms(sig, sn, msg, mn, k, pn) != 0, "%s: key LMS type %u", what, (unsigned)v);
            wr32(k, lt);
        }
    }
    /* the same types in signature and key, but another hash function of the same length:
     * the key has an LM-OTS type of another family than its LMS type (SP 800-208 Section 4) */
    for (t = 1; t <= 16; t++) {
        if (t == ot || ots_n(t) != ots_n(ot) || ots_w(t) != ots_w(ot)) continue;
        wr32(s + 4, t);
        wr32(k + 4, t);
        CHECK(fam_ots(t) != fam_lms(lt), "table");
        CHECK(v_lms(s, sn, msg, mn, k, pn) != 0, "%s: LM-OTS type %u with LMS type %u", what, (unsigned)t, (unsigned)lt);
        wr32(s + 4, ot);
        wr32(k + 4, ot);
    }
    /* q: 2^h, 2^h + q, and another leaf */
    wr32(s, (uint32_t)1 << lms_h(lt));
    CHECK(v_lms(s, sn, msg, mn, pk, pn) != 0, "%s: q = 2^h", what);
    wr32(s, ((uint32_t)1 << lms_h(lt)) + q);
    CHECK(v_lms(s, sn, msg, mn, pk, pn) != 0, "%s: q + 2^h", what);
    wr32(s, q ^ 1);
    CHECK(v_lms(s, sn, msg, mn, pk, pn) != 0, "%s: q ^ 1", what);
    wr32(s, q);
    /* flipped bits: 40 positions spread over the signature, the typecodes and a spread of the key */
    for (i = 0; i < sn; i += sn / 40 + 1) {
        s[i] ^= (uint8_t)(1u << (i % 8));
        CHECK(v_lms(s, sn, msg, mn, pk, pn) != 0, "%s: bit flipped in signature byte %zu", what, i);
        s[i] = sig[i];
    }
    for (i = 0; i < pn; i += (i < 8 ? 1 : 5)) {
        k[i] ^= 0x80;
        CHECK(v_lms(sig, sn, msg, mn, k, pn) != 0, "%s: bit flipped in key byte %zu", what, i);
        k[i] = pk[i];
    }
    if (mn) {
        uint8_t *m2 = malloc(mn);
        if (m2) {
            memcpy(m2, msg, mn);
            m2[mn - 1] ^= 1;
            CHECK(v_lms(sig, sn, m2, mn, pk, pn) != 0, "%s: message changed", what);
            free(m2);
        }
        CHECK(v_lms(sig, sn, msg, mn - 1, pk, pn) != 0, "%s: message shortened", what);
    }
    CHECK(v_lms(sig, sn, msg, mn, pk, pn) == 0, "%s: still valid", what);
    n_neg++;
    free(s);
    free(k);
}

/* ---- the HSS checks of one valid HSS signature ---- */
static void hss_negatives(const char *what, const uint8_t *sig, size_t sn, const uint8_t *msg, size_t mn,
                          const uint8_t *pk, size_t pn)
{
    uint8_t *s = malloc(sn + 8), *k = malloc(pn + 8);
    size_t i;
    uint32_t L = rd32(pk), v;
    if (!s || !k) {
        CHECK(0, "out of memory");
        free(s); free(k);
        return;
    }
    memcpy(s, sig, sn);
    memcpy(k, pk, pn);
    for (i = 0; i < sn; i += (sn < 1000 ? 1 : 3)) CHECK(v_hss(sig, i, msg, mn, pk, pn) != 0, "%s: cut to %zu", what, i);
    for (i = 0; i < pn; i++) CHECK(v_hss(sig, sn, msg, mn, pk, i) != 0, "%s: key cut to %zu", what, i);
    memset(s + sn, 0, 8);
    memset(k + pn, 0, 8);
    CHECK(v_hss(s, sn + 1, msg, mn, pk, pn) != 0, "%s: a byte after the signature", what);
    CHECK(v_hss(s, sn + 4, msg, mn, pk, pn) != 0, "%s: 4 bytes after the signature", what);
    CHECK(v_hss(sig, sn, msg, mn, k, pn + 1) != 0, "%s: a byte after the key", what);
    /* levels: 0, 9, 2^32-1, L +- 1; Nspk: every value but L - 1 up to 9 */
    for (v = 0; v <= 10; v++) {
        if (v == L) continue;
        wr32(k, v);
        CHECK(v_hss(sig, sn, msg, mn, k, pn) != 0, "%s: levels %u", what, (unsigned)v);
        wr32(k, L);
        wr32(s, v - 1);
        CHECK(v_hss(s, sn, msg, mn, pk, pn) != 0, "%s: Nspk %u", what, (unsigned)(v - 1));
        wr32(s, L - 1);
    }
    wr32(k, 0xffffffffu);
    CHECK(v_hss(sig, sn, msg, mn, k, pn) != 0, "%s: levels 2^32-1", what);
    wr32(k, L);
    /* the levels and Nspk both raised by one: the last signature is then read as a signed
     * key pair and the signature is too short */
    if (L < 8) {
        wr32(k, L + 1);
        wr32(s, L);
        CHECK(v_hss(s, sn, msg, mn, k, pn) != 0, "%s: levels and Nspk + 1", what);
        wr32(k, L);
        wr32(s, L - 1);
    }
    for (i = 3; i < sn; i += sn / 48 + 1) {
        s[i] ^= (uint8_t)(0x80u >> (i % 8));
        CHECK(v_hss(s, sn, msg, mn, pk, pn) != 0, "%s: bit flipped in byte %zu", what, i);
        s[i] = sig[i];
    }
    CHECK(v_hss(sig, sn, msg, mn, pk, pn) == 0, "%s: still valid", what);
    free(s);
    free(k);
}

/* ---- IETF vectors (HSS) ---- */
static long ietf_run = 0, inner_run = 0;
static void test_ietf(const char *file, long expected)
{
    nc_rec r;
    long run = 0;
    if (nc_rec_open(&r, file) != 0) {
        CHECK(0, "cannot open %s", file);
        return;
    }
    while (nc_rec_next(&r) == 1) {
        long tc = nc_rec_num(&r.test, "tcId");
        size_t pn = 0, mn = 0, sn = 0;
        uint8_t *pk = nc_rec_hex(nc_rec_get(&r.test, "pk"), &pn), *msg = nc_rec_hex(nc_rec_get(&r.test, "msg"), &mn),
                *sig = nc_rec_hex(nc_rec_get(&r.test, "sig"), &sn);
        char what[160];
        snprintf(what, sizeof what, "%s tcId %ld", file, tc);
        CHECK(pk && msg && sig && pn >= 8 && sn >= 12, "%s: fields", what);
        if (pk && msg && sig && pn >= 8 && sn >= 12) {
            uint32_t L = rd32(pk), i;
            size_t off = 4;
            const uint8_t *key = pk + 4;
            size_t keylen = pn - 4;
            CHECK(v_hss(sig, sn, msg, mn, pk, pn) == 0, "%s: valid HSS signature rejected", what);
            CHECK(nc_lms_hss_verify(sig, sn, msg, mn, pk, pn) == 0, "%s: valid (in place)", what);
            hss_negatives(what, sig, sn, msg, mn, pk, pn);
            /* the LMS signatures inside: level by level */
            CHECK(rd32(sig) == L - 1, "%s: Nspk", what);
            for (i = 0; i < L && off + 12 <= sn; i++) {
                uint32_t ot = rd32(sig + off + 4);
                size_t at = off + sig_lmstype_off(sig + off), ln;
                uint32_t lt = rd32(sig + at);
                ln = sig_len_of(lt, ot);
                CHECK(ln <= sn - off, "%s: level %u length", what, (unsigned)i);
                if (ln > sn - off) break;
                if (i + 1 < L) {
                    const uint8_t *pub = sig + off + ln;
                    size_t publen = 24 + (size_t)lms_m(rd32(pub));
                    CHECK(v_lms(sig + off, ln, pub, publen, key, keylen) == 0, "%s: level %u as LMS", what, (unsigned)i);
                    lms_negatives(what, sig + off, ln, pub, publen, key, keylen);
                    key = pub;
                    keylen = publen;
                    off += ln + publen;
                } else {
                    CHECK(off + ln == sn, "%s: last level ends the signature", what);
                    CHECK(v_lms(sig + off, ln, msg, mn, key, keylen) == 0, "%s: last level as LMS", what);
                    lms_negatives(what, sig + off, ln, msg, mn, key, keylen);
                }
                inner_run++;
            }
            run++;
        }
        free(pk); free(msg); free(sig);
    }
    CHECK(!r.error && run == expected && nc_rec_num(&r.file, "numberOfTests") == expected,
          "%s: %ld of %ld tests run", file, run, expected);
    nc_rec_close(&r);
    ietf_run += run;
    printf("%s: %ld HSS signatures verified\n", file, run);
}

/* ---- ACVP vectors (LMS) ---- */
static void test_acvp(const char *file, int sigver, long expected, long *valid, long *invalid)
{
    nc_rec r;
    long run = 0;
    if (nc_rec_open(&r, file) != 0) {
        CHECK(0, "cannot open %s", file);
        return;
    }
    while (nc_rec_next(&r) == 1) {
        long tc = nc_rec_num(&r.test, "tcId");
        size_t pn = 0, mn = 0, sn = 0;
        uint8_t *pk = nc_rec_hex(nc_rec_get(&r.group, "publicKey"), &pn),
                *msg = nc_rec_hex(nc_rec_get(&r.test, "message"), &mn),
                *sig = nc_rec_hex(nc_rec_get(&r.test, "signature"), &sn);
        const char *tp = nc_rec_get(&r.test, "testPassed");
        int want = sigver ? (tp && strcmp(tp, "true") == 0) : 1;
        char what[160];
        snprintf(what, sizeof what, "%s tcId %ld (%s)", file, tc, sigver && nc_rec_get(&r.test, "reason") ? nc_rec_get(&r.test, "reason") : "sigGen");
        CHECK(pk && msg && sig && (!sigver || (tp && (strcmp(tp, "true") == 0 || strcmp(tp, "false") == 0))),
              "%s: fields", what);
        if (pk && msg && sig) {
            uint8_t *hpk = prefixed(1, pk, pn), *hsig = prefixed(0, sig, sn);
            CHECK((v_lms(sig, sn, msg, mn, pk, pn) == 0) == want, "%s: LMS result", what);
            CHECK(hpk && hsig && (v_hss(hsig, sn + 4, msg, mn, hpk, pn + 4) == 0) == want, "%s: HSS (L = 1) result", what);
            if (want && run < 3) lms_negatives(what, sig, sn, msg, mn, pk, pn);
            if (want) (*valid)++;
            else (*invalid)++;
            free(hpk); free(hsig);
            run++;
        }
        free(pk); free(msg); free(sig);
    }
    CHECK(!r.error && run == expected && nc_rec_num(&r.file, "numberOfTests") == expected,
          "%s: %ld of %ld tests run", file, run, expected);
    nc_rec_close(&r);
    printf("ACVP %s: %ld tests run, 0 not applicable\n", file, run);
}

/* ---- argument checks ---- */
static void test_args(void)
{
    static const uint8_t z[64] = {0};
    CHECK(nc_lms_verify(NULL, 0, NULL, 0, NULL, 0) != 0, "all NULL");
    CHECK(nc_lms_hss_verify(NULL, 0, NULL, 0, NULL, 0) != 0, "all NULL (HSS)");
    CHECK(nc_lms_verify(z, sizeof z, NULL, 1, z, 56) != 0, "NULL message of length 1");
    CHECK(nc_lms_hss_verify(z, sizeof z, NULL, 1, z, 60) != 0, "NULL message of length 1 (HSS)");
    CHECK(nc_lms_verify(z, sizeof z, NULL, 0, NULL, 56) != 0, "NULL key");
    CHECK(nc_lms_hss_verify(NULL, 64, NULL, 0, z, 60) != 0, "NULL signature");
    CHECK(nc_lms_verify(z, 0, z, 0, z, 0) != 0, "empty");
    CHECK(nc_lms_hss_verify(z, 0, z, 0, z, 0) != 0, "empty (HSS)");
    CHECK(nc_lms_hss_verify(z, 4, z, 0, z, 4) != 0, "4 zero bytes (HSS)");
}

/* ---- sizes of the header against the formulas ---- */
static void test_sizes(void)
{
    static const int P[2][4] = {{265, 133, 67, 34}, {200, 101, 51, 26}}, LS[2][4] = {{7, 6, 4, 0}, {8, 6, 4, 0}};
    int a, b, p, ls;
    for (a = 0; a < 2; a++)
        for (b = 0; b < 4; b++) {
            ots_p_ls(a ? 24 : 32, 1 << b, &p, &ls);
            CHECK(p == P[a][b] && ls == LS[a][b], "p / ls of n = %d, w = %d (RFC 8554 Table 1, SP 800-208 Table 2)", a ? 24 : 32, 1 << b);
        }
    CHECK(sig_len_of(9, 1) == NC_LMS_BYTES, "NC_LMS_BYTES");
    CHECK(24 + 32 == NC_LMS_PUBKEY_MAXBYTES && NC_LMS_HSS_PUBKEY_MAXBYTES == 4 + NC_LMS_PUBKEY_MAXBYTES, "key sizes");
    CHECK(NC_LMS_HSS_BYTES == 4 + (NC_LMS_HSS_MAX_LEVELS - 1) * (NC_LMS_BYTES + NC_LMS_PUBKEY_MAXBYTES) + NC_LMS_BYTES,
          "NC_LMS_HSS_BYTES");
}

/* ---- deterministic mutation fuzzer over the draft's small vectors ---- */
static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 16);
}

static void test_fuzz(void)
{
    nc_rec r;
    long n = 0, accepted = 0;
    if (nc_rec_open(&r, "draft_fluhrer_lms_more_parm_sets_19.txt") != 0) {
        CHECK(0, "cannot open the draft vectors");
        return;
    }
    while (nc_rec_next(&r) == 1) {
        size_t pn = 0, mn = 0, sn = 0;
        uint8_t *pk = nc_rec_hex(nc_rec_get(&r.test, "pk"), &pn), *msg = nc_rec_hex(nc_rec_get(&r.test, "msg"), &mn),
                *sig = nc_rec_hex(nc_rec_get(&r.test, "sig"), &sn);
        int it;
        if (!pk || !msg || !sig || sn > 4096) {
            free(pk); free(msg); free(sig);
            continue;
        }
        for (it = 0; it < 120; it++) {
            uint8_t s[4096 + 64], k[64 + 8];
            size_t sl = sn, kl = pn;
            int kind = (int)(rnd() % 6), j, changed = 0;
            memcpy(s, sig, sn);
            memcpy(k, pk, pn);
            if (kind == 0) {                /* random bytes changed */
                for (j = 0; j < 1 + (int)(rnd() % 4); j++) {
                    size_t at = rnd() % sl;
                    uint8_t x = (uint8_t)(1 + rnd() % 255);
                    s[at] ^= x;
                    changed = 1;
                }
            } else if (kind == 1) {         /* a typecode field set to a random small value */
                size_t at = (rnd() % 2) ? 8 : 4 + sig_lmstype_off(sig + 4);
                uint32_t v = rnd() % 40;
                changed = rd32(s + at) != v;
                wr32(s + at, v);
            } else if (kind == 2) {         /* truncation */
                sl = rnd() % sn;
                changed = 1;
            } else if (kind == 3) {         /* extension */
                size_t add = 1 + rnd() % 64;
                for (j = 0; j < (int)add; j++) s[sn + (size_t)j] = (uint8_t)rnd();
                sl = sn + add;
                changed = 1;
            } else if (kind == 4) {         /* the key changed */
                size_t at = rnd() % kl;
                k[at] ^= (uint8_t)(1 + rnd() % 255);
                changed = 1;
            } else {                        /* key truncated or extended */
                kl = (rnd() % 2) ? rnd() % pn : pn + 1 + rnd() % 8;
                if (kl > pn) memset(k + pn, (int)(rnd() & 0xff), kl - pn);
                changed = 1;
            }
            if (!changed) continue;
            n++;
            if (v_hss(s, sl, msg, mn, k, kl) == 0) accepted++;
            /* the same bytes as LMS forms (without the 4-byte prefixes), unless the change was
             * in the prefixes only (Nspk, L): the LMS signature is then still the valid one */
            if (sl >= 4 && kl >= 4 &&
                !(sl == sn && kl == pn && memcmp(s + 4, sig + 4, sn - 4) == 0 && memcmp(k + 4, pk + 4, pn - 4) == 0) &&
                v_lms(s + 4, sl - 4, msg, mn, k + 4, kl - 4) == 0)
                accepted++;
        }
        free(pk); free(msg); free(sig);
    }
    nc_rec_close(&r);
    CHECK(n > 350 && accepted == 0, "fuzz: %ld mutated inputs, %ld accepted", n, accepted);
    printf("fuzz: %ld mutated inputs, none accepted\n", n);
}

int main(void)
{
    long valid = 0, invalid = 0;
    setvbuf(stdout, NULL, _IONBF, 0); /* keep the log if a test crashes */

    test_sizes();
    test_args();
    test_ietf("rfc8554_testcases.txt", 2);
    test_ietf("draft_fluhrer_lms_more_parm_sets_19.txt", 4);
    test_acvp("acvp_lms_sigver.txt", 1, 8, &valid, &invalid);
    test_acvp("acvp_lms_sigver_sp800208.txt", 1, 8, &valid, &invalid);
    test_acvp("acvp_lms_siggen.txt", 0, 20, &valid, &invalid);
    test_acvp("acvp_lms_siggen_sp800208.txt", 0, 42, &valid, &invalid);
    CHECK(valid == 66 && invalid == 12, "ACVP: %ld valid, %ld invalid (expected 66 and 12)", valid, invalid);
    test_fuzz();

    printf("IETF: %ld HSS signatures, %ld LMS signatures inside them; ACVP: %ld valid, %ld invalid; "
           "%ld signatures with derived negative tests\n", ietf_run, inner_run, valid, invalid, n_neg);
    printf("%s: %ld checks, %d failures\n", failures ? "FAIL" : "OK", checks, failures);
    return failures ? 1 : 0;
}
