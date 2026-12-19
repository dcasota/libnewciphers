/* libnewciphers - tests of nc_ecdh (ECDH on NIST P-256, P-384, P-521).
 *
 * Working directory: tests/kat/ecdh (set by CTest). Vector files (see README.md there):
 *   KAS_ECC_CDH_PrimitiveTest.txt   NIST CAVP ECC CDH primitive, 25 vectors per curve
 *   KeyPair.rsp                     NIST CAVP key pairs d -> Q, 10 per curve
 *   PKV.rsp                         NIST CAVP public-key validation, 12 per curve
 *   rfc5903_sec8.txt                RFC 5903 Section 8, one exchange per curve
 *   wycheproof_ecdh_ecpoint.txt     Project Wycheproof ecdh_secp{256,384,521}r1_ecpoint_test
 *                                   (355 + 790 + 661 tests, converted from JSON)
 *   own_public_keys.txt             SELF-MADE keys for the validation tests (not a standard)
 *
 * The same source is built twice: test_ecdh against the library (64-bit field code where the
 * compiler has unsigned __int128) and test_ecdh_fe32 with the 32-bit field code forced.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_ecdh.h"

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

#define MAXF 66            /* largest field element */
#define MAXPK (1 + 2 * MAXF)

typedef struct {
    const char *name; /* section name in the vector files */
    size_t flen, pklen;
    unsigned bits;
    int (*keypair)(uint8_t *pk, uint8_t *sk);
    int (*public_from_private)(uint8_t *pk, const uint8_t *sk);
    int (*shared_secret)(uint8_t *ss, const uint8_t *sk, const uint8_t *peer_pk);
    int (*validate_public)(const uint8_t *pk);
    const char *n_hex; /* group order, for the range tests (FIPS 186-4 D.1.2) */
} curve_t;

static const curve_t CURVES[3] = {
    {"P-256", NC_ECDH_P256_BYTES, NC_ECDH_P256_PUBLICKEYBYTES, 256, nc_ecdh_p256_keypair,
     nc_ecdh_p256_public_from_private, nc_ecdh_p256_shared_secret, nc_ecdh_p256_validate_public,
     "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"},
    {"P-384", NC_ECDH_P384_BYTES, NC_ECDH_P384_PUBLICKEYBYTES, 384, nc_ecdh_p384_keypair,
     nc_ecdh_p384_public_from_private, nc_ecdh_p384_shared_secret, nc_ecdh_p384_validate_public,
     "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973"},
    {"P-521", NC_ECDH_P521_BYTES, NC_ECDH_P521_PUBLICKEYBYTES, 521, nc_ecdh_p521_keypair,
     nc_ecdh_p521_public_from_private, nc_ecdh_p521_shared_secret, nc_ecdh_p521_validate_public,
     "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409"},
};

/* ---- helpers ---------------------------------------------------------------------------------- */

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* A big-endian integer in hex (any number of digits, leading zeros allowed) -> len bytes.
 * Returns 0, or -1 if the value does not fit or the string is not hex. */
static int hex_int(const char *s, uint8_t *out, size_t len)
{
    size_t n, i;
    while (*s == '0') s++;
    n = strlen(s);
    if (n > 2 * len) return -1;
    memset(out, 0, len);
    for (i = 0; i < n; i++) {
        int v = hexval((unsigned char)s[n - 1 - i]);
        if (v < 0) return -1;
        out[len - 1 - i / 2] |= (uint8_t)(v << (4 * (i & 1)));
    }
    return 0;
}

/* A byte string in hex -> out (at most max bytes). Returns the length or -1. */
static long hex_bytes(const char *s, uint8_t *out, size_t max)
{
    size_t n = strlen(s), i;
    if (n % 2 || n / 2 > max) return -1;
    for (i = 0; i < n / 2; i++) {
        int hi = hexval((unsigned char)s[2 * i]), lo = hexval((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)(hi * 16 + lo);
    }
    return (long)(n / 2);
}

static int all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    unsigned acc = 0;
    for (i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

/* 0x04 || X || Y from two hex integers; -1 if a coordinate does not fit into the encoding */
static int make_point(const curve_t *c, uint8_t *pk, const char *xh, const char *yh)
{
    pk[0] = 0x04;
    if (hex_int(xh, pk + 1, c->flen) || hex_int(yh, pk + 1 + c->flen, c->flen)) return -1;
    return 0;
}

/* The rejection contract of shared_secret: NC_ERR and a zeroed output. */
static void expect_reject(const curve_t *c, const uint8_t *sk, const uint8_t *pk, const char *what, long id)
{
    uint8_t ss[MAXF];
    memset(ss, 0xAA, sizeof ss);
    CHECK(c->validate_public(pk) != 0, "%s %s %ld: validate_public accepted", c->name, what, id);
    CHECK(c->shared_secret(ss, sk, pk) != 0, "%s %s %ld: shared_secret accepted", c->name, what, id);
    CHECK(all_zero(ss, c->flen), "%s %s %ld: output not wiped", c->name, what, id);
}

/* ---- record files: "[section]" lines, "key = value" lines, blank line ends a record ----------- */

#define MAXKEYS 10
#define MAXVAL 400
typedef struct {
    int n;
    char key[MAXKEYS][12];
    char val[MAXKEYS][MAXVAL];
} record_t;

static const char *rec_get(const record_t *r, const char *key)
{
    int i;
    for (i = 0; i < r->n; i++)
        if (!strcmp(r->key[i], key)) return r->val[i];
    return NULL;
}

typedef void (*record_fn)(const curve_t *c, const record_t *r);

/* Calls fn for every record of a known curve section; returns the number of records, -1 on I/O error. */
static long for_records(const char *file, record_fn fn)
{
    FILE *f = fopen(file, "r");
    static char line[1024];
    static record_t rec;
    const curve_t *cur = NULL;
    long count = 0;
    int eof = 0;
    if (!f) return -1;
    rec.n = 0;
    while (!eof) {
        char *eq, *k, *v;
        size_t len;
        if (!fgets(line, sizeof line, f)) {
            eof = 1;
            line[0] = 0;
        }
        len = strlen(line);
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r' || line[len - 1] == ' ')) line[--len] = 0;
        if (line[0] == '#') continue;
        if (line[0] == '[') {
            int i;
            for (i = 0; i < 3; i++)
                if (!strncmp(line + 1, CURVES[i].name, 5) && line[6] == ']') cur = &CURVES[i];
            continue; /* other bracket lines ("[B.4.2 ...]") are headings */
        }
        if (len == 0) {
            if (rec.n > 0 && cur) {
                fn(cur, &rec);
                count++;
            }
            rec.n = 0;
            continue;
        }
        eq = strchr(line, '=');
        if (!eq || rec.n >= MAXKEYS) continue;
        *eq = 0;
        k = line;
        v = eq + 1;
        while (*v == ' ') v++;
        len = strlen(k);
        while (len && k[len - 1] == ' ') k[--len] = 0;
        if (len >= sizeof rec.key[0] || strlen(v) >= MAXVAL) {
            if (strcmp(k, "comment")) CHECK(0, "%s: line too long (%s)", file, k);
            continue;
        }
        strcpy(rec.key[rec.n], k);
        strcpy(rec.val[rec.n], v);
        rec.n++;
    }
    fclose(f);
    return count;
}

/* ---- NIST CAVP -------------------------------------------------------------------------------- */

static long n_cdh, n_keypair, n_pkv, n_pkv_unencodable;

static void rec_cdh(const curve_t *c, const record_t *r)
{
    uint8_t d[MAXF], peer[MAXPK], own[MAXPK], z[MAXF], pk[MAXPK], ss[MAXF];
    const char *count = rec_get(r, "COUNT");
    long id = count ? atol(count) : -1;
    if (!count || !rec_get(r, "QCAVSx") || !rec_get(r, "QCAVSy") || !rec_get(r, "dIUT") || !rec_get(r, "QIUTx") ||
        !rec_get(r, "QIUTy") || !rec_get(r, "ZIUT")) {
        CHECK(0, "%s: incomplete CDH record", c->name);
        return;
    }
    n_cdh++;
    CHECK(make_point(c, peer, rec_get(r, "QCAVSx"), rec_get(r, "QCAVSy")) == 0, "parse");
    CHECK(make_point(c, own, rec_get(r, "QIUTx"), rec_get(r, "QIUTy")) == 0, "parse");
    CHECK(hex_int(rec_get(r, "dIUT"), d, c->flen) == 0, "parse");
    CHECK(hex_int(rec_get(r, "ZIUT"), z, c->flen) == 0, "parse");
    CHECK(c->validate_public(peer) == 0, "%s CDH %ld: peer key rejected", c->name, id);
    CHECK(c->public_from_private(pk, d) == 0 && !memcmp(pk, own, c->pklen), "%s CDH %ld: QIUT", c->name, id);
    CHECK(c->shared_secret(ss, d, peer) == 0 && !memcmp(ss, z, c->flen), "%s CDH %ld: ZIUT", c->name, id);
}

/* deterministic "RNG" for the keypair tests: returns the queued candidates one after the other */
static uint8_t rng_queue[80][MAXF];
static int rng_len, rng_pos, rng_calls, rng_fail_at = -1;
static size_t rng_want;
static int queue_rng(uint8_t *buf, size_t n)
{
    rng_calls++;
    if (rng_calls - 1 == rng_fail_at) return -1;
    if (n != rng_want || rng_pos >= rng_len) return -1;
    memcpy(buf, rng_queue[rng_pos++], n);
    return 0;
}
static void queue_reset(const curve_t *c)
{
    rng_len = rng_pos = rng_calls = 0;
    rng_fail_at = -1;
    rng_want = c->flen;
}
static void queue_push(const curve_t *c, const uint8_t *cand)
{
    memcpy(rng_queue[rng_len++], cand, c->flen);
}

/* big-endian a += delta (delta = +1 or -1), in place */
static void be_add(uint8_t *a, size_t len, int delta)
{
    size_t i;
    int carry = delta;
    for (i = len; i-- > 0 && carry;) {
        int v = a[i] + carry;
        a[i] = (uint8_t)v;
        carry = v < 0 ? -1 : (v > 255 ? 1 : 0);
    }
}

static void rec_keypair(const curve_t *c, const record_t *r)
{
    uint8_t d[MAXF], q[MAXPK], pk[MAXPK], sk[MAXF], cand[MAXF];
    if (!rec_get(r, "d")) return; /* the "N = 10" paragraph */
    n_keypair++;
    CHECK(hex_int(rec_get(r, "d"), d, c->flen) == 0, "parse");
    CHECK(make_point(c, q, rec_get(r, "Qx"), rec_get(r, "Qy")) == 0, "parse");
    CHECK(c->public_from_private(pk, d) == 0 && !memcmp(pk, q, c->pklen), "%s KeyPair %ld: Q", c->name, n_keypair);
    CHECK(c->validate_public(q) == 0, "%s KeyPair %ld: Q rejected", c->name, n_keypair);
    /* keypair() from the candidate c = d - 1 (FIPS 186-5 A.2.2: d = c + 1) must give (Q, d) */
    memcpy(cand, d, c->flen);
    be_add(cand, c->flen, -1);
    queue_reset(c);
    queue_push(c, cand);
    nc_randombytes_set_hook(queue_rng);
    CHECK(c->keypair(pk, sk) == 0 && !memcmp(pk, q, c->pklen) && !memcmp(sk, d, c->flen) && rng_calls == 1,
          "%s KeyPair %ld: keypair()", c->name, n_keypair);
    nc_randombytes_set_hook(NULL);
}

static void rec_pkv(const curve_t *c, const record_t *r)
{
    uint8_t q[MAXPK], one[MAXF];
    const char *res = rec_get(r, "Result");
    int expect;
    if (!res || !rec_get(r, "Qx") || !rec_get(r, "Qy")) {
        CHECK(0, "%s: incomplete PKV record", c->name);
        return;
    }
    n_pkv++;
    expect = res[0] == 'P';
    if (make_point(c, q, rec_get(r, "Qx"), rec_get(r, "Qy")) != 0) {
        /* a coordinate >= 2^(8 * flen) has no fixed-length encoding at all */
        CHECK(!expect, "%s PKV %ld: unencodable but expected valid", c->name, n_pkv);
        n_pkv_unencodable++;
        return;
    }
    CHECK((c->validate_public(q) == 0) == expect, "%s PKV %ld: expected %s", c->name, n_pkv, res);
    if (!expect) {
        memset(one, 0, sizeof one);
        one[c->flen - 1] = 1;
        expect_reject(c, one, q, "PKV", n_pkv);
    }
}

/* ---- RFC 5903 --------------------------------------------------------------------------------- */

static long n_rfc;
static void rec_rfc5903(const curve_t *c, const record_t *r)
{
    uint8_t i[MAXF], rr[MAXF], gi[MAXPK], gr[MAXPK], z[MAXF], pk[MAXPK], ss[MAXF];
    if (!rec_get(r, "i") || !rec_get(r, "r") || !rec_get(r, "gix") || !rec_get(r, "giy") || !rec_get(r, "grx") ||
        !rec_get(r, "gry") || !rec_get(r, "girx")) {
        CHECK(0, "%s: incomplete RFC 5903 record", c->name);
        return;
    }
    n_rfc++;
    CHECK(hex_int(rec_get(r, "i"), i, c->flen) == 0 && hex_int(rec_get(r, "r"), rr, c->flen) == 0 &&
              hex_int(rec_get(r, "girx"), z, c->flen) == 0 && make_point(c, gi, rec_get(r, "gix"), rec_get(r, "giy")) == 0 &&
              make_point(c, gr, rec_get(r, "grx"), rec_get(r, "gry")) == 0,
          "parse");
    CHECK(c->public_from_private(pk, i) == 0 && !memcmp(pk, gi, c->pklen), "%s RFC 5903: g^i", c->name);
    CHECK(c->public_from_private(pk, rr) == 0 && !memcmp(pk, gr, c->pklen), "%s RFC 5903: g^r", c->name);
    CHECK(c->shared_secret(ss, i, gr) == 0 && !memcmp(ss, z, c->flen), "%s RFC 5903: initiator", c->name);
    CHECK(c->shared_secret(ss, rr, gi) == 0 && !memcmp(ss, z, c->flen), "%s RFC 5903: responder", c->name);
}

/* ---- Wycheproof ------------------------------------------------------------------------------- */

static long n_wy[3][3]; /* [curve][valid, invalid, acceptable] */
static long n_wy_badlen;

static void rec_wycheproof(const curve_t *c, const record_t *r)
{
    static uint8_t pub[2 * MAXPK];
    uint8_t priv[MAXF], shared[MAXF], ss[MAXF];
    const char *res = rec_get(r, "result"), *tc = rec_get(r, "tcId");
    long publen, id = tc ? atol(tc) : -1;
    int ci = (int)(c - CURVES), kind;
    if (!res || !tc || !rec_get(r, "public") || !rec_get(r, "private") || !rec_get(r, "shared")) {
        CHECK(0, "%s: incomplete Wycheproof record", c->name);
        return;
    }
    kind = !strcmp(res, "valid") ? 0 : !strcmp(res, "invalid") ? 1 : !strcmp(res, "acceptable") ? 2 : -1;
    if (kind < 0) {
        CHECK(0, "%s tcId %ld: unknown result", c->name, id);
        return;
    }
    n_wy[ci][kind]++;
    publen = hex_bytes(rec_get(r, "public"), pub, sizeof pub);
    CHECK(publen >= 0, "%s tcId %ld: parse public", c->name, id);
    /* "private" is an integer: shorter than the field or with a leading 00 byte */
    CHECK(hex_int(rec_get(r, "private"), priv, c->flen) == 0, "%s tcId %ld: parse private", c->name, id);
    if (kind == 0) {
        CHECK(publen == (long)c->pklen, "%s tcId %ld: length of a valid key", c->name, id);
        CHECK(hex_bytes(rec_get(r, "shared"), shared, sizeof shared) == (long)c->flen, "parse shared");
        if (publen != (long)c->pklen) return;
        CHECK(c->validate_public(pub) == 0, "%s tcId %ld: valid key rejected", c->name, id);
        CHECK(c->shared_secret(ss, priv, pub) == 0 && !memcmp(ss, shared, c->flen), "%s tcId %ld: shared secret",
              c->name, id);
        return;
    }
    /* "invalid", and "acceptable" (a compressed point: not implemented, so it must be rejected).
     * The C API takes exactly pklen bytes: a key of another length is rejected by the caller's
     * length check, which is this branch. */
    if (kind == 2) CHECK(strstr(rec_get(r, "flags"), "CompressedPoint") != NULL, "acceptable but not compressed");
    if (publen != (long)c->pklen) {
        n_wy_badlen++;
        return;
    }
    expect_reject(c, priv, pub, "tcId", id);
}

/* ---- own validation tests --------------------------------------------------------------------- */

static long n_own_valid, n_own_invalid;
static void rec_own(const curve_t *c, const record_t *r)
{
    uint8_t pub[MAXPK], two[MAXF], ss[MAXF];
    const char *res = rec_get(r, "result");
    if (!res || !rec_get(r, "public") || hex_bytes(rec_get(r, "public"), pub, sizeof pub) != (long)c->pklen) {
        CHECK(0, "%s: bad own record", c->name);
        return;
    }
    memset(two, 0, sizeof two);
    two[c->flen - 1] = 2;
    if (!strcmp(res, "valid")) {
        n_own_valid++;
        CHECK(c->validate_public(pub) == 0, "%s own valid %ld rejected", c->name, n_own_valid);
        CHECK(c->shared_secret(ss, two, pub) == 0 && !all_zero(ss, c->flen), "%s own valid %ld", c->name, n_own_valid);
    } else {
        n_own_invalid++;
        expect_reject(c, two, pub, rec_get(r, "kind") ? rec_get(r, "kind") : "own", n_own_invalid);
    }
}

static void test_encoding_changes(const curve_t *c)
{
    uint8_t one[MAXF], g[MAXPK], bad[MAXPK], pk[MAXPK];
    static const uint8_t PREFIX[] = {0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0x84, 0xFF};
    size_t bit, i;
    memset(one, 0, sizeof one);
    one[c->flen - 1] = 1;
    CHECK(c->public_from_private(g, one) == 0 && g[0] == 4, "%s: G", c->name);
    CHECK(c->validate_public(g) == 0, "%s: G rejected", c->name);
    /* Every single-bit change of the encoding of G must be rejected. (That none of the changed
     * points is on the curve is checked with integer arithmetic in src_python/tests/test_ecdh.py,
     * test_small_changes_to_a_valid_point.) */
    for (bit = 0; bit < 8 * c->pklen; bit++) {
        memcpy(bad, g, c->pklen);
        bad[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
        expect_reject(c, one, bad, "bit flip", (long)bit);
    }
    for (i = 0; i < sizeof PREFIX; i++) {
        memcpy(bad, g, c->pklen);
        bad[0] = PREFIX[i];
        expect_reject(c, one, bad, "prefix", (long)PREFIX[i]);
    }
    /* compressed form of G padded with zeros to the full length; all-zero key */
    memset(bad, 0, c->pklen);
    expect_reject(c, one, bad, "zero key", 0);
    memcpy(bad, g, 1 + c->flen);
    bad[0] = (uint8_t)(2 + (g[c->pklen - 1] & 1));
    expect_reject(c, one, bad, "padded compressed", 0);
    /* -G is valid and has the same x */
    CHECK(c->shared_secret(pk, one, g) == 0 && !memcmp(pk, g + 1, c->flen), "%s: 1 * G", c->name);
}

/* ---- API behaviour ---------------------------------------------------------------------------- */

static int failing_rng(uint8_t *buf, size_t n)
{
    (void)buf;
    (void)n;
    return -1;
}
static int ff_calls;
static int ff_rng(uint8_t *buf, size_t n)
{
    ff_calls++;
    memset(buf, 0xFF, n);
    return 0;
}

static void test_api(const curve_t *c)
{
    uint8_t pk_a[MAXPK], sk_a[MAXF], pk_b[MAXPK], sk_b[MAXF], ss_a[MAXF], ss_b[MAXF];
    uint8_t n[MAXF], d[MAXF], g[MAXPK], neg_g[MAXPK], buf[MAXPK + MAXF], pk[MAXPK], sk[MAXF];
    int round, i;

    CHECK(hex_int(c->n_hex, n, c->flen) == 0, "n");
    memset(d, 0, sizeof d);
    d[c->flen - 1] = 1;
    CHECK(c->public_from_private(g, d) == 0, "G");

    /* round trips with the system RNG */
    for (round = 0; round < 8; round++) {
        CHECK(c->keypair(pk_a, sk_a) == 0 && c->keypair(pk_b, sk_b) == 0, "%s: keypair", c->name);
        CHECK(pk_a[0] == 4 && c->validate_public(pk_a) == 0 && c->validate_public(pk_b) == 0, "%s: own key", c->name);
        CHECK(memcmp(sk_a, sk_b, c->flen) != 0, "%s: equal private keys", c->name);
        CHECK(c->public_from_private(pk, sk_a) == 0 && !memcmp(pk, pk_a, c->pklen), "%s: public_from_private", c->name);
        CHECK(c->shared_secret(ss_a, sk_a, pk_b) == 0 && c->shared_secret(ss_b, sk_b, pk_a) == 0 &&
                  !memcmp(ss_a, ss_b, c->flen) && !all_zero(ss_a, c->flen),
              "%s: round trip %d", c->name, round);
        if (c->bits == 521) CHECK(sk_a[0] <= 1 && ss_a[0] <= 1 && pk_a[1] <= 1, "P-521 leading byte");
    }

    /* overlapping buffers: ss on top of sk, ss inside peer_pk, pk on top of sk */
    memcpy(buf, sk_a, c->flen);
    CHECK(c->shared_secret(buf, buf, pk_b) == 0 && !memcmp(buf, ss_a, c->flen), "%s: ss == sk", c->name);
    memcpy(buf, pk_b, c->pklen);
    CHECK(c->shared_secret(buf + 1, sk_a, buf) == 0 && !memcmp(buf + 1, ss_a, c->flen), "%s: ss in peer_pk", c->name);
    memcpy(buf, sk_a, c->flen);
    CHECK(c->public_from_private(buf, buf) == 0 && !memcmp(buf, pk_a, c->pklen), "%s: pk == sk", c->name);
    memcpy(buf + 7, sk_a, c->flen);
    CHECK(c->public_from_private(buf, buf + 7) == 0 && !memcmp(buf, pk_a, c->pklen), "%s: pk overlaps sk", c->name);

    /* NULL arguments: error, outputs zeroed */
    memset(pk, 0xAA, sizeof pk);
    memset(sk, 0xAA, sizeof sk);
    CHECK(c->keypair(NULL, sk) != 0 && all_zero(sk, c->flen), "%s: keypair(NULL, sk)", c->name);
    CHECK(c->keypair(pk, NULL) != 0 && all_zero(pk, c->pklen), "%s: keypair(pk, NULL)", c->name);
    CHECK(c->keypair(NULL, NULL) != 0, "keypair(NULL, NULL)");
    memset(pk, 0xAA, sizeof pk);
    CHECK(c->public_from_private(pk, NULL) != 0 && all_zero(pk, c->pklen), "%s: pfp(pk, NULL)", c->name);
    CHECK(c->public_from_private(NULL, sk_a) != 0, "pfp(NULL, sk)");
    memset(ss_b, 0xAA, sizeof ss_b);
    CHECK(c->shared_secret(ss_b, NULL, pk_a) != 0 && all_zero(ss_b, c->flen), "%s: ss(NULL sk)", c->name);
    memset(ss_b, 0xAA, sizeof ss_b);
    CHECK(c->shared_secret(ss_b, sk_a, NULL) != 0 && all_zero(ss_b, c->flen), "%s: ss(NULL pk)", c->name);
    CHECK(c->shared_secret(NULL, sk_a, pk_a) != 0, "ss(NULL out)");
    CHECK(c->validate_public(NULL) != 0, "validate(NULL)");

    /* private keys outside [1, n-1]: 0, n, n+1, all ones */
    for (i = 0; i < 4; i++) {
        if (i == 0) memset(d, 0, c->flen);
        if (i == 1) memcpy(d, n, c->flen);
        if (i == 2) { memcpy(d, n, c->flen); be_add(d, c->flen, 1); }
        if (i == 3) memset(d, 0xFF, c->flen);
        memset(pk, 0xAA, sizeof pk);
        memset(ss_b, 0xAA, sizeof ss_b);
        CHECK(c->public_from_private(pk, d) != 0 && all_zero(pk, c->pklen), "%s: bad private key %d", c->name, i);
        CHECK(c->shared_secret(ss_b, d, g) != 0 && all_zero(ss_b, c->flen), "%s: bad private key %d", c->name, i);
    }
    /* d = n - 1: -G = (Gx, p - Gy): same x, other y, valid; shared secret with G is Gx */
    memcpy(d, n, c->flen);
    be_add(d, c->flen, -1);
    CHECK(c->public_from_private(neg_g, d) == 0 && !memcmp(neg_g, g, 1 + c->flen) &&
              memcmp(neg_g + 1 + c->flen, g + 1 + c->flen, c->flen) != 0 && c->validate_public(neg_g) == 0,
          "%s: (n-1) G", c->name);
    CHECK(c->shared_secret(ss_b, d, g) == 0 && !memcmp(ss_b, g + 1, c->flen), "%s: (n-1) * G", c->name);
    /* (n-1) * (-G) = G */
    CHECK(c->shared_secret(ss_b, d, neg_g) == 0 && !memcmp(ss_b, g + 1, c->flen), "%s: (n-1) * (-G)", c->name);

    /* keypair: rejection sampling with a scripted RNG */
    nc_randombytes_set_hook(queue_rng);
    /* c = 0 -> d = 1 */
    queue_reset(c);
    memset(d, 0, c->flen);
    queue_push(c, d);
    d[c->flen - 1] = 1;
    CHECK(c->keypair(pk, sk) == 0 && !memcmp(sk, d, c->flen) && !memcmp(pk, g, c->pklen) && rng_calls == 1,
          "%s: candidate 0", c->name);
    /* c = n - 2 -> d = n - 1 */
    queue_reset(c);
    memcpy(d, n, c->flen);
    be_add(d, c->flen, -1);
    be_add(d, c->flen, -1);
    queue_push(c, d);
    be_add(d, c->flen, 1);
    CHECK(c->keypair(pk, sk) == 0 && !memcmp(sk, d, c->flen) && !memcmp(pk, neg_g, c->pklen) && rng_calls == 1,
          "%s: candidate n-2", c->name);
    /* c = n - 1, n, 2^bits - 1 are rejected; the fourth candidate (41) gives d = 42 */
    queue_reset(c);
    queue_push(c, d); /* n - 1 */
    queue_push(c, n);
    memset(d, 0xFF, c->flen);
    queue_push(c, d);
    memset(d, 0, c->flen);
    d[c->flen - 1] = 41;
    queue_push(c, d);
    d[c->flen - 1] = 42;
    CHECK(c->keypair(pk, sk) == 0 && !memcmp(sk, d, c->flen) && rng_calls == 4, "%s: three rejections", c->name);
    CHECK(c->public_from_private(pk_b, d) == 0 && !memcmp(pk, pk_b, c->pklen), "%s: pk after rejections", c->name);
    if (c->bits == 521) {
        /* the 7 surplus bits of the first byte are cleared, not rejected: fe 00 .. 07 -> d = 8 */
        queue_reset(c);
        memset(d, 0, c->flen);
        d[0] = 0xFE;
        d[c->flen - 1] = 7;
        queue_push(c, d);
        d[0] = 0;
        d[c->flen - 1] = 8;
        CHECK(c->keypair(pk, sk) == 0 && !memcmp(sk, d, c->flen) && rng_calls == 1, "P-521: surplus bits");
    }
    /* RNG failure at the first call, and at the second call after one rejection */
    queue_reset(c);
    rng_fail_at = 0;
    memset(pk, 0xAA, sizeof pk);
    memset(sk, 0xAA, sizeof sk);
    CHECK(c->keypair(pk, sk) != 0 && all_zero(pk, c->pklen) && all_zero(sk, c->flen), "%s: RNG failure", c->name);
    queue_reset(c);
    queue_push(c, n);
    rng_fail_at = 1;
    memset(pk, 0xAA, sizeof pk);
    memset(sk, 0xAA, sizeof sk);
    CHECK(c->keypair(pk, sk) != 0 && all_zero(pk, c->pklen) && all_zero(sk, c->flen) && rng_calls == 2,
          "%s: RNG failure after a rejection", c->name);
    nc_randombytes_set_hook(failing_rng);
    CHECK(c->keypair(pk, sk) != 0, "%s: failing RNG", c->name);
    /* an RNG that returns only rejected candidates: error after 64 draws, outputs zeroed */
    ff_calls = 0;
    nc_randombytes_set_hook(ff_rng);
    memset(pk, 0xAA, sizeof pk);
    memset(sk, 0xAA, sizeof sk);
    CHECK(c->keypair(pk, sk) != 0 && all_zero(pk, c->pklen) && all_zero(sk, c->flen) && ff_calls == 64,
          "%s: stuck RNG (%d calls)", c->name, ff_calls);
    nc_randombytes_set_hook(NULL);
}

int main(void)
{
    int i;
    long n;

    n = for_records("KAS_ECC_CDH_PrimitiveTest.txt", rec_cdh);
    CHECK(n == 75 && n_cdh == 75, "CAVP ECC CDH: %ld records (expected 75; working directory tests/kat/ecdh?)", n);
    n = for_records("KeyPair.rsp", rec_keypair);
    CHECK(n_keypair == 30, "CAVP KeyPair: %ld vectors (expected 30)", n_keypair);
    n = for_records("PKV.rsp", rec_pkv);
    CHECK(n == 36 && n_pkv == 36, "CAVP PKV: %ld vectors (expected 36)", n_pkv);
    n = for_records("rfc5903_sec8.txt", rec_rfc5903);
    CHECK(n == 3 && n_rfc == 3, "RFC 5903: %ld records (expected 3)", n);
    n = for_records("wycheproof_ecdh_ecpoint.txt", rec_wycheproof);
    CHECK(n == 1806, "Wycheproof: %ld records (expected 1806)", n);
    CHECK(n_wy[0][0] == 330 && n_wy[0][1] == 24 && n_wy[0][2] == 1, "Wycheproof P-256 counts");
    CHECK(n_wy[1][0] == 771 && n_wy[1][1] == 18 && n_wy[1][2] == 1, "Wycheproof P-384 counts");
    CHECK(n_wy[2][0] == 632 && n_wy[2][1] == 28 && n_wy[2][2] == 1, "Wycheproof P-521 counts");
    n = for_records("own_public_keys.txt", rec_own);
    CHECK(n == 266 && n_own_valid == 48 && n_own_invalid == 218, "own keys: %ld records", n);
    for (i = 0; i < 3; i++) {
        test_encoding_changes(&CURVES[i]);
        test_api(&CURVES[i]);
    }

    printf("ecdh%s: CAVP CDH %ld, KeyPair %ld, PKV %ld (%ld not encodable), RFC 5903 %ld, Wycheproof %ld "
           "(%ld invalid by length), own keys %ld valid / %ld invalid; %ld checks, %d failures\n",
#ifdef NC_ECDH_FORCE_32
           " (32-bit field code)",
#else
           "",
#endif
           n_cdh, n_keypair, n_pkv, n_pkv_unencodable, n_rfc, n_wy[0][0] + n_wy[0][1] + n_wy[0][2] + n_wy[1][0] +
               n_wy[1][1] + n_wy[1][2] + n_wy[2][0] + n_wy[2][1] + n_wy[2][2],
           n_wy_badlen, n_own_valid, n_own_invalid, checks, failures);
    return failures ? 1 : 0;
}
