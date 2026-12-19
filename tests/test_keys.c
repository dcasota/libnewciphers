/* libnewciphers - nc_keys test: DER, SubjectPublicKeyInfo, PKCS#8, PEM, algorithm table.
 *
 * Vectors (tests/kat/keys/, see README.md there): the example keys of RFC 9935, RFC 9881,
 * RFC 9909 and RFC 8410, interoperability samples written by OpenSSL 3.5, and self-made
 * malformed inputs. The manifests rfc.txt, openssl.txt and negative.txt say what each file is
 * and what must happen. Run from tests/kat/keys (the ctest working directory).
 *
 * The scheme-dependent import checks are tested when the test was built with them
 * (NC_KEYS_TEST_MLKEM / _MLDSA / _SLHDSA, set by src/keys/CMakeLists.txt).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_keys.h"

static int fails = 0;
static long checks = 0;
#define CHECK(c)                                                              \
    do {                                                                      \
        checks++;                                                             \
        if (!(c)) {                                                           \
            fails++;                                                          \
            if (fails < 40) printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
        }                                                                     \
    } while (0)
#define CHECKF(c, what)                                                               \
    do {                                                                              \
        checks++;                                                                     \
        if (!(c)) {                                                                   \
            fails++;                                                                  \
            if (fails < 40) printf("FAIL %s:%d: %s [%s]\n", __FILE__, __LINE__, #c, what); \
        }                                                                             \
    } while (0)

#define MAXFILE 20000

static size_t read_file(const char *name, unsigned char *buf, size_t cap)
{
    FILE *f = fopen(name, "rb");
    size_t n;
    int bad;
    if (f == NULL) return (size_t)-1;
    n = fread(buf, 1, cap, f);
    bad = ferror(f) || n >= cap; /* a file that fills the buffer was not read in full */
    fclose(f);
    return bad ? (size_t)-1 : n;
}

/* Copy with the capacity of the destination checked at the place of the copy. The fuzz
 * inputs come from files; a length that does not fit stops the test instead of writing. */
static void copy_checked(unsigned char *dst, size_t cap, const unsigned char *src, size_t n)
{
    size_t i;
    if (n > cap) { printf("copy_checked: %lu > %lu\n", (unsigned long)n, (unsigned long)cap); exit(2); }
    for (i = 0; i < n; i++) dst[i] = src[i];
}

/* exact-size heap copy: an out-of-bounds read has no slack to hide in (and is seen by
 * sanitizers / Valgrind when the test is run under them) */
static uint8_t *exact(const uint8_t *p, size_t n)
{
    uint8_t *q = (uint8_t *)malloc(n ? n : 1);
    if (q == NULL) { printf("out of memory\n"); exit(2); }
    copy_checked(q, n ? n : 1, p, n);
    return q;
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 16);
}

/* ---------------------------------------------------------------- algorithm table */

static void t_alg(void)
{
    static const uint8_t mlkem768[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02};
    static const uint8_t mldsa87[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13};
    static const uint8_t slh_shake256f[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1f};
    static const uint8_t x25519[] = {0x2b, 0x65, 0x6e};
    static const uint8_t ed25519[] = {0x2b, 0x65, 0x70};
    const nc_keys_alg_info *a, *b;
    size_t i, j, n_oid = 0;

    CHECK(nc_keys_alg_at(NC_KEYS_ALG_COUNT) == NULL);
    CHECK(nc_keys_alg_get(NC_KEYS_ALG_NONE) == NULL);
    CHECK(nc_keys_alg_get((nc_keys_alg)0x7777) == NULL);
    CHECK(nc_keys_alg_from_name(NULL) == NC_KEYS_ALG_NONE);
    CHECK(nc_keys_alg_from_name("") == NC_KEYS_ALG_NONE);
    CHECK(nc_keys_alg_from_name("ml-kem-768") == NC_KEYS_ALG_NONE);
    CHECK(nc_keys_alg_from_oid(NULL, 3) == NC_KEYS_ALG_NONE);
    CHECK(nc_keys_alg_from_oid(x25519, 0) == NC_KEYS_ALG_NONE);
    CHECK(nc_keys_alg_from_oid(x25519, 2) == NC_KEYS_ALG_NONE);
    for (i = 0; i < NC_KEYS_ALG_COUNT; i++) {
        a = nc_keys_alg_at(i);
        CHECK(a != NULL);
        if (a == NULL) return;
        CHECK(nc_keys_alg_get(a->id) == a);
        CHECK(nc_keys_alg_from_name(a->name) == a->id);
        CHECK(a->pk_len > 0 && a->sk_len > 0);
        CHECK(a->kind == NC_KEYS_KIND_KEM || a->kind == NC_KEYS_KIND_SIG || a->kind == NC_KEYS_KIND_DH);
        if (i > 0) CHECK(nc_keys_alg_at(i - 1)->id < a->id); /* ordered, hence unique */
        for (j = 0; j < i; j++) {
            b = nc_keys_alg_at(j);
            CHECK(strcmp(a->name, b->name) != 0);
        }
        if (a->oid != NULL) {
            n_oid++;
            CHECK(a->std_name != NULL && a->oid_text != NULL && a->sk_format != NC_KEYS_SKFMT_NONE);
            CHECK(nc_keys_der_check_oid(a->oid, a->oid_len) == 0);
            CHECK(nc_keys_alg_from_oid(a->oid, a->oid_len) == a->id);
            CHECK(nc_keys_alg_from_name(a->std_name) == a->id);
            CHECK(nc_keys_spki_len(a->id) != 0);
        } else {
            /* no standard encoding: nothing may be invented */
            CHECK(a->std_name == NULL && a->oid_text == NULL && a->oid_len == 0);
            CHECK(a->sk_format == NC_KEYS_SKFMT_NONE && a->seed_len == 0);
            CHECK(nc_keys_spki_len(a->id) == 0);
        }
    }
    CHECK(n_oid == 20); /* 3 ML-KEM + 3 ML-DSA + 12 SLH-DSA + X25519 + Ed25519 */
    /* values typed in from the RFC texts, independent of the generated table */
    CHECK(nc_keys_alg_from_oid(mlkem768, sizeof mlkem768) == NC_KEYS_ALG_MLKEM_768);
    CHECK(nc_keys_alg_from_oid(mldsa87, sizeof mldsa87) == NC_KEYS_ALG_MLDSA_87);
    CHECK(nc_keys_alg_from_oid(slh_shake256f, sizeof slh_shake256f) == NC_KEYS_ALG_SLHDSA_SHAKE_256F);
    CHECK(nc_keys_alg_from_oid(x25519, sizeof x25519) == NC_KEYS_ALG_X25519);
    CHECK(nc_keys_alg_from_oid(ed25519, sizeof ed25519) == NC_KEYS_ALG_ED25519);
    a = nc_keys_alg_get(NC_KEYS_ALG_MLKEM_768);
    CHECK(a && a->pk_len == 1184 && a->sk_len == 2400 && a->seed_len == 64 && a->kind == NC_KEYS_KIND_KEM);
    CHECK(a && !strcmp(a->oid_text, "2.16.840.1.101.3.4.4.2") && !strcmp(a->std_name, "ML-KEM-768"));
    a = nc_keys_alg_get(NC_KEYS_ALG_MLDSA_44);
    CHECK(a && a->pk_len == 1312 && a->sk_len == 2560 && a->seed_len == 32 && a->kind == NC_KEYS_KIND_SIG);
    CHECK(a && !strcmp(a->oid_text, "2.16.840.1.101.3.4.3.17"));
    a = nc_keys_alg_get(NC_KEYS_ALG_SLHDSA_SHA2_128S);
    CHECK(a && a->pk_len == 32 && a->sk_len == 64 && a->seed_len == 0 && !strcmp(a->oid_text, "2.16.840.1.101.3.4.3.20"));
    a = nc_keys_alg_get(NC_KEYS_ALG_X25519);
    CHECK(a && a->pk_len == 32 && a->sk_len == 32 && a->kind == NC_KEYS_KIND_DH && !strcmp(a->oid_text, "1.3.101.110"));
    a = nc_keys_alg_get(NC_KEYS_ALG_ED25519);
    CHECK(a && a->pk_len == 32 && a->sk_len == 32 && a->seed_len == 0 && a->kind == NC_KEYS_KIND_SIG);
    CHECK(a && a->sk_format == NC_KEYS_SKFMT_CURVE && !strcmp(a->oid_text, "1.3.101.112") && !strcmp(a->std_name, "Ed25519"));
    /* stable numbers */
    CHECK(NC_KEYS_ALG_MLKEM_512 == 0x0101 && NC_KEYS_ALG_MLDSA_44 == 0x0201 && NC_KEYS_ALG_SLHDSA_SHA2_128S == 0x0301);
    CHECK(NC_KEYS_ALG_X25519 == 0x0401 && NC_KEYS_ALG_ED25519 == 0x0501 && NC_KEYS_ALG_HQC_1 == 0x1001);
    CHECK(nc_keys_alg_from_name("ed25519") == NC_KEYS_ALG_ED25519 && nc_keys_alg_from_name("Ed25519") == NC_KEYS_ALG_ED25519);
    CHECK(nc_keys_alg_from_name("hqc_1") == NC_KEYS_ALG_HQC_1 && nc_keys_alg_from_name("SLH-DSA-SHAKE-192f") == NC_KEYS_ALG_SLHDSA_SHAKE_192F);
}

/* ---------------------------------------------------------------- DER unit tests */

static void t_der(void)
{
    static const size_t LENS[] = {0, 1, 127, 128, 255, 256, 65535, 65536, 0xffffff, 0x1000000};
    static const uint8_t HDR[][6] = {
        {0x04, 0x00}, {0x04, 0x01}, {0x04, 0x7f}, {0x04, 0x81, 0x80}, {0x04, 0x81, 0xff},
        {0x04, 0x82, 0x01, 0x00}, {0x04, 0x82, 0xff, 0xff}, {0x04, 0x83, 0x01, 0x00, 0x00},
        {0x04, 0x83, 0xff, 0xff, 0xff}, {0x04, 0x84, 0x01, 0x00, 0x00, 0x00}};
    uint8_t buf[64], tag;
    const uint8_t *v, *bits;
    size_t n, pos, i, nb;
    unsigned un;
    uint32_t u;
    nc_keys_der_reader r;

    for (i = 0; i < sizeof LENS / sizeof LENS[0]; i++) {
        size_t h = nc_keys_der_tlv_len(LENS[i]) - LENS[i];
        pos = 0;
        CHECK(nc_keys_der_put_header(buf, sizeof buf, &pos, NC_KEYS_DER_OCTET_STRING, LENS[i]) == 0);
        CHECK(pos == h && memcmp(buf, HDR[i], h) == 0);
        /* a header alone (content missing) must be rejected unless the content is empty */
        nc_keys_der_init(&r, buf, h);
        CHECK((nc_keys_der_read(&r, &tag, &v, &n) == 0) == (LENS[i] == 0));
        /* buffer one too small */
        pos = 0;
        CHECK(nc_keys_der_put_header(buf, h - 1, &pos, NC_KEYS_DER_OCTET_STRING, LENS[i]) == NC_KEYS_ERR_BUFFER && pos == 0);
    }
    if (sizeof(size_t) > 4) CHECK(nc_keys_der_tlv_len((size_t)0xffffffffu + 1) == 0);
    pos = 60;
    CHECK(nc_keys_der_put_bytes(buf, sizeof buf, &pos, buf, 5) == NC_KEYS_ERR_BUFFER && pos == 60);
    pos = 65;
    CHECK(nc_keys_der_put_bytes(buf, sizeof buf, &pos, buf, 0) == NC_KEYS_ERR_BUFFER);
    pos = 0;
    CHECK(nc_keys_der_put_header(buf, sizeof buf, &pos, 0x1f, 0) == NC_KEYS_ERR_ARG);
    CHECK(nc_keys_der_put_header(NULL, 0, &pos, 0x04, 0) == NC_KEYS_ERR_ARG);

    /* reader */
    {
        static const uint8_t two[] = {0x02, 0x01, 0x05, 0x05, 0x00};
        nc_keys_der_init(&r, two, sizeof two);
        CHECK(!nc_keys_der_at_end(&r));
        CHECK(nc_keys_der_expect(&r, NC_KEYS_DER_NULL, &v, &n) == NC_KEYS_ERR_FORMAT && r.pos == 0);
        CHECK(nc_keys_der_expect(&r, NC_KEYS_DER_INTEGER, &v, &n) == 0 && n == 1 && v == two + 2);
        CHECK(nc_keys_der_read(&r, &tag, &v, &n) == 0 && tag == NC_KEYS_DER_NULL && n == 0);
        CHECK(nc_keys_der_at_end(&r));
        CHECK(nc_keys_der_read(&r, &tag, &v, &n) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_read(NULL, &tag, &v, &n) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_der_read(&r, NULL, &v, &n) == NC_KEYS_ERR_ARG);
        nc_keys_der_init(&r, NULL, 10);
        CHECK(nc_keys_der_read(&r, &tag, &v, &n) == NC_KEYS_ERR_FORMAT);
        nc_keys_der_init(&r, two, 1);
        CHECK(nc_keys_der_read(&r, &tag, &v, &n) == NC_KEYS_ERR_FORMAT);
    }
    /* INTEGER */
    {
        static const uint8_t i0[] = {0x00}, i127[] = {0x7f}, i128[] = {0x00, 0x80}, bad1[] = {0x00, 0x7f},
                             neg[] = {0x80}, big[] = {0x7f, 0xff, 0xff, 0xff}, big5[] = {0x01, 0, 0, 0, 0};
        CHECK(nc_keys_der_get_uint(i0, 1, &u) == 0 && u == 0);
        CHECK(nc_keys_der_get_uint(i127, 1, &u) == 0 && u == 127);
        CHECK(nc_keys_der_get_uint(i128, 2, &u) == 0 && u == 128);
        CHECK(nc_keys_der_get_uint(big, 4, &u) == 0 && u == 0x7fffffffu);
        CHECK(nc_keys_der_get_uint(bad1, 2, &u) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_get_uint(neg, 1, &u) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_get_uint(big5, 5, &u) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_get_uint(i0, 0, &u) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_get_uint(NULL, 1, &u) == NC_KEYS_ERR_ARG);
    }
    /* OID */
    {
        static const uint8_t ok[] = {0x2b, 0x65, 0x6e}, ok2[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d},
                             lead[] = {0x2b, 0x80, 0x01}, open[] = {0x2b, 0x86};
        CHECK(nc_keys_der_check_oid(ok, 3) == 0 && nc_keys_der_check_oid(ok2, 6) == 0);
        CHECK(nc_keys_der_check_oid(lead, 3) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_check_oid(open, 2) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_check_oid(ok, 0) == NC_KEYS_ERR_FORMAT);
    }
    /* BIT STRING */
    {
        static const uint8_t b0[] = {0x00}, b1[] = {0x00, 0xff}, b3[] = {0x03, 0xf8}, bad[] = {0x03, 0xfc},
                             bad8[] = {0x08, 0x00}, bad1[] = {0x01};
        CHECK(nc_keys_der_get_bits(b0, 1, &bits, &nb, &un) == 0 && nb == 0 && un == 0);
        CHECK(nc_keys_der_get_bits(b1, 2, &bits, &nb, &un) == 0 && nb == 1 && un == 0 && bits == b1 + 1);
        CHECK(nc_keys_der_get_bits(b3, 2, &bits, &nb, &un) == 0 && nb == 1 && un == 3);
        CHECK(nc_keys_der_get_bits(bad, 2, &bits, &nb, &un) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_get_bits(bad8, 2, &bits, &nb, &un) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_get_bits(bad1, 1, &bits, &nb, &un) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_get_bits(b0, 0, &bits, &nb, &un) == NC_KEYS_ERR_FORMAT);
    }
    /* tree: nesting bound, primitive/constructed rules */
    {
        uint8_t deep[80];
        int d;
        static const uint8_t okt[] = {0x30, 0x0b, 0x02, 0x01, 0x05, 0x01, 0x01, 0xff, 0x31, 0x03, 0x0c, 0x01, 0x41},
                             prim_seq[] = {0x10, 0x00}, cons_int[] = {0x22, 0x03, 0x02, 0x01, 0x00},
                             bad_bool[] = {0x01, 0x01, 0x01}, eoc[] = {0x00, 0x00}, null1[] = {0x05, 0x01, 0x00},
                             child_long[] = {0x30, 0x03, 0x04, 0x02, 0x00, 0x00},
                             cons_octets[] = {0x24, 0x03, 0x04, 0x01, 0x00}, ctx_cons[] = {0xa3, 0x02, 0x05, 0x00},
                             ctx_prim[] = {0x87, 0x02, 0xff, 0xff};
        CHECK(nc_keys_der_check_tree(okt, sizeof okt) == 0);
        CHECK(nc_keys_der_check_tree(okt, 0) == 0);
        CHECK(nc_keys_der_check_tree(NULL, 0) == 0);
        CHECK(nc_keys_der_check_tree(NULL, 1) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_der_check_tree(prim_seq, 2) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_check_tree(cons_int, 5) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_check_tree(bad_bool, 3) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_check_tree(eoc, 2) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_check_tree(null1, 3) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_check_tree(child_long, 6) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_check_tree(cons_octets, 5) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_der_check_tree(ctx_cons, 4) == 0);
        CHECK(nc_keys_der_check_tree(ctx_prim, 4) == 0);
        for (d = 1; d <= 30; d++) { /* d nested empty SEQUENCEs */
            for (i = 0; i < (size_t)d; i++) {
                deep[2 * i] = 0x30;
                deep[2 * i + 1] = (uint8_t)(2 * ((size_t)d - 1 - i));
            }
            CHECK((nc_keys_der_check_tree(deep, 2 * (size_t)d) == 0) == (d <= NC_KEYS_DER_MAX_DEPTH));
        }
    }
}

/* ---------------------------------------------------------------- base64 / PEM unit tests */

/* plain table encoder, only as an independent reference for public test data */
static size_t ref_b64(const uint8_t *in, size_t n, char *out)
{
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, o = 0;
    for (i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = T[v >> 18];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = i + 1 < n ? T[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? T[v & 63] : '=';
    }
    out[o] = 0;
    return o;
}

static void t_pem(void)
{
    /* RFC 4648 section 10 test vectors */
    static const char *const RFC4648[][2] = {{"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"}, {"foob", "Zm9vYg=="},
                                             {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"}};
    uint8_t data[400], back[400];
    char pem[900], ref[600], want[900];
    size_t n, i, len, outlen, k;

    for (i = 0; i < 6; i++) {
        n = strlen(RFC4648[i][0]);
        CHECK(nc_keys_pem_encode("X", (const uint8_t *)RFC4648[i][0], n, pem, sizeof pem, &len) == 0);
        sprintf(want, "-----BEGIN X-----\n%s\n-----END X-----\n", RFC4648[i][1]);
        CHECK(strcmp(pem, want) == 0 && len == strlen(want) && len == nc_keys_pem_len("X", n));
        CHECK(nc_keys_pem_decode("X", pem, len, back, sizeof back, &outlen) == 0);
        CHECK(outlen == n && memcmp(back, RFC4648[i][0], n) == 0);
    }
    /* every length 1..400, data that runs through all 6-bit values at all positions */
    for (n = 1; n <= 400; n++) {
        for (i = 0; i < n; i++) data[i] = (uint8_t)(i * 37 + n * 11 + (i >> 3));
        if (n == 256) for (i = 0; i < 256; i++) data[i] = (uint8_t)i;
        memset(pem, 0x55, sizeof pem);
        CHECK(nc_keys_pem_encode(NC_KEYS_PEM_PRIVATE, data, n, pem, sizeof pem, &len) == 0);
        CHECK(len == nc_keys_pem_len(NC_KEYS_PEM_PRIVATE, n) && pem[len] == 0 && strlen(pem) == len);
        /* compare with the reference encoder, 64 characters per line */
        ref_b64(data, n, ref);
        strcpy(want, "-----BEGIN PRIVATE KEY-----\n");
        k = strlen(want);
        for (i = 0; ref[i]; i++) {
            want[k++] = ref[i];
            if (i % 64 == 63 || ref[i + 1] == 0) want[k++] = '\n';
        }
        strcpy(want + k, "-----END PRIVATE KEY-----\n");
        CHECK(strcmp(pem, want) == 0);
        memset(back, 0xaa, sizeof back);
        CHECK(nc_keys_pem_decode(NC_KEYS_PEM_PRIVATE, pem, len, back, n, &outlen) == 0);
        CHECK(outlen == n && memcmp(back, data, n) == 0 && back[n < 400 ? n : 399] == (n < 400 ? 0xaa : back[399]));
        CHECK(outlen <= nc_keys_pem_decoded_max(len));
        /* output one octet too small: needed size reported, buffer wiped */
        if (n > 1) {
            memset(back, 0xaa, sizeof back);
            CHECK(nc_keys_pem_decode(NC_KEYS_PEM_PRIVATE, pem, len, back, n - 1, &outlen) == NC_KEYS_ERR_BUFFER);
            CHECK(outlen == n && back[0] == 0 && back[n - 2] == 0);
        }
        /* truncated text */
        CHECK(nc_keys_pem_decode(NC_KEYS_PEM_PRIVATE, pem, len - 2, back, sizeof back, &outlen) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_pem_decode(NC_KEYS_PEM_PUBLIC, pem, len, back, sizeof back, &outlen) == NC_KEYS_ERR_FORMAT);
    }
    /* all 256 octet values as base64 "characters": exactly the 64 of the alphabet are accepted */
    {
        int c, accepted = 0;
        for (c = 0; c < 256; c++) {
            char t[] = "-----BEGIN X-----\nAAA?\n-----END X-----\n";
            t[21] = (char)c;
            if (c == '=') continue; /* "AAA=" is valid: padding */
            if (nc_keys_pem_decode("X", t, sizeof t - 1, back, sizeof back, &outlen) == 0) {
                const char *T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                const char *q = c ? strchr(T, c) : NULL;
                accepted++;
                CHECK(q != NULL && outlen == 3 && back[0] == 0 && back[1] == 0 && q != NULL && back[2] == (uint8_t)(q - T));
            }
        }
        CHECK(accepted == 64);
    }
    /* arguments */
    data[0] = 1;
    CHECK(nc_keys_pem_len(NULL, 10) == 0 && nc_keys_pem_len("", 10) == 0 && nc_keys_pem_len("A", 0) == 0);
    CHECK(nc_keys_pem_len("A-", 1) == 0 && nc_keys_pem_len(" A", 1) == 0 && nc_keys_pem_len("A  B", 1) == 0);
    CHECK(nc_keys_pem_len("A\nB", 1) == 0 && nc_keys_pem_len("A-B C", 1) != 0);
    CHECK(nc_keys_pem_len("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 1) == 0); /* 65 */
    CHECK(nc_keys_pem_len("A", (size_t)-1) == 0);
    memset(pem, 0x55, sizeof pem);
    CHECK(nc_keys_pem_encode("X", data, 10, pem, 20, &len) == NC_KEYS_ERR_BUFFER && len == nc_keys_pem_len("X", 10) + 1);
    CHECK(pem[0] == 0 && pem[19] == 0 && pem[20] == 0x55);
    len = nc_keys_pem_len("X", 10);
    CHECK(nc_keys_pem_encode("X", data, 10, pem, len, NULL) == NC_KEYS_ERR_BUFFER); /* no room for the NUL */
    CHECK(nc_keys_pem_encode("X", data, 10, pem, len + 1, NULL) == 0);
    CHECK(nc_keys_pem_encode(NULL, data, 10, pem, sizeof pem, &len) == NC_KEYS_ERR_ARG);
    CHECK(nc_keys_pem_encode("X", NULL, 10, pem, sizeof pem, &len) == NC_KEYS_ERR_ARG);
    CHECK(nc_keys_pem_encode("X", data, 10, NULL, 0, &len) == NC_KEYS_ERR_ARG);
    CHECK(nc_keys_pem_encode("X", data, 0, pem, sizeof pem, &len) == NC_KEYS_ERR_ARG);
    CHECK(nc_keys_pem_decode(NULL, pem, 10, back, sizeof back, &outlen) == NC_KEYS_ERR_ARG);
    CHECK(nc_keys_pem_decode("X", NULL, 10, back, sizeof back, &outlen) == NC_KEYS_ERR_ARG);
    CHECK(nc_keys_pem_decode("X", pem, 10, NULL, 0, &outlen) == NC_KEYS_ERR_ARG);
    CHECK(nc_keys_pem_decode("X", pem, 0, back, sizeof back, &outlen) == NC_KEYS_ERR_FORMAT);
}

/* ---------------------------------------------------------------- vector files */

typedef struct {
    char file[96], kind[8], alg[32], form[12], expect[16], pair[96];
} vec;

static int form_of(const char *s)
{
    return !strcmp(s, "seed") ? NC_KEYS_FORM_SEED : !strcmp(s, "expanded") ? NC_KEYS_FORM_EXPANDED :
           !strcmp(s, "both") ? NC_KEYS_FORM_BOTH : !strcmp(s, "raw") ? NC_KEYS_FORM_RAW : 0;
}

/* is the PEM text of this file in the strict layout our encoder writes? */
static int strict_layout(const char *file)
{
    return strncmp(file, "rfc8410/", 8) != 0 && strncmp(file, "variant/", 8) != 0 && strncmp(file, "negative/", 9) != 0;
}

static int import_key(const nc_keys_private *k, uint8_t *pk, uint8_t *sk, int *have)
{
    unsigned fam = (unsigned)k->alg >> 8;
    *have = 1;
    (void)pk; (void)sk;
#ifdef NC_KEYS_TEST_MLKEM
    if (fam == 0x01) return nc_keys_mlkem_import(k, pk, sk);
#endif
#ifdef NC_KEYS_TEST_MLDSA
    if (fam == 0x02) return nc_keys_mldsa_import(k, pk, sk);
#endif
#ifdef NC_KEYS_TEST_SLHDSA
    if (fam == 0x03) return nc_keys_slhdsa_import(k, pk, sk);
#endif
    (void)fam;
    *have = 0;
    return 0;
}

static unsigned n_vec = 0, n_import = 0;

static void run_vector(const vec *v)
{
    static unsigned char text[MAXFILE], text2[MAXFILE];
    static uint8_t der[MAXFILE], der2[MAXFILE], pder[MAXFILE], pk[4096], sk[8192];
    static char pem[MAXFILE];
    const char *label = !strcmp(v->kind, "pub") ? NC_KEYS_PEM_PUBLIC : NC_KEYS_PEM_PRIVATE;
    int is_pub = !strcmp(v->kind, "pub"), rc, have;
    size_t tlen, dlen = 0, n, plen, i, j;
    nc_keys_alg alg = NC_KEYS_ALG_NONE, want_alg = nc_keys_alg_from_name(v->alg);
    const uint8_t *key = NULL;
    size_t keylen = 0;
    nc_keys_private k;
    nc_keys_pkcs8_raw raw8;
    nc_keys_spki_raw rawpub;

    n_vec++;
    tlen = read_file(v->file, text, sizeof text);
    CHECKF(tlen != (size_t)-1 && tlen < sizeof text, v->file);
    if (tlen == (size_t)-1) return;
    rc = nc_keys_pem_decode(label, (const char *)text, tlen, der, sizeof der, &dlen);
    if (!strcmp(v->expect, "pem")) {
        CHECKF(rc == NC_KEYS_ERR_FORMAT && dlen == 0, v->file);
        return;
    }
    CHECKF(rc == 0, v->file);
    if (rc != 0) return;
    memset(&k, 0, sizeof k);
    if (is_pub) rc = nc_keys_spki_decode(der, dlen, &alg, &key, &keylen);
    else rc = nc_keys_pkcs8_decode(der, dlen, &k);

    if (!strcmp(v->expect, "format")) {
        CHECKF(rc == NC_KEYS_ERR_FORMAT, v->file);
        return;
    }
    if (!strcmp(v->expect, "length")) {
        CHECKF(rc == NC_KEYS_ERR_LENGTH, v->file);
        return;
    }
    if (!strcmp(v->expect, "unsupported")) {
        CHECKF(rc == NC_KEYS_ERR_UNSUPPORTED, v->file);
        /* the structure itself is fine */
        if (is_pub) CHECKF(nc_keys_spki_parse(der, dlen, &rawpub) == 0 && rawpub.key_len > 0, v->file);
        else CHECKF(nc_keys_pkcs8_parse(der, dlen, &raw8) == 0 && raw8.private_key_len > 0, v->file);
        return;
    }
    /* "ok" and "mismatch": the encoding is valid */
    CHECKF(rc == 0, v->file);
    if (rc != 0) return;
    CHECKF(want_alg != NC_KEYS_ALG_NONE, v->file);
    if (is_pub) {
        CHECKF(alg == want_alg && keylen == nc_keys_alg_get(want_alg)->pk_len, v->file);
        n = 0;
        CHECKF(nc_keys_spki_encode(alg, key, keylen, der2, sizeof der2, &n) == 0, v->file);
        CHECKF(n == dlen && n == nc_keys_spki_len(alg) && memcmp(der, der2, n) == 0, v->file);
    } else {
        CHECKF(k.alg == want_alg && k.form == form_of(v->form), v->file);
        if (!strcmp(v->expect, "attrs")) {
            /* a key with attributes: decoded, but never written again with them */
            nc_keys_private k2 = k, d;
            CHECKF(k.has_attributes == 1 && k.pub != NULL && k.key != NULL, v->file);
            if (k.pub == NULL || k.key == NULL) return;
            CHECKF(nc_keys_pkcs8_encode(&k, der2, sizeof der2, &n) == NC_KEYS_ERR_ARG, v->file);
            k2.has_attributes = 0;
            n = 0;
            CHECKF(nc_keys_pkcs8_encode(&k2, der2, sizeof der2, &n) == 0 && n == nc_keys_pkcs8_len(&k2) && n < dlen, v->file);
            memset(&d, 0, sizeof d);
            CHECKF(nc_keys_pkcs8_decode(der2, n, &d) == 0 && d.alg == k.alg && d.form == k.form && d.has_attributes == 0, v->file);
            CHECKF(d.key != NULL && d.key_len == k.key_len && memcmp(d.key, k.key, k.key_len) == 0, v->file);
            CHECKF(d.pub != NULL && d.pub_len == k.pub_len && memcmp(d.pub, k.pub, k.pub_len) == 0, v->file);
            if (strcmp(v->pair, "-") != 0) { /* the publicKey field is the key of the paired file */
                const uint8_t *ppk = NULL;
                size_t ppklen = 0, pdlen = 0;
                nc_keys_alg palg = NC_KEYS_ALG_NONE;
                tlen = read_file(v->pair, text, sizeof text);
                CHECKF(tlen != (size_t)-1, v->pair);
                if (tlen == (size_t)-1) return;
                CHECKF(nc_keys_pem_decode(NC_KEYS_PEM_PUBLIC, (const char *)text, tlen, pder, sizeof pder, &pdlen) == 0, v->pair);
                CHECKF(nc_keys_spki_decode(pder, pdlen, &palg, &ppk, &ppklen) == 0 && palg == k.alg, v->pair);
                CHECKF(ppk != NULL && ppklen == k.pub_len && memcmp(ppk, k.pub, k.pub_len) == 0, v->file);
            }
            return;
        }
        n = 0;
        CHECKF(nc_keys_pkcs8_encode(&k, der2, sizeof der2, &n) == 0, v->file);
        CHECKF(n == dlen && n == nc_keys_pkcs8_len(&k) && memcmp(der, der2, n) == 0, v->file);
    }
    if (strict_layout(v->file)) { /* our PEM text is the file, byte for byte (CR ignored) */
        for (i = 0, j = 0; i < tlen; i++)
            if (text[i] != '\r') text2[j++] = text[i];
        plen = 0;
        CHECKF(nc_keys_pem_encode(label, der, dlen, pem, sizeof pem, &plen) == 0, v->file);
        CHECKF(plen == j && memcmp(pem, text2, j) == 0, v->file);
    }
    if (is_pub) return;

    rc = import_key(&k, pk, sk, &have);
    if (!have) return;
    n_import++;
    if (!strcmp(v->expect, "mismatch")) {
        CHECKF(rc == NC_KEYS_ERR_MISMATCH, v->file);
        return;
    }
    CHECKF(rc == 0, v->file);
    if (k.key != NULL) CHECKF(memcmp(sk, k.key, k.key_len) == 0, v->file);
    if (strcmp(v->pair, "-") != 0) { /* the derived public key is the one of the paired file */
        const uint8_t *ppk = NULL;
        size_t ppklen = 0, pdlen = 0;
        nc_keys_alg palg;
        tlen = read_file(v->pair, text, sizeof text);
        CHECKF(tlen != (size_t)-1, v->pair);
        if (tlen == (size_t)-1) return;
        CHECKF(nc_keys_pem_decode(NC_KEYS_PEM_PUBLIC, (const char *)text, tlen, pder, sizeof pder, &pdlen) == 0, v->pair);
        CHECKF(nc_keys_spki_decode(pder, pdlen, &palg, &ppk, &ppklen) == 0 && palg == k.alg, v->pair);
        CHECKF(ppk != NULL && memcmp(ppk, pk, ppklen) == 0, v->file);
        /* a OneAsymmetricKey v2 with the right public key is accepted, with a wrong one rejected */
        if (ppk != NULL) {
            nc_keys_private k2 = k;
            uint8_t wrong[4096];
            k2.pub = ppk;
            k2.pub_len = ppklen;
            CHECKF(import_key(&k2, NULL, NULL, &have) == 0, v->file);
            memcpy(wrong, ppk, ppklen);
            wrong[ppklen - 1] ^= 1;
            k2.pub = wrong;
            CHECKF(import_key(&k2, pk, sk, &have) == NC_KEYS_ERR_MISMATCH, v->file);
            CHECKF(pk[0] == 0 && pk[ppklen - 1] == 0 && sk[0] == 0 && sk[1] == 0, v->file);
        }
    }
}

static void t_vectors(void)
{
    static const char *const MANIFESTS[] = {"rfc.txt", "openssl.txt", "negative.txt"};
    char line[512];
    size_t m;
    unsigned before;
    for (m = 0; m < 3; m++) {
        FILE *f = fopen(MANIFESTS[m], "r");
        before = n_vec;
        CHECKF(f != NULL, MANIFESTS[m]);
        if (f == NULL) continue;
        while (fgets(line, sizeof line, f)) {
            vec v;
            if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
            if (sscanf(line, "%95s %7s %31s %11s %15s %95s", v.file, v.kind, v.alg, v.form, v.expect, v.pair) != 6) {
                CHECKF(0, line);
                continue;
            }
            run_vector(&v);
        }
        fclose(f);
        printf("  %-13s %u vectors\n", MANIFESTS[m], n_vec - before);
        CHECKF(n_vec - before >= 30, MANIFESTS[m]);
    }
}

/* RFC 8410 section 10: the Ed25519 example keys, with the values typed in from the RFC text
 * (section 10.3: "the value of the private key is D4 EE 72 DB ..."; the public key is the
 * BIT STRING content of section 10.1 and the [1] field of the second private-key example).
 * That the public key belongs to the private key is checked where the arithmetic is
 * (tests/test_ed25519.c); this layer does none. */
static void t_rfc8410_ed25519(void)
{
    static const uint8_t SEED[32] = {0xD4, 0xEE, 0x72, 0xDB, 0xF9, 0x13, 0x58, 0x4A, 0xD5, 0xB6, 0xD8,
                                     0xF1, 0xF7, 0x69, 0xF8, 0xAD, 0x3A, 0xFE, 0x7C, 0x28, 0xCB, 0xF1,
                                     0xD4, 0xFB, 0xE0, 0x97, 0xA8, 0x8F, 0x44, 0x75, 0x58, 0x42};
    static const uint8_t PUB[32] = {0x19, 0xBF, 0x44, 0x09, 0x69, 0x84, 0xCD, 0xFE, 0x85, 0x41, 0xBA,
                                    0xC1, 0x67, 0xDC, 0x3B, 0x96, 0xC8, 0x50, 0x86, 0xAA, 0x30, 0xB6,
                                    0xB6, 0xCB, 0x0C, 0x5C, 0x38, 0xAD, 0x70, 0x31, 0x66, 0xE1};
    static const char *const PRIV[2] = {"rfc8410/ed25519_priv.pem", "rfc8410/ed25519_priv_attr_pub.pem"};
    static unsigned char text[MAXFILE];
    static uint8_t der[MAXFILE];
    static char pem[MAXFILE];
    nc_keys_private k;
    nc_keys_alg alg = NC_KEYS_ALG_NONE;
    const uint8_t *key = NULL;
    size_t tlen, dlen = 0, keylen = 0, n = 0, plen = 0;
    int i;

    tlen = read_file("rfc8410/ed25519_pub.pem", text, sizeof text);
    CHECK(tlen != (size_t)-1);
    if (tlen == (size_t)-1) return;
    CHECK(nc_keys_pem_decode(NC_KEYS_PEM_PUBLIC, (const char *)text, tlen, der, sizeof der, &dlen) == 0);
    CHECK(nc_keys_spki_decode(der, dlen, &alg, &key, &keylen) == 0 && alg == NC_KEYS_ALG_ED25519);
    CHECK(key != NULL && keylen == 32 && memcmp(key, PUB, 32) == 0);
    CHECK(dlen == 44 && nc_keys_spki_len(NC_KEYS_ALG_ED25519) == 44);
    for (i = 0; i < 2; i++) {
        tlen = read_file(PRIV[i], text, sizeof text);
        CHECKF(tlen != (size_t)-1, PRIV[i]);
        if (tlen == (size_t)-1) return;
        dlen = 0;
        memset(&k, 0, sizeof k);
        CHECKF(nc_keys_pem_decode(NC_KEYS_PEM_PRIVATE, (const char *)text, tlen, der, sizeof der, &dlen) == 0, PRIV[i]);
        CHECKF(nc_keys_pkcs8_decode(der, dlen, &k) == 0 && k.alg == NC_KEYS_ALG_ED25519 && k.form == NC_KEYS_FORM_RAW, PRIV[i]);
        CHECKF(k.seed == NULL && k.key != NULL && k.key_len == 32 && memcmp(k.key, SEED, 32) == 0, PRIV[i]);
        CHECKF(k.has_attributes == i && (k.pub != NULL) == i, PRIV[i]);
        if (k.pub != NULL) CHECKF(k.pub_len == 32 && memcmp(k.pub, PUB, 32) == 0, PRIV[i]);
    }
    /* our own encoding of the RFC key is the first example, octet for octet and as PEM text
     * (the RFC prints it on one line of 64 characters) */
    memset(&k, 0, sizeof k);
    k.alg = NC_KEYS_ALG_ED25519;
    k.form = NC_KEYS_FORM_RAW;
    k.key = SEED;
    k.key_len = 32;
    CHECK(nc_keys_pkcs8_encode(&k, der, sizeof der, &n) == 0 && n == 48);
    CHECK(nc_keys_pem_encode(NC_KEYS_PEM_PRIVATE, der, n, pem, sizeof pem, &plen) == 0);
    tlen = read_file(PRIV[0], text, sizeof text);
    CHECK(tlen != (size_t)-1 && tlen == plen && memcmp(pem, text, plen) == 0);
}

/* ---------------------------------------------------------------- round trips, arguments */

static void fill(uint8_t *p, size_t n, unsigned seed)
{
    size_t i;
    for (i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 131 + (i >> 8) * 7);
}

static void t_roundtrip(void)
{
    static uint8_t seed[64], key[8192], pub[4096], der[16384], der2[16384], back[16384];
    static char pem[24000];
    size_t i, n, n2, plen, blen, keylen;
    int f, with_pub;
    nc_keys_alg alg;
    const uint8_t *pk;

    for (i = 0; i < NC_KEYS_ALG_COUNT; i++) {
        const nc_keys_alg_info *a = nc_keys_alg_at(i);
        nc_keys_private k, d;
        if (a->oid == NULL) {
            memset(&k, 0, sizeof k);
            k.alg = a->id;
            k.form = NC_KEYS_FORM_RAW;
            k.key = key;
            k.key_len = a->sk_len;
            CHECK(nc_keys_pkcs8_len(&k) == 0);
            memset(der, 0xaa, 32);
            CHECK(nc_keys_pkcs8_encode(&k, der, sizeof der, &n) == NC_KEYS_ERR_UNSUPPORTED && der[0] == 0 && der[31] == 0);
            CHECK(nc_keys_spki_encode(a->id, pub, a->pk_len, der, sizeof der, &n) == NC_KEYS_ERR_UNSUPPORTED);
            continue;
        }
        fill(pub, a->pk_len, 1);
        fill(key, a->sk_len, 2);
        fill(seed, a->seed_len, 3);
        /* public key */
        CHECK(nc_keys_spki_encode(a->id, pub, a->pk_len, der, sizeof der, &n) == 0 && n == nc_keys_spki_len(a->id));
        CHECK(nc_keys_spki_decode(der, n, &alg, &pk, &keylen) == 0 && alg == a->id && keylen == a->pk_len &&
              memcmp(pk, pub, keylen) == 0 && pk > der && pk < der + n);
        CHECK(nc_keys_spki_encode(a->id, pub, a->pk_len, der2, n - 1, &n2) == NC_KEYS_ERR_BUFFER && n2 == n);
        CHECK(nc_keys_spki_encode(a->id, pub, a->pk_len - 1, der2, sizeof der2, &n2) == NC_KEYS_ERR_LENGTH);
        CHECK(nc_keys_spki_encode(a->id, pub, a->pk_len + 1, der2, sizeof der2, &n2) == NC_KEYS_ERR_LENGTH);
        CHECK(nc_keys_pem_encode(NC_KEYS_PEM_PUBLIC, der, n, pem, sizeof pem, &plen) == 0);
        CHECK(nc_keys_pem_decode(NC_KEYS_PEM_PUBLIC, pem, plen, back, sizeof back, &blen) == 0 && blen == n && !memcmp(back, der, n));
        /* private key, every form, with and without public key */
        for (f = NC_KEYS_FORM_SEED; f <= NC_KEYS_FORM_RAW; f++) {
            int valid = a->sk_format == NC_KEYS_SKFMT_SEED_CHOICE ? f != NC_KEYS_FORM_RAW : f == NC_KEYS_FORM_RAW;
            for (with_pub = 0; with_pub < 2; with_pub++) {
                memset(&k, 0, sizeof k);
                k.alg = a->id;
                k.form = f;
                if (f == NC_KEYS_FORM_SEED || f == NC_KEYS_FORM_BOTH) { k.seed = seed; k.seed_len = a->seed_len; }
                if (f != NC_KEYS_FORM_SEED) { k.key = key; k.key_len = a->sk_len; }
                if (with_pub) { k.pub = pub; k.pub_len = a->pk_len; }
                n = nc_keys_pkcs8_len(&k);
                if (!valid) {
                    CHECK(n == 0 && nc_keys_pkcs8_encode(&k, der, sizeof der, &n) != 0);
                    continue;
                }
                CHECK(n != 0);
                memset(der, 0xaa, sizeof der);
                CHECK(nc_keys_pkcs8_encode(&k, der, sizeof der, &n2) == 0 && n2 == n && der[n] == 0xaa);
                CHECK(nc_keys_der_check_tree(der, n) == 0);
                CHECK(nc_keys_pkcs8_decode(der, n, &d) == 0);
                CHECK(d.alg == k.alg && d.form == k.form && d.seed_len == k.seed_len && d.key_len == k.key_len &&
                      d.pub_len == k.pub_len && d.has_attributes == 0);
                CHECK((d.seed == NULL) == (k.seed == NULL) && (d.key == NULL) == (k.key == NULL) && (d.pub == NULL) == (k.pub == NULL));
                if (d.seed && k.seed) CHECK(memcmp(d.seed, seed, d.seed_len) == 0);
                if (d.key && k.key) CHECK(memcmp(d.key, key, d.key_len) == 0);
                if (d.pub && k.pub) CHECK(memcmp(d.pub, pub, d.pub_len) == 0);
                CHECK(nc_keys_pkcs8_encode(&d, der2, sizeof der2, &n2) == 0 && n2 == n && memcmp(der, der2, n) == 0);
                /* buffer too small: size reported, buffer wiped */
                memset(der2, 0xaa, n);
                CHECK(nc_keys_pkcs8_encode(&k, der2, n - 1, &n2) == NC_KEYS_ERR_BUFFER && n2 == n && der2[0] == 0 && der2[n - 2] == 0);
                /* PEM */
                CHECK(nc_keys_pem_encode(NC_KEYS_PEM_PRIVATE, der, n, pem, sizeof pem, &plen) == 0);
                CHECK(nc_keys_pem_decode(NC_KEYS_PEM_PRIVATE, pem, plen, back, sizeof back, &blen) == 0 && blen == n && !memcmp(back, der, n));
                /* wrong lengths and inconsistent descriptions */
                if (k.seed) { k.seed_len--; CHECK(nc_keys_pkcs8_encode(&k, der2, sizeof der2, &n2) == NC_KEYS_ERR_LENGTH); k.seed_len++; }
                if (k.key) { k.key_len++; CHECK(nc_keys_pkcs8_encode(&k, der2, sizeof der2, &n2) == NC_KEYS_ERR_LENGTH); k.key_len--; }
                if (k.pub) { k.pub_len--; CHECK(nc_keys_pkcs8_encode(&k, der2, sizeof der2, &n2) == NC_KEYS_ERR_LENGTH); k.pub_len++; }
                else { k.pub_len = 1; CHECK(nc_keys_pkcs8_len(&k) == 0); k.pub_len = 0; }
                k.has_attributes = 1;
                CHECK(nc_keys_pkcs8_encode(&k, der2, sizeof der2, &n2) == NC_KEYS_ERR_ARG);
                k.has_attributes = 0;
                if (f == NC_KEYS_FORM_SEED) { k.key = key; CHECK(nc_keys_pkcs8_len(&k) == 0); k.key = NULL; }
                if (f == NC_KEYS_FORM_EXPANDED || f == NC_KEYS_FORM_RAW) { k.seed = seed; CHECK(nc_keys_pkcs8_len(&k) == 0); k.seed = NULL; }
            }
        }
    }
    /* arguments */
    {
        nc_keys_private k;
        nc_keys_spki_raw rs;
        nc_keys_pkcs8_raw rp;
        memset(&k, 0, sizeof k);
        CHECK(nc_keys_pkcs8_len(NULL) == 0 && nc_keys_pkcs8_len(&k) == 0);
        CHECK(nc_keys_pkcs8_encode(NULL, der, sizeof der, &n) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_pkcs8_encode(&k, NULL, 0, &n) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_pkcs8_decode(NULL, 5, &k) == NC_KEYS_ERR_ARG && nc_keys_pkcs8_decode(der, 5, NULL) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_pkcs8_decode(der, 0, &k) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_pkcs8_parse(NULL, 5, &rp) == NC_KEYS_ERR_ARG && nc_keys_pkcs8_parse(der, 5, NULL) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_spki_parse(NULL, 5, &rs) == NC_KEYS_ERR_ARG && nc_keys_spki_parse(der, 5, NULL) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_spki_decode(NULL, 5, &alg, &pk, &keylen) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_spki_decode(der, 5, NULL, &pk, &keylen) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_spki_decode(der, 0, &alg, &pk, &keylen) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_spki_encode(NC_KEYS_ALG_X25519, NULL, 32, der, sizeof der, &n) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_spki_encode(NC_KEYS_ALG_X25519, pub, 32, NULL, 0, &n) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_spki_encode(NC_KEYS_ALG_NONE, pub, 32, der, sizeof der, &n) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_spki_encode((nc_keys_alg)0x0199, pub, 32, der, sizeof der, &n) == NC_KEYS_ERR_ARG);
    }
}

static void t_raw(void)
{
    uint8_t *key, *out;
    const uint8_t *k2;
    size_t i, n, keylen, cap;
    int priv, p2;
    nc_keys_alg alg;

    for (i = 0; i < NC_KEYS_ALG_COUNT; i++) {
        const nc_keys_alg_info *a = nc_keys_alg_at(i);
        for (priv = 0; priv < 3; priv++) { /* 0 public, 1 private (library format), 2 private seed */
            size_t len = priv == 0 ? a->pk_len : priv == 1 ? a->sk_len : a->seed_len;
            if (len == 0) continue;
            cap = nc_keys_raw_len(len);
            CHECK(cap == len + NC_KEYS_RAW_HEADERBYTES);
            key = (uint8_t *)malloc(len);
            out = (uint8_t *)malloc(cap);
            if (key == NULL || out == NULL) { printf("out of memory\n"); exit(2); }
            fill(key, len, (unsigned)i);
            CHECK(nc_keys_raw_encode(a->id, priv != 0, key, len, out, cap, &n) == 0 && n == cap);
            CHECK(memcmp(out, "NCRK\x01", 5) == 0 && out[5] == (priv ? 2 : 1));
            CHECK(nc_keys_raw_decode(out, n, &alg, &p2, &k2, &keylen) == 0);
            CHECK(alg == a->id && p2 == (priv != 0) && keylen == len && k2 == out + 12 && memcmp(k2, key, len) == 0);
            CHECK(nc_keys_raw_decode(out, n - 1, &alg, &p2, &k2, &keylen) == NC_KEYS_ERR_FORMAT);
            out[4] = 2;
            CHECK(nc_keys_raw_decode(out, n, &alg, &p2, &k2, &keylen) == NC_KEYS_ERR_FORMAT);
            out[4] = 1; out[5] = 3;
            CHECK(nc_keys_raw_decode(out, n, &alg, &p2, &k2, &keylen) == NC_KEYS_ERR_FORMAT);
            out[5] = 1; out[6] = 0x7f;
            CHECK(nc_keys_raw_decode(out, n, &alg, &p2, &k2, &keylen) == NC_KEYS_ERR_UNSUPPORTED);
            out[0] = 0xaa;
            CHECK(nc_keys_raw_encode(a->id, priv != 0, key, len, out, cap - 1, &n) == NC_KEYS_ERR_BUFFER && n == cap && out[0] == 0);
            out[0] = 0xaa;
            CHECK(nc_keys_raw_encode(a->id, priv != 0, key, len - 1, out, cap, &n) == NC_KEYS_ERR_LENGTH && out[0] == 0);
            CHECK(nc_keys_raw_encode(a->id, 2, key, len, out, cap, &n) == NC_KEYS_ERR_ARG);
            CHECK(nc_keys_raw_encode(a->id, priv != 0, NULL, len, out, cap, &n) == NC_KEYS_ERR_ARG);
            CHECK(nc_keys_raw_encode(a->id, priv != 0, key, len, NULL, 0, &n) == NC_KEYS_ERR_ARG);
            free(key);
            free(out);
        }
    }
    {
        static const uint8_t wrong_len[] = {'N', 'C', 'R', 'K', 1, 1, 0x04, 0x01, 0, 0, 0, 3, 1, 2, 3};
        static const uint8_t trailing[] = {'N', 'C', 'R', 'K', 1, 1, 0x04, 0x01, 0, 0, 0, 2, 1, 2, 3};
        CHECK(nc_keys_raw_decode(wrong_len, sizeof wrong_len, &alg, &p2, &k2, &keylen) == NC_KEYS_ERR_LENGTH);
        CHECK(nc_keys_raw_decode(trailing, sizeof trailing, &alg, &p2, &k2, &keylen) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_raw_decode(trailing, 11, &alg, &p2, &k2, &keylen) == NC_KEYS_ERR_FORMAT);
        CHECK(nc_keys_raw_decode(NULL, 20, &alg, &p2, &k2, &keylen) == NC_KEYS_ERR_ARG);
        CHECK(nc_keys_raw_len(0) == 0);
    }
}

/* ---------------------------------------------------------------- fuzzing */

/* Run every decoder on (p, n). Nothing may crash or hang; whatever is accepted must be
 * canonical: encoding the decoded key again gives the input back, octet for octet. */
static unsigned long n_fuzz = 0, n_fuzz_ok = 0;
static void fuzz_one(const uint8_t *p, size_t n)
{
    static uint8_t again[MAXFILE];
    uint8_t *q = exact(p, n);
    nc_keys_private k;
    nc_keys_pkcs8_raw r8;
    nc_keys_spki_raw rs;
    nc_keys_alg alg;
    const uint8_t *pk;
    size_t pklen, m;
    int rc;

    n_fuzz++;
    (void)nc_keys_der_check_tree(q, n);
    rc = nc_keys_pkcs8_parse(q, n, &r8);
    if (rc == 0) {
        CHECK(r8.oid >= q && r8.oid + r8.oid_len <= q + n);
        CHECK(r8.private_key >= q && r8.private_key + r8.private_key_len <= q + n);
        if (r8.public_key) CHECK(r8.public_key >= q && r8.public_key + r8.public_key_len <= q + n);
        if (r8.attributes) CHECK(r8.attributes >= q && r8.attributes + r8.attributes_len <= q + n);
    }
    if (nc_keys_pkcs8_decode(q, n, &k) == 0) {
        n_fuzz_ok++;
        CHECK(rc == 0);
        if (!k.has_attributes) {
            CHECK(nc_keys_pkcs8_encode(&k, again, sizeof again, &m) == 0 && m == n && memcmp(again, q, n) == 0);
        }
    }
    if (nc_keys_spki_parse(q, n, &rs) == 0) CHECK(rs.key >= q && rs.key + rs.key_len <= q + n);
    if (nc_keys_spki_decode(q, n, &alg, &pk, &pklen) == 0) {
        n_fuzz_ok++;
        CHECK(nc_keys_spki_encode(alg, pk, pklen, again, sizeof again, &m) == 0 && m == n && memcmp(again, q, n) == 0);
    }
    {
        nc_keys_alg a2;
        int ip;
        (void)nc_keys_raw_decode(q, n, &a2, &ip, &pk, &pklen);
    }
    free(q);
}

static void fuzz_pem(const unsigned char *p, size_t n, const char *label)
{
    static uint8_t out[MAXFILE];
    static char again[MAXFILE * 2];
    char *q = (char *)exact(p, n);
    size_t m = 0, l2;
    n_fuzz++;
    if (nc_keys_pem_decode(label, q, n, out, sizeof out, &m) == 0) {
        /* decoding is canonical up to white space: our own encoding decodes to the same */
        static uint8_t out2[MAXFILE];
        size_t m2;
        n_fuzz_ok++;
        CHECK(m > 0 && nc_keys_pem_encode(label, out, m, again, sizeof again, &l2) == 0);
        CHECK(nc_keys_pem_decode(label, again, l2, out2, sizeof out2, &m2) == 0 && m2 == m && memcmp(out, out2, m) == 0);
        fuzz_one(out, m);
    } else {
        CHECK(m == 0);
    }
    free(q);
}

static void t_fuzz(void)
{
    static const char *const SEEDS[] = {
        "rfc9935/mlkem_512_seed.pem", "rfc9935/mlkem_512_both.pem", "rfc9935/mlkem_512_expanded.pem",
        "rfc9881/mldsa_44_seed.pem", "rfc9909/slhdsa_sha2_128s_priv.pem", "rfc8410/ed25519_priv_attr_pub.pem",
        "rfc9909/slhdsa_sha2_128s_pub.pem", "rfc9935/mlkem_512_pub.pem", "rfc8410/x25519_pub_from_cert.pem",
        "negative/p8_public_short.pem"};
    static unsigned char text[MAXFILE], t2[MAXFILE + 8];
    static uint8_t der[MAXFILE], d2[MAXFILE + 8];
    static const uint8_t VALS[] = {0x00, 0x01, 0x7f, 0x80, 0x81, 0x82, 0x84, 0xff, 0x30, 0x04, 0xa0, 0x1f};
    size_t s, tlen, dlen, i, j, lim;
    unsigned it;

    for (s = 0; s < sizeof SEEDS / sizeof SEEDS[0]; s++) {
        const char *label = (s >= 6 && s <= 8) ? NC_KEYS_PEM_PUBLIC : NC_KEYS_PEM_PRIVATE;
        tlen = read_file(SEEDS[s], text, sizeof text);
        CHECKF(tlen != (size_t)-1, SEEDS[s]);
        if (tlen == (size_t)-1) continue;
        dlen = 0;
        CHECKF(nc_keys_pem_decode(label, (const char *)text, tlen, der, sizeof der, &dlen) == 0, SEEDS[s]);
        if (dlen == 0 || tlen == 0) continue;

        /* DER: every truncation, extensions, every structural octet with a set of values */
        lim = dlen < 300 ? dlen : 300;
        for (i = 0; i < dlen; i += (i < 300 || dlen - i < 40) ? 1 : 97) fuzz_one(der, i);
        for (i = 1; i <= 4; i++) {
            memcpy(d2, der, dlen);
            memset(d2 + dlen, (int)(i * 0x55), i);
            fuzz_one(d2, dlen + i);
        }
        for (i = 0; i < dlen; i++) {
            if (i >= lim && i < dlen - 40) continue; /* middle of a long key: no structure there */
            for (j = 0; j < sizeof VALS; j++) {
                memcpy(d2, der, dlen);
                d2[i] = VALS[j];
                fuzz_one(d2, dlen);
            }
            memcpy(d2, der, dlen);
            d2[i] ^= 0x01;
            fuzz_one(d2, dlen);
            d2[i] ^= 0x21;
            fuzz_one(d2, dlen);
        }
        /* DER: random multi-octet mutations, insertions, deletions */
        for (it = 0; it < 6000; it++) {
            size_t n = dlen, nmut = 1 + rnd() % 3, pos;
            memcpy(d2, der, dlen);
            for (j = 0; j < nmut; j++) {
                pos = rnd() % (rnd() % 4 ? (lim < 48 ? lim : 48) : n) % n; /* mostly in the header area */
                switch (rnd() % 4) {
                case 0: d2[pos] = (uint8_t)rnd(); break;
                case 1: d2[pos] ^= (uint8_t)(1u << (rnd() % 8)); break;
                case 2: memmove(d2 + pos, d2 + pos + 1, n - pos - 1); n--; break; /* delete */
                default: memmove(d2 + pos + 1, d2 + pos, n - pos); d2[pos] = (uint8_t)rnd(); n++; break; /* insert */
                }
                if (n < 2) break;
            }
            fuzz_one(d2, n);
        }
        /* PEM text: truncations and character mutations */
        for (i = 0; i < tlen; i += tlen < 400 ? 1 : 13) fuzz_pem(text, i, label);
        for (it = 0; it < 3000; it++) {
            size_t n = tlen, pos = rnd() % tlen;
            copy_checked(t2, sizeof t2, text, tlen);
            switch (rnd() % 5) {
            case 0: t2[pos] = (unsigned char)rnd(); break;
            case 1: t2[pos] = (unsigned char)"=-\n\r \tA/+_*"[rnd() % 11]; break;
            case 2: /* delete one character */
                for (i = pos; i + 1 < n; i++) t2[i] = t2[i + 1];
                n--;
                break;
            case 3: /* insert one character; t2 has 8 octets more than text can fill */
                if (n + 1 > sizeof t2) break;
                for (i = n; i > pos; i--) t2[i] = t2[i - 1];
                t2[pos] = (unsigned char)"=-\n A"[rnd() % 5];
                n++;
                break;
            default: t2[pos] ^= (unsigned char)(1u << (rnd() % 8)); break;
            }
            fuzz_pem(t2, n, label);
        }
    }
    /* random octets and random TLV soup */
    for (it = 0; it < 30000; it++) {
        size_t n = rnd() % 64;
        for (i = 0; i < n; i++) d2[i] = (it & 1) ? (uint8_t)rnd() : VALS[rnd() % sizeof VALS];
        fuzz_one(d2, n);
    }
    printf("  fuzz: %lu inputs, %lu accepted (each accepted input re-encodes to itself)\n", n_fuzz, n_fuzz_ok);
    CHECK(n_fuzz > 50000);
}

/* ---------------------------------------------------------------- import checks */

#if defined(NC_KEYS_TEST_MLKEM) || defined(NC_KEYS_TEST_MLDSA) || defined(NC_KEYS_TEST_SLHDSA)
static int rng_fail(uint8_t *buf, size_t n)
{
    (void)buf; (void)n;
    return 1;
}
#endif

static void t_import(void)
{
#ifdef NC_KEYS_TEST_MLKEM
    {
        static unsigned char text[MAXFILE];
        static uint8_t der[MAXFILE], pk[1568], sk[3168];
        nc_keys_private k, k2;
        size_t tlen, dlen;
        tlen = read_file("rfc9935/mlkem_768_expanded.pem", text, sizeof text);
        CHECK(tlen != (size_t)-1 && nc_keys_pem_decode(NC_KEYS_PEM_PRIVATE, (const char *)text, tlen, der, sizeof der, &dlen) == 0);
        CHECK(nc_keys_pkcs8_decode(der, dlen, &k) == 0);
        /* the pairwise test of an expanded-only key draws randomness: failure is passed on */
        nc_randombytes_set_hook(rng_fail);
        memset(pk, 0xaa, sizeof pk);
        memset(sk, 0xaa, sizeof sk);
        CHECK(nc_keys_mlkem_import(&k, pk, sk) == NC_KEYS_ERR_RNG && pk[0] == 0 && sk[0] == 0 && sk[2399] == 0);
        nc_randombytes_set_hook(NULL);
        CHECK(nc_keys_mlkem_import(&k, pk, sk) == 0 && memcmp(sk, k.key, 2400) == 0);
        CHECK(nc_keys_mlkem_import(&k, NULL, NULL) == 0);
        CHECK(nc_keys_mlkem_import(NULL, pk, sk) == NC_KEYS_ERR_ARG);
        k2 = k; k2.alg = NC_KEYS_ALG_MLDSA_44;
        CHECK(nc_keys_mlkem_import(&k2, pk, sk) == NC_KEYS_ERR_ARG);
        k2 = k; k2.alg = NC_KEYS_ALG_MLKEM_512;
        CHECK(nc_keys_mlkem_import(&k2, pk, sk) == NC_KEYS_ERR_LENGTH);
        k2 = k; k2.form = NC_KEYS_FORM_RAW;
        CHECK(nc_keys_mlkem_import(&k2, pk, sk) == NC_KEYS_ERR_ARG);
        k2 = k; k2.form = NC_KEYS_FORM_BOTH; /* seed pointer missing */
        CHECK(nc_keys_mlkem_import(&k2, pk, sk) == NC_KEYS_ERR_ARG);
    }
#endif
#ifdef NC_KEYS_TEST_MLDSA
    {
        nc_keys_private k;
        uint8_t pk[2592];
        memset(&k, 0, sizeof k);
        CHECK(nc_keys_mldsa_import(NULL, pk, NULL) == NC_KEYS_ERR_ARG);
        k.alg = NC_KEYS_ALG_MLKEM_512;
        CHECK(nc_keys_mldsa_import(&k, pk, NULL) == NC_KEYS_ERR_ARG);
        k.alg = NC_KEYS_ALG_MLDSA_65; k.form = NC_KEYS_FORM_SEED; k.seed = pk; k.seed_len = 31;
        CHECK(nc_keys_mldsa_import(&k, pk, NULL) == NC_KEYS_ERR_LENGTH);
    }
#endif
#ifdef NC_KEYS_TEST_SLHDSA
    {
        nc_keys_private k;
        uint8_t pk[64];
        memset(&k, 0, sizeof k);
        CHECK(nc_keys_slhdsa_import(NULL, pk, NULL) == NC_KEYS_ERR_ARG);
        k.alg = NC_KEYS_ALG_SLHDSA_SHAKE_128F; k.form = NC_KEYS_FORM_RAW; k.key = pk; k.key_len = 63;
        CHECK(nc_keys_slhdsa_import(&k, pk, NULL) == NC_KEYS_ERR_LENGTH);
        k.form = NC_KEYS_FORM_SEED;
        CHECK(nc_keys_slhdsa_import(&k, pk, NULL) == NC_KEYS_ERR_ARG);
    }
#endif
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    t_alg();
    t_der();
    t_pem();
    t_vectors();
    t_rfc8410_ed25519();
    t_roundtrip();
    t_raw();
    t_fuzz();
    t_import();
    printf("keys: %u vector files, %u private keys run through a scheme import check (", n_vec, n_import);
#ifdef NC_KEYS_TEST_MLKEM
    printf("mlkem ");
#endif
#ifdef NC_KEYS_TEST_MLDSA
    printf("mldsa ");
#endif
#ifdef NC_KEYS_TEST_SLHDSA
    printf("slhdsa ");
#endif
    printf("), %ld checks, %d failed\n", checks, fails);
    if (fails) return 1;
    printf("keys: OK\n");
    return 0;
}
