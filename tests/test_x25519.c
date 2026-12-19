/* libnewciphers - tests of nc_x25519 (X25519, RFC 7748).
 *
 * Working directory: tests/kat/x25519 (set by CTest). Vector files (see README.md there):
 *   rfc7748.txt                       RFC 7748 Sec. 5.2 (two vectors, iterated test) and 6.1 (DH)
 *   wycheproof_x25519_test.json       Project Wycheproof, all 518 cases, unchanged upstream file
 *   crosscheck_selfgenerated.txt      self-generated C / Rust / Python agreement data (NOT standard)
 *
 * The 1,000,000-iteration test of RFC 7748 Sec. 5.2 runs only with NC_FULL_KAT=1 in the
 * environment (1 and 1,000 iterations always run).
 *
 * The same source is built twice: test_x25519 against the library (64-bit field code where the
 * compiler has unsigned __int128) and test_x25519_fe32 with the 32-bit field code forced.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_x25519.h"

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

/* Value of a hexadecimal digit, -1 for every other character. The result is the position in
 * the digit string, so it is 0..15 whatever the input is (no arithmetic on the character). */
static int hex_digit(int c)
{
    static const char LOWER[] = "0123456789abcdef", UPPER[] = "0123456789ABCDEF";
    int i;
    for (i = 0; i < 16; i++)
        if (c == LOWER[i] || c == UPPER[i]) return i;
    return -1;
}

/* Decode exactly 64 hex digits at s into out[32]; returns 0 on success. */
static int hex32(const char *s, uint8_t out[32])
{
    int i;
    for (i = 0; i < 32; i++) {
        int hi = hex_digit((unsigned char)s[2 * i]), lo;
        if (hi < 0) return -1;
        lo = hex_digit((unsigned char)s[2 * i + 1]);
        if (lo < 0) return -1;
        out[i] = (uint8_t)(hi * 16 + lo);
    }
    return hex_digit((unsigned char)s[64]) >= 0 ? -1 : 0; /* not longer than 64 digits */
}

/* Does s hold n fields of 64 characters, separated by one blank each? To be checked before the
 * fields are decoded at fixed offsets: a short line must not make hex32 read past its end. */
static int has_fields(const char *s, int n)
{
    int i;
    if (strlen(s) < (size_t)n * 65 - 1) return 0;
    for (i = 1; i < n; i++)
        if (s[i * 65 - 1] != ' ') return 0;
    return 1;
}

static int is_zero32(const uint8_t *p)
{
    int i, acc = 0;
    for (i = 0; i < 32; i++) acc |= p[i];
    return acc == 0;
}

/* ---- RFC 7748 ---- */

static void iterate(uint8_t k[32], long from, long to, uint8_t u[32])
{
    long i;
    uint8_t r[32];
    for (i = from; i < to; i++) {
        CHECK(nc_x25519_scalarmult(r, k, u) == NC_OK, "iterate: scalarmult failed");
        memcpy(u, k, 32);
        memcpy(k, r, 32);
    }
}

static void test_rfc7748(void)
{
    FILE *f = fopen("rfc7748.txt", "r");
    char line[512];
    int n_sm = 0, n_it = 0, n_dh = 0, n_skipped = 0;
    const char *full = getenv("NC_FULL_KAT");
    int run_full = full != NULL && strcmp(full, "1") == 0;
    uint8_t ik[32] = {9}, iu[32] = {9};
    long idone = 0;

    if (f == NULL) {
        CHECK(0, "cannot open rfc7748.txt");
        return;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        if (strncmp(line, "scalarmult ", 11) == 0) {
            uint8_t k[32], u[32], want[32], got[32], inplace[32];
            if (!has_fields(line + 11, 3) || hex32(line + 11, k) || hex32(line + 11 + 65, u) ||
                hex32(line + 11 + 130, want)) {
                CHECK(0, "rfc7748.txt: bad scalarmult line");
                continue;
            }
            CHECK(nc_x25519_scalarmult(got, k, u) == NC_OK && memcmp(got, want, 32) == 0,
                  "RFC 7748 5.2 scalarmult vector %d", n_sm + 1);
            CHECK(nc_x25519_shared_secret(got, k, u) == NC_OK && memcmp(got, want, 32) == 0,
                  "RFC 7748 5.2 vector %d through shared_secret", n_sm + 1);
            CHECK(nc_x25519_shared_secret_raw(got, k, u) == NC_OK && memcmp(got, want, 32) == 0,
                  "RFC 7748 5.2 vector %d through shared_secret_raw", n_sm + 1);
            memcpy(inplace, k, 32); /* output over the scalar */
            CHECK(nc_x25519_scalarmult(inplace, inplace, u) == NC_OK && memcmp(inplace, want, 32) == 0,
                  "in place over scalar, vector %d", n_sm + 1);
            memcpy(inplace, u, 32); /* output over the u-coordinate */
            CHECK(nc_x25519_scalarmult(inplace, k, inplace) == NC_OK && memcmp(inplace, want, 32) == 0,
                  "in place over u, vector %d", n_sm + 1);
            n_sm++;
        } else if (strncmp(line, "iterate ", 8) == 0) {
            char *end;
            long count = strtol(line + 8, &end, 10);
            uint8_t want[32];
            if (count <= 0 || *end != ' ' || hex32(end + 1, want) || count < idone) {
                CHECK(0, "rfc7748.txt: bad iterate line");
                continue;
            }
            if (count > 1000 && !run_full) {
                n_skipped++;
                continue;
            }
            iterate(ik, idone, count, iu); /* lines are in ascending order: continue the chain */
            idone = count;
            CHECK(memcmp(ik, want, 32) == 0, "RFC 7748 5.2 iterated test, %ld iterations", count);
            n_it++;
        } else if (strncmp(line, "dh ", 3) == 0) {
            uint8_t a[32], A[32], b[32], B[32], K[32], got[32];
            if (!has_fields(line + 3, 5) || hex32(line + 3, a) || hex32(line + 3 + 65, A) || hex32(line + 3 + 130, b) ||
                hex32(line + 3 + 195, B) || hex32(line + 3 + 260, K)) {
                CHECK(0, "rfc7748.txt: bad dh line");
                continue;
            }
            CHECK(nc_x25519_public_from_private(got, a) == NC_OK && memcmp(got, A, 32) == 0, "6.1 Alice public");
            CHECK(nc_x25519_public_from_private(got, b) == NC_OK && memcmp(got, B, 32) == 0, "6.1 Bob public");
            CHECK(nc_x25519_shared_secret(got, a, B) == NC_OK && memcmp(got, K, 32) == 0, "6.1 K (Alice)");
            CHECK(nc_x25519_shared_secret(got, b, A) == NC_OK && memcmp(got, K, 32) == 0, "6.1 K (Bob)");
            CHECK(nc_x25519_shared_secret_raw(got, a, B) == NC_OK && memcmp(got, K, 32) == 0, "6.1 K raw (Alice)");
            CHECK(nc_x25519_shared_secret_raw(got, b, A) == NC_OK && memcmp(got, K, 32) == 0, "6.1 K raw (Bob)");
            n_dh++;
        }
    }
    fclose(f);
    CHECK(n_sm == 2, "expected 2 scalarmult vectors, found %d", n_sm);
    CHECK(n_it + n_skipped == 3 && n_it >= 2, "expected 3 iterate lines, ran %d, skipped %d", n_it, n_skipped);
    CHECK(n_dh == 1, "expected 1 dh vector, found %d", n_dh);
    printf("rfc7748: %d scalarmult, %d iterated (%ld iterations%s), %d dh\n", n_sm, n_it, idone,
           n_skipped ? "; 1,000,000 needs NC_FULL_KAT=1" : "", n_dh);
}

/* ---- Wycheproof ----
 * The upstream JSON is kept byte-identical; it has one key per line, which this scanner relies
 * on (it checks the number of cases against "numberOfTests", so a format change is noticed). */

typedef struct {
    int have; /* bit 0 tcId, 1 public, 2 private, 4 shared, 8 result */
    long tcid;
    uint8_t pub[32], priv[32], shared[32];
    int result_ok;  /* "valid" or "acceptable" */
    int flag_zero;  /* flag ZeroSharedSecret */
    int flag_lowo;  /* flag LowOrderPublic */
    int flag_nonc;  /* flag NonCanonicalPublic */
    int flag_twist; /* flag Twist */
} wp_case;

static int wp_total = 0, wp_zero = 0, wp_nonc = 0, wp_twist = 0, wp_lowo = 0;

static const char *wp_value(const char *line, const char *key)
{
    const char *p = strstr(line, key);
    if (p == NULL) return NULL;
    p = strchr(p + strlen(key), '"');
    return p == NULL ? NULL : p + 1;
}

static void wp_run(const wp_case *c)
{
    uint8_t got[32];
    int r, zero;
    if (c->have != 15) {
        CHECK(0, "wycheproof tcId %ld: incomplete case (%d)", c->tcid, c->have);
        return;
    }
    wp_total++;
    zero = is_zero32(c->shared);
    wp_zero += c->flag_zero;
    wp_nonc += c->flag_nonc;
    wp_twist += c->flag_twist;
    wp_lowo += c->flag_lowo;
    /* every case of this file has a defined result ("valid" or "acceptable": RFC 7748 defines
     * the output for every input); the flag says whether the result is the all-zero value */
    CHECK(c->result_ok, "tcId %ld: unexpected result class", c->tcid);
    CHECK(zero == c->flag_zero, "tcId %ld: ZeroSharedSecret flag and expected value disagree", c->tcid);

    memset(got, 0xA5, 32);
    r = nc_x25519_shared_secret_raw(got, c->priv, c->pub);
    CHECK(r == NC_OK && memcmp(got, c->shared, 32) == 0, "tcId %ld: shared_secret_raw", c->tcid);
    CHECK((nc_x25519_check_nonzero(got) == NC_OK) == !zero, "tcId %ld: check_nonzero", c->tcid);

    memset(got, 0xA5, 32);
    r = nc_x25519_scalarmult(got, c->priv, c->pub);
    CHECK(r == NC_OK && memcmp(got, c->shared, 32) == 0, "tcId %ld: scalarmult", c->tcid);

    memset(got, 0xA5, 32);
    r = nc_x25519_shared_secret(got, c->priv, c->pub);
    if (zero) {
        CHECK(r != NC_OK, "tcId %ld: shared_secret accepted an all-zero result", c->tcid);
        CHECK(is_zero32(got), "tcId %ld: output not wiped on rejection", c->tcid);
    } else {
        CHECK(r == NC_OK && memcmp(got, c->shared, 32) == 0, "tcId %ld: shared_secret", c->tcid);
    }
}

static void test_wycheproof(void)
{
    FILE *f = fopen("wycheproof_x25519_test.json", "r");
    static char line[4096];
    wp_case c;
    int in_case = 0, in_flags = 0;
    long declared = -1;
    const char *v;

    if (f == NULL) {
        CHECK(0, "cannot open wycheproof_x25519_test.json");
        return;
    }
    memset(&c, 0, sizeof c);
    while (fgets(line, sizeof line, f) != NULL) {
        if ((v = strstr(line, "\"numberOfTests\"")) != NULL) {
            v = strchr(v, ':');
            if (v != NULL) declared = strtol(v + 1, NULL, 10);
        } else if ((v = strstr(line, "\"tcId\"")) != NULL) {
            if (in_case) wp_run(&c);
            memset(&c, 0, sizeof c);
            in_case = 1;
            in_flags = 0;
            v = strchr(v, ':');
            c.tcid = v != NULL ? strtol(v + 1, NULL, 10) : -1;
            c.have |= 1;
        } else if (!in_case) {
            continue;
        } else if ((v = wp_value(line, "\"public\":")) != NULL) {
            if (hex32(v, c.pub) == 0) c.have |= 2;
        } else if ((v = wp_value(line, "\"private\":")) != NULL) {
            if (hex32(v, c.priv) == 0) c.have |= 4;
        } else if ((v = wp_value(line, "\"shared\":")) != NULL) {
            if (hex32(v, c.shared) == 0) c.have |= 8;
        } else if ((v = wp_value(line, "\"result\":")) != NULL) {
            c.result_ok = strncmp(v, "valid\"", 6) == 0 || strncmp(v, "acceptable\"", 11) == 0;
        } else if (strstr(line, "\"flags\"") != NULL) {
            in_flags = strchr(line, ']') == NULL;
        } else if (in_flags) {
            if (strstr(line, "\"ZeroSharedSecret\"") != NULL) c.flag_zero = 1;
            if (strstr(line, "\"LowOrderPublic\"") != NULL) c.flag_lowo = 1;
            if (strstr(line, "\"NonCanonicalPublic\"") != NULL) c.flag_nonc = 1;
            if (strstr(line, "\"Twist\"") != NULL) c.flag_twist = 1;
            if (strchr(line, ']') != NULL) in_flags = 0;
        }
    }
    if (in_case) wp_run(&c);
    fclose(f);
    CHECK(declared == 518 && wp_total == declared, "wycheproof: %d cases run, file declares %ld, expected 518",
          wp_total, declared);
    /* counts of the pinned upstream file: a scanner that misses flags fails here */
    CHECK(wp_zero == 31 && wp_lowo == 31 && wp_nonc == 19 && wp_twist == 221,
          "wycheproof flag counts: zero %d, low-order %d, non-canonical %d, twist %d", wp_zero, wp_lowo, wp_nonc,
          wp_twist);
    printf("wycheproof: %d cases (%d all-zero shared secret, %d non-canonical, %d twist)\n", wp_total, wp_zero,
           wp_nonc, wp_twist);
}

/* ---- self-generated cross-check data (C / Rust / Python agreement) ---- */

static void test_crosscheck(void)
{
    FILE *f = fopen("crosscheck_selfgenerated.txt", "r");
    char line[512];
    int n = 0, nzero = 0;

    if (f == NULL) {
        CHECK(0, "cannot open crosscheck_selfgenerated.txt");
        return;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        uint8_t k[32], u[32], want[32], got[32];
        const char *p;
        int r;
        if (strncmp(line, "xc ", 3) != 0) continue;
        p = strchr(line + 3, ' ');
        if (p == NULL || !has_fields(p + 1, 3) || hex32(p + 1, k) || hex32(p + 1 + 65, u) ||
            hex32(p + 1 + 130, want)) {
            CHECK(0, "crosscheck: bad line %d", n + 1);
            continue;
        }
        n++;
        CHECK(nc_x25519_scalarmult(got, k, u) == NC_OK && memcmp(got, want, 32) == 0, "crosscheck case %d", n);
        r = nc_x25519_shared_secret(got, k, u);
        if (is_zero32(want)) {
            nzero++;
            CHECK(r != NC_OK && is_zero32(got), "crosscheck case %d: all-zero result not rejected", n);
        } else {
            CHECK(r == NC_OK && memcmp(got, want, 32) == 0, "crosscheck case %d (checked)", n);
        }
    }
    fclose(f);
    CHECK(n == 924, "crosscheck: expected 924 cases, found %d", n);
    printf("crosscheck (self-generated): %d cases, %d with all-zero result\n", n, nzero);
}

/* ---- API behaviour ---- */

static uint64_t prng_state = 0x243F6A8885A308D3ULL;
static int test_rng(uint8_t *buf, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        prng_state ^= prng_state << 13;
        prng_state ^= prng_state >> 7;
        prng_state ^= prng_state << 17;
        buf[i] = (uint8_t)(prng_state >> 24);
    }
    return 0;
}
static int failing_rng(uint8_t *buf, size_t n)
{
    memset(buf, 0x5A, n); /* content after a failure must not be used */
    return 1;
}
static int ff_rng(uint8_t *buf, size_t n)
{
    memset(buf, 0xFF, n);
    return 0;
}

/* 2^255 - 19, little-endian */
static void p_bytes(uint8_t p[32])
{
    memset(p, 0xFF, 32);
    p[0] = 0xED;
    p[31] = 0x7F;
}

static void test_api(void)
{
    uint8_t pk[32], sk[32], pk2[32], sk2[32], s1[32], s2[32], t[32], u[32], k[32], p[32];
    int i, j;

    /* NULL arguments */
    CHECK(nc_x25519_keypair(NULL, sk) != NC_OK && nc_x25519_keypair(pk, NULL) != NC_OK, "keypair NULL");
    CHECK(nc_x25519_public_from_private(NULL, sk) != NC_OK && nc_x25519_public_from_private(pk, NULL) != NC_OK,
          "public_from_private NULL");
    memset(sk, 1, 32);
    memset(pk, 9, 32);
    CHECK(nc_x25519_shared_secret(NULL, sk, pk) != NC_OK && nc_x25519_shared_secret(s1, NULL, pk) != NC_OK &&
          nc_x25519_shared_secret(s1, sk, NULL) != NC_OK, "shared_secret NULL");
    CHECK(nc_x25519_shared_secret_raw(NULL, sk, pk) != NC_OK && nc_x25519_shared_secret_raw(s1, NULL, pk) != NC_OK &&
          nc_x25519_shared_secret_raw(s1, sk, NULL) != NC_OK, "shared_secret_raw NULL");
    CHECK(nc_x25519_scalarmult(NULL, sk, pk) != NC_OK && nc_x25519_scalarmult(s1, NULL, pk) != NC_OK &&
          nc_x25519_scalarmult(s1, sk, NULL) != NC_OK, "scalarmult NULL");
    CHECK(nc_x25519_check_nonzero(NULL) != NC_OK, "check_nonzero NULL");
    CHECK(nc_x25519_keypair(pk, pk) != NC_OK, "keypair with pk == sk must fail");

    /* check_nonzero: all zero, and every single bit */
    memset(t, 0, 32);
    CHECK(nc_x25519_check_nonzero(t) != NC_OK, "check_nonzero(0) must fail");
    for (i = 0; i < 256; i++) {
        memset(t, 0, 32);
        t[i >> 3] = (uint8_t)(1u << (i & 7));
        CHECK(nc_x25519_check_nonzero(t) == NC_OK, "check_nonzero bit %d", i);
    }
    memset(t, 0xFF, 32);
    CHECK(nc_x25519_check_nonzero(t) == NC_OK, "check_nonzero(ff..ff)");

    /* key generation: deterministic RNG; sk is the RNG output, unclamped */
    nc_randombytes_set_hook(ff_rng);
    CHECK(nc_x25519_keypair(pk, sk) == NC_OK, "keypair (ff rng)");
    memset(t, 0xFF, 32);
    CHECK(memcmp(sk, t, 32) == 0, "private key must be stored unclamped");
    nc_randombytes_set_hook(test_rng);
    for (i = 0; i < 32; i++) {
        uint8_t skc[32];
        CHECK(nc_x25519_keypair(pk, sk) == NC_OK && nc_x25519_keypair(pk2, sk2) == NC_OK, "keypair");
        CHECK(memcmp(sk, sk2, 32) != 0, "two key pairs must differ");
        CHECK(nc_x25519_public_from_private(t, sk) == NC_OK && memcmp(t, pk, 32) == 0, "pk = public_from_private(sk)");
        /* public_from_private = scalarmult by the base point 9 */
        memset(u, 0, 32);
        u[0] = 9;
        CHECK(nc_x25519_scalarmult(t, sk, u) == NC_OK && memcmp(t, pk, 32) == 0, "pk = X25519(sk, 9)");
        /* Diffie-Hellman round trip, all three functions */
        CHECK(nc_x25519_shared_secret(s1, sk, pk2) == NC_OK && nc_x25519_shared_secret(s2, sk2, pk) == NC_OK &&
              memcmp(s1, s2, 32) == 0 && !is_zero32(s1), "DH round trip %d", i);
        CHECK(nc_x25519_shared_secret_raw(t, sk, pk2) == NC_OK && memcmp(t, s1, 32) == 0, "raw = checked");
        /* a different private key gives a different secret */
        memcpy(skc, sk, 32);
        skc[(i * 5) % 32] ^= 0x10;
        CHECK(nc_x25519_shared_secret(t, skc, pk2) == NC_OK && memcmp(t, s1, 32) != 0, "modified private key");
        /* a different peer key gives a different secret */
        memcpy(t, pk2, 32);
        t[(i * 7) % 31] ^= 0x04;
        CHECK(nc_x25519_shared_secret_raw(t, sk, t) == NC_OK && memcmp(t, s1, 32) != 0, "modified peer key");
        /* the clamped bits of the private key do not matter (RFC 7748 Sec. 5) */
        memcpy(skc, sk, 32);
        skc[0] ^= 0x07;
        skc[31] ^= 0x80;
        CHECK(nc_x25519_shared_secret(t, skc, pk2) == NC_OK && memcmp(t, s1, 32) == 0, "clamped bits ignored");
        skc[31] ^= 0x40; /* bit 254 is forced to 1 */
        CHECK(nc_x25519_shared_secret(t, skc, pk2) == NC_OK && memcmp(t, s1, 32) == 0, "bit 254 forced");
        /* bit 255 of the peer key is ignored */
        memcpy(t, pk2, 32);
        t[31] ^= 0x80;
        CHECK(nc_x25519_shared_secret(t, sk, t) == NC_OK && memcmp(t, s1, 32) == 0, "bit 255 of u ignored");
        /* in place: output over the private key, output over the peer key */
        memcpy(t, sk, 32);
        CHECK(nc_x25519_shared_secret(t, t, pk2) == NC_OK && memcmp(t, s1, 32) == 0, "in place over sk");
        memcpy(t, sk, 32);
        CHECK(nc_x25519_public_from_private(t, t) == NC_OK && memcmp(t, pk, 32) == 0, "public_from_private in place");
    }

    /* RNG failure is passed on and leaves no key material behind */
    nc_randombytes_set_hook(failing_rng);
    memset(pk, 0xAA, 32);
    memset(sk, 0xAA, 32);
    CHECK(nc_x25519_keypair(pk, sk) != NC_OK, "keypair must fail when the RNG fails");
    CHECK(is_zero32(pk) && is_zero32(sk), "keypair must zero pk and sk after an RNG failure");
    nc_randombytes_set_hook(test_rng);

    /* non-canonical u-coordinates: u and u + p give the same result for u = 0..18, with and
     * without bit 255 (RFC 7748 Sec. 5: "process them as if they had been reduced") */
    p_bytes(p);
    test_rng(k, 32);
    for (i = 0; i < 19; i++) {
        memset(u, 0, 32);
        u[0] = (uint8_t)i;
        CHECK(nc_x25519_scalarmult(s1, k, u) == NC_OK, "canonical small u");
        memcpy(t, p, 32);
        t[0] = (uint8_t)(0xED + i); /* p + i: no carry, 0xED + 18 = 0xFF */
        CHECK(nc_x25519_scalarmult(s2, k, t) == NC_OK && memcmp(s1, s2, 32) == 0, "u = p + %d", i);
        t[31] |= 0x80;
        CHECK(nc_x25519_scalarmult(s2, k, t) == NC_OK && memcmp(s1, s2, 32) == 0, "u = p + %d + 2^255", i);
        /* the output is always canonical: below p, hence bit 255 clear */
        CHECK((s1[31] & 0x80) == 0, "output has bit 255 set");
    }

    /* low-order inputs 0, 1, p-1, p, p+1 (the others are in the Wycheproof file): checked
     * function fails and wipes, raw function returns zeros and succeeds */
    for (j = 0; j < 5; j++) {
        memset(u, 0, 32);
        if (j == 1) u[0] = 1;
        if (j >= 2) {
            memcpy(u, p, 32);
            u[0] = (uint8_t)(0xEC + (j - 2));
        }
        memset(s1, 0xAA, 32);
        CHECK(nc_x25519_shared_secret(s1, k, u) != NC_OK && is_zero32(s1), "low-order point %d rejected and wiped", j);
        memset(s1, 0xAA, 32);
        CHECK(nc_x25519_shared_secret_raw(s1, k, u) == NC_OK && is_zero32(s1), "low-order point %d raw", j);
        memset(s1, 0xAA, 32);
        CHECK(nc_x25519_scalarmult(s1, k, u) == NC_OK && is_zero32(s1), "low-order point %d scalarmult", j);
    }
    nc_randombytes_set_hook(NULL);

    /* system RNG: two key pairs differ and agree on a secret */
    CHECK(nc_x25519_keypair(pk, sk) == NC_OK && nc_x25519_keypair(pk2, sk2) == NC_OK && memcmp(sk, sk2, 32) != 0,
          "keypair with the system RNG");
    CHECK(nc_x25519_shared_secret(s1, sk, pk2) == NC_OK && nc_x25519_shared_secret(s2, sk2, pk) == NC_OK &&
          memcmp(s1, s2, 32) == 0, "DH with the system RNG");
    printf("api: ok\n");
}

int main(void)
{
    test_rfc7748();
    test_wycheproof();
    test_crosscheck();
    test_api();
    if (failures) {
        printf("x25519: %d of %ld checks FAILED\n", failures, checks);
        return 1;
    }
    printf("x25519: all %ld checks passed\n", checks);
    return 0;
}
