/* libnewciphers - tests of nc_ed25519 (Ed25519, Ed25519ctx, Ed25519ph; RFC 8032).
 *
 * Working directory: tests/kat/ed25519 (set by CTest). Vector files (see README.md there):
 *   rfc8032.txt                          RFC 8032 Sec. 7.1, 7.2, 7.3 (all 10 vectors)
 *   wycheproof_ed25519_test.json         Project Wycheproof, all 210 cases, unchanged upstream file
 *   wycheproof_acceptable_verdicts.txt   verdict (libsodium) for its 29 "acceptable" cases
 *   speccheck.txt                        the 12 cases of ed25519-speccheck ("Taming the many EdDSAs")
 *   edge_oracle.txt                      crafted edge inputs, verdicts from libsodium
 *   crosscheck_openssl.txt               key pairs and signatures made by OpenSSL
 * No expected value in these files was produced by libnewciphers.
 *
 * The same source is built twice: test_ed25519 against the library (64-bit field code where
 * the compiler has unsigned __int128) and test_ed25519_fe32 with the 32-bit field code forced.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_ed25519.h"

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

#define MAXMSG 2048
#define LINEMAX 8192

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

/* Decode the hex string that starts at s and ends at the first character that is not a hex
 * digit, into out[cap]. A single "-" is the empty string. Returns the number of bytes, or -1
 * (odd number of digits, more than cap bytes). *end is set to the first character behind it. */
static long hex_field(const char *s, uint8_t *out, size_t cap, const char **end)
{
    size_t n = 0;
    if (s[0] == '-' && hex_digit((unsigned char)s[1]) < 0) {
        if (end != NULL) *end = s + 1;
        return 0;
    }
    for (;;) {
        int hi = hex_digit((unsigned char)s[0]), lo;
        if (hi < 0) break;
        lo = hex_digit((unsigned char)s[1]);
        if (lo < 0 || n >= cap) return -1;
        out[n++] = (uint8_t)(hi * 16 + lo);
        s += 2;
    }
    if (end != NULL) *end = s;
    return (long)n;
}

/* The next blank-separated field of a line: skips blanks, returns NULL at the end of line. */
static const char *next_field(const char *s)
{
    while (*s == ' ') s++;
    return (*s == '\0' || *s == '\n' || *s == '\r' || *s == '#') ? NULL : s;
}

/* Parse "<hex> <hex> ..." into the given buffers; lens[i] receives the length. want[i] >= 0
 * demands that exact length. Returns 0 on success; *rest points behind the last field. */
static int parse_fields(const char *s, int nf, uint8_t **bufs, const size_t *caps, const long *want,
                        long *lens, const char **rest)
{
    int i;
    for (i = 0; i < nf; i++) {
        const char *e;
        s = next_field(s);
        if (s == NULL) return -1;
        lens[i] = hex_field(s, bufs[i], caps[i], &e);
        if (lens[i] < 0 || (want[i] >= 0 && lens[i] != want[i])) return -1;
        if (*e != ' ' && *e != '\n' && *e != '\r' && *e != '\0') return -1;
        s = e;
    }
    *rest = s;
    return 0;
}

static int is_zero(const uint8_t *p, size_t n)
{
    size_t i;
    int acc = 0;
    for (i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

/* ---- RFC 8032 Sec. 7.1 - 7.3 ---- */

static void test_rfc8032(void)
{
    FILE *f = fopen("rfc8032.txt", "r");
    static char line[LINEMAX];
    static uint8_t msg[MAXMSG];
    int n_pure = 0, n_ctx = 0, n_ph = 0, n_1023 = 0, n_64 = 0;

    if (f == NULL) {
        CHECK(0, "cannot open rfc8032.txt");
        return;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        uint8_t sk[32], pk[32], ctx[255], sig[64], got[64], gpk[32], gsk[32];
        uint8_t *bufs[5];
        size_t caps[5] = {32, 32, MAXMSG, 255, 64}, sl = 0, mlen, clen;
        long want[5] = {32, 32, -1, -1, 64}, lens[5];
        const char *p, *rest;
        int kind, r, v;

        if (line[0] == '#' || line[0] == '\n') continue;
        if (strncmp(line, "ed25519ctx ", 11) == 0) { kind = 0; p = line + 11; }
        else if (strncmp(line, "ed25519ph ", 10) == 0) { kind = 1; p = line + 10; }
        else if (strncmp(line, "ed25519 ", 8) == 0) { kind = -1; p = line + 8; }
        else { CHECK(0, "rfc8032: unknown line"); continue; }
        bufs[0] = sk; bufs[1] = pk; bufs[2] = msg; bufs[3] = ctx; bufs[4] = sig;
        if (parse_fields(p, 5, bufs, caps, want, lens, &rest) != 0) {
            CHECK(0, "rfc8032: bad line");
            continue;
        }
        mlen = (size_t)lens[2];
        clen = (size_t)lens[3];

        /* key generation from the seed */
        memset(gpk, 0xA5, 32);
        CHECK(nc_ed25519_public_from_private(gpk, sk) == NC_OK && memcmp(gpk, pk, 32) == 0, "rfc8032: public key");
        memset(gpk, 0xA5, 32);
        CHECK(nc_ed25519_keypair_derand(gpk, gsk, sk) == NC_OK && memcmp(gpk, pk, 32) == 0 &&
              memcmp(gsk, sk, 32) == 0, "rfc8032: keypair_derand");

        memset(got, 0xA5, 64);
        if (kind == -1) {
            CHECK(clen == 0, "rfc8032: Ed25519 vector with a context");
            r = nc_ed25519_sign(got, &sl, msg, mlen, sk);
            v = nc_ed25519_verify(sig, 64, msg, mlen, pk);
            n_pure++;
            if (mlen == 1023) n_1023++;
            if (mlen == 64) n_64++;
            /* the other variants must not accept a pure signature */
            CHECK(nc_ed25519_verify_ph(sig, 64, msg, mlen, NULL, 0, pk) != NC_OK, "rfc8032: pure accepted as ph");
            CHECK(nc_ed25519_verify_ctx(sig, 64, msg, mlen, (const uint8_t *)"a", 1, pk) != NC_OK,
                  "rfc8032: pure accepted as ctx");
        } else if (kind == 0) {
            r = nc_ed25519_sign_ctx(got, &sl, msg, mlen, ctx, clen, sk);
            v = nc_ed25519_verify_ctx(sig, 64, msg, mlen, ctx, clen, pk);
            n_ctx++;
            CHECK(nc_ed25519_verify(sig, 64, msg, mlen, pk) != NC_OK, "rfc8032: ctx accepted as pure");
            CHECK(nc_ed25519_verify_ph(sig, 64, msg, mlen, ctx, clen, pk) != NC_OK, "rfc8032: ctx accepted as ph");
            ctx[0] ^= 1;
            CHECK(nc_ed25519_verify_ctx(sig, 64, msg, mlen, ctx, clen, pk) != NC_OK, "rfc8032: other context");
            ctx[0] ^= 1;
            if (clen > 1)
                CHECK(nc_ed25519_verify_ctx(sig, 64, msg, mlen, ctx, clen - 1, pk) != NC_OK, "rfc8032: shorter context");
        } else {
            r = nc_ed25519_sign_ph(got, &sl, msg, mlen, ctx, clen, sk);
            v = nc_ed25519_verify_ph(sig, 64, msg, mlen, ctx, clen, pk);
            n_ph++;
            CHECK(nc_ed25519_verify(sig, 64, msg, mlen, pk) != NC_OK, "rfc8032: ph accepted as pure");
            CHECK(nc_ed25519_verify_ph(sig, 64, msg, mlen, (const uint8_t *)"a", 1, pk) != NC_OK,
                  "rfc8032: ph with another context");
        }
        CHECK(r == NC_OK && sl == 64 && memcmp(got, sig, 64) == 0, "rfc8032: signature (kind %d, mlen %lu)", kind,
              (unsigned long)mlen);
        CHECK(v == NC_OK, "rfc8032: verify (kind %d, mlen %lu)", kind, (unsigned long)mlen);
        if (kind == -1 && mlen > 0) {
            msg[mlen / 2] ^= 0x20;
            CHECK(nc_ed25519_verify(sig, 64, msg, mlen, pk) != NC_OK, "rfc8032: modified message accepted");
            msg[mlen / 2] ^= 0x20;
            CHECK(nc_ed25519_verify(sig, 64, msg, mlen - 1, pk) != NC_OK, "rfc8032: truncated message accepted");
        }
    }
    fclose(f);
    CHECK(n_pure == 5 && n_ctx == 4 && n_ph == 1, "rfc8032: expected 5 + 4 + 1 vectors, found %d + %d + %d", n_pure,
          n_ctx, n_ph);
    CHECK(n_1023 == 1 && n_64 == 1, "rfc8032: the 1023-byte and the SHA(abc) vector must be present");
    printf("rfc8032: %d Ed25519, %d Ed25519ctx, %d Ed25519ph\n", n_pure, n_ctx, n_ph);
}

/* ---- Wycheproof ----
 * The upstream JSON is kept byte-identical; it has one key per line, which this scanner relies
 * on (it checks the number of cases against "numberOfTests" and the number of cases per result
 * class, so a format change is noticed). */

#define WP_MAXID 256
static signed char wp_verdict[WP_MAXID]; /* for "acceptable" cases: 1 accept, 0 reject, -1 unknown */

static int load_acceptable(void)
{
    FILE *f = fopen("wycheproof_acceptable_verdicts.txt", "r");
    char line[256];
    int n = 0, n_acc = 0;
    memset(wp_verdict, -1, sizeof wp_verdict);
    if (f == NULL) return -1;
    while (fgets(line, sizeof line, f) != NULL) {
        char *e;
        long id;
        if (line[0] == '#' || line[0] == '\n') continue;
        id = strtol(line, &e, 10);
        if (id <= 0 || id >= WP_MAXID || *e != ' ') { n = -1000; break; }
        if (strncmp(e + 1, "accept ", 7) == 0) { wp_verdict[id] = 1; n_acc++; }
        else if (strncmp(e + 1, "reject ", 7) == 0) wp_verdict[id] = 0;
        else { n = -1000; break; }
        n++;
    }
    fclose(f);
    return (n == 29 && n_acc == 21) ? 0 : -1;
}

typedef struct {
    int have; /* bit 0 tcId, 1 msg, 2 sig, 3 result */
    long tcid;
    size_t mlen, slen;
    uint8_t msg[MAXMSG], sig[160];
    int result; /* 0 invalid, 1 valid, 2 acceptable */
} wp_case;

static int wp_total = 0, wp_valid = 0, wp_invalid = 0, wp_acceptable = 0, wp_acc_accept = 0, wp_groups = 0;

static const char *wp_value(const char *line, const char *key)
{
    const char *p = strstr(line, key);
    if (p == NULL) return NULL;
    p = strchr(p + strlen(key), '"');
    return p == NULL ? NULL : p + 1;
}

static void wp_run(const wp_case *c, const uint8_t pk[32], int have_pk)
{
    int r, want;
    if (c->have != 15 || !have_pk) {
        CHECK(0, "wycheproof tcId %ld: incomplete case (%d)", c->tcid, c->have);
        return;
    }
    wp_total++;
    if (c->result == 1) { wp_valid++; want = 1; }
    else if (c->result == 0) { wp_invalid++; want = 0; }
    else {
        wp_acceptable++;
        if (c->tcid <= 0 || c->tcid >= WP_MAXID || wp_verdict[c->tcid] < 0) {
            CHECK(0, "wycheproof tcId %ld: acceptable case without a verdict", c->tcid);
            return;
        }
        want = wp_verdict[c->tcid];
        wp_acc_accept += want;
    }
    r = nc_ed25519_verify(c->sig, c->slen, c->msg, c->mlen, pk);
    CHECK((r == NC_OK) == want, "wycheproof tcId %ld: verify returned %d, expected %s", c->tcid, r,
          want ? "accept" : "reject");
}

static void test_wycheproof(void)
{
    FILE *f = fopen("wycheproof_ed25519_test.json", "r");
    static char line[LINEMAX];
    static wp_case c;
    uint8_t pk[32];
    int in_case = 0, have_pk = 0;
    long declared = -1, n;
    const char *v, *e;

    CHECK(load_acceptable() == 0, "wycheproof_acceptable_verdicts.txt: missing or not 29 verdicts (21 accept)");
    if (f == NULL) {
        CHECK(0, "cannot open wycheproof_ed25519_test.json");
        return;
    }
    memset(&c, 0, sizeof c);
    while (fgets(line, sizeof line, f) != NULL) {
        if ((v = strstr(line, "\"numberOfTests\"")) != NULL) {
            v = strchr(v, ':');
            if (v != NULL) declared = strtol(v + 1, NULL, 10);
        } else if ((v = wp_value(line, "\"pk\":")) != NULL) {
            /* a new group: the last case of the previous group belongs to the previous key */
            if (in_case) wp_run(&c, pk, have_pk);
            in_case = 0;
            have_pk = hex_field(v, pk, 32, &e) == 32 && *e == '"';
            wp_groups++;
        } else if ((v = strstr(line, "\"tcId\"")) != NULL) {
            if (in_case) wp_run(&c, pk, have_pk);
            memset(&c, 0, sizeof c);
            in_case = 1;
            v = strchr(v, ':');
            c.tcid = v != NULL ? strtol(v + 1, NULL, 10) : -1;
            c.have |= 1;
        } else if (!in_case) {
            continue;
        } else if ((v = wp_value(line, "\"msg\":")) != NULL) {
            n = hex_field(v, c.msg, sizeof c.msg, &e);
            if (n >= 0 && *e == '"') { c.mlen = (size_t)n; c.have |= 2; }
        } else if ((v = wp_value(line, "\"sig\":")) != NULL) {
            n = hex_field(v, c.sig, sizeof c.sig, &e);
            if (n >= 0 && *e == '"') { c.slen = (size_t)n; c.have |= 4; }
        } else if ((v = wp_value(line, "\"result\":")) != NULL) {
            if (strncmp(v, "valid\"", 6) == 0) { c.result = 1; c.have |= 8; }
            else if (strncmp(v, "invalid\"", 8) == 0) { c.result = 0; c.have |= 8; }
            else if (strncmp(v, "acceptable\"", 11) == 0) { c.result = 2; c.have |= 8; }
        }
    }
    if (in_case) wp_run(&c, pk, have_pk);
    fclose(f);
    CHECK(declared == 210 && wp_total == declared, "wycheproof: %d cases run, file declares %ld, expected 210",
          wp_total, declared);
    /* counts of the pinned upstream file: a scanner that misses fields fails here */
    CHECK(wp_groups == 111 && wp_valid == 117 && wp_invalid == 64 && wp_acceptable == 29 && wp_acc_accept == 21,
          "wycheproof counts: %d groups, %d valid, %d invalid, %d acceptable (%d accepted)", wp_groups, wp_valid,
          wp_invalid, wp_acceptable, wp_acc_accept);
    printf("wycheproof: %d cases in %d groups (%d valid, %d invalid, %d acceptable: %d accepted, %d rejected)\n",
           wp_total, wp_groups, wp_valid, wp_invalid, wp_acceptable, wp_acc_accept, wp_acceptable - wp_acc_accept);
}

/* ---- "verify" files: speccheck.txt and edge_oracle.txt ----
 * verify <public key> <message> <signature> <accept|reject> <openssl verdict> # note */

static void test_verify_file(const char *name, int want_cases, int want_accept)
{
    FILE *f = fopen(name, "r");
    static char line[LINEMAX];
    static uint8_t msg[MAXMSG];
    int n = 0, n_acc = 0;

    if (f == NULL) {
        CHECK(0, "cannot open %s", name);
        return;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        uint8_t pk[32], sig[64];
        uint8_t *bufs[3];
        size_t caps[3] = {32, MAXMSG, 64};
        long want[3] = {32, -1, 64}, lens[3];
        const char *rest;
        int accept, r;

        if (strncmp(line, "verify ", 7) != 0) continue;
        bufs[0] = pk; bufs[1] = msg; bufs[2] = sig;
        if (parse_fields(line + 7, 3, bufs, caps, want, lens, &rest) != 0 || (rest = next_field(rest)) == NULL) {
            CHECK(0, "%s: bad line %d", name, n + 1);
            continue;
        }
        if (strncmp(rest, "accept ", 7) == 0) accept = 1;
        else if (strncmp(rest, "reject ", 7) == 0) accept = 0;
        else { CHECK(0, "%s: bad verdict in line %d", name, n + 1); continue; }
        n++;
        n_acc += accept;
        r = nc_ed25519_verify(sig, 64, msg, (size_t)lens[1], pk);
        CHECK((r == NC_OK) == accept, "%s case %d: verify returned %d, expected %s", name, n, r,
              accept ? "accept" : "reject");
    }
    fclose(f);
    CHECK(n == want_cases && n_acc == want_accept, "%s: expected %d cases (%d accepted), found %d (%d)", name,
          want_cases, want_accept, n, n_acc);
    printf("%s: %d cases (%d accept, %d reject)\n", name, n, n_acc, n - n_acc);
}

/* ---- key pairs and signatures made by OpenSSL ---- */

static void test_crosscheck(void)
{
    FILE *f = fopen("crosscheck_openssl.txt", "r");
    static char line[LINEMAX];
    static uint8_t msg[MAXMSG];
    int n = 0;

    if (f == NULL) {
        CHECK(0, "cannot open crosscheck_openssl.txt");
        return;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        uint8_t seed[32], pk[32], sig[64], got[64], gpk[32];
        uint8_t *bufs[4];
        size_t caps[4] = {32, 32, MAXMSG, 64}, sl = 0;
        long want[4] = {32, 32, -1, 64}, lens[4];
        const char *rest;

        if (strncmp(line, "sign ", 5) != 0) continue;
        bufs[0] = seed; bufs[1] = pk; bufs[2] = msg; bufs[3] = sig;
        if (parse_fields(line + 5, 4, bufs, caps, want, lens, &rest) != 0) {
            CHECK(0, "crosscheck: bad line %d", n + 1);
            continue;
        }
        n++;
        CHECK(nc_ed25519_public_from_private(gpk, seed) == NC_OK && memcmp(gpk, pk, 32) == 0,
              "crosscheck case %d: public key", n);
        CHECK(nc_ed25519_sign(got, &sl, msg, (size_t)lens[2], seed) == NC_OK && sl == 64 &&
              memcmp(got, sig, 64) == 0, "crosscheck case %d: signature", n);
        CHECK(nc_ed25519_verify(sig, 64, msg, (size_t)lens[2], pk) == NC_OK, "crosscheck case %d: verify", n);
    }
    fclose(f);
    CHECK(n == 212, "crosscheck: expected 212 cases, found %d", n);
    printf("crosscheck (OpenSSL): %d cases\n", n);
}

/* ---- RFC 8410 Sec. 10: the example key pair (private key of Sec. 10.3, public key of
 * Sec. 10.1 and of the second example of Sec. 10.3), typed in from the RFC text. nc_keys
 * decodes these keys from the PEM files (tests/test_keys.c) without any arithmetic; that the
 * two belong together is checked here. ---- */

static void test_rfc8410_pair(void)
{
    static const uint8_t SEED[32] = {0xD4, 0xEE, 0x72, 0xDB, 0xF9, 0x13, 0x58, 0x4A, 0xD5, 0xB6, 0xD8,
                                     0xF1, 0xF7, 0x69, 0xF8, 0xAD, 0x3A, 0xFE, 0x7C, 0x28, 0xCB, 0xF1,
                                     0xD4, 0xFB, 0xE0, 0x97, 0xA8, 0x8F, 0x44, 0x75, 0x58, 0x42};
    static const uint8_t PUB[32] = {0x19, 0xBF, 0x44, 0x09, 0x69, 0x84, 0xCD, 0xFE, 0x85, 0x41, 0xBA,
                                    0xC1, 0x67, 0xDC, 0x3B, 0x96, 0xC8, 0x50, 0x86, 0xAA, 0x30, 0xB6,
                                    0xB6, 0xCB, 0x0C, 0x5C, 0x38, 0xAD, 0x70, 0x31, 0x66, 0xE1};
    uint8_t pk[32], sig[64];
    size_t sl = 0;
    CHECK(nc_ed25519_public_from_private(pk, SEED) == NC_OK && memcmp(pk, PUB, 32) == 0, "rfc8410: key pair");
    CHECK(nc_ed25519_sign(sig, &sl, PUB, 32, SEED) == NC_OK && nc_ed25519_verify(sig, sl, PUB, 32, PUB) == NC_OK,
          "rfc8410: round trip");
    printf("rfc8410: example key pair ok\n");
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
static int rng_calls = 0;
static int counting_rng(uint8_t *buf, size_t n)
{
    rng_calls++;
    return test_rng(buf, n);
}

static void test_api(void)
{
    uint8_t pk[32], sk[32], pk2[32], sk2[32], t[32], sig[64], sig2[64], buf[160], ctx[256];
    static const uint8_t M[] = "libnewciphers Ed25519 API test message";
    const size_t ML = sizeof M - 1;
    size_t sl;
    int i;

    memset(ctx, 0x43, sizeof ctx);

    /* NULL arguments */
    memset(sk, 1, 32);
    memset(sig, 0, 64);
    CHECK(nc_ed25519_keypair(NULL, sk) != NC_OK && nc_ed25519_keypair(pk, NULL) != NC_OK, "keypair NULL");
    CHECK(nc_ed25519_keypair(pk, pk) != NC_OK, "keypair with pk == sk must fail");
    CHECK(nc_ed25519_keypair_derand(NULL, sk2, sk) != NC_OK && nc_ed25519_keypair_derand(pk, NULL, sk) != NC_OK &&
          nc_ed25519_keypair_derand(pk, sk2, NULL) != NC_OK, "keypair_derand NULL");
    CHECK(nc_ed25519_keypair_derand(pk, pk, sk) != NC_OK && nc_ed25519_keypair_derand(sk, sk2, sk) != NC_OK,
          "keypair_derand with pk == sk or pk == seed must fail");
    CHECK(nc_ed25519_public_from_private(NULL, sk) != NC_OK && nc_ed25519_public_from_private(pk, NULL) != NC_OK,
          "public_from_private NULL");
    CHECK(nc_ed25519_public_from_private(pk, sk) == NC_OK, "public_from_private");
    sl = 99;
    CHECK(nc_ed25519_sign(NULL, &sl, M, ML, sk) != NC_OK && sl == 0, "sign NULL sig");
    memset(sig, 0xAA, 64);
    sl = 99;
    CHECK(nc_ed25519_sign(sig, &sl, M, ML, NULL) != NC_OK && sl == 0 && is_zero(sig, 64), "sign NULL sk");
    memset(sig, 0xAA, 64);
    CHECK(nc_ed25519_sign(sig, &sl, NULL, 1, sk) != NC_OK && is_zero(sig, 64), "sign NULL message with length");
    CHECK(nc_ed25519_sign(sig, NULL, M, ML, sk) == NC_OK, "sign with siglen == NULL");
    CHECK(nc_ed25519_sign(sig2, &sl, M, ML, sk) == NC_OK && sl == 64 && memcmp(sig, sig2, 64) == 0,
          "signing is deterministic");
    CHECK(nc_ed25519_verify(sig, 64, M, ML, pk) == NC_OK, "verify");
    CHECK(nc_ed25519_verify(NULL, 64, M, ML, pk) != NC_OK && nc_ed25519_verify(sig, 64, M, ML, NULL) != NC_OK &&
          nc_ed25519_verify(sig, 64, NULL, ML, pk) != NC_OK, "verify NULL");
    /* empty message: NULL pointer with length 0 is the same as a non-NULL pointer */
    CHECK(nc_ed25519_sign(sig, &sl, NULL, 0, sk) == NC_OK && nc_ed25519_sign(sig2, &sl, M, 0, sk) == NC_OK &&
          memcmp(sig, sig2, 64) == 0, "empty message");
    CHECK(nc_ed25519_verify(sig, 64, NULL, 0, pk) == NC_OK && nc_ed25519_verify(sig, 64, M, 0, pk) == NC_OK,
          "verify empty message");
    CHECK(nc_ed25519_verify(sig, 64, M, 1, pk) != NC_OK, "empty-message signature on another message");

    /* signature length */
    CHECK(nc_ed25519_sign(sig, &sl, M, ML, sk) == NC_OK, "sign");
    memset(buf, 0, sizeof buf);
    for (i = 0; i < 64; i++) buf[i] = sig[i];
    for (i = 0; i <= 130; i++) {
        if (i == 64) continue;
        CHECK(nc_ed25519_verify(buf, (size_t)i, M, ML, pk) != NC_OK, "verify accepted siglen %d", i);
    }

    /* context rules: Ed25519ctx needs 1..255 bytes, Ed25519ph 0..255 */
    CHECK(nc_ed25519_sign_ctx(sig, &sl, M, ML, ctx, 0, sk) != NC_OK && sl == 0, "sign_ctx with empty context");
    CHECK(nc_ed25519_sign_ctx(sig, &sl, M, ML, NULL, 0, sk) != NC_OK, "sign_ctx with NULL context");
    CHECK(nc_ed25519_sign_ctx(sig, &sl, M, ML, NULL, 3, sk) != NC_OK, "sign_ctx with NULL context and length");
    CHECK(nc_ed25519_sign_ctx(sig, &sl, M, ML, ctx, 256, sk) != NC_OK && is_zero(sig, 64), "sign_ctx with 256 bytes");
    CHECK(nc_ed25519_sign_ph(sig, &sl, M, ML, ctx, 256, sk) != NC_OK, "sign_ph with 256 bytes");
    CHECK(nc_ed25519_sign_ph(sig, &sl, M, ML, NULL, 2, sk) != NC_OK, "sign_ph with NULL context and length");
    CHECK(nc_ed25519_sign_ctx(sig, &sl, M, ML, ctx, 255, sk) == NC_OK && sl == 64, "sign_ctx with 255 bytes");
    CHECK(nc_ed25519_verify_ctx(sig, 64, M, ML, ctx, 255, pk) == NC_OK, "verify_ctx with 255 bytes");
    CHECK(nc_ed25519_verify_ctx(sig, 64, M, ML, ctx, 254, pk) != NC_OK, "verify_ctx with 254 of 255 bytes");
    CHECK(nc_ed25519_verify_ctx(sig, 64, M, ML, ctx, 256, pk) != NC_OK, "verify_ctx with 256 bytes");
    CHECK(nc_ed25519_verify_ctx(sig, 64, M, ML, ctx, 0, pk) != NC_OK, "verify_ctx with empty context");
    CHECK(nc_ed25519_verify_ph(sig, 64, M, ML, ctx, 255, pk) != NC_OK, "ctx signature accepted as ph");
    CHECK(nc_ed25519_sign_ph(sig, &sl, M, ML, NULL, 0, sk) == NC_OK && sl == 64, "sign_ph without context");
    CHECK(nc_ed25519_verify_ph(sig, 64, M, ML, NULL, 0, pk) == NC_OK, "verify_ph without context");
    CHECK(nc_ed25519_verify_ph(sig, 64, M, ML, ctx, 1, pk) != NC_OK, "verify_ph with another context");
    CHECK(nc_ed25519_verify_ph(sig, 64, M, ML, ctx, 256, pk) != NC_OK, "verify_ph with 256 bytes");
    CHECK(nc_ed25519_verify(sig, 64, M, ML, pk) != NC_OK, "ph signature accepted as pure");
    CHECK(nc_ed25519_sign_ph(sig, &sl, M, ML, ctx, 255, sk) == NC_OK &&
          nc_ed25519_verify_ph(sig, 64, M, ML, ctx, 255, pk) == NC_OK, "ph with 255 bytes of context");
    CHECK(nc_ed25519_sign_ph(sig, &sl, NULL, 0, ctx, 1, sk) == NC_OK &&
          nc_ed25519_verify_ph(sig, 64, NULL, 0, ctx, 1, pk) == NC_OK, "ph with the empty message");

    /* key generation: the private key is the RNG output (the seed), one RNG call of 32 bytes */
    nc_randombytes_set_hook(ff_rng);
    CHECK(nc_ed25519_keypair(pk, sk) == NC_OK, "keypair (ff rng)");
    memset(t, 0xFF, 32);
    CHECK(memcmp(sk, t, 32) == 0, "the private key must be the seed as drawn");
    nc_randombytes_set_hook(counting_rng);
    rng_calls = 0;
    CHECK(nc_ed25519_keypair(pk, sk) == NC_OK && rng_calls == 1, "keypair draws once");
    rng_calls = 0;
    CHECK(nc_ed25519_sign(sig, &sl, M, ML, sk) == NC_OK && nc_ed25519_verify(sig, 64, M, ML, pk) == NC_OK &&
          rng_calls == 0, "sign and verify draw no randomness");
    nc_randombytes_set_hook(test_rng);
    for (i = 0; i < 16; i++) {
        size_t ml = (size_t)(i * 9);
        uint8_t m[160];
        test_rng(m, sizeof m);
        CHECK(nc_ed25519_keypair(pk, sk) == NC_OK && nc_ed25519_keypair(pk2, sk2) == NC_OK, "keypair");
        CHECK(memcmp(sk, sk2, 32) != 0 && memcmp(pk, pk2, 32) != 0, "two key pairs must differ");
        CHECK(nc_ed25519_public_from_private(t, sk) == NC_OK && memcmp(t, pk, 32) == 0, "pk = public_from_private(sk)");
        CHECK(nc_ed25519_keypair_derand(t, sk2, sk) == NC_OK && memcmp(t, pk, 32) == 0 && memcmp(sk, sk2, 32) == 0,
              "keypair_derand");
        memcpy(t, sk, 32);
        CHECK(nc_ed25519_public_from_private(t, t) == NC_OK && memcmp(t, pk, 32) == 0, "public_from_private in place");
        memcpy(sk2, sk, 32);
        CHECK(nc_ed25519_keypair_derand(t, sk2, sk2) == NC_OK && memcmp(t, pk, 32) == 0 && memcmp(sk, sk2, 32) == 0,
              "keypair_derand with sk == seed");
        CHECK(nc_ed25519_sign(sig, &sl, m, ml, sk) == NC_OK && sl == 64, "sign %d", i);
        CHECK(nc_ed25519_verify(sig, 64, m, ml, pk) == NC_OK, "round trip %d", i);
        CHECK((sig[63] & 0xE0) == 0, "the three top bits of S must be zero");
        CHECK(nc_ed25519_verify(sig, 64, m, ml, pk2) != NC_OK, "verify under another key");
        /* in place: the signature written over the message, and over the private key */
        memset(buf, 0, sizeof buf);
        memcpy(buf, m, ml);
        CHECK(nc_ed25519_sign(buf, &sl, buf, ml, sk) == NC_OK && memcmp(buf, sig, 64) == 0, "sign over the message");
        memset(buf, 0, sizeof buf);
        memcpy(buf + 10, sk, 32);
        CHECK(nc_ed25519_sign(buf, &sl, m, ml, buf + 10) == NC_OK && memcmp(buf, sig, 64) == 0, "sign over the key");
        if (ml > 0) {
            m[ml - 1] ^= 1;
            CHECK(nc_ed25519_verify(sig, 64, m, ml, pk) != NC_OK, "modified message accepted");
            m[ml - 1] ^= 1;
            CHECK(nc_ed25519_verify(sig, 64, m, ml - 1, pk) != NC_OK, "shorter message accepted");
        }
        CHECK(nc_ed25519_verify(sig, 64, m, ml + 1, pk) != NC_OK, "longer message accepted");
    }

    /* tampering: every bit of the signature and of the public key */
    CHECK(nc_ed25519_keypair(pk, sk) == NC_OK && nc_ed25519_sign(sig, &sl, M, ML, sk) == NC_OK, "sign");
    for (i = 0; i < 512; i++) {
        sig[i >> 3] ^= (uint8_t)(1u << (i & 7));
        CHECK(nc_ed25519_verify(sig, 64, M, ML, pk) != NC_OK, "signature bit %d flipped: accepted", i);
        sig[i >> 3] ^= (uint8_t)(1u << (i & 7));
    }
    for (i = 0; i < 256; i++) {
        pk[i >> 3] ^= (uint8_t)(1u << (i & 7));
        CHECK(nc_ed25519_verify(sig, 64, M, ML, pk) != NC_OK, "public key bit %d flipped: accepted", i);
        pk[i >> 3] ^= (uint8_t)(1u << (i & 7));
    }
    CHECK(nc_ed25519_verify(sig, 64, M, ML, pk) == NC_OK, "verify after restoring");
    /* a different private key gives a different signature and public key */
    for (i = 0; i < 256; i += 7) {
        memcpy(sk2, sk, 32);
        sk2[i >> 3] ^= (uint8_t)(1u << (i & 7));
        CHECK(nc_ed25519_public_from_private(pk2, sk2) == NC_OK && memcmp(pk, pk2, 32) != 0, "seed bit %d: same pk", i);
        CHECK(nc_ed25519_sign(sig2, &sl, M, ML, sk2) == NC_OK && memcmp(sig, sig2, 64) != 0 &&
              nc_ed25519_verify(sig2, 64, M, ML, pk) != NC_OK, "seed bit %d", i);
    }

    /* RNG failure is passed on and leaves no key material behind */
    nc_randombytes_set_hook(failing_rng);
    memset(pk, 0xAA, 32);
    memset(sk, 0xAA, 32);
    CHECK(nc_ed25519_keypair(pk, sk) != NC_OK, "keypair must fail when the RNG fails");
    CHECK(is_zero(pk, 32) && is_zero(sk, 32), "keypair must zero pk and sk after an RNG failure");
    /* signing and verifying need no RNG */
    memset(sk, 7, 32);
    CHECK(nc_ed25519_public_from_private(pk, sk) == NC_OK && nc_ed25519_sign(sig, &sl, M, ML, sk) == NC_OK &&
          nc_ed25519_verify(sig, 64, M, ML, pk) == NC_OK, "sign / verify with a failing RNG");
    nc_randombytes_set_hook(NULL);

    /* system RNG */
    CHECK(nc_ed25519_keypair(pk, sk) == NC_OK && nc_ed25519_keypair(pk2, sk2) == NC_OK && memcmp(sk, sk2, 32) != 0,
          "keypair with the system RNG");
    CHECK(nc_ed25519_sign(sig, &sl, M, ML, sk) == NC_OK && nc_ed25519_verify(sig, 64, M, ML, pk) == NC_OK &&
          nc_ed25519_verify(sig, 64, M, ML, pk2) != NC_OK, "round trip with the system RNG");
    printf("api: ok\n");
}

int main(void)
{
    test_rfc8032();
    test_wycheproof();
    test_verify_file("speccheck.txt", 12, 1);
    test_verify_file("edge_oracle.txt", 97, 12);
    test_crosscheck();
    test_rfc8410_pair();
    test_api();
    if (failures) {
        printf("ed25519: %d of %ld checks FAILED\n", failures, checks);
        return 1;
    }
    printf("ed25519: all %ld checks passed\n", checks);
    return 0;
}
