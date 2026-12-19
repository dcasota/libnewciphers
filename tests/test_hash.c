/* libnewciphers - nc_hash tests (SHA-2, SHA-3, SHAKE).
 * Vectors: NIST CAVP byte-oriented response files in tests/kat/hash (see the README there).
 * 1. ShortMsg / LongMsg files of the nine hash functions (one-shot, by identifier, incremental)
 * 2. Monte Carlo files of the nine hash functions (SHAVS / SHA3VS procedures)
 * 3. SHAKE128 / SHAKE256 ShortMsg, LongMsg, VariableOut and Monte Carlo files
 * 4. One million 'a' (FIPS 180 example; SHA-3 values from the Keccak team KATs)
 * 5. Incremental with many chunk sizes equals one-shot, at lengths around every block size
 * 6. Context copy, wiping, in-place use, argument and state checks */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_hash.h"

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

#define MAXMSG 20000
static char line[80000];
static uint8_t msg[MAXMSG], big[1000000];

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Strict hex decoder; returns the byte count or (size_t)-1. */
static size_t hexdec(uint8_t *out, size_t cap, const char *hex)
{
    size_t len = strlen(hex), i;
    if (len % 2 != 0 || len / 2 > cap) return (size_t)-1;
    for (i = 0; i < len / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return (size_t)-1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return len / 2;
}

/* Reads the next "Name = value" line of a CAVP file into *key / *val (pointers into line[]).
 * Bracketed header lines "[Name = value]" are returned the same way. Comment lines, blank
 * lines and headers without '=' are skipped. Returns 0 at end of file. */
static int next_field(FILE *fp, char **key, char **val)
{
    while (fgets(line, sizeof line, fp)) {
        char *s = line, *e, *q;
        size_t n = strlen(s);
        while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ')) s[--n] = 0;
        if (n == 0 || s[0] == '#') continue;
        if (s[0] == '[') {
            s++;
            if (n >= 2 && s[n - 2] == ']') s[n - 2] = 0;
        }
        e = strchr(s, '=');
        if (!e) continue;
        q = e;
        while (q > s && q[-1] == ' ') q--;
        *q = 0;
        e++;
        while (*e == ' ') e++;
        *key = s;
        *val = e;
        return 1;
    }
    return 0;
}

typedef struct {
    const char *name; /* file name prefix */
    nc_hash_id id;
    int (*fn)(uint8_t *, const uint8_t *, size_t);
} hash_alg;

static const hash_alg HASHES[9] = {
    {"SHA224", NC_HASH_SHA224, nc_hash_sha224},
    {"SHA256", NC_HASH_SHA256, nc_hash_sha256},
    {"SHA384", NC_HASH_SHA384, nc_hash_sha384},
    {"SHA512", NC_HASH_SHA512, nc_hash_sha512},
    {"SHA512_256", NC_HASH_SHA512_256, nc_hash_sha512_256},
    {"SHA3_224", NC_HASH_SHA3_224, nc_hash_sha3_224},
    {"SHA3_256", NC_HASH_SHA3_256, nc_hash_sha3_256},
    {"SHA3_384", NC_HASH_SHA3_384, nc_hash_sha3_384},
    {"SHA3_512", NC_HASH_SHA3_512, nc_hash_sha3_512},
};
static const size_t DIGEST[9] = {28, 32, 48, 64, 32, 28, 32, 48, 64};
static const size_t BLOCK[9] = {64, 64, 128, 128, 128, 144, 136, 104, 72};

typedef struct {
    const char *name;
    nc_hash_id id;
    int (*fn)(uint8_t *, size_t, const uint8_t *, size_t);
} xof_alg;

static const xof_alg XOFS[2] = {
    {"SHAKE128", NC_HASH_SHAKE128, nc_hash_shake128},
    {"SHAKE256", NC_HASH_SHAKE256, nc_hash_shake256},
};

static FILE *open_kat(const char *prefix, const char *kind, char *fname, size_t cap)
{
    FILE *fp;
    snprintf(fname, cap, "%s%s.rsp", prefix, kind);
    fp = fopen(fname, "r");
    if (!fp) { printf("FAIL: cannot open %s\n", fname); fails++; }
    return fp;
}

/* Incremental hash with a chunk pattern that depends on step. */
static int inc_hash(nc_hash_id id, uint8_t *out, const uint8_t *in, size_t inlen, size_t step)
{
    nc_hash_ctx c;
    size_t off = 0;
    int r = nc_hash_init(&c, id);
    while (off < inlen) {
        size_t n = step == 0 ? 1 + (off * 7 + 3) % 61 : step;
        if (n > inlen - off) n = inlen - off;
        r |= nc_hash_update(&c, in + off, n);
        off += n;
    }
    r |= nc_hash_final(&c, out);
    return r;
}

/* ---- 1. ShortMsg / LongMsg ---- */
static void run_msg_file(const hash_alg *h, size_t dlen, const char *kind, int expect)
{
    char fname[64], *k, *v;
    uint8_t md[64], got[64];
    size_t mlen = 0, lenbits = 0;
    int n = 0, bad = 0;
    FILE *fp = open_kat(h->name, kind, fname, sizeof fname);
    if (!fp) return;
    while (next_field(fp, &k, &v)) {
        if (!strcmp(k, "Len")) lenbits = (size_t)strtoul(v, NULL, 10);
        else if (!strcmp(k, "Msg")) {
            mlen = hexdec(msg, sizeof msg, v);
            if (mlen == (size_t)-1) { bad++; mlen = 0; }
            if (lenbits == 0) mlen = 0; /* CAVP writes the empty message as "00" with Len = 0 */
            if (mlen * 8 != lenbits) bad++;
        } else if (!strcmp(k, "MD")) {
            int ok = hexdec(md, sizeof md, v) == dlen;
            n++;
            memset(got, 0, sizeof got);
            ok = ok && h->fn(got, msg, mlen) == 0 && !memcmp(got, md, dlen);
            memset(got, 0, sizeof got);
            ok = ok && nc_hash_digest(h->id, got, msg, mlen) == 0 && !memcmp(got, md, dlen);
            memset(got, 0, sizeof got);
            ok = ok && inc_hash(h->id, got, msg, mlen, 0) == 0 && !memcmp(got, md, dlen);
            memset(got, 0, sizeof got);
            ok = ok && inc_hash(h->id, got, msg, mlen, 1 + (size_t)n % 200) == 0 && !memcmp(got, md, dlen);
            if (!ok) bad++;
        }
    }
    fclose(fp);
    CHECK(bad == 0, "%s: %d bad vectors", fname, bad);
    CHECK(n == expect, "%s: %d vectors, expected %d", fname, n, expect);
    printf("  %-24s %4d vectors\n", fname, n);
}

/* ---- 2. Monte Carlo (SHAVS section 6.4 for SHA-2, SHA3VS section 6.2.3 for SHA-3) ---- */
static void run_monte(const hash_alg *h, size_t dlen, int sha3)
{
    char fname[64], *k, *v;
    uint8_t seed[64], md[3][64], m[192], want[64];
    int n = 0, bad = 0, i, have_seed = 0;
    FILE *fp = open_kat(h->name, "Monte", fname, sizeof fname);
    if (!fp) return;
    while (next_field(fp, &k, &v)) {
        if (!strcmp(k, "Seed")) {
            have_seed = hexdec(seed, sizeof seed, v) == dlen;
        } else if (!strcmp(k, "MD") && have_seed) {
            if (hexdec(want, sizeof want, v) != dlen) { bad++; continue; }
            if (sha3) {
                for (i = 0; i < 1000; i++) {
                    if (h->fn(md[0], seed, dlen)) bad++;
                    memcpy(seed, md[0], dlen);
                }
            } else {
                memcpy(md[0], seed, dlen);
                memcpy(md[1], seed, dlen);
                memcpy(md[2], seed, dlen);
                for (i = 0; i < 1000; i++) {
                    memcpy(m, md[0], dlen);
                    memcpy(m + dlen, md[1], dlen);
                    memcpy(m + 2 * dlen, md[2], dlen);
                    memcpy(md[0], md[1], dlen);
                    memcpy(md[1], md[2], dlen);
                    if (h->fn(md[2], m, 3 * dlen)) bad++;
                }
                memcpy(seed, md[2], dlen);
            }
            if (memcmp(seed, want, dlen)) bad++;
            n++;
        }
    }
    fclose(fp);
    CHECK(have_seed, "%s: no seed", fname);
    CHECK(bad == 0, "%s: %d bad checkpoints", fname, bad);
    CHECK(n == 100, "%s: %d checkpoints, expected 100", fname, n);
    printf("  %-24s %4d checkpoints\n", fname, n);
}

/* ---- 3. SHAKE ---- */
/* XOF output through the incremental interface, squeezed in pieces. */
static int inc_xof(nc_hash_id id, uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen, size_t step)
{
    nc_hash_ctx c;
    size_t off = 0;
    int r = nc_hash_init(&c, id);
    while (off < inlen) {
        size_t n = 1 + (off * 5 + step) % 97;
        if (n > inlen - off) n = inlen - off;
        r |= nc_hash_update(&c, in + off, n);
        off += n;
    }
    off = 0;
    while (off < outlen) {
        size_t n = 1 + (off * 3 + step) % 41;
        if (n > outlen - off) n = outlen - off;
        r |= nc_hash_squeeze(&c, out + off, n);
        off += n;
    }
    nc_hash_clear(&c);
    return r;
}

static void run_shake_file(const xof_alg *x, const char *kind, int expect)
{
    char fname[64], *k, *v;
    static uint8_t want[4096], got[4096];
    size_t mlen = 0, lenbits = 0, outbits = 0, olen;
    int n = 0, bad = 0, have_len = 0;
    FILE *fp = open_kat(x->name, kind, fname, sizeof fname);
    if (!fp) return;
    while (next_field(fp, &k, &v)) {
        if (!strcmp(k, "Outputlen")) outbits = (size_t)strtoul(v, NULL, 10);
        else if (!strcmp(k, "Input Length")) { lenbits = (size_t)strtoul(v, NULL, 10); }
        else if (!strcmp(k, "Len")) { lenbits = (size_t)strtoul(v, NULL, 10); have_len = 1; }
        else if (!strcmp(k, "Msg")) {
            mlen = hexdec(msg, sizeof msg, v);
            if (mlen == (size_t)-1) { bad++; mlen = 0; }
            if (have_len && lenbits == 0) mlen = 0;
            if (mlen * 8 != lenbits) bad++;
        } else if (!strcmp(k, "Output")) {
            int ok;
            n++;
            olen = hexdec(want, sizeof want, v);
            if (olen == (size_t)-1 || olen * 8 != outbits) { bad++; continue; }
            memset(got, 0, olen);
            ok = x->fn(got, olen, msg, mlen) == 0 && !memcmp(got, want, olen);
            memset(got, 0, olen);
            ok = ok && nc_hash_xof(x->id, got, olen, msg, mlen) == 0 && !memcmp(got, want, olen);
            memset(got, 0, olen);
            ok = ok && inc_xof(x->id, got, olen, msg, mlen, (size_t)n) == 0 && !memcmp(got, want, olen);
            if (!ok) bad++;
        }
    }
    fclose(fp);
    CHECK(bad == 0, "%s: %d bad vectors", fname, bad);
    CHECK(n == expect, "%s: %d vectors, expected %d", fname, n, expect);
    printf("  %-24s %4d vectors\n", fname, n);
}

/* SHAKE Monte Carlo test, SHA3VS section 6.3.3: the message of each step is the leftmost
 * 128 bits of the previous output (zero-padded if the output was shorter); the next output
 * length is derived from the rightmost 16 bits of the output. */
static void run_shake_monte(const xof_alg *x)
{
    char fname[64], *k, *v;
    static uint8_t out[4096], want[4096];
    uint8_t m[16];
    size_t minb = 0, maxb = 0, outlen = 0, range, wantlen = 0, i;
    int n = 0, bad = 0, started = 0;
    FILE *fp = open_kat(x->name, "Monte", fname, sizeof fname);
    if (!fp) return;
    while (next_field(fp, &k, &v)) {
        if (!strcmp(k, "Minimum Output Length (bits)")) minb = (size_t)strtoul(v, NULL, 10) / 8;
        else if (!strcmp(k, "Maximum Output Length (bits)")) maxb = (size_t)strtoul(v, NULL, 10) / 8;
        else if (!strcmp(k, "Msg")) {
            started = hexdec(m, sizeof m, v) == 16 && minb > 0 && maxb >= minb && maxb <= sizeof out;
            outlen = maxb;
        } else if (!strcmp(k, "Outputlen")) wantlen = (size_t)strtoul(v, NULL, 10) / 8;
        else if (!strcmp(k, "Output") && started) {
            size_t used = 0;
            range = maxb - minb + 1;
            for (i = 0; i < 1000; i++) {
                if (x->fn(out, outlen, m, 16)) bad++;
                used = outlen;
                memset(m, 0, 16);
                memcpy(m, out, used < 16 ? used : 16);
                outlen = minb + (((size_t)out[used - 2] << 8 | out[used - 1]) % range);
            }
            n++;
            if (used != wantlen || hexdec(want, sizeof want, v) != used || memcmp(out, want, used)) bad++;
        }
    }
    fclose(fp);
    CHECK(started, "%s: header not understood", fname);
    CHECK(bad == 0, "%s: %d bad checkpoints", fname, bad);
    CHECK(n == 100, "%s: %d checkpoints, expected 100", fname, n);
    printf("  %-24s %4d checkpoints\n", fname, n);
}

/* ---- 4. one million 'a' ---- */
static void run_million_a(void)
{
    char *k, *v, alg[32] = "";
    uint8_t want[64], got[64];
    int n = 0, i;
    FILE *fp = fopen("million_a.rsp", "r");
    if (!fp) { printf("FAIL: cannot open million_a.rsp\n"); fails++; return; }
    memset(big, 'a', sizeof big);
    while (next_field(fp, &k, &v)) {
        if (!strcmp(k, "Alg")) { strncpy(alg, v, sizeof alg - 1); alg[sizeof alg - 1] = 0; }
        else if (!strcmp(k, "MD")) {
            for (i = 0; i < 9; i++) {
                if (strcmp(alg, HASHES[i].name)) continue;
                n++;
                CHECK(hexdec(want, sizeof want, v) == DIGEST[i], "million_a: %s length", alg);
                CHECK(HASHES[i].fn(got, big, sizeof big) == 0 && !memcmp(got, want, DIGEST[i]),
                      "million_a: %s one-shot", alg);
                CHECK(inc_hash(HASHES[i].id, got, big, sizeof big, 0) == 0 && !memcmp(got, want, DIGEST[i]),
                      "million_a: %s incremental", alg);
                CHECK(inc_hash(HASHES[i].id, got, big, sizeof big, 1000) == 0 && !memcmp(got, want, DIGEST[i]),
                      "million_a: %s incremental (1000)", alg);
            }
        }
    }
    fclose(fp);
    CHECK(n == 8, "million_a: %d values, expected 8", n);
    printf("  %-24s %4d values\n", "million_a.rsp", n);
}

/* ---- 5. incremental == one-shot around the block boundaries ---- */
static void run_boundaries(void)
{
    static const size_t STEPS[] = {1, 2, 3, 5, 7, 8, 9, 16, 31, 32, 33, 63, 64, 65, 71, 72, 73, 103, 104, 105,
                                   127, 128, 129, 135, 136, 137, 143, 144, 145, 167, 168, 169, 200, 257};
    uint8_t a[64], b[64];
    static uint8_t xa[700], xb[700];
    size_t i, len, s, n;
    int bad = 0, cases = 0;
    for (i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 131 + (i >> 8) * 7 + 5);
    for (i = 0; i < 9; i++) {
        const size_t blk = BLOCK[i];
        for (n = 0; n <= 3; n++) {
            for (len = (n * blk > 20 ? n * blk - 20 : 0); len <= n * blk + 20; len++) {
                if (HASHES[i].fn(a, big, len)) bad++;
                for (s = 0; s < sizeof STEPS / sizeof STEPS[0]; s++) {
                    memset(b, 0, sizeof b);
                    if (inc_hash(HASHES[i].id, b, big, len, STEPS[s]) || memcmp(a, b, DIGEST[i])) bad++;
                    cases++;
                }
            }
        }
    }
    for (i = 0; i < 2; i++) {
        const size_t blk = i == 0 ? 168 : 136;
        for (n = 0; n <= 3; n++) {
            for (len = (n * blk > 9 ? n * blk - 9 : 0); len <= n * blk + 9; len++) {
                if (XOFS[i].fn(xa, sizeof xa, big, len)) bad++;
                for (s = 0; s < 40; s++) {
                    memset(xb, 0, sizeof xb);
                    if (inc_xof(XOFS[i].id, xb, sizeof xb, big, len, s) || memcmp(xa, xb, sizeof xa)) bad++;
                    cases++;
                }
                /* a shorter output is a prefix of a longer one */
                if (XOFS[i].fn(xb, blk + 1, big, len) || memcmp(xa, xb, blk + 1)) bad++;
            }
        }
    }
    CHECK(bad == 0, "boundaries: %d mismatches", bad);
    printf("  incremental == one-shot    %d cases\n", cases);
}

/* ---- 6. API behaviour ---- */
static int all_zero(const void *p, size_t n)
{
    const uint8_t *b = (const uint8_t *)p;
    size_t i;
    for (i = 0; i < n; i++) if (b[i]) return 0;
    return 1;
}

static void run_api(void)
{
    nc_hash_ctx c, d;
    uint8_t a[64], b[64], buf[300], x[100], y[100];
    size_t i;
    int j;

    /* lookups */
    for (i = 0; i < 9; i++) {
        CHECK(nc_hash_digest_len(HASHES[i].id) == DIGEST[i], "digest_len %s", HASHES[i].name);
        CHECK(nc_hash_block_len(HASHES[i].id) == BLOCK[i], "block_len %s", HASHES[i].name);
        CHECK(DIGEST[i] <= NC_HASH_MAX_BYTES && BLOCK[i] <= NC_HASH_MAX_BLOCKBYTES, "max sizes");
    }
    CHECK(nc_hash_digest_len(NC_HASH_SHAKE128) == 0 && nc_hash_block_len(NC_HASH_SHAKE128) == 168, "shake128 lens");
    CHECK(nc_hash_digest_len(NC_HASH_SHAKE256) == 0 && nc_hash_block_len(NC_HASH_SHAKE256) == 136, "shake256 lens");
    CHECK(nc_hash_digest_len((nc_hash_id)0) == 0 && nc_hash_block_len((nc_hash_id)0) == 0, "id 0");
    CHECK(nc_hash_digest_len((nc_hash_id)12) == 0 && nc_hash_block_len((nc_hash_id)12) == 0, "id 12");
    CHECK(nc_hash_digest_len((nc_hash_id)-1) == 0 && nc_hash_block_len((nc_hash_id)-1) == 0, "id -1");

    /* bad arguments */
    CHECK(nc_hash_sha256(NULL, buf, 1) != 0, "NULL out");
    CHECK(nc_hash_sha256(a, NULL, 1) != 0, "NULL in with length");
    CHECK(nc_hash_sha256(a, NULL, 0) == 0, "NULL in, empty");
    CHECK(nc_hash_digest((nc_hash_id)0, a, buf, 1) != 0, "digest id 0");
    CHECK(nc_hash_digest((nc_hash_id)99, a, buf, 1) != 0, "digest id 99");
    CHECK(nc_hash_digest(NC_HASH_SHAKE128, a, buf, 1) != 0, "digest with XOF id");
    CHECK(nc_hash_xof(NC_HASH_SHA256, a, 32, buf, 1) != 0, "xof with hash id");
    CHECK(nc_hash_xof((nc_hash_id)0, a, 32, buf, 1) != 0, "xof id 0");
    CHECK(nc_hash_shake128(NULL, 1, buf, 1) != 0, "shake NULL out");
    CHECK(nc_hash_shake128(NULL, 0, buf, 1) == 0, "shake NULL out, no output");
    CHECK(nc_hash_shake256(a, 1, NULL, 1) != 0, "shake NULL in");
    CHECK(nc_hash_shake256(a, 1, NULL, 0) == 0, "shake empty in");
    CHECK(nc_hash_init(NULL, NC_HASH_SHA256) != 0, "init NULL");
    CHECK(nc_hash_init(&c, (nc_hash_id)0) != 0, "init id 0");
    CHECK(nc_hash_update(&c, buf, 1) != 0, "update after failed init");
    CHECK(nc_hash_init(&c, (nc_hash_id)12) != 0, "init id 12");
    CHECK(nc_hash_update(NULL, buf, 1) != 0 && nc_hash_final(NULL, a) != 0 && nc_hash_squeeze(NULL, a, 1) != 0,
          "NULL ctx");
    CHECK(nc_hash_copy(NULL, &c) != 0 && nc_hash_copy(&d, NULL) != 0, "copy NULL");
    nc_hash_clear(NULL);

    /* state machine */
    memset(&c, 0, sizeof c);
    CHECK(nc_hash_update(&c, buf, 1) != 0 && nc_hash_final(&c, a) != 0 && nc_hash_squeeze(&c, a, 1) != 0 &&
          nc_hash_copy(&d, &c) != 0, "all-zero context accepted");
    for (i = 0; i < sizeof buf; i++) buf[i] = (uint8_t)(i + 1);
    CHECK(nc_hash_init(&c, NC_HASH_SHA256) == 0, "init");
    CHECK(nc_hash_update(&c, NULL, 1) != 0, "update NULL with length");
    CHECK(nc_hash_update(&c, NULL, 0) == 0, "update NULL empty");
    CHECK(nc_hash_squeeze(&c, a, 1) != 0, "squeeze on a hash context");
    CHECK(nc_hash_final(&c, NULL) != 0, "final NULL");
    CHECK(nc_hash_update(&c, buf, 100) == 0 && nc_hash_final(&c, a) == 0, "update/final");
    CHECK(all_zero(&c, sizeof c), "final did not wipe the context");
    CHECK(nc_hash_update(&c, buf, 1) != 0 && nc_hash_final(&c, b) != 0, "use after final");
    CHECK(nc_hash_sha256(b, buf, 100) == 0 && !memcmp(a, b, 32), "incremental != one-shot");

    CHECK(nc_hash_init(&c, NC_HASH_SHAKE256) == 0, "init shake");
    CHECK(nc_hash_final(&c, a) != 0, "final on an XOF context");
    CHECK(nc_hash_update(&c, buf, 50) == 0, "absorb");
    CHECK(nc_hash_squeeze(&c, x, 0) == 0, "squeeze 0");
    CHECK(nc_hash_update(&c, buf, 1) != 0, "absorb after squeeze");
    CHECK(nc_hash_squeeze(&c, NULL, 1) != 0, "squeeze NULL");
    CHECK(nc_hash_squeeze(&c, x, 30) == 0 && nc_hash_squeeze(&c, x + 30, 70) == 0, "squeeze");
    CHECK(nc_hash_shake256(y, 100, buf, 50) == 0 && !memcmp(x, y, 100), "squeeze != one-shot");
    nc_hash_clear(&c);
    CHECK(all_zero(&c, sizeof c), "clear did not wipe");
    CHECK(nc_hash_squeeze(&c, x, 1) != 0, "squeeze after clear");

    /* copy: common prefix, then two different tails; both for hashes and XOFs (also mid-squeeze) */
    for (i = 0; i < 9; i++) {
        size_t dl = DIGEST[i];
        CHECK(nc_hash_init(&c, HASHES[i].id) == 0 && nc_hash_update(&c, buf, 150) == 0, "copy: prefix");
        CHECK(nc_hash_copy(&d, &c) == 0 && nc_hash_copy(&c, &c) == 0, "copy");
        CHECK(nc_hash_update(&c, buf + 150, 150) == 0 && nc_hash_final(&c, a) == 0, "copy: tail 1");
        CHECK(HASHES[i].fn(b, buf, 300) == 0 && !memcmp(a, b, dl), "copy: original %s", HASHES[i].name);
        CHECK(nc_hash_update(&d, buf, 7) == 0 && nc_hash_final(&d, a) == 0, "copy: tail 2");
        memcpy(buf + 150, buf, 7);
        CHECK(HASHES[i].fn(b, buf, 157) == 0 && !memcmp(a, b, dl), "copy: clone %s", HASHES[i].name);
        for (j = 0; j < 150; j++) buf[150 + j] = (uint8_t)(151 + j);
    }
    CHECK(nc_hash_init(&c, NC_HASH_SHAKE128) == 0 && nc_hash_update(&c, buf, 200) == 0 &&
          nc_hash_squeeze(&c, x, 10) == 0, "copy xof: start");
    CHECK(nc_hash_copy(&d, &c) == 0, "copy xof");
    CHECK(nc_hash_squeeze(&c, x + 10, 90) == 0 && nc_hash_squeeze(&d, y + 10, 90) == 0 &&
          !memcmp(x + 10, y + 10, 90), "copy xof: streams differ");
    CHECK(nc_hash_shake128(y, 100, buf, 200) == 0 && !memcmp(x, y, 100), "copy xof: value");
    nc_hash_clear(&c);
    nc_hash_clear(&d);

    /* in place: the digest may be written over the input */
    for (i = 0; i < 9; i++) {
        uint8_t t[300];
        memcpy(t, buf, 300);
        CHECK(HASHES[i].fn(a, buf, 300) == 0 && HASHES[i].fn(t, t, 300) == 0 && !memcmp(a, t, DIGEST[i]),
              "in place %s", HASHES[i].name);
        memcpy(t, buf, 300);
        CHECK(HASHES[i].fn(t + 100, t, 300) == 0 && !memcmp(a, t + 100, DIGEST[i]),
              "overlap %s", HASHES[i].name);
    }
    {
        uint8_t t[300], w[300];
        memcpy(t, buf, 300);
        CHECK(nc_hash_shake128(w, 300, buf, 300) == 0 && nc_hash_shake128(t, 300, t, 300) == 0 &&
              !memcmp(w, t, 300), "in place shake128");
        memcpy(t, buf, 300);
        CHECK(nc_hash_shake256(w, 300, buf, 300) == 0 && nc_hash_shake256(t, 300, t, 300) == 0 &&
              !memcmp(w, t, 300), "in place shake256");
    }
    printf("  API checks done\n");
}

int main(void)
{
    static const int SHORT[9] = {65, 65, 129, 129, 129, 145, 137, 105, 73};
    static const int LONG[9] = {17, 17, 33, 33, 33, 26, 26, 26, 26};
    int i;

    for (i = 0; i < 9; i++) {
        run_msg_file(&HASHES[i], DIGEST[i], "ShortMsg", SHORT[i]);
        run_msg_file(&HASHES[i], DIGEST[i], "LongMsg", LONG[i]);
        run_monte(&HASHES[i], DIGEST[i], i >= 5);
    }
    run_shake_file(&XOFS[0], "ShortMsg", 337);
    run_shake_file(&XOFS[0], "LongMsg", 26);
    run_shake_file(&XOFS[0], "VariableOut", 1126);
    run_shake_monte(&XOFS[0]);
    run_shake_file(&XOFS[1], "ShortMsg", 273);
    run_shake_file(&XOFS[1], "LongMsg", 26);
    run_shake_file(&XOFS[1], "VariableOut", 1246);
    run_shake_monte(&XOFS[1]);
    run_million_a();
    run_boundaries();
    run_api();

    if (fails) { printf("nc_hash: %d FAILURES\n", fails); return 1; }
    printf("nc_hash: all tests passed\n");
    return 0;
}
