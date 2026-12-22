/* libnewciphers - nc_hash tests (SHA-2, SHA-3, SHAKE).
 * Vectors: NIST CAVP byte-oriented response files in tests/kat/hash (see the README there).
 * 1. ShortMsg / LongMsg files of the nine hash functions (one-shot, by identifier, incremental)
 * 2. Monte Carlo files of the nine hash functions (SHAVS / SHA3VS procedures)
 * 3. SHAKE128 / SHAKE256 ShortMsg, LongMsg, VariableOut and Monte Carlo files
 * 4. One million 'a' (FIPS 180 example; SHA-3 values from the Keccak team KATs)
 * 5. Incremental with many chunk sizes equals one-shot, at lengths around every block size
 * 6. Context copy, wiping, in-place use, argument and state checks
 * 7. The SHA-224 / SHA-256 compression: 1. to 6. run on the compression the library selects
 *    and, where that is the hardware one (SHA-NI / ARMv8 SHA-256 instructions), again with its
 *    CPU features removed by the test mask of nc_cpu (the portable code); then a differential
 *    test of the two on random and edge-length inputs, including contexts that change from one
 *    compression to the other between two calls.  The selection is printed, so that a CI log
 *    shows what ran on each platform.
 *
 *   test_hash            all of the above
 *   test_hash cpu-env    puts NC_CPU_DISABLE=sha_ni,sha2 into its own environment before the first
 *                        call into the library: the portable compression must be selected, and
 *                        every vector must still pass
 *   test_hash bench      running times of SHA-256 on both compressions (fails only on a wrong
 *                        result, never because of a time) */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1 /* setenv(), clock_gettime() */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__)
#include <sys/types.h>
#include <sys/sysctl.h>
#endif
#if (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
#include <cpuid.h>
#endif
#include "nc_hash.h"
#include "nc_cpu.h"           /* private (nc_common): CPU features and their test mask */
#include "nc_hash_internal.h" /* private: which SHA-256 compression is selected */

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

/* 1. to 6. */
static void suite(const char *label)
{
    static const int SHORT[9] = {65, 65, 129, 129, 129, 145, 137, 105, 73};
    static const int LONG[9] = {17, 17, 33, 33, 33, 26, 26, 26, 26};
    int i;

    printf("---- SHA-256 compression: %s\n", label);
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
}

/* ---- 7. hardware and portable SHA-224 / SHA-256 compression ---- */
static uint64_t prng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t prng_next(void)
{
    uint64_t x = prng_state; /* xorshift64*, test data only */
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    prng_state = x;
    return x * 0x2545f4914f6cdd1dULL;
}
static void prng_fill(uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) p[i] = (uint8_t)(prng_next() >> 56);
}

/* path 0: the library's selection (the hardware compression), 1: portable (features masked) */
static void select_path(uint32_t need, int path)
{
    nc_cpu_internal_set_mask(path ? need : 0);
}

/* One message, both compressions, one-shot and incremental with random chunks; in the mixed
 * run every call picks one of the two at random, so a context changes compression between
 * calls. Returns the number of mismatches. */
static int diff_one(nc_hash_id id, uint32_t need, const uint8_t *in, size_t len)
{
    uint8_t ref[32], hw[32], inc[32];
    const size_t dl = nc_hash_digest_len(id);
    nc_hash_ctx c;
    size_t off;
    int bad = 0, r;

    select_path(need, 1);
    r = nc_hash_digest(id, ref, in, len);
    select_path(need, 0);
    r |= nc_hash_digest(id, hw, in, len);
    if (r || memcmp(ref, hw, dl)) bad++;
    for (int mixed = 0; mixed < 2; mixed++) {
        select_path(need, 0);
        r = nc_hash_init(&c, id);
        off = 0;
        while (off < len) {
            size_t n = (size_t)(prng_next() % 300);
            if (n > len - off) n = len - off;
            if (mixed) select_path(need, (int)(prng_next() & 1));
            r |= nc_hash_update(&c, in + off, n);
            off += n;
        }
        if (mixed) select_path(need, (int)(prng_next() & 1));
        r |= nc_hash_final(&c, inc);
        if (r || memcmp(ref, inc, dl)) bad++;
    }
    select_path(need, 0);
    return bad;
}

static void differential(uint32_t need)
{
    static const size_t EDGE[] = {0, 1, 3, 4, 31, 32, 33, 55, 56, 57, 63, 64, 65, 111, 112, 119, 120, 121,
                                  127, 128, 129, 183, 184, 191, 192, 193, 255, 256, 257, 1023, 1024, 1025,
                                  4095, 4096, 4097, 16383, 16384, 16385};
    static const nc_hash_id IDS[2] = {NC_HASH_SHA224, NC_HASH_SHA256};
    size_t len, e;
    int a, k, bad = 0, cases = 0;

    printf("---- differential test, hardware against portable SHA-224 / SHA-256\n");
    prng_fill(big, sizeof big);
    for (a = 0; a < 2; a++) {
        for (len = 0; len <= 300; len++, cases++) bad += diff_one(IDS[a], need, big, len);
        for (e = 0; e < sizeof EDGE / sizeof EDGE[0]; e++, cases++) {
            bad += diff_one(IDS[a], need, big + 1, EDGE[e]);     /* odd address */
            memset(msg, a ? 0xff : 0x00, EDGE[e]);              /* all-zero / all-one input */
            bad += diff_one(IDS[a], need, msg, EDGE[e]);
        }
        for (k = 0; k < 200; k++, cases++) {
            len = (size_t)(prng_next() % 20000);
            prng_fill(msg, len);
            bad += diff_one(IDS[a], need, msg, len);
        }
        cases++;
        bad += diff_one(IDS[a], need, big, sizeof big);
    }
    CHECK(bad == 0, "differential: %d mismatches between hardware and portable SHA-224 / SHA-256", bad);
    printf("  hardware == portable       %d messages, each one-shot, incremental and mixed\n", cases);
}

/* ---- running times ---- */
static double now_s(void)
{
#if defined(_WIN32)
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
#endif
}

/* What the processor calls itself, for the record (best effort, test code only). */
static void print_cpu_model(void)
{
    char name[256] = "";
#if (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
    unsigned r[12], i;
    if (__get_cpuid_max(0x80000000u, NULL) >= 0x80000004u) {
        for (i = 0; i < 3; i++) __cpuid(0x80000002u + i, r[4 * i], r[4 * i + 1], r[4 * i + 2], r[4 * i + 3]);
        memcpy(name, r, 48);
        name[48] = '\0';
    }
#elif defined(__APPLE__)
    size_t n = sizeof name - 1;
    if (sysctlbyname("machdep.cpu.brand_string", name, &n, NULL, 0) != 0) name[0] = '\0';
#elif defined(__linux__)
    FILE *f = fopen("/proc/cpuinfo", "r");
    char ln[256];
    size_t len = 0;
    if (f != NULL) {
        while (fgets(ln, sizeof ln, f) != NULL && len < sizeof name - 80) {
            if (!strncmp(ln, "CPU implementer", 15) || !strncmp(ln, "CPU part", 8) ||
                !strncmp(ln, "CPU variant", 11) || !strncmp(ln, "CPU revision", 12)) {
                char *nl = strchr(ln, '\n');
                int w;
                if (nl != NULL) *nl = '\0';
                w = snprintf(name + len, sizeof name - len, "%s%s", len ? "; " : "", ln);
                if (w > 0) len += (size_t)w;
            }
            if (!strncmp(ln, "CPU revision", 12)) break;
        }
        fclose(f);
    }
#elif defined(_WIN32)
    DWORD n = GetEnvironmentVariableA("PROCESSOR_IDENTIFIER", name, (DWORD)sizeof name);
    if (n == 0 || n >= sizeof name) name[0] = '\0';
#endif
    printf("processor: %s\n", name[0] ? name : "(not known to this program)");
}

#define BENCH_BATCHES 15
static int cmp_double(const void *x, const void *y)
{
    double a = *(const double *)x, b = *(const double *)y;
    return (a > b) - (a < b);
}
/* Seconds per SHA-256 of len bytes: the median of 15 batches of at least 10 ms each. */
static double bench_one(size_t len, uint8_t out[32])
{
    double t[BENCH_BATCHES], t0, dt;
    long n = 1, k;
    int b, rc = 0;
    for (;;) {
        t0 = now_s();
        for (k = 0; k < n; k++) rc |= nc_hash_sha256(out, big, len);
        dt = now_s() - t0;
        if (dt >= 0.01 || n >= (1L << 24)) break;
        n *= 2;
    }
    for (b = 0; b < BENCH_BATCHES; b++) {
        t0 = now_s();
        for (k = 0; k < n; k++) rc |= nc_hash_sha256(out, big, len);
        t[b] = (now_s() - t0) / (double)n;
    }
    CHECK(rc == 0, "bench: nc_hash_sha256 failed");
    qsort(t, BENCH_BATCHES, sizeof t[0], cmp_double);
    return t[BENCH_BATCHES / 2];
}

static void bench(int have_hw, uint32_t need)
{
    static const size_t LEN[] = {32, 64, 1024, 16384, 1000000};
    double us[2][sizeof LEN / sizeof LEN[0]];
    uint8_t d[2][sizeof LEN / sizeof LEN[0]][32];
    size_t i;
    int path;
    print_cpu_model();
    printf("method: nc_hash_sha256() one-shot; wall-clock time per call, median of %d batches of at "
           "least 10 ms each\n", BENCH_BATCHES);
    prng_fill(big, sizeof big);
    for (path = have_hw ? 0 : 1; path < 2; path++) {
        select_path(need, path);
        CHECK(nc_hash_internal_sha256_hw_selected() == (path == 0), "bench: wrong compression selected");
        for (i = 0; i < sizeof LEN / sizeof LEN[0]; i++) us[path][i] = bench_one(LEN[i], d[path][i]) * 1e6;
    }
    select_path(need, 0);
    printf("%-10s %14s %14s %12s %12s %9s\n", "bytes", "hardware us", "portable us", "hw MB/s", "port MB/s",
           "speed-up");
    for (i = 0; i < sizeof LEN / sizeof LEN[0]; i++) {
        if (have_hw) {
            CHECK(!memcmp(d[0][i], d[1][i], 32), "bench: the two compressions disagree at %u bytes", (unsigned)LEN[i]);
            printf("%-10u %14.3f %14.3f %12.1f %12.1f %8.2fx\n", (unsigned)LEN[i], us[0][i], us[1][i],
                   (double)LEN[i] / us[0][i], (double)LEN[i] / us[1][i], us[1][i] / us[0][i]);
        } else {
            printf("%-10u %14s %14.3f %12s %12.1f %9s\n", (unsigned)LEN[i], "-", us[1][i], "-",
                   (double)LEN[i] / us[1][i], "-");
        }
    }
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    int cpu_env = !strcmp(mode, "cpu-env"), selected;
    uint32_t need;
    char cpu[256];

    if (cpu_env) { /* before the first call into the library: the variable is read once */
#if defined(_WIN32)
        CHECK(SetEnvironmentVariableA("NC_CPU_DISABLE", "sha_ni,sha2") != 0, "cannot set NC_CPU_DISABLE");
#else
        CHECK(setenv("NC_CPU_DISABLE", "sha_ni,sha2", 1) == 0, "cannot set NC_CPU_DISABLE");
#endif
    } else if (*mode != '\0' && strcmp(mode, "bench") != 0) {
        fprintf(stderr, "usage: test_hash [cpu-env | bench]\n");
        return 2;
    }
    need = nc_hash_internal_sha256_hw_need();
    selected = nc_hash_internal_sha256_hw_selected();
    nc_cpu_features(cpu, sizeof cpu);
    printf("cpu features in use: %s\n", cpu[0] ? cpu : "(none)");
    printf("hardware SHA-256 compression: %s; %s\n", nc_hash_internal_sha256_hw_name(),
           need == 0  ? "not part of this library"
           : selected ? "selected (the CPU has every feature it needs)"
                      : "NOT selected (a feature it needs is missing or switched off)");

    if (!strcmp(mode, "bench")) {
        bench(selected, need);
        if (fails) { printf("nc_hash: %d FAILURES\n", fails); return 1; }
        return 0;
    }

    /* the selection follows the test mask and NC_CPU_DISABLE */
    CHECK(need != 0 || !selected, "selected, but no hardware compression in this build");
    if (need != 0) {
        uint32_t prev = nc_cpu_internal_set_mask(need);
        CHECK(!nc_hash_internal_sha256_hw_selected(), "the test mask did not select the portable compression");
        nc_cpu_internal_set_mask(prev);
        CHECK(nc_hash_internal_sha256_hw_selected() == selected, "the selection did not come back");
    }
    if (cpu_env && nc_cpu_internal_env_mode() == 1)
        CHECK(!selected, "NC_CPU_DISABLE=sha_ni,sha2 did not select the portable compression");

    if (selected) {
        uint32_t prev;
        suite(nc_hash_internal_sha256_hw_name());
        prev = nc_cpu_internal_set_mask(need);
        suite("portable (hardware features masked)");
        nc_cpu_internal_set_mask(prev);
        differential(need);
    } else {
        suite(cpu_env ? "portable (NC_CPU_DISABLE)" : "portable");
        printf("hardware SHA-256 compression: NOT TESTED in this run\n");
    }

    if (fails) { printf("nc_hash: %d FAILURES\n", fails); return 1; }
    printf("nc_hash: all tests passed\n");
    return 0;
}
