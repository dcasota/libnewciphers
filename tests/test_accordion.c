/* libnewciphers - accordion tests (HCTR2-AES, CHCTR2-AES, experimental HCTR2-Rijndael-256)
 * 1. KAT: all google/hctr2 HCTR2_AES{128,192,256} vectors (tests/kat/accordion/hctr2_aes*.txt);
 *    self-generated, non-NIST vectors for CHCTR2-AES-128/256 (cross-checked with hctr2-rs) and
 *    for the experimental HCTR2-R256 (tests/kat/accordion/{chctr2_aes128,chctr2_aes256,hctr2_r256}.txt)
 * 2. Round trip for pseudo-random lengths B..4096 (incl. non-multiples of B) and tweaks
 * 3. Diffusion: flipping one plaintext (or tweak) bit changes every ciphertext block
 * 4. CHCTR2 = HCTR2_K2 o HCTR2_K1 (structural check against the library's own HCTR2)
 * 5. Argument checks (len < B, NULL) and per-mode length caps (len / tweaklen > cap rejected:
 *    HCTR2 2^48 bits, CHCTR2 2^64 bits; HCTR2-R256 is bounded by size_t only).
 * 6. With -DNC_ACC_TEST_LOWCAPS (target test_accordion_caps, library built with lowered caps):
 *    exact cap boundaries, and that CHCTR2's inner HCTR2 layers use the CHCTR2 cap. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_accordion.h"

typedef int (*acc_fn)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, uint8_t *, size_t);
typedef struct { const char *name, *kat, *src; size_t keylen, blk; acc_fn enc, dec; uint64_t cap; } variant;

static const variant variants[] = {
    {"hctr2_aes128", "hctr2_aes128.txt", "google/hctr2", 16, 16, nc_accordion_hctr2_aes128_encrypt, nc_accordion_hctr2_aes128_decrypt, NC_ACCORDION_HCTR2_MAXBYTES},
    {"hctr2_aes192", "hctr2_aes192.txt", "google/hctr2", 24, 16, nc_accordion_hctr2_aes192_encrypt, nc_accordion_hctr2_aes192_decrypt, NC_ACCORDION_HCTR2_MAXBYTES},
    {"hctr2_aes256", "hctr2_aes256.txt", "google/hctr2", 32, 16, nc_accordion_hctr2_aes256_encrypt, nc_accordion_hctr2_aes256_decrypt, NC_ACCORDION_HCTR2_MAXBYTES},
    {"chctr2_aes128", "chctr2_aes128.txt", "self-generated non-NIST", 32, 16, nc_accordion_chctr2_aes128_encrypt, nc_accordion_chctr2_aes128_decrypt, NC_ACCORDION_CHCTR2_MAXBYTES},
    {"chctr2_aes256", "chctr2_aes256.txt", "self-generated non-NIST", 64, 16, nc_accordion_chctr2_aes256_encrypt, nc_accordion_chctr2_aes256_decrypt, NC_ACCORDION_CHCTR2_MAXBYTES},
    {"hctr2_r256 (EXPERIMENTAL)", "hctr2_r256.txt", "self-generated non-NIST", 32, 32, nc_accordion_hctr2_r256_encrypt, nc_accordion_hctr2_r256_decrypt, NC_ACCORDION_HCTR2_R256_MAXBYTES},
};

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

static size_t hexdec(uint8_t *out, const char *hex)
{
    size_t n = 0;
    if (!strcmp(hex, "-")) return 0;
    while (hex[0] && hex[1]) {
        unsigned v;
        sscanf(hex, "%2x", &v);
        out[n++] = (uint8_t)v;
        hex += 2;
    }
    return n;
}

static int run_kat(const variant *v)
{
    static char line[8192], ks[256], ts[512], ps[4096], cs[4096];
    static uint8_t key[64], tw[256], pt[2048], ct[2048], out[2048];
    FILE *f = fopen(v->kat, "r");
    int n = 0, bad = 0;
    if (!f) { printf("FAIL: cannot open %s\n", v->kat); fails++; return 0; }
    while (fgets(line, sizeof line, f)) {
        size_t kl, tl, pl, cl;
        if (line[0] == '#' || sscanf(line, "%255s %511s %4095s %4095s", ks, ts, ps, cs) != 4) continue;
        kl = hexdec(key, ks); tl = hexdec(tw, ts); pl = hexdec(pt, ps); cl = hexdec(ct, cs);
        if (kl != v->keylen || pl != cl) { bad++; continue; }
        if (v->enc(key, tw, tl, pt, out, pl) || memcmp(out, ct, pl)) bad++;
        if (v->dec(key, tw, tl, ct, out, cl) || memcmp(out, pt, pl)) bad++;
        memcpy(out, pt, pl); /* in place */
        if (v->enc(key, tw, tl, out, out, pl) || memcmp(out, ct, pl)) bad++;
        memcpy(out, ct, cl);
        if (v->dec(key, tw, tl, out, out, cl) || memcmp(out, pt, pl)) bad++;
        n++;
    }
    fclose(f);
    CHECK(n > 0 && bad == 0, "%s KAT: %d mismatches out of %d", v->name, bad, n);
    printf("%s: %d %s vectors, %s\n", v->name, n, v->src, bad ? "FAILED" : "ok");
    return n;
}

static uint64_t rs = 0x9e3779b97f4a7c15ULL;
static uint32_t rnd(void)
{
    rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17;
    return (uint32_t)(rs >> 16);
}
static void rndbuf(uint8_t *b, size_t n) { while (n--) *b++ = (uint8_t)rnd(); }

/* every 16-byte chunk of a and b differs; a trailing partial chunk of >= 4 bytes too */
static int all_blocks_differ(const uint8_t *a, const uint8_t *b, size_t len)
{
    size_t i;
    for (i = 0; i < len; i += 16) {
        size_t m = len - i < 16 ? len - i : 16;
        if (m >= 4 && memcmp(a + i, b + i, m) == 0) return 0;
    }
    return 1;
}

static void run_props(const variant *v)
{
    static uint8_t pt[4096], ct[4096], ct2[4096], out[4096];
    uint8_t key[64], tw[64];
    const size_t B = v->blk;
    int it, bad = 0, diff_bad = 0;
    for (it = 0; it < 60; it++) {
        size_t fixed[6] = {B, B + 1, 2 * B - 1, 2 * B, 2 * B + 1, 4096};
        size_t len = (it < 6) ? fixed[it] : B + rnd() % (4096 - B + 1);
        size_t tl = rnd() % 65, pos;
        rndbuf(key, v->keylen); rndbuf(tw, tl); rndbuf(pt, len);
        if (v->enc(key, tw, tl, pt, ct, len)) { bad++; continue; }
        if (v->dec(key, tw, tl, ct, out, len) || memcmp(out, pt, len)) bad++;
        /* flip one plaintext bit: first block, last byte, random position */
        for (pos = 0; pos < 3; pos++) {
            size_t bit = pos == 0 ? rnd() % (8 * B) : pos == 1 ? 8 * (len - 1) + rnd() % 8 : rnd() % (8 * len);
            pt[bit / 8] ^= (uint8_t)(1u << (bit % 8));
            v->enc(key, tw, tl, pt, ct2, len);
            if (!all_blocks_differ(ct, ct2, len)) diff_bad++;
            pt[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        }
        /* flip one tweak bit */
        if (tl) {
            tw[0] ^= 1;
            v->enc(key, tw, tl, pt, ct2, len);
            if (!all_blocks_differ(ct, ct2, len)) diff_bad++;
            tw[0] ^= 1;
        }
    }
    CHECK(bad == 0, "%s round trip: %d failures", v->name, bad);
    CHECK(diff_bad == 0, "%s diffusion: %d failures", v->name, diff_bad);
    /* argument checks */
    CHECK(v->enc(key, NULL, 0, pt, ct, B - 1) != 0, "%s len B-1 must fail", v->name);
    CHECK(v->dec(key, NULL, 0, pt, ct, B - 1) != 0, "%s dec len B-1 must fail", v->name);
    CHECK(v->dec(key, NULL, 0, pt, ct, 0) != 0, "%s len 0 must fail", v->name);
    CHECK(v->enc(key, NULL, 3, pt, ct, 64) != 0, "%s NULL tweak with tweaklen must fail", v->name);
    CHECK(v->enc(NULL, NULL, 0, pt, ct, 64) != 0, "%s NULL key must fail", v->name);
    CHECK(v->enc(key, NULL, 0, pt, ct, B) == 0, "%s len B must succeed", v->name);
    /* caps: checked before any buffer access, so small buffers suffice (64-bit size_t only) */
    /* Only for modes with a finite cap below SIZE_MAX: HCTR2-R256 is capped by size_t alone, so a
     * length above any small buffer would be (correctly) accepted and processed. */
    if (sizeof(size_t) > 4 && v->cap < (uint64_t)SIZE_MAX) {
        size_t big = (size_t)v->cap + 1, bigt = big;
        CHECK(v->enc(key, pt, 0, pt, ct, big) != 0, "%s len > cap must fail", v->name);
        CHECK(v->dec(key, pt, 0, pt, ct, big) != 0, "%s dec len > cap must fail", v->name);
        CHECK(v->enc(key, tw, bigt, pt, ct, 64) != 0, "%s tweaklen > cap must fail", v->name);
        CHECK(v->dec(key, tw, bigt, pt, ct, 64) != 0, "%s dec tweaklen > cap must fail", v->name);
        CHECK(v->enc(key, pt, 0, pt, ct, (size_t)-1) != 0, "%s len SIZE_MAX must fail", v->name);
    }
    printf("%s: round-trip/diffusion/caps %s\n", v->name, (bad || diff_bad) ? "FAILED" : "ok");
}

/* CHCTR2[K1,K2](T, M) == HCTR2[K2](T, HCTR2[K1](T, M)) with the library's own HCTR2 */
static void run_cascade(void)
{
    static uint8_t pt[1000], a[1000], b[1000];
    uint8_t key[64], tw[40];
    int it, bad = 0;
    for (it = 0; it < 20; it++) {
        size_t len = 16 + rnd() % (sizeof pt - 15), tl = rnd() % 41;
        rndbuf(key, 64); rndbuf(tw, tl); rndbuf(pt, len);
        nc_accordion_chctr2_aes128_encrypt(key, tw, tl, pt, a, len);
        nc_accordion_hctr2_aes128_encrypt(key, tw, tl, pt, b, len);
        nc_accordion_hctr2_aes128_encrypt(key + 16, tw, tl, b, b, len);
        if (memcmp(a, b, len)) bad++;
        nc_accordion_chctr2_aes256_encrypt(key, tw, tl, pt, a, len);
        nc_accordion_hctr2_aes256_encrypt(key, tw, tl, pt, b, len);
        nc_accordion_hctr2_aes256_encrypt(key + 32, tw, tl, b, b, len);
        if (memcmp(a, b, len)) bad++;
    }
    CHECK(bad == 0, "CHCTR2 cascade structure: %d mismatches", bad);
    printf("chctr2: cascade structure %s\n", bad ? "FAILED" : "ok");
}

#if defined(NC_ACC_TEST_LOWCAPS)
/* Exact boundary tests with real buffers. Built against a library compiled with
 * HCTR2 cap 2^12 bits (512 B), CHCTR2 cap 2^13 bits (1024 B), HCTR2-R256 cap 2^13 bits (1024 B). */
static void boundary(const variant *v, size_t cap)
{
    static uint8_t key[64], tw[1100], pt[1100], ct[1100], dt[1100];
    size_t i;
    for (i = 0; i < sizeof pt; i++) { pt[i] = (uint8_t)(i * 7 + 1); tw[i] = (uint8_t)i; }
    for (i = 0; i < sizeof key; i++) key[i] = (uint8_t)(i + 3);
    CHECK(v->enc(key, tw, 16, pt, ct, cap) == 0, "%s len == cap must succeed", v->name);
    CHECK(v->dec(key, tw, 16, ct, dt, cap) == 0 && memcmp(dt, pt, cap) == 0,
          "%s len == cap must round-trip", v->name);
    CHECK(v->enc(key, tw, 16, pt, ct, cap + 1) != 0, "%s len == cap+1 must fail", v->name);
    CHECK(v->dec(key, tw, 16, ct, dt, cap + 1) != 0, "%s dec len == cap+1 must fail", v->name);
    CHECK(v->enc(key, tw, cap, pt, ct, 64) == 0, "%s tweaklen == cap must succeed", v->name);
    CHECK(v->enc(key, tw, cap + 1, pt, ct, 64) != 0, "%s tweaklen == cap+1 must fail", v->name);
    printf("%s: cap boundary %zu bytes ok\n", v->name, cap);
}

int main(void)
{
    if (NC_ACCORDION_HCTR2_MAXBYTES != 512 || NC_ACCORDION_CHCTR2_MAXBYTES != 1024 ||
        NC_ACCORDION_HCTR2_R256_MAXBYTES != 1024) {
        printf("accordion caps test: built without the expected lowered caps\n");
        return 1;
    }
    boundary(&variants[0], 512);   /* hctr2_aes128 */
    boundary(&variants[2], 512);   /* hctr2_aes256 */
    /* 1000 bytes: above the HCTR2 cap, below the CHCTR2 cap -> both inner layers must accept */
    boundary(&variants[3], 1024);  /* chctr2_aes128 */
    boundary(&variants[4], 1024);  /* chctr2_aes256 */
    boundary(&variants[5], 1024);  /* hctr2_r256 */
    printf("accordion caps: %s\n", fails ? "FAILED" : "all tests passed");
    return fails ? 1 : 0;
}
#else
int main(void)
{
    size_t i;
    for (i = 0; i < sizeof variants / sizeof variants[0]; i++) {
        run_kat(&variants[i]);
        run_props(&variants[i]);
    }
    run_cascade();
    { /* CHCTR2 known answers published by a third party (jedisct1/rust-hctr2, src/chctr2.rs) */
        variant w = variants[3];
        w.kat = "chctr2_aes128_hctr2rs.txt"; w.src = "third-party (hctr2-rs)";
        CHECK(run_kat(&w) == 2, "chctr2_aes128: expected 2 hctr2-rs vectors");
        w = variants[4];
        w.kat = "chctr2_aes256_hctr2rs.txt"; w.src = "third-party (hctr2-rs)";
        CHECK(run_kat(&w) == 1, "chctr2_aes256: expected 1 hctr2-rs vector");
    }
    printf("accordion: %s\n", fails ? "FAILED" : "all tests passed");
    return fails ? 1 : 0;
}
#endif
