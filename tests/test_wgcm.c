/* libnewciphers - wGCM (PROVISIONAL) tests.  No NIST wGCM vectors exist.
 * 1. AEAD vectors for every profile from an independent Python model
 *    (tests/kat/wgcm/wgcm_model_vectors.txt, src/wgcm/tools/wgcm_model.py), incl. deterministic IVs
 * 2. Third-party published hash vectors: Nath & Sarkar Poly-256 (f, = DGGP hash) and Polyval-256
 *    (p, = AVANZI hash) (tests/kat/wgcm/nath_sarkar_hash_vectors.txt)
 * 3. Round trip for many lengths / tag sizes / profiles, in place
 * 4. Tamper: ciphertext, AAD, tag, nonce, profile -> decrypt fails and zeroes output
 * 5. Parameter checks; IV generators (deterministic layout, random, invocation limit) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_wgcm.h"

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

#define HEX_BAD ((size_t)-1)
static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
/* Strict hex decoder: "-" = empty.  The input length is validated (even, and at most 2*cap
 * digits) BEFORE anything is written; returns the byte count, or HEX_BAD on any error. */
static size_t hexdec(uint8_t *out, size_t cap, const char *hex)
{
    size_t len, i;
    if (!strcmp(hex, "-")) return 0;
    len = strlen(hex);
    if (len == 0 || len % 2 != 0 || len / 2 > cap) return HEX_BAD;
    for (i = 0; i < len / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return HEX_BAD;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return len / 2;
}

static int profile_id(const char *s)
{
    if (!strcmp(s, "WGHASH")) return NC_WGCM_PROFILE_WGHASH;
    if (!strcmp(s, "DGGP")) return NC_WGCM_PROFILE_DGGP;
    if (!strcmp(s, "AVANZI")) return NC_WGCM_PROFILE_AVANZI;
    return -1;
}

static char line[40000], f[7][20000];

static void run_kat(void)
{
    static uint8_t key[64], iv[64], aad[2048], pt[2048], ct[2048], tag[64], out[2048], otag[64];
    FILE *fp = fopen("wgcm_model_vectors.txt", "r");
    int n = 0, bad = 0, per[3] = {0, 0, 0};
    if (!fp) { printf("FAIL: cannot open wgcm_model_vectors.txt\n"); fails++; return; }
    while (fgets(line, sizeof line, fp)) {
        size_t kl, il, al, pl, cl, tl;
        int prof;
        if (line[0] == '#') continue;
        if (sscanf(line, "%19999s %19999s %19999s %19999s %19999s %19999s %19999s",
                   f[0], f[1], f[2], f[3], f[4], f[5], f[6]) != 7) continue;
        prof = profile_id(f[0]);
        if (prof < 0) { bad++; continue; }
        kl = hexdec(key, sizeof key, f[1]); il = hexdec(iv, sizeof iv, f[2]);
        al = hexdec(aad, sizeof aad, f[3]); pl = hexdec(pt, sizeof pt, f[4]);
        cl = hexdec(ct, sizeof ct, f[5]); tl = hexdec(tag, sizeof tag, f[6]);
        /* validate every length before it is used */
        if (kl != 32 || il != 24 || al == HEX_BAD || pl == HEX_BAD || cl != pl ||
            (tl != 16 && tl != 24 && tl != 32)) { bad++; continue; }
        if (nc_wgcm_encrypt_profile(prof, key, kl, iv, il, aad, al, pt, pl, out, otag, tl) ||
            memcmp(out, ct, pl) || memcmp(otag, tag, tl)) bad++;
        if (nc_wgcm_decrypt_profile(prof, key, kl, iv, il, aad, al, ct, cl, out, tag, tl) ||
            memcmp(out, pt, pl)) bad++;
        if (prof == NC_WGCM_PROFILE_DEFAULT &&   /* default entry points = WGHASH profile */
            (nc_wgcm_encrypt(key, kl, iv, il, aad, al, pt, pl, out, otag, tl) || memcmp(otag, tag, tl)))
            bad++;
        per[prof]++;
        n++;
    }
    fclose(fp);
    CHECK(per[0] >= 15 && per[1] >= 15 && per[2] >= 15 && bad == 0,
          "model vectors: %d mismatches of %d", bad, n);
    printf("wgcm: %d independent-model AEAD vectors (WGHASH %d, DGGP %d, AVANZI %d), %s\n",
           n, per[0], per[1], per[2], bad ? "FAILED" : "ok");
}

static void run_hash_kat(void)
{
    static uint8_t h[64], blocks[16384], exp[64], got[32];
    FILE *fp = fopen("nath_sarkar_hash_vectors.txt", "r");
    int n = 0, bad = 0;
    if (!fp) { printf("FAIL: cannot open nath_sarkar_hash_vectors.txt\n"); fails++; return; }
    while (fgets(line, sizeof line, fp)) {
        size_t hl, bl, el;
        int prof;
        if (line[0] == '#') continue;
        if (sscanf(line, "%19999s %19999s %19999s %19999s", f[0], f[1], f[2], f[3]) != 4) continue;
        prof = profile_id(f[0]);
        hl = hexdec(h, sizeof h, f[1]); bl = hexdec(blocks, sizeof blocks, f[2]); el = hexdec(exp, sizeof exp, f[3]);
        if (prof < 0 || hl != 32 || el != 32 || bl == HEX_BAD || bl % 32 != 0) { bad++; continue; }
        if (nc_wgcm_hash(prof, h, blocks, bl / 32, got) || memcmp(got, exp, 32)) bad++;
        n++;
    }
    fclose(fp);
    CHECK(n >= 30 && bad == 0, "Nath-Sarkar hash vectors: %d mismatches of %d", bad, n);
    printf("wgcm: %d Nath-Sarkar Poly-256/Polyval-256 vectors, %s\n", n, bad ? "FAILED" : "ok");
}

static uint64_t rs = 0x243f6a8885a308d3ULL;
static uint8_t rnd8(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint8_t)(rs >> 24); }
static void rndbuf(uint8_t *b, size_t n) { while (n--) *b++ = rnd8(); }
static int is_zero(const uint8_t *b, size_t n) { uint8_t a = 0; while (n--) a |= *b++; return a == 0; }

static void run_props(int prof)
{
    static uint8_t pt[1100], ct[1100], out[1100], aad[100];
    static const size_t lens[] = {0, 1, 16, 31, 32, 33, 63, 64, 65, 255, 256, 1000, 1100};
    static const size_t tls[] = {16, 24, 32};
    uint8_t key[32], iv[24], tag[32];
    size_t li, ti;
    int bad = 0, tamper_bad = 0;
#define ENC(...) nc_wgcm_encrypt_profile(prof, __VA_ARGS__)
#define DEC(...) nc_wgcm_decrypt_profile(prof, __VA_ARGS__)
    for (li = 0; li < sizeof lens / sizeof lens[0]; li++)
        for (ti = 0; ti < 3; ti++) {
            size_t len = lens[li], tl = tls[ti], al = (li * 7 + ti) % 100;
            int other = (prof + 1) % 3;
            rndbuf(key, 32); rndbuf(iv, 24); rndbuf(aad, al); rndbuf(pt, len);
            if (ENC(key, 32, iv, 24, aad, al, pt, len, ct, tag, tl)) { bad++; continue; }
            if (DEC(key, 32, iv, 24, aad, al, ct, len, out, tag, tl) || memcmp(out, pt, len)) bad++;
            memcpy(out, pt, len); /* in place both ways */
            if (ENC(key, 32, iv, 24, aad, al, out, len, out, tag, tl) || memcmp(out, ct, len)) bad++;
            if (DEC(key, 32, iv, 24, aad, al, out, len, out, tag, tl) || memcmp(out, pt, len)) bad++;
            if (len) {
                ct[len / 2] ^= 0x10;
                memset(out, 0xAA, len);
                if (!DEC(key, 32, iv, 24, aad, al, ct, len, out, tag, tl) || !is_zero(out, len)) tamper_bad++;
                ct[len / 2] ^= 0x10;
            }
            if (al) {
                aad[0] ^= 1;
                memset(out, 0xAA, len);
                if (!DEC(key, 32, iv, 24, aad, al, ct, len, out, tag, tl) || !is_zero(out, len)) tamper_bad++;
                aad[0] ^= 1;
            }
            tag[tl - 1] ^= 0x80;
            memset(out, 0xAA, len);
            if (!DEC(key, 32, iv, 24, aad, al, ct, len, out, tag, tl) || !is_zero(out, len)) tamper_bad++;
            tag[tl - 1] ^= 0x80;
            iv[23] ^= 1;
            memset(out, 0xAA, len);
            if (!DEC(key, 32, iv, 24, aad, al, ct, len, out, tag, tl) || !is_zero(out, len)) tamper_bad++;
            iv[23] ^= 1;
            /* a different profile must reject (hash differs) - except for empty A and C,
             * where every profile hashes the all-zero length block to S = 0 */
            memset(out, 0xAA, len);
            if ((len || al) && !nc_wgcm_decrypt_profile(other, key, 32, iv, 24, aad, al, ct, len, out, tag, tl) ||
                !is_zero(out, len)) tamper_bad++;
            if (!len && !al &&    /* ... so there the tags coincide (documented property) */
                nc_wgcm_decrypt_profile(other, key, 32, iv, 24, aad, al, ct, len, out, tag, tl)) tamper_bad++;
        }
    CHECK(bad == 0, "profile %d round trip: %d failures", prof, bad);
    CHECK(tamper_bad == 0, "profile %d tamper detection: %d failures", prof, tamper_bad);
    CHECK(ENC(key, 16, iv, 24, NULL, 0, pt, 32, ct, tag, 16) != 0, "keylen 16 must fail");
    CHECK(ENC(key, 32, iv, 12, NULL, 0, pt, 32, ct, tag, 16) != 0, "noncelen 12 must fail");
    CHECK(ENC(key, 32, iv, 24, NULL, 0, pt, 32, ct, tag, 12) != 0, "taglen 12 must fail");
    CHECK(ENC(key, 32, iv, 24, NULL, 5, pt, 32, ct, tag, 16) != 0, "NULL aad with aadlen must fail");
    CHECK(DEC(key, 32, iv, 24, NULL, 0, ct, 32, out, tag, 20) != 0, "taglen 20 must fail");
#undef ENC
#undef DEC
    printf("wgcm: profile %d round-trip/tamper %s\n", prof, (bad || tamper_bad) ? "FAILED" : "ok");
}

static void run_misc(void)
{
    static const uint8_t fixed[12] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab};
    uint8_t key[32] = {0}, iv[24], iv2[24], tag[32], buf[32] = {0}, h[32] = {0}, out[32];
    nc_wgcm_ivgen g;
    int i;
    CHECK(nc_wgcm_encrypt_profile(3, key, 32, buf, 24, NULL, 0, buf, 32, buf, tag, 16) != 0, "profile 3 must fail");
    CHECK(nc_wgcm_encrypt_profile(-1, key, 32, buf, 24, NULL, 0, buf, 32, buf, tag, 16) != 0, "profile -1 must fail");
    CHECK(nc_wgcm_hash(7, h, buf, 1, out) != 0, "hash with bad profile must fail");
    /* deterministic IV: fixed || 96-bit big-endian invocation counter from 0 */
    CHECK(nc_wgcm_ivgen_init_deterministic(&g, fixed) == 0, "ivgen init");
    for (i = 0; i < 3; i++) {
        CHECK(nc_wgcm_ivgen_next(&g, iv) == 0, "ivgen next");
        CHECK(!memcmp(iv, fixed, 12) && is_zero(iv + 12, 11) && iv[23] == i, "deterministic IV layout %d", i);
    }
    /* invocation limit: 2^64 - 1 IVs per generator (key) */
    g.count = NC_WGCM_MAX_INVOCATIONS - 1;
    CHECK(nc_wgcm_ivgen_next(&g, iv) == 0, "last permitted invocation");
    CHECK(is_zero(iv + 12, 4) && iv[16] == 0xff && iv[22] == 0xff && iv[23] == 0xfe, "last invocation field");
    CHECK(nc_wgcm_ivgen_next(&g, iv) != 0 && is_zero(iv, 24), "invocation limit must be enforced");
    /* random IV: 192 random bits */
    CHECK(nc_wgcm_ivgen_init_random(&g) == 0, "random ivgen init");
    CHECK(nc_wgcm_ivgen_next(&g, iv) == 0 && nc_wgcm_ivgen_next(&g, iv2) == 0 && memcmp(iv, iv2, 24),
          "random IVs");
    g.count = NC_WGCM_MAX_INVOCATIONS;
    CHECK(nc_wgcm_ivgen_next(&g, iv) != 0, "random ivgen limit");
    { /* parameter space: only 32-byte keys, 24-byte nonces and 16/24/32-byte tags exist */
        static const size_t badtag[] = {0, 1, 4, 8, 12, 15, 17, 23, 25, 31, 33, 64};
        static const size_t badnonce[] = {0, 8, 12, 16, 23, 25, 32};
        static const size_t badkey[] = {0, 16, 24, 31, 33, 64};
        uint8_t pt[40], ct[40], dt[40], t[64], k[64] = {9}, n[32] = {7};
        size_t j, tl;
        int prof;
        memset(pt, 0x33, sizeof pt);
        memset(ct, 0, sizeof ct);
        memset(t, 0, sizeof t);
        for (j = 0; j < sizeof badtag / sizeof badtag[0]; j++) {
            CHECK(nc_wgcm_encrypt(k, 32, n, 24, NULL, 0, pt, 40, ct, t, badtag[j]) != 0, "taglen %u accepted", (unsigned)badtag[j]);
            memset(dt, 0xAA, sizeof dt);
            CHECK(nc_wgcm_decrypt(k, 32, n, 24, NULL, 0, ct, 40, dt, t, badtag[j]) != 0 && is_zero(dt, 40),
                  "decrypt taglen %u accepted", (unsigned)badtag[j]);
        }
        for (j = 0; j < sizeof badnonce / sizeof badnonce[0]; j++)
            CHECK(nc_wgcm_encrypt(k, 32, n, badnonce[j], NULL, 0, pt, 40, ct, t, 32) != 0 &&
                  nc_wgcm_decrypt(k, 32, n, badnonce[j], NULL, 0, ct, 40, dt, t, 32) != 0,
                  "noncelen %u accepted", (unsigned)badnonce[j]);
        for (j = 0; j < sizeof badkey / sizeof badkey[0]; j++)
            CHECK(nc_wgcm_encrypt(k, badkey[j], n, 24, NULL, 0, pt, 40, ct, t, 32) != 0 &&
                  nc_wgcm_decrypt(k, badkey[j], n, 24, NULL, 0, ct, 40, dt, t, 32) != 0,
                  "keylen %u accepted", (unsigned)badkey[j]);
        CHECK(nc_wgcm_encrypt(NULL, 32, n, 24, NULL, 0, pt, 40, ct, t, 32) != 0 &&
              nc_wgcm_encrypt(k, 32, NULL, 24, NULL, 0, pt, 40, ct, t, 32) != 0 &&
              nc_wgcm_encrypt(k, 32, n, 24, NULL, 0, NULL, 40, ct, t, 32) != 0 &&
              nc_wgcm_encrypt(k, 32, n, 24, NULL, 0, pt, 40, NULL, t, 32) != 0 &&
              nc_wgcm_encrypt(k, 32, n, 24, NULL, 0, pt, 40, ct, NULL, 32) != 0 &&
              nc_wgcm_decrypt(k, 32, n, 24, NULL, 0, ct, 40, dt, NULL, 32) != 0, "NULL arguments accepted");
        /* empty message and empty AAD with NULL pointers (a pure MAC over nothing) */
        CHECK(nc_wgcm_encrypt(k, 32, n, 24, NULL, 0, NULL, 0, NULL, t, 16) == 0 &&
              nc_wgcm_decrypt(k, 32, n, 24, NULL, 0, NULL, 0, NULL, t, 16) == 0, "empty message with NULL buffers");
        t[0] ^= 1;
        CHECK(nc_wgcm_decrypt(k, 32, n, 24, NULL, 0, NULL, 0, NULL, t, 16) != 0, "empty message, bad tag accepted");
        /* every tag byte is compared, for every tag length and profile; a shorter tag is a
         * prefix of the 32-byte tag; a rejected in-place decryption erases the buffer */
        for (prof = 0; prof < 3; prof++)
            for (tl = 16; tl <= 32; tl += 8) {
                uint8_t t32[32];
                CHECK(nc_wgcm_encrypt_profile(prof, k, 32, n, 24, pt, 7, pt, 40, ct, t, tl) == 0 &&
                      nc_wgcm_encrypt_profile(prof, k, 32, n, 24, pt, 7, pt, 40, dt, t32, 32) == 0 &&
                      memcmp(t, t32, tl) == 0 && memcmp(ct, dt, 40) == 0, "tag %u is not a prefix of the 32-byte tag", (unsigned)tl);
                for (j = 0; j < tl; j++) {
                    t[j] ^= 0x04;
                    memcpy(dt, ct, 40);
                    CHECK(nc_wgcm_decrypt_profile(prof, k, 32, n, 24, pt, 7, dt, 40, dt, t, tl) != 0 && is_zero(dt, 40),
                          "profile %d taglen %u: bad tag byte %u accepted", prof, (unsigned)tl, (unsigned)j);
                    t[j] ^= 0x04;
                }
                CHECK(nc_wgcm_decrypt_profile(prof, k, 32, n, 24, pt, 7, ct, 40, dt, t, tl) == 0 && memcmp(dt, pt, 40) == 0,
                      "profile %d taglen %u round trip", prof, (unsigned)tl);
            }
    }
    printf("wgcm: profiles/IV generators %s\n", fails ? "FAILED" : "ok");
}

int main(void)
{
    run_kat();
    run_hash_kat();
    run_props(NC_WGCM_PROFILE_WGHASH);
    run_props(NC_WGCM_PROFILE_DGGP);
    run_props(NC_WGCM_PROFILE_AVANZI);
    run_misc();
    printf("wgcm: %s\n", fails ? "FAILED" : "all tests passed");
    return fails ? 1 : 0;
}
