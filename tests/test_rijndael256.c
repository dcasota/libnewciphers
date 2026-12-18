/* libnewciphers - Rijndael-256 tests
 * 1. Published vector (Gladman's Rijndael set, as shipped in Bouncy Castle RijndaelTest #21)
 * 2. ecb_vk / ecb_vt / ecb_tbl KAT files (AES-submission layout, Nb=8, Nk=8), generated with
 *    an independent implementation (Bram Cohen's public-domain rijndael.py), see README
 * 3. 1000-fold iterated encryption chain, round-trip, in-place, bad key length */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "nc_rijndael256.h"

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

static int hex2bin(uint8_t *out, size_t outlen, const char *hex)
{
    size_t i;
    if (strlen(hex) < 2 * outlen) return -1;
    for (i = 0; i < outlen; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

/* Parse a KAT file; fixed_key / fixed_pt carry values that are given once in the header. */
static int run_kat_file(const char *fn)
{
    FILE *f = fopen(fn, "r");
    char line[512];
    uint8_t key[32] = {0}, pt[32] = {0}, ct[32], out[32];
    int have_ct = 0, n = 0, bad = 0;
    if (!f) { printf("FAIL: cannot open %s\n", fn); fails++; return 0; }
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!strncmp(line, "KEY=", 4)) hex2bin(key, 32, line + 4);
        else if (!strncmp(line, "PT=", 3)) hex2bin(pt, 32, line + 3);
        else if (!strncmp(line, "CT=", 3)) { hex2bin(ct, 32, line + 3); have_ct = 1; }
        if (have_ct) {
            nc_rijndael256_ctx ctx;
            have_ct = 0;
            if (nc_rijndael256_init(&ctx, key, 32) != 0) { bad++; continue; }
            nc_rijndael256_encrypt_block(&ctx, out, pt);
            if (memcmp(out, ct, 32)) bad++;
            nc_rijndael256_decrypt_block(&ctx, out, ct);
            if (memcmp(out, pt, 32)) bad++;
            n++;
        }
    }
    fclose(f);
    CHECK(bad == 0, "%s: %d mismatches", fn, bad);
    printf("%s: %d vectors, %s\n", fn, n, bad ? "FAILED" : "ok");
    return n;
}

static uint64_t rng_state = 0x0123456789abcdefULL;
static uint8_t rnd8(void)
{
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
    return (uint8_t)(rng_state >> 24);
}

int main(void)
{
    nc_rijndael256_ctx ctx;
    uint8_t key[32], pt[32], ct[32], out[32], exp[32];
    int i, j, n;

    /* 1. Published vector: Rijndael Nb=8, Nk=8 */
    hex2bin(key, 32, "2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfe");
    hex2bin(pt, 32, "3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8");
    hex2bin(exp, 32, "a49406115dfb30a40418aafa4869b7c6a886ff31602a7dd19c889dc64f7e4e7a");
    CHECK(nc_rijndael256_init(&ctx, key, 32) == 0, "init");
    nc_rijndael256_encrypt_block(&ctx, ct, pt);
    CHECK(memcmp(ct, exp, 32) == 0, "published Rijndael-256 vector (encrypt)");
    nc_rijndael256_decrypt_block(&ctx, out, ct);
    CHECK(memcmp(out, pt, 32) == 0, "published Rijndael-256 vector (decrypt)");

    /* 2. KAT files */
    n = run_kat_file("ecb_vk.txt") + run_kat_file("ecb_vt.txt") + run_kat_file("ecb_tbl.txt");
    CHECK(n == 256 + 256 + 64, "expected 576 KAT vectors, got %d", n);

    /* 3a. iterated chain, key = 00..1f, PT = 0, 1000 encryptions (value from rijndael.py) */
    for (i = 0; i < 32; i++) key[i] = (uint8_t)i;
    memset(out, 0, 32);
    nc_rijndael256_init(&ctx, key, 32);
    for (i = 0; i < 1000; i++) nc_rijndael256_encrypt_block(&ctx, out, out); /* in place */
    hex2bin(exp, 32, "5577542b847d3417be4008e5288f7efbcbb6a626a23733898610d30cff4be40a");
    CHECK(memcmp(out, exp, 32) == 0, "1000-iteration chain");
    for (i = 0; i < 1000; i++) nc_rijndael256_decrypt_block(&ctx, out, out);
    for (i = 0, j = 0; i < 32; i++) j |= out[i];
    CHECK(j == 0, "1000-iteration chain decrypt back to zero");

    /* 3b. random round trips */
    for (n = 0; n < 200; n++) {
        for (i = 0; i < 32; i++) { key[i] = rnd8(); pt[i] = rnd8(); }
        nc_rijndael256_init(&ctx, key, 32);
        nc_rijndael256_encrypt_block(&ctx, ct, pt);
        nc_rijndael256_decrypt_block(&ctx, out, ct);
        CHECK(memcmp(out, pt, 32) == 0 && memcmp(ct, pt, 32) != 0, "round trip %d", n);
    }

    /* 3c. key sizes not allowed by NIST's proposal are rejected */
    CHECK(nc_rijndael256_init(&ctx, key, 16) != 0, "keylen 16 must be rejected");
    CHECK(nc_rijndael256_init(&ctx, key, 24) != 0, "keylen 24 must be rejected");
    CHECK(nc_rijndael256_init(&ctx, NULL, 32) != 0, "NULL key must be rejected");
    nc_rijndael256_clear(&ctx);

    printf("rijndael256: %s\n", fails ? "FAILED" : "all tests passed");
    return fails ? 1 : 0;
}
