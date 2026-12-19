/* Tests of the shared core (nc_common): system RNG, RNG override, secure wiping. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_common.h"

static int failures = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            printf("FAIL line %d: %s\n", __LINE__, #cond);                   \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static unsigned hook_calls;
static int counting_rng(uint8_t *b, size_t n) {
    hook_calls++;
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)i;
    return 0;
}
static int failing_rng(uint8_t *b, size_t n) { (void)b; (void)n; hook_calls++; return NC_ERR; }
static int odd_error_rng(uint8_t *b, size_t n) { (void)b; (void)n; return 7; }

/* Every byte position of a buffer of the given size must take more than one value over a few
 * draws: catches a short fill (a tail left untouched) for sizes around internal chunk limits. */
static void check_fills_everything(size_t n) {
    uint8_t *ref = malloc(n + 16), *cur = malloc(n + 16), *changed = calloc(n, 1);
    if (!ref || !cur || !changed) { CHECK(!"malloc"); free(ref); free(cur); free(changed); return; }
    memset(ref, 0xA5, n + 16);
    CHECK(nc_randombytes(ref, n) == NC_OK);
    for (int round = 0; round < 8; round++) {
        memset(cur, 0xA5, n + 16);
        CHECK(nc_randombytes(cur, n) == NC_OK);
        for (size_t i = 0; i < n; i++) changed[i] |= (uint8_t)(cur[i] ^ ref[i]);
        for (size_t i = n; i < n + 16; i++) CHECK(cur[i] == 0xA5); /* no overrun */
    }
    size_t stuck = 0;
    for (size_t i = 0; i < n; i++) stuck += changed[i] == 0;
    /* P(one position repeats its value in all 8 draws) = 2^-64 */
    CHECK(stuck == 0);
    free(ref); free(cur); free(changed);
}

int main(void) {
    /* system RNG */
    {
        uint8_t a[64], b[64], z[64] = {0};
        memset(a, 0, sizeof a); memset(b, 0, sizeof b);
        CHECK(nc_randombytes(a, sizeof a) == NC_OK);
        CHECK(nc_randombytes(b, sizeof b) == NC_OK);
        CHECK(memcmp(a, b, sizeof a) != 0);
        CHECK(memcmp(a, z, sizeof a) != 0);
        CHECK(nc_randombytes(a, 0) == NC_OK);
        CHECK(nc_randombytes(NULL, 0) == NC_OK);
        CHECK(nc_randombytes(NULL, 1) == NC_ERR);
        /* 256 is the getentropy limit, 33554431 the largest single getrandom() result on Linux */
        check_fills_everything(1);
        check_fills_everything(255);
        check_fills_everything(256);
        check_fills_everything(257);
        check_fills_everything(65537);
        check_fills_everything((size_t)33554431 + 4097);

        /* crude sanity check of the distribution: bit balance over 1 MiB (expect 50 % +- 0.2 %) */
        size_t n = 1u << 20, ones = 0;
        uint8_t *big = malloc(n);
        CHECK(big != NULL);
        if (big) {
            CHECK(nc_randombytes(big, n) == NC_OK);
            for (size_t i = 0; i < n; i++)
                for (int k = 0; k < 8; k++) ones += (big[i] >> k) & 1;
            CHECK(ones > 8 * n / 2 - 8 * n / 500 && ones < 8 * n / 2 + 8 * n / 500);
            free(big);
        }
    }
    /* override: used, error codes normalised to NC_ERR, removable */
    {
        uint8_t a[8], expect[8] = {0, 1, 2, 3, 4, 5, 6, 7};
        nc_randombytes_set_hook(counting_rng);
        hook_calls = 0;
        CHECK(nc_randombytes(a, sizeof a) == NC_OK);
        CHECK(memcmp(a, expect, sizeof a) == 0);
        CHECK(hook_calls == 1);
        CHECK(nc_randombytes(a, 0) == NC_OK);
        CHECK(hook_calls == 1); /* nothing to draw: the RNG is not consulted */
        nc_randombytes_set_hook(failing_rng);
        CHECK(nc_randombytes(a, sizeof a) == NC_ERR);
        nc_randombytes_set_hook(odd_error_rng);
        CHECK(nc_randombytes(a, sizeof a) == NC_ERR);
        nc_randombytes_set_hook(NULL);
        memcpy(a, expect, sizeof a);
        CHECK(nc_randombytes(a, sizeof a) == NC_OK);
        CHECK(memcmp(a, expect, sizeof a) != 0); /* 2^-64 */
    }
    /* nc_memzero */
    {
        uint8_t buf[1024 + 2];
        for (size_t len = 0; len <= 1024; len += (len < 70 ? 1 : 159)) {
            memset(buf, 0xEE, sizeof buf);
            nc_memzero(buf + 1, len);
            CHECK(buf[0] == 0xEE && buf[len + 1] == 0xEE);
            for (size_t i = 0; i < len; i++) CHECK(buf[1 + i] == 0);
        }
        nc_memzero(NULL, 0);
        nc_memzero(NULL, 16); /* tolerated: nothing to wipe */
    }
    printf("%s\n", failures ? "COMMON TESTS FAILED" : "ALL OK");
    return failures != 0;
}
