#include "nc_common.h"
#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#else
#include <stdio.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

static nc_randombytes_fn g_hook = 0;
void nc_randombytes_set_hook(nc_randombytes_fn fn) { g_hook = fn; }

static int os_random(uint8_t *buf, size_t n) {
#if defined(_WIN32)
    while (n > 0) {
        ULONG chunk = n > 0x7fffffffUL ? 0x7fffffffUL : (ULONG)n;
        if (BCryptGenRandom(NULL, buf, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return NC_ERR;
        buf += chunk; n -= chunk;
    }
    return NC_OK;
#elif defined(__linux__)
    while (n > 0) {
        ssize_t r = getrandom(buf, n, 0);
        if (r < 0) return NC_ERR;
        buf += r; n -= (size_t)r;
    }
    return NC_OK;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return NC_ERR;
    size_t r = fread(buf, 1, n, f);
    fclose(f);
    return r == n ? NC_OK : NC_ERR;
#endif
}

int nc_randombytes(uint8_t *buf, size_t n) {
    if (g_hook) return g_hook(buf, n);
    return os_random(buf, n);
}

/* Secure zeroization. Prefer the platform primitive the compiler is not allowed to elide;
 * otherwise write through a volatile pointer, followed by a compiler barrier. */
#if defined(__STDC_LIB_EXT1__)
#define __STDC_WANT_LIB_EXT1__ 1
#endif
#include <string.h>
void nc_memzero(void *p, size_t n) {
    if (p == NULL || n == 0) return;
#if defined(_WIN32)
    SecureZeroMemory(p, n);
#elif defined(__STDC_LIB_EXT1__)
    memset_s(p, n, 0, n);
#else
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
#endif
}
