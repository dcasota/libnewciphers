/* libnewciphers - system random number generator and secure wiping.
 *
 * Feature-test macros must come before the first header of this translation unit:
 *   __STDC_WANT_LIB_EXT1__  asks <string.h> for memset_s (C11 Annex K) where it exists;
 *   _DEFAULT_SOURCE / _GNU_SOURCE expose getrandom(), O_CLOEXEC and arc4random_buf() when the
 *   compiler runs in a strict ISO mode (-std=c11). */
#if !defined(__STDC_WANT_LIB_EXT1__)
#define __STDC_WANT_LIB_EXT1__ 1
#endif
#if !defined(_WIN32)
#if !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#endif

#include "nc_common.h"
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#elif defined(__linux__)
#include <errno.h>
#include <sys/types.h>
#include <sys/random.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || \
    defined(__DragonFly__)
#include <stdlib.h>
#define NC_HAVE_ARC4RANDOM_BUF 1
#elif defined(__unix__) || defined(__unix) || defined(__HAIKU__) || defined(__CYGWIN__)
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#define NC_HAVE_DEV_URANDOM 1
#else
#error "libnewciphers: no system RNG known for this platform; add one to os_random() in nc_randombytes.c"
#endif

/* The override is one process-wide function pointer. Loads and stores are atomic, so installing
 * or removing an RNG while other threads call nc_randombytes() is not a data race. */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
#include <stdatomic.h>
static _Atomic(nc_randombytes_fn) g_hook;
#define NC_HOOK_LOAD()   atomic_load_explicit(&g_hook, memory_order_acquire)
#define NC_HOOK_STORE(f) atomic_store_explicit(&g_hook, (f), memory_order_release)
#else
/* No C11 atomics (for example MSVC in C mode): a pointer-sized volatile object. Reads and writes
 * of a pointer are single machine operations on every platform this library supports. */
static nc_randombytes_fn volatile g_hook;
#define NC_HOOK_LOAD()   (g_hook)
#define NC_HOOK_STORE(f) (g_hook = (f))
#endif

void nc_randombytes_set_hook(nc_randombytes_fn fn) { NC_HOOK_STORE(fn); }

static int os_random(uint8_t *buf, size_t n) {
#if defined(_WIN32)
    while (n > 0) {
        ULONG chunk = n > 0x7fffffffUL ? 0x7fffffffUL : (ULONG)n;
        if (BCryptGenRandom(NULL, buf, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return NC_ERR;
        buf += chunk; n -= chunk;
    }
    return NC_OK;
#elif defined(__linux__)
    /* getrandom(flags = 0) blocks until the kernel pool has been initialised once and never
     * returns weak output. It may return fewer bytes than requested, and it fails with EINTR
     * when a signal handler runs while it waits: neither is an error. Everything else is
     * (ENOSYS on a kernel older than 3.17, a seccomp filter, ...) and is reported: there is
     * deliberately no fallback to a weaker source. */
    while (n > 0) {
        ssize_t r = getrandom(buf, n, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return NC_ERR;
        }
        if (r == 0) return NC_ERR;
        buf += r; n -= (size_t)r;
    }
    return NC_OK;
#elif defined(NC_HAVE_ARC4RANDOM_BUF)
    /* macOS, iOS and the BSDs: seeded from the kernel, fork-safe, cannot fail. */
    arc4random_buf(buf, n);
    return NC_OK;
#else
    /* Other POSIX systems: unbuffered read from /dev/urandom (stdio would keep a copy of the
     * random bytes in its buffer). The descriptor must be a character device, so a regular
     * file planted at that path in a broken chroot is rejected. */
    int fd, rc = NC_ERR;
    struct stat st;
    int flags = O_RDONLY;
#if defined(O_CLOEXEC)
    flags |= O_CLOEXEC;
#endif
#if defined(O_NOFOLLOW)
    flags |= O_NOFOLLOW;
#endif
    do {
        fd = open("/dev/urandom", flags);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return NC_ERR;
    if (fstat(fd, &st) == 0 && S_ISCHR(st.st_mode)) {
        rc = NC_OK;
        while (n > 0) {
            ssize_t r = read(fd, buf, n > 0x40000000UL ? 0x40000000UL : n);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) { rc = NC_ERR; break; }
            buf += r; n -= (size_t)r;
        }
    }
    while (close(fd) != 0 && errno == EINTR) { }
    return rc;
#endif
}

int nc_randombytes(uint8_t *buf, size_t n) {
    nc_randombytes_fn hook;
    if (n == 0) return NC_OK;
    if (buf == NULL) return NC_ERR;
    hook = NC_HOOK_LOAD();
    if (hook) return hook(buf, n) == 0 ? NC_OK : NC_ERR;
    return os_random(buf, n);
}

/* Secure zeroization: use a primitive the compiler is not allowed to remove as a dead store. */
void nc_memzero(void *p, size_t n) {
    if (p == NULL || n == 0) return;
#if defined(_WIN32)
    SecureZeroMemory(p, n);
#elif defined(__STDC_LIB_EXT1__)
    (void)memset_s(p, n, 0, n);
#elif defined(__GNUC__) || defined(__clang__)
    /* The empty asm statement takes the pointer as input and declares that it reads memory,
     * so the stores of the memset before it are observable and have to be kept. */
    memset(p, 0, n);
    __asm__ __volatile__("" : : "r"(p) : "memory");
#else
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;
#endif
}
