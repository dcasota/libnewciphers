/* libnewciphers - common definitions */
#ifndef NC_COMMON_H
#define NC_COMMON_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Return codes: 0 = success, non-zero = failure (verification failure, bad input, RNG error). */
#define NC_OK 0
#define NC_ERR (-1)

/* Fill buf with n cryptographically secure random bytes. Returns NC_OK on success, NC_ERR if the
 * random number generator failed (the content of buf is then unspecified and must not be used).
 * n == 0 always succeeds. Every key generation, encapsulation and randomized signature of the
 * library draws its randomness through this function.
 *
 * Source: BCryptGenRandom (Windows), getrandom() (Linux, Android; retried on EINTR, no fallback
 * to a weaker source), arc4random_buf() (macOS, iOS, the BSDs), /dev/urandom read without
 * buffering (other POSIX systems). Thread-safe. */
int nc_randombytes(uint8_t *buf, size_t n);

/* An RNG that replaces the system RNG: fill buf with n bytes, return 0 on success and non-zero on
 * failure (the failure is returned by nc_randombytes() as NC_ERR and from there by the scheme). */
typedef int (*nc_randombytes_fn)(uint8_t *buf, size_t n);

/* Install a process-wide override RNG, or pass NULL to restore the system RNG.
 *
 * Intended uses: a hardware RNG or an approved DRBG in production, and the deterministic NIST
 * AES-256 CTR_DRBG in the known-answer tests. The pointer is stored atomically, so the call may
 * race with nc_randombytes() in other threads without undefined behaviour; a call that is already
 * inside the previous RNG finishes with it. The override is called concurrently from every thread
 * that uses the library: it must be thread-safe itself (the test DRBGs are not, which is why the
 * tests are single-threaded). The override must be cryptographically secure; the library adds
 * nothing to its output. */
void nc_randombytes_set_hook(nc_randombytes_fn fn);

/* Securely wipe n bytes at p. Unlike memset(), this call is never removed by the optimizer
 * (dead-store elimination), so use it for every key, seed, state or plaintext buffer that is
 * cleared before going out of scope. */
void nc_memzero(void *p, size_t n);

#ifdef __cplusplus
}
#endif
#endif
