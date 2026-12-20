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

/* Which CPU features the library uses in this process, for logs, bug reports and for checking
 * that a setting of the environment variable NC_CPU_DISABLE took effect.
 *
 * Writes the names of the instruction-set extensions that the library found on this machine and
 * is allowed to use, separated by single spaces, as a NUL-terminated string into buf, for
 * example "sse2 ssse3 sse4_1 aes pclmulqdq avx avx2 bmi1 bmi2 adx" or "asimd aes pmull sha2".
 * The names are those of Linux /proc/cpuinfo, on every operating system; the string is empty on
 * a machine or in a build where nothing was detected. A feature in the list is available to the
 * library; whether a scheme has code that uses it is a property of the scheme.
 *
 * Returns the length of the complete list (without the NUL). If that is >= buflen the text in
 * buf was cut short (it is still NUL-terminated when buflen > 0); buf may be NULL when buflen
 * is 0, to ask for the length only. 256 bytes are always enough. Thread-safe.
 *
 * NC_CPU_DISABLE=<name>[,<name>...] removes features from this list before the first use of the
 * library in a process: every scheme then runs its portable code where it would have used one
 * of them. It can only remove (rules: README.md, "CPU features"). */
size_t nc_cpu_features(char *buf, size_t buflen);

#ifdef __cplusplus
}
#endif
#endif
