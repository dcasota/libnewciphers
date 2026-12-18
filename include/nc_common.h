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

/* Fill buf with n cryptographically secure random bytes. Returns NC_OK on success.
 * Uses BCryptGenRandom on Windows, getrandom()/ /dev/urandom elsewhere.
 * Tests may install a deterministic DRBG (NIST AES-256 CTR_DRBG used for KAT generation)
 * through nc_randombytes_set_hook(). */
int nc_randombytes(uint8_t *buf, size_t n);

typedef int (*nc_randombytes_fn)(uint8_t *buf, size_t n);
/* Install an override RNG (pass NULL to restore the OS RNG). Not thread-safe; test use only. */
void nc_randombytes_set_hook(nc_randombytes_fn fn);

/* Securely wipe n bytes at p. Unlike memset(), this call is never removed by the optimizer
 * (dead-store elimination), so use it for every key, seed, state or plaintext buffer that is
 * cleared before going out of scope. */
void nc_memzero(void *p, size_t n);

#ifdef __cplusplus
}
#endif
#endif
