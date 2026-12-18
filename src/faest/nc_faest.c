/* libnewciphers - FAEST wrapper around the upstream reference implementation.
 * SPDX-License-Identifier: MIT */
#include "nc_faest.h"
#include "faest.h"
#include "randomness.h"
#include <string.h>

/* Upstream ignores rand_bytes() failures (keygen would report success with a weak key).
 * Any RNG failure is recorded in a per-thread sticky flag and turned into NC_ERR below. */
static _Thread_local int nc_faest_rng_failed;

/* Upstream randomness.c is replaced by this: all randomness goes through nc_randombytes(). */
int rand_bytes(uint8_t *dst, size_t num_bytes) {
  if (nc_randombytes(dst, num_bytes) != NC_OK) {
    nc_faest_rng_failed = 1;
    memset(dst, 0, num_bytes);
    return -1;
  }
  return 0;
}

#define NC_FAEST_WRAP(lc, UC)                                                               \
  int nc_faest_##lc##_keypair(uint8_t *pk, uint8_t *sk) {                                   \
    nc_faest_rng_failed = 0;                                                                \
    if (faest_##lc##_keygen(pk, sk) != 0 || nc_faest_rng_failed) {                          \
      memset(sk, 0, FAEST_##UC##_PRIVATE_KEY_SIZE);                                         \
      return NC_ERR;                                                                        \
    }                                                                                       \
    return NC_OK;                                                                           \
  }                                                                                         \
  int nc_faest_##lc##_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,     \
                           const uint8_t *sk) {                                             \
    size_t len = FAEST_##UC##_SIGNATURE_SIZE;                                               \
    if (!siglen) return NC_ERR;                                                             \
    nc_faest_rng_failed = 0;                                                                \
    if (faest_##lc##_sign(sk, m, mlen, sig, &len) != 0 || nc_faest_rng_failed) {            \
      memset(sig, 0, FAEST_##UC##_SIGNATURE_SIZE);                                          \
      return NC_ERR;                                                                        \
    }                                                                                       \
    *siglen = len;                                                                          \
    return NC_OK;                                                                           \
  }                                                                                         \
  int nc_faest_##lc##_verify(const uint8_t *sig, size_t siglen, const uint8_t *m,           \
                             size_t mlen, const uint8_t *pk) {                              \
    return faest_##lc##_verify(pk, m, mlen, sig, siglen) == 0 ? NC_OK : NC_ERR;             \
  }

NC_FAEST_WRAP(128s, 128S)
NC_FAEST_WRAP(128f, 128F)
NC_FAEST_WRAP(192s, 192S)
NC_FAEST_WRAP(192f, 192F)
NC_FAEST_WRAP(256s, 256S)
NC_FAEST_WRAP(256f, 256F)
NC_FAEST_WRAP(em_128s, EM_128S)
NC_FAEST_WRAP(em_128f, EM_128F)
NC_FAEST_WRAP(em_192s, EM_192S)
NC_FAEST_WRAP(em_192f, EM_192F)
NC_FAEST_WRAP(em_256s, EM_256S)
NC_FAEST_WRAP(em_256f, EM_256F)
