/* libnewciphers - ML-DSA (FIPS 204) public wrapper around mldsa-native v2.1.0.
 *
 * Single compilation unit: mldsa_native.c (upstream "monolithic" build) is included once per
 * parameter set, following upstream examples/monolithic_build_multilevel. The configuration
 * (nc_mldsa_config.h) makes every upstream function static, so this file's nc_mldsa_* functions
 * are the only external symbols of libnc_mldsa.a. */
#include <stddef.h>
#include <stdint.h>
#include "nc_common.h"
#include "nc_mldsa.h"

#define MLD_CONFIG_FILE "nc_mldsa_config.h"

/* ML-DSA-44, together with the level-independent code (FIPS-202, NTT, reduction, ...) */
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

/* ML-DSA-65 and ML-DSA-87 reuse the shared code above */
#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"

/* Re-read the upstream size constants (the monolithic build #undef's them) and check them
 * against the public header. */
#define MLD_CONFIG_CONSTANTS_ONLY
#include "mldsa_native.h"

#define NC_MLDSA_ASSERT_SIZE(PS)                                                          \
  _Static_assert(NC_MLDSA_##PS##_PUBLICKEYBYTES == MLDSA##PS##_PUBLICKEYBYTES, "pk size"); \
  _Static_assert(NC_MLDSA_##PS##_SECRETKEYBYTES == MLDSA##PS##_SECRETKEYBYTES, "sk size"); \
  _Static_assert(NC_MLDSA_##PS##_BYTES == MLDSA##PS##_BYTES, "sig size")
NC_MLDSA_ASSERT_SIZE(44);
NC_MLDSA_ASSERT_SIZE(65);
NC_MLDSA_ASSERT_SIZE(87);
_Static_assert(NC_MLDSA_SEEDBYTES == MLDSA_SEEDBYTES, "seed size");
_Static_assert(NC_MLDSA_RNDBYTES == MLDSA_RNDBYTES, "rnd size");

/* Failure path of every signing wrapper: no partial signature is ever returned. */
static int nc_mldsa_sign_fail(uint8_t *sig, size_t sigbytes, size_t *siglen)
{
  if (sig != NULL) nc_memzero(sig, sigbytes);
  if (siglen != NULL) *siglen = 0;
  return NC_ERR;
}

/* Failure path of keypair: upstream leaves pk/sk unmodified on RNG failure; wipe them so a
 * caller that ignores the return value never uses a stale or partial key. */
static int nc_mldsa_keypair_fail(uint8_t *pk, size_t pkbytes, uint8_t *sk, size_t skbytes)
{
  nc_memzero(pk, pkbytes);
  nc_memzero(sk, skbytes);
  return NC_ERR;
}

/* All length checks below are on public lengths and happen before any upstream call.
 * Upstream itself rejects ctxlen > 255 (MLD_ERR_INVALID_ARG); the explicit check keeps the
 * contract independent of that. */
#define NC_MLDSA_WRAP(PS)                                                                       \
  int nc_mldsa_##PS##_keypair(uint8_t *pk, uint8_t *sk)                                         \
  {                                                                                             \
    if (pk == NULL || sk == NULL) return NC_ERR;                                                \
    if (nc_mldsa_up##PS##_keypair(pk, sk) == 0) return NC_OK;                                   \
    return nc_mldsa_keypair_fail(pk, NC_MLDSA_##PS##_PUBLICKEYBYTES, sk,                        \
                                 NC_MLDSA_##PS##_SECRETKEYBYTES);                               \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_keypair_internal(uint8_t *pk, uint8_t *sk,                                \
                                       const uint8_t xi[NC_MLDSA_SEEDBYTES])                    \
  {                                                                                             \
    if (pk == NULL || sk == NULL || xi == NULL) return NC_ERR;                                  \
    if (nc_mldsa_up##PS##_keypair_internal(pk, sk, xi) == 0) return NC_OK;                      \
    return nc_mldsa_keypair_fail(pk, NC_MLDSA_##PS##_PUBLICKEYBYTES, sk,                        \
                                 NC_MLDSA_##PS##_SECRETKEYBYTES);                               \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_sign_ctx(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,     \
                               const uint8_t *ctx, size_t ctxlen, const uint8_t *sk)            \
  {                                                                                             \
    if (sig == NULL || siglen == NULL || sk == NULL || (m == NULL && mlen != 0) ||              \
        (ctx == NULL && ctxlen != 0) || ctxlen > NC_MLDSA_CTX_MAXBYTES)                         \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    /* hedged ML-DSA.Sign (FIPS 204 Alg. 2): rnd comes from nc_randombytes() */                 \
    if (nc_mldsa_up##PS##_signature(sig, m, mlen, ctx, ctxlen, sk) != 0)                        \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    *siglen = NC_MLDSA_##PS##_BYTES;                                                            \
    return NC_OK;                                                                               \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,         \
                           const uint8_t *sk)                                                   \
  {                                                                                             \
    return nc_mldsa_##PS##_sign_ctx(sig, siglen, m, mlen, NULL, 0, sk);                         \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_sign_internal(uint8_t *sig, size_t *siglen, const uint8_t *mprime,        \
                                    size_t mprimelen, const uint8_t rnd[NC_MLDSA_RNDBYTES],     \
                                    const uint8_t *sk)                                          \
  {                                                                                             \
    if (sig == NULL || siglen == NULL || sk == NULL || rnd == NULL ||                           \
        (mprime == NULL && mprimelen != 0))                                                     \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    /* ML-DSA.Sign_internal (FIPS 204 Alg. 7) on the caller-formatted M' */                     \
    if (nc_mldsa_up##PS##_signature_internal(sig, mprime, mprimelen, NULL, 0, rnd, sk, 0) != 0) \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    *siglen = NC_MLDSA_##PS##_BYTES;                                                            \
    return NC_OK;                                                                               \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *m,           \
                                 size_t mlen, const uint8_t *ctx, size_t ctxlen,                \
                                 const uint8_t *pk)                                             \
  {                                                                                             \
    /* FIPS 204 Section 3.6.2: reject signatures of the wrong length */                         \
    if (sig == NULL || pk == NULL || siglen != NC_MLDSA_##PS##_BYTES ||                         \
        (m == NULL && mlen != 0) || (ctx == NULL && ctxlen != 0) ||                             \
        ctxlen > NC_MLDSA_CTX_MAXBYTES)                                                         \
      return NC_ERR;                                                                            \
    return nc_mldsa_up##PS##_verify(sig, m, mlen, ctx, ctxlen, pk) == 0 ? NC_OK : NC_ERR;       \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,  \
                             const uint8_t *pk)                                                 \
  {                                                                                             \
    return nc_mldsa_##PS##_verify_ctx(sig, siglen, m, mlen, NULL, 0, pk);                       \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_verify_internal(const uint8_t *sig, size_t siglen, const uint8_t *mprime, \
                                      size_t mprimelen, const uint8_t *pk)                      \
  {                                                                                             \
    if (sig == NULL || pk == NULL || siglen != NC_MLDSA_##PS##_BYTES ||                         \
        (mprime == NULL && mprimelen != 0))                                                     \
      return NC_ERR;                                                                            \
    return nc_mldsa_up##PS##_verify_internal(sig, mprime, mprimelen, NULL, 0, pk, 0) == 0       \
               ? NC_OK                                                                          \
               : NC_ERR;                                                                        \
  }

NC_MLDSA_WRAP(44)
NC_MLDSA_WRAP(65)
NC_MLDSA_WRAP(87)
