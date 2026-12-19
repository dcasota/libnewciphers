/* libnewciphers - mlkem-native configuration (replaces upstream mlkem_native_config.h).
 * Selected via -DMLK_CONFIG_FILE="nc_mlkem_config.h".
 *
 * Monolithic multi-level build: src/mlkem/nc_mlkem.c includes upstream mlkem_native.c
 * once per parameter set (512 / 768 / 1024). All upstream functions and data
 * (internal AND upstream "external" API) get internal linkage (static), so the only
 * exported symbols are the nc_mlkem_* wrappers defined in nc_mlkem.c. The upstream
 * namespace prefix is set to nc_mlkem_mlk anyway (-> nc_mlkem_mlk512_enc, ...), so even a
 * non-static build would stay inside the nc_mlkem_ namespace.
 *
 * Only the portable C backend is used: MLK_CONFIG_USE_NATIVE_BACKEND_ARITH and
 * MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202 are NOT defined, and the native/ trees are not
 * vendored. */
#ifndef NC_MLKEM_CONFIG_H
#define NC_MLKEM_CONFIG_H

/* MLK_CONFIG_PARAMETER_SET is set by nc_mlkem.c before each inclusion. */
#define MLK_CONFIG_NAMESPACE_PREFIX nc_mlkem_mlk
#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static

/* Pairwise consistency test (encaps + decaps with the fresh key, MLK_ERR_PCT_FAIL on a
 * mismatch). It is a FIPS 140-3 module requirement (IG 10.3.A), not a FIPS 203 one, so it
 * is off by default to keep keygen at its specified cost; the CMake option
 * NC_MLKEM_KEYGEN_PCT turns it on for deployments that want the self-check. */
#if defined(NC_MLKEM_KEYGEN_PCT)
#define MLK_CONFIG_KEYGEN_PCT
#endif

/* Constant-time testing: route upstream secret/declassify markings through
 * include/nc_ct.h (see the small patch in upstream/mlkem/src/common.h). */
#if defined(NC_CT_TESTING)
#define MLK_CONFIG_CT_TESTING_ENABLED
#endif

/* Randomness: the library-wide RNG. A failure is reported as MLK_ERR_RNG_FAIL. */
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "nc_common.h"
#include "src/sys.h"
static MLK_INLINE int mlk_randombytes(uint8_t *ptr, size_t len)
{
  return nc_randombytes(ptr, len) == NC_OK ? 0 : -1;
}
#endif

/* Zeroization of secrets: the library-wide wipe that is never optimized away. */
#define MLK_CONFIG_CUSTOM_ZEROIZE
#if !defined(__ASSEMBLER__)
static MLK_INLINE void mlk_zeroize(void *ptr, size_t len)
{
  nc_memzero(ptr, len);
}
#endif

/* Default namespace (required by upstream internals; unused because of the explicit
 * MLK_CONFIG_NAMESPACE_PREFIX above). */
#define MLK_DEFAULT_NAMESPACE_PREFIX PQCP_MLKEM_NATIVE_MLKEM

#endif /* NC_MLKEM_CONFIG_H */
