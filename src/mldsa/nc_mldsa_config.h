/* libnewciphers - mldsa-native configuration (MLD_CONFIG_FILE), private.
 *
 * Derived from mldsa-native v2.1.0 mldsa/mldsa_native_config.h and
 * examples/monolithic_build_multilevel (Apache-2.0 OR ISC OR MIT).
 * Only the options that differ from upstream defaults are set here; see the upstream
 * file for the documentation of every option.
 *
 * Build model: ONE translation unit (nc_mldsa.c) includes mldsa_native.c three times
 * (ML-DSA-44 with the level-independent code, then 65 and 87 without it). All upstream
 * functions - internal and upstream "public" API - are static, so the only external
 * symbols of libnc_mldsa.a are the nc_mldsa_* wrappers defined in nc_mldsa.c. */
#ifndef MLD_CONFIG_H
#define MLD_CONFIG_H

/* Multi-level build: level-dependent (static) functions get the level appended to the
 * namespace prefix, e.g. nc_mldsa_up44_signature. */
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NAMESPACE_PREFIX nc_mldsa_up

/* Single-CU build: nothing from upstream has external linkage. The unused attribute
 * silences -Wunused-function for upstream API functions the wrapper does not call
 * (e.g. the SHAKE256 pre-hash convenience entry points). */
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static __attribute__((unused))

/* Pairwise consistency test after key generation (FIPS 140-3 IG 10.3.A; not required by
 * FIPS 204 itself): sign + verify with the fresh key, MLD_ERR_PCT_FAIL on mismatch.
 * Off by default (it roughly triples the cost of keygen); enable with the CMake option
 * NC_MLDSA_KEYGEN_PCT. */
#if defined(NC_MLDSA_KEYGEN_PCT)
#define MLD_CONFIG_KEYGEN_PCT
#endif

/* Portable C only: no native arithmetic / FIPS-202 backends, no assembly files.
 * (MLD_CONFIG_USE_NATIVE_BACKEND_* stay undefined.) The empty inline-asm value barrier
 * of ct.h is kept for GCC/Clang - it emits no instructions. */

/* Constant-time testing: upstream's MLD_CT_TESTING_SECRET / _DECLASSIFY hooks are
 * enabled only in the NC_CT_TESTING build; src/common.h routes them to NC_CT_SECRET /
 * NC_CT_DECLASSIFY (include/nc_ct.h), never to Valgrind directly. */
#if defined(NC_CT_TESTING)
#define MLD_CONFIG_CT_TESTING_ENABLED
#endif

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "nc_common.h"
#include "src/sys.h"

/* Zeroization (FIPS 204 Section 3.6.3, destruction of intermediate values):
 * mapped to the library-wide nc_memzero(), which the optimizer cannot remove. */
#define MLD_CONFIG_CUSTOM_ZEROIZE
static MLD_INLINE void mld_zeroize(void *ptr, size_t len)
{
  nc_memzero(ptr, len);
}

/* Randomness (FIPS 204 Section 3.6.1): nc_randombytes(); any failure is reported to
 * upstream as non-zero, which upstream turns into MLD_ERR_RNG_FAIL (outputs zeroized). */
#define MLD_CONFIG_CUSTOM_RANDOMBYTES
static MLD_INLINE int mld_randombytes(uint8_t *ptr, size_t len)
{
  return nc_randombytes(ptr, len) == NC_OK ? 0 : -1;
}
#endif /* !__ASSEMBLER__ */

#endif /* !MLD_CONFIG_H */
