/* libnewciphers - ML-DSA: the native build of mldsa-native v2.1.0 (x86-64 AVX2, AArch64 Neon).
 *
 * The same single-compilation-unit build as nc_mldsa.c (upstream
 * examples/monolithic_build_multilevel_native), with upstream's default arithmetic and FIPS-202
 * backends enabled and the namespace prefix nc_mldsa_nup (nc_mldsa_config.h, section "native
 * build only"). The assembly is assembled from nc_mldsa_native_asm.S.
 *
 * Every upstream function stays static. The functions below are the only external symbols of
 * this object: one forwarder per upstream function the wrapper calls. They are called by
 * nc_mldsa.c only, after nc_cpu_has(NC_MLDSA_NATIVE_NEED) returned 1 for the operation
 * (nc_mldsa_internal.h). This file is compiled with the same options as nc_mldsa.c: no ISA
 * option, so the compiler generates no AVX2 / SHA3 instruction from the C code here. */
#include <stddef.h>
#include <stdint.h>
#include "nc_mldsa_internal.h"

#if NC_MLDSA_HAVE_NATIVE

#define NC_MLDSA_NATIVE_BUILD
#define MLD_CONFIG_FILE "nc_mldsa_config.h"

/* ML-DSA-44, together with the level-independent code (FIPS-202, NTT, backends, ...) */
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

#define NC_MLDSA_NATIVE_FWD(PS)                                                                   \
  int nc_mldsa_nat##PS##_keypair(uint8_t *pk, uint8_t *sk)                                        \
  {                                                                                               \
    return nc_mldsa_nup##PS##_keypair(pk, sk);                                                    \
  }                                                                                               \
  int nc_mldsa_nat##PS##_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t *seed)          \
  {                                                                                               \
    return nc_mldsa_nup##PS##_keypair_internal(pk, sk, seed);                                     \
  }                                                                                               \
  int nc_mldsa_nat##PS##_signature(uint8_t *sig, const uint8_t *m, size_t mlen,                   \
                                   const uint8_t *ctx, size_t ctxlen, const uint8_t *sk)          \
  {                                                                                               \
    return nc_mldsa_nup##PS##_signature(sig, m, mlen, ctx, ctxlen, sk);                           \
  }                                                                                               \
  int nc_mldsa_nat##PS##_signature_internal(uint8_t *sig, const uint8_t *m, size_t mlen,          \
                                            const uint8_t *pre, size_t prelen,                    \
                                            const uint8_t *rnd, const uint8_t *sk,                \
                                            int externalmu)                                       \
  {                                                                                               \
    return nc_mldsa_nup##PS##_signature_internal(sig, m, mlen, pre, prelen, rnd, sk, externalmu); \
  }                                                                                               \
  int nc_mldsa_nat##PS##_signature_pre_hash_internal(uint8_t *sig, const uint8_t *ph,             \
                                                     size_t phlen, const uint8_t *ctx,            \
                                                     size_t ctxlen, const uint8_t *rnd,           \
                                                     const uint8_t *sk, int hashalg)              \
  {                                                                                               \
    return nc_mldsa_nup##PS##_signature_pre_hash_internal(sig, ph, phlen, ctx, ctxlen, rnd, sk,   \
                                                          hashalg);                               \
  }                                                                                               \
  int nc_mldsa_nat##PS##_verify(const uint8_t *sig, const uint8_t *m, size_t mlen,                \
                                const uint8_t *ctx, size_t ctxlen, const uint8_t *pk)             \
  {                                                                                               \
    return nc_mldsa_nup##PS##_verify(sig, m, mlen, ctx, ctxlen, pk);                              \
  }                                                                                               \
  int nc_mldsa_nat##PS##_verify_internal(const uint8_t *sig, const uint8_t *m, size_t mlen,       \
                                         const uint8_t *pre, size_t prelen, const uint8_t *pk,    \
                                         int externalmu)                                          \
  {                                                                                               \
    return nc_mldsa_nup##PS##_verify_internal(sig, m, mlen, pre, prelen, pk, externalmu);         \
  }                                                                                               \
  int nc_mldsa_nat##PS##_verify_pre_hash_internal(const uint8_t *sig, const uint8_t *ph,          \
                                                  size_t phlen, const uint8_t *ctx,               \
                                                  size_t ctxlen, const uint8_t *pk, int hashalg)  \
  {                                                                                               \
    return nc_mldsa_nup##PS##_verify_pre_hash_internal(sig, ph, phlen, ctx, ctxlen, pk, hashalg); \
  }                                                                                               \
  int nc_mldsa_nat##PS##_verify_extmu(const uint8_t *sig, const uint8_t *mu, const uint8_t *pk)   \
  {                                                                                               \
    return nc_mldsa_nup##PS##_verify_extmu(sig, mu, pk);                                          \
  }                                                                                               \
  int nc_mldsa_nat##PS##_pk_from_sk(uint8_t *pk, const uint8_t *sk)                               \
  {                                                                                               \
    return nc_mldsa_nup##PS##_pk_from_sk(pk, sk);                                                 \
  }

NC_MLDSA_NATIVE_FWD(44)
NC_MLDSA_NATIVE_FWD(65)
NC_MLDSA_NATIVE_FWD(87)

#else
/* No native backend for this target or compiler, or NC_MLDSA_NATIVE is OFF: nothing to build.
 * (ISO C wants at least one declaration in a translation unit.) */
typedef int nc_mldsa_native_unused;
#endif /* NC_MLDSA_HAVE_NATIVE */
