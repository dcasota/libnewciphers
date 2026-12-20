/* libnewciphers - ML-KEM (FIPS 203): the NATIVE build of mlkem-native.
 *
 * The same upstream source as nc_mlkem.c, built a second time with upstream's assembly backends
 * (x86_64: AVX2; AArch64: Neon and scalar Keccak), namespace prefix nc_mlkem_native (see
 * nc_mlkem_config.h). The assembly kernels themselves are assembled from nc_mlkem_native_asm.S.
 *
 * Nothing in this file decides whether the native code may run. The public functions in
 * nc_mlkem.c call the entry points below only after nc_cpu_has(NC_MLKEM_NATIVE_NEED) said yes
 * for the operation (nc_mlkem_internal.h). CMake compiles this file when the option
 * NC_MLKEM_NATIVE is on and it can assemble .S files; nc_mlkem_internal.h then decides from the
 * target whether there is a native build (x86_64, little-endian AArch64). Otherwise the file is
 * empty. */
#define NC_MLKEM_BUILD_NATIVE 1

#include "nc_mlkem_internal.h"

#if defined(NC_MLKEM_NATIVE)

/* ML-KEM-512, together with the level-independent code (FIPS 202, verify, ...) */
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED

/* ML-KEM-768 (re-uses the shared code) */
#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

/* ML-KEM-1024 */
#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_NO_SHARED

/* Entry points for the dispatcher in nc_mlkem.c (declared in nc_mlkem_internal.h). The upstream
 * functions they call are static in this translation unit. */
#define NC_MLKEM_NATIVE_DEFINE(PS)                                                               \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_keypair_derand(uint8_t *pk, uint8_t *sk,    \
                                                                    const uint8_t *coins) {      \
        return nc_mlkem_native##PS##_keypair_derand(pk, sk, coins);                              \
    }                                                                                            \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_keypair(uint8_t *pk, uint8_t *sk) {         \
        return nc_mlkem_native##PS##_keypair(pk, sk);                                            \
    }                                                                                            \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_encaps_derand(                              \
        uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m) {                         \
        return nc_mlkem_native##PS##_enc_derand(ct, ss, pk, m);                                  \
    }                                                                                            \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_encaps(uint8_t *ct, uint8_t *ss,            \
                                                            const uint8_t *pk) {                 \
        return nc_mlkem_native##PS##_enc(ct, ss, pk);                                            \
    }                                                                                            \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_decaps(uint8_t *ss, const uint8_t *ct,      \
                                                            const uint8_t *sk) {                 \
        return nc_mlkem_native##PS##_dec(ss, ct, sk);                                            \
    }                                                                                            \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_check_pk(const uint8_t *pk) {               \
        return nc_mlkem_native##PS##_check_pk(pk);                                               \
    }                                                                                            \
    NC_MLKEM_INTERNAL_API int nc_mlkem_native_##PS##_check_sk(const uint8_t *sk) {               \
        return nc_mlkem_native##PS##_check_sk(sk);                                               \
    }

NC_MLKEM_NATIVE_DEFINE(512)
NC_MLKEM_NATIVE_DEFINE(768)
NC_MLKEM_NATIVE_DEFINE(1024)

#else  /* !NC_MLKEM_NATIVE: no native backend for this target */
typedef int nc_mlkem_native_unused; /* ISO C: a translation unit must not be empty */
#endif /* NC_MLKEM_NATIVE */
