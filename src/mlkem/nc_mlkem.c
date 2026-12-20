/* libnewciphers - ML-KEM (FIPS 203) on top of mlkem-native.
 *
 * This translation unit is the PORTABLE build (upstream's C backend) and the public API.
 * Monolithic multi-level build: upstream mlkem_native.c is included once per parameter set.
 * With the configuration in nc_mlkem_config.h every upstream function has internal linkage.
 *
 * Where CMake enables it (NC_MLKEM_NATIVE), nc_mlkem_native.c holds a second build of the same
 * source with upstream's assembly backends. Each public function below asks the CPU feature
 * module ONCE (nc_mlkem_use_native) and runs the whole operation in the build it selects; see
 * nc_mlkem_internal.h. The portable build is byte for byte the code that was used before the
 * native build existed. */
#include "nc_mlkem.h"
#include "nc_mlkem_internal.h"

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

/* The upstream API header is needed once more for the size and error constants. */
#define MLK_CONFIG_CONSTANTS_ONLY
#include "mlkem_native.h"

_Static_assert(NC_MLKEM_ERR_FAIL == MLK_ERR_FAIL, "error code");
_Static_assert(NC_MLKEM_ERR_RNG_FAIL == MLK_ERR_RNG_FAIL, "error code");
_Static_assert(NC_MLKEM_ERR_INVALID_PK == MLK_ERR_INVALID_PK, "error code");
_Static_assert(NC_MLKEM_ERR_INVALID_SK == MLK_ERR_INVALID_SK, "error code");
_Static_assert(NC_MLKEM_ERR_PCT_FAIL == MLK_ERR_PCT_FAIL, "error code");
_Static_assert(NC_MLKEM_KEYPAIR_SEEDBYTES == 2 * MLKEM_SYMBYTES, "seed size");
_Static_assert(NC_MLKEM_ENCAPS_SEEDBYTES == MLKEM_SYMBYTES, "seed size");

/* ---- selection between the two builds ------------------------------------------------------
 *
 * The one place that decides. It reads the CPU feature set (two atomic loads after the first
 * call; src/common/nc_cpu.h) and nothing else: no argument, key or other secret takes part. */
#if defined(NC_MLKEM_NATIVE)
static int nc_mlkem_use_native(void)
{
    return nc_cpu_has(NC_MLKEM_NATIVE_NEED);
}
#define NC_MLKEM_DISPATCH(PS, FN, ARGS)                                                          \
    do {                                                                                         \
        if (nc_mlkem_use_native()) return nc_mlkem_native_##PS##_##FN ARGS;                      \
    } while (0)
#else
#define NC_MLKEM_DISPATCH(PS, FN, ARGS) do { } while (0)
#endif

#define NC_MLKEM_DEFINE(PS)                                                                      \
    _Static_assert(NC_MLKEM_##PS##_PUBLICKEYBYTES == MLKEM##PS##_PUBLICKEYBYTES, "pk size");     \
    _Static_assert(NC_MLKEM_##PS##_SECRETKEYBYTES == MLKEM##PS##_SECRETKEYBYTES, "sk size");     \
    _Static_assert(NC_MLKEM_##PS##_CIPHERTEXTBYTES == MLKEM##PS##_CIPHERTEXTBYTES, "ct size");   \
    _Static_assert(NC_MLKEM_##PS##_BYTES == MLKEM##PS##_BYTES, "ss size");                       \
    int nc_mlkem_##PS##_keypair(uint8_t *pk, uint8_t *sk) {                                      \
        NC_MLKEM_DISPATCH(PS, keypair, (pk, sk));                                                \
        return nc_mlkem_mlk##PS##_keypair(pk, sk);                                               \
    }                                                                                            \
    int nc_mlkem_##PS##_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins) {         \
        NC_MLKEM_DISPATCH(PS, keypair_derand, (pk, sk, coins));                                  \
        return nc_mlkem_mlk##PS##_keypair_derand(pk, sk, coins);                                 \
    }                                                                                            \
    int nc_mlkem_##PS##_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {                    \
        NC_MLKEM_DISPATCH(PS, encaps, (ct, ss, pk));                                             \
        return nc_mlkem_mlk##PS##_enc(ct, ss, pk);                                               \
    }                                                                                            \
    int nc_mlkem_##PS##_encaps_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk,               \
                                      const uint8_t *m) {                                        \
        NC_MLKEM_DISPATCH(PS, encaps_derand, (ct, ss, pk, m));                                   \
        return nc_mlkem_mlk##PS##_enc_derand(ct, ss, pk, m);                                     \
    }                                                                                            \
    int nc_mlkem_##PS##_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {              \
        NC_MLKEM_DISPATCH(PS, decaps, (ss, ct, sk));                                             \
        return nc_mlkem_mlk##PS##_dec(ss, ct, sk);                                               \
    }                                                                                            \
    int nc_mlkem_##PS##_check_pk(const uint8_t *pk) {                                            \
        NC_MLKEM_DISPATCH(PS, check_pk, (pk));                                                   \
        return nc_mlkem_mlk##PS##_check_pk(pk);                                                  \
    }                                                                                            \
    int nc_mlkem_##PS##_check_sk(const uint8_t *sk) {                                            \
        NC_MLKEM_DISPATCH(PS, check_sk, (sk));                                                   \
        return nc_mlkem_mlk##PS##_check_sk(sk);                                                  \
    }

NC_MLKEM_DEFINE(512)
NC_MLKEM_DEFINE(768)
NC_MLKEM_DEFINE(1024)

/* ---- private queries for the test programs (nc_mlkem_internal.h) ------------------------- */

NC_MLKEM_INTERNAL_API int nc_mlkem_internal_native_built(void)
{
#if defined(NC_MLKEM_NATIVE)
    return 1;
#else
    return 0;
#endif
}

NC_MLKEM_INTERNAL_API int nc_mlkem_internal_native_selected(void)
{
#if defined(NC_MLKEM_NATIVE)
    return nc_mlkem_use_native();
#else
    return 0;
#endif
}

NC_MLKEM_INTERNAL_API const char *nc_mlkem_internal_native_name(void)
{
#if defined(NC_MLKEM_NATIVE)
    return NC_MLKEM_NATIVE_NAME;
#else
    return "none";
#endif
}

NC_MLKEM_INTERNAL_API uint32_t nc_mlkem_internal_native_need(void)
{
#if defined(NC_MLKEM_NATIVE)
    return NC_MLKEM_NATIVE_NEED;
#else
    return 0;
#endif
}
