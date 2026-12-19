/* libnewciphers - ML-KEM (FIPS 203) on top of mlkem-native (portable C backend).
 *
 * Monolithic multi-level build: upstream mlkem_native.c is included once per parameter
 * set. With the configuration in nc_mlkem_config.h every upstream function has internal
 * linkage, so the wrappers below are the only exported symbols of libnc_mlkem.a. */
#include "nc_mlkem.h"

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

#define NC_MLKEM_DEFINE(PS)                                                                      \
    _Static_assert(NC_MLKEM_##PS##_PUBLICKEYBYTES == MLKEM##PS##_PUBLICKEYBYTES, "pk size");     \
    _Static_assert(NC_MLKEM_##PS##_SECRETKEYBYTES == MLKEM##PS##_SECRETKEYBYTES, "sk size");     \
    _Static_assert(NC_MLKEM_##PS##_CIPHERTEXTBYTES == MLKEM##PS##_CIPHERTEXTBYTES, "ct size");   \
    _Static_assert(NC_MLKEM_##PS##_BYTES == MLKEM##PS##_BYTES, "ss size");                       \
    int nc_mlkem_##PS##_keypair(uint8_t *pk, uint8_t *sk) {                                      \
        return nc_mlkem_mlk##PS##_keypair(pk, sk);                                               \
    }                                                                                            \
    int nc_mlkem_##PS##_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins) {         \
        return nc_mlkem_mlk##PS##_keypair_derand(pk, sk, coins);                                 \
    }                                                                                            \
    int nc_mlkem_##PS##_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {                    \
        return nc_mlkem_mlk##PS##_enc(ct, ss, pk);                                               \
    }                                                                                            \
    int nc_mlkem_##PS##_encaps_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk,               \
                                      const uint8_t *m) {                                        \
        return nc_mlkem_mlk##PS##_enc_derand(ct, ss, pk, m);                                     \
    }                                                                                            \
    int nc_mlkem_##PS##_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {              \
        return nc_mlkem_mlk##PS##_dec(ss, ct, sk);                                               \
    }                                                                                            \
    int nc_mlkem_##PS##_check_pk(const uint8_t *pk) { return nc_mlkem_mlk##PS##_check_pk(pk); }  \
    int nc_mlkem_##PS##_check_sk(const uint8_t *sk) { return nc_mlkem_mlk##PS##_check_sk(sk); }

NC_MLKEM_DEFINE(512)
NC_MLKEM_DEFINE(768)
NC_MLKEM_DEFINE(1024)
