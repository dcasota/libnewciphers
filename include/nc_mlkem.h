/* libnewciphers - ML-KEM (FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism)
 *
 * Backed by mlkem-native v2.1.0 (pq-code-package; Apache-2.0 OR ISC OR MIT), portable C
 * backend only. Parameter sets: ML-KEM-512 (NIST category 1), ML-KEM-768 (category 3),
 * ML-KEM-1024 (category 5).
 *
 * Key formats are the FIPS 203 byte encodings: pk = ek (encapsulation key),
 * sk = dk = dk_PKE || ek || H(ek) || z (decapsulation key).
 *
 *   keypair         ML-KEM.KeyGen: draws d||z (64 bytes) from nc_randombytes().
 *   keypair_derand  ML-KEM.KeyGen_internal(d, z) with coins = d || z (64 bytes): the key pair
 *                   determined by the seed. This is the supported way to keep only the
 *                   64-byte seed as the private key (FIPS 203 section 3.3 allows storing
 *                   (d, z)) and to re-expand it into (ek, dk) when needed. The seed must come
 *                   from an approved RBG of at least the security strength of the parameter
 *                   set and must be protected like the decapsulation key itself.
 *   encaps          ML-KEM.Encaps: draws m (32 bytes) from nc_randombytes(). Performs the
 *                   FIPS 203 section 7.2 encapsulation-key modulus check first.
 *   encaps_derand   ML-KEM.Encaps_internal(ek, m) (incl. the modulus check). For known-answer
 *                   tests and for callers that supply m from their own approved RBG; m must
 *                   be fresh, uniformly random and secret for every call. Never derive m
 *                   from application data.
 *   decaps          ML-KEM.Decaps: performs the FIPS 203 section 7.3 decapsulation-key hash
 *                   check first. Uses implicit rejection: an invalid ciphertext yields the
 *                   pseudorandom key J(z || c) and still returns 0.
 *   check_pk / check_sk  the section 7.2 / 7.3 input checks on their own (0 = valid).
 *
 * All functions return 0 on success and a negative NC_MLKEM_ERR_* code on failure. On a
 * keypair failure pk and sk are zeroized; on an encaps failure (RNG error, invalid pk) ct and
 * ss are not written. The FIPS 203 section 7.1 ciphertext-type check
 * (correct length) is the caller's responsibility: ct must be exactly CIPHERTEXTBYTES long.
 *
 * With the CMake option NC_MLKEM_KEYGEN_PCT=ON, keypair and keypair_derand additionally run a
 * pairwise consistency test (encapsulate + decapsulate with the new key, FIPS 140-3 IG 10.3.A)
 * and return NC_MLKEM_ERR_PCT_FAIL if it does not pass. It is off by default: FIPS 203 does not
 * require it, and it more than doubles the cost of key generation.
 *
 * Input and output buffers must not overlap. The library keeps no global state; all functions
 * may be called concurrently from several threads.
 */
#ifndef NC_MLKEM_H
#define NC_MLKEM_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Error codes (identical to mlkem-native's MLK_ERR_*) */
#define NC_MLKEM_ERR_FAIL        (-1)
#define NC_MLKEM_ERR_RNG_FAIL    (-3) /* nc_randombytes() failed */
#define NC_MLKEM_ERR_INVALID_PK  (-4) /* FIPS 203 7.2 modulus check failed */
#define NC_MLKEM_ERR_INVALID_SK  (-5) /* FIPS 203 7.3 hash check failed */
#define NC_MLKEM_ERR_PCT_FAIL    (-6) /* pairwise consistency test failed (NC_MLKEM_KEYGEN_PCT builds only) */

/* Seed sizes for the deterministic (derandomized) entry points */
#define NC_MLKEM_KEYPAIR_SEEDBYTES 64 /* d || z */
#define NC_MLKEM_ENCAPS_SEEDBYTES  32 /* m */

/* ---- ML-KEM-512 ---- */
#define NC_MLKEM_512_PUBLICKEYBYTES  800
#define NC_MLKEM_512_SECRETKEYBYTES  1632
#define NC_MLKEM_512_CIPHERTEXTBYTES 768
#define NC_MLKEM_512_BYTES           32
int nc_mlkem_512_keypair(uint8_t *pk, uint8_t *sk);
int nc_mlkem_512_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mlkem_512_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int nc_mlkem_512_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
int nc_mlkem_512_encaps_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m);
int nc_mlkem_512_check_pk(const uint8_t *pk);
int nc_mlkem_512_check_sk(const uint8_t *sk);

/* ---- ML-KEM-768 ---- */
#define NC_MLKEM_768_PUBLICKEYBYTES  1184
#define NC_MLKEM_768_SECRETKEYBYTES  2400
#define NC_MLKEM_768_CIPHERTEXTBYTES 1088
#define NC_MLKEM_768_BYTES           32
int nc_mlkem_768_keypair(uint8_t *pk, uint8_t *sk);
int nc_mlkem_768_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mlkem_768_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int nc_mlkem_768_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
int nc_mlkem_768_encaps_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m);
int nc_mlkem_768_check_pk(const uint8_t *pk);
int nc_mlkem_768_check_sk(const uint8_t *sk);

/* ---- ML-KEM-1024 ---- */
#define NC_MLKEM_1024_PUBLICKEYBYTES  1568
#define NC_MLKEM_1024_SECRETKEYBYTES  3168
#define NC_MLKEM_1024_CIPHERTEXTBYTES 1568
#define NC_MLKEM_1024_BYTES           32
int nc_mlkem_1024_keypair(uint8_t *pk, uint8_t *sk);
int nc_mlkem_1024_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int nc_mlkem_1024_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int nc_mlkem_1024_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
int nc_mlkem_1024_encaps_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m);
int nc_mlkem_1024_check_pk(const uint8_t *pk);
int nc_mlkem_1024_check_sk(const uint8_t *sk);

#ifdef __cplusplus
}
#endif
#endif
