/**
 * @file hqc-kem.c
 * @brief Implementation of hqc-kem.h
 */

#include "hqc-kem.h"
#include <stdint.h>
#include <string.h>
#include "crypto_memset.h"
#include "hqc.h"
#include "parameters.h"
#include "parsing.h"
#include "randombytes.h"
#include "symmetric.h"
#include "vector.h"

/**
 * @brief Internal key generation: derives the KEM keypair from a master seed.
 *
 * This follows a KeyGen_internal flow, deriving the keypair from the single seed
 * `seed_kem`:
 *  - seed_pke          <- XOF(seed_kem)
 *  - (ek_pke, dk_pke)  <- HQC-PKE.KeyGen(seed_pke)
 *  - ek_kem            <- ek_pke
 *  - dk_kem            <- seed_kem
 *
 * Decapsulation performs the same derivation inline on `dk_kem`, and additionally
 * squeezes `sigma` for implicit rejection (which key generation does not need).
 *
 * @param[out] ek_kem   Pointer to the output buffer where the encapsulation key will be stored.
 * @param[out] dk_kem   Pointer to the output buffer where the decapsulation key will be stored.
 * @param[in]  seed_kem Pointer to the KEM master seed.
 *
 * @return 0 on success.
 */
static int8_t hqc_kem_keygen_internal(uint8_t *ek_kem, uint8_t *dk_kem, const uint8_t *seed_kem) {
    uint8_t seed_pke[SEED_BYTES] = {0};
    uint8_t ek_pke[PUBLIC_KEY_BYTES_PKE] = {0};
    uint8_t dk_pke[SECRET_KEY_BYTES_PKE] = {0};
    shake256_xof_ctx ctx_kem = {0};

    // Derive seed_pke from seed_kem
    xof_init_dom_sep(&ctx_kem, seed_kem, SEED_BYTES, PARAM_K);
    xof_get_bytes(&ctx_kem, seed_pke, SEED_BYTES);

    // Compute HQC-PKE keypair, then assemble the KEM keys
    hqc_pke_keygen(ek_pke, dk_pke, seed_pke);
    memcpy(ek_kem, ek_pke, PUBLIC_KEY_BYTES_PKE);
    memcpy(dk_kem, seed_kem, SEED_BYTES);

    // Zeroize sensitive data
    memset_zero(seed_pke, sizeof seed_pke);
    memset_zero(dk_pke, sizeof dk_pke);
    memset_zero(&ctx_kem, sizeof ctx_kem);

    return 0;
}

/**
 * @brief Generates a keypair for the KEM (Key Encapsulation Mechanism) scheme.
 *
 * This function generates a public/private keypair used for key encapsulation and decapsulation.
 * The encapsulation key (`ek`) is used to encapsulate a shared secret, while the decapsulation key (`dk`)
 * is used to recover it.
 *
 * @param[out] ek_kem Pointer to the output buffer where the encapsulation key will be stored.
 * @param[out] dk_kem Pointer to the output buffer where the decapsulation key will be stored.
 *
 * @return 0 on success, -1 if ::randombytes() fails.
 *
 * @note This function samples `seed_kem` via ::randombytes(); `seed_pke` is
 *       derived from it using the HQC XOF inside ::hqc_kem_keygen_internal().
 * @note The caller must provide a properly seeded ::randombytes() implementation.
 * @see randombytes
 */
int8_t hqc_kem_keygen(uint8_t *ek_kem, uint8_t *dk_kem) {
    uint8_t seed_kem[SEED_BYTES] = {0};

    if (randombytes(seed_kem, SEED_BYTES) != 0) {
        memset_zero(seed_kem, sizeof seed_kem);
        return -1;
    }

    int8_t ret = hqc_kem_keygen_internal(ek_kem, dk_kem, seed_kem);

    // Zeroize sensitive data
    memset_zero(seed_kem, sizeof seed_kem);

    return ret;
}

/**
 * @brief Internal encapsulation using provided randomness.
 *
 * This follows an Encaps_internal flow with external randomness:
 *  - (K, theta) <- G(H(ek_kem) || m || salt)
 *  - c <- HQC-PKE.Encrypt(ek_kem, m, theta)
 *  - c_kem <- (c, salt)
 *
 * @param[out] K      Pointer to the output buffer where the shared secret will be stored.
 * @param[out] c_kem  Pointer to the output buffer where the KEM ciphertext will be stored.
 * @param[in]  ek_kem Pointer to the encapsulation key.
 * @param[in]  m      Pointer to PARAM_K bytes of randomness for encapsulation.
 * @param[in]  salt   Pointer to SALT_BYTES of randomness for encapsulation.
 *
 * @return 0 on success.
 */
static int8_t hqc_kem_encaps_internal(uint8_t *K, uint8_t *c_kem, const uint8_t *ek_kem, const uint8_t *m,
                                      const uint8_t *salt) {
    uint8_t K_theta[SHARED_SECRET_BYTES_KEM + SEED_BYTES] = {0};
    uint8_t hash_ek_kem[SEED_BYTES] = {0};
    uint64_t c_pke_u[VEC_N_PKE_WORDS] = {0};
    uint64_t c_pke_v[VEC_N1N2_PKE_WORDS] = {0};

    // Compute shared key K and ciphertext c_kem
    hash_h(hash_ek_kem, ek_kem);
    hash_g(K_theta, hash_ek_kem, m, salt);
    hqc_pke_encrypt(c_pke_u, c_pke_v, ek_kem, m, K_theta + SHARED_SECRET_BYTES_KEM);

    hqc_c_kem_to_string(c_kem, c_pke_u, c_pke_v, salt);
    memcpy(K, K_theta, SHARED_SECRET_BYTES_KEM);

    // Zeroize sensitive data
    memset_zero(K_theta, sizeof K_theta);

    return 0;
}

/**
 * @brief Performs key encapsulation using the KEM scheme.
 *
 * This function uses the encapsulation key (`ek`) to generate a ciphertext (`c_kem`) and a shared secret (`K`).
 *
 * @param[out] K       Pointer to the output buffer where the shared secret will be stored.
 * @param[out] c_kem   Pointer to the output buffer where the KEM ciphertext will be stored.
 * @param[in]  ek_kem  Pointer to the encapsulation key.
 *
 * @return 0 on success, -1 if ::randombytes() fails.
 *
 * @note This function samples `m` and `salt` via ::randombytes().
 * @note The caller must provide a properly seeded ::randombytes() implementation.
 * @see randombytes
 */
int8_t hqc_kem_encaps(uint8_t *K, uint8_t *c_kem, const uint8_t *ek_kem) {
    uint8_t m[PARAM_K] = {0};
    uint8_t salt[SALT_BYTES] = {0};

    // Sample message m and salt
    if (randombytes(m, PARAM_K) != 0 || randombytes(salt, SALT_BYTES) != 0) {
        memset_zero(m, sizeof m);
        memset_zero(salt, sizeof salt);
        return -1;
    }

    int8_t ret = hqc_kem_encaps_internal(K, c_kem, ek_kem, m, salt);

    // Zeroize sensitive data
    memset_zero(m, sizeof m);

    return ret;
}

/**
 * @brief Internal decapsulation using provided inputs.
 *
 * This follows a Decaps_internal flow. `dk_kem` is the KEM master seed `seed_kem`:
 *  - (seed_pke, sigma) <- XOF(dk_kem)
 *  - (ek_pke, dk_pke)  <- HQC-PKE.KeyGen(seed_pke)
 *  - parse c
 *  - m' <- HQC-PKE.Decrypt(dk_pke, c)
 *  - (K', theta') <- G(H(ek_pke) || m' || salt)
 *  - K_bar <- J(H(ek_pke), sigma, c)
 *  - c' <- HQC-PKE.Encrypt(ek_pke, m', theta')
 *  - select K' or K_bar depending on ciphertext match
 *
 * @param[out] K_prime Pointer to the output buffer where the recovered shared secret will be stored.
 * @param[in]  dk_kem  Pointer to the decapsulation key, i.e. the KEM master seed `seed_kem`.
 * @param[in]  c_kem   Pointer to the input KEM ciphertext.
 *
 * @return 0 on success.
 */
static int8_t hqc_kem_decaps_internal(uint8_t *K_prime, const uint8_t *dk_kem, const uint8_t *c_kem) {
    uint8_t seed_pke[SEED_BYTES] = {0};
    shake256_xof_ctx ctx_kem = {0};
    uint8_t ek_pke[PUBLIC_KEY_BYTES_PKE] = {0};
    uint8_t dk_pke[SECRET_KEY_BYTES_PKE] = {0};
    uint8_t sigma[PARAM_K] = {0};
    uint8_t m_prime[PARAM_K] = {0};
    uint8_t hash_ek_pke[SEED_BYTES] = {0};
    uint8_t K_theta_prime[SHARED_SECRET_BYTES_KEM + SEED_BYTES] = {0};
    uint8_t K_bar[SHARED_SECRET_BYTES_KEM] = {0};
    uint64_t c_pke_u[VEC_N_PKE_WORDS] = {0};
    uint64_t c_pke_v[VEC_N1N2_PKE_WORDS] = {0};
    uint8_t salt[SALT_BYTES] = {0};
    uint64_t c_pke_prime_u[VEC_N_PKE_WORDS] = {0};
    uint64_t c_pke_prime_v[VEC_N1N2_PKE_WORDS] = {0};
    uint8_t salt_prime[SALT_BYTES] = {0};
    uint8_t result;

    // Re-derive seed_pke and sigma from dk_kem (the KEM master seed), then
    // regenerate the PKE keypair (ek_pke, dk_pke)
    xof_init_dom_sep(&ctx_kem, dk_kem, SEED_BYTES, PARAM_K);
    xof_get_bytes(&ctx_kem, seed_pke, SEED_BYTES);
    xof_get_bytes(&ctx_kem, sigma, PARAM_K);
    hqc_pke_keygen(ek_pke, dk_pke, seed_pke);

    // Parse ciphertext c_kem
    hqc_c_kem_from_string(c_pke_u, c_pke_v, salt, c_kem);

    // Compute message m_prime
    result = hqc_pke_decrypt(m_prime, dk_pke, c_pke_u, c_pke_v);

    // Compute shared key K_prime and ciphertext c_kem_prime
    hash_h(hash_ek_pke, ek_pke);
    hash_g(K_theta_prime, hash_ek_pke, m_prime, salt);

    hqc_pke_encrypt(c_pke_prime_u, c_pke_prime_v, ek_pke, m_prime, K_theta_prime + SHARED_SECRET_BYTES_KEM);
    memcpy(salt_prime, salt, SALT_BYTES);

    // Compute rejection key K_bar
    hash_j(K_bar, hash_ek_pke, sigma, c_pke_u, c_pke_v, salt);
    result |= vect_compare((uint8_t *)c_pke_u, (uint8_t *)c_pke_prime_u, VEC_N_SIZE_BYTES);
    result |= vect_compare((uint8_t *)c_pke_v, (uint8_t *)c_pke_prime_v, VEC_N1N2_SIZE_BYTES);
    result |= vect_compare(salt, salt_prime, SALT_BYTES);
    result -= 1;
    for (size_t i = 0; i < SHARED_SECRET_BYTES_KEM; ++i) {
        K_prime[i] = (K_theta_prime[i] & result) ^ (K_bar[i] & ~result);
    }

    // Zeroize sensitive data
    memset_zero(seed_pke, sizeof seed_pke);
    memset_zero(&ctx_kem, sizeof ctx_kem);
    memset_zero(dk_pke, sizeof dk_pke);
    memset_zero(sigma, sizeof sigma);
    memset_zero(m_prime, sizeof m_prime);
    memset_zero(K_theta_prime, sizeof K_theta_prime);
    memset_zero(K_bar, sizeof K_bar);
    /* libnewciphers: c' = Encrypt(m') is derived from the decrypted message */
    memset_zero(c_pke_prime_u, sizeof c_pke_prime_u);
    memset_zero(c_pke_prime_v, sizeof c_pke_prime_v);

    return 0;
}

/**
 * @brief Performs key decapsulation using the KEM scheme.
 *
 * This function uses the decapsulation key (`dk`) to recover the shared secret (`K_prime`)
 * from the given KEM ciphertext (`c_kem`), which was generated during encapsulation.
 *
 * @param[out] K_prime   Pointer to the output buffer where the recovered shared secret will be stored.
 * @param[in]  dk_kem    Pointer to the decapsulation key.
 * @param[in]  c_kem     Pointer to the input KEM ciphertext.
 *
 * @return Returns 0 on success.
 */
int8_t hqc_kem_decaps(uint8_t *K_prime, const uint8_t *dk_kem, const uint8_t *c_kem) {
    return hqc_kem_decaps_internal(K_prime, dk_kem, c_kem);
}
