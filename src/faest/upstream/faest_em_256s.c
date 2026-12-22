/*
 *  SPDX-License-Identifier: MIT
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

// clang-format off
#include "faest_em_256s.h"
// clang-format on

#include "aes.h"
#include "compat.h"
#include "faest_impl.h"
#include "instances.h"
#include "owf.h"
#include "parameters.h"
#include "randomness.h"
#include "utils.h"

#include <stdlib.h>
#include <string.h>

// clang-format off
#define LAMBDA_BYTES (256 / 8)
#define OWF_INPUT_SIZE 32
#define OWF_OUTPUT_SIZE 32
#define PK_SIZE 64
#define SK_SIZE 64
#define PRIVATE_KEY_SIZE FAEST_EM_256S_PRIVATE_KEY_SIZE
#define SIGNATURE_SIZE FAEST_EM_256S_SIGNATURE_SIZE
#define PARAM FAEST_EM_256S
#define ELL_BYTES (1792 / 8)

#define FN_NAME(fn) faest_em_256s_##fn
// clang-format on

// memory layout of the public key: OWF input || OWF output
#define PK_INPUT(pk) (pk)
#define PK_OUTPUT(pk) (&pk[OWF_INPUT_SIZE])

// memory layout of the secret key: OWF input || OWF key
#define SK_INPUT(sk) (sk)
#define SK_KEY(sk) (&sk[OWF_INPUT_SIZE])

static_assert(PK_SIZE == OWF_INPUT_SIZE + OWF_OUTPUT_SIZE, "invalid public key size");
static_assert(SK_SIZE == OWF_INPUT_SIZE + LAMBDA_BYTES, "invalid secret key size");

/**
 * Unpacked private key with pre-computed OWF output and witness.
 */
typedef struct {
  uint8_t owf_output[OWF_OUTPUT_SIZE];
  uint8_t witness[ELL_BYTES];
} unpacked_private_key_t;

static int internal_unpack_private_key(unpacked_private_key_t* unpacked_sk, const uint8_t* sk) {
  if (!unpacked_sk || !sk) {
    return FAEST_ERROR_INVALID_PARAMS;
  }

  int status = faest_validate_owf_key(SK_KEY(sk));
  faest_declassify(&status, sizeof(status));
  if (status) {
    return status;
  }

  status = FN_NAME(owf)(SK_KEY(sk), SK_INPUT(sk), unpacked_sk->owf_output);
  if (FAEST_UNLIKELY(status)) {
    return status;
  }
  // declassify OWF output
  faest_declassify(unpacked_sk->owf_output, sizeof(unpacked_sk->owf_output));

  const faest_paramset_t* params = faest_get_paramset(PARAM);
  aes_extend_witness_7(unpacked_sk->witness, SK_KEY(sk), SK_INPUT(sk), params);

  return 0;
}

int FAEST_CALLING_CONVENTION FN_NAME(keygen)(uint8_t* pk, uint8_t* sk) {
  if (!pk || !sk) {
    return FAEST_ERROR_INVALID_PARAMS;
  }

  // sample OWF secret key
  int status = 1;
  while (status) {
    status = rand_bytes(SK_KEY(sk), LAMBDA_BYTES);
    if (FAEST_UNLIKELY(status)) {
      return status;
    }
    status = faest_validate_owf_key(SK_KEY(sk));
    // libnewciphers: the restart flag of key generation is public by design: it only says that
    // a candidate key that is thrown away had both low bits set (FAEST.KeyGen rejects those).
    // faest-ref 3.0.0 marked it ("done"); 3.1.0 computes it in faest_validate_owf_key() and
    // branches on it here without a marking.
    faest_declassify(&status, sizeof(status));
  }

  // sample OWF input
  status = rand_bytes(SK_INPUT(sk), OWF_INPUT_SIZE);
  if (FAEST_UNLIKELY(status)) {
    return status;
  }
  // declassify OWF input
  faest_declassify(SK_INPUT(sk), OWF_INPUT_SIZE);

  // generate OWF output
  const int owf_status = FN_NAME(owf)(SK_KEY(sk), SK_INPUT(sk), PK_OUTPUT(pk));
  if (FAEST_UNLIKELY(owf_status)) {
    return owf_status;
  }
  memcpy(PK_INPUT(pk), SK_INPUT(sk), OWF_INPUT_SIZE);

  // declassify public key
  faest_declassify(pk, PK_SIZE);
  return 0;
}

int FAEST_CALLING_CONVENTION FN_NAME(validate_keypair)(const uint8_t* pk, const uint8_t* sk) {
  if (!sk || !pk) {
    return FAEST_ERROR_INVALID_PARAMS;
  }

  // libnewciphers: the two results of this function are public by design (they are its return
  // value: the OWF key is malformed, or pk does not belong to sk). Both are computed without
  // branching on other secret data and marked public for the constant-time checker right before
  // the branch. "malformed" is the key-generation rule that keygen declassifies as its restart
  // flag and that signing declassifies in internal_unpack_private_key() (constant false for
  // every generated key).
  int malformed = faest_validate_owf_key(SK_KEY(sk));
  faest_declassify(&malformed, sizeof(malformed));
  if (malformed) {
    return FAEST_ERROR_INVALID_PARAMS;
  }

  uint8_t pk_check[PK_SIZE];
  const int status = FN_NAME(owf)(SK_KEY(sk), SK_INPUT(sk), PK_OUTPUT(pk_check));
  if (FAEST_UNLIKELY(status)) {
    return status;
  }
  memcpy(PK_INPUT(pk_check), SK_INPUT(sk), OWF_INPUT_SIZE);

  // libnewciphers: verdict of the constant-time comparison (see above). The comparison may return
  // the OR of all byte differences; it is reduced to one bit without branching before it is
  // marked public, so nothing but equal / not equal is declassified. pk_check itself stays secret.
  unsigned int diff   = (unsigned int)faest_timingsafe_bcmp(pk_check, pk, sizeof(pk_check));
  unsigned int differ = ((diff | (0u - diff)) >> (sizeof(unsigned int) * 8 - 1)) & 1u;
  faest_declassify(&differ, sizeof(differ));
  return differ == 0 ? 0 : FAEST_ERROR_INVALID_PARAMS;
}

int FAEST_CALLING_CONVENTION FN_NAME(sign_with_randomness)(const uint8_t* sk,
                                                           const uint8_t* message,
                                                           size_t message_len, const uint8_t* rho,
                                                           size_t rho_len, uint8_t* signature,
                                                           size_t* signature_len) {
  if (!sk || !signature || !signature_len || *signature_len < SIGNATURE_SIZE || (!rho && rho_len) ||
      (!message && message_len)) {
    return FAEST_ERROR_INVALID_PARAMS;
  }

  unpacked_private_key_t unpacked_sk;
  int ret = internal_unpack_private_key(&unpacked_sk, sk);
  if (FAEST_UNLIKELY(ret)) {
    faest_explicit_bzero(signature, SIGNATURE_SIZE);
    *signature_len = 0;
  } else {
    ret = faest_sign(signature, message, message_len, SK_KEY(sk), SK_INPUT(sk),
                     unpacked_sk.owf_output, unpacked_sk.witness, rho, rho_len,
                     faest_get_paramset(PARAM));
    if (FAEST_UNLIKELY(ret)) {
      faest_explicit_bzero(signature, SIGNATURE_SIZE);
      *signature_len = 0;
    } else {
      *signature_len = SIGNATURE_SIZE;
    }
  }

  faest_explicit_bzero(&unpacked_sk, sizeof(unpacked_private_key_t));
  return ret;
}

int FAEST_CALLING_CONVENTION FN_NAME(sign)(const uint8_t* sk, const uint8_t* message,
                                           size_t message_len, uint8_t* signature,
                                           size_t* signature_len) {
  if (!sk || !signature || !signature_len || *signature_len < SIGNATURE_SIZE ||
      (!message && message_len)) {
    return FAEST_ERROR_INVALID_PARAMS;
  }

  uint8_t rho[LAMBDA_BYTES];
  const int status = rand_bytes(rho, sizeof(rho));
  if (FAEST_UNLIKELY(status)) {
    return status;
  }

  const int ret = FN_NAME(sign_with_randomness)(sk, message, message_len, rho, sizeof(rho),
                                                signature, signature_len);
  faest_explicit_bzero(rho, sizeof(rho));
  return ret;
}

int FAEST_CALLING_CONVENTION FN_NAME(sign_deterministic)(const uint8_t* sk, const uint8_t* message,
                                                         size_t message_len, uint8_t* signature,
                                                         size_t* signature_len) {
  if (!sk || !signature || !signature_len || *signature_len < SIGNATURE_SIZE ||
      (!message && message_len)) {
    return FAEST_ERROR_INVALID_PARAMS;
  }

  uint8_t rho[LAMBDA_BYTES] = {0};
  return FN_NAME(sign_with_randomness)(sk, message, message_len, rho, sizeof(rho), signature,
                                       signature_len);
}

int FAEST_CALLING_CONVENTION FN_NAME(verify)(const uint8_t* pk, const uint8_t* message,
                                             size_t message_len, const uint8_t* signature,
                                             size_t signature_len) {
  if (!pk || !signature || signature_len != SIGNATURE_SIZE || (!message && message_len)) {
    return FAEST_ERROR_INVALID_PARAMS;
  }

  const faest_paramset_t* params = faest_get_paramset(PARAM);
  return faest_verify(message, message_len, signature, PK_INPUT(pk), PK_OUTPUT(pk), params);
}

void FAEST_CALLING_CONVENTION FN_NAME(clear_private_key)(uint8_t* key) {
  faest_explicit_bzero(key, PRIVATE_KEY_SIZE);
}

// vim: ft=c
