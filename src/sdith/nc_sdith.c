/* libnewciphers - SDitH public API wrapper (replaces upstream kat/sdith_cat1_short/sign.c).
 * Randomness comes from nc_randombytes(); the call order (keygen entropy, then signing
 * entropy, both drawn in one call) matches upstream's NIST KAT harness byte for byte. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "nc_sdith.h"
#include "sdith_signature.h"

/* secret scratch wipes go through nc_memzero (not elidable by dead-store elimination) */
static void nc_sdith_zeroize(void *ptr, size_t len) { nc_memzero(ptr, len); }

/* The XOF layer (XKCP) counts message lengths in bits in a size_t: a message of 2^(w-3) bytes
 * or more (w = bits of size_t; 512 MB on a 32-bit target) would be hashed with a wrapped
 * length, i.e. two different messages could get the same signature. Reject such lengths. */
#define NC_SDITH_MAX_MLEN (SIZE_MAX >> 3)

static int sizes_ok(const signature_parameters *sp, size_t pkb, size_t skb, size_t sigb) {
  return sdith_public_key_bytes(sp) == pkb && sdith_secret_key_bytes(sp) == skb &&
         sdith_signature_bytes(sp) == sigb;
}

static int do_keypair(const signature_parameters *sp, size_t pkb, size_t skb, size_t sigb, uint8_t *pk,
                      uint8_t *sk) {
  if (pk == NULL || sk == NULL) return NC_ERR;
  if (!sizes_ok(sp, pkb, skb, sigb)) return NC_ERR;
  size_t eb = (size_t)sdith_keygen_entropy_bytes(sp);
  size_t tb = (size_t)sdith_keygen_tmp_bytes(sp);
  uint8_t *entropy = malloc(eb);
  uint8_t *tmp = malloc(tb);
  int ret = NC_ERR;
  if (entropy && tmp && nc_randombytes(entropy, eb) == NC_OK) {
    sdith_keygen(sp, sk, pk, entropy, tmp);
    ret = NC_OK;
  }
  if (tmp) { nc_sdith_zeroize(tmp, tb); free(tmp); }
  if (entropy) { nc_sdith_zeroize(entropy, eb); free(entropy); }
  return ret;
}

static int do_sign(const signature_parameters *sp, size_t sigb, uint8_t *sig, size_t *siglen, const uint8_t *m,
                   size_t mlen, const uint8_t *sk) {
  if (siglen) *siglen = 0;
  if (sig == NULL || siglen == NULL || sk == NULL || (m == NULL && mlen != 0)) return NC_ERR;
  if (mlen > NC_SDITH_MAX_MLEN) return NC_ERR;
  if (sdith_signature_bytes(sp) != sigb) return NC_ERR;
  size_t eb = (size_t)sdith_signature_entropy_bytes(sp);
  size_t tb = (size_t)sdith_signature_tmp_bytes(sp);
  uint8_t *entropy = malloc(eb);
  uint8_t *tmp = malloc(tb);
  int ret = NC_ERR;
  if (entropy && tmp && nc_randombytes(entropy, eb) == NC_OK) {
    if (sdith_sign(sp, sig, m, (uint64_t)mlen, sk, entropy, tmp)) {
      *siglen = sigb;
      ret = NC_OK;
    } else {
      /* proof-of-work counter space exhausted (never observed; upstream aborted here):
       * do not hand out a partial signature */
      nc_sdith_zeroize(sig, sigb);
    }
  }
  if (tmp) { nc_sdith_zeroize(tmp, tb); free(tmp); }
  if (entropy) { nc_sdith_zeroize(entropy, eb); free(entropy); }
  return ret;
}

static int do_verify(const signature_parameters *sp, size_t sigb, const uint8_t *sig, size_t siglen,
                     const uint8_t *m, size_t mlen, const uint8_t *pk) {
  if (sig == NULL || pk == NULL || (m == NULL && mlen != 0)) return NC_ERR;
  if (mlen > NC_SDITH_MAX_MLEN) return NC_ERR;
  if (siglen != sigb || sdith_signature_bytes(sp) != sigb) return NC_ERR;
  size_t tb = (size_t)sdith_verify_tmp_bytes(sp);
  uint8_t *tmp = malloc(tb);
  if (!tmp) return NC_ERR;
  uint8_t ok = sdith_verify(sp, sig, m, (uint64_t)mlen, pk, tmp);
  free(tmp);
  return ok ? NC_OK : NC_ERR;
}

#define NC_SDITH_DEFINE(ps, PS, PARAMS)                                                                     \
  int nc_sdith_##ps##_keypair(uint8_t *pk, uint8_t *sk) {                                                   \
    return do_keypair(&PARAMS, NC_SDITH_##PS##_PUBLICKEYBYTES, NC_SDITH_##PS##_SECRETKEYBYTES,             \
                      NC_SDITH_##PS##_BYTES, pk, sk);                                                       \
  }                                                                                                         \
  int nc_sdith_##ps##_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk) { \
    return do_sign(&PARAMS, NC_SDITH_##PS##_BYTES, sig, siglen, m, mlen, sk);                               \
  }                                                                                                         \
  int nc_sdith_##ps##_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,              \
                             const uint8_t *pk) {                                                           \
    return do_verify(&PARAMS, NC_SDITH_##PS##_BYTES, sig, siglen, m, mlen, pk);                             \
  }

NC_SDITH_DEFINE(cat1_short, CAT1_SHORT, CAT1_SHORT_PARAMETERS)
NC_SDITH_DEFINE(cat1_fast, CAT1_FAST, CAT1_FAST_PARAMETERS)
NC_SDITH_DEFINE(cat1_short_cipherpow, CAT1_SHORT_CIPHERPOW, CAT1_SHORT_CIPHERPOW_PARAMETERS)
NC_SDITH_DEFINE(cat1_fast_cipherpow, CAT1_FAST_CIPHERPOW, CAT1_FAST_CIPHERPOW_PARAMETERS)
NC_SDITH_DEFINE(cat3_short, CAT3_SHORT, CAT3_SHORT_PARAMETERS)
NC_SDITH_DEFINE(cat3_fast, CAT3_FAST, CAT3_FAST_PARAMETERS)
NC_SDITH_DEFINE(cat3_short_cipherpow, CAT3_SHORT_CIPHERPOW, CAT3_SHORT_CIPHERPOW_PARAMETERS)
NC_SDITH_DEFINE(cat3_fast_cipherpow, CAT3_FAST_CIPHERPOW, CAT3_FAST_CIPHERPOW_PARAMETERS)
NC_SDITH_DEFINE(cat5_short, CAT5_SHORT, CAT5_SHORT_PARAMETERS)
NC_SDITH_DEFINE(cat5_fast, CAT5_FAST, CAT5_FAST_PARAMETERS)
NC_SDITH_DEFINE(cat5_short_cipherpow, CAT5_SHORT_CIPHERPOW, CAT5_SHORT_CIPHERPOW_PARAMETERS)
NC_SDITH_DEFINE(cat5_fast_cipherpow, CAT5_FAST_CIPHERPOW, CAT5_FAST_CIPHERPOW_PARAMETERS)
