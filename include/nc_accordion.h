/* libnewciphers - cryptographic accordions (NIST SP 800-197A, pre-draft stage)
 *
 * NONE of these functions is a NIST-approved or NIST-specified accordion (Acc128, Acc256,
 * BBBAcc are not yet defined).
 *
 * Implemented: HCTR2 (Crowley, Huckleberry, Biggers, "Length-preserving encryption
 * with HCTR2", IACR ePrint 2021/1441; reference + vectors github.com/google/hctr2)
 * over AES-128/-192/-256.  HCTR2 is the technique NIST proposes as the basis of its
 * accordions; Acc128 is to be "HCTR2, possibly with modifications".  As of the
 * SP 800-197A pre-draft call (June 2025) NIST has NOT published the definitions of
 * Acc128, Acc256 (Rijndael-256 based) or BBBAcc, so they are not provided here;
 * see src/accordion/README.md.
 *
 * Also implemented: CHCTR2-AES-128/-256 = HCTR2 cascaded twice with two independent keys
 * (Y. Naito, "CHCTR Family for BBBAcc", Algorithm 2, in NIST's "Pre-draft Public Comments on
 * SP 800-197A", comment 6; Chen et al., ASIACRYPT 2025 / ePrint 2026/085): 2n/3-bit
 * (~85-bit) multi-user security instead of HCTR2's birthday bound.  key = K1 || K2, the two
 * HCTR2 keys (first and second layer); both layers get the same tweak.  K1, K2 must be
 * independent uniformly random keys.  Like every encode-then-encipher accordion it is NOT
 * key-committing (see README).
 *
 * EXPERIMENTAL: nc_accordion_hctr2_r256_* = HCTR2 generalised to n = 256 over Rijndael-256
 * (32-byte key, 32-byte block, POLYVAL-256 over x^256 + x^10 + x^5 + x^2 + 1).  This is an
 * experimental Acc256 candidate -- NOT NIST Acc256; NIST has not specified Acc256.  No
 * published definition or security proof exists for this wide variant; all choices are ours
 * (src/accordion/README.md).  Minimum message length 32 bytes.
 *
 * All functions: tweakable, length-preserving wide-block encryption.
 *   key      : HCTR2: 16/24/32 bytes (AES-128/192/256); HCTR2-R256: 32 bytes;
 *              CHCTR2: 32 (AES-128) / 64 (AES-256) bytes = K1 || K2
 *   tweak    : tweaklen <= the mode's cap (see per-mode caps below), else error;
 *              may be NULL if tweaklen == 0
 *   in, out  : len bytes; block size (16, R256: 32) <= len <= the mode's cap, else error.  out may equal in (exact aliasing);
 *              partially overlapping buffers are not supported.
 * Return 0 on success, non-zero on bad arguments.  There is no authentication tag:
 * decryption of any ciphertext "succeeds".
 *
 * Per-key data limits (NOT enforced - the API is stateless; the caller must re-key):
 *   HCTR2  : <= 2^48 bits (2^41 blocks) in total per key (SP 800-197A pre-draft Acc128 limit)
 *   HCTR2-R256 (experimental): <= 2^96 bits per key (NIST's Acc256 target; no published proof,
 *              heuristic birthday bound 2^128 blocks = 2^136 bits)
 *   CHCTR2 : <= 2^64 bits (2^57 blocks) in total per key pair (pre-draft BBBAcc target) */
#ifndef NC_ACCORDION_H
#define NC_ACCORDION_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_ACCORDION_HCTR2_BLOCKBYTES 16
#define NC_ACCORDION_HCTR2_MINBYTES   16
#define NC_ACCORDION_HCTR2_AES128_KEYBYTES 16
#define NC_ACCORDION_HCTR2_AES192_KEYBYTES 24
#define NC_ACCORDION_HCTR2_AES256_KEYBYTES 32
#define NC_ACCORDION_CHCTR2_AES128_KEYBYTES 32
#define NC_ACCORDION_CHCTR2_AES256_KEYBYTES 64
#define NC_ACCORDION_HCTR2_R256_EXPERIMENTAL 1
#define NC_ACCORDION_HCTR2_R256_BLOCKBYTES 32
#define NC_ACCORDION_HCTR2_R256_MINBYTES   32
#define NC_ACCORDION_HCTR2_R256_KEYBYTES   32
/* Per-mode input caps (bytes; apply to the message AND to the tweak, each).
 * Rule: per-message cap = per-key data limit of the mode = NIST's minimum requirement for the
 * corresponding accordion (SP 800-197A pre-draft / NIST IR 8552; quoted in the pre-draft comments):
 *   HCTR2       2^48 bits (Acc128 target; birthday-bound proof, NCSC/NSA: cap to proven lengths)
 *   CHCTR2      2^64 bits (BBBAcc target; 2n/3-bit mu-VIL-STPRP bound, Naito spec Alg. 2)
 *   HCTR2-R256  NIST asks >= 2^96 bits for Acc256, which exceeds any 64-bit address space, so the
 *               only cap is size_t (EXPERIMENTAL: no published proof for the wide variant).
 * Each cap may be LOWERED at compile time, e.g. -DNC_ACCORDION_HCTR2_MAX_BITS_LOG2=40; values
 * above the defaults are rejected by the preprocessor. */
#ifndef NC_ACCORDION_HCTR2_MAX_BITS_LOG2
#define NC_ACCORDION_HCTR2_MAX_BITS_LOG2 48
#endif
#ifndef NC_ACCORDION_CHCTR2_MAX_BITS_LOG2
#define NC_ACCORDION_CHCTR2_MAX_BITS_LOG2 64
#endif
#if NC_ACCORDION_HCTR2_MAX_BITS_LOG2 > 48 || NC_ACCORDION_HCTR2_MAX_BITS_LOG2 < 8
#error "NC_ACCORDION_HCTR2_MAX_BITS_LOG2 must be in [8, 48] (cannot exceed the proven 2^48 bits)"
#endif
#if NC_ACCORDION_CHCTR2_MAX_BITS_LOG2 > 64 || NC_ACCORDION_CHCTR2_MAX_BITS_LOG2 < 8
#error "NC_ACCORDION_CHCTR2_MAX_BITS_LOG2 must be in [8, 64]"
#endif
#define NC_ACCORDION_HCTR2_MAXBYTES  ((uint64_t)1 << (NC_ACCORDION_HCTR2_MAX_BITS_LOG2 - 3))
#define NC_ACCORDION_CHCTR2_MAXBYTES ((uint64_t)1 << (NC_ACCORDION_CHCTR2_MAX_BITS_LOG2 - 3))
#if defined(NC_ACCORDION_HCTR2_R256_MAX_BITS_LOG2)
#if NC_ACCORDION_HCTR2_R256_MAX_BITS_LOG2 > 66 || NC_ACCORDION_HCTR2_R256_MAX_BITS_LOG2 < 8
#error "NC_ACCORDION_HCTR2_R256_MAX_BITS_LOG2 must be in [8, 66]"
#endif
#define NC_ACCORDION_HCTR2_R256_MAXBYTES ((uint64_t)1 << (NC_ACCORDION_HCTR2_R256_MAX_BITS_LOG2 - 3))
#else
#define NC_ACCORDION_HCTR2_R256_MAXBYTES ((uint64_t)SIZE_MAX)
#endif

int nc_accordion_hctr2_aes128_encrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                      const uint8_t *in, uint8_t *out, size_t len);
int nc_accordion_hctr2_aes128_decrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                      const uint8_t *in, uint8_t *out, size_t len);
int nc_accordion_hctr2_aes192_encrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                      const uint8_t *in, uint8_t *out, size_t len);
int nc_accordion_hctr2_aes192_decrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                      const uint8_t *in, uint8_t *out, size_t len);
int nc_accordion_hctr2_aes256_encrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                      const uint8_t *in, uint8_t *out, size_t len);
int nc_accordion_hctr2_aes256_decrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                      const uint8_t *in, uint8_t *out, size_t len);
int nc_accordion_chctr2_aes128_encrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                       const uint8_t *in, uint8_t *out, size_t len);
int nc_accordion_chctr2_aes128_decrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                       const uint8_t *in, uint8_t *out, size_t len);
int nc_accordion_chctr2_aes256_encrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                       const uint8_t *in, uint8_t *out, size_t len);
int nc_accordion_chctr2_aes256_decrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                       const uint8_t *in, uint8_t *out, size_t len);
/* EXPERIMENTAL Acc256 candidate - NOT NIST Acc256 (see above) */
int nc_accordion_hctr2_r256_encrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                    const uint8_t *in, uint8_t *out, size_t len);
int nc_accordion_hctr2_r256_decrypt(const uint8_t *key, const uint8_t *tweak, size_t tweaklen,
                                    const uint8_t *in, uint8_t *out, size_t len);

#ifdef __cplusplus
}
#endif
#endif
