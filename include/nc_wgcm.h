/* libnewciphers - wGCM ("wide" GCM over Rijndael-256)
 *
 * *** PROVISIONAL - NOT A NIST-SPECIFIED CONSTRUCTION, NO NIST TEST VECTORS EXIST. ***
 * NIST's SP 800-38D Rev. 1 second pre-draft call for comments (2026-06-01) only proposes
 * wGCM: 256-bit-block cipher (Rijndael-256), default 192-bit IV with the remaining 64 bits
 * of the IV block as GCTR block counter, deterministic IV = 96-bit fixed field || 96-bit
 * invocation field, random IV = 192 random bits, <= 2^64 invocations per key (question),
 * tags "e.g." 128/192/256 bits, and "wide-GHASH" with "a suitable polynomial of degree 256".
 * It does NOT fix the polynomial, bit/byte order, J0, counter increment or length encoding.
 * The respondents' concrete proposals (comments received, 2026-09-01) are offered here as
 * named PROFILES that differ only in the 256-bit hash; see src/wgcm/README.md for the
 * source of every convention.  Ciphertexts will NOT interoperate with a future NIST wGCM
 * unless NIST makes the same choices.  Do not use for production data.
 *
 * Common to all profiles (our choices where NIST is silent): key 32 bytes; IV exactly
 * 24 bytes; H = E_K(0^256); J0 = IV || [1]_64; counter = low 64 bits of the block,
 * big-endian, incremented mod 2^64 (inc_64); first data block uses inc_64(J0);
 * S = HASH_H(A || 0^v || C || 0^u || lenblock); T = first t bytes of (E_K(J0) xor S);
 * t in {16, 24, 32} bytes.
 *
 *  NC_WGCM_PROFILE_WGHASH (default, = the pre-2026-12 behaviour of this module):
 *      f = x^256 + x^10 + x^5 + x^2 + 1, SP 800-38D GCM bit order (bit 0 = MSB of byte 0
 *      = coefficient of x^0), Y <- (Y ^ X) * H, lenblock = [bits(A)]_128 || [bits(C)]_128
 *      big-endian.  (Direct generalisation of SP 800-38D; our choice.)
 *  NC_WGCM_PROFILE_DGGP:  Degabriele-Gilcher-Govinden-Paterson "Classical Polynomial 256":
 *      same f, little-endian byte orientation (block = 256-bit little-endian integer, bit i
 *      = coefficient of x^i), ordinary reduction, Y <- (Y ^ X) * H; lenblock =
 *      LE128(bits(A)) || LE128(bits(C)).
 *  NC_WGCM_PROFILE_AVANZI: Avanzi's p = x^256 + x^254 + x^251 + x^246 + 1 (the reciprocal
 *      of f) in a POLYVAL-like ("MHASH") Montgomery representation: little-endian blocks,
 *      dot(a, b) = a * b * x^-256 mod p, Y <- dot(Y ^ X, H); lenblock as DGGP.
 */
#ifndef NC_WGCM_H
#define NC_WGCM_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_WGCM_PROVISIONAL 1
#define NC_WGCM_KEYBYTES    32
#define NC_WGCM_NONCEBYTES  24   /* 192-bit IV (NIST pre-draft default) */
#define NC_WGCM_BLOCKBYTES  32
#define NC_WGCM_MAXTAGBYTES 32   /* allowed taglen: 16, 24, 32 */
#define NC_WGCM_FIXEDBYTES  12   /* deterministic IV: 96-bit fixed field */
#define NC_WGCM_INVOCBYTES  12   /*                   96-bit invocation field */

/* Profiles: which 256-bit polynomial hash (field, bit/byte order, multiplication, length block). */
#define NC_WGCM_PROFILE_WGHASH  0
#define NC_WGCM_PROFILE_DGGP    1
#define NC_WGCM_PROFILE_AVANZI  2
#define NC_WGCM_PROFILE_DEFAULT NC_WGCM_PROFILE_WGHASH

/* Limits (enforced; on hosts with size_t <= 64 bits most are unreachable by construction):
 *  - plaintext/ciphertext: at most 2^64 - 2 blocks (64-bit counter; J0 uses value 1)
 *  - associated data:      at most 2^64 - 1 blocks
 *  - hash input:           AAD blocks + C blocks + 1 length block <= 2^64
 *  - invocations per key:  < 2^64, enforced by nc_wgcm_ivgen_* (the stateless
 *                          encrypt call cannot count; use the generator). */
#define NC_WGCM_MAX_PT_BLOCKS   0xFFFFFFFFFFFFFFFEULL
#define NC_WGCM_MAX_AAD_BLOCKS  0xFFFFFFFFFFFFFFFFULL
#define NC_WGCM_MAX_INVOCATIONS 0xFFFFFFFFFFFFFFFFULL   /* 2^64 - 1 */

/* Default profile.  Encrypt len bytes pt -> ct (ct may equal pt), write taglen-byte tag.
 * Returns 0, or non-zero on invalid parameters / exceeded limits. */
int nc_wgcm_encrypt(const uint8_t *key, size_t keylen, const uint8_t *nonce, size_t noncelen,
                    const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                    uint8_t *ct, uint8_t *tag, size_t taglen);
/* Verify tag and decrypt ct -> pt (pt may equal ct).  Returns 0 on success; on tag
 * mismatch or invalid parameters returns non-zero and zeroes pt (len bytes). */
int nc_wgcm_decrypt(const uint8_t *key, size_t keylen, const uint8_t *nonce, size_t noncelen,
                    const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t len,
                    uint8_t *pt, const uint8_t *tag, size_t taglen);

/* Same, with an explicit profile (NC_WGCM_PROFILE_*); unknown profile -> error. */
int nc_wgcm_encrypt_profile(int profile, const uint8_t *key, size_t keylen,
                            const uint8_t *nonce, size_t noncelen,
                            const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                            uint8_t *ct, uint8_t *tag, size_t taglen);
int nc_wgcm_decrypt_profile(int profile, const uint8_t *key, size_t keylen,
                            const uint8_t *nonce, size_t noncelen,
                            const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t len,
                            uint8_t *pt, const uint8_t *tag, size_t taglen);

/* The profile's raw 256-bit polynomial hash: Y_0 = 0, Y_i = mul(Y_{i-1} ^ X_i, H) over
 * nblocks whole 32-byte blocks (no padding, no length block).  Exposed for testing and
 * interoperability experiments (reproduces Nath-Sarkar Poly-256/Polyval-256 vectors). */
int nc_wgcm_hash(int profile, const uint8_t h[32], const uint8_t *blocks, size_t nblocks,
                 uint8_t out[32]);

/* IV generator (SP 800-38D Sec. 8.2 style, wGCM pre-draft sizes).  One generator per key.
 *  deterministic: IV = fixed (96 bits) || invocation (96-bit big-endian integer counter,
 *                 starting at 0, incremented by 1 per IV);
 *  random:        IV = 192 bits from nc_randombytes() (no free field).
 * Both refuse (return non-zero, IV zeroed) once NC_WGCM_MAX_INVOCATIONS IVs were issued. */
typedef struct {
    uint8_t  fixed[NC_WGCM_FIXEDBYTES];
    uint64_t count;      /* IVs issued so far = current invocation field value */
    int      random;     /* 0 = deterministic, 1 = random */
} nc_wgcm_ivgen;

int nc_wgcm_ivgen_init_deterministic(nc_wgcm_ivgen *g, const uint8_t fixed[NC_WGCM_FIXEDBYTES]);
int nc_wgcm_ivgen_init_random(nc_wgcm_ivgen *g);
int nc_wgcm_ivgen_next(nc_wgcm_ivgen *g, uint8_t iv[NC_WGCM_NONCEBYTES]);

#ifdef __cplusplus
}
#endif
#endif
