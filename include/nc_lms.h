/* libnewciphers - LMS and HSS signature VERIFICATION
 *   RFC 8554 (April 2019): Leighton-Micali Hash-Based Signatures (LMS, HSS)
 *   NIST SP 800-208 (October 2020): the additional hash functions SHA-256/192, SHAKE256/256
 *   and SHAKE256/192 (identifiers: IANA registry "Leighton-Micali Signatures (LMS)", the same
 *   as draft-fluhrer-lms-more-parm-sets-19)
 *
 * VERIFICATION ONLY. This library has no key generation, no signing and no private-key format
 * for LMS / HSS, and will not get them by accident: that is a deliberate decision. LMS is a
 * STATEFUL scheme. Every signature consumes a one-time key (the leaf index q), and signing two
 * messages with the same one-time key lets an attacker forge signatures. A signer must
 * therefore guarantee that no index is ever used twice, also after a crash, a restore from a
 * backup, a copied virtual machine or two processes sharing a key; SP 800-208 Section 8.1
 * requires that the incremented index is stored in non-volatile memory before a signature is
 * released, and approves signing only inside a hardware cryptographic module. A software library
 * cannot give that guarantee, so it does not sign. Verification needs only public data and has
 * no state: it is what is implemented here (firmware images, code signing, CNSA 2.0).
 *
 * Own implementation for libnewciphers (src/lms/nc_lms.c), written from RFC 8554 Algorithms
 * 4b, 6, 6a and Section 6.3 and from SP 800-208 Section 4, on the SHA-256 and SHAKE256 of
 * nc_hash.h. Every input of a verification is public, so the code is not constant-time (and
 * need not be); it reads no byte outside the buffers it is given, whatever their content.
 *
 * Parameter sets (all 20 LMS and all 16 LM-OTS parameter sets of RFC 8554 and SP 800-208):
 *   hash function       LMS typecodes (h = 5, 10, 15, 20, 25)   LM-OTS typecodes (w = 1, 2, 4, 8)
 *   SHA-256       n=32  0x05 .. 0x09  LMS_SHA256_M32_H*        0x01 .. 0x04  LMOTS_SHA256_N32_W*
 *   SHA-256/192   n=24  0x0a .. 0x0e  LMS_SHA256_M24_H*        0x05 .. 0x08  LMOTS_SHA256_N24_W*
 *   SHAKE256/256  n=32  0x0f .. 0x13  LMS_SHAKE_M32_H*         0x09 .. 0x0c  LMOTS_SHAKE_N32_W*
 *   SHAKE256/192  n=24  0x14 .. 0x18  LMS_SHAKE_M24_H*         0x0d .. 0x10  LMOTS_SHAKE_N24_W*
 *
 * Strict parsing. A signature is rejected (the function returns NC_ERR) if
 *   - a typecode is not one of the table above;
 *   - a length is not exact: a public key or signature that is too short, or any byte after
 *     the last signature or after the public key;
 *   - the LMS or LM-OTS typecode of a signature differs from the one of the public key that
 *     verifies it (RFC 8554 Algorithm 6a);
 *   - the leaf index q is not below 2^h;
 *   - the LM-OTS typecode of a public key uses another hash function than its LMS typecode,
 *     or a level of an HSS key uses another hash function than the top level (both rules of
 *     SP 800-208 Section 4; RFC 8554 alone defines only SHA-256);
 *   - the number of HSS levels L is not 1 to 8 (RFC 8554 Section 6.1), or the signature
 *     carries another number of signed public keys than L - 1.
 *
 * Encodings: the XDR byte strings of RFC 8554 Section 3.3 (big-endian 32-bit typecodes),
 * without any ASN.1 wrapping. The X.509 / CMS form (RFC 9708, id-alg-hss-lms-hashsig) carries
 * the HSS public key and HSS signature of this header in its octet strings.
 *
 * Both functions return 0 (NC_OK) if the signature is valid and NC_ERR otherwise, also for a
 * NULL sig or pk. m may be NULL when mlen is 0.
 */
#ifndef NC_LMS_H
#define NC_LMS_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Largest LMS signature (LMOTS_*_N32_W1 with an LMS tree of height 25):
 * 4 + (4 + 32 * (265 + 1)) + 4 + 25 * 32 */
#define NC_LMS_BYTES              9324
/* Largest LMS public key (m = 32): 4 + 4 + 16 + 32 */
#define NC_LMS_PUBKEY_MAXBYTES    56
/* Most levels of an HSS key (RFC 8554 Section 6.1) */
#define NC_LMS_HSS_MAX_LEVELS     8
/* Largest HSS signature (8 levels of the largest LMS signature, 7 signed public keys):
 * 4 + 7 * (9324 + 56) + 9324 */
#define NC_LMS_HSS_BYTES          74988
/* Largest HSS public key: 4 + 56 */
#define NC_LMS_HSS_PUBKEY_MAXBYTES 60

/* One LMS signature (RFC 8554 Section 5.4.2, Algorithms 6 and 6a).
 *   sig  the LMS signature: u32 q || LM-OTS signature || u32 LMS type || path (siglen bytes)
 *   pk   the LMS public key: u32 LMS type || u32 LM-OTS type || I (16) || T[1] (m bytes)
 * This is the form of NIST ACVP (LMS sigVer) and of OpenSSL 3.6's "LMS" keys. */
int nc_lms_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                  const uint8_t *pk, size_t pklen);

/* An HSS signature (RFC 8554 Section 6.3), the form of RFC 8554 Appendix F and RFC 9708.
 *   sig  u32 Nspk || (LMS signature || LMS public key) x Nspk || LMS signature
 *   pk   u32 L || LMS public key of the top level
 * With L = 1 the HSS forms are the LMS forms with 4 bytes in front (00000001 before the
 * public key, 00000000 before the signature). */
int nc_lms_hss_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                      const uint8_t *pk, size_t pklen);

#ifdef __cplusplus
}
#endif
#endif
