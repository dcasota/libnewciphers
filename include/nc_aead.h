/* libnewciphers - nc_aead: classical authenticated encryption and key wrapping
 *
 *  - AES-GCM            NIST SP 800-38D (November 2007), AES-128 / AES-192 / AES-256.
 *                       DEFAULT: AES-256-GCM (32-byte key), 96-bit nonce, 128-bit tag.
 *  - ChaCha20-Poly1305  RFC 8439 (June 2018), AEAD_CHACHA20_POLY1305: 256-bit key, 96-bit nonce,
 *                       128-bit tag; plus the raw ChaCha20 stream and the Poly1305 one-time MAC
 *                       (both with sharp edges, read their comments).
 *  - AES Key Wrap       NIST SP 800-38F (December 2012) KW = RFC 3394, and KWP = RFC 5649
 *                       (key wrap with padding), AES-128 / AES-192 / AES-256 key-encryption keys.
 *  - nonce helper       counter-based and random 96-bit nonce generators with per-key limits.
 *
 * NOT implemented: AES-GCM-SIV (RFC 8452), XChaCha20-Poly1305, GMAC as a separate function,
 * incremental (streaming) interfaces, TKW, KW with the inverse cipher ("_inv" CAVP files).
 *
 * *** NONCE REUSE IS CATASTROPHIC. ***  For AES-GCM and for ChaCha20-Poly1305, two messages
 * encrypted under the same key with the same nonce reveal the XOR of the plaintexts and let an
 * attacker forge messages (GCM: the hash key H leaks; ChaCha20-Poly1305: the one-time Poly1305 key
 * repeats).  The encrypt functions are stateless and CANNOT detect reuse: uniqueness of the nonce
 * per key is the caller's responsibility, unless nc_aead_noncegen_* is used (one generator per key).
 *
 * Per-key limits (see src/aead/README.md for the sources):
 *  - AES-GCM, one message: plaintext <= 2^39 - 256 bits (2^36 - 32 bytes), AAD <= 2^64 - 1 bits,
 *    IV <= 2^64 - 1 bits and at least 1 bit.  ENFORCED by the functions below.
 *  - AES-GCM with random 96-bit nonces, or with IVs of any other length: at most 2^32 messages per
 *    key (SP 800-38D section 8.3).  Enforced only by nc_aead_noncegen_* in random mode.
 *  - ChaCha20-Poly1305, one message: plaintext <= (2^32 - 1) * 64 bytes (32-bit block counter
 *    starting at 1), AAD <= 2^64 - 1 bytes.  ENFORCED.  Random 96-bit nonces: the same 2^32
 *    messages per key is the limit this library applies (collision probability <= 2^-32).
 *  - Tags: AES-GCM tags of 12..16 bytes are accepted, 16 is the default; SP 800-38D also allows
 *    32- and 64-bit tags under the conditions of its appendix C: those are NOT offered.
 *    ChaCha20-Poly1305 tags are always 16 bytes (RFC 8439 forbids truncation).
 *
 * Common rules.  All functions return NC_OK (0) on success and non-zero on failure.  Pointers may
 * be NULL only where the matching length is 0.  "In place" means the output pointer EQUALS the
 * input pointer; any other overlap of input and output is not supported.  Decryption verifies the
 * tag in constant time BEFORE any plaintext is produced; on failure (bad tag or bad parameters)
 * the plaintext buffer is zeroed and no plaintext is released.  Key unwrapping can only check
 * integrity after decrypting; on failure the output buffer is zeroed.
 *
 * Constant time: portable AES is 64-bit bitsliced (no tables); portable GHASH is a carry-less
 * multiplication built from integer multiplications (or, with NC_AEAD_GHASH_BITWISE, a masked
 * shift-and-add); ChaCha20 is add/rotate/xor; Poly1305 uses 26-bit limbs and a branch-free final
 * reduction.  Secret: keys, plaintexts, wrapped key data.  Public: nonces, AAD, all lengths,
 * ciphertexts, tags, and the accept/reject verdict.
 *
 * Backends: with the CMake option NC_AEAD_HWACCEL (default ON) AES-GCM and AES key wrap use
 * AES-NI + PCLMULQDQ on x86-64 and the ARMv8 Cryptography Extensions on AArch64 when the CPU
 * reports them at run time, and the portable code otherwise.  Results are identical; the
 * verify-before-decrypt and wiping rules above hold for every backend.  The functions expand the
 * AES key on every call (there is no key-context object). */
#ifndef NC_AEAD_H
#define NC_AEAD_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ AES-GCM (SP 800-38D) */
#define NC_AEAD_AES128_KEYBYTES      16
#define NC_AEAD_AES192_KEYBYTES      24
#define NC_AEAD_AES256_KEYBYTES      32
#define NC_AEAD_AES_GCM_KEYBYTES     32   /* the default: AES-256-GCM */
#define NC_AEAD_AES_GCM_NONCEBYTES   12   /* 96-bit nonce (IV) */
#define NC_AEAD_AES_GCM_TAGBYTES     16   /* default tag length */
#define NC_AEAD_AES_GCM_MINTAGBYTES  12   /* allowed taglen: 12, 13, 14, 15, 16 */
#define NC_AEAD_AES_GCM_MAX_PT_BYTES  0xFFFFFFFE0ULL          /* 2^36 - 32 */
#define NC_AEAD_AES_GCM_MAX_AAD_BYTES 0x1FFFFFFFFFFFFFFFULL   /* 2^61 - 1 */
#define NC_AEAD_AES_GCM_MAX_IV_BYTES  0x1FFFFFFFFFFFFFFFULL   /* 2^61 - 1 */

/* Encrypt len bytes pt -> ct (in place allowed) with a 96-bit nonce and write a taglen-byte tag.
 * keylen = 16, 24 or 32 selects AES-128/192/256; taglen = 12..16.  The nonce MUST be unique per
 * key (see the top of this file). */
int nc_aead_aes_gcm_encrypt(const uint8_t *key, size_t keylen,
                            const uint8_t nonce[NC_AEAD_AES_GCM_NONCEBYTES],
                            const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                            uint8_t *ct, uint8_t *tag, size_t taglen);
/* Verify the tag, then decrypt ct -> pt (in place allowed).  Returns non-zero and zeroes pt
 * (len bytes) if the tag does not match or a parameter is invalid. */
int nc_aead_aes_gcm_decrypt(const uint8_t *key, size_t keylen,
                            const uint8_t nonce[NC_AEAD_AES_GCM_NONCEBYTES],
                            const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t len,
                            uint8_t *pt, const uint8_t *tag, size_t taglen);

/* The same with an IV of any length from 1 byte (SP 800-38D section 7.1: for ivlen != 12 the
 * pre-counter block J0 is GHASH_H(IV || 0^(s+64) || [bits(IV)]_64); ivlen == 12 gives exactly the
 * functions above).  Use these only for interoperability with a protocol that fixes another IV
 * length: such IVs fall under the 2^32-messages-per-key limit even when they are counters. */
int nc_aead_aes_gcm_encrypt_iv(const uint8_t *key, size_t keylen, const uint8_t *iv, size_t ivlen,
                               const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                               uint8_t *ct, uint8_t *tag, size_t taglen);
int nc_aead_aes_gcm_decrypt_iv(const uint8_t *key, size_t keylen, const uint8_t *iv, size_t ivlen,
                               const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t len,
                               uint8_t *pt, const uint8_t *tag, size_t taglen);

/* Combined form "ciphertext || tag" (16-byte tag, 96-bit nonce), as TLS and most APIs use.
 * seal: out receives len + 16 bytes (out == pt allowed).
 * open: in holds inlen >= 16 bytes; pt receives inlen - 16 bytes (pt == in allowed); on failure
 *       returns non-zero and zeroes those inlen - 16 bytes of pt. */
int nc_aead_aes_gcm_seal(const uint8_t *key, size_t keylen,
                         const uint8_t nonce[NC_AEAD_AES_GCM_NONCEBYTES],
                         const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t len,
                         uint8_t *out);
int nc_aead_aes_gcm_open(const uint8_t *key, size_t keylen,
                         const uint8_t nonce[NC_AEAD_AES_GCM_NONCEBYTES],
                         const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                         uint8_t *pt);

/* ------------------------------------------------------------------ ChaCha20-Poly1305 (RFC 8439) */
#define NC_AEAD_CHACHA20_POLY1305_KEYBYTES   32
#define NC_AEAD_CHACHA20_POLY1305_NONCEBYTES 12
#define NC_AEAD_CHACHA20_POLY1305_TAGBYTES   16
#define NC_AEAD_CHACHA20_POLY1305_MAX_PT_BYTES 0x3FFFFFFFC0ULL   /* (2^32 - 1) * 64 */

/* AEAD_CHACHA20_POLY1305.  Same shape and rules as the AES-GCM functions; the tag is always
 * 16 bytes.  The nonce MUST be unique per key. */
int nc_aead_chacha20_poly1305_encrypt(const uint8_t key[NC_AEAD_CHACHA20_POLY1305_KEYBYTES],
                                      const uint8_t nonce[NC_AEAD_CHACHA20_POLY1305_NONCEBYTES],
                                      const uint8_t *aad, size_t aadlen,
                                      const uint8_t *pt, size_t len, uint8_t *ct,
                                      uint8_t tag[NC_AEAD_CHACHA20_POLY1305_TAGBYTES]);
int nc_aead_chacha20_poly1305_decrypt(const uint8_t key[NC_AEAD_CHACHA20_POLY1305_KEYBYTES],
                                      const uint8_t nonce[NC_AEAD_CHACHA20_POLY1305_NONCEBYTES],
                                      const uint8_t *aad, size_t aadlen,
                                      const uint8_t *ct, size_t len, uint8_t *pt,
                                      const uint8_t tag[NC_AEAD_CHACHA20_POLY1305_TAGBYTES]);
int nc_aead_chacha20_poly1305_seal(const uint8_t key[NC_AEAD_CHACHA20_POLY1305_KEYBYTES],
                                   const uint8_t nonce[NC_AEAD_CHACHA20_POLY1305_NONCEBYTES],
                                   const uint8_t *aad, size_t aadlen,
                                   const uint8_t *pt, size_t len, uint8_t *out);
int nc_aead_chacha20_poly1305_open(const uint8_t key[NC_AEAD_CHACHA20_POLY1305_KEYBYTES],
                                   const uint8_t nonce[NC_AEAD_CHACHA20_POLY1305_NONCEBYTES],
                                   const uint8_t *aad, size_t aadlen,
                                   const uint8_t *in, size_t inlen, uint8_t *pt);

/* Raw ChaCha20 (RFC 8439 section 2.4): out = in XOR keystream, keystream blocks counter,
 * counter + 1, ... (in place allowed).  Fails if the 32-bit block counter would have to wrap.
 * MISUSE RISKS: this is encryption WITHOUT authentication - an attacker can flip any plaintext
 * bit by flipping the ciphertext bit; a (key, nonce, counter) triple used twice reveals the XOR of
 * the two plaintexts.  Use nc_aead_chacha20_poly1305_* unless a protocol requires the bare
 * stream (for example a KDF or DRBG construction that specifies it). */
int nc_aead_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                         const uint8_t *in, size_t len, uint8_t *out);

/* Poly1305 one-time MAC (RFC 8439 section 2.5): 16-byte tag of msg under the 32-byte key (r || s).
 * MISUSE RISKS: the key is ONE-TIME - authenticating two different messages with the same key
 * reveals r and allows forgeries of arbitrary messages; the key must be unpredictable and secret;
 * compare tags only in constant time.  This is NOT a general-purpose MAC (use HMAC from nc_kdf). */
int nc_aead_poly1305(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16]);

/* ------------------------------------------------------------------ AES Key Wrap (SP 800-38F) */
#define NC_AEAD_AES_KW_OVERHEAD     8            /* KW ciphertext = plaintext + 8 bytes */
#define NC_AEAD_AES_KW_MIN_PT_BYTES 16           /* KW plaintext: multiple of 8, at least 16 */
#define NC_AEAD_AES_KW_MAX_PT_BYTES 0x1FFFFFFFFFFFF8ULL   /* 2^54 - 1 semiblocks (SP 800-38F) */
#define NC_AEAD_AES_KWP_MAX_PT_BYTES 0xFFFFFFFFULL        /* KWP plaintext: 1 .. 2^32 - 1 bytes */
/* Length of a KWP ciphertext for a plaintext of n bytes: n rounded up to a multiple of 8, + 8. */
#define NC_AEAD_AES_KWP_CTBYTES(n) ((((n) + 7) / 8) * 8 + 8)

/* KW (RFC 3394, default initial value A6A6A6A6A6A6A6A6).  keklen = 16, 24 or 32.
 * wrap:   ptlen a multiple of 8, >= 16; ct receives ptlen + 8 bytes (ct == pt allowed).
 * unwrap: ctlen a multiple of 8, >= 24; pt receives ctlen - 8 bytes (pt == ct allowed).  The
 *         integrity check is made in constant time; on failure returns non-zero and zeroes pt. */
int nc_aead_aes_kw_wrap(const uint8_t *kek, size_t keklen, const uint8_t *pt, size_t ptlen,
                        uint8_t *ct);
int nc_aead_aes_kw_unwrap(const uint8_t *kek, size_t keklen, const uint8_t *ct, size_t ctlen,
                          uint8_t *pt);

/* KWP (RFC 5649, alternative initial value A65959A6 || [ptlen]_32).
 * wrap:   1 <= ptlen <= 2^32 - 1; ct receives NC_AEAD_AES_KWP_CTBYTES(ptlen) bytes, the count is
 *         also stored in *ctlen (ct == pt allowed).
 * unwrap: ctlen a multiple of 8, >= 16; pt must have room for ctlen - 8 bytes; the real
 *         plaintext length (ctlen - 15 .. ctlen - 8) is stored in *ptlen (pt == ct allowed).
 *         Initial value, length field and padding are checked together in constant time; on
 *         failure returns non-zero, zeroes all ctlen - 8 bytes of pt and sets *ptlen = 0. */
int nc_aead_aes_kwp_wrap(const uint8_t *kek, size_t keklen, const uint8_t *pt, size_t ptlen,
                         uint8_t *ct, size_t *ctlen);
int nc_aead_aes_kwp_unwrap(const uint8_t *kek, size_t keklen, const uint8_t *ct, size_t ctlen,
                           uint8_t *pt, size_t *ptlen);

/* ------------------------------------------------------------------ nonce helper
 * 96-bit nonces for AES-GCM and ChaCha20-Poly1305.  ONE GENERATOR PER KEY; the generator is not
 * thread-safe (serialise calls) and its state must survive as long as the key does (a generator
 * that is re-initialised with the same fixed field for the same key repeats nonces).
 *  deterministic (SP 800-38D section 8.2.1): nonce = fixed (32 bits) || counter (64-bit
 *      big-endian, starting at 0, + 1 per nonce).  The fixed field distinguishes devices or
 *      contexts that share a key.  Refuses to wrap: 2^64 - 1 nonces, then an error.
 *  random (SP 800-38D section 8.2.2): nonce = 96 bits from nc_randombytes().  Refuses after
 *      2^32 nonces, the limit of SP 800-38D section 8.3 for random IVs under one key.
 * On refusal or RNG failure nc_aead_noncegen_next() returns non-zero and zeroes the nonce. */
#define NC_AEAD_NONCEBYTES           12
#define NC_AEAD_NONCE_FIXEDBYTES     4
#define NC_AEAD_NONCE_COUNTERBYTES   8
#define NC_AEAD_NONCE_MAX_DETERMINISTIC 0xFFFFFFFFFFFFFFFFULL   /* 2^64 - 1 nonces */
#define NC_AEAD_NONCE_MAX_RANDOM        0x100000000ULL          /* 2^32 nonces */

typedef struct {
    uint8_t  fixed[NC_AEAD_NONCE_FIXEDBYTES];
    uint64_t count;      /* nonces issued so far = next counter value */
    int      random;     /* 0 = deterministic, 1 = random */
} nc_aead_noncegen;

int nc_aead_noncegen_init_deterministic(nc_aead_noncegen *g,
                                        const uint8_t fixed[NC_AEAD_NONCE_FIXEDBYTES]);
int nc_aead_noncegen_init_random(nc_aead_noncegen *g);
int nc_aead_noncegen_next(nc_aead_noncegen *g, uint8_t nonce[NC_AEAD_NONCEBYTES]);

/* One random 96-bit nonce from nc_randombytes(), without a counter.  The caller must not encrypt
 * more than 2^32 messages under one key with nonces from this function (and must not mix it with
 * a deterministic generator for the same key).  Zeroes the nonce and returns non-zero if the RNG
 * fails. */
int nc_aead_random_nonce(uint8_t nonce[NC_AEAD_NONCEBYTES]);

#ifdef __cplusplus
}
#endif
#endif
