/* libnewciphers - nc_hpke: Hybrid Public Key Encryption
 *
 * 1. RFC 9180 (February 2022), STABLE part:
 *      modes   Base, PSK, Auth, AuthPSK
 *      KEMs    DHKEM(P-256, HKDF-SHA256) 0x0010, DHKEM(P-384, HKDF-SHA384) 0x0011,
 *              DHKEM(X25519, HKDF-SHA256) 0x0020
 *      KDFs    HKDF-SHA256 0x0001, HKDF-SHA384 0x0002, HKDF-SHA512 0x0003
 *      AEADs   AES-128-GCM 0x0001, AES-256-GCM 0x0002, ChaCha20Poly1305 0x0003, export-only 0xFFFF
 *    NOT implemented: DHKEM(P-521, HKDF-SHA512) 0x0012 and DHKEM(X448, HKDF-SHA512) 0x0021
 *    (the library has neither P-521 nor X448: no post-quantum hybrid uses them). A suite
 *    with one of these KEMs gives NC_HPKE_ERR_UNSUPPORTED.
 *
 * 2. PROVISIONAL part - post-quantum HPKE after the Internet-Draft draft-ietf-hpke-pq-05
 *    (6 July 2026) together with the documents it builds on: draft-ietf-hpke-hpke-05
 *    (one-stage KDFs: LabeledDerive and the one-stage key schedule; the same in -03, which
 *    the pq draft cites, and in -06 of 18 November 2026), draft-irtf-cfrg-hybrid-kems-12 and
 *    draft-irtf-cfrg-concrete-hybrid-kems-04 (the hybrid KEMs), RFC 9861 (TurboSHAKE).
 *    These are drafts, not RFCs: names, code points, labels and encodings may change, and data
 *    encrypted with them may not be readable by a later version of this library.
 *      KEMs    ML-KEM-512 0x0040, ML-KEM-768 0x0041, ML-KEM-1024 0x0042,
 *              MLKEM768-P256 0x0050, MLKEM1024-P384 0x0051, MLKEM768-X25519 (= X-Wing) 0x647a
 *      KDFs    SHAKE128 0x0010, SHAKE256 0x0011, TurboSHAKE128 0x0012, TurboSHAKE256 0x0013
 *              (one-stage KDFs; they can be combined with every KEM, also the RFC 9180 ones)
 *    These KEMs have no authenticated encapsulation: the Auth and AuthPSK modes are refused
 *    for them (NC_HPKE_ERR_UNSUPPORTED). Use the PSK mode or a signature instead.
 *    The Auth and AuthPSK modes themselves exist only in RFC 9180; the revised HPKE base
 *    document (draft-ietf-hpke-hpke) removes them. They are offered here for the three DHKEMs
 *    with every KDF of this header (with a one-stage KDF this combination is not covered by
 *    any specification text beyond the generic key schedule, and by no test vector).
 *
 * Everything is a byte string: public keys, private keys and encapsulated keys ("enc") are
 * the serialised forms of the specifications, with the fixed lengths Npk, Nsk, Nenc of the KEM.
 *   DHKEM P-256/384       pk = 0x04 || X || Y, sk = scalar big-endian in [1, n-1]
 *   DHKEM X25519          pk, sk = 32 bytes (sk is kept as derived; the clamping of RFC 7748
 *                         is applied inside every scalar multiplication. RFC 9180 section 7.1.2
 *                         asks for a clamped serialisation, its own test vectors print the
 *                         unclamped value; both describe the same key.)
 *   ML-KEM                pk = FIPS 203 encapsulation key, sk = the 64-byte seed d || z
 *   hybrid KEMs           pk = ML-KEM ek || group element, sk = the 32-byte seed
 *
 * What HPKE does NOT give you (RFC 9180 section 9): no sender authentication in Base mode; no
 * forward secrecy against a later compromise of the recipient's private key; no replay
 * protection; no hiding of the plaintext length (pad before sealing); no protection of
 * message order beyond "decrypt in the order of encryption". See src/hpke/README.md.
 *
 * Return values: 0 on success, otherwise one of the negative codes below. On every failure
 * all output buffers are filled with zero bytes; a context that a setup function failed to
 * create is wiped and refuses every later call.
 *
 * Secret (handled in constant time, wiped after use): private keys, PSK, ikm, the KEM shared
 * secret, key, base nonce, exporter secret, exported values, plaintext. Public: suite, mode,
 * public keys, enc, info, psk_id, aad, exporter_context, ciphertexts, all lengths, the
 * sequence number and every return code. Pointers may be NULL only where the matching length
 * is 0 (or where a comment says "may be NULL").
 */
#ifndef NC_HPKE_H
#define NC_HPKE_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_HPKE_ERR_FAIL        (-1) /* NULL pointer, bad length, inconsistent PSK inputs, wrong role */
#define NC_HPKE_ERR_KEY         (-2) /* invalid public key, private key or enc (ValidationError,
                                        DeserializeError, EncapError, DecapError, DeriveKeyPairError) */
#define NC_HPKE_ERR_OPEN        (-3) /* authentication of a ciphertext failed (OpenError) */
#define NC_HPKE_ERR_LIMIT       (-4) /* sequence number exhausted (MessageLimitReachedError) */
#define NC_HPKE_ERR_RNG         (-5) /* nc_randombytes() failed */
#define NC_HPKE_ERR_UNSUPPORTED (-6) /* unknown algorithm; Auth mode with a KEM that has none;
                                        seal/open on an export-only context */

/* ---- Modes (RFC 9180 section 5, table 1) ---- */
#define NC_HPKE_MODE_BASE     0x00
#define NC_HPKE_MODE_PSK      0x01
#define NC_HPKE_MODE_AUTH     0x02
#define NC_HPKE_MODE_AUTH_PSK 0x03

/* ---- KEM identifiers ---- */
#define NC_HPKE_KEM_DHKEM_P256_HKDF_SHA256   0x0010
#define NC_HPKE_KEM_DHKEM_P384_HKDF_SHA384   0x0011
#define NC_HPKE_KEM_DHKEM_X25519_HKDF_SHA256 0x0020
#define NC_HPKE_KEM_MLKEM_512                0x0040 /* PROVISIONAL */
#define NC_HPKE_KEM_MLKEM_768                0x0041 /* PROVISIONAL */
#define NC_HPKE_KEM_MLKEM_1024               0x0042 /* PROVISIONAL */
#define NC_HPKE_KEM_MLKEM768_P256            0x0050 /* PROVISIONAL */
#define NC_HPKE_KEM_MLKEM1024_P384           0x0051 /* PROVISIONAL */
#define NC_HPKE_KEM_MLKEM768_X25519          0x647a /* PROVISIONAL; the X-Wing construction */
#define NC_HPKE_KEM_XWING                    NC_HPKE_KEM_MLKEM768_X25519

/* ---- KDF identifiers ---- */
#define NC_HPKE_KDF_HKDF_SHA256   0x0001
#define NC_HPKE_KDF_HKDF_SHA384   0x0002
#define NC_HPKE_KDF_HKDF_SHA512   0x0003
#define NC_HPKE_KDF_SHAKE128      0x0010 /* PROVISIONAL, one-stage */
#define NC_HPKE_KDF_SHAKE256      0x0011 /* PROVISIONAL, one-stage */
#define NC_HPKE_KDF_TURBOSHAKE128 0x0012 /* PROVISIONAL, one-stage */
#define NC_HPKE_KDF_TURBOSHAKE256 0x0013 /* PROVISIONAL, one-stage */

/* ---- AEAD identifiers ---- */
#define NC_HPKE_AEAD_AES_128_GCM       0x0001
#define NC_HPKE_AEAD_AES_256_GCM       0x0002
#define NC_HPKE_AEAD_CHACHA20_POLY1305 0x0003
#define NC_HPKE_AEAD_EXPORT_ONLY       0xFFFF

/* A ciphersuite. */
typedef struct {
    uint16_t kem;
    uint16_t kdf;
    uint16_t aead;
} nc_hpke_suite;

/* ---- Sizes ---- */
#define NC_HPKE_MAX_NSECRET 48   /* KEM shared secret (DHKEM(P-384)) */
#define NC_HPKE_MAX_NENC    1665 /* encapsulated key */
#define NC_HPKE_MAX_NPK     1665 /* public key */
#define NC_HPKE_MAX_NSK     64   /* private key (ML-KEM: the seed d || z) */
#define NC_HPKE_MAX_NH      64
#define NC_HPKE_MAX_NK      32
#define NC_HPKE_NN          12   /* nonce length of the three AEADs */
#define NC_HPKE_NT          16   /* tag length of the three AEADs: ciphertext = plaintext + 16 */
#define NC_HPKE_MAX_IKME    160  /* longest input of the deterministic encapsulation */
/* A PSK must have at least 32 bytes of entropy (RFC 9180 sections 5.1.2 and 9.5); a shorter
 * one cannot and is refused. RFC 9180 section 9.5 continues: the PSK "SHOULD be of length Nh
 * bytes or longer. Using a PSK longer than 32 bytes but shorter than Nh bytes is permitted."
 * Decision: the minimum is 32 bytes for every KDF, not Nh. 32 bytes of entropy (256 bits)
 * meet the security level of every suite of this library, and the RFC's own test vectors use
 * 32-byte PSKs with HKDF-SHA512 (Nh = 64), which a minimum of Nh would refuse. Callers that
 * can should use Nh bytes (nc_hpke_kdf_nh). A password is NOT a PSK: the PSK mode allows an
 * offline dictionary attack on a low-entropy value. */
#define NC_HPKE_MIN_PSKBYTES 32
/* One-stage KDFs: psk, psk_id and info are length-prefixed with two bytes, and an exported
 * value has a two-byte length field (draft-ietf-hpke-hpke-05 section 7.2.1). */
#define NC_HPKE_ONESTAGE_MAX_INPUT 65535

/* Lookups; each returns 0 for an identifier this library does not have. */
size_t nc_hpke_kem_nsecret(uint16_t kem);
size_t nc_hpke_kem_nenc(uint16_t kem);
size_t nc_hpke_kem_npk(uint16_t kem);
size_t nc_hpke_kem_nsk(uint16_t kem);
int    nc_hpke_kem_has_auth(uint16_t kem);     /* 1 = Auth / AuthPSK available */
size_t nc_hpke_kem_nrandom(uint16_t kem);      /* ikmE length of setup_sender_derand; for a
                                                  DHKEM (any length allowed) this is Nsk */
size_t nc_hpke_kdf_nh(uint16_t kdf);
int    nc_hpke_kdf_is_one_stage(uint16_t kdf); /* 1 = one-stage (SHAKE / TurboSHAKE) */
size_t nc_hpke_aead_nk(uint16_t aead);         /* 0 also for export-only */
size_t nc_hpke_aead_nn(uint16_t aead);
size_t nc_hpke_aead_nt(uint16_t aead);
/* 1 if all three identifiers are known (export-only counts as known), else 0. */
int    nc_hpke_suite_is_supported(const nc_hpke_suite *suite);
/* 1 if an identifier belongs to the PROVISIONAL (Internet-Draft) part, else 0. */
int    nc_hpke_suite_is_provisional(const nc_hpke_suite *suite);

/* ---- Keys ----------------------------------------------------------------------------
 * pk receives Npk bytes, sk receives Nsk bytes. */

/* GenerateKeyPair(). DHKEM: DeriveKeyPair(random(Nsk)) (RFC 9180 section 4); ML-KEM:
 * sk = random(64); hybrid KEMs: sk = random(32). One call of nc_randombytes(). */
int nc_hpke_generate_key_pair(uint16_t kem, uint8_t *pk, uint8_t *sk);

/* DeriveKeyPair(ikm) (RFC 9180 section 7.1.3; draft-ietf-hpke-pq-05 sections 3 and 4).
 * ikm is secret and should have at least Nsk bytes of entropy. RFC 9180 section 7.1.3: "the
 * ikm parameter given to DeriveKeyPair() SHOULD have length at least Nsk, and SHOULD have at
 * least Nsk bytes of entropy." This library enforces the length for every KEM, as a
 * hardening: ikmlen < Nsk is NC_HPKE_ERR_FAIL (Nsk = nc_hpke_kem_nsk(kem): 32 for P-256,
 * X25519 and the hybrid KEMs, 48 for P-384, 64 for ML-KEM; see src/hpke/README.md). The
 * upper limit 2^61 - 84 bytes of RFC 9180 table 4 applies to the DHKEMs with HKDF-SHA256; the
 * ML-KEM and hybrid KEMs derive with SHAKE256, which has no input limit.
 * CALLER's duty, RFC 9180 section 9.2.3: "An ikm input to DeriveKeyPair() (Section 7.1.3)
 * MUST NOT be reused elsewhere, in particular not with DeriveKeyPair() of a different KEM."
 * Use an ikm for one key pair of one KEM only. For P-256/384 this is rejection sampling:
 * NC_HPKE_ERR_KEY after 256 rejected candidates (never happens in practice); that a
 * candidate was rejected is the only thing the timing reveals. */
int nc_hpke_derive_key_pair(uint16_t kem, uint8_t *pk, uint8_t *sk,
                            const uint8_t *ikm, size_t ikmlen);

/* pk(sk): the public key of a private key. NC_HPKE_ERR_KEY if sk is not a valid private key
 * (wrong length; P-256/384: scalar outside [1, n-1]; MLKEM1024-P384: a seed whose P-384
 * candidate is out of range, probability 2^-192). */
int nc_hpke_public_from_private(uint16_t kem, uint8_t *pk, const uint8_t *sk, size_t sklen);

/* DeserializePublicKey with the validation of RFC 9180 section 7.1.4: checks the length and
 * the key (P-256/384: uncompressed point on the curve, coordinates in range; ML-KEM
 * part: FIPS 203 section 7.2 modulus check; X25519: every 32-byte string is accepted, as
 * RFC 7748 specifies - the all-zero check is made on the Diffie-Hellman result) and copies
 * it to pk (Npk bytes; pk may be the pointer in, or NULL to validate only).
 * SerializePublicKey is the identity for every KEM of this library and has no function. */
int nc_hpke_deserialize_public_key(uint16_t kem, uint8_t *pk, const uint8_t *in, size_t inlen);

/* DeserializePrivateKey: checks length and range (see nc_hpke_public_from_private) and
 * copies (sk may be the pointer in, or NULL to validate only). */
int nc_hpke_deserialize_private_key(uint16_t kem, uint8_t *sk, const uint8_t *in, size_t inlen);

/* ---- Encryption context --------------------------------------------------------------
 * The fields are private. The context holds the key: wipe it with nc_hpke_context_clear when
 * done. DO NOT COPY a sender context (struct assignment, memcpy, fork without care): two
 * copies would encrypt different messages with the same key and nonce, which breaks both
 * confidentiality and authenticity. A context is not thread-safe. */
typedef struct {
    uint8_t  key[NC_HPKE_MAX_NK];
    uint8_t  base_nonce[NC_HPKE_NN];
    uint8_t  exporter_secret[NC_HPKE_MAX_NH];
    uint64_t seq;   /* number of messages processed = next sequence number */
    uint16_t kem, kdf, aead;
    uint8_t  role;  /* 0 = wiped / unusable, 1 = sender, 2 = receiver */
} nc_hpke_ctx;

#define NC_HPKE_ROLE_SENDER   1
#define NC_HPKE_ROLE_RECEIVER 2

/* Setup<MODE>S (RFC 9180 section 5.1.1 - 5.1.4): encapsulate to pkR, write enc (Nenc bytes)
 * and create the sender context.
 *   info            application-supplied, public; binds the context to its purpose
 *   psk, psk_id     both present (PSK, AuthPSK mode) or both absent (length 0; Base, Auth);
 *                   anything else is NC_HPKE_ERR_FAIL. psklen >= NC_HPKE_MIN_PSKBYTES.
 *   skS, skSlen     the sender's private key in the Auth and AuthPSK modes, otherwise NULL, 0
 * pkR is validated (NC_HPKE_ERR_KEY). Draws the encapsulation randomness with one call of
 * nc_randombytes() (NC_HPKE_ERR_RNG on failure).
 * Lengths: psk, psk_id and info are accepted up to the limits of RFC 9180 table 4 (HKDF-SHA256:
 * about 2^61 bytes; one-stage KDFs: NC_HPKE_ONESTAGE_MAX_INPUT). RFC 9180 section 7.2.1: "The
 * RECOMMENDED limit for these values is 64 bytes. This would enable interoperability with
 * implementations that statically allocate memory for these inputs to avoid memory
 * allocations." This library does not impose 64 bytes, so that it can talk to every peer
 * that uses longer values; a caller that must interoperate with such implementations keeps
 * psk, psk_id, info and exporter_context (nc_hpke_context_export) within 64 bytes. */
int nc_hpke_setup_sender(nc_hpke_ctx *ctx, uint8_t *enc, const nc_hpke_suite *suite, int mode,
                         const uint8_t *pkR, size_t pkRlen,
                         const uint8_t *info, size_t infolen,
                         const uint8_t *psk, size_t psklen,
                         const uint8_t *psk_id, size_t psk_idlen,
                         const uint8_t *skS, size_t skSlen);

/* The same with caller-supplied encapsulation randomness ikmE (the EncapDerand of the
 * specifications). FOR KNOWN-ANSWER TESTS, and for callers with their own approved random
 * bit generator: ikmE must be fresh, uniformly random and secret for every call - a repeated
 * ikmE repeats key and nonces. DHKEM: (skE, pkE) = DeriveKeyPair(ikmE), at least Nsk bytes
 * (shorter: NC_HPKE_ERR_FAIL); other KEMs: exactly nc_hpke_kem_nrandom(kem) bytes (ML-KEM: m;
 * hybrid: ML-KEM m (32) || seed of the ephemeral group scalar). */
int nc_hpke_setup_sender_derand(nc_hpke_ctx *ctx, uint8_t *enc, const nc_hpke_suite *suite,
                                int mode,
                                const uint8_t *pkR, size_t pkRlen,
                                const uint8_t *info, size_t infolen,
                                const uint8_t *psk, size_t psklen,
                                const uint8_t *psk_id, size_t psk_idlen,
                                const uint8_t *skS, size_t skSlen,
                                const uint8_t *ikmE, size_t ikmElen);

/* Setup<MODE>R: decapsulate enc with skR and create the receiver context.
 *   pkS, pkSlen     the sender's public key in the Auth and AuthPSK modes, otherwise NULL, 0
 * NC_HPKE_ERR_KEY: enc of the wrong length or invalid (not a point of the curve, X25519
 * result all zero), invalid skR or pkS. A WRONG but well-formed enc, key, info, PSK or pkS
 * is not detected here: the context is created and the first nc_hpke_context_open fails.
 * (ML-KEM uses implicit rejection: a modified enc gives a different key, not an error.) */
int nc_hpke_setup_receiver(nc_hpke_ctx *ctx, const nc_hpke_suite *suite, int mode,
                           const uint8_t *enc, size_t enclen,
                           const uint8_t *skR, size_t skRlen,
                           const uint8_t *info, size_t infolen,
                           const uint8_t *psk, size_t psklen,
                           const uint8_t *psk_id, size_t psk_idlen,
                           const uint8_t *pkS, size_t pkSlen);

/* ContextS.Seal (RFC 9180 section 5.2): ct receives ptlen + NC_HPKE_NT bytes (ct == pt is
 * allowed; no other overlap). The nonce is base_nonce XOR sequence number; the sequence
 * number is incremented only when the call succeeds, so a nonce is never used twice by one
 * context. Sender contexts only. NC_HPKE_ERR_LIMIT once 2^64 - 1 messages were sealed (the
 * sequence number is kept in 64 bits, which RFC 9180 allows; the context stays refused).
 * The usage limits of the AEAD itself (amount of data under one key) are lower and are the
 * CALLER's to respect: see src/hpke/README.md, "Limits". If the call fails, ct is zeroed
 * (ptlen + NC_HPKE_NT bytes; with ct == pt that wipes the plaintext too), unless ct is NULL or
 * ptlen + NC_HPKE_NT does not fit a size_t. RFC 9180 section 9.7.1: "Whatever information
 * is used to determine the ordering of HPKE-encrypted messages SHOULD be included in the
 * associated data passed to ContextS.Seal() and ContextR.Open()." The CALLER puts its message
 * number (or whatever orders its messages) into aad, on both sides. */
int nc_hpke_context_seal(nc_hpke_ctx *ctx, const uint8_t *aad, size_t aadlen,
                         const uint8_t *pt, size_t ptlen, uint8_t *ct);

/* ContextR.Open: verifies, then decrypts; pt receives ctlen - NC_HPKE_NT bytes (pt == ct is
 * allowed). Receiver contexts only. On NC_HPKE_ERR_OPEN (also for ctlen < 16) no plaintext is
 * released, pt is zeroed, the sequence number is NOT incremented and the context stays
 * usable: the next call expects the same message number again. Messages must be opened in
 * the order they were sealed; a lost or reordered message makes every later one fail, and
 * the application must then give up the context (RFC 9180 section 9.7.1). */
int nc_hpke_context_open(nc_hpke_ctx *ctx, const uint8_t *aad, size_t aadlen,
                         const uint8_t *ct, size_t ctlen, uint8_t *pt);

/* Context.Export (RFC 9180 section 5.3): outlen bytes derived from the exporter secret and
 * exporter_context. Both roles; does not change the context. outlen <= 255 * Nh for the HKDF
 * KDFs and <= 65535 for the one-stage KDFs. The exported value is secret. It is NOT replay
 * protected: the same enc gives the same exported values. */
int nc_hpke_context_export(const nc_hpke_ctx *ctx, uint8_t *out, size_t outlen,
                           const uint8_t *exporter_context, size_t exporter_contextlen);

/* Wipe a context. It refuses every later call. NULL is ignored. */
void nc_hpke_context_clear(nc_hpke_ctx *ctx);

/* ---- Single-shot encryption (RFC 9180 section 6.1) -------------------------------------
 * One message per encapsulation. seal writes enc (Nenc bytes) and ct (ptlen + 16 bytes);
 * open writes ctlen - 16 bytes to pt. The suite must have a real AEAD. Same rules as the
 * context functions; nothing is kept. */
int nc_hpke_seal(const nc_hpke_suite *suite, uint8_t *enc, uint8_t *ct,
                 const uint8_t *pkR, size_t pkRlen,
                 const uint8_t *info, size_t infolen,
                 const uint8_t *aad, size_t aadlen,
                 const uint8_t *pt, size_t ptlen);
int nc_hpke_open(const nc_hpke_suite *suite, uint8_t *pt,
                 const uint8_t *enc, size_t enclen,
                 const uint8_t *skR, size_t skRlen,
                 const uint8_t *info, size_t infolen,
                 const uint8_t *aad, size_t aadlen,
                 const uint8_t *ct, size_t ctlen);

int nc_hpke_seal_psk(const nc_hpke_suite *suite, uint8_t *enc, uint8_t *ct,
                     const uint8_t *pkR, size_t pkRlen,
                     const uint8_t *info, size_t infolen,
                     const uint8_t *aad, size_t aadlen,
                     const uint8_t *pt, size_t ptlen,
                     const uint8_t *psk, size_t psklen,
                     const uint8_t *psk_id, size_t psk_idlen);
int nc_hpke_open_psk(const nc_hpke_suite *suite, uint8_t *pt,
                     const uint8_t *enc, size_t enclen,
                     const uint8_t *skR, size_t skRlen,
                     const uint8_t *info, size_t infolen,
                     const uint8_t *aad, size_t aadlen,
                     const uint8_t *ct, size_t ctlen,
                     const uint8_t *psk, size_t psklen,
                     const uint8_t *psk_id, size_t psk_idlen);

/* Auth mode (DHKEMs only): the recipient learns that the sender held skS - unless the
 * recipient's own private key was compromised (key-compromise impersonation, RFC 9180
 * section 9.1.1). */
int nc_hpke_seal_auth(const nc_hpke_suite *suite, uint8_t *enc, uint8_t *ct,
                      const uint8_t *pkR, size_t pkRlen,
                      const uint8_t *info, size_t infolen,
                      const uint8_t *aad, size_t aadlen,
                      const uint8_t *pt, size_t ptlen,
                      const uint8_t *skS, size_t skSlen);
int nc_hpke_open_auth(const nc_hpke_suite *suite, uint8_t *pt,
                      const uint8_t *enc, size_t enclen,
                      const uint8_t *skR, size_t skRlen,
                      const uint8_t *info, size_t infolen,
                      const uint8_t *aad, size_t aadlen,
                      const uint8_t *ct, size_t ctlen,
                      const uint8_t *pkS, size_t pkSlen);

int nc_hpke_seal_auth_psk(const nc_hpke_suite *suite, uint8_t *enc, uint8_t *ct,
                          const uint8_t *pkR, size_t pkRlen,
                          const uint8_t *info, size_t infolen,
                          const uint8_t *aad, size_t aadlen,
                          const uint8_t *pt, size_t ptlen,
                          const uint8_t *psk, size_t psklen,
                          const uint8_t *psk_id, size_t psk_idlen,
                          const uint8_t *skS, size_t skSlen);
int nc_hpke_open_auth_psk(const nc_hpke_suite *suite, uint8_t *pt,
                          const uint8_t *enc, size_t enclen,
                          const uint8_t *skR, size_t skRlen,
                          const uint8_t *info, size_t infolen,
                          const uint8_t *aad, size_t aadlen,
                          const uint8_t *ct, size_t ctlen,
                          const uint8_t *psk, size_t psklen,
                          const uint8_t *psk_id, size_t psk_idlen,
                          const uint8_t *pkS, size_t pkSlen);

/* ---- Building blocks, mainly for known-answer tests -------------------------------------
 * The KEM interface of HPKE and the key schedule on their own. Protocols that use the HPKE
 * KEM or key schedule separately may call them; everything above is built from them. */

/* Encap / AuthEncap with caller-supplied randomness (see nc_hpke_setup_sender_derand):
 * shared_secret receives Nsecret bytes, enc Nenc bytes. skS = NULL, 0 for Encap. */
int nc_hpke_kem_encap_derand(uint16_t kem, uint8_t *shared_secret, uint8_t *enc,
                             const uint8_t *pkR, size_t pkRlen,
                             const uint8_t *skS, size_t skSlen,
                             const uint8_t *ikmE, size_t ikmElen);
/* Decap / AuthDecap. pkS = NULL, 0 for Decap. */
int nc_hpke_kem_decap(uint16_t kem, uint8_t *shared_secret,
                      const uint8_t *enc, size_t enclen,
                      const uint8_t *skR, size_t skRlen,
                      const uint8_t *pkS, size_t pkSlen);

/* Intermediate values of the two-stage key schedule (RFC 9180 section 5.1), which the test
 * vectors list. secret is SECRET: wipe the structure. Lengths are 0 for a one-stage KDF. */
typedef struct {
    uint8_t key_schedule_context[1 + 2 * NC_HPKE_MAX_NH];
    size_t  key_schedule_context_len;
    uint8_t secret[NC_HPKE_MAX_NH];
    size_t  secret_len;
} nc_hpke_kat_trace;

/* KeySchedule<ROLE>(mode, shared_secret, info, psk, psk_id) -> context. role is
 * NC_HPKE_ROLE_SENDER or NC_HPKE_ROLE_RECEIVER. shared_secretlen must be Nsecret of the KEM.
 * trace may be NULL. */
int nc_hpke_key_schedule(nc_hpke_ctx *ctx, const nc_hpke_suite *suite, int role, int mode,
                         const uint8_t *shared_secret, size_t shared_secretlen,
                         const uint8_t *info, size_t infolen,
                         const uint8_t *psk, size_t psklen,
                         const uint8_t *psk_id, size_t psk_idlen,
                         nc_hpke_kat_trace *trace);

/* PROVISIONAL. Derive(ikm, L) of a one-stage KDF (draft-ietf-hpke-pq-05 section 5):
 * SHAKE128/256(ikm, L) or TurboSHAKE128/256(ikm, D = 0x1F, L) (RFC 9861). Any L.
 * NC_HPKE_ERR_UNSUPPORTED for a two-stage KDF. */
int nc_hpke_kdf_derive(uint16_t kdf, uint8_t *out, size_t outlen,
                       const uint8_t *ikm, size_t ikmlen);

#ifdef __cplusplus
}
#endif
#endif
