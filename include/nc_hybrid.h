/* libnewciphers - hybrid (post-quantum / traditional) key establishment
 *
 * Two different kinds of construction, built from nc_mlkem, nc_x25519, nc_ecdh and nc_hash:
 *
 * 1. X-Wing  -  PROVISIONAL
 *    draft-connolly-cfrg-xwing-kem-11 (23 September 2026), an Internet-Draft of the IRTF CFRG,
 *    not an RFC: the construction, its label, its sizes and its code points may change before
 *    publication. A general-purpose KEM: X25519 + ML-KEM-768, combined with
 *    SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel). The 32-byte result is a key.
 *
 * 2. The TLS 1.3 hybrid groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
 *    RFC 10024 (August 2026; formerly draft-ietf-tls-ecdhe-mlkem, last revision -05).
 *    These are KEY-AGREEMENT BUILDING BLOCKS FOR A TLS STACK, not general KEMs: there is no
 *    combiner hash. The "shared secret" is the plain concatenation of the two component
 *    secrets (64 or 80 bytes). It MUST ONLY be fed into the TLS 1.3 key schedule (as the
 *    (EC)DHE input of HKDF-Extract) or into another KDF, and NEVER be used as a key directly:
 *    the ECDH half is not uniformly distributed, and the security argument of RFC 10024
 *    relies on the TLS 1.3 handshake transcript. For any other use take X-Wing or HPKE.
 *
 * Every construction has the usual KEM shape of this library:
 *   keypair(pk, sk)                   key generation; draws from nc_randombytes()
 *   keypair_derand(pk, sk, coins)     the same from caller-supplied randomness
 *   encaps(ct, ss, pk)                encapsulation; draws from nc_randombytes()
 *   encaps_derand(ct, ss, pk, coins)  the same from caller-supplied randomness
 *   decaps(ss, ct, sk)
 * For the TLS groups: pk = client key share (KeyShareEntry.key_exchange of the ClientHello),
 * sk = the client's private state, ct = server key share, ss = concatenated shared secret;
 * keypair is the client's key generation, encaps the server's step, decaps the client's.
 * The derandomised functions are for known-answer tests and for callers with their own
 * approved RBG; the coins must be fresh, uniformly random and secret for every call.
 *
 * Return values:
 *   NC_OK (0)             success
 *   NC_HYBRID_ERR_FAIL    NULL argument; invalid private key, private state or coins
 *   NC_HYBRID_ERR_PEER    the PEER's value was rejected: ML-KEM encapsulation key fails the
 *                         FIPS 203 Sec. 7.2 check, ECDH point is not a valid point of the
 *                         curve, X25519 result is all zero (TLS groups only). A TLS stack
 *                         answers this with an illegal_parameter alert (RFC 10024 Sec. 4.2,
 *                         4.3); every other error is an internal_error.
 *   NC_HYBRID_ERR_RNG     nc_randombytes() failed
 * On every failure ALL output buffers are filled with zero bytes: there is no partial result.
 *
 * Every buffer has exactly the length given by the constants: the CALLER checks the length of
 * a key share or ciphertext received from a peer before calling (RFC 10024 Sec. 4.2: a share
 * of another length is rejected with illegal_parameter). Output buffers must not overlap
 * input buffers or each other, with one exception: in nc_hybrid_xwing_keypair_derand, sk may
 * be the same pointer as seed. No global state; all functions are thread-safe.
 *
 * Constant time with respect to all private keys, seeds, coins, component secrets and the
 * combined secret. What is public: the peer's values and the verdicts about them
 * (NC_HYBRID_ERR_PEER), RNG failure, and the verdict "the private key / state is invalid".
 * ML-KEM uses implicit rejection: a modified ML-KEM ciphertext gives a different secret and
 * NC_OK, never an error. See src/hybrid/README.md.
 */
#ifndef NC_HYBRID_H
#define NC_HYBRID_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NC_HYBRID_ERR_FAIL (-1)
#define NC_HYBRID_ERR_PEER (-2)
#define NC_HYBRID_ERR_RNG  (-3)

/* ==== X-Wing (PROVISIONAL: draft-connolly-cfrg-xwing-kem-11) ============================= */

#define NC_HYBRID_XWING_PUBLICKEYBYTES    1216 /* ML-KEM-768 ek (1184) || X25519 public key (32) */
#define NC_HYBRID_XWING_SECRETKEYBYTES    32   /* the seed; expanded with SHAKE256 when used */
#define NC_HYBRID_XWING_CIPHERTEXTBYTES   1120 /* ML-KEM-768 ct (1088) || X25519 ephemeral key (32) */
#define NC_HYBRID_XWING_BYTES             32   /* shared secret */
#define NC_HYBRID_XWING_KEYPAIR_SEEDBYTES 32   /* sk of GenerateKeyPairDerand */
#define NC_HYBRID_XWING_ENCAPS_SEEDBYTES  64   /* eseed: ML-KEM m (32) || X25519 ephemeral sk (32) */
/* Code points REQUESTED by the draft (Sec. 7), 25722 = 0x647a for both registries. Provisional. */
#define NC_HYBRID_XWING_HPKE_KEM_ID 0x647a
#define NC_HYBRID_XWING_TLS_GROUP   0x647a

/* GenerateKeyPair (draft Sec. 5.2): sk = 32 bytes from nc_randombytes() (one draw),
 * pk = pk_M || pk_X of expandDecapsulationKey(sk). */
int nc_hybrid_xwing_keypair(uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES],
                            uint8_t sk[NC_HYBRID_XWING_SECRETKEYBYTES]);

/* GenerateKeyPairDerand (draft Sec. 5.2.1): sk = seed, pk derived from it. Also the way to
 * recompute the encapsulation key of a stored decapsulation key. sk may be the pointer seed. */
int nc_hybrid_xwing_keypair_derand(uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES],
                                   uint8_t sk[NC_HYBRID_XWING_SECRETKEYBYTES],
                                   const uint8_t seed[NC_HYBRID_XWING_KEYPAIR_SEEDBYTES]);

/* HPKE DeriveKeyPair (draft Sec. 5.6): sk = SHAKE256(ikm, 32 bytes), then as keypair_derand.
 * ikm is secret input keying material of at least 32 bytes (the length of the private key),
 * which should have 32 bytes of entropy; a shorter ikm is NC_HYBRID_ERR_FAIL, and pk and sk
 * are zeroed. The minimum is a hardening of this library beyond
 * draft-connolly-cfrg-xwing-kem-11, which states no length for ikm: an empty or short ikm
 * would give a key pair that anyone can compute. */
int nc_hybrid_xwing_derive_keypair(uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES],
                                   uint8_t sk[NC_HYBRID_XWING_SECRETKEYBYTES],
                                   const uint8_t *ikm, size_t ikmlen);

/* Encapsulate (draft Sec. 5.4), implemented as EncapsulateDerand(pk, random(64)): one draw of
 * 64 bytes. NC_HYBRID_ERR_PEER if the ML-KEM part of pk fails the FIPS 203 Sec. 7.2 check (no
 * randomness is drawn then). As the draft specifies, the X25519 result is NOT checked for the
 * all-zero value: it enters the combiner as it is. */
int nc_hybrid_xwing_encaps(uint8_t ct[NC_HYBRID_XWING_CIPHERTEXTBYTES],
                           uint8_t ss[NC_HYBRID_XWING_BYTES],
                           const uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES]);

/* EncapsulateDerand (draft Sec. 5.4.1): eseed[0..31] = ML-KEM randomness m,
 * eseed[32..63] = X25519 ephemeral private key. */
int nc_hybrid_xwing_encaps_derand(uint8_t ct[NC_HYBRID_XWING_CIPHERTEXTBYTES],
                                  uint8_t ss[NC_HYBRID_XWING_BYTES],
                                  const uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES],
                                  const uint8_t eseed[NC_HYBRID_XWING_ENCAPS_SEEDBYTES]);

/* Decapsulate (draft Sec. 5.5). Re-expands sk on every call (no cached expanded key). Never
 * fails for non-NULL arguments: a modified ciphertext gives a different shared secret
 * (ML-KEM implicit rejection; X25519 without the all-zero check, as the draft specifies). */
int nc_hybrid_xwing_decaps(uint8_t ss[NC_HYBRID_XWING_BYTES],
                           const uint8_t ct[NC_HYBRID_XWING_CIPHERTEXTBYTES],
                           const uint8_t sk[NC_HYBRID_XWING_SECRETKEYBYTES]);

/* ==== TLS 1.3 hybrid groups (RFC 10024) ==================================================
 *
 * Layouts (RFC 10024 Sec. 4.1 - 4.3). Note that X25519MLKEM768 puts the ML-KEM part first
 * and the SecP groups put the ECDHE part first.
 *
 *                        client share (pk)      server share (ct)      shared secret (ss)
 *   X25519MLKEM768       ek(1184) || X(32)      ct(1088) || X(32)      ML-KEM(32) || X25519(32)
 *   SecP256r1MLKEM768    P(65) || ek(1184)      P(65) || ct(1088)      ECDH(32) || ML-KEM(32)
 *   SecP384r1MLKEM1024   P(97) || ek(1568)      P(97) || ct(1568)      ECDH(48) || ML-KEM(32)
 *
 * X = X25519 public key (RFC 7748), P = uncompressed point 0x04 || X || Y, ECDH = x-coordinate.
 *
 * Private state of the client (sk; a format of this library, not of the RFC), in the same
 * component order as the shares:
 *   X25519MLKEM768       ML-KEM-768 dk (2400) || X25519 private key (32)
 *   SecP256r1MLKEM768    P-256 private scalar (32) || ML-KEM-768 dk (2400)
 *   SecP384r1MLKEM1024   P-384 private scalar (48) || ML-KEM-1024 dk (3168)
 * It is ephemeral: use it for one decaps and wipe it (nc_memzero).
 *
 * Coins of the derandomised functions (a convention of this library, the RFC defines none):
 *   keypair_derand   ML-KEM d || z (64 bytes) || ECDH private key (32 / 32 / 48 bytes)
 *   encaps_derand    ML-KEM m (32 bytes)      || ECDH ephemeral private key
 * For the SecP groups the ECDH private key is a big-endian scalar and must lie in [1, n-1];
 * otherwise the function fails with NC_HYBRID_ERR_FAIL.
 * The randomised functions draw the ML-KEM coins first (one draw of 64 or 32 bytes) and then
 * generate the ECDH key pair (nc_x25519_keypair: one draw of 32 bytes; nc_ecdh_*_keypair:
 * rejection sampling, normally one draw).
 *
 * Validation performed (RFC 10024 Sec. 4.2, 4.3), each failure giving NC_HYBRID_ERR_PEER:
 *   encaps  FIPS 203 Sec. 7.2 check of the client's encapsulation key; full validation of the
 *           client's P-256 / P-384 point; all-zero check of the X25519 result
 *   decaps  full validation of the server's P-256 / P-384 point; all-zero check of the X25519
 *           result. (The ciphertext LENGTH check is the caller's: see above.)
 */

/* ---- X25519MLKEM768 ---- */
#define NC_HYBRID_X25519MLKEM768_GROUP             0x11EC /* TLS Supported Groups: 4588 */
#define NC_HYBRID_X25519MLKEM768_PUBLICKEYBYTES    1216   /* client key share */
#define NC_HYBRID_X25519MLKEM768_SECRETKEYBYTES    2432   /* client private state */
#define NC_HYBRID_X25519MLKEM768_CIPHERTEXTBYTES   1120   /* server key share */
#define NC_HYBRID_X25519MLKEM768_BYTES             64     /* concatenated secret: KDF input only */
#define NC_HYBRID_X25519MLKEM768_CLIENTSHAREBYTES  NC_HYBRID_X25519MLKEM768_PUBLICKEYBYTES
#define NC_HYBRID_X25519MLKEM768_SERVERSHAREBYTES  NC_HYBRID_X25519MLKEM768_CIPHERTEXTBYTES
#define NC_HYBRID_X25519MLKEM768_KEYPAIR_SEEDBYTES 96
#define NC_HYBRID_X25519MLKEM768_ENCAPS_SEEDBYTES  64
int nc_hybrid_x25519mlkem768_keypair(uint8_t *client_share, uint8_t *sk);
int nc_hybrid_x25519mlkem768_keypair_derand(uint8_t *client_share, uint8_t *sk, const uint8_t *coins);
int nc_hybrid_x25519mlkem768_encaps(uint8_t *server_share, uint8_t *ss, const uint8_t *client_share);
int nc_hybrid_x25519mlkem768_encaps_derand(uint8_t *server_share, uint8_t *ss,
                                           const uint8_t *client_share, const uint8_t *coins);
int nc_hybrid_x25519mlkem768_decaps(uint8_t *ss, const uint8_t *server_share, const uint8_t *sk);

/* ---- SecP256r1MLKEM768 ---- */
#define NC_HYBRID_SECP256R1MLKEM768_GROUP             0x11EB /* TLS Supported Groups: 4587 */
#define NC_HYBRID_SECP256R1MLKEM768_PUBLICKEYBYTES    1249
#define NC_HYBRID_SECP256R1MLKEM768_SECRETKEYBYTES    2432
#define NC_HYBRID_SECP256R1MLKEM768_CIPHERTEXTBYTES   1153
#define NC_HYBRID_SECP256R1MLKEM768_BYTES             64
#define NC_HYBRID_SECP256R1MLKEM768_CLIENTSHAREBYTES  NC_HYBRID_SECP256R1MLKEM768_PUBLICKEYBYTES
#define NC_HYBRID_SECP256R1MLKEM768_SERVERSHAREBYTES  NC_HYBRID_SECP256R1MLKEM768_CIPHERTEXTBYTES
#define NC_HYBRID_SECP256R1MLKEM768_KEYPAIR_SEEDBYTES 96
#define NC_HYBRID_SECP256R1MLKEM768_ENCAPS_SEEDBYTES  64
int nc_hybrid_secp256r1mlkem768_keypair(uint8_t *client_share, uint8_t *sk);
int nc_hybrid_secp256r1mlkem768_keypair_derand(uint8_t *client_share, uint8_t *sk, const uint8_t *coins);
int nc_hybrid_secp256r1mlkem768_encaps(uint8_t *server_share, uint8_t *ss, const uint8_t *client_share);
int nc_hybrid_secp256r1mlkem768_encaps_derand(uint8_t *server_share, uint8_t *ss,
                                              const uint8_t *client_share, const uint8_t *coins);
int nc_hybrid_secp256r1mlkem768_decaps(uint8_t *ss, const uint8_t *server_share, const uint8_t *sk);

/* ---- SecP384r1MLKEM1024 ---- */
#define NC_HYBRID_SECP384R1MLKEM1024_GROUP             0x11ED /* TLS Supported Groups: 4589 */
#define NC_HYBRID_SECP384R1MLKEM1024_PUBLICKEYBYTES    1665
#define NC_HYBRID_SECP384R1MLKEM1024_SECRETKEYBYTES    3216
#define NC_HYBRID_SECP384R1MLKEM1024_CIPHERTEXTBYTES   1665
#define NC_HYBRID_SECP384R1MLKEM1024_BYTES             80
#define NC_HYBRID_SECP384R1MLKEM1024_CLIENTSHAREBYTES  NC_HYBRID_SECP384R1MLKEM1024_PUBLICKEYBYTES
#define NC_HYBRID_SECP384R1MLKEM1024_SERVERSHAREBYTES  NC_HYBRID_SECP384R1MLKEM1024_CIPHERTEXTBYTES
#define NC_HYBRID_SECP384R1MLKEM1024_KEYPAIR_SEEDBYTES 112
#define NC_HYBRID_SECP384R1MLKEM1024_ENCAPS_SEEDBYTES  80
int nc_hybrid_secp384r1mlkem1024_keypair(uint8_t *client_share, uint8_t *sk);
int nc_hybrid_secp384r1mlkem1024_keypair_derand(uint8_t *client_share, uint8_t *sk, const uint8_t *coins);
int nc_hybrid_secp384r1mlkem1024_encaps(uint8_t *server_share, uint8_t *ss, const uint8_t *client_share);
int nc_hybrid_secp384r1mlkem1024_encaps_derand(uint8_t *server_share, uint8_t *ss,
                                               const uint8_t *client_share, const uint8_t *coins);
int nc_hybrid_secp384r1mlkem1024_decaps(uint8_t *ss, const uint8_t *server_share, const uint8_t *sk);

#ifdef __cplusplus
}
#endif
#endif
