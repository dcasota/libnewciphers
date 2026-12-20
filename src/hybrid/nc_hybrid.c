/* libnewciphers - hybrid (post-quantum / traditional) key establishment
 *
 *   X-Wing                      draft-connolly-cfrg-xwing-kem-11 (PROVISIONAL)
 *   X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024      RFC 10024
 *
 * See include/nc_hybrid.h for the interface and src/hybrid/README.md for the details.
 *
 * Constant-time rules of this file:
 *  - Checks of the PEER's values (ML-KEM encapsulation key, P-256 / P-384 point) run first and
 *    return early: their inputs are public.
 *  - After that, both component operations always run, whatever the other one returned. Their
 *    return codes are combined arithmetically; the outputs are ANDed with a mask (0xFF keep,
 *    0x00 wipe) and the return value is computed from the same bits. No branch depends on a
 *    component result. This matters for X25519: the all-zero verdict is computed from the
 *    secret product (it is determined by the peer's public value alone - a low-order point -
 *    but the code cannot know that).
 *  - Every intermediate that holds secret data is wiped with nc_memzero before returning.
 */
#include <string.h>
#include "nc_hybrid.h"
#include "nc_mlkem.h"
#include "nc_x25519.h"
#include "nc_ecdh.h"
#include "nc_hash.h"

/* Optimization barrier: hides a mask's value from the optimizer, which could otherwise turn
 * `x &= mask` into a branch on the (secret-derived) condition; same device as in
 * src/x25519/nc_x25519.c. */
#if defined(__GNUC__) || defined(__clang__)
#define HYBRID_CT_OPAQUE(v) __asm__("" : "+r"(v))
#else
#define HYBRID_CT_OPAQUE(v) ((void)0)
#endif

/* 1 if v != 0, 0 if v == 0; no branch. */
static uint32_t nonzero_bit(int v)
{
    uint32_t u = (uint32_t)v;
    return (u | ((uint32_t)0 - u)) >> 31;
}

/* Common exit of every operation. fail and peer are bits (0 or 1): fail = an error that is
 * not the peer's doing, peer = the peer's value was rejected. If either is set, both output
 * buffers are cleared. Returns 0, NC_HYBRID_ERR_FAIL (fail set) or NC_HYBRID_ERR_PEER (only
 * peer set), without a branch on the bits. */
static int hybrid_finish(uint32_t fail, uint32_t peer, uint8_t *out1, size_t n1, uint8_t *out2, size_t n2)
{
    uint32_t bad = fail | peer;
    uint8_t keep = (uint8_t)(bad - 1); /* 0xFF if bad == 0, 0x00 if bad == 1 */
    size_t i;
    HYBRID_CT_OPAQUE(keep);
    for (i = 0; i < n1; i++) {
        out1[i] &= keep;
    }
    for (i = 0; i < n2; i++) {
        out2[i] &= keep;
    }
    /* fail -> 1 -> -1; peer alone -> 2 -> -2; neither -> 0 */
    return -(int)(fail | ((peer & (fail ^ 1U)) << 1));
}

/* ==== X-Wing ============================================================================= */

#define XW_PKM NC_MLKEM_768_PUBLICKEYBYTES  /* 1184 */
#define XW_SKM NC_MLKEM_768_SECRETKEYBYTES  /* 2400 */
#define XW_CTM NC_MLKEM_768_CIPHERTEXTBYTES /* 1088 */

/* XWingLabel (draft Sec. 5.3): the six ASCII characters \./ /^\ */
static const uint8_t XWING_LABEL[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

/* expandDecapsulationKey (draft Sec. 5.2): expanded = SHAKE256(sk, 96 bytes);
 * (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64]);
 * sk_X = expanded[64:96]; pk_X = X25519(sk_X, 9). pk receives pk_M || pk_X.
 * Returns 0 or a non-zero value; sk_m and sk_x are secret and the caller wipes them. */
static int xwing_expand(uint8_t sk_m[XW_SKM], uint8_t sk_x[32],
                        uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES], const uint8_t seed[32])
{
    uint8_t expanded[96];
    int r;
    r = nc_hash_shake256(expanded, sizeof expanded, seed, 32);
    r |= nc_mlkem_768_keypair_derand(pk, sk_m, expanded); /* coins = d || z */
    memcpy(sk_x, expanded + 64, 32);
    r |= nc_x25519_public_from_private(pk + XW_PKM, sk_x);
    nc_memzero(expanded, sizeof expanded);
    return r;
}

/* Combiner (draft Sec. 5.3): SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel).
 * 134 bytes: one SHA3-256 block. The buffer holds both component secrets and is wiped. */
static int xwing_combine(uint8_t ss[32], const uint8_t ss_m[32], const uint8_t ss_x[32],
                         const uint8_t ct_x[32], const uint8_t pk_x[32])
{
    uint8_t buf[32 * 4 + sizeof XWING_LABEL];
    int r;
    memcpy(buf, ss_m, 32);
    memcpy(buf + 32, ss_x, 32);
    memcpy(buf + 64, ct_x, 32);
    memcpy(buf + 96, pk_x, 32);
    memcpy(buf + 128, XWING_LABEL, sizeof XWING_LABEL);
    r = nc_hash_sha3_256(ss, buf, sizeof buf);
    nc_memzero(buf, sizeof buf);
    return r;
}

int nc_hybrid_xwing_keypair_derand(uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES],
                                   uint8_t sk[NC_HYBRID_XWING_SECRETKEYBYTES],
                                   const uint8_t seed[NC_HYBRID_XWING_KEYPAIR_SEEDBYTES])
{
    uint8_t sk_m[XW_SKM], sk_x[32];
    int r;
    if (pk == NULL || sk == NULL || seed == NULL) {
        return NC_HYBRID_ERR_FAIL;
    }
    r = xwing_expand(sk_m, sk_x, pk, seed);
    memmove(sk, seed, NC_HYBRID_XWING_SECRETKEYBYTES); /* sk may be seed itself */
    nc_memzero(sk_m, sizeof sk_m);
    nc_memzero(sk_x, sizeof sk_x);
    return hybrid_finish(nonzero_bit(r), 0, pk, NC_HYBRID_XWING_PUBLICKEYBYTES, sk,
                         NC_HYBRID_XWING_SECRETKEYBYTES);
}

int nc_hybrid_xwing_keypair(uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES],
                            uint8_t sk[NC_HYBRID_XWING_SECRETKEYBYTES])
{
    uint8_t seed[NC_HYBRID_XWING_KEYPAIR_SEEDBYTES];
    int r;
    if (pk == NULL || sk == NULL) {
        return NC_HYBRID_ERR_FAIL;
    }
    if (nc_randombytes(seed, sizeof seed) != NC_OK) { /* public: RNG failure */
        nc_memzero(seed, sizeof seed);
        memset(pk, 0, NC_HYBRID_XWING_PUBLICKEYBYTES);
        memset(sk, 0, NC_HYBRID_XWING_SECRETKEYBYTES);
        return NC_HYBRID_ERR_RNG;
    }
    r = nc_hybrid_xwing_keypair_derand(pk, sk, seed);
    nc_memzero(seed, sizeof seed);
    return r;
}

int nc_hybrid_xwing_derive_keypair(uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES],
                                   uint8_t sk[NC_HYBRID_XWING_SECRETKEYBYTES],
                                   const uint8_t *ikm, size_t ikmlen)
{
    uint8_t seed[NC_HYBRID_XWING_KEYPAIR_SEEDBYTES];
    int r;
    if (pk == NULL || sk == NULL || (ikm == NULL && ikmlen != 0)) {
        return NC_HYBRID_ERR_FAIL;
    }
    /* A hardening of this library: the draft states no length for ikm. Less than the 32 bytes
     * of the private key cannot carry its entropy, and an empty ikm gives a fixed key pair. */
    if (ikmlen < NC_HYBRID_XWING_SECRETKEYBYTES) {
        memset(pk, 0, NC_HYBRID_XWING_PUBLICKEYBYTES);
        memset(sk, 0, NC_HYBRID_XWING_SECRETKEYBYTES);
        return NC_HYBRID_ERR_FAIL;
    }
    if (nc_hash_shake256(seed, sizeof seed, ikm, ikmlen) != NC_OK) { /* bad argument only */
        nc_memzero(seed, sizeof seed);
        memset(pk, 0, NC_HYBRID_XWING_PUBLICKEYBYTES);
        memset(sk, 0, NC_HYBRID_XWING_SECRETKEYBYTES);
        return NC_HYBRID_ERR_FAIL;
    }
    r = nc_hybrid_xwing_keypair_derand(pk, sk, seed);
    nc_memzero(seed, sizeof seed);
    return r;
}

int nc_hybrid_xwing_encaps_derand(uint8_t ct[NC_HYBRID_XWING_CIPHERTEXTBYTES],
                                  uint8_t ss[NC_HYBRID_XWING_BYTES],
                                  const uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES],
                                  const uint8_t eseed[NC_HYBRID_XWING_ENCAPS_SEEDBYTES])
{
    uint8_t ss_m[32], ss_x[32];
    const uint8_t *ek_x, *pk_x;
    int r;
    if (ct == NULL || ss == NULL || pk == NULL || eseed == NULL) {
        return NC_HYBRID_ERR_FAIL;
    }
    memset(ct, 0, NC_HYBRID_XWING_CIPHERTEXTBYTES);
    memset(ss, 0, NC_HYBRID_XWING_BYTES);
    /* public: the FIPS 203 Sec. 7.2 check of the peer's encapsulation key */
    if (nc_mlkem_768_check_pk(pk) != 0) {
        return NC_HYBRID_ERR_PEER;
    }
    ek_x = eseed + 32;
    pk_x = pk + XW_PKM;
    memset(ss_m, 0, sizeof ss_m);
    r = nc_x25519_public_from_private(ct + XW_CTM, ek_x);  /* ct_X = X25519(ek_X, 9) */
    r |= nc_x25519_shared_secret_raw(ss_x, ek_x, pk_x);    /* draft: no all-zero check */
    r |= nc_mlkem_768_encaps_derand(ct, ss_m, pk, eseed);  /* m = eseed[0:32] */
    r |= xwing_combine(ss, ss_m, ss_x, ct + XW_CTM, pk_x);
    nc_memzero(ss_m, sizeof ss_m);
    nc_memzero(ss_x, sizeof ss_x);
    return hybrid_finish(nonzero_bit(r), 0, ct, NC_HYBRID_XWING_CIPHERTEXTBYTES, ss, NC_HYBRID_XWING_BYTES);
}

int nc_hybrid_xwing_encaps(uint8_t ct[NC_HYBRID_XWING_CIPHERTEXTBYTES],
                           uint8_t ss[NC_HYBRID_XWING_BYTES],
                           const uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES])
{
    uint8_t eseed[NC_HYBRID_XWING_ENCAPS_SEEDBYTES];
    int r;
    if (ct == NULL || ss == NULL || pk == NULL) {
        return NC_HYBRID_ERR_FAIL;
    }
    memset(ct, 0, NC_HYBRID_XWING_CIPHERTEXTBYTES);
    memset(ss, 0, NC_HYBRID_XWING_BYTES);
    if (nc_mlkem_768_check_pk(pk) != 0) { /* public; before any randomness is drawn */
        return NC_HYBRID_ERR_PEER;
    }
    if (nc_randombytes(eseed, sizeof eseed) != NC_OK) { /* public: RNG failure */
        nc_memzero(eseed, sizeof eseed);
        return NC_HYBRID_ERR_RNG;
    }
    r = nc_hybrid_xwing_encaps_derand(ct, ss, pk, eseed);
    nc_memzero(eseed, sizeof eseed);
    return r;
}

int nc_hybrid_xwing_decaps(uint8_t ss[NC_HYBRID_XWING_BYTES],
                           const uint8_t ct[NC_HYBRID_XWING_CIPHERTEXTBYTES],
                           const uint8_t sk[NC_HYBRID_XWING_SECRETKEYBYTES])
{
    uint8_t sk_m[XW_SKM], pk[NC_HYBRID_XWING_PUBLICKEYBYTES], sk_x[32], ss_m[32], ss_x[32];
    int r;
    if (ss == NULL || ct == NULL || sk == NULL) {
        return NC_HYBRID_ERR_FAIL;
    }
    memset(ss, 0, NC_HYBRID_XWING_BYTES);
    memset(ss_m, 0, sizeof ss_m);
    r = xwing_expand(sk_m, sk_x, pk, sk);
    r |= nc_mlkem_768_decaps(ss_m, ct, sk_m);                    /* implicit rejection */
    r |= nc_x25519_shared_secret_raw(ss_x, sk_x, ct + XW_CTM);   /* draft: no all-zero check */
    r |= xwing_combine(ss, ss_m, ss_x, ct + XW_CTM, pk + XW_PKM);
    nc_memzero(sk_m, sizeof sk_m);
    nc_memzero(sk_x, sizeof sk_x);
    nc_memzero(ss_m, sizeof ss_m);
    nc_memzero(ss_x, sizeof ss_x);
    nc_memzero(pk, sizeof pk); /* public, wiped for tidiness */
    return hybrid_finish(nonzero_bit(r), 0, ss, NC_HYBRID_XWING_BYTES, NULL, 0);
}

/* ==== TLS 1.3 hybrid groups (RFC 10024) ================================================== */

#define EC_MAX_SK NC_ECDH_P384_SECRETKEYBYTES

typedef struct {
    size_t ec_pk, ec_sk, ec_ss;         /* ECDH: public key, private key, shared secret */
    size_t kem_pk, kem_sk, kem_ct;      /* ML-KEM: ek, dk, ciphertext (shared secret: 32) */
    int ec_first;                       /* ECDH part first in shares, state and secret */
    int (*ec_keypair)(uint8_t *pk, uint8_t *sk);
    int (*ec_public)(uint8_t *pk, const uint8_t *sk);
    int (*ec_shared)(uint8_t *ss, const uint8_t *sk, const uint8_t *peer_pk);
    int (*ec_validate)(const uint8_t *pk); /* NULL: no public validation exists (X25519) */
    int (*kem_keypair_derand)(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
    int (*kem_encaps_derand)(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m);
    int (*kem_decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    int (*kem_check_pk)(const uint8_t *pk);
} tls_group;

/* RFC 10024 Sec. 4.3 / RFC 8446 Sec. 7.4.2: X25519 WITH the all-zero check. */
static const tls_group G_X25519MLKEM768 = {
    NC_X25519_PUBLICKEYBYTES, NC_X25519_SECRETKEYBYTES, NC_X25519_BYTES,
    NC_MLKEM_768_PUBLICKEYBYTES, NC_MLKEM_768_SECRETKEYBYTES, NC_MLKEM_768_CIPHERTEXTBYTES,
    0,
    nc_x25519_keypair, nc_x25519_public_from_private, nc_x25519_shared_secret, NULL,
    nc_mlkem_768_keypair_derand, nc_mlkem_768_encaps_derand, nc_mlkem_768_decaps, nc_mlkem_768_check_pk
};
static const tls_group G_SECP256R1MLKEM768 = {
    NC_ECDH_P256_PUBLICKEYBYTES, NC_ECDH_P256_SECRETKEYBYTES, NC_ECDH_P256_BYTES,
    NC_MLKEM_768_PUBLICKEYBYTES, NC_MLKEM_768_SECRETKEYBYTES, NC_MLKEM_768_CIPHERTEXTBYTES,
    1,
    nc_ecdh_p256_keypair, nc_ecdh_p256_public_from_private, nc_ecdh_p256_shared_secret,
    nc_ecdh_p256_validate_public,
    nc_mlkem_768_keypair_derand, nc_mlkem_768_encaps_derand, nc_mlkem_768_decaps, nc_mlkem_768_check_pk
};
static const tls_group G_SECP384R1MLKEM1024 = {
    NC_ECDH_P384_PUBLICKEYBYTES, NC_ECDH_P384_SECRETKEYBYTES, NC_ECDH_P384_BYTES,
    NC_MLKEM_1024_PUBLICKEYBYTES, NC_MLKEM_1024_SECRETKEYBYTES, NC_MLKEM_1024_CIPHERTEXTBYTES,
    1,
    nc_ecdh_p384_keypair, nc_ecdh_p384_public_from_private, nc_ecdh_p384_shared_secret,
    nc_ecdh_p384_validate_public,
    nc_mlkem_1024_keypair_derand, nc_mlkem_1024_encaps_derand, nc_mlkem_1024_decaps, nc_mlkem_1024_check_pk
};

/* Offsets of the two parts inside a concatenation whose parts are ec_len and kem_len long. */
static size_t ec_off(const tls_group *g, size_t kem_len) { return g->ec_first ? 0 : kem_len; }
static size_t kem_off(const tls_group *g, size_t ec_len) { return g->ec_first ? ec_len : 0; }

/* Client key generation. coins == NULL: draw the randomness. */
static int tls_keypair(const tls_group *g, uint8_t *share, uint8_t *sk, const uint8_t *coins)
{
    uint8_t kem_coins[NC_MLKEM_KEYPAIR_SEEDBYTES];
    uint8_t *ec_pk, *ec_sk;
    const size_t share_len = g->ec_pk + g->kem_pk, sk_len = g->ec_sk + g->kem_sk;
    int r_ec, r_kem;
    if (share == NULL || sk == NULL) {
        return NC_HYBRID_ERR_FAIL;
    }
    memset(share, 0, share_len);
    memset(sk, 0, sk_len);
    ec_pk = share + ec_off(g, g->kem_pk);
    ec_sk = sk + ec_off(g, g->kem_sk);
    if (coins == NULL) {
        /* public: RNG failure (the only way these two calls fail) */
        if (nc_randombytes(kem_coins, sizeof kem_coins) != NC_OK || g->ec_keypair(ec_pk, ec_sk) != NC_OK) {
            nc_memzero(kem_coins, sizeof kem_coins);
            nc_memzero(share, share_len);
            nc_memzero(sk, sk_len);
            return NC_HYBRID_ERR_RNG;
        }
        r_ec = 0;
    } else {
        memcpy(kem_coins, coins, sizeof kem_coins);
        memcpy(ec_sk, coins + sizeof kem_coins, g->ec_sk);
        r_ec = g->ec_public(ec_pk, ec_sk); /* fails for a P-curve scalar outside [1, n-1] */
    }
    r_kem = g->kem_keypair_derand(share + kem_off(g, g->ec_pk), sk + kem_off(g, g->ec_sk), kem_coins);
    nc_memzero(kem_coins, sizeof kem_coins);
    return hybrid_finish(nonzero_bit(r_ec) | nonzero_bit(r_kem), 0, share, share_len, sk, sk_len);
}

/* Server side. coins == NULL: draw the randomness. */
static int tls_encaps(const tls_group *g, uint8_t *server_share, uint8_t *ss,
                      const uint8_t *client_share, const uint8_t *coins)
{
    uint8_t m[NC_MLKEM_ENCAPS_SEEDBYTES], ec_sk[EC_MAX_SK];
    const uint8_t *peer_ec, *peer_ek;
    uint8_t *ec_pk;
    const size_t share_len = g->ec_pk + g->kem_ct, ss_len = g->ec_ss + NC_MLKEM_768_BYTES;
    uint32_t fail, peer;
    int r_pub, r_kem, r_ec;
    if (server_share == NULL || ss == NULL || client_share == NULL) {
        return NC_HYBRID_ERR_FAIL;
    }
    memset(server_share, 0, share_len);
    memset(ss, 0, ss_len);
    peer_ec = client_share + ec_off(g, g->kem_pk);
    peer_ek = client_share + kem_off(g, g->ec_pk);
    /* public: checks of the client's share (RFC 10024 Sec. 4.2; FIPS 203 Sec. 7.2;
     * RFC 8446 Sec. 4.2.8.2), before any secret exists */
    if (g->kem_check_pk(peer_ek) != 0) {
        return NC_HYBRID_ERR_PEER;
    }
    if (g->ec_validate != NULL && g->ec_validate(peer_ec) != NC_OK) {
        return NC_HYBRID_ERR_PEER;
    }
    ec_pk = server_share + ec_off(g, g->kem_ct);
    if (coins == NULL) {
        /* public: RNG failure */
        if (nc_randombytes(m, sizeof m) != NC_OK || g->ec_keypair(ec_pk, ec_sk) != NC_OK) {
            nc_memzero(m, sizeof m);
            nc_memzero(ec_sk, sizeof ec_sk);
            nc_memzero(server_share, share_len);
            return NC_HYBRID_ERR_RNG;
        }
        r_pub = 0;
    } else {
        memcpy(m, coins, sizeof m);
        memcpy(ec_sk, coins + sizeof m, g->ec_sk);
        r_pub = g->ec_public(ec_pk, ec_sk); /* fails for a P-curve scalar outside [1, n-1] */
    }
    r_kem = g->kem_encaps_derand(server_share + kem_off(g, g->ec_pk), ss + kem_off(g, g->ec_ss), peer_ek, m);
    r_ec = g->ec_shared(ss + ec_off(g, NC_MLKEM_768_BYTES), ec_sk, peer_ec);
    nc_memzero(m, sizeof m);
    nc_memzero(ec_sk, sizeof ec_sk);
    /* The peer's values passed the public checks above. What can still fail:
     *  X25519: the all-zero result, caused by the peer's low-order point -> peer.
     *  P-256 / P-384: only our own scalar (already reported by ec_public) -> fail. */
    fail = nonzero_bit(r_pub) | nonzero_bit(r_kem);
    peer = 0;
    if (g->ec_validate == NULL) { /* public: which group */
        peer = nonzero_bit(r_ec);
    } else {
        fail |= nonzero_bit(r_ec);
    }
    return hybrid_finish(fail, peer, server_share, share_len, ss, ss_len);
}

/* Client side. */
static int tls_decaps(const tls_group *g, uint8_t *ss, const uint8_t *server_share, const uint8_t *sk)
{
    const uint8_t *peer_ec;
    const size_t ss_len = g->ec_ss + NC_MLKEM_768_BYTES;
    uint32_t fail, peer;
    int r_kem, r_ec;
    if (ss == NULL || server_share == NULL || sk == NULL) {
        return NC_HYBRID_ERR_FAIL;
    }
    memset(ss, 0, ss_len);
    peer_ec = server_share + ec_off(g, g->kem_ct);
    /* public: validation of the server's point (RFC 8446 Sec. 4.2.8.2) */
    if (g->ec_validate != NULL && g->ec_validate(peer_ec) != NC_OK) {
        return NC_HYBRID_ERR_PEER;
    }
    /* ML-KEM: implicit rejection, so a modified ciphertext is not an error; the only failure
     * is a damaged private state (FIPS 203 Sec. 7.3 hash check). */
    r_kem = g->kem_decaps(ss + kem_off(g, g->ec_ss), server_share + kem_off(g, g->ec_pk),
                          sk + kem_off(g, g->ec_sk));
    r_ec = g->ec_shared(ss + ec_off(g, NC_MLKEM_768_BYTES), sk + ec_off(g, g->kem_sk), peer_ec);
    fail = nonzero_bit(r_kem);
    peer = 0;
    if (g->ec_validate == NULL) { /* public: which group */
        peer = nonzero_bit(r_ec);     /* X25519: all-zero result */
    } else {
        fail |= nonzero_bit(r_ec);    /* P curves: the point was valid, so it is our scalar */
    }
    return hybrid_finish(fail, peer, ss, ss_len, NULL, 0);
}

#define TLS_GROUP_API(name, G)                                                                    \
    int nc_hybrid_##name##_keypair(uint8_t *client_share, uint8_t *sk)                            \
    {                                                                                             \
        return tls_keypair(&G, client_share, sk, NULL);                                           \
    }                                                                                             \
    int nc_hybrid_##name##_keypair_derand(uint8_t *client_share, uint8_t *sk, const uint8_t *coins) \
    {                                                                                             \
        if (coins == NULL) {                                                                      \
            return NC_HYBRID_ERR_FAIL;                                                            \
        }                                                                                         \
        return tls_keypair(&G, client_share, sk, coins);                                          \
    }                                                                                             \
    int nc_hybrid_##name##_encaps(uint8_t *server_share, uint8_t *ss, const uint8_t *client_share) \
    {                                                                                             \
        return tls_encaps(&G, server_share, ss, client_share, NULL);                              \
    }                                                                                             \
    int nc_hybrid_##name##_encaps_derand(uint8_t *server_share, uint8_t *ss,                      \
                                         const uint8_t *client_share, const uint8_t *coins)       \
    {                                                                                             \
        if (coins == NULL) {                                                                      \
            return NC_HYBRID_ERR_FAIL;                                                            \
        }                                                                                         \
        return tls_encaps(&G, server_share, ss, client_share, coins);                             \
    }                                                                                             \
    int nc_hybrid_##name##_decaps(uint8_t *ss, const uint8_t *server_share, const uint8_t *sk)    \
    {                                                                                             \
        return tls_decaps(&G, ss, server_share, sk);                                              \
    }

TLS_GROUP_API(x25519mlkem768, G_X25519MLKEM768)
TLS_GROUP_API(secp256r1mlkem768, G_SECP256R1MLKEM768)
TLS_GROUP_API(secp384r1mlkem1024, G_SECP384R1MLKEM1024)
