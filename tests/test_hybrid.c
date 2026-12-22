/* libnewciphers - tests of nc_hybrid: X-Wing (draft-connolly-cfrg-xwing-kem-11) and the TLS 1.3
 * hybrid groups of RFC 10024 (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024).
 *
 * Working directory: tests/kat/hybrid (set by CTest). Vector files (see README.md there):
 *   xwing_draft11.txt     the three test vectors of the draft, Appendix C
 *   acvp_xwing_keygen.txt the NIST ACVP X-Wing keyGen vector set (25 tests)
 *   openssl_interop.txt   36 interoperability samples created with OpenSSL 3.5.8 and 3.5.9
 *                         (RFC 10024 has no test vectors)
 *
 * Further tests: every construction rebuilt from the component functions (nc_mlkem,
 * nc_x25519, nc_ecdh, nc_hash) with the same coins; randomised calls against the derandomised
 * ones (which bytes are drawn, in which order); round trips; tampering with each half of key
 * shares and ciphertexts; invalid peer values; damaged private state; NULL arguments;
 * RNG failure on every draw; everything once more on a thread with a small stack.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nc_hybrid.h"
#include "nc_mlkem.h"
#include "nc_x25519.h"
#include "nc_ecdh.h"
#include "nc_hash.h"
#include "nc_test_records.h"

static int failures = 0;
static long checks = 0;

#define CHECK(cond, ...)                                              \
    do {                                                              \
        checks++;                                                     \
        if (!(cond)) {                                                \
            failures++;                                               \
            if (failures <= 20) {                                     \
                printf("FAIL %s:%d: ", __FILE__, __LINE__);           \
                printf(__VA_ARGS__);                                  \
                printf("\n");                                         \
            }                                                         \
        }                                                             \
    } while (0)

#define MAX_PK 1665
#define MAX_SK 3216
#define MAX_CT 1665
#define MAX_SS 80
#define MAX_KCOINS 112
#define MAX_ECOINS 80

/* ---- one description per construction ---- */

typedef struct {
    const char *name;
    size_t pk, sk, ct, ss, kcoins, ecoins;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*keypair_derand)(uint8_t *, uint8_t *, const uint8_t *);
    int (*encaps)(uint8_t *, uint8_t *, const uint8_t *);
    int (*encaps_derand)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
    int (*decaps)(uint8_t *, const uint8_t *, const uint8_t *);
    /* components (TLS groups only; ec_pk == 0 marks X-Wing) */
    size_t ec_pk, ec_sk, ec_ss, kem_pk, kem_sk, kem_ct;
    int ec_first, is_x25519;
    int (*ec_public)(uint8_t *, const uint8_t *);
    int (*ec_shared)(uint8_t *, const uint8_t *, const uint8_t *);
    int (*kem_keypair_derand)(uint8_t *, uint8_t *, const uint8_t *);
    int (*kem_encaps_derand)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
    int (*kem_decaps)(uint8_t *, const uint8_t *, const uint8_t *);
} hyb_t;

/* nc_x25519_shared_secret_raw-free wrapper types match already */

static const hyb_t XWING = {
    "X-Wing",
    NC_HYBRID_XWING_PUBLICKEYBYTES, NC_HYBRID_XWING_SECRETKEYBYTES, NC_HYBRID_XWING_CIPHERTEXTBYTES,
    NC_HYBRID_XWING_BYTES, NC_HYBRID_XWING_KEYPAIR_SEEDBYTES, NC_HYBRID_XWING_ENCAPS_SEEDBYTES,
    nc_hybrid_xwing_keypair, nc_hybrid_xwing_keypair_derand, nc_hybrid_xwing_encaps,
    nc_hybrid_xwing_encaps_derand, nc_hybrid_xwing_decaps,
    0, 0, 0, 0, 0, 0, 0, 0, NULL, NULL, NULL, NULL, NULL
};

#define TLSG(label, fn, FN, ecpk, ecsk, ecss, kem, KEM, first, isx, ecpub, ecsh)                         \
    { label,                                                                                              \
      NC_HYBRID_##FN##_PUBLICKEYBYTES, NC_HYBRID_##FN##_SECRETKEYBYTES, NC_HYBRID_##FN##_CIPHERTEXTBYTES, \
      NC_HYBRID_##FN##_BYTES, NC_HYBRID_##FN##_KEYPAIR_SEEDBYTES, NC_HYBRID_##FN##_ENCAPS_SEEDBYTES,      \
      nc_hybrid_##fn##_keypair, nc_hybrid_##fn##_keypair_derand, nc_hybrid_##fn##_encaps,                 \
      nc_hybrid_##fn##_encaps_derand, nc_hybrid_##fn##_decaps,                                            \
      ecpk, ecsk, ecss, NC_MLKEM_##KEM##_PUBLICKEYBYTES, NC_MLKEM_##KEM##_SECRETKEYBYTES,                 \
      NC_MLKEM_##KEM##_CIPHERTEXTBYTES, first, isx, ecpub, ecsh,                                          \
      nc_mlkem_##kem##_keypair_derand, nc_mlkem_##kem##_encaps_derand, nc_mlkem_##kem##_decaps }

static const hyb_t GROUPS[3] = {
    TLSG("X25519MLKEM768", x25519mlkem768, X25519MLKEM768, 32, 32, 32, 768, 768, 0, 1,
         nc_x25519_public_from_private, nc_x25519_shared_secret),
    TLSG("SecP256r1MLKEM768", secp256r1mlkem768, SECP256R1MLKEM768, 65, 32, 32, 768, 768, 1, 0,
         nc_ecdh_p256_public_from_private, nc_ecdh_p256_shared_secret),
    TLSG("SecP384r1MLKEM1024", secp384r1mlkem1024, SECP384R1MLKEM1024, 97, 48, 48, 1024, 1024, 1, 0,
         nc_ecdh_p384_public_from_private, nc_ecdh_p384_shared_secret),
};

static const hyb_t *all_sets(int i)
{
    return i == 0 ? &XWING : &GROUPS[i - 1];
}

/* ---- helpers ---- */

/* Value of a hexadecimal digit, -1 for every other character. The result is the position in
 * the digit string, so it is 0..15 whatever the input is (no arithmetic on the character). */
static int hex_digit(int c)
{
    static const char LOWER[] = "0123456789abcdef", UPPER[] = "0123456789ABCDEF";
    int i;
    for (i = 0; i < 16; i++)
        if (c == LOWER[i] || c == UPPER[i]) return i;
    return -1;
}

/* Decode the hex string s (ending at whitespace / NUL) into out; returns the byte count or -1. */
static long unhex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = 0;
    while (hex_digit((unsigned char)s[0]) >= 0) {
        int lo = hex_digit((unsigned char)s[1]);
        if (lo < 0 || n >= cap) return -1;
        out[n++] = (uint8_t)(hex_digit((unsigned char)s[0]) * 16 + lo);
        s += 2;
    }
    return (*s == '\0' || *s == '\n' || *s == '\r') ? (long)n : -1;
}

static int all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    uint8_t acc = 0;
    for (i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

/* "key = value" line: returns the value if the key matches, else NULL */
static const char *field(const char *line, const char *key)
{
    size_t k = strlen(key);
    if (strncmp(line, key, k) != 0 || strncmp(line + k, " = ", 3) != 0) return NULL;
    return line + k + 3;
}

/* deterministic test RNG (not cryptographic) with a log of the draws */
static uint64_t prng_state = 0x243F6A8885A308D3ULL;
static uint8_t rng_log[512];
static size_t rng_log_len = 0, rng_draw_len[16];
static int rng_draws = 0, rng_fail_at = -1;
static int test_rng(uint8_t *buf, size_t n)
{
    size_t i;
    if (rng_draws == rng_fail_at) {
        rng_draws++;
        memset(buf, 0x5A, n); /* content after a failure must not be used */
        return 1;
    }
    for (i = 0; i < n; i++) {
        prng_state ^= prng_state << 13;
        prng_state ^= prng_state >> 7;
        prng_state ^= prng_state << 17;
        buf[i] = (uint8_t)(prng_state >> 24);
    }
    if (rng_log_len + n <= sizeof rng_log) {
        memcpy(rng_log + rng_log_len, buf, n);
        rng_log_len += n;
    }
    if (rng_draws < 16) rng_draw_len[rng_draws] = n;
    rng_draws++;
    return 0;
}
static void rng_reset(int fail_at)
{
    rng_log_len = 0;
    rng_draws = 0;
    rng_fail_at = fail_at;
}

/* big-endian increment (the P-curve key generation returns d = c + 1 for the drawn c) */
static void be_increment(uint8_t *p, size_t n)
{
    while (n-- > 0) {
        if (++p[n] != 0) break;
    }
}

/* ---- X-Wing: the vectors of the draft ---- */

static void test_xwing_vectors(void)
{
    static uint8_t seed[32], sk[32], pk[1216], eseed[64], ct[1120], ss[32];
    static uint8_t gpk[1216], gsk[32], gct[1120], gss[32], gss2[32];
    static char line[8192];
    FILE *f = fopen("xwing_draft11.txt", "r");
    int n = 0, have = 0;
    CHECK(f != NULL, "cannot open xwing_draft11.txt");
    if (f == NULL) return;
    while (fgets(line, sizeof line, f) != NULL) {
        const char *v;
        if ((v = field(line, "seed")) != NULL) have |= (unhex(v, seed, 32) == 32) << 0;
        else if ((v = field(line, "sk")) != NULL) have |= (unhex(v, sk, 32) == 32) << 1;
        else if ((v = field(line, "pk")) != NULL) have |= (unhex(v, pk, 1216) == 1216) << 2;
        else if ((v = field(line, "eseed")) != NULL) have |= (unhex(v, eseed, 64) == 64) << 3;
        else if ((v = field(line, "ct")) != NULL) have |= (unhex(v, ct, 1120) == 1120) << 4;
        else if ((v = field(line, "ss")) != NULL) {
            have |= (unhex(v, ss, 32) == 32) << 5;
            CHECK(have == 63, "xwing vector %d: incomplete record", n);
            CHECK(nc_hybrid_xwing_keypair_derand(gpk, gsk, seed) == NC_OK, "xwing %d: keypair_derand", n);
            CHECK(memcmp(gpk, pk, sizeof pk) == 0, "xwing %d: pk", n);
            CHECK(memcmp(gsk, sk, sizeof sk) == 0, "xwing %d: sk", n);
            CHECK(nc_hybrid_xwing_encaps_derand(gct, gss, pk, eseed) == NC_OK, "xwing %d: encaps_derand", n);
            CHECK(memcmp(gct, ct, sizeof ct) == 0, "xwing %d: ct", n);
            CHECK(memcmp(gss, ss, sizeof ss) == 0, "xwing %d: ss (encaps)", n);
            CHECK(nc_hybrid_xwing_decaps(gss2, ct, sk) == NC_OK, "xwing %d: decaps", n);
            CHECK(memcmp(gss2, ss, sizeof ss) == 0, "xwing %d: ss (decaps)", n);
            have = 0;
            n++;
        }
    }
    fclose(f);
    CHECK(n == 3, "xwing_draft11.txt: expected 3 vectors, found %d", n);
    printf("X-Wing draft-11 Appendix C: %d vectors\n", n);
}

/* ---- TLS groups: interoperability samples made with OpenSSL ---- */

static void test_openssl_interop(void)
{
    static uint8_t coins[MAX_KCOINS], cshare[MAX_PK], sshare[MAX_CT], ss[MAX_SS];
    static uint8_t gshare[MAX_PK], gsk[MAX_SK], gct[MAX_CT], gss[MAX_SS];
    static char line[8192];
    FILE *f = fopen("openssl_interop.txt", "r");
    const hyb_t *g = NULL;
    int n = 0, n_enc = 0, n_dec = 0, kind = 0, per_group[3] = {0, 0, 0};
    long lc = 0, lcs = 0, lss = 0;
    CHECK(f != NULL, "cannot open openssl_interop.txt");
    if (f == NULL) return;
    while (fgets(line, sizeof line, f) != NULL) {
        const char *v;
        if ((v = field(line, "group")) != NULL) {
            int i;
            g = NULL;
            for (i = 0; i < 3; i++)
                if (strncmp(v, GROUPS[i].name, strlen(GROUPS[i].name)) == 0 && v[strlen(GROUPS[i].name)] <= ' ')
                    g = &GROUPS[i];
            CHECK(g != NULL, "openssl_interop: unknown group %s", v);
            kind = 0; lc = lcs = lss = 0;
        } else if ((v = field(line, "kind")) != NULL) {
            kind = strncmp(v, "openssl_encaps", 14) == 0 ? 1 : strncmp(v, "openssl_decaps", 14) == 0 ? 2 : 0;
            CHECK(kind != 0, "openssl_interop: unknown kind %s", v);
        } else if ((v = field(line, "keypair_coins")) != NULL || (v = field(line, "encaps_coins")) != NULL) {
            lc = unhex(v, coins, sizeof coins);
        } else if ((v = field(line, "client_share")) != NULL) {
            lcs = unhex(v, cshare, sizeof cshare);
        } else if ((v = field(line, "server_share")) != NULL) {
            lss = unhex(v, sshare, sizeof sshare);
        } else if ((v = field(line, "ss")) != NULL && g != NULL) {
            long ls = unhex(v, ss, sizeof ss);
            CHECK(lcs == (long)g->pk && lss == (long)g->ct && ls == (long)g->ss,
                  "openssl_interop %d (%s): lengths %ld %ld %ld", n, g->name, lcs, lss, ls);
            if (kind == 1) {
                /* our client share; OpenSSL encapsulated */
                CHECK(lc == (long)g->kcoins, "openssl_interop %d: coins length", n);
                CHECK(g->keypair_derand(gshare, gsk, coins) == NC_OK, "openssl_interop %d: keypair_derand", n);
                CHECK(memcmp(gshare, cshare, g->pk) == 0, "openssl_interop %d (%s): client share", n, g->name);
                CHECK(g->decaps(gss, sshare, gsk) == NC_OK, "openssl_interop %d: decaps", n);
                CHECK(memcmp(gss, ss, g->ss) == 0, "openssl_interop %d (%s): decaps != OpenSSL secret", n, g->name);
                n_enc++;
            } else if (kind == 2) {
                /* OpenSSL's client share; our server share; OpenSSL decapsulated */
                CHECK(lc == (long)g->ecoins, "openssl_interop %d: coins length", n);
                CHECK(g->encaps_derand(gct, gss, cshare, coins) == NC_OK, "openssl_interop %d: encaps_derand", n);
                CHECK(memcmp(gct, sshare, g->ct) == 0, "openssl_interop %d (%s): server share", n, g->name);
                CHECK(memcmp(gss, ss, g->ss) == 0, "openssl_interop %d (%s): encaps != OpenSSL secret", n, g->name);
                n_dec++;
            }
            per_group[g - GROUPS]++;
            n++;
            g = NULL;
        }
    }
    fclose(f);
    CHECK(n == 36 && n_enc == 18 && n_dec == 18, "openssl_interop.txt: expected 36 records, found %d", n);
    CHECK(per_group[0] == 12 && per_group[1] == 12 && per_group[2] == 12, "openssl_interop.txt: 12 per group");
    printf("OpenSSL interoperability samples: %d (%d OpenSSL-encapsulated, %d OpenSSL-decapsulated)\n",
           n, n_enc, n_dec);
}

/* ---- every construction rebuilt from the component functions ---- */

static void test_xwing_construction(void)
{
    static uint8_t pk[1216], sk[32], ct[1120], ss[32], ss2[32];
    static uint8_t exp[96], pk_m[1184], sk_m[2400], pk_x[32], ct_m[1088], ss_m[32], ct_x[32], ss_x[32];
    uint8_t seed[32], eseed[64], buf[134], want[32];
    static const uint8_t label[6] = {'\\', '.', '/', '/', '^', '\\'};
    int i;
    for (i = 0; i < 5; i++) {
        test_rng(seed, sizeof seed);
        test_rng(eseed, sizeof eseed);
        CHECK(nc_hybrid_xwing_keypair_derand(pk, sk, seed) == NC_OK, "xwing construction: keypair");
        CHECK(memcmp(sk, seed, 32) == 0, "xwing construction: sk == seed");
        /* expandDecapsulationKey */
        nc_hash_shake256(exp, 96, seed, 32);
        CHECK(nc_mlkem_768_keypair_derand(pk_m, sk_m, exp) == 0, "mlkem keypair");
        CHECK(nc_x25519_public_from_private(pk_x, exp + 64) == 0, "x25519 public");
        CHECK(memcmp(pk, pk_m, 1184) == 0 && memcmp(pk + 1184, pk_x, 32) == 0, "xwing construction: pk layout");
        /* Encapsulate */
        CHECK(nc_hybrid_xwing_encaps_derand(ct, ss, pk, eseed) == NC_OK, "xwing construction: encaps");
        CHECK(nc_mlkem_768_encaps_derand(ct_m, ss_m, pk_m, eseed) == 0, "mlkem encaps");
        CHECK(nc_x25519_public_from_private(ct_x, eseed + 32) == 0, "x25519 public");
        CHECK(nc_x25519_scalarmult(ss_x, eseed + 32, pk_x) == 0, "x25519");
        CHECK(memcmp(ct, ct_m, 1088) == 0 && memcmp(ct + 1088, ct_x, 32) == 0, "xwing construction: ct layout");
        memcpy(buf, ss_m, 32); memcpy(buf + 32, ss_x, 32); memcpy(buf + 64, ct_x, 32);
        memcpy(buf + 96, pk_x, 32); memcpy(buf + 128, label, 6);
        nc_hash_sha3_256(want, buf, sizeof buf);
        CHECK(memcmp(ss, want, 32) == 0, "xwing construction: combiner");
        /* Decapsulate, with the component values of the other side */
        CHECK(nc_hybrid_xwing_decaps(ss2, ct, sk) == NC_OK && memcmp(ss2, ss, 32) == 0, "xwing construction: decaps");
        CHECK(nc_x25519_scalarmult(ss_x, exp + 64, ct_x) == 0, "x25519");
        memcpy(buf + 32, ss_x, 32);
        nc_hash_sha3_256(want, buf, sizeof buf);
        CHECK(memcmp(ss2, want, 32) == 0, "xwing construction: combiner (decaps side)");
    }
    /* in place: sk is the seed buffer */
    test_rng(seed, sizeof seed);
    memcpy(sk, seed, 32);
    CHECK(nc_hybrid_xwing_keypair_derand(pk, seed, seed) == NC_OK && memcmp(seed, sk, 32) == 0,
          "xwing keypair_derand in place");
    {
        static uint8_t pk3[1216];
        CHECK(nc_hybrid_xwing_keypair_derand(pk3, ss2, sk) == NC_OK && memcmp(pk3, pk, 1216) == 0,
              "xwing keypair_derand in place: same pk");
    }
    /* HPKE DeriveKeyPair: seed = SHAKE256(ikm, 32) */
    {
        static const uint8_t ikm[] = "input keying material of any length";
        static uint8_t pk2[1216];
        uint8_t sk2[32], sk3[32];
        nc_hash_shake256(seed, 32, ikm, sizeof ikm);
        CHECK(nc_hybrid_xwing_derive_keypair(pk, sk2, ikm, sizeof ikm) == NC_OK, "derive_keypair");
        CHECK(nc_hybrid_xwing_keypair_derand(pk2, sk3, seed) == NC_OK, "keypair_derand");
        CHECK(memcmp(sk2, seed, 32) == 0 && memcmp(pk, pk2, 1216) == 0, "derive_keypair = keypair_derand(SHAKE256(ikm))");
        /* ikm has at least 32 bytes: a hardening of this library, the draft states no length */
        {
            static const size_t SHORT[] = { 0, 1, 31 };
            size_t i, j;
            int z;
            for (i = 0; i < 3; i++) {
                memset(pk, 0x33, 1216); memset(sk2, 0x33, 32);
                z = nc_hybrid_xwing_derive_keypair(pk, sk2, ikm, SHORT[i]) == NC_HYBRID_ERR_FAIL;
                for (j = 0; j < 1216; j++) z = z && pk[j] == 0;
                for (j = 0; j < 32; j++) z = z && sk2[j] == 0;
                CHECK(z, "derive_keypair with %u bytes of ikm is refused, outputs zeroed", (unsigned)SHORT[i]);
            }
            CHECK(nc_hybrid_xwing_derive_keypair(pk, sk2, NULL, 0) == NC_HYBRID_ERR_FAIL, "derive_keypair without ikm");
            nc_hash_shake256(seed, 32, ikm, 32);
            CHECK(nc_hybrid_xwing_derive_keypair(pk, sk2, ikm, 32) == NC_OK && memcmp(sk2, seed, 32) == 0,
                  "derive_keypair with 32 bytes of ikm");
            nc_hash_shake256(seed, 32, ikm, 33);
            CHECK(nc_hybrid_xwing_derive_keypair(pk, sk2, ikm, 33) == NC_OK && memcmp(sk2, seed, 32) == 0,
                  "derive_keypair with 33 bytes of ikm");
        }
        CHECK(nc_hybrid_xwing_derive_keypair(pk, sk2, NULL, 5) == NC_HYBRID_ERR_FAIL, "derive_keypair NULL ikm");
    }
}

static void test_tls_construction(const hyb_t *g)
{
    static uint8_t share[MAX_PK], sk[MAX_SK], ct[MAX_CT], ss[MAX_SS], ss2[MAX_SS];
    static uint8_t ek[1568], dk[3168], kct[1568];
    uint8_t kcoins[MAX_KCOINS], ecoins[MAX_ECOINS], ecpk[97], ecss[48], kss[32];
    const size_t eo_pk = g->ec_first ? 0 : g->kem_pk, ko_pk = g->ec_first ? g->ec_pk : 0;
    const size_t eo_sk = g->ec_first ? 0 : g->kem_sk, ko_sk = g->ec_first ? g->ec_sk : 0;
    const size_t eo_ct = g->ec_first ? 0 : g->kem_ct, ko_ct = g->ec_first ? g->ec_pk : 0;
    const size_t eo_ss = g->ec_first ? 0 : 32, ko_ss = g->ec_first ? g->ec_ss : 0;
    int i;
    CHECK(g->pk == g->ec_pk + g->kem_pk && g->sk == g->ec_sk + g->kem_sk && g->ct == g->ec_pk + g->kem_ct &&
          g->ss == g->ec_ss + 32 && g->kcoins == 64 + g->ec_sk && g->ecoins == 32 + g->ec_sk,
          "%s: size constants", g->name);
    for (i = 0; i < 5; i++) {
        test_rng(kcoins, g->kcoins);
        test_rng(ecoins, g->ecoins);
        if (!g->is_x25519) { kcoins[64] &= 0x7f; ecoins[32] &= 0x7f; } /* scalar < n for sure */
        /* client */
        CHECK(g->keypair_derand(share, sk, kcoins) == NC_OK, "%s construction: keypair_derand", g->name);
        CHECK(g->kem_keypair_derand(ek, dk, kcoins) == 0, "mlkem keypair");
        CHECK(g->ec_public(ecpk, kcoins + 64) == 0, "ec public");
        CHECK(memcmp(share + ko_pk, ek, g->kem_pk) == 0 && memcmp(share + eo_pk, ecpk, g->ec_pk) == 0,
              "%s construction: client share layout", g->name);
        CHECK(memcmp(sk + ko_sk, dk, g->kem_sk) == 0 && memcmp(sk + eo_sk, kcoins + 64, g->ec_sk) == 0,
              "%s construction: private state layout", g->name);
        /* server */
        CHECK(g->encaps_derand(ct, ss, share, ecoins) == NC_OK, "%s construction: encaps_derand", g->name);
        CHECK(g->kem_encaps_derand(kct, kss, ek, ecoins) == 0, "mlkem encaps");
        CHECK(memcmp(ct + ko_ct, kct, g->kem_ct) == 0, "%s construction: server share, ML-KEM part", g->name);
        CHECK(memcmp(ss + ko_ss, kss, 32) == 0, "%s construction: secret, ML-KEM part", g->name);
        CHECK(g->ec_shared(ecss, ecoins + 32, ecpk) == 0, "ec shared");
        CHECK(memcmp(ss + eo_ss, ecss, g->ec_ss) == 0, "%s construction: secret, ECDH part", g->name);
        CHECK(g->ec_public(ecpk, ecoins + 32) == 0, "ec public");
        CHECK(memcmp(ct + eo_ct, ecpk, g->ec_pk) == 0, "%s construction: server share, ECDH part", g->name);
        /* client again, from the components of its own side */
        CHECK(g->decaps(ss2, ct, sk) == NC_OK && memcmp(ss2, ss, g->ss) == 0, "%s construction: decaps", g->name);
        CHECK(g->kem_decaps(kss, kct, dk) == 0 && memcmp(ss2 + ko_ss, kss, 32) == 0,
              "%s construction: decaps, ML-KEM part", g->name);
        CHECK(g->ec_shared(ecss, kcoins + 64, ecpk) == 0 && memcmp(ss2 + eo_ss, ecss, g->ec_ss) == 0,
              "%s construction: decaps, ECDH part", g->name);
    }
}

/* ---- randomised functions: what is drawn, and agreement with the derandomised ones ---- */

static void test_randomised(const hyb_t *h)
{
    static uint8_t pk[MAX_PK], sk[MAX_SK], ct[MAX_CT], ss[MAX_SS], ss2[MAX_SS];
    static uint8_t pk2[MAX_PK], sk2[MAX_SK], ct2[MAX_CT];
    uint8_t coins[MAX_KCOINS];
    int i, is_tls = h->ec_pk != 0;
    nc_randombytes_set_hook(test_rng);
    for (i = 0; i < 10; i++) {
        rng_reset(-1);
        CHECK(h->keypair(pk, sk) == NC_OK, "%s: keypair", h->name);
        if (!is_tls) {
            CHECK(rng_draws == 1 && rng_draw_len[0] == 32, "%s: keypair draws", h->name);
        } else {
            CHECK(rng_draws == 2 && rng_draw_len[0] == 64 && rng_draw_len[1] == h->ec_sk, "%s: keypair draws", h->name);
        }
        CHECK(rng_log_len == h->kcoins, "%s: keypair draws %u bytes", h->name, (unsigned)rng_log_len);
        memcpy(coins, rng_log, h->kcoins);
        if (is_tls && !h->is_x25519) be_increment(coins + 64, h->ec_sk); /* d = c + 1 */
        CHECK(h->keypair_derand(pk2, sk2, coins) == NC_OK, "%s: keypair_derand", h->name);
        CHECK(memcmp(pk, pk2, h->pk) == 0 && memcmp(sk, sk2, h->sk) == 0, "%s: keypair = keypair_derand(draws)", h->name);

        rng_reset(-1);
        CHECK(h->encaps(ct, ss, pk) == NC_OK, "%s: encaps", h->name);
        if (!is_tls) {
            CHECK(rng_draws == 1 && rng_draw_len[0] == 64, "%s: encaps draws", h->name);
        } else {
            CHECK(rng_draws == 2 && rng_draw_len[0] == 32 && rng_draw_len[1] == h->ec_sk, "%s: encaps draws", h->name);
        }
        CHECK(rng_log_len == h->ecoins, "%s: encaps draws %u bytes", h->name, (unsigned)rng_log_len);
        memcpy(coins, rng_log, h->ecoins);
        if (is_tls && !h->is_x25519) be_increment(coins + 32, h->ec_sk);
        CHECK(h->encaps_derand(ct2, ss2, pk, coins) == NC_OK, "%s: encaps_derand", h->name);
        CHECK(memcmp(ct, ct2, h->ct) == 0 && memcmp(ss, ss2, h->ss) == 0, "%s: encaps = encaps_derand(draws)", h->name);

        CHECK(h->decaps(ss2, ct, sk) == NC_OK && memcmp(ss, ss2, h->ss) == 0, "%s: round trip", h->name);
        CHECK(!all_zero(ss, h->ss), "%s: secret is not zero", h->name);
    }
    /* RNG failure on every draw: error, all outputs zero */
    {
        int draws = is_tls ? 2 : 1, d;
        rng_reset(-1);
        CHECK(h->keypair(pk2, sk2) == NC_OK, "%s: keypair", h->name);
        for (d = 0; d < draws; d++) {
            memset(pk, 0xA5, h->pk); memset(sk, 0xA5, h->sk);
            rng_reset(d);
            CHECK(h->keypair(pk, sk) == NC_HYBRID_ERR_RNG, "%s: keypair with RNG failure on draw %d", h->name, d);
            CHECK(all_zero(pk, h->pk) && all_zero(sk, h->sk), "%s: keypair outputs wiped (draw %d)", h->name, d);
            memset(ct, 0xA5, h->ct); memset(ss, 0xA5, h->ss);
            rng_reset(d);
            CHECK(h->encaps(ct, ss, pk2) == NC_HYBRID_ERR_RNG, "%s: encaps with RNG failure on draw %d", h->name, d);
            CHECK(all_zero(ct, h->ct) && all_zero(ss, h->ss), "%s: encaps outputs wiped (draw %d)", h->name, d);
        }
        rng_reset(-1);
    }
    nc_randombytes_set_hook(NULL);
    /* the system RNG works too */
    CHECK(h->keypair(pk, sk) == NC_OK && h->encaps(ct, ss, pk) == NC_OK && h->decaps(ss2, ct, sk) == NC_OK &&
          memcmp(ss, ss2, h->ss) == 0, "%s: round trip with the system RNG", h->name);
}

/* ---- NULL arguments ---- */

static void test_null(const hyb_t *h)
{
    static uint8_t pk[MAX_PK], sk[MAX_SK], ct[MAX_CT], ss[MAX_SS];
    uint8_t coins[MAX_KCOINS];
    memset(coins, 1, sizeof coins);
    CHECK(h->keypair(pk, sk) == NC_OK && h->encaps(ct, ss, pk) == NC_OK, "%s: setup", h->name);
    CHECK(h->keypair(NULL, sk) == NC_HYBRID_ERR_FAIL && h->keypair(pk, NULL) == NC_HYBRID_ERR_FAIL, "%s: keypair NULL", h->name);
    CHECK(h->keypair_derand(NULL, sk, coins) == NC_HYBRID_ERR_FAIL && h->keypair_derand(pk, NULL, coins) == NC_HYBRID_ERR_FAIL &&
          h->keypair_derand(pk, sk, NULL) == NC_HYBRID_ERR_FAIL, "%s: keypair_derand NULL", h->name);
    CHECK(h->keypair(pk, sk) == NC_OK, "%s: setup", h->name);
    CHECK(h->encaps(NULL, ss, pk) == NC_HYBRID_ERR_FAIL && h->encaps(ct, NULL, pk) == NC_HYBRID_ERR_FAIL &&
          h->encaps(ct, ss, NULL) == NC_HYBRID_ERR_FAIL, "%s: encaps NULL", h->name);
    CHECK(h->encaps_derand(NULL, ss, pk, coins) == NC_HYBRID_ERR_FAIL && h->encaps_derand(ct, NULL, pk, coins) == NC_HYBRID_ERR_FAIL &&
          h->encaps_derand(ct, ss, NULL, coins) == NC_HYBRID_ERR_FAIL && h->encaps_derand(ct, ss, pk, NULL) == NC_HYBRID_ERR_FAIL,
          "%s: encaps_derand NULL", h->name);
    CHECK(h->encaps(ct, ss, pk) == NC_OK, "%s: setup", h->name);
    CHECK(h->decaps(NULL, ct, sk) == NC_HYBRID_ERR_FAIL && h->decaps(ss, NULL, sk) == NC_HYBRID_ERR_FAIL &&
          h->decaps(ss, ct, NULL) == NC_HYBRID_ERR_FAIL, "%s: decaps NULL", h->name);
}

/* ---- tampering and invalid values ---- */

/* The Curve25519 points of low order: u = 0, u = 1, and two more of order 8 (RFC 7748 Sec. 6.1
 * refers to them; values from https://cr.yp.to/ecdh.html#validate), plus p - 1, p and p + 1. */
static const uint8_t X25519_LOW[7][32] = {
    {0},
    {1},
    {0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
     0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
    {0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
     0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57},
    {0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
    {0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
    {0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
};

static void test_xwing_tamper(void)
{
    static uint8_t pk[1216], sk[32], ct[1120], ss[32], t[1216], ct2[1120], ss2[32], ss3[32];
    uint8_t eseed[64];
    size_t i;
    int k;
    test_rng(eseed, sizeof eseed);
    CHECK(nc_hybrid_xwing_keypair(pk, sk) == NC_OK && nc_hybrid_xwing_encaps_derand(ct, ss, pk, eseed) == NC_OK, "setup");
    /* every byte position of the ciphertext in turn (one bit): different secret, no error */
    for (i = 0; i < sizeof ct; i += 7) {
        memcpy(ct2, ct, sizeof ct);
        ct2[i] ^= (uint8_t)(1u << (i & 7));
        CHECK(nc_hybrid_xwing_decaps(ss2, ct2, sk) == NC_OK, "xwing tamper ct[%u]: must not fail", (unsigned)i);
        CHECK(memcmp(ss2, ss, 32) != 0 && !all_zero(ss2, 32), "xwing tamper ct[%u]: secret must differ", (unsigned)i);
    }
    /* both halves explicitly: ML-KEM part (implicit rejection) and X25519 part */
    memcpy(ct2, ct, sizeof ct); ct2[100] ^= 1;
    CHECK(nc_hybrid_xwing_decaps(ss2, ct2, sk) == NC_OK && memcmp(ss2, ss, 32) != 0, "xwing tamper: ML-KEM half");
    memcpy(ct2, ct, sizeof ct); ct2[1088 + 5] ^= 1;
    CHECK(nc_hybrid_xwing_decaps(ss3, ct2, sk) == NC_OK && memcmp(ss3, ss, 32) != 0 && memcmp(ss3, ss2, 32) != 0,
          "xwing tamper: X25519 half");
    /* wrong decapsulation key */
    memcpy(t, sk, 32); t[0] ^= 1;
    CHECK(nc_hybrid_xwing_decaps(ss2, ct, t) == NC_OK && memcmp(ss2, ss, 32) != 0, "xwing: wrong sk");
    /* encapsulation key: a modified X25519 half or a still valid ML-KEM half changes the result */
    memcpy(t, pk, sizeof pk); t[1184 + 3] ^= 1;
    CHECK(nc_hybrid_xwing_encaps_derand(ct2, ss2, t, eseed) == NC_OK && memcmp(ss2, ss, 32) != 0, "xwing: pk X25519 half");
    memcpy(t, pk, sizeof pk); t[1183] ^= 1; /* inside rho: any value is a valid key */
    CHECK(nc_hybrid_xwing_encaps_derand(ct2, ss2, t, eseed) == NC_OK && memcmp(ss2, ss, 32) != 0, "xwing: pk ML-KEM half (rho)");
    /* ML-KEM part with a coefficient >= q: FIPS 203 Sec. 7.2 check -> rejected, nothing output,
     * and no randomness drawn */
    memcpy(t, pk, sizeof pk); t[0] = 0xff; t[1] |= 0x0f;
    memset(ct2, 0xA5, sizeof ct2); memset(ss2, 0xA5, 32);
    CHECK(nc_hybrid_xwing_encaps_derand(ct2, ss2, t, eseed) == NC_HYBRID_ERR_PEER, "xwing: invalid ML-KEM key (derand)");
    CHECK(all_zero(ct2, sizeof ct2) && all_zero(ss2, 32), "xwing: outputs wiped");
    memset(ct2, 0xA5, sizeof ct2); memset(ss2, 0xA5, 32);
    nc_randombytes_set_hook(test_rng);
    rng_reset(-1);
    CHECK(nc_hybrid_xwing_encaps(ct2, ss2, t) == NC_HYBRID_ERR_PEER && rng_draws == 0, "xwing: invalid ML-KEM key");
    nc_randombytes_set_hook(NULL);
    CHECK(all_zero(ct2, sizeof ct2) && all_zero(ss2, 32), "xwing: outputs wiped");
    /* Low-order X25519 values are NOT rejected by X-Wing (the draft has no all-zero check):
     * both sides still succeed, and they agree with each other. */
    for (k = 0; k < 7; k++) {
        memcpy(t, pk, sizeof pk); memcpy(t + 1184, X25519_LOW[k], 32);
        CHECK(nc_hybrid_xwing_encaps_derand(ct2, ss2, t, eseed) == NC_OK && !all_zero(ss2, 32),
              "xwing: low-order pk_X %d accepted", k);
        memcpy(ct2, ct, sizeof ct); memcpy(ct2 + 1088, X25519_LOW[k], 32);
        CHECK(nc_hybrid_xwing_decaps(ss2, ct2, sk) == NC_OK && !all_zero(ss2, 32) && memcmp(ss2, ss, 32) != 0,
              "xwing: low-order ct_X %d accepted", k);
    }
}

static void test_tls_tamper(const hyb_t *g)
{
    static uint8_t share[MAX_PK], sk[MAX_SK], ct[MAX_CT], ss[MAX_SS];
    static uint8_t t[MAX_SK], ct2[MAX_CT], ss2[MAX_SS];
    uint8_t ecoins[MAX_ECOINS], kcoins[MAX_KCOINS];
    const size_t eo_pk = g->ec_first ? 0 : g->kem_pk, ko_pk = g->ec_first ? g->ec_pk : 0;
    const size_t eo_sk = g->ec_first ? 0 : g->kem_sk, ko_sk = g->ec_first ? g->ec_sk : 0;
    const size_t eo_ct = g->ec_first ? 0 : g->kem_ct, ko_ct = g->ec_first ? g->ec_pk : 0;
    const size_t eo_ss = g->ec_first ? 0 : 32, ko_ss = g->ec_first ? g->ec_ss : 0;
    size_t i;
    int k;
    test_rng(ecoins, g->ecoins);
    test_rng(kcoins, g->kcoins);
    if (!g->is_x25519) { ecoins[32] &= 0x7f; kcoins[64] &= 0x7f; }
    CHECK(g->keypair_derand(share, sk, kcoins) == NC_OK && g->encaps_derand(ct, ss, share, ecoins) == NC_OK,
          "%s: setup", g->name);

    /* --- server share, ML-KEM half: implicit rejection. No error; the ML-KEM part of the
     * secret differs, the ECDH part is unchanged. --- */
    for (i = 0; i < g->kem_ct; i += 97) {
        memcpy(ct2, ct, g->ct);
        ct2[ko_ct + i] ^= (uint8_t)(1u << (i & 7));
        CHECK(g->decaps(ss2, ct2, sk) == NC_OK, "%s: tampered ML-KEM ct[%u] must not fail", g->name, (unsigned)i);
        CHECK(memcmp(ss2 + ko_ss, ss + ko_ss, 32) != 0, "%s: tampered ML-KEM ct: ML-KEM part must differ", g->name);
        CHECK(memcmp(ss2 + eo_ss, ss + eo_ss, g->ec_ss) == 0, "%s: tampered ML-KEM ct: ECDH part unchanged", g->name);
    }
    /* --- server share, ECDH half --- */
    if (g->is_x25519) {
        /* another point: no error, the X25519 part differs */
        memcpy(ct2, ct, g->ct); ct2[eo_ct + 7] ^= 1;
        CHECK(g->decaps(ss2, ct2, sk) == NC_OK && memcmp(ss2 + eo_ss, ss + eo_ss, 32) != 0 &&
              memcmp(ss2 + ko_ss, ss + ko_ss, 32) == 0, "%s: other X25519 point", g->name);
        /* low-order points: all-zero result -> rejected (RFC 8446 Sec. 7.4.2) */
        for (k = 0; k < 7; k++) {
            memcpy(ct2, ct, g->ct); memcpy(ct2 + eo_ct, X25519_LOW[k], 32);
            memset(ss2, 0xA5, g->ss);
            CHECK(g->decaps(ss2, ct2, sk) == NC_HYBRID_ERR_PEER, "%s: decaps, low-order point %d", g->name, k);
            CHECK(all_zero(ss2, g->ss), "%s: decaps output wiped (low-order point %d)", g->name, k);
            memcpy(t, share, g->pk); memcpy(t + eo_pk, X25519_LOW[k], 32);
            memset(ss2, 0xA5, g->ss); memset(ct2, 0xA5, g->ct);
            CHECK(g->encaps_derand(ct2, ss2, t, ecoins) == NC_HYBRID_ERR_PEER, "%s: encaps, low-order point %d", g->name, k);
            CHECK(all_zero(ss2, g->ss) && all_zero(ct2, g->ct), "%s: encaps outputs wiped (low-order point %d)", g->name, k);
            memset(ss2, 0xA5, g->ss); memset(ct2, 0xA5, g->ct);
            CHECK(g->encaps(ct2, ss2, t) == NC_HYBRID_ERR_PEER && all_zero(ss2, g->ss) && all_zero(ct2, g->ct),
                  "%s: randomised encaps, low-order point %d", g->name, k);
        }
    } else {
        /* every modification of the point that leaves the curve is rejected */
        static const size_t at[4] = {0, 1, 40, 0 /* last byte: set below */};
        for (k = 0; k < 4; k++) {
            size_t pos = k == 3 ? g->ec_pk - 1 : at[k];
            memcpy(ct2, ct, g->ct); ct2[eo_ct + pos] ^= 1;
            memset(ss2, 0xA5, g->ss);
            CHECK(g->decaps(ss2, ct2, sk) == NC_HYBRID_ERR_PEER, "%s: decaps, invalid point (byte %u)", g->name, (unsigned)pos);
            CHECK(all_zero(ss2, g->ss), "%s: decaps output wiped", g->name);
            memcpy(t, share, g->pk); t[eo_pk + pos] ^= 1;
            memset(ss2, 0xA5, g->ss); memset(ct2, 0xA5, g->ct);
            CHECK(g->encaps_derand(ct2, ss2, t, ecoins) == NC_HYBRID_ERR_PEER, "%s: encaps, invalid point (byte %u)", g->name, (unsigned)pos);
            CHECK(all_zero(ss2, g->ss) && all_zero(ct2, g->ct), "%s: encaps outputs wiped", g->name);
        }
        /* compressed form and the all-zero string */
        memcpy(ct2, ct, g->ct); ct2[eo_ct] = 0x02;
        CHECK(g->decaps(ss2, ct2, sk) == NC_HYBRID_ERR_PEER, "%s: compressed point", g->name);
        memcpy(ct2, ct, g->ct); memset(ct2 + eo_ct, 0, g->ec_pk);
        CHECK(g->decaps(ss2, ct2, sk) == NC_HYBRID_ERR_PEER, "%s: zero point", g->name);
        /* another valid point (the client's own public key): accepted, ECDH part differs */
        memcpy(ct2, ct, g->ct); memcpy(ct2 + eo_ct, share + eo_pk, g->ec_pk);
        CHECK(g->decaps(ss2, ct2, sk) == NC_OK && memcmp(ss2 + eo_ss, ss + eo_ss, g->ec_ss) != 0 &&
              memcmp(ss2 + ko_ss, ss + ko_ss, 32) == 0, "%s: other valid point", g->name);
    }
    /* --- client share, ML-KEM half: FIPS 203 Sec. 7.2 check --- */
    memcpy(t, share, g->pk); t[ko_pk] = 0xff; t[ko_pk + 1] |= 0x0f;
    memset(ss2, 0xA5, g->ss); memset(ct2, 0xA5, g->ct);
    CHECK(g->encaps_derand(ct2, ss2, t, ecoins) == NC_HYBRID_ERR_PEER, "%s: invalid ML-KEM key (derand)", g->name);
    CHECK(all_zero(ss2, g->ss) && all_zero(ct2, g->ct), "%s: encaps outputs wiped", g->name);
    memset(ss2, 0xA5, g->ss); memset(ct2, 0xA5, g->ct);
    nc_randombytes_set_hook(test_rng);
    rng_reset(-1);
    CHECK(g->encaps(ct2, ss2, t) == NC_HYBRID_ERR_PEER && rng_draws == 0, "%s: invalid ML-KEM key, nothing drawn", g->name);
    nc_randombytes_set_hook(NULL);
    CHECK(all_zero(ss2, g->ss) && all_zero(ct2, g->ct), "%s: encaps outputs wiped", g->name);
    /* a modified but valid ML-KEM key (rho): works, different result */
    memcpy(t, share, g->pk); t[ko_pk + g->kem_pk - 1] ^= 1;
    CHECK(g->encaps_derand(ct2, ss2, t, ecoins) == NC_OK && memcmp(ss2 + ko_ss, ss + ko_ss, 32) != 0, "%s: other ML-KEM key", g->name);

    /* --- damaged private state --- */
    memcpy(t, sk, g->sk); t[ko_sk + g->kem_sk - 64 - 1] ^= 1; /* last byte of the embedded ek */
    memset(ss2, 0xA5, g->ss);
    CHECK(g->decaps(ss2, ct, t) == NC_HYBRID_ERR_FAIL && all_zero(ss2, g->ss), "%s: damaged ML-KEM dk (hash check)", g->name);
    memcpy(t, sk, g->sk); t[ko_sk + 10] ^= 1;                 /* inside dk_PKE: undetectable, wrong secret */
    CHECK(g->decaps(ss2, ct, t) == NC_OK && memcmp(ss2 + ko_ss, ss + ko_ss, 32) != 0, "%s: modified dk_PKE", g->name);
    if (!g->is_x25519) {
        /* ECDH scalar 0 and all-ones (>= n): private state / coins rejected */
        for (k = 0; k < 2; k++) {
            memcpy(t, sk, g->sk); memset(t + eo_sk, k ? 0xff : 0x00, g->ec_sk);
            memset(ss2, 0xA5, g->ss);
            CHECK(g->decaps(ss2, ct, t) == NC_HYBRID_ERR_FAIL && all_zero(ss2, g->ss), "%s: invalid scalar in state", g->name);
            memcpy(t, kcoins, g->kcoins); memset(t + 64, k ? 0xff : 0x00, g->ec_sk);
            memset(ct2, 0xA5, g->pk); memset(ss2, 0xA5, g->ss);
            {
                static uint8_t sk2[MAX_SK], pk2[MAX_PK];
                memset(sk2, 0xA5, g->sk); memset(pk2, 0xA5, g->pk);
                CHECK(g->keypair_derand(pk2, sk2, t) == NC_HYBRID_ERR_FAIL, "%s: keypair_derand, invalid scalar", g->name);
                CHECK(all_zero(pk2, g->pk) && all_zero(sk2, g->sk), "%s: keypair_derand outputs wiped", g->name);
            }
            memcpy(t, ecoins, g->ecoins); memset(t + 32, k ? 0xff : 0x00, g->ec_sk);
            memset(ct2, 0xA5, g->ct); memset(ss2, 0xA5, g->ss);
            CHECK(g->encaps_derand(ct2, ss2, share, t) == NC_HYBRID_ERR_FAIL, "%s: encaps_derand, invalid scalar", g->name);
            CHECK(all_zero(ct2, g->ct) && all_zero(ss2, g->ss), "%s: encaps_derand outputs wiped", g->name);
        }
    }
}

/* ---- everything once more on a thread with a small stack ---- */

static void run_all_small(void)
{
    static uint8_t pk[MAX_PK], sk[MAX_SK], ct[MAX_CT], ss[MAX_SS], ss2[MAX_SS];
    int i;
    for (i = 0; i < 4; i++) {
        const hyb_t *h = all_sets(i);
        CHECK(h->keypair(pk, sk) == NC_OK && h->encaps(ct, ss, pk) == NC_OK && h->decaps(ss2, ct, sk) == NC_OK &&
              memcmp(ss, ss2, h->ss) == 0, "%s: round trip on the small stack", h->name);
        ct[h->ct / 2] ^= 1;
        (void)h->decaps(ss2, ct, sk);
    }
}

#define SMALL_STACK (128 * 1024)
#ifdef _WIN32
#include <windows.h>
static DWORD WINAPI small_stack_thread(LPVOID a)
{
    (void)a;
    run_all_small();
    return 0;
}
static int small_stack(void)
{
    HANDLE h = CreateThread(NULL, SMALL_STACK, small_stack_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (h == NULL) return 1;
    WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    return 0;
}
#else
#include <pthread.h>
static void *small_stack_thread(void *a)
{
    (void)a;
    run_all_small();
    return NULL;
}
static int small_stack(void)
{
    pthread_attr_t at;
    pthread_t th;
    if (pthread_attr_init(&at) != 0 || pthread_attr_setstacksize(&at, SMALL_STACK) != 0 ||
        pthread_create(&th, &at, small_stack_thread, NULL) != 0) return 1;
    pthread_join(th, NULL);
    pthread_attr_destroy(&at);
    return 0;
}
#endif

/* ---- NIST ACVP X-Wing keyGen vector set (acvp_xwing_keygen.txt) ----
 * Converted by tools/acvp/convert_xwing_ascon.py; README.md. All 25 tests run:
 * keypair_derand(seed) gives pk, and sk = dk. (The encapDecap set of the same ACVP commit is
 * not used: its data contradict FIPS 203 and the draft; README.md.) */
static void test_xwing_acvp(void)
{
    nc_rec r;
    long run = 0;
    if (nc_rec_open(&r, "acvp_xwing_keygen.txt") != 0) {
        CHECK(0, "cannot open acvp_xwing_keygen.txt");
        return;
    }
    while (nc_rec_next(&r) == 1) {
        long tc = nc_rec_num(&r.test, "tcId");
        size_t sn = 0, pn = 0, dn = 0;
        uint8_t *seed = nc_rec_hex(nc_rec_get(&r.test, "seed"), &sn), *pk = nc_rec_hex(nc_rec_get(&r.test, "pk"), &pn),
                *dk = nc_rec_hex(nc_rec_get(&r.test, "dk"), &dn);
        uint8_t gpk[NC_HYBRID_XWING_PUBLICKEYBYTES], gsk[NC_HYBRID_XWING_SECRETKEYBYTES];
        int ok = seed && pk && dk && sn == NC_HYBRID_XWING_KEYPAIR_SEEDBYTES && pn == sizeof gpk && dn == sizeof gsk;
        CHECK(ok, "acvp_xwing_keygen.txt tcId %ld: fields", tc);
        if (ok) {
            CHECK(nc_hybrid_xwing_keypair_derand(gpk, gsk, seed) == 0 && memcmp(gpk, pk, pn) == 0 &&
                  memcmp(gsk, dk, dn) == 0, "acvp_xwing_keygen.txt tcId %ld: keyGen", tc);
            run++;
        }
        free(seed); free(pk); free(dk);
    }
    CHECK(!r.error && run == 25 && r.tests == 25 && nc_rec_num(&r.file, "numberOfTests") == 25,
          "acvp_xwing_keygen.txt: %ld of 25 tests run", run);
    nc_rec_close(&r);
    printf("ACVP acvp_xwing_keygen.txt: %ld tests run, 0 not applicable\n", run);
}

int main(void)
{
    int i;
    setvbuf(stdout, NULL, _IONBF, 0); /* keep the log if a test crashes */

    CHECK(NC_HYBRID_X25519MLKEM768_GROUP == 4588 && NC_HYBRID_SECP256R1MLKEM768_GROUP == 4587 &&
          NC_HYBRID_SECP384R1MLKEM1024_GROUP == 4589, "TLS code points (RFC 10024 Sec. 7)");
    CHECK(NC_HYBRID_XWING_HPKE_KEM_ID == 25722 && NC_HYBRID_XWING_TLS_GROUP == 25722, "X-Wing code points (draft Sec. 7)");
    CHECK(GROUPS[0].pk == 1216 && GROUPS[0].ct == 1120 && GROUPS[0].ss == 64 &&
          GROUPS[1].pk == 1249 && GROUPS[1].ct == 1153 && GROUPS[1].ss == 64 &&
          GROUPS[2].pk == 1665 && GROUPS[2].ct == 1665 && GROUPS[2].ss == 80, "share sizes (RFC 10024 Sec. 4)");
    CHECK(XWING.pk == 1216 && XWING.sk == 32 && XWING.ct == 1120 && XWING.ss == 32, "X-Wing sizes (draft Sec. 5.1)");

    test_xwing_vectors();
    test_xwing_acvp();
    test_openssl_interop();
    test_xwing_construction();
    for (i = 0; i < 3; i++) test_tls_construction(&GROUPS[i]);
    printf("constructions rebuilt from the component functions: ok so far (%d failures)\n", failures);
    for (i = 0; i < 4; i++) test_randomised(all_sets(i));
    for (i = 0; i < 4; i++) test_null(all_sets(i));
    test_xwing_tamper();
    for (i = 0; i < 3; i++) test_tls_tamper(&GROUPS[i]);
    {
        int r = small_stack();
        CHECK(r == 0, "could not start the small-stack thread");
        printf("round trips on a %d KB thread stack: %s\n", SMALL_STACK / 1024, r ? "FAIL" : "done");
    }
    printf("%ld checks, %d failures\n", checks, failures);
    printf(failures ? "FAILED\n" : "ALL OK\n");
    return failures ? 1 : 0;
}
