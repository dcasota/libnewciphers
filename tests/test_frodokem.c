/* libnewciphers - FrodoKEM tests (standard FrodoKEM, PQCrypto-LWEKE v1.1)
 *  1. encaps/decaps round trips; implicit rejection: a tampered ciphertext and a wrong secret
 *     key give a different shared secret, and the shared secret of a rejected ciphertext is
 *     exactly F(ct || s) as specified (s = the first bytes of the secret key)
 *  2. RNG failure: keypair and encaps draw once each; a failing RNG makes them fail with zeroed
 *     outputs
 *  3. KAT: regenerates the upstream files FrodoKEM/KAT/PQCkemKAT_<sk>[_shake].rsp with the NIST
 *     AES-256 CTR_DRBG (portable AES below, test-only) installed via nc_randombytes_set_hook():
 *       - the first 2 vectors are compared field-by-field against the trimmed files
 *         tests/kat/frodokem/PQCkemKAT_<sk>[_shake].rsp (opened relative to the cwd), and
 *       - all 100 vectors are compared via SHA-256 of the full upstream .rsp
 *         (LF line endings, as stored in the upstream git repository).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nc_frodokem.h"

/* The SHAKE of the vendored code (internal symbols of libnc_frodokem, not public API): the
 * test recomputes the implicit-rejection key F(ct || s) with them. */
void nc_frodokem_shake128(unsigned char *output, unsigned long long outlen, const unsigned char *input,
                          unsigned long long inlen);
void nc_frodokem_shake256(unsigned char *output, unsigned long long outlen, const unsigned char *input,
                          unsigned long long inlen);

static int g_fail = 0;
#define CHECK(c, ...)                                            \
    do {                                                         \
        if (!(c)) {                                              \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
            fprintf(stderr, __VA_ARGS__);                        \
            fprintf(stderr, "\n");                               \
            g_fail++;                                            \
        }                                                        \
    } while (0)

/* ======================= AES-256 (encrypt only) ======================= */
static const uint8_t sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

static void aes256_ecb(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[240], s[16], t[16];
    uint8_t rcon = 1;
    int i, r, c;
    memcpy(rk, key, 32);
    for (i = 32; i < 240; i += 4) {
        uint8_t w[4];
        memcpy(w, rk + i - 4, 4);
        if (i % 32 == 0) {
            uint8_t tmp = w[0];
            w[0] = (uint8_t)(sbox[w[1]] ^ rcon);
            w[1] = sbox[w[2]];
            w[2] = sbox[w[3]];
            w[3] = sbox[tmp];
            rcon = xtime(rcon);
        } else if (i % 32 == 16) {
            for (c = 0; c < 4; c++) w[c] = sbox[w[c]];
        }
        for (c = 0; c < 4; c++) rk[i + c] = (uint8_t)(rk[i - 32 + c] ^ w[c]);
    }
    for (i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[i]);
    for (r = 1; r <= 14; r++) {
        /* SubBytes + ShiftRows (column-major state: s[4*col + row]) */
        for (c = 0; c < 4; c++)
            for (i = 0; i < 4; i++) t[4 * c + i] = sbox[s[4 * ((c + i) % 4) + i]];
        if (r != 14) { /* MixColumns */
            for (c = 0; c < 4; c++) {
                uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                t[4 * c] ^= (uint8_t)(all ^ xtime((uint8_t)(a0 ^ a1)));
                t[4 * c + 1] ^= (uint8_t)(all ^ xtime((uint8_t)(a1 ^ a2)));
                t[4 * c + 2] ^= (uint8_t)(all ^ xtime((uint8_t)(a2 ^ a3)));
                t[4 * c + 3] ^= (uint8_t)(all ^ xtime((uint8_t)(a3 ^ a0)));
            }
        }
        for (i = 0; i < 16; i++) s[i] = (uint8_t)(t[i] ^ rk[16 * r + i]);
    }
    memcpy(out, s, 16);
}

/* ======================= NIST AES-256 CTR_DRBG (rng.c) ======================= */
static struct {
    uint8_t key[32], v[16];
} drbg;

static void ctr_inc(uint8_t v[16]) {
    int j;
    for (j = 15; j >= 0; j--) {
        if (v[j] == 0xff) v[j] = 0;
        else { v[j]++; break; }
    }
}

static void drbg_update(const uint8_t *provided, uint8_t key[32], uint8_t v[16]) {
    uint8_t temp[48];
    int i;
    for (i = 0; i < 3; i++) {
        ctr_inc(v);
        aes256_ecb(key, v, temp + 16 * i);
    }
    if (provided)
        for (i = 0; i < 48; i++) temp[i] ^= provided[i];
    memcpy(key, temp, 32);
    memcpy(v, temp + 32, 16);
}

static void drbg_init(const uint8_t entropy[48]) {
    memset(drbg.key, 0, 32);
    memset(drbg.v, 0, 16);
    drbg_update(entropy, drbg.key, drbg.v);
}

static int drbg_randombytes(uint8_t *x, size_t xlen) {
    uint8_t block[16];
    while (xlen > 0) {
        size_t n = xlen > 16 ? 16 : xlen;
        ctr_inc(drbg.v);
        aes256_ecb(drbg.key, drbg.v, block);
        memcpy(x, block, n);
        x += n;
        xlen -= n;
    }
    drbg_update(NULL, drbg.key, drbg.v);
    return 0;
}

/* ======================= SHA-256 ======================= */
typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    size_t blen;
    uint64_t total;
} sha256_ctx;

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha256_block(sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64], a, b, d, e, f, g, h, cc, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        t1 = h + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}
static void sha256_init(sha256_ctx *c) {
    static const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                   0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h, iv, sizeof iv);
    c->blen = 0;
    c->total = 0;
}
static void sha256_update(sha256_ctx *c, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    c->total += n;
    while (n--) {
        c->buf[c->blen++] = *p++;
        if (c->blen == 64) { sha256_block(c, c->buf); c->blen = 0; }
    }
}
static void sha256_final(sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->total * 8;
    uint8_t pad = 0x80, z = 0, len[8];
    int i;
    sha256_update(c, &pad, 1);
    while (c->blen != 56) sha256_update(c, &z, 1);
    for (i = 0; i < 8; i++) len[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_update(c, len, 8);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24); out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8); out[4 * i + 3] = (uint8_t)c->h[i];
    }
}
static void sha_str(sha256_ctx *c, const char *s) { sha256_update(c, s, strlen(s)); }
static void sha_bstr(sha256_ctx *c, const char *label, const uint8_t *a, size_t n) {
    static const char hx[] = "0123456789ABCDEF";
    size_t i;
    sha_str(c, label);
    for (i = 0; i < n; i++) {
        char two[2] = {hx[a[i] >> 4], hx[a[i] & 15]};
        sha256_update(c, two, 2);
    }
    sha_str(c, "\n");
}

/* ======================= rsp parsing ======================= */
static signed char frodo_hex_tab[256];
static void frodo_hex_tab_init(void) {
    static const char digits[] = "0123456789abcdef", udigits[] = "0123456789ABCDEF";
    size_t i;
    for (i = 0; i < sizeof frodo_hex_tab; i++) frodo_hex_tab[i] = -1;
    for (i = 0; i < 16; i++) {
        frodo_hex_tab[(unsigned char)digits[i]] = (signed char)i;
        frodo_hex_tab[(unsigned char)udigits[i]] = (signed char)i;
    }
}
/* table lookup: no arithmetic on file-derived characters */
static int frodo_hexval(int ch) { return frodo_hex_tab[(unsigned char)ch]; }
/* Parse a non-negative decimal record number; -1 if malformed or out of range. */
static long parse_count(const char *s) {
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (end == s || v > 100000UL) return -1;
    return (long)v;
}
/* find "<name> = " for record `count` and decode hex into out (n bytes) */
#define RSP_LINE_MAX 90000
static int rsp_get(FILE *f, int count, const char *name, uint8_t *out, size_t n) {
    static char line[RSP_LINE_MAX];
    char prefix[72];
    long cur = -1;
    size_t plen, i;
    if (f == NULL || out == NULL || count < 0 || strlen(name) >= 64) return -1;
    if (n > (RSP_LINE_MAX - 128) / 2) return -1;         /* 2*n below cannot overflow */
    snprintf(prefix, sizeof prefix, "%s = ", name);
    plen = strlen(prefix);
    rewind(f);
    while (fgets(line, sizeof line, f) != NULL) {
        if (strncmp(line, "count = ", 8) == 0) {
            cur = parse_count(&line[8]);
        } else if (cur == (long)count && strncmp(line, prefix, plen) == 0) {
            const char *v = &line[plen];
            if (strspn(v, "0123456789abcdefABCDEF") != 2 * n) return -1;   /* exact length */
            for (i = 0; i < n; i++) {
                int hi = frodo_hexval(v[2 * i]), lo = frodo_hexval(v[2 * i + 1]);
                if (hi < 0 || lo < 0) return -1;
                out[i] = (uint8_t)(hi << 4 | lo);
            }
            return 0;
        }
    }
    return -1;
}


/* ======================= per-parameter-set driver ======================= */
typedef struct {
    const char *name, *rsp;
    size_t pklen, sklen, ctlen, sslen;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*encaps)(uint8_t *, uint8_t *, const uint8_t *);
    int (*decaps)(uint8_t *, const uint8_t *, const uint8_t *);
    int shake256; /* F is SHAKE256 (976, 1344) or SHAKE128 (640) */
    const char *full_sha256; /* SHA-256 of upstream FrodoKEM/KAT/<rsp> (LF) */
} ps_t;

#define SET(label, file, P, p, f256, digest)                                                     \
    {label, file, NC_FRODOKEM_##P##_PUBLICKEYBYTES, NC_FRODOKEM_##P##_SECRETKEYBYTES,           \
     NC_FRODOKEM_##P##_CIPHERTEXTBYTES, NC_FRODOKEM_##P##_BYTES, nc_frodokem_##p##_keypair,     \
     nc_frodokem_##p##_encaps, nc_frodokem_##p##_decaps, f256, digest}

static const ps_t sets[] = {
    SET("FrodoKEM-640-AES", "PQCkemKAT_19888.rsp", 640_AES, 640_aes, 0,
        "ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4"),
    SET("FrodoKEM-640-SHAKE", "PQCkemKAT_19888_shake.rsp", 640_SHAKE, 640_shake, 0,
        "712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d"),
    SET("FrodoKEM-976-AES", "PQCkemKAT_31296.rsp", 976_AES, 976_aes, 1,
        "d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd"),
    SET("FrodoKEM-976-SHAKE", "PQCkemKAT_31296_shake.rsp", 976_SHAKE, 976_shake, 1,
        "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0"),
    SET("FrodoKEM-1344-AES", "PQCkemKAT_43088.rsp", 1344_AES, 1344_aes, 1,
        "1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34"),
    SET("FrodoKEM-1344-SHAKE", "PQCkemKAT_43088_shake.rsp", 1344_SHAKE, 1344_shake, 1,
        "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd"),
};

#define MAXPK NC_FRODOKEM_1344_AES_PUBLICKEYBYTES
#define MAXSK NC_FRODOKEM_1344_AES_SECRETKEYBYTES
#define MAXCT NC_FRODOKEM_1344_AES_CIPHERTEXTBYTES
#define MAXSS NC_FRODOKEM_1344_AES_BYTES
static uint8_t pk[MAXPK], sk[MAXSK], ct[MAXCT], ss[MAXSS], ss2[MAXSS], exp_buf[MAXSK];
static uint8_t fin[MAXCT + MAXSS];

/* F(ct || s): the shared secret of an implicitly rejected ciphertext */
static void reject_key(const ps_t *p, const uint8_t *c, const uint8_t *s, uint8_t *out) {
    memcpy(fin, c, p->ctlen);
    memcpy(fin + p->ctlen, s, p->sslen);
    if (p->shake256)
        nc_frodokem_shake256(out, p->sslen, fin, p->ctlen + p->sslen);
    else
        nc_frodokem_shake128(out, p->sslen, fin, p->ctlen + p->sslen);
}

static void roundtrip(const ps_t *p, int iters) {
    int i;
    uint8_t want[MAXSS];
    for (i = 0; i < iters; i++) {
        size_t pos = (size_t)(i * 997 + 13) % p->ctlen;
        CHECK(p->keypair(pk, sk) == 0, "%s keypair", p->name);
        CHECK(memcmp(sk + p->sslen, pk, p->pklen) == 0, "%s sk does not contain pk", p->name);
        CHECK(p->encaps(ct, ss, pk) == 0, "%s encaps", p->name);
        CHECK(p->decaps(ss2, ct, sk) == 0, "%s decaps", p->name);
        CHECK(memcmp(ss, ss2, p->sslen) == 0, "%s round-trip shared secret mismatch", p->name);
        /* tampered ciphertext -> implicit rejection: ss = F(ct' || s) */
        ct[pos] ^= 0x04;
        CHECK(p->decaps(ss2, ct, sk) == 0, "%s decaps(tampered) rc", p->name);
        CHECK(memcmp(ss, ss2, p->sslen) != 0, "%s tampered ciphertext gave same ss", p->name);
        reject_key(p, ct, sk, want);
        CHECK(memcmp(ss2, want, p->sslen) == 0, "%s tampered ciphertext: ss is not F(ct || s)", p->name);
        ct[pos] ^= 0x04;
        /* the salt is part of the ciphertext: changing it must also be rejected */
        ct[p->ctlen - 1] ^= 0x80;
        CHECK(p->decaps(ss2, ct, sk) == 0, "%s decaps(salt) rc", p->name);
        reject_key(p, ct, sk, want);
        CHECK(memcmp(ss2, want, p->sslen) == 0, "%s modified salt: ss is not F(ct || s)", p->name);
        ct[p->ctlen - 1] ^= 0x80;
        /* wrong secret matrix S */
        sk[p->sslen + p->pklen + (size_t)i] ^= 0x01;
        CHECK(p->decaps(ss2, ct, sk) == 0, "%s decaps(wrong sk) rc", p->name);
        CHECK(memcmp(ss, ss2, p->sslen) != 0, "%s wrong sk gave same ss", p->name);
        sk[p->sslen + p->pklen + (size_t)i] ^= 0x01;
        CHECK(p->decaps(ss2, ct, sk) == 0 && memcmp(ss, ss2, p->sslen) == 0, "%s decaps after restore", p->name);
    }
}

/* RNG failure: keypair draws once (s || seedSE || z), encaps once (mu || salt). A failing call
 * must make the operation fail; the outputs are then zero. */
static int rng_calls_until_failure;
static int failing_randombytes(uint8_t *x, size_t xlen) {
    if (rng_calls_until_failure == 0) return -1;
    rng_calls_until_failure--;
    memset(x, 0x42, xlen);
    return 0;
}

static int all_zero(const uint8_t *a, size_t n) {
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < n; i++) acc |= a[i];
    return acc == 0;
}

static void rng_failure(const ps_t *p) {
    CHECK(p->keypair(pk, sk) == 0, "%s keypair", p->name);

    memset(exp_buf, 0x55, p->pklen);
    memset(sk, 0x55, p->sklen);
    rng_calls_until_failure = 0;
    nc_randombytes_set_hook(failing_randombytes);
    CHECK(p->keypair(exp_buf, sk) != 0, "%s keypair succeeded although the RNG failed", p->name);
    nc_randombytes_set_hook(NULL);
    CHECK(all_zero(sk, p->sklen) && all_zero(exp_buf, p->pklen), "%s keypair left output although the RNG failed",
          p->name);

    memset(ct, 0x55, p->ctlen);
    memset(ss, 0x55, p->sslen);
    rng_calls_until_failure = 0;
    nc_randombytes_set_hook(failing_randombytes);
    CHECK(p->encaps(ct, ss, pk) != 0, "%s encaps succeeded although the RNG failed", p->name);
    nc_randombytes_set_hook(NULL);
    CHECK(all_zero(ct, p->ctlen) && all_zero(ss, p->sslen), "%s encaps left output although the RNG failed", p->name);

    /* exactly one call each */
    rng_calls_until_failure = 1;
    nc_randombytes_set_hook(failing_randombytes);
    CHECK(p->keypair(pk, sk) == 0, "%s keypair needs more than one RNG call", p->name);
    CHECK(rng_calls_until_failure == 0, "%s keypair made no RNG call", p->name);
    rng_calls_until_failure = 1;
    CHECK(p->encaps(ct, ss, pk) == 0, "%s encaps needs more than one RNG call", p->name);
    CHECK(rng_calls_until_failure == 0, "%s encaps made no RNG call", p->name);
    CHECK(p->decaps(ss2, ct, sk) == 0 && memcmp(ss, ss2, p->sslen) == 0, "%s decaps after hooked RNG", p->name);
    nc_randombytes_set_hook(NULL);
}

#define NKAT_FIELD 2 /* vectors compared field-by-field against the trimmed file */
static uint8_t seeds[100][48];
static void kat(const ps_t *p) {
    uint8_t entropy[48];
    sha256_ctx h;
    uint8_t dig[32];
    char hex[65], buf[64];
    FILE *f = fopen(p->rsp, "r");
    int i, nfield = 0;
    CHECK(f != NULL, "cannot open %s", p->rsp);

    for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    drbg_init(entropy);
    for (i = 0; i < 100; i++) drbg_randombytes(seeds[i], 48);

    nc_randombytes_set_hook(drbg_randombytes);
    sha256_init(&h);
    snprintf(buf, sizeof buf, "# %s\n\n", p->name);
    sha_str(&h, buf);
    for (i = 0; i < 100; i++) {
        drbg_init(seeds[i]);
        CHECK(p->keypair(pk, sk) == 0, "%s KAT keypair", p->name);
        CHECK(p->encaps(ct, ss, pk) == 0, "%s KAT encaps", p->name);
        CHECK(p->decaps(ss2, ct, sk) == 0 && memcmp(ss, ss2, p->sslen) == 0, "%s KAT decaps", p->name);
        snprintf(buf, sizeof buf, "count = %d\n", i);
        sha_str(&h, buf);
        sha_bstr(&h, "seed = ", seeds[i], 48);
        sha_bstr(&h, "pk = ", pk, p->pklen);
        sha_bstr(&h, "sk = ", sk, p->sklen);
        sha_bstr(&h, "ct = ", ct, p->ctlen);
        sha_bstr(&h, "ss = ", ss, p->sslen);
        sha_str(&h, "\n");
        if (f && i < NKAT_FIELD) {
            int ok = 1;
            ok &= rsp_get(f, i, "seed", exp_buf, 48) == 0 && memcmp(exp_buf, seeds[i], 48) == 0;
            CHECK(ok, "%s KAT %d seed mismatch", p->name, i);
            ok = rsp_get(f, i, "pk", exp_buf, p->pklen) == 0 && memcmp(exp_buf, pk, p->pklen) == 0;
            CHECK(ok, "%s KAT %d pk mismatch", p->name, i);
            ok = rsp_get(f, i, "sk", exp_buf, p->sklen) == 0 && memcmp(exp_buf, sk, p->sklen) == 0;
            CHECK(ok, "%s KAT %d sk mismatch", p->name, i);
            ok = rsp_get(f, i, "ct", exp_buf, p->ctlen) == 0 && memcmp(exp_buf, ct, p->ctlen) == 0;
            CHECK(ok, "%s KAT %d ct mismatch", p->name, i);
            ok = rsp_get(f, i, "ss", exp_buf, p->sslen) == 0 && memcmp(exp_buf, ss, p->sslen) == 0;
            CHECK(ok, "%s KAT %d ss mismatch", p->name, i);
            if (ok) nfield++;
        }
    }
    nc_randombytes_set_hook(NULL);
    if (f) fclose(f);
    sha256_final(&h, dig);
    for (i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", dig[i]);
    CHECK(strcmp(hex, p->full_sha256) == 0, "%s KAT: SHA-256 of regenerated rsp %s != upstream %s", p->name,
          hex, p->full_sha256);
    printf("%s KAT: %d vectors field-compared, 100 vectors digest-compared%s\n", p->name, nfield,
           strcmp(hex, p->full_sha256) == 0 ? "" : " (DIGEST MISMATCH)");
}

int main(void) {
    size_t i;
    frodo_hex_tab_init();
    { /* AES-256 self-test: FIPS-197 C.3 */
        uint8_t k[32], pt[16], out[16];
        static const uint8_t expct[16] = {0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,
                                          0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89};
        for (i = 0; i < 32; i++) k[i] = (uint8_t)i;
        for (i = 0; i < 16; i++) pt[i] = (uint8_t)(i * 0x11);
        aes256_ecb(k, pt, out);
        CHECK(memcmp(out, expct, 16) == 0, "AES-256 self-test failed");
    }
    for (i = 0; i < sizeof sets / sizeof sets[0]; i++) {
        roundtrip(&sets[i], 3);
        rng_failure(&sets[i]);
        kat(&sets[i]);
    }
    if (g_fail) {
        printf("frodokem: %d FAILURES\n", g_fail);
        return 1;
    }
    printf("frodokem: all tests passed\n");
    return 0;
}
