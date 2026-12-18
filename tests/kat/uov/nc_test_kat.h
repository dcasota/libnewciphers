/* libnewciphers - test-only KAT helpers (UOV / QR-UOV tests).
 *  - portable AES-256 (encryption only; byte-oriented, NOT constant time - test use only)
 *  - NIST SP 800-90A AES-256 CTR_DRBG exactly as in NIST's rng.c (randombytes_init/randombytes)
 *  - SHA-256 (FIPS 180-4) streaming, used to hash a re-generated PQCsignKAT_*.rsp in memory
 * All functions are static: nothing leaks into the libraries. */
#ifndef NC_TEST_KAT_H
#define NC_TEST_KAT_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

/* ---------------- AES-256 ---------------- */
static const uint8_t kat_sbox[256] = {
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

static uint8_t kat_xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

static void kat_aes256_ecb(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[240];
    uint8_t s[16], t[4], rcon = 1;
    int i, r, c;
    memcpy(rk, key, 32);
    for (i = 8; i < 60; i++) {
        memcpy(t, rk + 4 * (i - 1), 4);
        if (i % 8 == 0) {
            uint8_t u = t[0];
            t[0] = (uint8_t)(kat_sbox[t[1]] ^ rcon); t[1] = kat_sbox[t[2]];
            t[2] = kat_sbox[t[3]]; t[3] = kat_sbox[u];
            rcon = kat_xtime(rcon);
        } else if (i % 8 == 4) {
            for (c = 0; c < 4; c++) t[c] = kat_sbox[t[c]];
        }
        for (c = 0; c < 4; c++) rk[4 * i + c] = (uint8_t)(rk[4 * (i - 8) + c] ^ t[c]);
    }
    for (i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[i]);
    for (r = 1; r <= 14; r++) {
        uint8_t u[16];
        for (i = 0; i < 16; i++) s[i] = kat_sbox[s[i]];
        /* ShiftRows (column-major state) */
        for (c = 0; c < 4; c++)
            for (i = 0; i < 4; i++) u[4 * c + i] = s[4 * ((c + i) % 4) + i];
        if (r != 14) {
            for (c = 0; c < 4; c++) {
                uint8_t *a = u + 4 * c;
                uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], x = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                a[0] = (uint8_t)(a0 ^ x ^ kat_xtime((uint8_t)(a0 ^ a1)));
                a[1] = (uint8_t)(a1 ^ x ^ kat_xtime((uint8_t)(a1 ^ a2)));
                a[2] = (uint8_t)(a2 ^ x ^ kat_xtime((uint8_t)(a2 ^ a3)));
                a[3] = (uint8_t)(a3 ^ x ^ kat_xtime((uint8_t)(a3 ^ a0)));
            }
        }
        for (i = 0; i < 16; i++) s[i] = (uint8_t)(u[i] ^ rk[16 * r + i]);
    }
    memcpy(out, s, 16);
}

/* ---------------- NIST AES-256 CTR_DRBG (rng.c semantics) ---------------- */
static struct { uint8_t Key[32]; uint8_t V[16]; int reseed_counter; } kat_drbg;

static void kat_incr_v(uint8_t V[16]) {
    int j;
    for (j = 15; j >= 0; j--) {
        if (V[j] == 0xff) V[j] = 0x00;
        else { V[j]++; break; }
    }
}

static void kat_drbg_update(const uint8_t *provided, uint8_t Key[32], uint8_t V[16]) {
    uint8_t temp[48];
    int i;
    for (i = 0; i < 3; i++) {
        kat_incr_v(V);
        kat_aes256_ecb(Key, V, temp + 16 * i);
    }
    if (provided)
        for (i = 0; i < 48; i++) temp[i] ^= provided[i];
    memcpy(Key, temp, 32);
    memcpy(V, temp + 32, 16);
}

static void kat_randombytes_init(const uint8_t entropy[48]) {
    uint8_t seed_material[48];
    memcpy(seed_material, entropy, 48);
    memset(kat_drbg.Key, 0, 32);
    memset(kat_drbg.V, 0, 16);
    kat_drbg_update(seed_material, kat_drbg.Key, kat_drbg.V);
    kat_drbg.reseed_counter = 1;
}

static int kat_randombytes(uint8_t *x, size_t xlen) {
    uint8_t block[16];
    while (xlen > 0) {
        kat_incr_v(kat_drbg.V);
        kat_aes256_ecb(kat_drbg.Key, kat_drbg.V, block);
        if (xlen > 15) { memcpy(x, block, 16); x += 16; xlen -= 16; }
        else { memcpy(x, block, xlen); xlen = 0; }
    }
    kat_drbg_update(NULL, kat_drbg.Key, kat_drbg.V);
    kat_drbg.reseed_counter++;
    return 0;
}

/* ---------------- SHA-256 ---------------- */
typedef struct { uint32_t h[8]; uint8_t buf[64]; size_t n; uint64_t len; } kat_sha256;
static const uint32_t kat_k256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define KAT_ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void kat_sha256_block(kat_sha256 *c, const uint8_t *p) {
    uint32_t w[64], a, b, cc, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = KAT_ROR(w[i - 15], 7) ^ KAT_ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = KAT_ROR(w[i - 2], 17) ^ KAT_ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        t1 = h + (KAT_ROR(e, 6) ^ KAT_ROR(e, 11) ^ KAT_ROR(e, 25)) + ((e & f) ^ (~e & g)) + kat_k256[i] + w[i];
        t2 = (KAT_ROR(a, 2) ^ KAT_ROR(a, 13) ^ KAT_ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}
static void kat_sha256_init(kat_sha256 *c) {
    static const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h, iv, sizeof iv); c->n = 0; c->len = 0;
}
static void kat_sha256_update(kat_sha256 *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    c->len += len;
    while (len > 0) {
        size_t k = 64 - c->n;
        if (k > len) k = len;
        memcpy(c->buf + c->n, p, k);
        c->n += k; p += k; len -= k;
        if (c->n == 64) { kat_sha256_block(c, c->buf); c->n = 0; }
    }
}
static void kat_sha256_final(kat_sha256 *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0, lb[8];
    int i;
    kat_sha256_update(c, &pad, 1);
    while (c->n != 56) kat_sha256_update(c, &z, 1);
    for (i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
    kat_sha256_update(c, lb, 8);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24); out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8); out[4 * i + 3] = (uint8_t)c->h[i];
    }
}

/* "Print" into the hash exactly what NIST's PQCgenKAT_sign.c fprintf()s into the .rsp file */
static void kat_hprintf(kat_sha256 *c, const char *fmt, ...) {
    char line[512];
    int n;
    va_list ap;
    va_start(ap, fmt);
    n = vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    if (n > 0) kat_sha256_update(c, line, (size_t)n);
}
static void kat_hbstr(kat_sha256 *c, const char *label, const uint8_t *a, size_t len) {
    static const char hx[] = "0123456789ABCDEF";
    char buf[1024];
    size_t i, k = 0;
    kat_sha256_update(c, label, strlen(label));
    for (i = 0; i < len; i++) {
        buf[k++] = hx[a[i] >> 4]; buf[k++] = hx[a[i] & 15];
        if (k == sizeof buf) { kat_sha256_update(c, buf, k); k = 0; }
    }
    if (len == 0) { buf[k++] = '0'; buf[k++] = '0'; }
    buf[k++] = '\n';
    kat_sha256_update(c, buf, k);
}
static void kat_hex_digest(const uint8_t d[32], char out[65]) {
    static const char hx[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) { out[2 * i] = hx[d[i] >> 4]; out[2 * i + 1] = hx[d[i] & 15]; }
    out[64] = 0;
}

#endif
