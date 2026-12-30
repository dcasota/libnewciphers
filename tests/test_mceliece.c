/* libnewciphers - Classic McEliece tests. One parameter set per run:
 *
 *     test_mceliece <set> [<records>]        set: 348864, 348864f, ..., 8192128f
 *
 * ctest runs one test per set (mceliece_<set>, src/mceliece/CMakeLists.txt) from the directory
 * tests/kat/mceliece, so that ctest -j spreads the slow key generations over the processors.
 *  1. KAT: the official known answers of the round-4 submission (mceliece-kat-20221023.tar.gz,
 *     KAT/kem/mceliece<set>/kat_kem.rsp, 10 records per set). The repository keeps
 *     kat_<set>.txt (tests/kat/mceliece/README.md): seed, ct and ss copied, pk and sk as
 *     SHA-256 digests, and the SHA-256 of the whole .rsp. The NIST AES-256 CTR_DRBG (below,
 *     test code) is installed with nc_randombytes_set_hook(); every record is regenerated and
 *     compared field by field, decaps must return ss, and when all records ran the SHA-256 of
 *     the regenerated .rsp text must equal the digest of the official file. <records> limits
 *     the run to the first records (the full-file digest is then not compared).
 *     Without <records>, the environment variable NC_MCELIECE_KAT_RECORDS gives the number;
 *     without either, all records run.
 *  2. Round trip with the system RNG; a modified ciphertext and a modified secret key must
 *     give another shared secret with return value 0 (implicit rejection).
 *  3. RNG failure: keypair fails if its one RNG call fails; encaps fails if any of its RNG
 *     calls fails (also after rejected draws); nothing is written in either case.
 *  4. mceliece6960119{,f} only: a public key or ciphertext with a padding bit set is refused
 *     and the outputs are zero.
 *  5. Allocation failure (GNU ld only, -Wl,--wrap=malloc): keypair fails and writes nothing.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nc_mceliece.h"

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

static void sha256_bytes(const uint8_t *p, size_t n, char hex[65]) {
    sha256_ctx c;
    uint8_t d[32];
    int i;
    sha256_init(&c);
    sha256_update(&c, p, n);
    sha256_final(&c, d);
    for (i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", d[i]);
}

/* ======================= parameter sets ======================= */
typedef struct {
    const char *name;
    size_t pklen, sklen, ctlen;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*encaps)(uint8_t *, uint8_t *, const uint8_t *);
    int (*decaps)(uint8_t *, const uint8_t *, const uint8_t *);
    unsigned pk_pad_bits, ct_pad_bits; /* unused bits at the end of a pk row / of the ct */
    size_t pk_row_bytes;
} ps_t;

#define PS(n, N, pkpad, ctpad, row)                                                            \
    {#n, NC_MCELIECE_##N##_PUBLICKEYBYTES, NC_MCELIECE_##N##_SECRETKEYBYTES,                   \
     NC_MCELIECE_##N##_CIPHERTEXTBYTES, nc_mceliece_##n##_keypair, nc_mceliece_##n##_encaps, \
     nc_mceliece_##n##_decaps, pkpad, ctpad, row}
/* Padding (specification, "Encoding"): only mceliece6960119 has mt = 1547 (not a multiple of
 * 8: 5 unused bits in the last ciphertext byte) and k = 5413 (3 unused bits per row). */
static const ps_t sets[] = {
    PS(348864, 348864, 0, 0, 340),       PS(348864f, 348864F, 0, 0, 340),
    PS(460896, 460896, 0, 0, 420),       PS(460896f, 460896F, 0, 0, 420),
    PS(6688128, 6688128, 0, 0, 628),     PS(6688128f, 6688128F, 0, 0, 628),
    PS(6960119, 6960119, 3, 5, 677),     PS(6960119f, 6960119F, 3, 5, 677),
    PS(8192128, 8192128, 0, 0, 816),     PS(8192128f, 8192128F, 0, 0, 816),
};

#define SS_BYTES 32
#define MAXCT 208
static uint8_t *pk, *pk2, *sk, *sk2;
static uint8_t ct[MAXCT], ct2[MAXCT], ss[SS_BYTES], ss2[SS_BYTES];

/* ======================= digest file kat_<set>.txt ======================= */
#define MAXREC 10
typedef struct {
    char rsp_sha256[65];
    long records;
    uint8_t seed[MAXREC][48], ct[MAXREC][MAXCT], ss[MAXREC][SS_BYTES];
    char pk_sha256[MAXREC][65], sk_sha256[MAXREC][65];
} katfile_t;
static katfile_t kf;

static int hexval(int ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}
static int unhex(const char *s, uint8_t *out, size_t n) {
    size_t i;
    if (strspn(s, "0123456789abcdefABCDEF") != 2 * n || (s[2 * n] != '\0' && s[2 * n] != '\n')) return -1;
    for (i = 0; i < n; i++) out[i] = (uint8_t)(hexval(s[2 * i]) << 4 | hexval(s[2 * i + 1]));
    return 0;
}
static int lowhex64(const char *s, char out[65]) {
    if (strspn(s, "0123456789abcdef") != 64 || (s[64] != '\0' && s[64] != '\n')) return -1;
    memcpy(out, s, 64);
    out[64] = 0;
    return 0;
}

/* Strict reader of the format of tests/kat/mceliece/tools/digest_rsp.py. */
static int read_katfile(const ps_t *p) {
    char path[64], line[1024], head[64];
    FILE *f;
    long i;
    int ok = 1;
    snprintf(path, sizeof path, "kat_%s.txt", p->name);
    snprintf(head, sizeof head, "# kem/mceliece%s\n", p->name);
    f = fopen(path, "r");
    if (f == NULL) return -1;
#define NEXT(prefix) (fgets(line, sizeof line, f) != NULL && strncmp(line, prefix, strlen(prefix)) == 0)
#define VAL(prefix) (line + strlen(prefix))
    ok &= fgets(line, sizeof line, f) != NULL && strcmp(line, head) == 0;
    ok &= NEXT("rsp_sha256 = ") && lowhex64(VAL("rsp_sha256 = "), kf.rsp_sha256) == 0;
    ok &= NEXT("rsp_bytes = ");
    ok &= NEXT("records = ");
    if (ok) {
        kf.records = strtol(VAL("records = "), NULL, 10);
        ok &= kf.records >= 1 && kf.records <= MAXREC;
    }
    for (i = 0; ok && i < kf.records; i++) {
        char want[32];
        snprintf(want, sizeof want, "count = %ld\n", i);
        ok &= fgets(line, sizeof line, f) != NULL && strcmp(line, want) == 0;
        ok &= NEXT("seed = ") && unhex(VAL("seed = "), kf.seed[i], 48) == 0;
        ok &= NEXT("pk_sha256 = ") && lowhex64(VAL("pk_sha256 = "), kf.pk_sha256[i]) == 0;
        ok &= NEXT("sk_sha256 = ") && lowhex64(VAL("sk_sha256 = "), kf.sk_sha256[i]) == 0;
        ok &= NEXT("ct = ") && unhex(VAL("ct = "), kf.ct[i], p->ctlen) == 0;
        ok &= NEXT("ss = ") && unhex(VAL("ss = "), kf.ss[i], SS_BYTES) == 0;
    }
    ok &= fgets(line, sizeof line, f) == NULL; /* nothing after the last record */
#undef NEXT
#undef VAL
    fclose(f);
    return ok ? 0 : -1;
}

/* ======================= 1. KAT ======================= */
static void kat(const ps_t *p, long nrec) {
    uint8_t entropy[48], seeds[MAXREC][48];
    sha256_ctx h;
    uint8_t dig[32];
    char hex[65], buf[64];
    long i;

    if (read_katfile(p) != 0) {
        CHECK(0, "%s: cannot read kat_%s.txt (run from tests/kat/mceliece)", p->name, p->name);
        return;
    }
    if (nrec <= 0 || nrec > kf.records) nrec = kf.records;
    for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    drbg_init(entropy);
    for (i = 0; i < kf.records; i++) drbg_randombytes(seeds[i], 48);

    sha256_init(&h);
    snprintf(buf, sizeof buf, "# kem/mceliece%s\n\n", p->name);
    sha_str(&h, buf);
    for (i = 0; i < nrec; i++) {
        CHECK(memcmp(seeds[i], kf.seed[i], 48) == 0, "%s KAT %ld: seed mismatch", p->name, i);
        drbg_init(seeds[i]);
        nc_randombytes_set_hook(drbg_randombytes);
        CHECK(p->keypair(pk, sk) == 0, "%s KAT %ld: keypair", p->name, i);
        CHECK(p->encaps(ct, ss, pk) == 0, "%s KAT %ld: encaps", p->name, i);
        nc_randombytes_set_hook(NULL);
        CHECK(p->decaps(ss2, ct, sk) == 0 && memcmp(ss, ss2, SS_BYTES) == 0, "%s KAT %ld: decaps", p->name, i);
        sha256_bytes(pk, p->pklen, hex);
        CHECK(strcmp(hex, kf.pk_sha256[i]) == 0, "%s KAT %ld: pk mismatch", p->name, i);
        sha256_bytes(sk, p->sklen, hex);
        CHECK(strcmp(hex, kf.sk_sha256[i]) == 0, "%s KAT %ld: sk mismatch", p->name, i);
        CHECK(memcmp(ct, kf.ct[i], p->ctlen) == 0, "%s KAT %ld: ct mismatch", p->name, i);
        CHECK(memcmp(ss, kf.ss[i], SS_BYTES) == 0, "%s KAT %ld: ss mismatch", p->name, i);
        snprintf(buf, sizeof buf, "count = %ld\n", i);
        sha_str(&h, buf);
        sha_bstr(&h, "seed = ", seeds[i], 48);
        sha_bstr(&h, "pk = ", pk, p->pklen);
        sha_bstr(&h, "sk = ", sk, p->sklen);
        sha_bstr(&h, "ct = ", ct, p->ctlen);
        sha_bstr(&h, "ss = ", ss, SS_BYTES);
        sha_str(&h, "\n");
    }
    if (nrec == kf.records) {
        sha256_final(&h, dig);
        for (i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", dig[i]);
        CHECK(strcmp(hex, kf.rsp_sha256) == 0, "%s KAT: SHA-256 of the regenerated .rsp %s != official %s",
              p->name, hex, kf.rsp_sha256);
        printf("%s KAT: %ld of %ld records compared field by field, SHA-256 of the whole .rsp compared\n",
               p->name, nrec, kf.records);
    } else {
        printf("%s KAT: %ld of %ld records compared field by field (whole-file digest not compared)\n",
               p->name, nrec, kf.records);
    }
}

/* ======================= 2. round trip, implicit rejection ======================= */
static void roundtrip(const ps_t *p) {
    CHECK(p->keypair(pk, sk) == 0, "%s keypair", p->name);
    CHECK(p->encaps(ct, ss, pk) == 0, "%s encaps", p->name);
    CHECK(p->decaps(ss2, ct, sk) == 0 && memcmp(ss, ss2, SS_BYTES) == 0, "%s round trip", p->name);
    /* a modified ciphertext (bit 0 of byte 0 is never padding): implicit rejection */
    ct[0] ^= 0x01;
    CHECK(p->decaps(ss2, ct, sk) == 0, "%s decaps(modified ct) returned an error", p->name);
    CHECK(memcmp(ss, ss2, SS_BYTES) != 0, "%s modified ciphertext gave the same ss", p->name);
    ct[0] ^= 0x01;
    /* a modified Goppa polynomial (sk byte 40 is the first byte of g): decoding fails */
    sk[40] ^= 0x01;
    CHECK(p->decaps(ss2, ct, sk) == 0, "%s decaps(modified sk) returned an error", p->name);
    CHECK(memcmp(ss, ss2, SS_BYTES) != 0, "%s modified secret key gave the same ss", p->name);
    sk[40] ^= 0x01;
    /* a ciphertext encapsulated to another key: implicit rejection, deterministic */
    CHECK(p->encaps(ct2, ss2, pk2) == 0, "%s encaps(pk2)", p->name);
    {
        uint8_t r1[SS_BYTES], r2[SS_BYTES];
        CHECK(p->decaps(r1, ct2, sk) == 0 && p->decaps(r2, ct2, sk) == 0, "%s decaps(foreign ct)", p->name);
        CHECK(memcmp(r1, r2, SS_BYTES) == 0, "%s implicit rejection is not deterministic", p->name);
        CHECK(memcmp(r1, ss2, SS_BYTES) != 0, "%s foreign ciphertext decapsulated to its key", p->name);
    }
}

/* ======================= 3. RNG failure ======================= */
static int rng_calls_until_failure, rng_calls;
static int failing_randombytes(uint8_t *x, size_t xlen) {
    rng_calls++;
    if (rng_calls_until_failure == 0) return -1;
    rng_calls_until_failure--;
    /* all-zero bytes: in encaps every error position is 0, a collision, so the draw is
     * rejected and the next RNG call follows */
    memset(x, 0, xlen);
    return 0;
}

static int all_zero(const uint8_t *a, size_t n) {
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < n; i++) acc |= a[i];
    return acc == 0;
}

static void rng_failure(const ps_t *p) {
    int allowed;
    memset(pk2, 0, p->pklen);
    memset(sk2, 0, p->sklen);
    rng_calls_until_failure = 0;
    rng_calls = 0;
    nc_randombytes_set_hook(failing_randombytes);
    CHECK(p->keypair(pk2, sk2) != 0, "%s keypair succeeded although the RNG failed", p->name);
    nc_randombytes_set_hook(NULL);
    CHECK(rng_calls == 1, "%s keypair made %d RNG calls before failing", p->name, rng_calls);
    CHECK(all_zero(pk2, p->pklen) && all_zero(sk2, p->sklen), "%s keypair wrote output although the RNG failed",
          p->name);
    for (allowed = 0; allowed < 3; allowed++) {
        memset(ct2, 0, sizeof ct2);
        memset(ss2, 0, sizeof ss2);
        rng_calls_until_failure = allowed;
        rng_calls = 0;
        nc_randombytes_set_hook(failing_randombytes);
        CHECK(p->encaps(ct2, ss2, pk) != 0, "%s encaps succeeded although RNG call %d failed", p->name, allowed + 1);
        nc_randombytes_set_hook(NULL);
        CHECK(rng_calls == allowed + 1, "%s encaps made %d RNG calls, expected %d", p->name, rng_calls, allowed + 1);
        CHECK(all_zero(ct2, sizeof ct2) && all_zero(ss2, sizeof ss2),
              "%s encaps wrote output although RNG call %d failed", p->name, allowed + 1);
    }
}

/* ======================= 4. padding (6960119 only) ======================= */
static void padding(const ps_t *p) {
    size_t row;
    if (p->ct_pad_bits == 0) return;
    /* the top bit of the last byte of the ciphertext is padding */
    memcpy(ct2, ct, p->ctlen);
    ct2[p->ctlen - 1] ^= 0x80;
    memset(ss2, 0xAA, sizeof ss2);
    CHECK(p->decaps(ss2, ct2, sk) != 0, "%s decaps accepted a ciphertext with a padding bit set", p->name);
    CHECK(all_zero(ss2, SS_BYTES), "%s decaps left output after refusing the ciphertext", p->name);
    /* the top bit of the last byte of row 7 of the public key is padding */
    row = 7;
    memcpy(pk2, pk, p->pklen);
    pk2[row * p->pk_row_bytes + p->pk_row_bytes - 1] ^= 0x80;
    memset(ct2, 0xAA, sizeof ct2);
    memset(ss2, 0xAA, sizeof ss2);
    CHECK(p->encaps(ct2, ss2, pk2) != 0, "%s encaps accepted a public key with a padding bit set", p->name);
    CHECK(all_zero(ct2, p->ctlen) && all_zero(ss2, SS_BYTES), "%s encaps left output after refusing the key",
          p->name);
}

/* ======================= 5. allocation failure ======================= */
#if defined(NC_MCELIECE_TEST_WRAP_MALLOC)
void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n);
static int fail_next_malloc;
void *__wrap_malloc(size_t n) {
    if (fail_next_malloc) {
        fail_next_malloc = 0;
        return NULL;
    }
    return __real_malloc(n);
}
static void alloc_failure(const ps_t *p) {
    memset(pk2, 0, p->pklen);
    memset(sk2, 0, p->sklen);
    fail_next_malloc = 1;
    CHECK(p->keypair(pk2, sk2) != 0, "%s keypair succeeded although malloc failed", p->name);
    CHECK(fail_next_malloc == 0, "%s keypair made no allocation", p->name);
    fail_next_malloc = 0;
    CHECK(all_zero(pk2, p->pklen) && all_zero(sk2, p->sklen), "%s keypair wrote output although malloc failed",
          p->name);
    printf("%s allocation failure: checked\n", p->name);
}
#else
static void alloc_failure(const ps_t *p) {
    printf("%s allocation failure: not checked (needs GNU ld --wrap)\n", p->name);
}
#endif

int main(int argc, char **argv) {
    const ps_t *p = NULL;
    long nrec = 0;
    size_t i;
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: test_mceliece <set> [<records>]\n");
        return 2;
    }
    for (i = 0; i < sizeof sets / sizeof sets[0]; i++)
        if (strcmp(argv[1], sets[i].name) == 0) p = &sets[i];
    if (p == NULL) {
        fprintf(stderr, "unknown parameter set %s\n", argv[1]);
        return 2;
    }
    if (argc == 3) {
        nrec = strtol(argv[2], NULL, 10);
    } else {
        /* the sanitizer jobs of CI set this to run fewer records (docs/CI.md) */
        const char *env = getenv("NC_MCELIECE_KAT_RECORDS");
        if (env != NULL && *env != '\0') nrec = strtol(env, NULL, 10);
    }
    { /* AES-256 self-test: FIPS-197 C.3 */
        uint8_t k[32], pt[16], out[16];
        static const uint8_t expct[16] = {0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,
                                          0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89};
        for (i = 0; i < 32; i++) k[i] = (uint8_t)i;
        for (i = 0; i < 16; i++) pt[i] = (uint8_t)(i * 0x11);
        aes256_ecb(k, pt, out);
        CHECK(memcmp(out, expct, 16) == 0, "AES-256 self-test failed");
    }
    pk = malloc(p->pklen);
    pk2 = malloc(p->pklen);
    sk = malloc(p->sklen);
    sk2 = malloc(p->sklen);
    if (!pk || !pk2 || !sk || !sk2) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    kat(p, nrec);
    /* the last KAT key pair is the "other" key of the round trip */
    memcpy(pk2, pk, p->pklen);
    roundtrip(p);
    padding(p);
    rng_failure(p);
    alloc_failure(p);
    free(pk);
    free(pk2);
    free(sk);
    free(sk2);
    if (g_fail) {
        printf("mceliece%s: %d FAILURES\n", p->name, g_fail);
        return 1;
    }
    printf("mceliece%s: all tests passed\n", p->name);
    return 0;
}
