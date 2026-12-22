/* libnewciphers - SHA-2 (FIPS 180-4), SHA-3 and SHAKE (FIPS 202).
 *
 * Own implementation, portable C11. Byte order is handled by explicit loads and stores, so the
 * code is independent of the endianness of the machine. There is no table lookup with a
 * data-dependent index and no data-dependent branch: all branches depend only on lengths,
 * positions and the algorithm identifier, which are public.
 *
 * Optional hardware SHA-224 / SHA-256 compression (nc_hash_sha256_hw.h, -DNC_HASH_HWACCEL):
 * SHA-NI on x86-64, the ARMv8 SHA-256 instructions on AArch64. Each public function asks the
 * shared detection module of nc_common (src/common/nc_cpu.h) once and uses the implementation it
 * selects for all its blocks; the portable sha256_blocks() below is the fallback and the
 * reference. Both keep the chaining value in the same format, so a context may be continued by
 * either. SHA-384 / SHA-512, SHA-3 and SHAKE have the portable code only.
 */
#include <string.h>
#include "nc_hash.h"
#include "nc_hash_internal.h"
#include "nc_cpu.h"

#define PHASE_ABSORB  1
#define PHASE_SQUEEZE 2

/* ------------------------------------------------------------------------------------------
 * Algorithm table
 * ------------------------------------------------------------------------------------------ */
#define FAM_SHA256 1 /* 32-bit words, 64-byte block */
#define FAM_SHA512 2 /* 64-bit words, 128-byte block */
#define FAM_KECCAK 3

typedef struct {
    uint8_t family;
    uint8_t digest; /* digest length, 0 for an XOF */
    uint8_t block;  /* block length / rate */
    uint8_t suffix; /* Keccak: domain separation bits and first padding bit */
} alg_info;

static const alg_info ALGS[12] = {
    {0, 0, 0, 0},
    {FAM_SHA256, 28, 64, 0},     /* SHA-224 */
    {FAM_SHA256, 32, 64, 0},     /* SHA-256 */
    {FAM_SHA512, 48, 128, 0},    /* SHA-384 */
    {FAM_SHA512, 64, 128, 0},    /* SHA-512 */
    {FAM_SHA512, 32, 128, 0},    /* SHA-512/256 */
    {FAM_KECCAK, 28, 144, 0x06}, /* SHA3-224 */
    {FAM_KECCAK, 32, 136, 0x06}, /* SHA3-256 */
    {FAM_KECCAK, 48, 104, 0x06}, /* SHA3-384 */
    {FAM_KECCAK, 64, 72, 0x06},  /* SHA3-512 */
    {FAM_KECCAK, 0, 168, 0x1f},  /* SHAKE128 */
    {FAM_KECCAK, 0, 136, 0x1f},  /* SHAKE256 */
};

/* The identifier is public; returns NULL for an unknown one. */
static const alg_info *alg_lookup(int id)
{
    if (id < 1 || id > 11) return NULL;
    return &ALGS[id];
}

size_t nc_hash_digest_len(nc_hash_id id)
{
    const alg_info *a = alg_lookup((int)id);
    return a ? a->digest : 0;
}

size_t nc_hash_block_len(nc_hash_id id)
{
    const alg_info *a = alg_lookup((int)id);
    return a ? a->block : 0;
}

/* ------------------------------------------------------------------------------------------
 * Byte order helpers
 * ------------------------------------------------------------------------------------------ */
static uint32_t load32_be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store32_be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint64_t load64_be(const uint8_t *p)
{
    return ((uint64_t)load32_be(p) << 32) | (uint64_t)load32_be(p + 4);
}

static void store64_be(uint8_t *p, uint64_t v)
{
    store32_be(p, (uint32_t)(v >> 32));
    store32_be(p + 4, (uint32_t)v);
}

static uint64_t load64_le(const uint8_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

/* ------------------------------------------------------------------------------------------
 * SHA-224 / SHA-256 (FIPS 180-4 sections 4.1.2, 4.2.2, 5.3.2, 5.3.3, 6.2)
 * ------------------------------------------------------------------------------------------ */
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static const uint32_t IV224[8] = {
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
};
static const uint32_t IV256[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

#include "nc_hash_sha256_hw.h" /* after K256: the hardware code reads the round constants */

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

/* Processes nblocks 64-byte blocks. The chaining value lives in the low halves of st[0..7]. */
static void sha256_blocks(uint64_t st[8], const uint8_t *in, size_t nblocks)
{
    uint32_t w[64], v[8], h[8];
    int i;

    for (i = 0; i < 8; i++) h[i] = (uint32_t)st[i];
    while (nblocks--) {
        for (i = 0; i < 16; i++) w[i] = load32_be(in + 4 * i);
        for (i = 16; i < 64; i++) {
            uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        for (i = 0; i < 8; i++) v[i] = h[i];
        for (i = 0; i < 64; i++) {
            uint32_t s1 = ROR32(v[4], 6) ^ ROR32(v[4], 11) ^ ROR32(v[4], 25);
            uint32_t ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
            uint32_t t1 = v[7] + s1 + ch + K256[i] + w[i];
            uint32_t s0 = ROR32(v[0], 2) ^ ROR32(v[0], 13) ^ ROR32(v[0], 22);
            uint32_t maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            uint32_t t2 = s0 + maj;
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3] + t1;
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1 + t2;
        }
        for (i = 0; i < 8; i++) h[i] += v[i];
        in += 64;
    }
    for (i = 0; i < 8; i++) st[i] = h[i];
    nc_memzero(w, sizeof w);
    nc_memzero(v, sizeof v);
    nc_memzero(h, sizeof h);
}

/* ------------------------------------------------------------------------------------------
 * SHA-384 / SHA-512 / SHA-512/256 (FIPS 180-4 sections 4.1.3, 4.2.3, 5.3.4-5.3.6, 6.4-6.7)
 * ------------------------------------------------------------------------------------------ */
static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static const uint64_t IV384[8] = {
    0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
    0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
};
static const uint64_t IV512[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};
/* FIPS 180-4 section 5.3.6.2 */
static const uint64_t IV512_256[8] = {
    0x22312194fc2bf72cULL, 0x9f555fa3c84c64c2ULL, 0x2393b86b6f53b151ULL, 0x963877195940eabdULL,
    0x96283ee2a88effe3ULL, 0xbe5e1e2553863992ULL, 0x2b0199fc2c85b8aaULL, 0x0eb72ddc81c52ca2ULL,
};

#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static void sha512_blocks(uint64_t h[8], const uint8_t *in, size_t nblocks)
{
    uint64_t w[80], v[8];
    int i;

    while (nblocks--) {
        for (i = 0; i < 16; i++) w[i] = load64_be(in + 8 * i);
        for (i = 16; i < 80; i++) {
            uint64_t s0 = ROR64(w[i - 15], 1) ^ ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
            uint64_t s1 = ROR64(w[i - 2], 19) ^ ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        for (i = 0; i < 8; i++) v[i] = h[i];
        for (i = 0; i < 80; i++) {
            uint64_t s1 = ROR64(v[4], 14) ^ ROR64(v[4], 18) ^ ROR64(v[4], 41);
            uint64_t ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
            uint64_t t1 = v[7] + s1 + ch + K512[i] + w[i];
            uint64_t s0 = ROR64(v[0], 28) ^ ROR64(v[0], 34) ^ ROR64(v[0], 39);
            uint64_t maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            uint64_t t2 = s0 + maj;
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3] + t1;
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1 + t2;
        }
        for (i = 0; i < 8; i++) h[i] += v[i];
        in += 128;
    }
    nc_memzero(w, sizeof w);
    nc_memzero(v, sizeof v);
}

/* ---- Selection of the SHA-256 compression ----
 * Asked once per public function (update, final) and kept for all blocks of that call; never
 * cached across calls, so the test mask of nc_cpu takes effect at the next call. */
#if defined(SHA256_HW)
static int sha256_use_hw(void)
{
    return nc_cpu_has(SHA256_HW_NEED);
}

static void sha256_blocks_hw(uint64_t st[8], const uint8_t *in, size_t nblocks)
{
    uint32_t h[8];
    int i;
    for (i = 0; i < 8; i++) h[i] = (uint32_t)st[i];
    sha256_hw_blocks(h, in, nblocks);
    for (i = 0; i < 8; i++) st[i] = h[i];
    nc_memzero(h, sizeof h);
}
#else
static int sha256_use_hw(void) { return 0; }
#endif

uint32_t nc_hash_internal_sha256_hw_need(void)
{
#if defined(SHA256_HW)
    return SHA256_HW_NEED;
#else
    return 0;
#endif
}

int nc_hash_internal_sha256_hw_selected(void)
{
    return sha256_use_hw();
}

const char *nc_hash_internal_sha256_hw_name(void)
{
#if defined(SHA256_HW)
    return SHA256_HW_NAME;
#else
    return "none";
#endif
}

/* The hardware compression for the library's other SHA-256 code (the vendored SHA-256 of
 * slhdsa-c, src/slhdsa/upstream/sha2_256.c): the same selection and the same machine code
 * (sha256_hw_blocks, the function hash_hw_disasm audits) as nc_hash itself. */
int nc_hash_internal_sha256_hw_compress(uint32_t h[8], const uint8_t *in, size_t nblocks)
{
#if defined(SHA256_HW)
    if (!sha256_use_hw()) return 0;
    sha256_hw_blocks(h, in, nblocks);
    return 1;
#else
    (void)h;
    (void)in;
    (void)nblocks;
    return 0;
#endif
}

/* ---- Merkle-Damgaard buffering shared by both SHA-2 families ---- */
static void sha2_blocks(const alg_info *a, int hw, uint64_t st[8], const uint8_t *in, size_t nblocks)
{
    if (a->family != FAM_SHA256) {
        sha512_blocks(st, in, nblocks);
        return;
    }
#if defined(SHA256_HW)
    if (hw) {
        sha256_blocks_hw(st, in, nblocks);
        return;
    }
#else
    (void)hw;
#endif
    sha256_blocks(st, in, nblocks);
}

static void sha2_update(const alg_info *a, nc_hash_ctx *ctx, const uint8_t *in, size_t inlen)
{
    const size_t block = a->block;
    const int hw = a->family == FAM_SHA256 && sha256_use_hw();
    uint64_t lo = ctx->nlo + (uint64_t)inlen;

    ctx->nhi += (lo < ctx->nlo); /* carry of the public length counter */
    ctx->nlo = lo;
    if (ctx->pos > 0) {
        size_t n = block - ctx->pos;
        if (n > inlen) n = inlen;
        memcpy(ctx->buf + ctx->pos, in, n);
        ctx->pos += (uint32_t)n;
        in += n;
        inlen -= n;
        if (ctx->pos < block) return;
        sha2_blocks(a, hw, ctx->st, ctx->buf, 1);
        ctx->pos = 0;
    }
    if (inlen >= block) {
        size_t nb = inlen / block;
        sha2_blocks(a, hw, ctx->st, in, nb);
        in += nb * block;
        inlen -= nb * block;
    }
    if (inlen > 0) {
        memcpy(ctx->buf, in, inlen);
        ctx->pos = (uint32_t)inlen;
    }
}

static void sha2_final(const alg_info *a, nc_hash_ctx *ctx, uint8_t *out)
{
    const size_t block = a->block;
    const size_t lenbytes = block / 8; /* 8 or 16 bytes of bit length */
    const int hw = a->family == FAM_SHA256 && sha256_use_hw();
    uint8_t full[64];
    uint64_t bits_hi = (ctx->nhi << 3) | (ctx->nlo >> 61);
    uint64_t bits_lo = ctx->nlo << 3;
    size_t pos = ctx->pos;
    int i;

    ctx->buf[pos++] = 0x80;
    if (pos + lenbytes > block) {
        memset(ctx->buf + pos, 0, block - pos);
        sha2_blocks(a, hw, ctx->st, ctx->buf, 1);
        pos = 0;
    }
    memset(ctx->buf + pos, 0, block - pos);
    if (lenbytes == 16) store64_be(ctx->buf + block - 16, bits_hi);
    store64_be(ctx->buf + block - 8, bits_lo);
    sha2_blocks(a, hw, ctx->st, ctx->buf, 1);

    if (a->family == FAM_SHA256) {
        for (i = 0; i < 8; i++) store32_be(full + 4 * i, (uint32_t)ctx->st[i]);
    } else {
        for (i = 0; i < 8; i++) store64_be(full + 8 * i, ctx->st[i]);
    }
    memcpy(out, full, a->digest);
    nc_memzero(full, sizeof full);
}

/* ------------------------------------------------------------------------------------------
 * Keccak-f[1600] and the sponge (FIPS 202 sections 3 and 4)
 * ------------------------------------------------------------------------------------------ */
static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};
/* rho offsets and pi destinations, in the order of the pi cycle starting at lane 1 */
static const uint8_t KECCAK_ROT[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                                       27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};
static const uint8_t KECCAK_PI[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                                      15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};

#define ROL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static void keccak_f1600(uint64_t s[25])
{
    uint64_t c[5], t, d;
    int round, i, j;

    for (round = 0; round < 24; round++) {
        /* theta */
        for (i = 0; i < 5; i++) c[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        for (i = 0; i < 5; i++) {
            d = c[(i + 4) % 5] ^ ROL64(c[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5) s[j + i] ^= d;
        }
        /* rho and pi */
        t = s[1];
        for (i = 0; i < 24; i++) {
            j = KECCAK_PI[i];
            d = s[j];
            s[j] = ROL64(t, KECCAK_ROT[i]);
            t = d;
        }
        /* chi */
        for (j = 0; j < 25; j += 5) {
            for (i = 0; i < 5; i++) c[i] = s[j + i];
            for (i = 0; i < 5; i++) s[j + i] = c[i] ^ (~c[(i + 1) % 5] & c[(i + 2) % 5]);
        }
        /* iota */
        s[0] ^= KECCAK_RC[round];
    }
    nc_memzero(c, sizeof c);
}

static void keccak_absorb(const alg_info *a, nc_hash_ctx *ctx, const uint8_t *in, size_t inlen)
{
    const uint32_t rate = a->block; /* a multiple of 8 */
    uint32_t pos = ctx->pos;

    while (inlen > 0) {
        if ((pos & 7) == 0 && inlen >= 8) {
            ctx->st[pos >> 3] ^= load64_le(in);
            in += 8;
            inlen -= 8;
            pos += 8;
        } else {
            ctx->st[pos >> 3] ^= (uint64_t)*in << (8 * (pos & 7));
            in++;
            inlen--;
            pos++;
        }
        if (pos == rate) {
            keccak_f1600(ctx->st);
            pos = 0;
        }
    }
    ctx->pos = pos;
}

/* Padding (pad10*1 with the domain suffix). The permutation runs lazily in keccak_squeeze. */
static void keccak_finish(const alg_info *a, nc_hash_ctx *ctx)
{
    const uint32_t rate = a->block;

    ctx->st[ctx->pos >> 3] ^= (uint64_t)a->suffix << (8 * (ctx->pos & 7));
    ctx->st[(rate - 1) >> 3] ^= (uint64_t)0x80 << (8 * ((rate - 1) & 7));
    ctx->pos = rate;
    ctx->phase = PHASE_SQUEEZE;
}

static void keccak_squeeze(const alg_info *a, nc_hash_ctx *ctx, uint8_t *out, size_t outlen)
{
    const uint32_t rate = a->block;
    uint32_t pos = ctx->pos;

    while (outlen > 0) {
        if (pos == rate) {
            keccak_f1600(ctx->st);
            pos = 0;
        }
        *out++ = (uint8_t)(ctx->st[pos >> 3] >> (8 * (pos & 7)));
        pos++;
        outlen--;
    }
    ctx->pos = pos;
}

/* ------------------------------------------------------------------------------------------
 * Public incremental interface
 * ------------------------------------------------------------------------------------------ */
int nc_hash_init(nc_hash_ctx *ctx, nc_hash_id id)
{
    const alg_info *a = alg_lookup((int)id);
    int i;

    if (ctx == NULL) return NC_ERR;
    memset(ctx, 0, sizeof *ctx);
    if (a == NULL) return NC_ERR; /* ctx stays wiped, so later calls fail */
    switch ((int)id) {
    case NC_HASH_SHA224:
        for (i = 0; i < 8; i++) ctx->st[i] = IV224[i];
        break;
    case NC_HASH_SHA256:
        for (i = 0; i < 8; i++) ctx->st[i] = IV256[i];
        break;
    case NC_HASH_SHA384:
        for (i = 0; i < 8; i++) ctx->st[i] = IV384[i];
        break;
    case NC_HASH_SHA512:
        for (i = 0; i < 8; i++) ctx->st[i] = IV512[i];
        break;
    case NC_HASH_SHA512_256:
        for (i = 0; i < 8; i++) ctx->st[i] = IV512_256[i];
        break;
    default: /* Keccak: all-zero state */
        break;
    }
    ctx->id = (uint8_t)id;
    ctx->phase = PHASE_ABSORB;
    return NC_OK;
}

/* Returns the algorithm of an initialised context, NULL for a wiped or damaged one. */
static const alg_info *ctx_alg(const nc_hash_ctx *ctx)
{
    const alg_info *a;

    if (ctx == NULL) return NULL;
    a = alg_lookup(ctx->id);
    if (a == NULL) return NULL;
    if (ctx->phase != PHASE_ABSORB && ctx->phase != PHASE_SQUEEZE) return NULL;
    if (ctx->phase == PHASE_SQUEEZE && (a->family != FAM_KECCAK || ctx->pos > a->block)) return NULL;
    if (ctx->phase == PHASE_ABSORB && ctx->pos >= a->block) return NULL;
    return a;
}

int nc_hash_update(nc_hash_ctx *ctx, const uint8_t *in, size_t inlen)
{
    const alg_info *a = ctx_alg(ctx);

    if (a == NULL || ctx->phase != PHASE_ABSORB) return NC_ERR;
    if (inlen == 0) return NC_OK;
    if (in == NULL) return NC_ERR;
    if (a->family == FAM_KECCAK)
        keccak_absorb(a, ctx, in, inlen);
    else
        sha2_update(a, ctx, in, inlen);
    return NC_OK;
}

int nc_hash_final(nc_hash_ctx *ctx, uint8_t *out)
{
    const alg_info *a = ctx_alg(ctx);

    if (a == NULL || ctx->phase != PHASE_ABSORB || a->digest == 0 || out == NULL) return NC_ERR;
    if (a->family == FAM_KECCAK) {
        keccak_finish(a, ctx);
        keccak_squeeze(a, ctx, out, a->digest);
    } else {
        sha2_final(a, ctx, out);
    }
    nc_memzero(ctx, sizeof *ctx);
    return NC_OK;
}

int nc_hash_squeeze(nc_hash_ctx *ctx, uint8_t *out, size_t outlen)
{
    const alg_info *a = ctx_alg(ctx);

    if (a == NULL || a->digest != 0 || a->family != FAM_KECCAK) return NC_ERR;
    if (out == NULL && outlen != 0) return NC_ERR;
    if (ctx->phase == PHASE_ABSORB) keccak_finish(a, ctx);
    keccak_squeeze(a, ctx, out, outlen);
    return NC_OK;
}

int nc_hash_copy(nc_hash_ctx *dst, const nc_hash_ctx *src)
{
    if (dst == NULL || ctx_alg(src) == NULL) return NC_ERR;
    if (dst != src) memcpy(dst, src, sizeof *dst);
    return NC_OK;
}

void nc_hash_clear(nc_hash_ctx *ctx)
{
    if (ctx != NULL) nc_memzero(ctx, sizeof *ctx);
}

/* ------------------------------------------------------------------------------------------
 * One-shot functions
 * ------------------------------------------------------------------------------------------ */
int nc_hash_digest(nc_hash_id id, uint8_t *out, const uint8_t *in, size_t inlen)
{
    nc_hash_ctx ctx;
    int r;

    if (out == NULL || (in == NULL && inlen != 0) || nc_hash_digest_len(id) == 0) return NC_ERR;
    r = nc_hash_init(&ctx, id);
    if (r == NC_OK) r = nc_hash_update(&ctx, in, inlen);
    if (r == NC_OK) r = nc_hash_final(&ctx, out);
    nc_hash_clear(&ctx);
    return r;
}

int nc_hash_xof(nc_hash_id id, uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    nc_hash_ctx ctx;
    int r;

    if ((out == NULL && outlen != 0) || (in == NULL && inlen != 0)) return NC_ERR;
    if (nc_hash_block_len(id) == 0 || nc_hash_digest_len(id) != 0) return NC_ERR;
    r = nc_hash_init(&ctx, id);
    if (r == NC_OK) r = nc_hash_update(&ctx, in, inlen);
    if (r == NC_OK) r = nc_hash_squeeze(&ctx, out, outlen);
    nc_hash_clear(&ctx);
    return r;
}

#define NC_HASH_ONESHOT(name, ID)                                                              int nc_hash_##name(uint8_t out[ID##_BYTES], const uint8_t *in, size_t inlen)               {                                                                                              return nc_hash_digest(ID, out, in, inlen);                                             }

NC_HASH_ONESHOT(sha224, NC_HASH_SHA224)
NC_HASH_ONESHOT(sha256, NC_HASH_SHA256)
NC_HASH_ONESHOT(sha384, NC_HASH_SHA384)
NC_HASH_ONESHOT(sha512, NC_HASH_SHA512)
NC_HASH_ONESHOT(sha512_256, NC_HASH_SHA512_256)
NC_HASH_ONESHOT(sha3_224, NC_HASH_SHA3_224)
NC_HASH_ONESHOT(sha3_256, NC_HASH_SHA3_256)
NC_HASH_ONESHOT(sha3_384, NC_HASH_SHA3_384)
NC_HASH_ONESHOT(sha3_512, NC_HASH_SHA3_512)

int nc_hash_shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    return nc_hash_xof(NC_HASH_SHAKE128, out, outlen, in, inlen);
}

int nc_hash_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    return nc_hash_xof(NC_HASH_SHAKE256, out, outlen, in, inlen);
}
