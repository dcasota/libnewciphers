/* libnewciphers - FAEST tests
 *  1. round trip keygen/sign/verify for every parameter set, plus tampered message/signature,
 *     wrong lengths, wrong public key
 *  2. API: sign_with_randomness (deterministic), validate_keypair, RNG failure, NULL arguments
 *  3. KAT: regenerate the first KAT_N records of the official round-3 PQCsignKAT_faest_*.rsp
 *     (NIST AES-256 CTR_DRBG, portable AES in this file - no OpenSSL) and compare them byte for
 *     byte, i.e. field by field, with tests/kat/faest/PQCsignKAT_faest_<ps>.rsp. Those files are
 *     the first KAT_N records of the official files (FAEST_round3.zip from csrc.nist.gov,
 *     KAT/faest_<ps>/PQCsignKAT_faest_<ps>.rsp); their SHA-256 is checked too.
 *     With NC_FULL_KAT=1 in the environment all 100 records of every official file are
 *     regenerated and compared by SHA-256 with the official file.
 *  4. Allocation failure (GNU ld only): every heap allocation of sign and verify is made to
 *     fail in turn; the call must return an error, wipe its output and leak nothing.
 *  5. Implementations. The library selects its AES code, its XOR / transpose helpers and its
 *     field arithmetic backend at run time. 1 to 4 run with that selection, and the test
 *     prints it. Then every other implementation that this build contains and this processor
 *     can run is forced in turn (src/faest/nc_faest_internal.h) and has to reproduce the same
 *     known-answer records byte for byte: the portable C code (u64 fields, C AES or Windows
 *     CNG), and every instruction set level below the one the processor has.
 *     With NC_FAEST_REQUIRE_HW=1 in the environment (the release workflow sets it) the test
 *     fails if the library did not select hardware AES on x86-64 or AArch64, so a broken
 *     detection cannot hide behind the (correct, but far slower) portable code.
 *  6. Reduced run. If the library's OWN selection is upstream's C AES (a build with
 *     -DNC_FAEST_HWACCEL=OFF, or a processor without AES instructions; not on Windows, where
 *     the fallback is the AES of the operating system), one signature takes from a second to
 *     more than a minute and the complete test would take hours. The test then says so and
 *     runs 1 to 4 for the six "f" parameter sets only, with one key pair in the round trip,
 *     the first known-answer record, and the allocation-failure test for two sets.
 *     NC_FAEST_SLOW=1 in the environment runs everything regardless.
 *  7. Shared CPU feature module (src/common/nc_cpu.h). FAEST has no detection of its own: its
 *     code asks nc_cpu. The test masks features there (nc_cpu_internal_set_mask) and checks
 *     that FAEST follows at once and still reproduces the known answers: AES masked (no
 *     hardware AES any more), AVX2 masked (x86-64: SSE2 fields and helpers, AES-NI), and
 *     everything masked (the completely portable code: u64 fields, C helpers, C AES or
 *     Windows CNG).
 *     `test_faest cpu-env` (ctest: faest_cpu_env) puts NC_CPU_DISABLE=all into the environment
 *     of the process before the first call into the library. The library's OWN selection
 *     must then be the portable code, and it must reproduce the known answers; nothing else
 *     is run in this mode.
 * The test reads the vectors from the current directory (ctest runs it in tests/kat/faest). */
#define _DEFAULT_SOURCE 1 /* setenv() */
#include "nc_faest.h"
#include "nc_faest_internal.h"
#include "nc_cpu.h"

#if defined(_WIN32)
#include <windows.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------------ SHA-256 (test only) */
typedef struct {
  uint32_t h[8];
  uint64_t len;
  uint8_t buf[64];
  size_t n;
} sha256_ctx;

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(sha256_ctx* c, const uint8_t* p) {
  uint32_t w[64], a, b, cc, d, e, f, g, h;
  for (int i = 0; i < 16; i++)
    w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 |
           p[4 * i + 3];
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i]        = w[i - 16] + s0 + w[i - 7] + s1;
  }
  a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
  e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t t1 = h + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
    uint32_t t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
    h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
  }
  c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
  c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_init(sha256_ctx* c) {
  static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  memcpy(c->h, iv, sizeof(iv));
  c->len = 0;
  c->n   = 0;
}

static void sha256_update(sha256_ctx* c, const void* data, size_t len) {
  const uint8_t* p = data;
  c->len += len;
  while (len) {
    size_t k = 64 - c->n < len ? 64 - c->n : len;
    for (size_t i = 0; i < k; i++) c->buf[c->n + i] = p[i]; /* k <= 64 - c->n */
    c->n += k; p += k; len -= k;
    if (c->n == 64) {
      sha256_block(c, c->buf);
      c->n = 0;
    }
  }
}

static void sha256_final(sha256_ctx* c, uint8_t out[32]) {
  uint64_t bits = c->len * 8;
  uint8_t pad   = 0x80, z = 0, lb[8];
  sha256_update(c, &pad, 1);
  while (c->n != 56) sha256_update(c, &z, 1);
  for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
  sha256_update(c, lb, 8);
  for (int i = 0; i < 8; i++) {
    out[4 * i]     = (uint8_t)(c->h[i] >> 24);
    out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
    out[4 * i + 2] = (uint8_t)(c->h[i] >> 8);
    out[4 * i + 3] = (uint8_t)c->h[i];
  }
}

/* ------------------------------------------------- AES-256 encrypt (test only, portable) */
static uint8_t SBOX[256];

static uint8_t xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

static void aes_init_sbox(void) {
  uint8_t p = 1, q = 1;
  do {
    p = p ^ (uint8_t)(p << 1) ^ (uint8_t)((p & 0x80) ? 0x1b : 0);
    q ^= q << 1; q ^= q << 2; q ^= q << 4;
    if (q & 0x80) q ^= 0x09;
    uint8_t x = q ^ (uint8_t)(q << 1 | q >> 7) ^ (uint8_t)(q << 2 | q >> 6) ^
                (uint8_t)(q << 3 | q >> 5) ^ (uint8_t)(q << 4 | q >> 4);
    SBOX[p] = x ^ 0x63;
  } while (p != 1);
  SBOX[0] = 0x63;
}

static void aes256_ecb(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
  uint8_t rk[240], s[16], t[16], rcon = 1;
  memcpy(rk, key, 32);
  for (int i = 32; i < 240; i += 4) {
    uint8_t w[4];
    memcpy(w, rk + i - 4, 4);
    if (i % 32 == 0) {
      uint8_t tmp = w[0];
      w[0] = SBOX[w[1]] ^ rcon; w[1] = SBOX[w[2]]; w[2] = SBOX[w[3]]; w[3] = SBOX[tmp];
      rcon = xt(rcon);
    } else if (i % 32 == 16) {
      for (int j = 0; j < 4; j++) w[j] = SBOX[w[j]];
    }
    for (int j = 0; j < 4; j++) rk[i + j] = rk[i - 32 + j] ^ w[j];
  }
  for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
  for (int r = 1; r <= 14; r++) {
    for (int i = 0; i < 16; i++) t[i] = SBOX[s[(i + 4 * (i % 4)) % 16]]; /* SubBytes+ShiftRows */
    if (r != 14) {
      for (int c = 0; c < 4; c++) {
        uint8_t* col = t + 4 * c;
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3], all = a0 ^ a1 ^ a2 ^ a3;
        col[0] ^= all ^ xt(a0 ^ a1);
        col[1] ^= all ^ xt(a1 ^ a2);
        col[2] ^= all ^ xt(a2 ^ a3);
        col[3] ^= all ^ xt(a3 ^ a0);
      }
    }
    for (int i = 0; i < 16; i++) s[i] = t[i] ^ rk[16 * r + i];
  }
  memcpy(out, s, 16);
}

/* ------------------------------------------------- NIST AES-256 CTR_DRBG (as in rng.c) */
static struct {
  uint8_t key[32], v[16];
} drbg;

static void drbg_inc_v(void) {
  for (int j = 15; j >= 0; j--) {
    if (++drbg.v[j]) break;
  }
}

static void drbg_update(const uint8_t* provided) {
  uint8_t temp[48];
  for (int i = 0; i < 3; i++) {
    drbg_inc_v();
    aes256_ecb(drbg.key, drbg.v, temp + 16 * i);
  }
  if (provided)
    for (int i = 0; i < 48; i++) temp[i] ^= provided[i];
  memcpy(drbg.key, temp, 32);
  memcpy(drbg.v, temp + 32, 16);
}

static void drbg_init(const uint8_t entropy[48]) {
  memset(drbg.key, 0, 32);
  memset(drbg.v, 0, 16);
  drbg_update(entropy);
}

static int drbg_randombytes(uint8_t* x, size_t xlen) {
  uint8_t block[16];
  while (xlen > 0) {
    drbg_inc_v();
    aes256_ecb(drbg.key, drbg.v, block);
    size_t k = xlen > 16 ? 16 : xlen;
    memcpy(x, block, k);
    x += k; xlen -= k;
  }
  drbg_update(NULL);
  return 0;
}

/* ------------------------------------------------------------------ parameter set table */
typedef int (*keypair_fn)(uint8_t*, uint8_t*);
typedef int (*sign_fn)(uint8_t*, size_t*, const uint8_t*, size_t, const uint8_t*);
typedef int (*sign_rnd_fn)(uint8_t*, size_t*, const uint8_t*, size_t, const uint8_t*, const uint8_t*,
                           size_t);
typedef int (*verify_fn)(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);
typedef int (*validate_fn)(const uint8_t*, const uint8_t*);

typedef struct {
  const char* name;
  size_t pklen, sklen, siglen;
  size_t lambda_bytes; /* size of the OWF key = last lambda/8 bytes of the secret key */
  keypair_fn keypair;
  sign_fn sign;
  sign_rnd_fn sign_rnd;
  verify_fn verify;
  validate_fn validate;
  const char* kat_sha256;      /* SHA-256 of the first KAT_N records of PQCsignKAT_faest_<name>.rsp */
  const char* kat_full_sha256; /* SHA-256 of the complete official file (100 records) */
} ps_t;

#define PS(lc, UC, lb, d, dfull)                                                                \
  { #lc, NC_FAEST_##UC##_PUBLICKEYBYTES, NC_FAEST_##UC##_SECRETKEYBYTES, NC_FAEST_##UC##_BYTES, \
    lb, nc_faest_##lc##_keypair, nc_faest_##lc##_sign, nc_faest_##lc##_sign_with_randomness,    \
    nc_faest_##lc##_verify, nc_faest_##lc##_validate_keypair, d, dfull }

/* The digests were computed from the official files of FAEST_round3.zip
 * (SHA-256 cd3d2228db4244a825e8931daf90c1ca6f795184339358f1b32c4f14fd64bc48). tests/kat/faest/
 * holds the first KAT_N records of each file, byte for byte. The Python and Rust tests read
 * KAT_N and this table. */
#define KAT_N 5
#define KAT_FULL_N 100
static const ps_t PARAMS[] = {
    PS(128s, 128S, 16, "f4f9971f696e441f5ea56cf6bc3836e1df391c1f2985a7c90ace84f68ed80ef0",
       "04423aa7096a9f0fbcbbce0358508716ba8f6a53983e9623ad363abd4fbe44a7"),
    PS(128f, 128F, 16, "31ae6d937f42d1c03fb3e7b05b30a69b5bb74a4f13baca296e19222e35e45187",
       "e1e5750bf66583eb81c0ca10d5c9535dca91277375da85ae46e7d11380da135e"),
    PS(192s, 192S, 24, "55d1a03ee54450b26c3f8115731b3ae7ebe7b0b1efd0925ed3a40df3ed21a0f1",
       "6e6fdd843e97b10a4ddb0640483dff5b8444ecc6d2fa1950535da1733a5a6a38"),
    PS(192f, 192F, 24, "2b9934e6e9f825b6eeaa5a41f0bca84137806ae684714cc2369f71d0113af971",
       "cdda118527c8623e616912cb29b0cc2f7d40fd7c6efb0aeb0c4c1f8ba89265ca"),
    PS(256s, 256S, 32, "e1985f3d1e81f3b344437b427b78f56c31c9fb648af72521c3616aca8ad7cf30",
       "d5787d6c0988afb34c6aa0af480cb4b16f6ddbb342caa1faf21336970626d11f"),
    PS(256f, 256F, 32, "befcba5ccb87cc8ba940317e84ce0bbe2338b4edeb2c88059b55a5dcd31dec91",
       "f95973d47dea2bc4c2d2b7ac782828ec1529cbd8d89e5ff8093e5c44c039c549"),
    PS(em_128s, EM_128S, 16, "4baea948cce82d141c285b0ef65388f2c7c85db74370f08e7f844ba4528a8f2c",
       "de3dee1afaa84cca719801fad1b259540fd3cb97525c5bdc4826f989fb34f1c8"),
    PS(em_128f, EM_128F, 16, "68bf587839b59f87a98e0892f43c782e37bb7ff87f433b2efff204223179c440",
       "7bd5faedf89ac598991906eaa8445009e4c5d97cc8b1ac489e2478bac77d7df0"),
    PS(em_192s, EM_192S, 24, "2de8d76f04fb09a720ebb1a88d5c53b0e132f72f368ca97a4b3e0d77ab0c3ae0",
       "a17ac1e575558b1d0b97efff9d9f323e0071c221f8bea6afdd5369574bd26e68"),
    PS(em_192f, EM_192F, 24, "92e0174c706f06b3bc7a50464f6276e017a03e65bfbda42354859de236434e34",
       "68d3a479085111b40d896ddec136dd0b731b0a6eeb95487ef38ec31955ae75de"),
    PS(em_256s, EM_256S, 32, "79c89df9dbda7a67e640780e9616a669ab7f9844105b30deb4b502352bcf3770",
       "53e9436da42d7602060df34593e3c48b6532e99c280804c042d51d7d24c776f5"),
    PS(em_256f, EM_256F, 32, "4366f521bd1ac632b86744bbdd58facb7be9274f05fc0e60b9ed53fb7d0ade18",
       "dd72f934fde66a84c17930391541a726c162026135626d5ccfd75f1606f7b29f"),
};

#define FAIL(...)                                                                                 \
  do {                                                                                            \
    printf("  " __VA_ARGS__);                                                                     \
    printf("\n");                                                                                 \
    fails++;                                                                                      \
  } while (0)

static int all_zero(const uint8_t* a, size_t n) {
  uint8_t r = 0;
  for (size_t i = 0; i < n; i++) r |= a[i];
  return r == 0;
}

/* ------------------------------------------------------------------ round trip */
/* first: 0 = three key pairs with messages of 0, 21 and 42 bytes; 2 = only the last of them */
static int test_roundtrip(const ps_t* p, int first) {
  uint8_t pk[64], sk[64], msg[64];
  uint8_t* sig = malloc(p->siglen);
  int fails    = 0;
  for (int it = first; it < 3; it++) {
    size_t siglen = 0, mlen = (size_t)(it * 21);
    nc_randombytes(msg, sizeof(msg));
    if (p->keypair(pk, sk) || p->sign(sig, &siglen, mlen ? msg : NULL, mlen, sk) || siglen != p->siglen) {
      FAIL("[%s] keypair/sign failed", p->name);
      continue;
    }
    if (p->verify(sig, siglen, msg, mlen, pk)) FAIL("[%s] valid signature rejected", p->name);
    if (p->validate(pk, sk)) FAIL("[%s] fresh key pair does not validate", p->name);
    if (mlen) {
      msg[0] ^= 1;
      if (!p->verify(sig, siglen, msg, mlen, pk)) FAIL("[%s] tampered message accepted", p->name);
      msg[0] ^= 1;
    }
    /* one position in every part of the signature, incl. the first and the last byte */
    const size_t pos[] = {0, siglen / 5, siglen / 2, siglen - 40, siglen - 10, siglen - 1};
    for (size_t k = 0; k < sizeof(pos) / sizeof(pos[0]); k++) {
      sig[pos[k]] ^= 0x10;
      if (!p->verify(sig, siglen, msg, mlen, pk))
        FAIL("[%s] tampered signature accepted (byte %u)", p->name, (unsigned)pos[k]);
      sig[pos[k]] ^= 0x10;
    }
    if (!p->verify(sig, siglen - 1, msg, mlen, pk)) FAIL("[%s] truncated signature accepted", p->name);
    if (!p->verify(sig, 0, msg, mlen, pk)) FAIL("[%s] empty signature accepted", p->name);
    pk[p->pklen - 1] ^= 1;
    if (!p->verify(sig, siglen, msg, mlen, pk)) FAIL("[%s] wrong public key accepted", p->name);
    if (!p->validate(pk, sk)) FAIL("[%s] wrong public key validates", p->name);
    pk[p->pklen - 1] ^= 1;
    if (p->verify(sig, siglen, msg, mlen, pk)) FAIL("[%s] signature rejected after restoring", p->name);
  }
  free(sig);
  return fails;
}

/* ------------------------------------------------------------------ API: deterministic signing,
 * key validation, RNG failure */
static int rng_calls_until_failure;
static int failing_randombytes(uint8_t* x, size_t xlen) {
  if (rng_calls_until_failure == 0) return -1;
  rng_calls_until_failure--;
  memset(x, 0x24, xlen);
  return 0;
}
static int forbidden_randombytes(uint8_t* x, size_t xlen) {
  (void)x;
  (void)xlen;
  return -1;
}

static int test_api(const ps_t* p) {
  uint8_t pk[64], sk[64], sk2[64], rho[32];
  const uint8_t msg[5] = {'f', 'a', 'e', 's', 't'};
  uint8_t* sig         = malloc(2 * p->siglen);
  uint8_t* sig2        = sig + p->siglen;
  size_t siglen = 0, siglen2 = 0;
  int fails = 0;

  if (p->keypair(pk, sk)) {
    FAIL("[%s] keypair failed", p->name);
    free(sig);
    return fails;
  }
  for (size_t i = 0; i < sizeof(rho); i++) rho[i] = (uint8_t)(0xA0 + i);

  /* sign_with_randomness: deterministic, no RNG use, rho matters, rholen 0 allowed */
  nc_randombytes_set_hook(forbidden_randombytes);
  int r1 = p->sign_rnd(sig, &siglen, msg, sizeof(msg), sk, rho, p->lambda_bytes);
  int r2 = p->sign_rnd(sig2, &siglen2, msg, sizeof(msg), sk, rho, p->lambda_bytes);
  nc_randombytes_set_hook(NULL);
  if (r1 || r2 || siglen != p->siglen || siglen2 != p->siglen || memcmp(sig, sig2, p->siglen) != 0)
    FAIL("[%s] sign_with_randomness is not deterministic", p->name);
  if (p->verify(sig, siglen, msg, sizeof(msg), pk)) FAIL("[%s] sign_with_randomness: invalid signature", p->name);
  rho[0] ^= 1;
  if (p->sign_rnd(sig2, &siglen2, msg, sizeof(msg), sk, rho, p->lambda_bytes) ||
      memcmp(sig, sig2, p->siglen) == 0)
    FAIL("[%s] sign_with_randomness ignores rho", p->name);
  if (p->sign_rnd(sig2, &siglen2, msg, sizeof(msg), sk, NULL, 0) || siglen2 != p->siglen ||
      p->verify(sig2, siglen2, msg, sizeof(msg), pk))
    FAIL("[%s] sign_with_randomness with empty rho failed", p->name);
  if (!p->sign_rnd(sig2, &siglen2, msg, sizeof(msg), sk, NULL, 1))
    FAIL("[%s] sign_with_randomness accepted rho = NULL with rholen = 1", p->name);

  /* validate_keypair: a secret key that breaks the key-generation rule (both low bits of the
   * first OWF key byte set), a secret key of another key pair */
  memcpy(sk2, sk, p->sklen);
  sk2[p->sklen - p->lambda_bytes] |= 3;
  if (!p->validate(pk, sk2)) FAIL("[%s] validate_keypair accepted a malformed secret key", p->name);
  /* ... and signing refuses such a key (faest-ref 3.1.0; before, it returned 0 and a signature
   * that does not verify) */
  memset(sig2, 0xEE, p->siglen);
  siglen2 = 12345;
  if (!p->sign(sig2, &siglen2, msg, sizeof(msg), sk2) || !all_zero(sig2, p->siglen) || siglen2 != 0)
    FAIL("[%s] sign accepted a malformed secret key or left output behind", p->name);
  memset(sig2, 0xEE, p->siglen);
  siglen2 = 12345;
  if (!p->sign_rnd(sig2, &siglen2, msg, sizeof(msg), sk2, rho, p->lambda_bytes) ||
      !all_zero(sig2, p->siglen) || siglen2 != 0)
    FAIL("[%s] sign_with_randomness accepted a malformed secret key or left output behind", p->name);
  memcpy(sk2, sk, p->sklen);
  sk2[p->sklen - 1] ^= 0x40;
  if (!p->validate(pk, sk2)) FAIL("[%s] validate_keypair accepted a wrong secret key", p->name);

  /* RNG failure: keypair draws the OWF key and then the OWF input; sign draws rho */
  for (int ok_calls = 0; ok_calls < 2; ok_calls++) {
    uint8_t pkf[64], skf[64];
    memset(pkf, 0xEE, sizeof(pkf));
    memset(skf, 0xEE, sizeof(skf));
    rng_calls_until_failure = ok_calls;
    nc_randombytes_set_hook(failing_randombytes);
    int r = p->keypair(pkf, skf);
    nc_randombytes_set_hook(NULL);
    if (r == 0) FAIL("[%s] keypair succeeded although RNG call %d failed", p->name, ok_calls + 1);
    if (!all_zero(skf, p->sklen) || !all_zero(pkf, p->pklen))
      FAIL("[%s] keypair left key material behind after an RNG failure", p->name);
  }
  memset(sig, 0xEE, p->siglen);
  siglen                  = 12345;
  rng_calls_until_failure = 0;
  nc_randombytes_set_hook(failing_randombytes);
  int r = p->sign(sig, &siglen, msg, sizeof(msg), sk);
  nc_randombytes_set_hook(NULL);
  if (r == 0) FAIL("[%s] sign succeeded although the RNG failed", p->name);
  if (!all_zero(sig, p->siglen) || siglen != 0) FAIL("[%s] sign left output behind after an RNG failure", p->name);

  /* NULL arguments are errors, not crashes */
  if (!p->keypair(NULL, sk2) || !p->keypair(pk, NULL) || !p->sign(NULL, &siglen, msg, 1, sk) ||
      !p->sign(sig, NULL, msg, 1, sk) || !p->sign(sig, &siglen, NULL, 1, sk) ||
      !p->sign(sig, &siglen, msg, 1, NULL) || !p->verify(NULL, p->siglen, msg, 1, pk) ||
      !p->verify(sig, p->siglen, NULL, 1, pk) || !p->verify(sig, p->siglen, msg, 1, NULL) ||
      !p->validate(NULL, sk) || !p->validate(pk, NULL))
    FAIL("[%s] a NULL argument was accepted", p->name);

  free(sig);
  return fails;
}

/* ------------------------------------------------------------------ allocation failure
 * With GNU ld the test executable wraps malloc()/free() of everything linked into it
 * (-Wl,--wrap=malloc,--wrap=free, see src/faest/CMakeLists.txt), so that the n-th allocation of a
 * library call can be made to fail without any hook in the library. */
#if defined(NC_FAEST_TEST_WRAP_MALLOC)
void* __real_malloc(size_t n);
void __real_free(void* p);
static long alloc_count, alloc_fail_at, alloc_live;
void* __wrap_malloc(size_t n);
void __wrap_free(void* p);
void* __wrap_malloc(size_t n) {
  alloc_count++;
  if (alloc_fail_at != 0 && alloc_count == alloc_fail_at) return NULL;
  void* p = __real_malloc(n);
  if (p) alloc_live++;
  return p;
}
void __wrap_free(void* p) {
  if (p) alloc_live--;
  __real_free(p);
}

static int test_alloc_failure(const ps_t* p) {
  uint8_t pk[64], sk[64];
  const uint8_t msg[3] = {1, 2, 3};
  /* fixed randomness: the number of allocations of a signature depends on the number of
   * grinding attempts, so the signature has to be the same in every run */
  const uint8_t rho[32] = {0x5A, 1, 2, 3};
  uint8_t* sig          = malloc(2 * p->siglen);
  uint8_t* good         = sig + p->siglen;
  size_t siglen = 0, goodlen = 0;
  int fails = 0;

  if (p->keypair(pk, sk) || p->sign_rnd(good, &goodlen, msg, sizeof(msg), sk, rho, p->lambda_bytes)) {
    FAIL("[%s] keypair/sign failed", p->name);
    free(sig);
    return fails;
  }

  /* number of allocations of one signature / one verification */
  alloc_fail_at = 0;
  alloc_count   = 0;
  p->sign_rnd(sig, &siglen, msg, sizeof(msg), sk, rho, p->lambda_bytes);
  const long n_sign = alloc_count;
  alloc_count       = 0;
  p->verify(good, goodlen, msg, sizeof(msg), pk);
  const long n_verify = alloc_count;
  if (n_sign < 5 || n_verify < 5) FAIL("[%s] malloc is not wrapped (%ld, %ld)", p->name, n_sign, n_verify);

  /* Fail every single allocation in turn. A failed allocation is handed to the upstream code
   * as NULL (src/faest/nc_faest.c), so an allocation that upstream did not check would be a
   * NULL dereference here, not a silent pass. */
  for (long n = 1; n <= n_sign; n++) {
    const long live = alloc_live;
    memset(sig, 0xEE, p->siglen);
    siglen        = 12345;
    alloc_count   = 0;
    alloc_fail_at = n;
    int r         = p->sign_rnd(sig, &siglen, msg, sizeof(msg), sk, rho, p->lambda_bytes);
    alloc_fail_at = 0;
    if (r == 0) FAIL("[%s] sign succeeded although allocation %ld of %ld failed", p->name, n, n_sign);
    if (!all_zero(sig, p->siglen) || siglen != 0)
      FAIL("[%s] sign left output behind (allocation %ld failed)", p->name, n);
    if (alloc_live != live)
      FAIL("[%s] sign leaked %ld blocks (allocation %ld failed)", p->name, alloc_live - live, n);
  }
  for (long n = 1; n <= n_verify; n++) {
    const long live = alloc_live;
    alloc_count     = 0;
    alloc_fail_at   = n;
    int r           = p->verify(good, goodlen, msg, sizeof(msg), pk);
    alloc_fail_at   = 0;
    if (r == 0) FAIL("[%s] verify accepted although allocation %ld of %ld failed", p->name, n, n_verify);
    if (alloc_live != live)
      FAIL("[%s] verify leaked %ld blocks (allocation %ld failed)", p->name, alloc_live - live, n);
  }

  /* no leak on the success paths either, and the library still works */
  const long live = alloc_live;
  if (p->sign_rnd(sig, &siglen, msg, sizeof(msg), sk, rho, p->lambda_bytes) ||
      memcmp(sig, good, p->siglen) != 0 || p->verify(sig, siglen, msg, sizeof(msg), pk) ||
      p->sign(sig, &siglen, msg, sizeof(msg), sk) || p->verify(sig, siglen, msg, sizeof(msg), pk))
    FAIL("[%s] sign/verify failed after the allocation failures", p->name);
  sig[7] ^= 1;
  if (!p->verify(sig, siglen, msg, sizeof(msg), pk)) FAIL("[%s] tampered signature accepted", p->name);
  if (alloc_live != live) FAIL("[%s] sign/verify leaked %ld blocks", p->name, alloc_live - live);

  printf("faest_%-8s allocation failure: %ld allocations per sign, %ld per verify: %s\n", p->name, n_sign,
         n_verify, fails ? "FAIL" : "ok");
  free(sig);
  return fails;
}
#endif

/* ------------------------------------------------------------------ KAT */
typedef struct {
  char* p;
  size_t len, cap;
} text_t;

static void text_add(text_t* t, const char* s, size_t n) {
  if (t->len + n + 1 > t->cap) {
    t->cap = (t->len + n + 1) * 2;
    t->p   = realloc(t->p, t->cap);
    if (!t->p) {
      printf("out of memory\n");
      exit(2);
    }
  }
  memcpy(t->p + t->len, s, n);
  t->len += n;
  t->p[t->len] = 0;
}

static void text_str(text_t* t, const char* s) { text_add(t, s, strlen(s)); }

static void text_hex(text_t* t, const char* label, const uint8_t* a, size_t len) {
  static const char hx[] = "0123456789ABCDEF";
  text_str(t, label);
  if (len == 0) text_str(t, "00");
  for (size_t i = 0; i < len; i++) {
    char c[2] = {hx[a[i] >> 4], hx[a[i] & 15]};
    text_add(t, c, 2);
  }
  text_str(t, "\n");
}

static void sha256_hex(const char* data, size_t len, char hexd[65]) {
  sha256_ctx h;
  uint8_t digest[32];
  sha256_init(&h);
  sha256_update(&h, data, len);
  sha256_final(&h, digest);
  for (int i = 0; i < 32; i++) snprintf(hexd + 2 * i, 3, "%02x", digest[i]);
}

/* Regenerates the first n records of PQCsignKAT_faest_<name>.rsp exactly as PQCgenKAT_sign.c
 * writes them. Returns 0 on success. */
static int kat_regenerate(const ps_t* p, int n, text_t* out) {
  uint8_t entropy[48], pk[64], sk[64], rho[32];
  uint8_t (*seeds)[48] = malloc((size_t)n * 48);
  uint8_t* msgs        = malloc((size_t)n * 33 * (size_t)n);
  uint8_t* sm          = malloc(33 * (size_t)n + 2 * p->siglen);
  char line[128];
  int ok = 1;

  for (int i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
  drbg_init(entropy);
  for (int i = 0; i < n; i++) {
    drbg_randombytes(seeds[i], 48);
    drbg_randombytes(msgs + (size_t)i * 33 * (size_t)n, 33 * (size_t)(i + 1));
  }

  snprintf(line, sizeof(line), "# faest_%s\n\n", p->name);
  text_str(out, line);
  for (int i = 0; i < n && ok; i++) {
    const uint8_t* msg = msgs + (size_t)i * 33 * (size_t)n;
    size_t mlen = 33 * (size_t)(i + 1), siglen = 0;
    snprintf(line, sizeof(line), "count = %d\n", i);
    text_str(out, line);
    text_hex(out, "seed = ", seeds[i], 48);
    snprintf(line, sizeof(line), "mlen = %u\n", (unsigned)mlen);
    text_str(out, line);
    text_hex(out, "msg = ", msg, mlen);

    drbg_init(seeds[i]);
    nc_randombytes_set_hook(drbg_randombytes);
    ok = p->keypair(pk, sk) == 0;
    memcpy(sm, msg, mlen); /* crypto_sign layout: sm = m || sig */
    ok = ok && p->sign(sm + mlen, &siglen, msg, mlen, sk) == 0 && siglen == p->siglen;
    nc_randombytes_set_hook(NULL);
    ok = ok && p->verify(sm + mlen, siglen, msg, mlen, pk) == 0;
    ok = ok && p->validate(pk, sk) == 0;
    if (ok && i == 0) {
      /* sign() = sign_with_randomness() with the next lambda/8 bytes of the RNG as rho */
      uint8_t pk2[64], sk2[64];
      uint8_t* sig2  = sm + mlen + p->siglen;
      size_t siglen2 = 0;
      drbg_init(seeds[i]);
      nc_randombytes_set_hook(drbg_randombytes);
      ok = p->keypair(pk2, sk2) == 0 && nc_randombytes(rho, p->lambda_bytes) == 0;
      nc_randombytes_set_hook(NULL);
      ok = ok && memcmp(sk, sk2, p->sklen) == 0 &&
           p->sign_rnd(sig2, &siglen2, msg, mlen, sk2, rho, p->lambda_bytes) == 0 &&
           siglen2 == p->siglen && memcmp(sig2, sm + mlen, p->siglen) == 0;
      if (!ok) printf("  [%s] sign_with_randomness does not reproduce the KAT signature\n", p->name);
    }

    text_hex(out, "pk = ", pk, p->pklen);
    text_hex(out, "sk = ", sk, p->sklen);
    snprintf(line, sizeof(line), "smlen = %u\n", (unsigned)(mlen + siglen));
    text_str(out, line);
    text_hex(out, "sm = ", sm, mlen + siglen);
    text_str(out, "\n");
  }
  free(seeds);
  free(msgs);
  free(sm);
  return ok ? 0 : 1;
}

/* Reports the first line in which the regenerated text differs from the file. */
static void kat_report_difference(const ps_t* p, const text_t* got, const char* exp, size_t explen) {
  size_t i = 0, line_start = 0;
  int count = -1;
  while (i < got->len && i < explen && got->p[i] == exp[i]) {
    if (got->p[i] == '\n') {
      line_start = i + 1;
      if (i + 9 < got->len && memcmp(got->p + line_start, "count = ", 8) == 0)
        count = atoi(got->p + line_start + 8);
    }
    i++;
  }
  char field[16] = {0};
  for (size_t k = 0; k < sizeof(field) - 1 && line_start + k < got->len; k++) {
    char c = got->p[line_start + k];
    if (c == ' ' || c == '\n') break;
    field[k] = c;
  }
  printf("  [%s] KAT MISMATCH in record %d, field '%s' (offset %u of the file)\n", p->name, count, field,
         (unsigned)i);
}

/* records: how many records are regenerated and compared field by field (KAT_N = the whole
 * stored file; fewer = its beginning). */
static int test_kat(const ps_t* p, int full, int records) {
  char path[128], hexd[65];
  text_t got = {0};
  int fails  = 0;

  /* the stored vectors: must be the first KAT_N records of the official file */
  snprintf(path, sizeof(path), "PQCsignKAT_faest_%s.rsp", p->name);
  FILE* f = fopen(path, "rb");
  if (!f) {
    FAIL("[%s] cannot open %s (run from tests/kat/faest)", p->name, path);
    return fails;
  }
  size_t cap = 2 * (33 * KAT_N * KAT_N + KAT_N * (p->siglen + 400)) + 4096, explen;
  char* exp = malloc(cap);
  if (!exp) {
    fclose(f);
    FAIL("[%s] out of memory", p->name);
    return fails;
  }
  explen    = fread(exp, 1, cap, f);
  fclose(f);
  sha256_hex(exp, explen, hexd);
  if (explen == cap || strcmp(hexd, p->kat_sha256) != 0)
    FAIL("[%s] %s is not the first %d records of the official file (SHA-256 %s)", p->name, path, KAT_N, hexd);

  /* field by field: the regenerated text must be the file */
  if (kat_regenerate(p, records, &got)) {
    FAIL("[%s] KAT: keypair/sign/verify failed", p->name);
  } else if ((records == KAT_N ? got.len != explen : got.len >= explen) ||
             memcmp(got.p, exp, got.len) != 0) {
    kat_report_difference(p, &got, exp, explen);
    fails++;
  }
  free(exp);
  free(got.p);

  if (full && !fails) {
    text_t all = {0};
    if (kat_regenerate(p, KAT_FULL_N, &all)) {
      FAIL("[%s] full KAT: keypair/sign/verify failed", p->name);
    } else {
      sha256_hex(all.p, all.len, hexd);
      if (strcmp(hexd, p->kat_full_sha256) != 0) FAIL("[%s] full KAT MISMATCH: got %s", p->name, hexd);
    }
    free(all.p);
  }
  return fails;
}

/* ------------------------------------------------------------------ implementations
 * What the library would use for the next call, as one line of text. */
static const char* impl_describe(char* buf, size_t n) {
  snprintf(buf, n, "fields=%s aes=%s simd=%s", nc_faest_internal_fields_name(),
           nc_faest_internal_aes_name(), nc_faest_internal_simd_name());
  return buf;
}

typedef struct {
  const char* request;
  int isa, fields;
} impl_t;

/* Every selection the private interface knows. One that this build does not contain or this
 * processor cannot run is refused by the library and reported as "not available"; one that
 * results in the same implementation as an earlier line is not run twice. */
static const impl_t IMPLS[] = {
    {"fields u64", NC_FAEST_ISA_AUTO, NC_FAEST_FIELDS_U64},
    {"fields sse2", NC_FAEST_ISA_AUTO, NC_FAEST_FIELDS_SSE2},
    {"fields avx2", NC_FAEST_ISA_AUTO, NC_FAEST_FIELDS_AVX2},
    {"fields neon", NC_FAEST_ISA_AUTO, NC_FAEST_FIELDS_NEON},
    {"level x86 vaes", NC_FAEST_ISA_X86_VAES, NC_FAEST_FIELDS_AUTO},
    {"level x86 avx2", NC_FAEST_ISA_X86_AVX2, NC_FAEST_FIELDS_AUTO},
    {"level x86 aesni", NC_FAEST_ISA_X86_AESNI, NC_FAEST_FIELDS_AUTO},
    {"level x86 sse2", NC_FAEST_ISA_X86_SSE2, NC_FAEST_FIELDS_AUTO},
    {"level arm aes", NC_FAEST_ISA_ARM_AES, NC_FAEST_FIELDS_AUTO},
    {"level arm neon", NC_FAEST_ISA_ARM_NEON, NC_FAEST_FIELDS_AUTO},
    {"portable", NC_FAEST_ISA_PORTABLE, NC_FAEST_FIELDS_U64},
};
#define N_IMPLS (sizeof(IMPLS) / sizeof(IMPLS[0]))

static double seconds_since(clock_t t0) { return (double)(clock() - t0) / CLOCKS_PER_SEC; }

/* Known answers with whatever the library selects now. With upstream's C AES: the first record
 * of the six "f" sets (or of 128f alone if only_128f); otherwise all 12 sets, KAT_N records.
 * Prints one line that starts with `what`. Returns the number of failures. */
static int kat_now(const char* what, int only_128f) {
  char desc[96];
  const int slow = strcmp(nc_faest_internal_aes_name(), "c") == 0;
  const int recs = slow ? 1 : KAT_N;
  int sets = 0, bad = 0;
  clock_t t0 = clock();
  impl_describe(desc, sizeof(desc));
  for (size_t i = 0; i < sizeof(PARAMS) / sizeof(PARAMS[0]); i++) {
    if (slow && PARAMS[i].name[strlen(PARAMS[i].name) - 1] != 'f') continue;
    if (slow && only_128f && strcmp(PARAMS[i].name, "128f") != 0) continue;
    bad += test_kat(&PARAMS[i], 0, recs);
    sets++;
  }
  printf("%s: %s: KAT, %d parameter set%s x %d record%s field by field: %s (%.1f s)\n", what, desc, sets,
         sets == 1 ? "" : "s", recs, recs == 1 ? "" : "s", bad ? "FAIL" : "ok", seconds_since(t0));
  fflush(stdout);
  return bad;
}

static int is_portable_selection(void) {
  const char* aes = nc_faest_internal_aes_name();
  return strcmp(nc_faest_internal_fields_name(), "u64") == 0 && strcmp(nc_faest_internal_simd_name(), "c") == 0 &&
         (strcmp(aes, "c") == 0 || strcmp(aes, "cng") == 0);
}

/* The test mask of the shared CPU feature module must govern FAEST. */
static int test_nc_cpu_mask(const char* automatic) {
  int fails = 0;
  char desc[96];
  const uint32_t have = nc_cpu_internal_features();

  if (nc_cpu_internal_set_mask(NC_CPU_X86_AES | NC_CPU_ARM_AES) != 0) FAIL("a CPU test mask was already set");
  {
    const char* aes = nc_faest_internal_aes_name();
    if (strcmp(aes, "c") != 0 && strcmp(aes, "cng") != 0)
      FAIL("nc_cpu mask: AES masked, but FAEST still selects aes=%s", aes);
    fails += kat_now("nc_cpu mask, AES masked", 1);
  }
  if (have & NC_CPU_X86_AVX2) {
    nc_cpu_internal_set_mask(NC_CPU_X86_AVX2);
    impl_describe(desc, sizeof(desc));
    if (strstr(desc, "avx2") != NULL || strstr(desc, "vaes") != NULL)
      FAIL("nc_cpu mask: AVX2 masked, but FAEST selects %s", desc);
    fails += kat_now("nc_cpu mask, AVX2 masked", 0);
  }
  nc_cpu_internal_set_mask(NC_CPU_ALL);
  if (!is_portable_selection())
    FAIL("nc_cpu mask: everything masked, but FAEST selects %s", impl_describe(desc, sizeof(desc)));
  fails += kat_now("nc_cpu mask, everything masked", 0);
  nc_cpu_internal_set_mask(0);
  if (strcmp(impl_describe(desc, sizeof(desc)), automatic) != 0)
    FAIL("nc_cpu mask removed, but the selection is %s, not %s", desc, automatic);
  return fails;
}

/* `test_faest cpu-env`: NC_CPU_DISABLE=all in the environment before the first library call. */
static int test_cpu_env(void) {
  int fails = 0;
  char desc[96];
#if defined(_WIN32)
  if (SetEnvironmentVariableA("NC_CPU_DISABLE", "all") == 0) FAIL("cannot set NC_CPU_DISABLE");
#else
  if (setenv("NC_CPU_DISABLE", "all", 1) != 0) FAIL("cannot set NC_CPU_DISABLE");
#endif
  aes_init_sbox();
  impl_describe(desc, sizeof(desc));
  if (nc_cpu_internal_env_mode() == 1) {
    printf("NC_CPU_DISABLE=all: implementation selected by the library: %s\n", desc);
    if (!is_portable_selection()) FAIL("NC_CPU_DISABLE=all, but FAEST selects %s", desc);
  } else {
    printf("NC_CPU_DISABLE is not read in this build or process (mode %d); selection: %s\n",
           nc_cpu_internal_env_mode(), desc);
  }
  fails += kat_now("NC_CPU_DISABLE=all", 0);
  printf(fails ? "FAILED (%d)\n" : "FAEST cpu-env test passed\n", fails);
  return fails ? 1 : 0;
}

int main(int argc, char** argv) {
  int fails = 0;
  char automatic[96], desc[96];
  char seen[N_IMPLS + 1][96];
  size_t n_seen = 0;
  if (argc > 1 && strcmp(argv[1], "cpu-env") == 0) return test_cpu_env();
  /* NC_FULL_KAT=1: also regenerate all 100 records of every official file (digest comparison) */
  const char* env = getenv("NC_FULL_KAT");
  int full        = 0;
  if (env != NULL) full = strcmp(env, "1") == 0;
  aes_init_sbox();

  impl_describe(automatic, sizeof(automatic));
  printf("implementation selected by the library on this machine: %s\n", automatic);
  env = getenv("NC_FAEST_REQUIRE_HW");
  if (env != NULL && strcmp(env, "1") == 0) {
    const char* aes = nc_faest_internal_aes_name();
    if (strcmp(aes, "c") == 0 || strcmp(aes, "cng") == 0 ||
        strcmp(nc_faest_internal_fields_name(), "u64") == 0)
      FAIL("NC_FAEST_REQUIRE_HW=1, but the library did not select hardware AES and a SIMD field backend");
  }
  env = getenv("NC_FAEST_SLOW");
  const int reduced = strcmp(nc_faest_internal_aes_name(), "c") == 0 && !(env != NULL && strcmp(env, "1") == 0);
  if (reduced)
    printf("REDUCED RUN: the library's own AES is the C AES (no AES instructions, or NC_FAEST_HWACCEL=OFF).\n"
           "Only the six \"f\" parameter sets are tested, with one key pair and the first known-answer\n"
           "record; the six \"s\" sets are NOT tested. NC_FAEST_SLOW=1 runs everything (hours).\n");
  fflush(stdout);
  snprintf(seen[n_seen++], sizeof(seen[0]), "%s", automatic);

  clock_t t0 = clock();
  for (size_t i = 0; i < sizeof(PARAMS) / sizeof(PARAMS[0]); i++) {
    const ps_t* p = &PARAMS[i];
    if (reduced && p->name[strlen(p->name) - 1] != 'f') {
      printf("faest_%-8s not tested (reduced run)\n", p->name);
      continue;
    }
    const int recs = reduced ? 1 : KAT_N;
    int rt         = test_roundtrip(p, reduced ? 2 : 0);
    int api        = test_api(p);
    int kat        = test_kat(p, full && !reduced, recs);
    printf("faest_%-8s pk=%2u sk=%2u sig=%5u  roundtrip: %s  api: %s  KAT(%d record%s field by field%s): %s\n",
           p->name, (unsigned)p->pklen, (unsigned)p->sklen, (unsigned)p->siglen, rt ? "FAIL" : "ok",
           api ? "FAIL" : "ok", recs, recs == 1 ? "" : "s", full && !reduced ? ", 100 by digest" : "",
           kat ? "FAIL" : "ok");
    fflush(stdout);
    fails += rt + api + kat;
  }
  printf("[%s] all tests above: %.1f s\n", automatic, seconds_since(t0));
  fflush(stdout);

  /* every other implementation: the same known-answer records, byte for byte */
  for (size_t k = 0; k < N_IMPLS; k++) {
    const impl_t* im = &IMPLS[k];
    int dup          = 0, bad = 0;
    if (nc_faest_internal_set_isa(im->isa) != NC_OK || nc_faest_internal_set_fields(im->fields) != NC_OK) {
      printf("implementation \"%s\": not available (build or processor)\n", im->request);
      nc_faest_internal_set_isa(NC_FAEST_ISA_AUTO);
      nc_faest_internal_set_fields(NC_FAEST_FIELDS_AUTO);
      continue;
    }
    impl_describe(desc, sizeof(desc));
    for (size_t s = 0; s < n_seen; s++) dup |= strcmp(seen[s], desc) == 0;
    if (dup) {
      printf("implementation \"%s\": %s, already tested\n", im->request, desc);
    } else {
      /* Upstream's portable C AES computes every S-box arithmetically and is slower than the
       * hardware AES by two orders of magnitude (it is the AES of the seed expansion, which
       * dominates). With it only the first record of the six "f" sets is regenerated: every
       * AES key size and every Rijndael block size of the scheme, in minutes instead of hours. */
      const int slow = strcmp(nc_faest_internal_aes_name(), "c") == 0;
      const int recs = slow ? 1 : KAT_N;
      int sets       = 0;
      snprintf(seen[n_seen++], sizeof(seen[0]), "%s", desc);
      t0 = clock();
      for (size_t i = 0; i < sizeof(PARAMS) / sizeof(PARAMS[0]); i++) {
        if (slow && PARAMS[i].name[strlen(PARAMS[i].name) - 1] != 'f') continue;
        bad += test_kat(&PARAMS[i], 0, recs);
        sets++;
      }
      printf("implementation \"%s\": %s: KAT, %d parameter sets x %d record%s field by field: %s (%.1f s)\n",
             im->request, desc, sets, recs, recs == 1 ? "" : "s", bad ? "FAIL" : "ok", seconds_since(t0));
      fails += bad;
    }
    fflush(stdout);
    nc_faest_internal_set_isa(NC_FAEST_ISA_AUTO);
    nc_faest_internal_set_fields(NC_FAEST_FIELDS_AUTO);
  }
  if (strcmp(impl_describe(desc, sizeof(desc)), automatic) != 0)
    FAIL("the selection was not restored (%s)", desc);

  fails += test_nc_cpu_mask(automatic);

#if defined(NC_FAEST_TEST_WRAP_MALLOC)
  /* The AES and the EM set of every security level; the "s" sets run the same code with other
   * parameters. Once with the library's own selection and once with the portable field
   * arithmetic (the backends are the same source, compiled per backend). */
  static const char* const alloc_sets[] = {"128f", "em_128f", "192f", "em_192f", "256f", "em_256f"};
  const size_t n_alloc_sets = reduced ? 2 : sizeof(alloc_sets) / sizeof(alloc_sets[0]);
  for (int pass = 0; pass < (reduced ? 1 : 2); pass++) {
    if (pass == 1) {
      if (strcmp(nc_faest_internal_fields_name(), "u64") == 0) break;
      nc_faest_internal_set_fields(NC_FAEST_FIELDS_U64);
    }
    printf("allocation failure with %s:\n", impl_describe(desc, sizeof(desc)));
    for (size_t k = 0; k < n_alloc_sets; k++) {
      for (size_t i = 0; i < sizeof(PARAMS) / sizeof(PARAMS[0]); i++) {
        if (strcmp(PARAMS[i].name, alloc_sets[k]) == 0) fails += test_alloc_failure(&PARAMS[i]);
      }
      fflush(stdout);
    }
  }
  nc_faest_internal_set_fields(NC_FAEST_FIELDS_AUTO);
#else
  printf("allocation-failure test skipped (needs GNU ld --wrap)\n");
#endif
  printf(fails ? "FAILED (%d)\n" : "all FAEST tests passed\n", fails);
  return fails ? 1 : 0;
}
