/* libnewciphers - FAEST tests
 *  1. round-trip keygen/sign/verify for every parameter set, plus tampered message/signature
 *  2. KAT: regenerate the first KAT_N records of the official round-3 PQCsignKAT_faest_*.rsp
 *     (NIST AES-256 CTR_DRBG, portable AES in this file - no OpenSSL) and compare the SHA-256
 *     of the regenerated text with the SHA-256 of the same prefix of the official file
 *     (FAEST_round3.zip from csrc.nist.gov, KAT/faest_<ps>/PQCsignKAT_faest_<ps>.rsp). */
#include "nc_faest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    memcpy(c->buf + c->n, p, k);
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
typedef int (*verify_fn)(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);

typedef struct {
  const char* name;
  size_t pklen, sklen, siglen;
  keypair_fn keypair;
  sign_fn sign;
  verify_fn verify;
  const char* kat_sha256; /* SHA-256 of the first KAT_N records of PQCsignKAT_faest_<name>.rsp */
} ps_t;

#define PS(lc, UC, d)                                                                          \
  { #lc, NC_FAEST_##UC##_PUBLICKEYBYTES, NC_FAEST_##UC##_SECRETKEYBYTES, NC_FAEST_##UC##_BYTES, \
    nc_faest_##lc##_keypair, nc_faest_##lc##_sign, nc_faest_##lc##_verify, d }

#define KAT_N 2
static const ps_t PARAMS[] = {
    PS(128s, 128S, "b57a6be6d16c5377412d3b012d0995063017c712b050f4160120b8082cbeda2b"),
    PS(128f, 128F, "18cb26c50be660188b2e373c16be08bd5dce760906a0b825bb0ce3162183d185"),
    PS(192s, 192S, "5643c3616e4034b0db8a0fa09de0d1e2f160fba7acb587da9b8782b965556ca3"),
    PS(192f, 192F, "d9348c90e60b32db510868d9456e50603a159e7c11e345b824944cb0fecdb1e0"),
    PS(256s, 256S, "fbf73ed75b12e3584e1a5297b195625df288e709e82c0f918bae28ae067b58c1"),
    PS(256f, 256F, "549b831399fb1c97516089d164d815b985a083622b871bb42e2c725eeaee9dff"),
    PS(em_128s, EM_128S, "11e7113ed5c57821ad34353f6d13255b360159807a536b42c7b3d03cbfc49301"),
    PS(em_128f, EM_128F, "df5dda8dddf8be7a87ae51ffb6980196de0479c6b3c495633904f6f53bf99b10"),
    PS(em_192s, EM_192S, "7386625dfd5d05221f042dd7e899c0dffe6ce921a808df019a6dcf94838153f9"),
    PS(em_192f, EM_192F, "f6bc76e155a25a4587fa6245c95b1aca525feb8ba376eca2feceec13714feeff"),
    PS(em_256s, EM_256S, "9d284085b7408a9fc608ad4c679083ae1724cc27c642787f3ce53cfcbdf6b0b8"),
    PS(em_256f, EM_256F, "5c394662f4487fc25c8e1a2a144c70c3201895238e9927202a5aa7e5e742b55e"),
};

/* ------------------------------------------------------------------ round trip */
static int test_roundtrip(const ps_t* p) {
  uint8_t pk[64], sk[64], msg[64];
  uint8_t* sig = malloc(p->siglen);
  int fails    = 0;
  for (int it = 0; it < 3; it++) {
    size_t siglen = 0, mlen = (size_t)(it * 21);
    nc_randombytes(msg, sizeof(msg));
    if (p->keypair(pk, sk) || p->sign(sig, &siglen, msg, mlen, sk) || siglen != p->siglen) {
      printf("  [%s] keypair/sign failed\n", p->name);
      fails++;
      continue;
    }
    if (p->verify(sig, siglen, msg, mlen, pk)) {
      printf("  [%s] valid signature rejected\n", p->name);
      fails++;
    }
    if (mlen) {
      msg[0] ^= 1;
      if (!p->verify(sig, siglen, msg, mlen, pk)) {
        printf("  [%s] tampered message accepted\n", p->name);
        fails++;
      }
      msg[0] ^= 1;
    }
    sig[siglen / 2] ^= 0x10;
    if (!p->verify(sig, siglen, msg, mlen, pk)) {
      printf("  [%s] tampered signature accepted\n", p->name);
      fails++;
    }
    sig[siglen / 2] ^= 0x10;
    if (!p->verify(sig, siglen - 1, msg, mlen, pk)) {
      printf("  [%s] truncated signature accepted\n", p->name);
      fails++;
    }
    pk[p->pklen - 1] ^= 1;
    if (!p->verify(sig, siglen, msg, mlen, pk)) {
      printf("  [%s] wrong public key accepted\n", p->name);
      fails++;
    }
  }
  free(sig);
  return fails;
}

/* ------------------------------------------------------------------ KAT */
static void hash_str(sha256_ctx* h, const char* s) { sha256_update(h, s, strlen(s)); }

static void hash_hex(sha256_ctx* h, const char* label, const uint8_t* a, size_t len) {
  static const char hx[] = "0123456789ABCDEF";
  hash_str(h, label);
  if (len == 0) hash_str(h, "00");
  for (size_t i = 0; i < len; i++) {
    char c[2] = {hx[a[i] >> 4], hx[a[i] & 15]};
    sha256_update(h, c, 2);
  }
  hash_str(h, "\n");
}

static int test_kat(const ps_t* p) {
  uint8_t entropy[48], seeds[KAT_N][48], msgs[KAT_N][33 * KAT_N];
  uint8_t pk[64], sk[64], digest[32];
  char line[128], hexd[65];
  sha256_ctx h;

  for (int i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
  drbg_init(entropy);
  for (int i = 0; i < KAT_N; i++) {
    drbg_randombytes(seeds[i], 48);
    drbg_randombytes(msgs[i], 33 * (size_t)(i + 1));
  }

  sha256_init(&h);
  snprintf(line, sizeof(line), "# faest_%s\n\n", p->name);
  hash_str(&h, line);
  uint8_t* sm = malloc(33 * KAT_N + p->siglen);
  int ok      = 1;
  for (int i = 0; i < KAT_N && ok; i++) {
    size_t mlen = 33 * (size_t)(i + 1), siglen = 0;
    snprintf(line, sizeof(line), "count = %d\n", i);
    hash_str(&h, line);
    hash_hex(&h, "seed = ", seeds[i], 48);
    snprintf(line, sizeof(line), "mlen = %u\n", (unsigned)mlen);
    hash_str(&h, line);
    hash_hex(&h, "msg = ", msgs[i], mlen);

    drbg_init(seeds[i]);
    nc_randombytes_set_hook(drbg_randombytes);
    ok = p->keypair(pk, sk) == 0;
    memcpy(sm, msgs[i], mlen); /* crypto_sign layout: sm = m || sig */
    ok = ok && p->sign(sm + mlen, &siglen, msgs[i], mlen, sk) == 0 && siglen == p->siglen;
    nc_randombytes_set_hook(NULL);
    ok = ok && p->verify(sm + mlen, siglen, msgs[i], mlen, pk) == 0;

    hash_hex(&h, "pk = ", pk, p->pklen);
    hash_hex(&h, "sk = ", sk, p->sklen);
    snprintf(line, sizeof(line), "smlen = %u\n", (unsigned)(mlen + siglen));
    hash_str(&h, line);
    hash_hex(&h, "sm = ", sm, mlen + siglen);
    hash_str(&h, "\n");
  }
  free(sm);
  if (!ok) {
    printf("  [%s] KAT: keypair/sign/verify failed\n", p->name);
    return 1;
  }
  sha256_final(&h, digest);
  for (int i = 0; i < 32; i++) snprintf(hexd + 2 * i, 3, "%02x", digest[i]);
  if (strcmp(hexd, p->kat_sha256) != 0) {
    printf("  [%s] KAT MISMATCH: got %s\n", p->name, hexd);
    return 1;
  }
  return 0;
}

int main(void) {
  int fails = 0;
  aes_init_sbox();
  for (size_t i = 0; i < sizeof(PARAMS) / sizeof(PARAMS[0]); i++) {
    const ps_t* p = &PARAMS[i];
    int rt        = test_roundtrip(p);
    int kat       = test_kat(p);
    printf("faest_%-8s pk=%2u sk=%2u sig=%5u  roundtrip: %s  KAT(first %d of PQCsignKAT_faest_%s.rsp): %s\n",
           p->name, (unsigned)p->pklen, (unsigned)p->sklen, (unsigned)p->siglen, rt ? "FAIL" : "ok",
           KAT_N, p->name, kat ? "FAIL" : "ok");
    fails += rt + kat;
  }
  printf(fails ? "FAILED (%d)\n" : "all FAEST tests passed\n", fails);
  return fails ? 1 : 0;
}
