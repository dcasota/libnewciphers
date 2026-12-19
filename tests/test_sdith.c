/* libnewciphers - SDitH tests: round-trip, negative tests (bit flips in every signature region,
 * truncated / extended / all-zero / random signatures, wrong public key, NULL arguments, RNG
 * failure) and NIST KAT reproduction.
 *
 * KAT: the first records of upstream's kat_r3/SDITH_<SET>/PQCsignKAT_*.rsp (trimmed copies in
 * tests/kat/sdith/, opened relative to the working directory) are regenerated with the NIST
 * AES-256 CTR_DRBG (port of the submission package's rng.c, with a portable AES-256 instead of
 * OpenSSL) installed through nc_randombytes_set_hook(), and compared byte for byte. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nc_sdith.h"

/* ------------------------------------------------------------------ AES-256 (encrypt only) */
static const uint8_t SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
    0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
    0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
    0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
    0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
    0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
    0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
    0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
    0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
    0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
    0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

static void aes256_ecb(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
  uint8_t rk[240], s[16], t[4], rcon = 1;
  memcpy(rk, key, 32);
  for (int i = 8; i < 60; i++) {
    memcpy(t, rk + 4 * (i - 1), 4);
    if (i % 8 == 0) {
      uint8_t u = t[0];
      t[0] = (uint8_t)(SBOX[t[1]] ^ rcon); t[1] = SBOX[t[2]]; t[2] = SBOX[t[3]]; t[3] = SBOX[u];
      rcon = xtime(rcon);
    } else if (i % 8 == 4) {
      for (int j = 0; j < 4; j++) t[j] = SBOX[t[j]];
    }
    for (int j = 0; j < 4; j++) rk[4 * i + j] = rk[4 * (i - 8) + j] ^ t[j];
  }
  for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
  for (int r = 1; r <= 14; r++) {
    uint8_t b[16];
    for (int i = 0; i < 16; i++) b[i] = SBOX[s[i]];
    for (int c = 0; c < 4; c++) /* ShiftRows: row j shifted left by j */
      for (int j = 0; j < 4; j++) s[4 * c + j] = b[4 * ((c + j) % 4) + j];
    if (r != 14)
      for (int c = 0; c < 4; c++) {
        uint8_t *a = s + 4 * c, a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], x = a0 ^ a1 ^ a2 ^ a3;
        a[0] ^= x ^ xtime(a0 ^ a1); a[1] ^= x ^ xtime(a1 ^ a2);
        a[2] ^= x ^ xtime(a2 ^ a3); a[3] ^= x ^ xtime(a3 ^ a0);
      }
    for (int i = 0; i < 16; i++) s[i] ^= rk[16 * r + i];
  }
  memcpy(out, s, 16);
}

/* ------------------------------------------------------------------ NIST AES-256 CTR_DRBG */
static struct { uint8_t key[32], v[16]; } drbg;

static void ctr_inc(uint8_t v[16]) {
  for (int j = 15; j >= 0; j--)
    if (++v[j]) break;
}

static void drbg_update(const uint8_t *provided) {
  uint8_t tmp[48];
  for (int i = 0; i < 3; i++) { ctr_inc(drbg.v); aes256_ecb(drbg.key, drbg.v, tmp + 16 * i); }
  if (provided) for (int i = 0; i < 48; i++) tmp[i] ^= provided[i];
  memcpy(drbg.key, tmp, 32);
  memcpy(drbg.v, tmp + 32, 16);
}

static void drbg_init(const uint8_t seed[48]) {
  memset(drbg.key, 0, 32); memset(drbg.v, 0, 16);
  drbg_update(seed);
}

static int drbg_randombytes(uint8_t *x, size_t n) {
  uint8_t block[16];
  while (n > 0) {
    ctr_inc(drbg.v);
    aes256_ecb(drbg.key, drbg.v, block);
    size_t k = n > 16 ? 16 : n;
    memcpy(x, block, k); x += k; n -= k;
  }
  drbg_update(NULL);
  return NC_OK;
}

/* ------------------------------------------------------------------ parameter-set table */
typedef struct {
  const char *name, *kat;
  size_t pkb, skb, sigb;
  int (*keypair)(uint8_t *, uint8_t *);
  int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
  int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
  int roundtrips, min_vectors;
} ps_t;

#define PS(ps, PS_, n, kv) \
  {#ps, "sdith_" #ps ".rsp", NC_SDITH_##PS_##_PUBLICKEYBYTES, NC_SDITH_##PS_##_SECRETKEYBYTES, \
   NC_SDITH_##PS_##_BYTES, nc_sdith_##ps##_keypair, nc_sdith_##ps##_sign, nc_sdith_##ps##_verify, n, kv}

static const ps_t SETS[] = {
    PS(cat1_short, CAT1_SHORT, 2, 10), PS(cat1_fast, CAT1_FAST, 2, 10),
    PS(cat1_short_cipherpow, CAT1_SHORT_CIPHERPOW, 2, 10), PS(cat1_fast_cipherpow, CAT1_FAST_CIPHERPOW, 2, 10),
    PS(cat3_short, CAT3_SHORT, 1, 5), PS(cat3_fast, CAT3_FAST, 1, 5),
    PS(cat3_short_cipherpow, CAT3_SHORT_CIPHERPOW, 1, 5), PS(cat3_fast_cipherpow, CAT3_FAST_CIPHERPOW, 1, 5),
    PS(cat5_short, CAT5_SHORT, 1, 5), PS(cat5_fast, CAT5_FAST, 1, 5),
    PS(cat5_short_cipherpow, CAT5_SHORT_CIPHERPOW, 1, 5), PS(cat5_fast_cipherpow, CAT5_FAST_CIPHERPOW, 1, 5),
};

/* ------------------------------------------------------------------ round trip */
/* Deterministic filler for the negative tests (xorshift; not a security RNG). */
static uint32_t fuzz_state = 0x9E3779B9u;
static void fuzz_bytes(uint8_t *out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    fuzz_state ^= fuzz_state << 13;
    fuzz_state ^= fuzz_state >> 17;
    fuzz_state ^= fuzz_state << 5;
    out[i] = (uint8_t)(fuzz_state >> 11);
  }
}

static int failing_randombytes(uint8_t *out, size_t n) {
  (void)out; (void)n;
  return NC_ERR;
}

static int roundtrip(const ps_t *p) {
  /* sig has room for one extra byte (the "extended signature" test) */
  uint8_t *pk = malloc(p->pkb), *sk = malloc(p->skb), *sig = malloc(p->sigb + 1), msg[59];
  uint8_t *bad = malloc(p->sigb + 1), *pk2 = malloc(p->pkb);
  int fail = 0;
  if (!pk || !sk || !sig || !bad || !pk2) fail = 8;
  for (int it = 0; it < p->roundtrips && !fail; it++) {
    /* first round: 29-byte message; second round (category 1 only): empty message */
    size_t siglen = 0, mlen = (it == 0) ? 29 : 0;
    nc_randombytes(msg, sizeof msg);
    if (p->keypair(pk, sk)) { fail = 1; break; }
    if (p->sign(sig, &siglen, msg, mlen, sk) || siglen != p->sigb || siglen < 2) { fail = 2; break; }
    if (p->verify(sig, siglen, msg, mlen, pk)) { fail = 3; break; }
    if (mlen == 0 && p->verify(sig, siglen, NULL, 0, pk)) { fail = 3; break; } /* NULL empty message */
    if (mlen) {
      msg[0] ^= 1;
      if (!p->verify(sig, siglen, msg, mlen, pk)) fail = 4;
      msg[0] ^= 1;
    }
    if (!p->verify(sig, siglen, msg, mlen + 1, pk)) fail = 4;
    /* one bit flipped in every region of the signature: salt, sibling path, hidden-leaf
     * commitments, corrections, check values, hash_piop, proof-of-work counter */
    {
      const size_t pos[] = {0, siglen / 16, siglen / 8, siglen / 4, siglen / 2, 3 * siglen / 4,
                            siglen - 40, siglen - 5, siglen - 4, siglen - 1};
      for (size_t j = 0; j < sizeof pos / sizeof pos[0]; j++) {
        sig[pos[j]] ^= (uint8_t)(1u << (j & 7));
        if (!p->verify(sig, siglen, msg, mlen, pk)) fail = 5;
        sig[pos[j]] ^= (uint8_t)(1u << (j & 7));
      }
    }
    /* wrong lengths: truncated by 1, half, empty, extended by 1 */
    if (!p->verify(sig, siglen - 1, msg, mlen, pk)) fail = 7;
    if (!p->verify(sig, siglen / 2, msg, mlen, pk)) fail = 7;
    if (!p->verify(sig, 0, msg, mlen, pk)) fail = 7;
    sig[siglen] = 0;
    if (!p->verify(sig, siglen + 1, msg, mlen, pk)) fail = 7;
    /* wrong public key (seed part, syndrome part) */
    memcpy(pk2, pk, p->pkb);
    pk2[0] ^= 1;
    if (!p->verify(sig, siglen, msg, mlen, pk2)) fail = 9;
    pk2[0] ^= 1;
    pk2[p->pkb - 1] ^= 0x80;
    if (!p->verify(sig, siglen, msg, mlen, pk2)) fail = 9;
    /* garbage of the right length: all zero, all ones, pseudo-random; then a valid signature
     * whose body is random but whose hash_piop/counter trailer is kept (so the proof of work
     * still passes and the GGM opening / VOLE reconstruction run on garbage), and a valid
     * signature with a random tail */
    memset(bad, 0, p->sigb);
    if (!p->verify(bad, p->sigb, msg, mlen, pk)) fail = 10;
    memset(bad, 0xFF, p->sigb);
    if (!p->verify(bad, p->sigb, msg, mlen, pk)) fail = 10;
    for (int j = 0; j < 8 && !fail; j++) {
      fuzz_bytes(bad, p->sigb);
      if (!p->verify(bad, p->sigb, msg, mlen, pk)) fail = 10;
    }
    for (int j = 0; j < 6 && !fail; j++) {
      const size_t trailer = 2 * (p->pkb >= 132 ? 32 : (p->pkb >= 98 ? 24 : 16)) + 4;
      memcpy(bad, sig, p->sigb);
      if (j < 3) fuzz_bytes(bad, (p->sigb - trailer) >> j); /* random prefix, PoW intact */
      else fuzz_bytes(bad + p->sigb - (size_t)(j - 2) * 24, (size_t)(j - 2) * 24);
      if (!p->verify(bad, p->sigb, msg, mlen, pk)) fail = 11;
    }
  }
  if (!fail) {
    /* argument checks and RNG failure propagation */
    size_t siglen = 12345;
    if (!p->keypair(NULL, sk) || !p->keypair(pk, NULL)) fail = 12;
    if (!p->sign(NULL, &siglen, msg, 1, sk) || !p->sign(sig, NULL, msg, 1, sk) ||
        !p->sign(sig, &siglen, NULL, 1, sk) || !p->sign(sig, &siglen, msg, 1, NULL)) fail = 12;
    if (!p->verify(NULL, p->sigb, msg, 1, pk) || !p->verify(sig, p->sigb, NULL, 1, pk) ||
        !p->verify(sig, p->sigb, msg, 1, NULL)) fail = 12;
    /* a message length whose bit count does not fit in a size_t is rejected before any byte
     * of the message is read */
    siglen = 12345;
    if (!p->sign(sig, &siglen, msg, SIZE_MAX, sk) || siglen != 0 ||
        !p->verify(sig, p->sigb, msg, SIZE_MAX, pk)) fail = 12;
    nc_randombytes_set_hook(failing_randombytes);
    if (!p->keypair(pk2, bad)) fail = 13;
    siglen = 12345;
    if (!p->sign(bad, &siglen, msg, 1, sk) || siglen != 0) fail = 13;
    nc_randombytes_set_hook(NULL);
  }
  free(pk); free(sk); free(sig); free(bad); free(pk2);
  printf("  roundtrip/negative %-22s x%d: %s", p->name, p->roundtrips, fail ? "FAIL" : "ok\n");
  if (fail) printf(" (stage %d)\n", fail);
  return fail != 0;
}

/* ------------------------------------------------------------------ KAT */
#define KAT_MAX_FILE_BYTES ((long)8 << 20) /* trimmed .rsp files are far smaller */
#define KAT_MAX_MLEN ((size_t)1 << 16)      /* NIST KAT messages are <= 3300 bytes */

static char *read_file(const char *fn) {
  FILE *f = fopen(fn, "rb");
  if (!f) return NULL;
  char *buf = NULL;
  long n = -1;
  if (fseek(f, 0, SEEK_END) == 0) n = ftell(f);
  if (n >= 0 && n <= KAT_MAX_FILE_BYTES && fseek(f, 0, SEEK_SET) == 0) {
    buf = malloc((size_t)n + 1);
    if (buf && fread(buf, 1, (size_t)n, f) == (size_t)n) {
      buf[n] = 0;
    } else {
      free(buf);
      buf = NULL;
    }
  }
  fclose(f);
  return buf;
}

/* Locate "key = " at or after *pos; returns pointer to the value (NULL if absent) and advances
 * *pos past the line. */
static const char *find_field(const char **pos, const char *key) {
  char pat[32];
  snprintf(pat, sizeof pat, "\n%s = ", key);
  const char *p = strstr(*pos, pat);
  if (!p) return NULL;
  p += strlen(pat);
  const char *e = strchr(p, '\n');
  *pos = e ? e : p + strlen(p);
  return p;
}

static int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Decode exactly n bytes of hex at h; fails (instead of reading past the line) if the value is
 * missing or shorter than 2n hex digits. */
static int hex_to_bin(const char *h, uint8_t *out, size_t n) {
  if (!h) return -1;
  for (size_t i = 0; i < n; i++) {
    int hi = hexval(h[2 * i]), lo;
    if (hi < 0) return -1;
    lo = hexval(h[2 * i + 1]);
    if (lo < 0) return -1;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return 0;
}

/* Parse a bounded decimal length field; -1 on missing/invalid/out-of-range value. */
static int parse_len(const char *v, size_t max, size_t *out) {
  if (!v || *v < '0' || *v > '9') return -1;
  char *end = NULL;
  unsigned long x = strtoul(v, &end, 10);
  if (end == v || (*end != '\n' && *end != '\r' && *end != 0) || x > max) return -1;
  *out = (size_t)x;
  return 0;
}

static int kat(const ps_t *p) {
  char *txt = read_file(p->kat);
  if (!txt) { printf("  KAT %-22s: cannot read %s\n", p->name, p->kat); return 1; }
  const char *pos = txt;
  int fail = 0, n = 0;
  uint8_t *pk = malloc(p->pkb), *sk = malloc(p->skb), *sig = malloc(p->sigb);
  uint8_t *epk = malloc(p->pkb), *esk = malloc(p->skb);
  if (!pk || !sk || !sig || !epk || !esk) fail = 7;
  while (!fail) {
    const char *v;
    if (!(v = find_field(&pos, "count"))) break;
    uint8_t seed[48];
    size_t mlen = 0, smlen = 0;
    if (hex_to_bin(find_field(&pos, "seed"), seed, sizeof seed) ||
        parse_len(find_field(&pos, "mlen"), KAT_MAX_MLEN, &mlen)) { fail = 1; break; }
    /* mlen <= KAT_MAX_MLEN, so mlen + sigb cannot overflow */
    uint8_t *msg = malloc(mlen + 1), *esm = malloc(mlen + p->sigb);
    if (!msg || !esm) { fail = 7; free(msg); free(esm); break; }
    if (hex_to_bin(find_field(&pos, "msg"), msg, mlen) || hex_to_bin(find_field(&pos, "pk"), epk, p->pkb) ||
        hex_to_bin(find_field(&pos, "sk"), esk, p->skb) ||
        parse_len(find_field(&pos, "smlen"), KAT_MAX_MLEN + p->sigb, &smlen)) {
      fail = 1; free(msg); free(esm); break;
    }
    if (smlen != mlen + p->sigb || hex_to_bin(find_field(&pos, "sm"), esm, smlen)) {
      fail = 2; free(msg); free(esm); break;
    }
    size_t siglen = 0;
    drbg_init(seed);
    nc_randombytes_set_hook(drbg_randombytes);
    int r = p->keypair(pk, sk) || p->sign(sig, &siglen, msg, mlen, sk);
    nc_randombytes_set_hook(NULL);
    if (r || memcmp(pk, epk, p->pkb) || memcmp(sk, esk, p->skb)) fail = 3;
    else if (siglen != p->sigb || memcmp(esm, msg, mlen) || memcmp(sig, esm + mlen, p->sigb)) fail = 4;
    else if (p->verify(esm + mlen, p->sigb, msg, mlen, epk)) fail = 5;
    free(msg); free(esm);
    if (fail) break;
    n++;
  }
  /* the trimmed files hold the first 10 (cat1) or 5 (cat3/cat5) official vectors; the complete
   * 100-vector files can be run by pointing the working directory at them */
  if (!fail && n < p->min_vectors) fail = 6;
  free(pk); free(sk); free(sig); free(epk); free(esk); free(txt);
  printf("  KAT %-22s: %d vector(s) %s", p->name, n, fail ? "FAIL" : "match\n");
  if (fail) printf(" (stage %d at vector %d)\n", fail, n);
  return fail != 0;
}

int main(void) {
  int fails = 0;
  printf("SDitH (round 3, v3.0.0) tests\n");
  for (size_t i = 0; i < sizeof SETS / sizeof SETS[0]; i++) {
    fails += roundtrip(&SETS[i]);
    fails += kat(&SETS[i]);
    fflush(stdout);
  }
  printf(fails ? "FAILED (%d)\n" : "ALL OK\n", fails);
  return fails != 0;
}
