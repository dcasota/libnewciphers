/* libnewciphers: constant-time replacement for SDitH's portable AES-128 / Rijndael-256 path.
 *
 * Replaces (in the build) upstream lib/aes/{aes_ansi_littleendian_ref.c, rijndael256.c,
 * aes128_ctrle_special_ref.c, rijndael256_ctrle_special_ref.c}, whose T-table / S-box-table
 * lookups are indexed by secret data (GGM seeds are AES keys).
 *
 * Same external API and the same round-key byte layout (round key r = bytes 16r..16r+15 for
 * AES-128, 32r..32r+31 for Rijndael-256, i.e. the standard FIPS-197 / AES-NI layout), so all
 * outputs are byte-identical to upstream (KAT-preserving).
 *
 * Technique: the state of up to 64 bytes (4 AES blocks or 2 Rijndael-256 blocks) is kept in
 * byte form; SubBytes transposes it into 8 bit-planes with BearSSL's ortho() and evaluates the
 * Boyar-Peralta S-box circuit (both from BearSSL aes_ct64, (c) 2016 Thomas Pornin, MIT
 * license); ShiftRows is a fixed (public) byte permutation and MixColumns uses branch-free
 * SWAR xtime. No secret-dependent branches or memory addresses.
 */
#include <stdint.h>
#include <string.h>

#include "nc_common.h" /* nc_memzero */
#include "aes128_ctrle.h"
#include "aes_ansi_ref.h"
#include "rijndael256.h"
#include "rijndael256_ctrle.h"

/* Optimisation barrier: hides the value of v from the optimiser and emits no instruction. Used
 * where a compiler would otherwise run a loop on a secret-derived value (see
 * aes128_nocarry_ct). Without inline assembly it is a no-op. */
#if defined(__GNUC__) || defined(__clang__)
#define SDITH_CT_OPAQUE(v) __asm__("" : "+r"(v))
#else
#define SDITH_CT_OPAQUE(v) ((void)0)
#endif

/* ---------------- bitsliced S-box (BearSSL br_aes_ct64_bitslice_Sbox, MIT) ---------------- */
static void ct_sbox_bitsliced(uint64_t *q) {
  uint64_t x0, x1, x2, x3, x4, x5, x6, x7;
  uint64_t y1, y2, y3, y4, y5, y6, y7, y8, y9;
  uint64_t y10, y11, y12, y13, y14, y15, y16, y17, y18, y19;
  uint64_t y20, y21;
  uint64_t z0, z1, z2, z3, z4, z5, z6, z7, z8, z9;
  uint64_t z10, z11, z12, z13, z14, z15, z16, z17;
  uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9;
  uint64_t t10, t11, t12, t13, t14, t15, t16, t17, t18, t19;
  uint64_t t20, t21, t22, t23, t24, t25, t26, t27, t28, t29;
  uint64_t t30, t31, t32, t33, t34, t35, t36, t37, t38, t39;
  uint64_t t40, t41, t42, t43, t44, t45, t46, t47, t48, t49;
  uint64_t t50, t51, t52, t53, t54, t55, t56, t57, t58, t59;
  uint64_t t60, t61, t62, t63, t64, t65, t66, t67;
  uint64_t s0, s1, s2, s3, s4, s5, s6, s7;

  x0 = q[7];
  x1 = q[6];
  x2 = q[5];
  x3 = q[4];
  x4 = q[3];
  x5 = q[2];
  x6 = q[1];
  x7 = q[0];

  y14 = x3 ^ x5;
  y13 = x0 ^ x6;
  y9 = x0 ^ x3;
  y8 = x0 ^ x5;
  t0 = x1 ^ x2;
  y1 = t0 ^ x7;
  y4 = y1 ^ x3;
  y12 = y13 ^ y14;
  y2 = y1 ^ x0;
  y5 = y1 ^ x6;
  y3 = y5 ^ y8;
  t1 = x4 ^ y12;
  y15 = t1 ^ x5;
  y20 = t1 ^ x1;
  y6 = y15 ^ x7;
  y10 = y15 ^ t0;
  y11 = y20 ^ y9;
  y7 = x7 ^ y11;
  y17 = y10 ^ y11;
  y19 = y10 ^ y8;
  y16 = t0 ^ y11;
  y21 = y13 ^ y16;
  y18 = x0 ^ y16;

  t2 = y12 & y15;
  t3 = y3 & y6;
  t4 = t3 ^ t2;
  t5 = y4 & x7;
  t6 = t5 ^ t2;
  t7 = y13 & y16;
  t8 = y5 & y1;
  t9 = t8 ^ t7;
  t10 = y2 & y7;
  t11 = t10 ^ t7;
  t12 = y9 & y11;
  t13 = y14 & y17;
  t14 = t13 ^ t12;
  t15 = y8 & y10;
  t16 = t15 ^ t12;
  t17 = t4 ^ t14;
  t18 = t6 ^ t16;
  t19 = t9 ^ t14;
  t20 = t11 ^ t16;
  t21 = t17 ^ y20;
  t22 = t18 ^ y19;
  t23 = t19 ^ y21;
  t24 = t20 ^ y18;

  t25 = t21 ^ t22;
  t26 = t21 & t23;
  t27 = t24 ^ t26;
  t28 = t25 & t27;
  t29 = t28 ^ t22;
  t30 = t23 ^ t24;
  t31 = t22 ^ t26;
  t32 = t31 & t30;
  t33 = t32 ^ t24;
  t34 = t23 ^ t33;
  t35 = t27 ^ t33;
  t36 = t24 & t35;
  t37 = t36 ^ t34;
  t38 = t27 ^ t36;
  t39 = t29 & t38;
  t40 = t25 ^ t39;

  t41 = t40 ^ t37;
  t42 = t29 ^ t33;
  t43 = t29 ^ t40;
  t44 = t33 ^ t37;
  t45 = t42 ^ t41;
  z0 = t44 & y15;
  z1 = t37 & y6;
  z2 = t33 & x7;
  z3 = t43 & y16;
  z4 = t40 & y1;
  z5 = t29 & y7;
  z6 = t42 & y11;
  z7 = t45 & y17;
  z8 = t41 & y10;
  z9 = t44 & y12;
  z10 = t37 & y3;
  z11 = t33 & y4;
  z12 = t43 & y13;
  z13 = t40 & y5;
  z14 = t29 & y2;
  z15 = t42 & y9;
  z16 = t45 & y14;
  z17 = t41 & y8;

  t46 = z15 ^ z16;
  t47 = z10 ^ z11;
  t48 = z5 ^ z13;
  t49 = z9 ^ z10;
  t50 = z2 ^ z12;
  t51 = z2 ^ z5;
  t52 = z7 ^ z8;
  t53 = z0 ^ z3;
  t54 = z6 ^ z7;
  t55 = z16 ^ z17;
  t56 = z12 ^ t48;
  t57 = t50 ^ t53;
  t58 = z4 ^ t46;
  t59 = z3 ^ t54;
  t60 = t46 ^ t57;
  t61 = z14 ^ t57;
  t62 = t52 ^ t58;
  t63 = t49 ^ t58;
  t64 = z4 ^ t59;
  t65 = t61 ^ t62;
  t66 = z1 ^ t63;
  s0 = t59 ^ t63;
  s6 = t56 ^ ~t62;
  s7 = t48 ^ ~t60;
  t67 = t64 ^ t65;
  s3 = t53 ^ t66;
  s4 = t51 ^ t66;
  s5 = t47 ^ t65;
  s1 = t64 ^ ~s3;
  s2 = t55 ^ ~t67;

  q[7] = s0;
  q[6] = s1;
  q[5] = s2;
  q[4] = s3;
  q[3] = s4;
  q[2] = s5;
  q[1] = s6;
  q[0] = s7;
}

/* BearSSL br_aes_ct64_ortho (MIT): 8x8 bit transposition inside each byte position, an
 * involution. With q[w] = 8 state bytes, afterwards q[r] holds bit r of all 64 bytes. */
static void ct_ortho(uint64_t *q) {
#define CT_SWAPN(cl, ch, s, x, y)                                      \
  do {                                                                 \
    uint64_t a_ = (x), b_ = (y);                                       \
    (x) = (a_ & (uint64_t)(cl)) | ((b_ & (uint64_t)(cl)) << (s));      \
    (y) = ((a_ & (uint64_t)(ch)) >> (s)) | (b_ & (uint64_t)(ch));      \
  } while (0)
#define CT_SWAP2(x, y) CT_SWAPN(0x5555555555555555ULL, 0xAAAAAAAAAAAAAAAAULL, 1, x, y)
#define CT_SWAP4(x, y) CT_SWAPN(0x3333333333333333ULL, 0xCCCCCCCCCCCCCCCCULL, 2, x, y)
#define CT_SWAP8(x, y) CT_SWAPN(0x0F0F0F0F0F0F0F0FULL, 0xF0F0F0F0F0F0F0F0ULL, 4, x, y)
  CT_SWAP2(q[0], q[1]);
  CT_SWAP2(q[2], q[3]);
  CT_SWAP2(q[4], q[5]);
  CT_SWAP2(q[6], q[7]);
  CT_SWAP4(q[0], q[2]);
  CT_SWAP4(q[1], q[3]);
  CT_SWAP4(q[4], q[6]);
  CT_SWAP4(q[5], q[7]);
  CT_SWAP8(q[0], q[4]);
  CT_SWAP8(q[1], q[5]);
  CT_SWAP8(q[2], q[6]);
  CT_SWAP8(q[3], q[7]);
#undef CT_SWAP2
#undef CT_SWAP4
#undef CT_SWAP8
#undef CT_SWAPN
}

/* AES S-box applied to all 64 bytes of st, constant time. */
static void ct_subbytes64(uint8_t st[64]) {
  uint64_t q[8];
  memcpy(q, st, 64); /* little-endian host assumed (as upstream) */
  ct_ortho(q);
  ct_sbox_bitsliced(q);
  ct_ortho(q);
  memcpy(st, q, 64);
}

/* AES S-box on the 4 bytes of a word (key schedule SubWord), constant time. */
static uint32_t ct_subword(uint32_t w) {
  uint64_t q[8] = {0};
  q[0] = w;
  ct_ortho(q);
  ct_sbox_bitsliced(q);
  ct_ortho(q);
  return (uint32_t)q[0];
}

static inline uint32_t ld32(const uint8_t *p) {
  uint32_t v;
  memcpy(&v, p, 4);
  return v;
}
static inline void st32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

/* MixColumns on one column word (byte i = row i), branch-free xtime. */
static inline uint32_t mix_column(uint32_t x) {
  uint32_t r1 = rotr32(x, 8), r2 = rotr32(x, 16), r3 = rotr32(x, 24);
  uint32_t t = x ^ r1;
  uint32_t xt = ((t & 0x7f7f7f7fu) << 1) ^ (((t >> 7) & 0x01010101u) * 0x1bu);
  return xt ^ r1 ^ r2 ^ r3;
}

/* ---------------------------------- AES-128 ---------------------------------- */
/* Encrypt up to 4 blocks; block b uses round keys rk[b] (176 bytes each). */
static void aes128_enc_x4(uint8_t *out[4], const uint8_t *in[4], const uint8_t *rk[4], int n) {
  uint8_t st[64], tmp[64];
  memset(st, 0, sizeof st);
  for (int b = 0; b < n; b++) memcpy(st + 16 * b, in[b], 16);
  for (int r = 0; r <= 10; r++) {
    if (r > 0) {
      ct_subbytes64(st);
      /* ShiftRows: new[4c + i] = old[4((c + i) mod 4) + i] (public permutation) */
      for (int b = 0; b < 4; b++)
        for (int c = 0; c < 4; c++)
          for (int i = 0; i < 4; i++) tmp[16 * b + 4 * c + i] = st[16 * b + 4 * ((c + i) & 3) + i];
      if (r < 10) {
        for (int k = 0; k < 16; k++) st32(st + 4 * k, mix_column(ld32(tmp + 4 * k)));
      } else {
        memcpy(st, tmp, 64);
      }
    }
    for (int b = 0; b < n; b++)
      for (int i = 0; i < 16; i++) st[16 * b + i] ^= rk[b][16 * r + i];
  }
  for (int b = 0; b < n; b++) memcpy(out[b], st + 16 * b, 16);
  nc_memzero(st, sizeof st);
  nc_memzero(tmp, sizeof tmp);
}

EXPORT void aes128_set_key_ref(void *rk, const void *key128) {
  static const uint8_t rcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};
  uint32_t w[44];
  for (int i = 0; i < 4; i++) w[i] = ld32((const uint8_t *)key128 + 4 * i);
  for (int i = 4; i < 44; i++) {
    uint32_t t = w[i - 1];
    if ((i & 3) == 0) t = ct_subword(rotr32(t, 8)) ^ rcon[i / 4 - 1]; /* i is public */
    w[i] = w[i - 4] ^ t;
  }
  for (int i = 0; i < 44; i++) st32((uint8_t *)rk + 4 * i, w[i]);
  nc_memzero(w, sizeof w);
}

EXPORT void aes128_encrypt_1block_ref(void *out_ct128, const void *in_pt128, const void *rk) {
  uint8_t *o[4] = {out_ct128};
  const uint8_t *in[4] = {in_pt128};
  const uint8_t *k[4] = {rk};
  aes128_enc_x4(o, in, k, 1);
}

EXPORT void aes128_key_schedule_x1_ref(void *rk0, const void *k0) { aes128_set_key_ref(rk0, k0); }
EXPORT void aes128_key_schedule_x2_ref(void *rk0, void *rk1, const void *k0, const void *k1) {
  aes128_set_key_ref(rk0, k0);
  aes128_set_key_ref(rk1, k1);
}
EXPORT void aes128_key_schedule_x3_ref(void *rk0, void *rk1, void *rk2, const void *k0, const void *k1,
                                       const void *k2) {
  aes128_set_key_ref(rk0, k0);
  aes128_set_key_ref(rk1, k1);
  aes128_set_key_ref(rk2, k2);
}
EXPORT void aes128_key_schedule_x4_ref(void *rk0, void *rk1, void *rk2, void *rk3,  //
                                       const void *k0, const void *k1, const void *k2, const void *k3) {
  aes128_set_key_ref(rk0, k0);
  aes128_set_key_ref(rk1, k1);
  aes128_set_key_ref(rk2, k2);
  aes128_set_key_ref(rk3, k3);
}

/* no-carry CTR: block i = Enc(ctr with low 64 bits += i), 4 blocks per bitsliced batch */
static void aes128_nocarry_ct(void *out, const void *round_keys, const void *ctr_block, uint64_t nblocks) {
  uint8_t ctr[4][16];
  uint8_t *oo = (uint8_t *)out;
  uint64_t lo;
  memcpy(&lo, ctr_block, 8);
  for (int b = 0; b < 4; b++) memcpy(ctr[b] + 8, (const uint8_t *)ctr_block + 8, 8);
  for (uint64_t i = 0; i < nblocks; i += 4) {
    int n = (nblocks - i) >= 4 ? 4 : (int)(nblocks - i);
    uint8_t *o[4];
    const uint8_t *in[4];
    const uint8_t *k[4];
    for (int b = 0; b < n; b++) {
      /* lo is secret-derived (the counter block comes from a seed). It passes an optimisation
       * barrier in every iteration: GCC 13 -O2 for AArch64 otherwise runs this loop on
       * c = lo + i + b, ends it by comparing c with lo + i + n, and addresses o[], in[] and k[]
       * through c (minus a base that cancels lo). Same iterations and same addresses, but a
       * jump and three addresses computed from secret-derived values. With the barrier the
       * public b stays the loop counter and the index. */
      uint64_t ls = lo;
      SDITH_CT_OPAQUE(ls);
      uint64_t c = ls + i + (uint64_t)b; /* low-64 increment only, no middle carry */
      memcpy(ctr[b], &c, 8);
      o[b] = oo + 16 * (i + (uint64_t)b);
      in[b] = ctr[b];
      k[b] = (const uint8_t *)round_keys;
    }
    aes128_enc_x4(o, in, k, n);
  }
}
EXPORT void aes128_ctrle_nocarry_1block_ref(void *out, const void *round_keys, const void *ctr_block) {
  aes128_nocarry_ct(out, round_keys, ctr_block, 1);
}
EXPORT void aes128_ctrle_nocarry_2block_ref(void *out, const void *round_keys, const void *ctr_block) {
  aes128_nocarry_ct(out, round_keys, ctr_block, 2);
}
EXPORT void aes128_ctrle_nocarry_3blocks_ref(void *out, const void *round_keys, const void *ctr_block) {
  aes128_nocarry_ct(out, round_keys, ctr_block, 3);
}
EXPORT void aes128_ctrle_nocarry_4blocks_ref(void *out, const void *round_keys, const void *ctr_block) {
  aes128_nocarry_ct(out, round_keys, ctr_block, 4);
}
EXPORT void aes128_ctrle_nocarry_nblocks_ref(void *out, const void *round_keys, const void *ctr_block,
                                             uint64_t nblocks) {
  aes128_nocarry_ct(out, round_keys, ctr_block, nblocks);
}

/* -------------------------------- Rijndael-256 -------------------------------- */
/* Encrypt up to 2 blocks of 32 bytes with round keys rk[b] (480 bytes each). */
static void rijndael256_enc_x2(uint8_t *out[2], const uint8_t *in[2], const uint8_t *rk[2], int n) {
  static const int shift[4] = {0, 1, 3, 4}; /* Nb = 8: C1 = 1, C2 = 3, C3 = 4 */
  uint8_t st[64], tmp[64];
  memset(st, 0, sizeof st);
  for (int b = 0; b < n; b++) memcpy(st + 32 * b, in[b], 32);
  for (int r = 0; r <= Nr; r++) {
    if (r > 0) {
      ct_subbytes64(st);
      for (int b = 0; b < 2; b++)
        for (int c = 0; c < 8; c++)
          for (int i = 0; i < 4; i++) tmp[32 * b + 4 * c + i] = st[32 * b + 4 * ((c + shift[i]) & 7) + i];
      if (r < Nr) {
        for (int k = 0; k < 16; k++) st32(st + 4 * k, mix_column(ld32(tmp + 4 * k)));
      } else {
        memcpy(st, tmp, 64);
      }
    }
    for (int b = 0; b < n; b++)
      for (int i = 0; i < 32; i++) st[32 * b + i] ^= rk[b][32 * r + i];
  }
  for (int b = 0; b < n; b++) memcpy(out[b], st + 32 * b, 32);
  nc_memzero(st, sizeof st);
  nc_memzero(tmp, sizeof tmp);
}

void rijndael256_key_schedule_ref(rijndael256_rk_t *roundkeys, const uint8_t key[32]) {
  static const uint8_t rc[14] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
                                 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d};
  uint32_t w[8 * (Nr + 1)];
  for (int i = 0; i < 8; i++) w[i] = ld32(key + 4 * i);
  for (int i = 8; i < 8 * (Nr + 1); i++) {
    uint32_t t = w[i - 1];
    if ((i & 7) == 0) /* i is public */
      t = ct_subword(rotr32(t, 8)) ^ rc[i / 8 - 1];
    else if ((i & 7) == 4)
      t = ct_subword(t);
    w[i] = w[i - 8] ^ t;
  }
  for (int i = 0; i < 8 * (Nr + 1); i++) st32((uint8_t *)roundkeys + 4 * i, w[i]);
  nc_memzero(w, sizeof w);
}

void rijndael256_encrypt_1block_ref(uint8_t res[32], const uint8_t x[32], const rijndael256_rk_t *roundkeys) {
  uint8_t *o[2] = {res};
  const uint8_t *in[2] = {x};
  const uint8_t *k[2] = {(const uint8_t *)roundkeys};
  rijndael256_enc_x2(o, in, k, 1);
}

EXPORT void rijndael256_key_schedule_x1_ref(void *rk0, const void *k0) { rijndael256_key_schedule_ref(rk0, k0); }
EXPORT void rijndael256_key_schedule_x2_ref(void *rk0, void *rk1, const void *k0, const void *k1) {
  rijndael256_key_schedule_ref(rk0, k0);
  rijndael256_key_schedule_ref(rk1, k1);
}
EXPORT void rijndael256_key_schedule_x3_ref(void *rk0, void *rk1, void *rk2,  //
                                            const void *k0, const void *k1, const void *k2) {
  rijndael256_key_schedule_ref(rk0, k0);
  rijndael256_key_schedule_ref(rk1, k1);
  rijndael256_key_schedule_ref(rk2, k2);
}
EXPORT void rijndael256_key_schedule_x4_ref(void *rk0, void *rk1, void *rk2, void *rk3,  //
                                            const void *k0, const void *k1, const void *k2, const void *k3) {
  rijndael256_key_schedule_ref(rk0, k0);
  rijndael256_key_schedule_ref(rk1, k1);
  rijndael256_key_schedule_ref(rk2, k2);
  rijndael256_key_schedule_ref(rk3, k3);
}

static void rijndael256_nocarry_ct(void *out, const void *round_keys, const void *ctr_block, uint64_t nblocks) {
  uint8_t ctr[2][32];
  uint8_t *oo = (uint8_t *)out;
  uint64_t lo;
  memcpy(&lo, ctr_block, 8);
  for (int b = 0; b < 2; b++) memcpy(ctr[b] + 8, (const uint8_t *)ctr_block + 8, 24);
  for (uint64_t i = 0; i < nblocks; i += 2) {
    int n = (nblocks - i) >= 2 ? 2 : 1;
    uint8_t *o[2];
    const uint8_t *in[2];
    const uint8_t *k[2];
    for (int b = 0; b < n; b++) {
      uint64_t c = lo + i + (uint64_t)b; /* low-64 increment only */
      memcpy(ctr[b], &c, 8);
      o[b] = oo + 32 * (i + (uint64_t)b);
      in[b] = ctr[b];
      k[b] = (const uint8_t *)round_keys;
    }
    rijndael256_enc_x2(o, in, k, n);
  }
}
EXPORT void rijndael256_ctrle_nocarry_1block_ref(void *out, const void *round_keys, const void *ctr_block) {
  rijndael256_nocarry_ct(out, round_keys, ctr_block, 1);
}
EXPORT void rijndael256_ctrle_nocarry_2block_ref(void *out, const void *round_keys, const void *ctr_block) {
  rijndael256_nocarry_ct(out, round_keys, ctr_block, 2);
}
EXPORT void rijndael256_ctrle_nocarry_nblocks_ref(void *out, const void *round_keys, const void *ctr_block,
                                                  uint64_t nblocks) {
  rijndael256_nocarry_ct(out, round_keys, ctr_block, nblocks);
}
