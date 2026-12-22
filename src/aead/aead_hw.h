/* libnewciphers - nc_aead: optional hardware backends for AES and GHASH (internal, header-only).
 *
 *   x86-64:  AES-NI + PCLMULQDQ                               (GCC / clang)
 *   AArch64: ARMv8 Cryptography Extensions, AES + PMULL       (GCC / clang)
 *
 * Whether the CPU has the instructions is asked at run time from the shared detection module
 * of nc_common (src/common/nc_cpu.h); this file only names what it needs (AEAD_HW_NEED).
 *
 * Compiled only with -DNC_AEAD_HWACCEL (CMake option NC_AEAD_HWACCEL) and only for these two
 * architectures with GCC or clang; everything else uses the portable code.  The functions carry
 * target attributes, so the rest of the library is still built for the baseline instruction set
 * and the binary runs on CPUs without the extensions (the dispatcher in nc_aead.c never calls
 * these functions there).
 *
 * The instructions used (AESENC / AESDEC / AESIMC / PCLMULQDQ, AESE / AESD / AESMC / AESIMC /
 * PMULL) have data-independent timing by design; the code around them is straight-line.  The
 * round keys come from the portable key schedule (aead_aes_setkey), so no key-dependent code
 * exists only in a backend.  GHASH uses the hardware 64 x 64 -> 128 carry-less multiplication in
 * the same Karatsuba / reduction scheme as the portable code (aead_ghash_reduce), on 128-bit
 * vectors and with one reduction per eight blocks (aggregated reduction, powers of H
 * precomputed per key: see "common to both backends").
 *
 * Every backend provides (backend-specific part):
 *   AEAD_HW                         defined to 1
 *   AEAD_HW_NEED                    the nc_cpu.h features the backend needs
 *   AEAD_HW_PAR                     8, blocks per AES pass
 *   aead_hw_encrypt_block / aead_hw_decrypt_block (rk, nr, out, in)
 *   aead_hw_encrypt_par(rk, nr, buf, n), aead_hw_aes8(rk, nr, b[8]), aead_hw_clmul
 *   aead_v and AV_* (128-bit vector operations), aead_hw_bswap, aead_hw_ctrblock
 * and, written once on top of these (common part):
 *   aead_hw_ctr32(rk, nr, j0, ctr0, in, out, len)                       GCTR
 *   aead_hw_ghash_init(htab, h), aead_hw_ghash_aggr(y, htab, data, nblocks)   GHASH
 *   aead_hw_gcm_encrypt_bulk(...)                                       GCTR and GHASH in one loop
 *   aead_hw_ghash_blocks(y, h, data, nblocks)        one block at a time   (short inputs; test reference)
 *   aead_hw_ctr32_ref(rk, nr, j0, ctr0, in, out, len) the previous GCTR    (test reference) */
#ifndef NC_AEAD_HW_H
#define NC_AEAD_HW_H

#define AEAD_HW_X8(op) op(0) op(1) op(2) op(3) op(4) op(5) op(6) op(7)

#if defined(NC_AEAD_HWACCEL) && (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
/* ============================== x86-64: AES-NI + PCLMULQDQ ============================== */
#include <emmintrin.h>
#include <wmmintrin.h>
#define AEAD_HW 1
#define AEAD_HW_NAME "x86-64 AES-NI + PCLMULQDQ"
#define AEAD_HW_FN __attribute__((target("sse2,aes,pclmul")))
#define AEAD_HW_PAR 8
#define AEAD_HW_REF_PAR 8
#define AEAD_HW_NEED (NC_CPU_X86_SSE2 | NC_CPU_X86_AES | NC_CPU_X86_PCLMULQDQ)

#define AEAD_HW_LOAD(p)      _mm_loadu_si128((const __m128i *)(const void *)(p))
#define AEAD_HW_STORE(p, v)  _mm_storeu_si128((__m128i *)(void *)(p), (v))

/* one block, all rounds */
AEAD_HW_FN static void aead_hw_encrypt_block(const uint8_t *rk, unsigned nr, uint8_t out[16], const uint8_t in[16])
{
    __m128i b = _mm_xor_si128(AEAD_HW_LOAD(in), AEAD_HW_LOAD(rk));
    unsigned r;
    for (r = 1; r < nr; r++) b = _mm_aesenc_si128(b, AEAD_HW_LOAD(rk + 16 * r));
    b = _mm_aesenclast_si128(b, AEAD_HW_LOAD(rk + 16 * nr));
    AEAD_HW_STORE(out, b);
}

/* equivalent inverse cipher (FIPS 197 section 5.3.5): round keys 1 .. nr-1 through InvMixColumns */
AEAD_HW_FN static void aead_hw_decrypt_block(const uint8_t *rk, unsigned nr, uint8_t out[16], const uint8_t in[16])
{
    __m128i b = _mm_xor_si128(AEAD_HW_LOAD(in), AEAD_HW_LOAD(rk + 16 * nr));
    unsigned r;
    for (r = nr - 1; r >= 1; r--) b = _mm_aesdec_si128(b, _mm_aesimc_si128(AEAD_HW_LOAD(rk + 16 * r)));
    b = _mm_aesdeclast_si128(b, AEAD_HW_LOAD(rk));
    AEAD_HW_STORE(out, b);
}

/* n <= AEAD_HW_PAR blocks in parallel, in place in the 16 n bytes at buf */
AEAD_HW_FN static void aead_hw_encrypt_par(const uint8_t *rk, unsigned nr, uint8_t *buf, unsigned n)
{
    __m128i b[AEAD_HW_PAR], k = AEAD_HW_LOAD(rk);
    unsigned r, i;
    for (i = 0; i < n; i++) b[i] = _mm_xor_si128(AEAD_HW_LOAD(buf + 16 * i), k);
    for (r = 1; r < nr; r++) {
        k = AEAD_HW_LOAD(rk + 16 * r);
        for (i = 0; i < n; i++) b[i] = _mm_aesenc_si128(b[i], k);
    }
    k = AEAD_HW_LOAD(rk + 16 * nr);
    for (i = 0; i < n; i++) AEAD_HW_STORE(buf + 16 * i, _mm_aesenclast_si128(b[i], k));
}

/* 64 x 64 -> 128 carry-less multiplication */
AEAD_HW_FN static inline void aead_hw_clmul(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi)
{
    __m128i r = _mm_clmulepi64_si128(_mm_cvtsi64_si128((long long)a), _mm_cvtsi64_si128((long long)b), 0x00);
    *lo = (uint64_t)_mm_cvtsi128_si64(r);
    *hi = (uint64_t)_mm_cvtsi128_si64(_mm_unpackhi_epi64(r, r));
}

/* vector operations for the common code below; 64-bit lane 0 is the low half.  SSE2 only (no
 * SSSE3 PSHUFB: the backend needs no CPU feature beyond AEAD_HW_NEED). */
typedef __m128i aead_v;
#define AV_LOAD(p)          AEAD_HW_LOAD(p)
#define AV_STORE(p, v)      AEAD_HW_STORE(p, v)
#define AV_XOR(a, b)        _mm_xor_si128((a), (b))
#define AV_ZERO()           _mm_setzero_si128()
#define AV_SLL64(x, n)      _mm_slli_epi64((x), (n))
#define AV_SRL64(x, n)      _mm_srli_epi64((x), (n))
#define AV_UP8(x)           _mm_slli_si128((x), 8)          /* lane 0 -> lane 1, lane 0 = 0 */
#define AV_DN8(x)           _mm_srli_si128((x), 8)          /* lane 1 -> lane 0, lane 1 = 0 */
#define AV_CLMUL_LO(a, b)   _mm_clmulepi64_si128((a), (b), 0x00)
#define AV_CLMUL_HI(a, b)   _mm_clmulepi64_si128((a), (b), 0x11)
#define AV_FOLD(x)          _mm_xor_si128((x), _mm_shuffle_epi32((x), 0x4E))   /* lane 0 = lo ^ hi */
#define AV_FROM64(hi, lo)   _mm_set_epi64x((long long)(hi), (long long)(lo))
#define AV_TO64(v, hi, lo)  do { (lo) = (uint64_t)_mm_cvtsi128_si64(v); \
                                 (hi) = (uint64_t)_mm_cvtsi128_si64(_mm_unpackhi_epi64((v), (v))); } while (0)

/* the 16 bytes in reverse order, with SSE2 shuffles and shifts */
AEAD_HW_FN static inline aead_v aead_hw_bswap(aead_v x)
{
    x = _mm_shuffle_epi32(x, 0x1B);                                   /* 32-bit words reversed */
    x = _mm_shufflehi_epi16(_mm_shufflelo_epi16(x, 0xB1), 0xB1);      /* 16-bit halves swapped */
    return _mm_or_si128(_mm_slli_epi16(x, 8), _mm_srli_epi16(x, 8));  /* bytes swapped */
}

/* base (bytes 12..15 zero) with bytes 12..15 = cbe in memory order */
AEAD_HW_FN static inline aead_v aead_hw_ctrblock(aead_v base, uint32_t cbe)
{
    return _mm_or_si128(base, _mm_slli_si128(_mm_cvtsi32_si128((int)cbe), 12));
}

/* eight blocks, all rounds, in registers */
AEAD_HW_FN static inline void aead_hw_aes8(const uint8_t *rk, unsigned nr, aead_v b[8])
{
    aead_v k = AEAD_HW_LOAD(rk);
    unsigned r;
#define AEAD_HW_K0(i) b[i] = _mm_xor_si128(b[i], k);
#define AEAD_HW_KR(i) b[i] = _mm_aesenc_si128(b[i], k);
#define AEAD_HW_KL(i) b[i] = _mm_aesenclast_si128(b[i], k);
    AEAD_HW_X8(AEAD_HW_K0)
    for (r = 1; r < nr; r++) {
        k = AEAD_HW_LOAD(rk + 16 * r);
        AEAD_HW_X8(AEAD_HW_KR)
    }
    k = AEAD_HW_LOAD(rk + 16 * nr);
    AEAD_HW_X8(AEAD_HW_KL)
#undef AEAD_HW_K0
#undef AEAD_HW_KR
#undef AEAD_HW_KL
}

#elif defined(NC_AEAD_HWACCEL) && (defined(__GNUC__) || defined(__clang__)) && defined(__aarch64__)
/* ============================== AArch64: ARMv8 Cryptography Extensions ============================== */
#include <arm_neon.h>
#define AEAD_HW 1
#define AEAD_HW_NAME "AArch64 AES + PMULL"
#if defined(__clang__)
#define AEAD_HW_FN __attribute__((target("aes")))
#else
#define AEAD_HW_FN __attribute__((target("+aes")))
#endif
#define AEAD_HW_PAR 8
#define AEAD_HW_REF_PAR 4
#define AEAD_HW_NEED (NC_CPU_ARM_NEON | NC_CPU_ARM_AES | NC_CPU_ARM_PMULL)

/* AESE = AddRoundKey, SubBytes, ShiftRows; AESMC = MixColumns */
AEAD_HW_FN static void aead_hw_encrypt_block(const uint8_t *rk, unsigned nr, uint8_t out[16], const uint8_t in[16])
{
    uint8x16_t b = vld1q_u8(in);
    unsigned r;
    for (r = 0; r + 1 < nr; r++) b = vaesmcq_u8(vaeseq_u8(b, vld1q_u8(rk + 16 * r)));
    b = veorq_u8(vaeseq_u8(b, vld1q_u8(rk + 16 * (nr - 1))), vld1q_u8(rk + 16 * nr));
    vst1q_u8(out, b);
}

/* AESD = AddRoundKey, InvShiftRows, InvSubBytes.  InvMixColumns(s ^ k) = InvMixColumns(s) ^
 * InvMixColumns(k), so each middle round is AESD(AESIMC(state), AESIMC(round key)). */
AEAD_HW_FN static void aead_hw_decrypt_block(const uint8_t *rk, unsigned nr, uint8_t out[16], const uint8_t in[16])
{
    uint8x16_t b = vaesdq_u8(vld1q_u8(in), vld1q_u8(rk + 16 * nr));
    unsigned r;
    for (r = nr - 1; r >= 1; r--) b = vaesdq_u8(vaesimcq_u8(b), vaesimcq_u8(vld1q_u8(rk + 16 * r)));
    b = veorq_u8(b, vld1q_u8(rk));
    vst1q_u8(out, b);
}

AEAD_HW_FN static void aead_hw_encrypt_par(const uint8_t *rk, unsigned nr, uint8_t *buf, unsigned n)
{
    uint8x16_t b[AEAD_HW_PAR], k;
    unsigned r, i;
    for (i = 0; i < n; i++) b[i] = vld1q_u8(buf + 16 * i);
    for (r = 0; r + 1 < nr; r++) {
        k = vld1q_u8(rk + 16 * r);
        for (i = 0; i < n; i++) b[i] = vaesmcq_u8(vaeseq_u8(b[i], k));
    }
    k = vld1q_u8(rk + 16 * (nr - 1));
    for (i = 0; i < n; i++) b[i] = vaeseq_u8(b[i], k);
    k = vld1q_u8(rk + 16 * nr);
    for (i = 0; i < n; i++) vst1q_u8(buf + 16 * i, veorq_u8(b[i], k));
}

AEAD_HW_FN static inline void aead_hw_clmul(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi)
{
    uint64x2_t r = vreinterpretq_u64_p128(vmull_p64((poly64_t)a, (poly64_t)b));
    *lo = vgetq_lane_u64(r, 0);
    *hi = vgetq_lane_u64(r, 1);
}

/* vector operations for the common code below; 64-bit lane 0 is the low half */
typedef uint64x2_t aead_v;
#define AV_LOAD(p)          vreinterpretq_u64_u8(vld1q_u8((const uint8_t *)(p)))
#define AV_STORE(p, v)      vst1q_u8((uint8_t *)(p), vreinterpretq_u8_u64(v))
#define AV_XOR(a, b)        veorq_u64((a), (b))
#define AV_ZERO()           vdupq_n_u64(0)
#define AV_SLL64(x, n)      vshlq_n_u64((x), (n))
#define AV_SRL64(x, n)      vshrq_n_u64((x), (n))
#define AV_UP8(x)           vextq_u64(vdupq_n_u64(0), (x), 1)     /* lane 0 -> lane 1, lane 0 = 0 */
#define AV_DN8(x)           vextq_u64((x), vdupq_n_u64(0), 1)     /* lane 1 -> lane 0, lane 1 = 0 */
#define AV_CLMUL_LO(a, b)   vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64((a), 0), \
                                                             (poly64_t)vgetq_lane_u64((b), 0)))
#define AV_CLMUL_HI(a, b)   vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(a), vreinterpretq_p64_u64(b)))
#define AV_FOLD(x)          veorq_u64((x), vextq_u64((x), (x), 1))     /* lane 0 = lo ^ hi */
#define AV_FROM64(hi, lo)   vcombine_u64(vcreate_u64(lo), vcreate_u64(hi))
#define AV_TO64(v, hi, lo)  do { (lo) = vgetq_lane_u64((v), 0); (hi) = vgetq_lane_u64((v), 1); } while (0)

AEAD_HW_FN static inline aead_v aead_hw_bswap(aead_v x)
{
    uint64x2_t r = vreinterpretq_u64_u8(vrev64q_u8(vreinterpretq_u8_u64(x)));   /* bytes of each lane */
    return vextq_u64(r, r, 1);                                                  /* and the lanes */
}

AEAD_HW_FN static inline aead_v aead_hw_ctrblock(aead_v base, uint32_t cbe)
{
    return vreinterpretq_u64_u32(vsetq_lane_u32(cbe, vreinterpretq_u32_u64(base), 3));
}

AEAD_HW_FN static inline void aead_hw_aes8(const uint8_t *rk, unsigned nr, aead_v b[8])
{
    uint8x16_t s[8], k;
    unsigned r;
#define AEAD_HW_LD(i) s[i] = vreinterpretq_u8_u64(b[i]);
#define AEAD_HW_KR(i) s[i] = vaesmcq_u8(vaeseq_u8(s[i], k));
#define AEAD_HW_KP(i) s[i] = vaeseq_u8(s[i], k);
#define AEAD_HW_KL(i) b[i] = vreinterpretq_u64_u8(veorq_u8(s[i], k));
    AEAD_HW_X8(AEAD_HW_LD)
    for (r = 0; r + 1 < nr; r++) {
        k = vld1q_u8(rk + 16 * r);
        AEAD_HW_X8(AEAD_HW_KR)
    }
    k = vld1q_u8(rk + 16 * (nr - 1));
    AEAD_HW_X8(AEAD_HW_KP)
    k = vld1q_u8(rk + 16 * nr);
    AEAD_HW_X8(AEAD_HW_KL)
#undef AEAD_HW_LD
#undef AEAD_HW_KR
#undef AEAD_HW_KP
#undef AEAD_HW_KL
}

#endif

#if defined(AEAD_HW)
/* ============================== common to both backends ==============================
 * Written once on top of the vector operations each backend defines (aead_v, AV_*):
 * GCTR with counter blocks built in registers and eight blocks per pass, and GHASH with
 * aggregated reduction over eight blocks.
 *
 * GHASH representation.  A block B is byte-reversed into a vector whose 64-bit lane 1 is
 * B[0..7] and lane 0 is B[8..15], both read big-endian: the 128-bit integer of the vector is the
 * integer e[0] * 2^64 + e[1] of aead_ghash.h, i.e. the bit-reversed polynomial.  The product of
 * two such integers is reduced exactly as in aead_ghash_reduce (shift left by one, fold with
 * x^128 = x^7 + x^2 + x + 1), here on two lanes at a time.
 *
 * Aggregated reduction: with Y the running value and X_1 .. X_n the next n blocks,
 *     Y' = (Y ^ X_1) H^n ^ X_2 H^(n-1) ^ ... ^ X_n H,
 * so the n products are computed independently (Karatsuba, three carry-less multiplications
 * each), summed unreduced (the sum of 255-bit products is still 255 bits) and reduced once.
 * The powers H^1 .. H^8 are precomputed per key (aead_hw_ghash_init) into a table of
 * AEAD_HW_HTAB_BYTES = 256 bytes: H^i at offset 16 (i - 1), and at offset 128 + 16 (i - 1) the
 * same power with lane 0 = (high word ^ low word), the second Karatsuba operand.  The table is
 * part of the GCM state in nc_aead.c and is wiped with it after every operation.  It is read
 * at offsets that depend only on the public block count. */
#define AEAD_HW_HPOW 8
#define AEAD_HW_HTAB_BYTES (2 * 16 * AEAD_HW_HPOW)


/* the value whose native (little-endian) storage is c big-endian */
static inline uint32_t aead_hw_be32(uint32_t c)
{
    return (c >> 24) | ((c >> 8) & 0xFF00u) | ((c << 8) & 0xFF0000u) | (c << 24);
}

/* keystream of the eight counter blocks base | [c + b]_32, b = 0 .. 7, in registers */
AEAD_HW_FN static inline void aead_hw_ctr8(const uint8_t *rk, unsigned nr, aead_v base, uint32_t c, aead_v ks[8])
{
#define AEAD_HW_CTRB(b) ks[b] = aead_hw_ctrblock(base, aead_hw_be32(c + (uint32_t)(b)));
    AEAD_HW_X8(AEAD_HW_CTRB)
#undef AEAD_HW_CTRB
    aead_hw_aes8(rk, nr, ks);
}

/* GCTR with the 32-bit counter of SP 800-38D (see aead_gcm_ctr32 in nc_aead.c).  Whole groups of
 * eight blocks: counters and keystream in registers, 16-byte loads and stores; the last 1 .. 127
 * bytes: nb = ceil(rest / 16) counter blocks in a buffer.  The counter is derived from H when the
 * IV is not 96 bits long; the barrier after its increment keeps the compiler from turning it
 * into the induction variable of a loop exit (see the comment in aead_gcm_ctr32), and every loop
 * is bounded by the public length.  out and in may be equal. */
AEAD_HW_FN static void aead_hw_ctr32(const uint8_t *rk, unsigned nr, const uint8_t j0[16], uint32_t ctr0,
                                     const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ks[16 * AEAD_HW_PAR];
    aead_v base, kv[8];
    size_t i = 0, j;
    uint32_t c = ctr0;
    memcpy(ks, j0, 12);
    memset(ks + 12, 0, 4);
    base = AV_LOAD(ks);
    for (; len - i >= 128; i += 128) {
        aead_hw_ctr8(rk, nr, base, c, kv);
        c += 8u;
        AEAD_CT_OPAQUE(c);
#define AEAD_HW_XORB(b) AV_STORE(out + i + 16 * (b), AV_XOR(AV_LOAD(in + i + 16 * (b)), kv[b]));
        AEAD_HW_X8(AEAD_HW_XORB)
#undef AEAD_HW_XORB
    }
    if (i < len) {
        size_t m = len - i;
        unsigned nb = (unsigned)((m + 15) / 16);
        /* All eight written, nb of them used, and written without a loop: GCC 13 at -O2 on AArch64
         * made the counter c + b the variable of the exit test of a loop over b (Valgrind,
         * aead_aes_gcm_hw, 13-byte IV; the same pattern as in aead_gcm_ctr32). */
#define AEAD_HW_CTRS(b) AV_STORE(ks + 16 * (b), aead_hw_ctrblock(base, aead_hw_be32(c + (uint32_t)(b))));
        AEAD_HW_X8(AEAD_HW_CTRS)
#undef AEAD_HW_CTRS
        aead_hw_encrypt_par(rk, nr, ks, nb);
        for (j = 0; j < m; j++) out[i + j] = (uint8_t)(in[i + j] ^ ks[j]);
    }
    nc_memzero(ks, sizeof ks);
    if (i) nc_memzero(kv, sizeof kv);        /* written only by whole groups (i is public) */
}

/* the 255-bit sum of products lo + mid 2^64 + hi 2^128 (Karatsuba: mid is the middle product
 * before the correction by lo and hi), reduced as in aead_ghash_reduce */
AEAD_HW_FN static inline aead_v aead_hw_gf_reduce(aead_v lo, aead_v hi, aead_v mid)
{
    aead_v m = AV_XOR(mid, AV_XOR(lo, hi));
    aead_v x = AV_XOR(lo, AV_UP8(m));            /* z1 : z0 */
    aead_v y = AV_XOR(hi, AV_DN8(m));            /* z3 : z2 */
    aead_v cx = AV_SRL64(x, 63), cy = AV_SRL64(y, 63), t;
    x = AV_XOR(AV_SLL64(x, 1), AV_UP8(cx));      /* v1 : v0 = (z << 1), low half */
    y = AV_XOR(AV_XOR(AV_SLL64(y, 1), AV_UP8(cy)), AV_DN8(cx));   /* v3 : v2 */
    /* v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57) */
    t = AV_XOR(AV_XOR(AV_SLL64(x, 63), AV_SLL64(x, 62)), AV_SLL64(x, 57));
    x = AV_XOR(x, AV_UP8(t));
    /* v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57) */
    t = AV_XOR(AV_XOR(AV_SLL64(x, 63), AV_SLL64(x, 62)), AV_SLL64(x, 57));
    y = AV_XOR(y, AV_DN8(t));
    /* v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7), v3 ^= the same of v1 */
    y = AV_XOR(y, AV_XOR(AV_XOR(x, AV_SRL64(x, 1)), AV_XOR(AV_SRL64(x, 2), AV_SRL64(x, 7))));
    return y;
}

AEAD_HW_FN static inline aead_v aead_hw_gf_mul(aead_v a, aead_v b)
{
    return aead_hw_gf_reduce(AV_CLMUL_LO(a, b), AV_CLMUL_HI(a, b), AV_CLMUL_LO(AV_FOLD(a), AV_FOLD(b)));
}

/* htab <- H^1 .. H^8 and their Karatsuba operands (layout above) */
AEAD_HW_FN static void aead_hw_ghash_init(uint8_t htab[AEAD_HW_HTAB_BYTES], const uint64_t h[2])
{
    aead_v hv = AV_FROM64(h[0], h[1]), p = hv;
    unsigned i;
    for (i = 0; i < AEAD_HW_HPOW; i++) {
        if (i) p = aead_hw_gf_mul(p, hv);
        AV_STORE(htab + 16 * i, p);
        AV_STORE(htab + 16 * (AEAD_HW_HPOW + i), AV_FOLD(p));
    }
}

/* Y' = (Y ^ X_1) H^n ^ ... ^ X_n H for 1 <= n <= 8 blocks at data, one reduction */
AEAD_HW_FN static inline aead_v aead_hw_ghash_n(aead_v y, const uint8_t *htab, const uint8_t *data, unsigned n)
{
    aead_v lo = AV_ZERO(), hi = AV_ZERO(), mid = AV_ZERO(), x, p;
    unsigned i;
    for (i = 0; i < n; i++) {
        x = aead_hw_bswap(AV_LOAD(data + 16 * i));
        if (i == 0) x = AV_XOR(x, y);
        p = AV_LOAD(htab + 16 * (n - 1 - i));
        lo = AV_XOR(lo, AV_CLMUL_LO(x, p));
        hi = AV_XOR(hi, AV_CLMUL_HI(x, p));
        mid = AV_XOR(mid, AV_CLMUL_LO(AV_FOLD(x), AV_LOAD(htab + 16 * (AEAD_HW_HPOW + n - 1 - i))));
    }
    return aead_hw_gf_reduce(lo, hi, mid);
}

/* Y <- (Y ^ X_i) * H one block at a time with scalar Karatsuba, as in aead_ghash_blocks_ctmul:
 * the hardware GHASH before aggregation; the reference of the cross-check tests
 * (nc_aead_internal_ghash, NC_AEAD_GHASH_HW) and the GHASH of inputs shorter than eight blocks */
AEAD_HW_FN static void aead_hw_ghash_blocks(uint64_t y[2], const uint64_t h[2], const uint8_t *data, size_t nblocks)
{
    const uint64_t b1 = h[0], b0 = h[1], b2 = b0 ^ b1;
    size_t b;
    for (b = 0; b < nblocks; b++, data += 16) {
        uint64_t a1 = y[0] ^ aead_gh_ld64be(data), a0 = y[1] ^ aead_gh_ld64be(data + 8);
        uint64_t l0, l1, h0, h1, m0, m1;
        aead_hw_clmul(a0, b0, &l0, &l1);
        aead_hw_clmul(a1, b1, &h0, &h1);
        aead_hw_clmul(a0 ^ a1, b2, &m0, &m1);
        m0 ^= l0 ^ h0;
        m1 ^= l1 ^ h1;
        aead_ghash_reduce(y, l0, l1 ^ m0, h0 ^ m1, h1);
    }
}

/* Y <- (Y ^ X_i) * H over nblocks blocks.  With htab (from aead_hw_ghash_init): eight blocks per
 * reduction, and the last 1 .. 7 blocks in one more aggregated step.  With htab == NULL: one
 * block at a time with the scalar code above (aead_hw_ghash_blocks, the GHASH before
 * aggregation), for the short inputs for which nc_aead.c does not compute the table (fewer than
 * eight blocks): there the seven multiplications for the table cost more than they save; with
 * a vector multiplication per block instead, 64-byte messages were 5 to 22 % slower than before
 * on the release runners (dry run 50998932951). */
AEAD_HW_FN static void aead_hw_ghash_aggr(uint64_t y[2], const uint8_t *htab, const uint64_t h[2],
                                          const uint8_t *data, size_t nblocks)
{
    aead_v yv;
    if (htab == NULL) { aead_hw_ghash_blocks(y, h, data, nblocks); return; }
    yv = AV_FROM64(y[0], y[1]);
    for (; nblocks >= AEAD_HW_HPOW; nblocks -= AEAD_HW_HPOW, data += 16 * AEAD_HW_HPOW)
        yv = aead_hw_ghash_n(yv, htab, data, AEAD_HW_HPOW);
    if (nblocks) yv = aead_hw_ghash_n(yv, htab, data, (unsigned)nblocks);
    AV_TO64(yv, y[0], y[1]);
}

/* GCM encryption of the first 128 floor(len / 128) bytes with GCTR and GHASH in one loop: the
 * AES rounds of group k and the GHASH of the ciphertext of group k - 1 are independent and
 * execute side by side.  The counter of the first block is ctr0; Y is updated.  Returns the
 * number of bytes done (a multiple of 128); the caller continues with the rest. */
AEAD_HW_FN static size_t aead_hw_gcm_encrypt_bulk(const uint8_t *rk, unsigned nr, const uint8_t *htab, uint64_t y[2],
                                                  const uint8_t j0[16], uint32_t ctr0,
                                                  const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t tmp[16];
    aead_v base, kv[8], yv;
    size_t i, done = len & ~(size_t)127;
    uint32_t c = ctr0;
    if (done == 0) return 0;
    memcpy(tmp, j0, 12);
    memset(tmp + 12, 0, 4);
    base = AV_LOAD(tmp);
    yv = AV_FROM64(y[0], y[1]);
    for (i = 0; i < done; i += 128) {
        aead_hw_ctr8(rk, nr, base, c, kv);
        c += 8u;
        AEAD_CT_OPAQUE(c);
        if (i) yv = aead_hw_ghash_n(yv, htab, out + i - 128, AEAD_HW_HPOW);
#define AEAD_HW_XORB(b) AV_STORE(out + i + 16 * (b), AV_XOR(AV_LOAD(in + i + 16 * (b)), kv[b]));
        AEAD_HW_X8(AEAD_HW_XORB)
#undef AEAD_HW_XORB
    }
    yv = aead_hw_ghash_n(yv, htab, out + done - 128, AEAD_HW_HPOW);
    AV_TO64(yv, y[0], y[1]);
    nc_memzero(kv, sizeof kv);
    return done;
}

/* GCTR as the hardware backend did it before the eight-block version: counter blocks written
 * byte by byte into a buffer, AEAD_HW_REF_PAR blocks per pass (8 on x86-64, 4 on AArch64),
 * byte-wise XOR.  Test reference only (nc_aead_internal_gcm_hw_ref): never on the path of the
 * public functions. */
AEAD_HW_FN static void aead_hw_ctr32_ref(const uint8_t *rk, unsigned nr, const uint8_t j0[16], uint32_t ctr0,
                                         const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ks[16 * AEAD_HW_REF_PAR];
    size_t i = 0, j;
    uint32_t c = ctr0;
    while (i < len) {
        size_t m = (len - i < sizeof ks) ? len - i : sizeof ks;
        unsigned nb = (unsigned)((m + 15) / 16), b;
        for (b = 0; b < nb; b++, c++) {
            uint8_t *p = ks + 16 * b;
            memcpy(p, j0, 12);
            p[12] = (uint8_t)(c >> 24); p[13] = (uint8_t)(c >> 16); p[14] = (uint8_t)(c >> 8); p[15] = (uint8_t)c;
        }
        aead_hw_encrypt_par(rk, nr, ks, nb);
        for (j = 0; j < m; j++) out[i + j] = (uint8_t)(in[i + j] ^ ks[j]);
        i += m;
    }
    nc_memzero(ks, sizeof ks);
}
#endif /* AEAD_HW */

#endif /* NC_AEAD_HW_H */
