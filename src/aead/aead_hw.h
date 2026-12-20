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
 * the same Karatsuba / reduction scheme as the portable code (aead_ghash_reduce).
 *
 * Every backend provides:
 *   AEAD_HW                         defined to 1
 *   AEAD_HW_NEED                    the nc_cpu.h features the backend needs
 *   aead_hw_encrypt_block / aead_hw_decrypt_block (rk, nr, out, in)
 *   aead_hw_ctr32(rk, nr, j0, ctr0, in, out, len)
 *   aead_hw_ghash_blocks(y, h, data, nblocks) */
#ifndef NC_AEAD_HW_H
#define NC_AEAD_HW_H

#if defined(NC_AEAD_HWACCEL) && (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
/* ============================== x86-64: AES-NI + PCLMULQDQ ============================== */
#include <emmintrin.h>
#include <wmmintrin.h>
#define AEAD_HW 1
#define AEAD_HW_NAME "x86-64 AES-NI + PCLMULQDQ"
#define AEAD_HW_FN __attribute__((target("sse2,aes,pclmul")))
#define AEAD_HW_PAR 8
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
#define AEAD_HW_PAR 4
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

#endif

#if defined(AEAD_HW)
/* ============================== common to both backends ============================== */
/* GCTR with the 32-bit counter of SP 800-38D (see aead_gcm_ctr32 in nc_aead.c); AEAD_HW_PAR
 * counter blocks per pass. */
AEAD_HW_FN static void aead_hw_ctr32(const uint8_t *rk, unsigned nr, const uint8_t j0[16], uint32_t ctr0,
                                     const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ks[16 * AEAD_HW_PAR];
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

/* Y <- (Y ^ X_i) * H with hardware carry-less multiplications, Karatsuba as in
 * aead_ghash_blocks_ctmul */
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
#endif /* AEAD_HW */

#endif /* NC_AEAD_HW_H */
