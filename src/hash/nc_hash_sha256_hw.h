/* libnewciphers - nc_hash: hardware SHA-224 / SHA-256 compression (internal, header-only).
 *
 *   x86-64:  SHA-NI (SHA256RNDS2, SHA256MSG1, SHA256MSG2) with SSSE3 and SSE4.1   (GCC / clang)
 *   AArch64: ARMv8 SHA-256 instructions, FEAT_SHA256 (SHA256H, SHA256H2,
 *            SHA256SU0, SHA256SU1)                                                 (GCC / clang)
 *
 * Whether the processor has the instructions is asked at run time from the shared detection
 * module of nc_common (src/common/nc_cpu.h); this file only names what it needs
 * (SHA256_HW_NEED).  Compiled only with -DNC_HASH_HWACCEL (CMake option NC_HASH_HWACCEL) and only
 * for these two architectures with GCC or clang; everything else has the portable code alone.
 * The functions carry target attributes, so the rest of the library is still built for the
 * baseline instruction set and the binary runs on processors without the extensions (nc_hash.c
 * never calls these functions there).
 *
 * Constant time by construction: straight-line code; the only memory addresses are the input
 * block, the state and the round constants, at offsets that depend on the block counter only;
 * no branch depends on data.  The input and output format is that of the portable
 * sha256_blocks() in nc_hash.c (eight 32-bit words a .. h in the low halves of st[0..7]), so the
 * two implementations are interchangeable at every block boundary; tests/test_hash.c checks
 * that they give the same results.
 *
 * Provides:
 *   SHA256_HW                       defined to 1
 *   SHA256_HW_NAME                  a short name for logs
 *   SHA256_HW_NEED                  the nc_cpu.h features the code needs, base features included
 *   sha256_hw_blocks(h, in, nblocks)  h[8] = a .. h, nblocks 64-byte blocks
 *
 * Sources for the instructions: Intel 64 and IA-32 Architectures Software Developer's Manual,
 * Vol. 2 (SHA256RNDS2, SHA256MSG1, SHA256MSG2) and Intel's white paper "Intel SHA Extensions"
 * (2013), which gives the state layout ABEF / CDGH used below; Arm Architecture Reference Manual
 * for A-profile, SHA256H / SHA256H2 / SHA256SU0 / SHA256SU1, and the Arm C Language Extensions
 * (vsha256hq_u32 and the others). */
#ifndef NC_HASH_SHA256_HW_H
#define NC_HASH_SHA256_HW_H

/* The compression function stays a function of its own under its own name (never inlined, never
 * cloned), so that tools/ct/disasm_audit.py (ctest hash_hw_disasm) can find and check its machine
 * code in the built library. */
#if defined(__clang__)
#define SHA256_HW_KEEP __attribute__((noinline))
#elif defined(__GNUC__)
#define SHA256_HW_KEEP __attribute__((noinline, noclone))
#endif

#if defined(NC_HASH_HWACCEL) && (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
/* ============================== x86-64: SHA-NI ============================== */
#include <immintrin.h>
#define SHA256_HW 1
#define SHA256_HW_NAME "x86-64 SHA-NI"
#define SHA256_HW_FN __attribute__((target("sse2,ssse3,sse4.1,sha")))
/* PSHUFB and PALIGNR are SSSE3, PBLENDW is SSE4.1 */
#define SHA256_HW_NEED (NC_CPU_X86_SSE2 | NC_CPU_X86_SSSE3 | NC_CPU_X86_SSE41 | NC_CPU_X86_SHA)

#define SHA256_HW_LOAD(p) _mm_loadu_si128((const __m128i *)(const void *)(p))

/* Four rounds 4g .. 4g+3 with the message words in m (W[4g] in lane 0). SHA256RNDS2 does two
 * rounds with the two low lanes of its third operand; the high two are moved down for the
 * second call. */
#define SHA256_HW_R4(m, g)                                                         \
    do {                                                                           \
        __m128i k_ = _mm_add_epi32((m), SHA256_HW_LOAD(K256 + 4 * (g)));           \
        s1 = _mm_sha256rnds2_epu32(s1, s0, k_);                                    \
        k_ = _mm_shuffle_epi32(k_, 0x0E);                                          \
        s0 = _mm_sha256rnds2_epu32(s0, s1, k_);                                    \
    } while (0)
/* Message schedule: m0 holds W[t-16 .. t-13], m1 W[t-12 .. t-9], m2 W[t-8 .. t-5],
 * m3 W[t-4 .. t-1]; afterwards m0 holds W[t .. t+3]. MSG1 adds sigma0 (W[t-15 ..]), the ALIGNR
 * gives W[t-7 .. t-4], MSG2 adds sigma1 (W[t-2 ..]). */
#define SHA256_HW_SCHED(m0, m1, m2, m3) \
    (m0) = _mm_sha256msg2_epu32(_mm_add_epi32(_mm_sha256msg1_epu32((m0), (m1)), _mm_alignr_epi8((m3), (m2), 4)), (m3))

SHA256_HW_FN SHA256_HW_KEEP static void sha256_hw_blocks(uint32_t h[8], const uint8_t *in, size_t nblocks)
{
    /* PSHUFB mask: big-endian words */
    const __m128i bswap = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    __m128i s0, s1, t, save0, save1, m0, m1, m2, m3;
    int g;

    t = SHA256_HW_LOAD(h);                        /* D C B A (lane 3 .. lane 0) */
    s1 = SHA256_HW_LOAD(h + 4);                   /* H G F E */
    t = _mm_shuffle_epi32(t, 0xB1);               /* C D A B */
    s1 = _mm_shuffle_epi32(s1, 0x1B);             /* E F G H */
    s0 = _mm_alignr_epi8(t, s1, 8);               /* A B E F */
    s1 = _mm_blend_epi16(s1, t, 0xF0);            /* C D G H */

    while (nblocks--) {
        save0 = s0;
        save1 = s1;
        m0 = _mm_shuffle_epi8(SHA256_HW_LOAD(in), bswap);
        m1 = _mm_shuffle_epi8(SHA256_HW_LOAD(in + 16), bswap);
        m2 = _mm_shuffle_epi8(SHA256_HW_LOAD(in + 32), bswap);
        m3 = _mm_shuffle_epi8(SHA256_HW_LOAD(in + 48), bswap);
        SHA256_HW_R4(m0, 0);
        SHA256_HW_R4(m1, 1);
        SHA256_HW_R4(m2, 2);
        SHA256_HW_R4(m3, 3);
        for (g = 4; g < 16; g += 4) {             /* fixed trip count */
            SHA256_HW_SCHED(m0, m1, m2, m3);
            SHA256_HW_R4(m0, g);
            SHA256_HW_SCHED(m1, m2, m3, m0);
            SHA256_HW_R4(m1, g + 1);
            SHA256_HW_SCHED(m2, m3, m0, m1);
            SHA256_HW_R4(m2, g + 2);
            SHA256_HW_SCHED(m3, m0, m1, m2);
            SHA256_HW_R4(m3, g + 3);
        }
        s0 = _mm_add_epi32(s0, save0);
        s1 = _mm_add_epi32(s1, save1);
        in += 64;
    }

    t = _mm_shuffle_epi32(s0, 0x1B);              /* F E B A */
    s1 = _mm_shuffle_epi32(s1, 0xB1);             /* D C H G */
    s0 = _mm_blend_epi16(t, s1, 0xF0);            /* D C B A */
    s1 = _mm_alignr_epi8(s1, t, 8);               /* H G F E */
    _mm_storeu_si128((__m128i *)(void *)h, s0);
    _mm_storeu_si128((__m128i *)(void *)(h + 4), s1);
    /* the message words of the last block are in m0 .. m3; registers are not wiped (the
     * portable code cannot wipe its registers either), the stack holds no copy */
}

#elif defined(NC_HASH_HWACCEL) && (defined(__GNUC__) || defined(__clang__)) && defined(__aarch64__)
/* ============================== AArch64: FEAT_SHA256 ============================== */
#include <arm_neon.h>
#define SHA256_HW 1
#define SHA256_HW_NAME "AArch64 SHA-256 instructions"
#if defined(__clang__)
#define SHA256_HW_FN __attribute__((target("sha2")))
#else
#define SHA256_HW_FN __attribute__((target("+sha2")))
#endif
#define SHA256_HW_NEED (NC_CPU_ARM_NEON | NC_CPU_ARM_SHA2)

/* Four rounds with the message words in m: SHA256H updates A B C D, SHA256H2 E F G H, both from
 * the state before the four rounds. */
#define SHA256_HW_R4(m, g)                                                         \
    do {                                                                           \
        uint32x4_t k_ = vaddq_u32((m), vld1q_u32(K256 + 4 * (g)));                 \
        uint32x4_t a_ = s0;                                                        \
        s0 = vsha256hq_u32(s0, s1, k_);                                            \
        s1 = vsha256h2q_u32(s1, a_, k_);                                           \
    } while (0)
/* Message schedule, as on x86-64: afterwards m0 holds W[t .. t+3]. */
#define SHA256_HW_SCHED(m0, m1, m2, m3) (m0) = vsha256su1q_u32(vsha256su0q_u32((m0), (m1)), (m2), (m3))

SHA256_HW_FN SHA256_HW_KEEP static void sha256_hw_blocks(uint32_t h[8], const uint8_t *in, size_t nblocks)
{
    uint32x4_t s0 = vld1q_u32(h), s1 = vld1q_u32(h + 4), save0, save1, m0, m1, m2, m3;
    int g;

    while (nblocks--) {
        save0 = s0;
        save1 = s1;
        m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(in)));
        m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(in + 16)));
        m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(in + 32)));
        m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(in + 48)));
        SHA256_HW_R4(m0, 0);
        SHA256_HW_R4(m1, 1);
        SHA256_HW_R4(m2, 2);
        SHA256_HW_R4(m3, 3);
        for (g = 4; g < 16; g += 4) {             /* fixed trip count */
            SHA256_HW_SCHED(m0, m1, m2, m3);
            SHA256_HW_R4(m0, g);
            SHA256_HW_SCHED(m1, m2, m3, m0);
            SHA256_HW_R4(m1, g + 1);
            SHA256_HW_SCHED(m2, m3, m0, m1);
            SHA256_HW_R4(m2, g + 2);
            SHA256_HW_SCHED(m3, m0, m1, m2);
            SHA256_HW_R4(m3, g + 3);
        }
        s0 = vaddq_u32(s0, save0);
        s1 = vaddq_u32(s1, save1);
        in += 64;
    }
    vst1q_u32(h, s0);
    vst1q_u32(h + 4, s1);
}

#endif

#endif /* NC_HASH_SHA256_HW_H */
