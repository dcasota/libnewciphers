/* Statistical constant-time test of the *native* build ("dudect", Reparaz/Balasch/Verbauwhede,
 * DATE 2017). Complements tests/ct/ct_check.c (Valgrind, Linux): this one measures the actual
 * binary produced by the production compiler (e.g. MinGW-w64 gcc on Windows).
 *
 * For each target, operations are timed (time source: see "time source" below; rdtscp on x86)
 * with either
 *   class 0: one fixed secret (key / secret key)            or
 *   class 1: a fresh random secret drawn from a pool,
 * classes interleaved at random. Welch's t-test compares the two timing distributions, on the raw
 * data and after cropping at several upper percentiles (removes interrupt/scheduler outliers).
 *   max|t| < 4.5   no evidence of a leak at this sample size
 *   max|t| > 10    strong evidence of a secret-dependent timing difference
 * Statistical tests cannot prove absence of leaks; run on a quiet machine with many samples.
 *
 * Usage: ct_dudect [target|all|list] [quick|normal|thorough|extreme]
 *        sample levels: 5000 / 20000 / 100000 / 1000000 (default: normal)
 *        ct_dudect timer            name, frequency and measured granularity of the time source
 *        ct_dudect timer probe      arm64 only: also tries the other time sources of the platform
 * After the level: prime=1 (default) | prime=0, see "priming" below; on arm64 also
 *        batch=auto (default) | batch=1, see "batching" below.
 */
#if defined(__linux__) && defined(__aarch64__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* syscall(), for the perf_event_open probe of "timer probe" */
#endif
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define DUDECT_X86 1
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <x86intrin.h>
#endif
#elif defined(__aarch64__) || defined(_M_ARM64)
#define DUDECT_ARM64 1
#if defined(__APPLE__)
#include <mach/mach_time.h>
#include <setjmp.h>
#include <signal.h>
#include <time.h>
#elif defined(_WIN32)
/* windows.h declares a type MSG; this file has an array of that name. */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define MSG nc_dudect_win32_MSG
#include <windows.h>
#undef MSG
#elif defined(__linux__)
#include <errno.h>
#include <linux/perf_event.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#else
#error "ct_dudect: no time source for this arm64 operating system (Linux, macOS, Windows)"
#endif
#else
#error "ct_dudect: no time source for this architecture (x86, arm64)"
#endif
#include "nc_common.h"
#include "nc_mlkem.h"
#include "nc_mldsa.h"
#include "nc_slhdsa.h"
#include "nc_ascon.h"
#include "nc_hqc.h"
#include "nc_frodokem.h"
#include "nc_mceliece.h"
#include "nc_faest.h"
#include "nc_mayo.h"
#include "nc_uov.h"
#include "nc_qruov.h"
#include "nc_snova.h"
#include "nc_mqom.h"
#include "nc_sdith.h"
#include "nc_sqisign.h"
#include "nc_rijndael256.h"
#include "nc_accordion.h"
#include "nc_wgcm.h"
#include "nc_aead.h"
#include "nc_x25519.h"
#include "nc_ecdh.h"
#include "nc_hybrid.h"
#include "nc_hash.h"
#include "nc_kdf.h"
#include "nc_hpke.h"

#define POOL 16 /* random secrets for class 1 */

/* ------------------------------------------------------------------ statistics */
#define NCROP 6
static const double CROP_PCT[NCROP] = {1.0, 0.99, 0.95, 0.90, 0.75, 0.50};
typedef struct { double n[2], mean[2], m2[2]; } welch_t;
static void welch_push(welch_t *w, int c, double x) {
    w->n[c] += 1.0;
    double d = x - w->mean[c];
    w->mean[c] += d / w->n[c];
    w->m2[c] += d * (x - w->mean[c]);
}
static double welch_value(const welch_t *w) {
    if (w->n[0] < 2 || w->n[1] < 2) return 0.0;
    double v0 = w->m2[0] / (w->n[0] - 1), v1 = w->m2[1] / (w->n[1] - 1);
    double den = sqrt(v0 / w->n[0] + v1 / w->n[1]);
    return den > 0 ? (w->mean[0] - w->mean[1]) / den : 0.0;
}
static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* ------------------------------------------------------------------ helpers */
static uint64_t xs = 0x9e3779b97f4a7c15ULL;
static uint64_t rnd64(void) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; return xs; }
static void rnd_fill(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rnd64(); }
/* Deterministic RNG for the library during measurement: identical cost in both classes. */
static int det_rng(uint8_t *b, size_t n) { rnd_fill(b, n); return NC_OK; }

/* ------------------------------------------------------------------ time source
 * cycles() returns a counter in "ticks". Which counter, per platform, and why
 * (measured figures and the alternatives that were tried: docs/CT_EVIDENCE.md, section 5e):
 *
 * x86 / x86_64, every OS: the time-stamp counter, "lfence; rdtscp; lfence". Unchanged.
 *
 * arm64 Linux: the virtual counter of the Arm Generic Timer, "isb; mrs cntvct_el0; isb".
 *   The kernel enables the read at EL0 (drivers/clocksource/arm_arch_timer.c,
 *   arch_counter_set_user_access) and emulates it where it has to trap it for a CPU erratum
 *   (arch/arm64/kernel/traps.c, cntvct_read_handler), so the instruction always works; its own
 *   vDSO reads the counter the same way. Frequency: cntfrq_el0.
 *   The first isb is required: without it the counter read can be executed speculatively,
 *   ahead of the instructions before it (the kernel's own read, __arch_counter_get_cntvct in
 *   arch/arm64/include/asm/arch_timer.h, is "isb; mrs cntvct_el0" for that reason). The second
 *   isb keeps the timed code from starting before the counter is read; together they do what
 *   the two lfence do on x86.
 *
 * arm64 macOS: mach_absolute_time(), in its own ticks (mach_timebase_info gives ns per tick;
 *   no conversion is applied to a sample, so a sample is an exact number of counter steps).
 *   It is the documented interface to the same counter; it reads cntvct_el0 in user mode
 *   behind an isb of its own, or a self-synchronising variant of the register
 *   (xnu, libsyscall/wrappers/mach_absolute_time.s).
 *
 * arm64 Windows: QueryPerformanceCounter(), the interface Microsoft documents for interval
 *   measurement; on Arm it is based on the Generic Timer, and under a hypervisor its
 *   frequency is fixed to 10 MHz ("Acquiring high-resolution time stamps").
 *
 * The arm64 counters count time, not processor cycles, and can be far coarser than a TSC
 * (the steps measured on the machines used so far are in docs/CT_EVIDENCE.md, section 5e).
 * See "batching" below. */
#if defined(DUDECT_X86)
static inline uint64_t cycles(void) {
    unsigned aux;
    _mm_lfence();
    uint64_t t = __rdtscp(&aux);
    _mm_lfence();
    return t;
}
#elif defined(__APPLE__)
#define DUDECT_TIMER "mach_absolute_time()"
static inline uint64_t cycles(void) { return mach_absolute_time(); }
static double timer_hz(void) {
    mach_timebase_info_data_t tb;
    if (mach_timebase_info(&tb) != KERN_SUCCESS || tb.numer == 0) return 0.0;
    return 1e9 * (double)tb.denom / (double)tb.numer;
}
#elif defined(_WIN32)
#define DUDECT_TIMER "QueryPerformanceCounter()"
static inline uint64_t cycles(void) {
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return (uint64_t)c.QuadPart;
}
static double timer_hz(void) {
    LARGE_INTEGER f;
    return QueryPerformanceFrequency(&f) ? (double)f.QuadPart : 0.0;
}
#else /* arm64 Linux */
#define DUDECT_TIMER "cntvct_el0 (isb; mrs; isb)"
static inline uint64_t cycles(void) {
    uint64_t t;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0\n\tisb" : "=r"(t));
    return t;
}
static double timer_hz(void) {
    uint64_t f;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f));
    return (double)(f & 0xffffffffu);
}
#endif

/* Measured properties of cycles(): n back-to-back reads.
 *   gran      greatest common divisor of all differences: the step the counter advances by.
 *             (A counter can be scaled to a nominal frequency and still advance in larger
 *             steps; the smallest non-zero difference alone would also include the cost of
 *             one read when the counter is finer than that cost.)
 *   min_step  smallest non-zero difference between two consecutive reads
 *   zero      number of consecutive reads that returned the same value
 *   per_read  mean distance of two consecutive reads, in ticks */
typedef struct { uint64_t gran, min_step, zero; double per_read; } timer_res_t;
static uint64_t gcd_u64(uint64_t a, uint64_t b) {
    while (b) { uint64_t r = a % b; a = b; b = r; }
    return a;
}
static void timer_measure(timer_res_t *r, size_t n) {
    uint64_t first = cycles(), prev = first;
    r->gran = 0; r->min_step = UINT64_MAX; r->zero = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t c = cycles(), d = c - prev;
        prev = c;
        if (d == 0) { r->zero++; continue; }
        if (d < r->min_step) r->min_step = d;
        if (r->gran != 1) r->gran = gcd_u64(r->gran, d);
    }
    r->per_read = (double)(prev - first) / (double)n;
}

#if defined(DUDECT_ARM64)
/* ------------------------------------------------------------------ batching (arm64 only)
 * One step of the arm64 counters is as long as tens to hundreds of instructions, so the
 * shortest targets last only a handful of steps and a sample would be a small integer.
 * That does not make the test wrong - the rounding error of a difference of two readings has
 * mean zero as long as the start of a sample is not locked to the counter - but it adds
 * noise (standard deviation about 0.41 step) and leaves the percentile crops almost nothing
 * to separate. A sample is therefore the time of `batch` consecutive calls of the operation
 * with the SAME secret, with batch = the smallest power of two for which the batch lasts at
 * least DUDECT_MIN_STEPS counter steps (rounding error then <= 0.08 % of a sample). batch is
 * calibrated per target before the measurement, on the fixed secret only, so it is the same
 * number for both classes. Targets that last DUDECT_MIN_STEPS steps on their own run with
 * batch = 1, exactly as on x86.
 *
 * What batching does to the sensitivity, per sample of batch N:
 * - a difference of d per call between the classes becomes N*d, the timing noise of the
 *   calls grows with sqrt(N), and the cost of reading and rounding does not grow: a
 *   difference in the amount of work (instructions executed, loop counts) is detected at
 *   least as well as with N single samples;
 * - calls 2..N of a batch repeat the call before them with the same secret, so caches and
 *   branch predictors are already trained on that secret. A difference that exists only on
 *   the first call after the secret changed (a misprediction or cache miss caused by the new
 *   value) is diluted by 1/N;
 * - a sum of N calls hides differences in the SHAPE of the distribution (same mean, other
 *   spread), which the percentile crops could otherwise pick up;
 * - an interrupt hits a batch N times as often as a single call, so more samples are in the
 *   slow tail that the crops remove.
 * Because of the second point "batch=1" switches batching off; the arm64 evidence runs use
 * both. With batch=1 every target is measured as on x86, the short ones with few steps per
 * sample. */
#define DUDECT_MIN_STEPS 512
#define DUDECT_MAX_BATCH 65536
static uint64_t timer_gran = 1; /* set in main() from timer_measure() */
static double timer_freq;       /* ticks per second, 0 if unknown */
static int batch_auto = 1;
#endif

/* ------------------------------------------------------------------ priming (default; "prime=0" switches it off)
 * prep() copies the secret of a sample from the pool into the working buffer: from entry 0
 * for class 0, from one of 16 other entries for class 1. The copy is outside the timed
 * region, but the two classes read from different addresses: entry 0 is used by half of all
 * samples, each of the other entries by one sample in 32. If that leaves different cache
 * contents behind, the timed call starts from a class-dependent state although its input
 * bytes are in the same buffer (the null controls measure whether it does on a machine).
 * With priming, every sample first copies the randomly drawn pool entry, then entry 0, and
 * only then the entry of its class: both classes read the same two entries before the timed
 * call, and only the order of the last two copies differs. (A first version copied the drawn
 * entry and then the entry of the class. That left class 0 reading two entries and class 1
 * one, and on the machine where the unprimed null controls were flagged it turned the sign of
 * the difference around instead of removing it: run 50636325336, docs/CT_EVIDENCE.md,
 * section 5e.) Priming does not make the two classes identical in what they read, it makes
 * them equal in how much; the remaining cure would be a pool in which the fixed secret is
 * stored 16 times as well. Priming is the default since 2026-12-22: without it null
 * controls were flagged on most of the processors the evidence runs met (section 5e). The
 * evidence in docs/CT_EVIDENCE.md up to section 5d was measured without it; "prime=0" is that
 * measurement loop, kept so that the old numbers can be reproduced and the two loops compared
 * on one machine (section 5f). The measurement loop exists twice in the program, once per
 * setting (run_target_impl is inlined into two wrappers with a constant argument), so that
 * the unprimed loop has no instruction that priming added. */
static int prime_pool = 1;
#if defined(_MSC_VER)
#define DUDECT_ALWAYS_INLINE static __forceinline
#else
#define DUDECT_ALWAYS_INLINE static inline __attribute__((always_inline))
#endif

/* A target prepares POOL+1 secrets (index 0 = the fixed one). Before every measurement, prep(i)
 * copies secret i into ONE fixed working buffer (outside the timed region); op() then works only
 * on that buffer. Both classes therefore touch identical addresses with an identically warm cache,
 * and only the secret's VALUE differs. (Without this, class 0 reuses one cache-hot key while class 1
 * cycles through 16 keys, and cache misses on different addresses show up as a false "leak".) */
typedef struct {
    const char *name;
    int (*setup)(void);
    void (*prep)(int i);
    void (*op)(void);
    int slow; /* divide default sample count */
} target_t;

static const uint8_t MSG[32] = "dudect fixed public message....";

/* ---- symmetric targets: secret = key (and plaintext) ---- */
static uint8_t skey[POOL + 1][32], spt[POOL + 1][128], sout[160], stag[32];
static uint8_t wkey[32], wpt[128]; /* working copies used by the timed operation */
static int sym_setup(void) {
    for (int i = 0; i <= POOL; i++) { rnd_fill(skey[i], 32); rnd_fill(spt[i], 128); }
    return 0;
}
static void prep_sym(int i) { memcpy(wkey, skey[i], sizeof wkey); memcpy(wpt, spt[i], sizeof wpt); }
static void op_r256(void) {
    nc_rijndael256_ctx c;
    nc_rijndael256_init(&c, wkey, 32);
    nc_rijndael256_encrypt_block(&c, sout, wpt);
    nc_rijndael256_clear(&c);
}
static void op_hctr2(void) { nc_accordion_hctr2_aes256_encrypt(wkey, MSG, 16, wpt, sout, 100); }
static void op_wgcm(void) {
    static const uint8_t n[24] = {1};
    nc_wgcm_encrypt(wkey, 32, n, 24, MSG, 16, wpt, 100, sout, stag, 32);
}
static void op_ascon(void) {
    static const uint8_t n[16] = {2};
    size_t cl;
    nc_ascon_aead128_encrypt(sout, &cl, wpt, 100, MSG, 16, n, wkey);
}

/* ---- AEAD decryption: secret = key. Every key i has its own valid ciphertext and tag (made in
 * setup from the same plaintext), copied to the working buffers by prep(); the timed operation is
 * a successful decryption. wGCM: tag check before the keystream; Ascon: the _ex entry point with
 * nonce masking (32-byte key) and an 8-byte tag. Ciphertext and tag are public values that vary
 * with the key, so a public-data effect would show up here as well (none is expected: both
 * decryptions are straight-line code). */
static uint8_t dkey[POOL + 1][32], dct[POOL + 1][100 + 32], dtag[POOL + 1][32];
static uint8_t wdkey[32], wdct[100 + 32], wdtag[32], dout[128];
static const uint8_t DNONCE[24] = {3};
static int dec_setup_wgcm(void) {
    uint8_t pt[100];
    rnd_fill(pt, sizeof pt);
    for (int i = 0; i <= POOL; i++) {
        rnd_fill(dkey[i], 32);
        if (nc_wgcm_encrypt(dkey[i], 32, DNONCE, 24, MSG, 16, pt, 100, dct[i], dtag[i], 32)) return -1;
    }
    return 0;
}
static int dec_setup_ascon_ex(void) {
    uint8_t pt[100];
    size_t cl;
    rnd_fill(pt, sizeof pt);
    for (int i = 0; i <= POOL; i++) {
        rnd_fill(dkey[i], 32);
        if (nc_ascon_aead128_encrypt_ex(dct[i], &cl, pt, 100, MSG, 16, DNONCE, dkey[i], 32, 8)) return -1;
    }
    return 0;
}
static void prep_dec(int i) {
    memcpy(wdkey, dkey[i], sizeof wdkey); memcpy(wdct, dct[i], sizeof wdct); memcpy(wdtag, dtag[i], sizeof wdtag);
}
static void op_wgcm_dec(void) { nc_wgcm_decrypt(wdkey, 32, DNONCE, 24, MSG, 16, wdct, 100, dout, wdtag, 32); }
static void op_ascon_ex_dec(void) {
    size_t ml;
    nc_ascon_aead128_decrypt_ex(dout, &ml, wdct, 108, MSG, 16, DNONCE, wdkey, 32, 8);
}
static void op_ascon_ex_enc(void) {
    size_t cl;
    nc_ascon_aead128_encrypt_ex(sout, &cl, wpt, 100, MSG, 16, DNONCE, wkey, 32, 8);
}

/* ---- signature targets: secret = secret key, timed operation = sign ---- */
typedef int (*kp_fn)(uint8_t *, uint8_t *);
typedef int (*sg_fn)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
static uint8_t *sig_sk[POOL + 1], *sig_pk, *sig_buf, *sig_wsk;
static size_t sig_skb;
static sg_fn cur_sign;
static int sig_setup_generic(kp_fn kp, sg_fn sg, size_t pkb, size_t skb, size_t sigb) {
    cur_sign = sg;
    sig_skb = skb;
    free(sig_wsk);
    sig_wsk = malloc(skb);
    if (!sig_wsk) return -1;
    free(sig_pk); free(sig_buf);
    sig_pk = malloc(pkb); sig_buf = malloc(sigb);
    if (!sig_pk || !sig_buf) return -1;
    for (int i = 0; i <= POOL; i++) {
        free(sig_sk[i]);
        sig_sk[i] = malloc(skb);
        if (!sig_sk[i] || kp(sig_pk, sig_sk[i]) != 0) return -1;
    }
    return 0;
}
static void prep_sign(int i) { memcpy(sig_wsk, sig_sk[i], sig_skb); }
static void op_sign(void) { size_t l; cur_sign(sig_buf, &l, MSG, sizeof MSG, sig_wsk); }

#define SIG_TARGET(nm, pfx, PFX, slowness)                                                         \
    static int setup_##pfx(void) {                                                                 \
        return sig_setup_generic(pfx##_keypair, pfx##_sign, PFX##_PUBLICKEYBYTES,                  \
                                 PFX##_SECRETKEYBYTES, PFX##_BYTES);                               \
    }
SIG_TARGET("mldsa_65", nc_mldsa_65, NC_MLDSA_65, 1)
SIG_TARGET("slhdsa_sha2_128f", nc_slhdsa_sha2_128f, NC_SLHDSA_SHA2_128F, 1)
SIG_TARGET("mayo_1", nc_mayo_mayo_1, NC_MAYO_MAYO_1, 1)
SIG_TARGET("snova_i_k", nc_snova_i_k, NC_SNOVA_I_K, 1)
SIG_TARGET("uov_ip", nc_uov_ip, NC_UOV_IP, 1)
SIG_TARGET("qruov", nc_qruov_1q127l3_aes, NC_QRUOV_1Q127L3_AES, 1)
SIG_TARGET("faest_128f", nc_faest_128f, NC_FAEST_128F, 1)
SIG_TARGET("mqom", nc_mqom_cat1_gf16_fast_ct, NC_MQOM_CAT1_GF16_FAST_CT, 1)
SIG_TARGET("sdith", nc_sdith_cat1_fast, NC_SDITH_CAT1_FAST, 1)
SIG_TARGET("sqisign", nc_sqisign_lvl1, NC_SQISIGN_LVL1, 1)
SIG_TARGET("qruov_q7", nc_qruov_1q7l10_aes, NC_QRUOV_1Q7L10_AES, 1)

/* Which build of mldsa-native runs (src/mldsa/nc_mldsa_internal.h; declared here because the
 * private headers are not on this program's include path): the native build's CPU features are
 * removed with the test mask of nc_common for the portable targets, and the mask is cleared for
 * the _native ones. run_target() clears the mask before every target. */
uint32_t nc_cpu_internal_set_mask(uint32_t disable);
int nc_mldsa_internal_native_selected(void);
uint32_t nc_mldsa_internal_native_need(void);
static int mldsa_build(int native) {
    nc_cpu_internal_set_mask(native ? 0 : nc_mldsa_internal_native_need());
    return nc_mldsa_internal_native_selected() == native ? 0 : -1;
}
static int setup_mldsa_65_portable(void) { return mldsa_build(0) ? -1 : setup_nc_mldsa_65(); }
static int setup_mldsa_65_native(void) { return mldsa_build(1) ? -1 : setup_nc_mldsa_65(); }

/* ML-DSA-65 signing entry points added later (HashML-DSA with a caller-supplied digest, external
 * mu, deterministic with context). Same key pool as mldsa_65_sign. */
static void op_mldsa_hsign(void) {
    size_t l;
    nc_mldsa_65_hash_sign_digest(sig_buf, &l, MSG, 32, MSG, 4, NC_MLDSA_PH_SHA2_256, sig_wsk);
}
static void op_mldsa_extmu(void) {
    static const uint8_t mu[NC_MLDSA_MUBYTES] = {7};
    size_t l;
    nc_mldsa_65_sign_extmu(sig_buf, &l, mu, sig_wsk);
}
/* Deterministic signing: the number of rejection rounds is a fixed function of (key, message).
 * A fresh public message per call (counter) makes both classes sample that distribution; with one
 * fixed message class 0 would repeat a single signature and the test would report the (public,
 * accepted by FIPS 204) round count of that one signature as a difference. */
static uint64_t mldsa_det_ctr;
static void op_mldsa_ctxdet(void) {
    size_t l;
    uint8_t m[8];
    mldsa_det_ctr++;
    memcpy(m, &mldsa_det_ctr, sizeof m);
    nc_mldsa_65_sign_ctx_deterministic(sig_buf, &l, m, sizeof m, MSG, 4, sig_wsk);
}

/* ---- HQC-1 key generation: secret = the randomness. The library RNG hook replays a working
 * buffer that prep() fills with seed i, so class 0 always generates the same key pair and
 * class 1 one of POOL others. Exercises the fixed-draw-count sampler (vector.c) for x and y. */
static uint8_t kg_seed[POOL + 1][256], kg_wseed[256], kg_pk[NC_HQC_1_PUBLICKEYBYTES], kg_sk[NC_HQC_1_SECRETKEYBYTES];
static size_t kg_pos;
static int replay_rng(uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) b[i] = kg_wseed[kg_pos++ % sizeof kg_wseed];
    return NC_OK;
}
static int setup_hqc_keygen(void) {
    for (int i = 0; i <= POOL; i++) rnd_fill(kg_seed[i], sizeof kg_seed[i]);
    nc_randombytes_set_hook(replay_rng);
    return 0;
}
static void prep_hqc_keygen(int i) { memcpy(kg_wseed, kg_seed[i], sizeof kg_wseed); kg_pos = 0; }
static void op_hqc_keygen(void) { nc_hqc_1_keypair(kg_pk, kg_sk); }

/* ---- KEM target: secret = secret key, timed operation = decaps of a fixed public ciphertext ---- */
static uint8_t *hqc_sk[POOL + 1], *hqc_pk, *hqc_ct, hqc_ss[NC_HQC_1_BYTES];
static int setup_hqc(void) {
    hqc_pk = malloc(NC_HQC_1_PUBLICKEYBYTES);
    hqc_ct = malloc(NC_HQC_1_CIPHERTEXTBYTES);
    if (!hqc_pk || !hqc_ct) return -1;
    for (int i = 0; i <= POOL; i++) {
        hqc_sk[i] = malloc(NC_HQC_1_SECRETKEYBYTES);
        if (!hqc_sk[i] || nc_hqc_1_keypair(hqc_pk, hqc_sk[i]) != 0) return -1;
    }
    /* ciphertext encapsulated to key 0; for the other keys decaps hits the implicit-reject path,
     * which must also take the same time (this is exactly the Guo et al. 2022 attack surface). */
    nc_hqc_1_keypair(hqc_pk, hqc_sk[0]);
    return nc_hqc_1_encaps(hqc_ct, hqc_ss, hqc_pk);
}
static uint8_t hqc_wsk[NC_HQC_1_SECRETKEYBYTES];
static void prep_hqc(int i) { memcpy(hqc_wsk, hqc_sk[i], sizeof hqc_wsk); }
static void op_hqc(void) { nc_hqc_1_decaps(hqc_ss, hqc_ct, hqc_wsk); }

/* ---- FrodoKEM-640-SHAKE decaps: secret = secret key, fixed public ciphertext encapsulated to
 * key 0; for keys 1..POOL decaps takes the implicit-rejection path (F(ct || s)), which must take
 * the same time: the re-encryption is always computed, the comparison and the selection of k' or
 * s are masked (util.c ct_verify / ct_select). */
#define FRODO_P(x) NC_FRODOKEM_640_SHAKE_##x
static uint8_t *frodo_sk[POOL + 1], *frodo_pk, *frodo_ct, frodo_ss[FRODO_P(BYTES)], *frodo_wsk;
static int setup_frodo(void) {
    nc_randombytes_set_hook(NULL);
    frodo_pk = malloc(FRODO_P(PUBLICKEYBYTES));
    frodo_ct = malloc(FRODO_P(CIPHERTEXTBYTES));
    frodo_wsk = malloc(FRODO_P(SECRETKEYBYTES));
    if (!frodo_pk || !frodo_ct || !frodo_wsk) return -1;
    for (int i = 0; i <= POOL; i++) {
        frodo_sk[i] = malloc(FRODO_P(SECRETKEYBYTES));
        if (!frodo_sk[i] || nc_frodokem_640_shake_keypair(frodo_pk, frodo_sk[i]) != 0) return -1;
    }
    nc_frodokem_640_shake_keypair(frodo_pk, frodo_sk[0]);
    return nc_frodokem_640_shake_encaps(frodo_ct, frodo_ss, frodo_pk);
}
static void prep_frodo(int i) { memcpy(frodo_wsk, frodo_sk[i], FRODO_P(SECRETKEYBYTES)); }
static void op_frodo(void) { nc_frodokem_640_shake_decaps(frodo_ss, frodo_ct, frodo_wsk); }
/* ---- Classic McEliece mceliece348864 decaps, the same construction as hqc_1_decaps: the
 * ciphertext is encapsulated to key 0; for keys 1..POOL decaps decodes a foreign ciphertext and
 * takes the implicit-rejection path (Classic McEliece spec, Decap step 7), which must take the
 * same time. The decoder (syndrome, Berlekamp-Massey, root finding, weight check) is the same
 * code in every parameter set; 348864 has the smallest keys and the fastest setup. */
static uint8_t *mce_sk[POOL + 1], *mce_pk, mce_ct[NC_MCELIECE_348864_CIPHERTEXTBYTES], mce_ss[NC_MCELIECE_348864_BYTES];
static int setup_mceliece(void) {
    nc_randombytes_set_hook(NULL); /* the system RNG, not the replay hook of hqc_1_keygen */
    mce_pk = malloc(NC_MCELIECE_348864_PUBLICKEYBYTES);
    if (!mce_pk) return -1;
    for (int i = 0; i <= POOL; i++) {
        mce_sk[i] = malloc(NC_MCELIECE_348864_SECRETKEYBYTES);
        if (!mce_sk[i] || nc_mceliece_348864_keypair(mce_pk, mce_sk[i]) != 0) return -1;
    }
    nc_mceliece_348864_keypair(mce_pk, mce_sk[0]);
    return nc_mceliece_348864_encaps(mce_ct, mce_ss, mce_pk);
}
static uint8_t mce_wsk[NC_MCELIECE_348864_SECRETKEYBYTES];
static void prep_mceliece(int i) { memcpy(mce_wsk, mce_sk[i], sizeof mce_wsk); }
static void op_mceliece(void) { nc_mceliece_348864_decaps(mce_ss, mce_ct, mce_wsk); }

/* ---- ML-KEM-768 decaps: secret = secret key; for keys 1..POOL the ciphertext is "foreign", so
 * decaps takes the implicit-rejection path - which must take the same time (FIPS 203 Alg. 18). */
static uint8_t *mlkem_sk[POOL + 1], *mlkem_pk, *mlkem_ct, mlkem_ss[NC_MLKEM_768_BYTES];
static int setup_mlkem(void) {
    mlkem_pk = malloc(NC_MLKEM_768_PUBLICKEYBYTES);
    mlkem_ct = malloc(NC_MLKEM_768_CIPHERTEXTBYTES);
    if (!mlkem_pk || !mlkem_ct) return -1;
    for (int i = 0; i <= POOL; i++) {
        mlkem_sk[i] = malloc(NC_MLKEM_768_SECRETKEYBYTES);
        if (!mlkem_sk[i] || nc_mlkem_768_keypair(mlkem_pk, mlkem_sk[i]) != 0) return -1;
    }
    nc_mlkem_768_keypair(mlkem_pk, mlkem_sk[0]);
    return nc_mlkem_768_encaps(mlkem_ct, mlkem_ss, mlkem_pk);
}
static uint8_t mlkem_wsk[NC_MLKEM_768_SECRETKEYBYTES];
static void prep_mlkem(int i) { memcpy(mlkem_wsk, mlkem_sk[i], sizeof mlkem_wsk); }
static void op_mlkem(void) { nc_mlkem_768_decaps(mlkem_ss, mlkem_ct, mlkem_wsk); }

/* (a) only the KEY differs: every key i has its own VALID ciphertext ct_i (success path always). */
static uint8_t *mlv_sk[POOL + 1], *mlv_ct[POOL + 1], mlv_wct[NC_MLKEM_768_CIPHERTEXTBYTES];
static int setup_mlkem_valid(void) {
    uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES];
    for (int i = 0; i <= POOL; i++) {
        mlv_sk[i] = malloc(NC_MLKEM_768_SECRETKEYBYTES);
        mlv_ct[i] = malloc(NC_MLKEM_768_CIPHERTEXTBYTES);
        if (!mlv_sk[i] || !mlv_ct[i] || nc_mlkem_768_keypair(pk, mlv_sk[i]) != 0 ||
            nc_mlkem_768_encaps(mlv_ct[i], mlkem_ss, pk) != 0) return -1;
    }
    return 0;
}
static void prep_mlkem_valid(int i) {
    memcpy(mlkem_wsk, mlv_sk[i], sizeof mlkem_wsk);
    memcpy(mlv_wct, mlv_ct[i], sizeof mlv_wct);
}
static void op_mlkem_valid(void) { nc_mlkem_768_decaps(mlkem_ss, mlv_wct, mlkem_wsk); }

/* (b) only the PATH differs: one fixed key; class 0 = its valid ciphertext (success),
 * class 1 = the same ciphertext with one random byte flipped (implicit rejection, FIPS 203 Alg. 18). */
static uint8_t mlr_sk[NC_MLKEM_768_SECRETKEYBYTES], mlr_ct[POOL + 1][NC_MLKEM_768_CIPHERTEXTBYTES];
static int setup_mlkem_reject(void) {
    uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES];
    if (nc_mlkem_768_keypair(pk, mlr_sk) != 0 || nc_mlkem_768_encaps(mlr_ct[0], mlkem_ss, pk) != 0) return -1;
    for (int i = 1; i <= POOL; i++) {
        memcpy(mlr_ct[i], mlr_ct[0], NC_MLKEM_768_CIPHERTEXTBYTES);
        mlr_ct[i][rnd64() % NC_MLKEM_768_CIPHERTEXTBYTES] ^= (uint8_t)(1u << (rnd64() % 8));
    }
    return 0;
}
/* (c) only the SECRET differs: one fixed decapsulation key dk = s || ek || H(ek) || z and one fixed
 * ciphertext; class 1 replaces only the secret polynomial vector s (first 384*k = 1152 bytes, 12-bit
 * coefficients) by uniformly random valid values (< q = 3329). ek (and thus rho, the matrix A and its
 * rejection sampling), H(ek), z and the ciphertext are identical in both classes. */
static uint8_t mls_sk[POOL + 1][NC_MLKEM_768_SECRETKEYBYTES], mls_ct[NC_MLKEM_768_CIPHERTEXTBYTES];
static void mlkem_random_s(uint8_t *s_enc) {
    for (size_t j = 0; j < 1152; j += 3) {          /* 2 coefficients per 3 bytes */
        uint32_t a, b;
        do { a = (uint32_t)(rnd64() & 0xFFF); } while (a >= 3329);
        do { b = (uint32_t)(rnd64() & 0xFFF); } while (b >= 3329);
        s_enc[j] = (uint8_t)a;
        s_enc[j + 1] = (uint8_t)((a >> 8) | (b << 4));
        s_enc[j + 2] = (uint8_t)(b >> 4);
    }
}
static int setup_mlkem_secret(void) {
    uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES];
    if (nc_mlkem_768_keypair(pk, mls_sk[0]) != 0 || nc_mlkem_768_encaps(mls_ct, mlkem_ss, pk) != 0) return -1;
    for (int i = 1; i <= POOL; i++) {
        memcpy(mls_sk[i], mls_sk[0], NC_MLKEM_768_SECRETKEYBYTES);
        mlkem_random_s(mls_sk[i]);
    }
    return 0;
}
static void prep_mlkem_secret(int i) {
    memcpy(mlkem_wsk, mls_sk[i], sizeof mlkem_wsk);
    memcpy(mlv_wct, mls_ct, sizeof mlv_wct);
}
static void prep_mlkem_reject(int i) {
    memcpy(mlkem_wsk, mlr_sk, sizeof mlkem_wsk);
    memcpy(mlv_wct, mlr_ct[i], sizeof mlv_wct);
}
/* (d) only PUBLIC material differs - the control experiment for (c). One fixed decapsulation key
 * and one fixed ciphertext; class 1 replaces only rho (the 32 bytes of ek behind t-hat, offset
 * 1152 + 1152) by random octets, and H(ek) (offset 2336) by the hash of the changed ek, so that
 * the FIPS 203 section 7.3 check still passes. s, z and the ciphertext are identical in both
 * classes: NO secret differs between the classes, only the matrix A that decapsulation expands
 * from rho for the re-encryption. A difference reported here is therefore an effect of public
 * data. (Class 0 accepts, class 1 takes the implicit rejection, exactly as in (c).) */
#define MLKEM768_OFF_RHO 2304
#define MLKEM768_OFF_H   2336
#define MLKEM768_OFF_Z   2368
static uint8_t mlp_sk[POOL + 1][NC_MLKEM_768_SECRETKEYBYTES];
static int setup_mlkem_public(void) {
    uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES];
    if (nc_mlkem_768_keypair(pk, mlp_sk[0]) != 0 || nc_mlkem_768_encaps(mls_ct, mlkem_ss, pk) != 0) return -1;
    if (memcmp(mlp_sk[0] + 1152, pk, sizeof pk) != 0) return -1;   /* the layout assumed here */
    for (int i = 1; i <= POOL; i++) {
        memcpy(mlp_sk[i], mlp_sk[0], NC_MLKEM_768_SECRETKEYBYTES);
        rnd_fill(mlp_sk[i] + MLKEM768_OFF_RHO, 32);
        if (nc_hash_sha3_256(mlp_sk[i] + MLKEM768_OFF_H, mlp_sk[i] + 1152, NC_MLKEM_768_PUBLICKEYBYTES) != 0 ||
            nc_mlkem_768_check_sk(mlp_sk[i]) != 0) return -1;
    }
    return 0;
}
static void prep_mlkem_public(int i) {
    memcpy(mlkem_wsk, mlp_sk[i], sizeof mlkem_wsk);
    memcpy(mlv_wct, mls_ct, sizeof mlv_wct);
}

/* ---- X25519: secret = private key (class 0: one fixed key, class 1: random keys); the peer
 * public key is one fixed valid public value. Reuses the key pool of the symmetric targets. */
static uint8_t x25519_peer[NC_X25519_PUBLICKEYBYTES];
static int setup_x25519(void) {
    uint8_t sk[NC_X25519_SECRETKEYBYTES];
    sym_setup();
    return nc_x25519_keypair(x25519_peer, sk);
}
static void op_x25519_shared(void) { nc_x25519_shared_secret(sout, wkey, x25519_peer); }
static void op_x25519_public(void) { nc_x25519_public_from_private(sout, wkey); }

/* ---- nc_ecdh (P-256 / P-384): secret = private scalar (class 0: one fixed valid key,
 * class 1: random valid keys from keypair()); the peer public key is one fixed valid point. */
typedef struct {
    size_t flen;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*public_from_private)(uint8_t *, const uint8_t *);
    int (*shared_secret)(uint8_t *, const uint8_t *, const uint8_t *);
} ecdh_dd_t;
static const ecdh_dd_t ECDH_DD[2] = {
    {NC_ECDH_P256_BYTES, nc_ecdh_p256_keypair, nc_ecdh_p256_public_from_private, nc_ecdh_p256_shared_secret},
    {NC_ECDH_P384_BYTES, nc_ecdh_p384_keypair, nc_ecdh_p384_public_from_private, nc_ecdh_p384_shared_secret},
};
static const ecdh_dd_t *ecdh_cur;
/* sized for the largest curve, P-384 */
static uint8_t ecdh_sk[POOL + 1][NC_ECDH_P384_SECRETKEYBYTES], ecdh_wsk[NC_ECDH_P384_SECRETKEYBYTES];
static uint8_t ecdh_peer[NC_ECDH_P384_PUBLICKEYBYTES], ecdh_out[NC_ECDH_P384_PUBLICKEYBYTES];
static int setup_ecdh(int curve) {
    uint8_t sk[NC_ECDH_P384_SECRETKEYBYTES], pk[NC_ECDH_P384_PUBLICKEYBYTES];
    ecdh_cur = &ECDH_DD[curve];
    for (int i = 0; i <= POOL; i++)
        if (ecdh_cur->keypair(pk, ecdh_sk[i])) return -1;
    return ecdh_cur->keypair(ecdh_peer, sk);
}
static int setup_ecdh_p256(void) { return setup_ecdh(0); }
static int setup_ecdh_p384(void) { return setup_ecdh(1); }
static void prep_ecdh(int i) { memcpy(ecdh_wsk, ecdh_sk[i], sizeof ecdh_wsk); }
static void op_ecdh_shared(void) { ecdh_cur->shared_secret(ecdh_out, ecdh_wsk, ecdh_peer); }
static void op_ecdh_public(void) { ecdh_cur->public_from_private(ecdh_out, ecdh_wsk); }

/* ---- nc_hpke: receiver side, single-shot open (setup_receiver + open) in base mode.
 * Secret = the recipient's private key. Class 0: one fixed key, class 1: random keys; every key
 * opens a valid message made for it (enc and ciphertext are public and differ per key, like the
 * keys themselves), so both classes take the accepting path.
 * hpke_x25519_open: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305.
 * hpke_mlkem_768_open: ML-KEM-768 (PROVISIONAL), HKDF-SHA256, AES-256-GCM. */
#define HPKE_DD_PT 32
typedef struct {
    nc_hpke_suite su;
    uint8_t sk[POOL + 1][NC_HPKE_MAX_NSK], enc[POOL + 1][NC_HPKE_MAX_NENC], ct[POOL + 1][HPKE_DD_PT + NC_HPKE_NT];
    uint8_t wsk[NC_HPKE_MAX_NSK], wenc[NC_HPKE_MAX_NENC], wct[HPKE_DD_PT + NC_HPKE_NT], pt[HPKE_DD_PT];
} hpke_dd_t;
static hpke_dd_t hpke_dd_x = {{NC_HPKE_KEM_DHKEM_X25519_HKDF_SHA256, NC_HPKE_KDF_HKDF_SHA256, NC_HPKE_AEAD_CHACHA20_POLY1305}, {{0}}, {{0}}, {{0}}, {0}, {0}, {0}, {0}};
static hpke_dd_t hpke_dd_m = {{NC_HPKE_KEM_MLKEM_768, NC_HPKE_KDF_HKDF_SHA256, NC_HPKE_AEAD_AES_256_GCM}, {{0}}, {{0}}, {{0}}, {0}, {0}, {0}, {0}};
static int hpke_dd_setup(hpke_dd_t *d) {
    static uint8_t pk[NC_HPKE_MAX_NPK];
    static const uint8_t msg[HPKE_DD_PT] = "dudect message for nc_hpke_open";
    for (int i = POOL; i >= 0; i--)
        if (nc_hpke_generate_key_pair(d->su.kem, pk, d->sk[i]) != 0 ||
            nc_hpke_seal(&d->su, d->enc[i], d->ct[i], pk, nc_hpke_kem_npk(d->su.kem), NULL, 0, NULL, 0,
                         msg, sizeof msg) != 0) return -1;
    return 0;
}
static void hpke_dd_prep(hpke_dd_t *d, int i) {
    memcpy(d->wsk, d->sk[i], sizeof d->wsk);
    memcpy(d->wenc, d->enc[i], sizeof d->wenc);
    memcpy(d->wct, d->ct[i], sizeof d->wct);
}
static void hpke_dd_op(hpke_dd_t *d) {
    nc_hpke_open(&d->su, d->pt, d->wenc, nc_hpke_kem_nenc(d->su.kem), d->wsk, nc_hpke_kem_nsk(d->su.kem),
                 NULL, 0, NULL, 0, d->wct, sizeof d->wct);
}
static int setup_hpke_x(void) { return hpke_dd_setup(&hpke_dd_x); }
static void prep_hpke_x(int i) { hpke_dd_prep(&hpke_dd_x, i); }
static void op_hpke_x(void) { hpke_dd_op(&hpke_dd_x); }
static int setup_hpke_m(void) { return hpke_dd_setup(&hpke_dd_m); }
static void prep_hpke_m(int i) { hpke_dd_prep(&hpke_dd_m, i); }
static void op_hpke_m(void) { hpke_dd_op(&hpke_dd_m); }

/* ---- nc_hybrid: X-Wing decapsulation and the client side of X25519MLKEM768.
 * hybrid_xwing_decaps: secret = the 32-byte decapsulation key (seed). Class 0: one fixed key,
 *   class 1: random keys; the ciphertext is one fixed public value, valid for the fixed key (for
 *   the other keys ML-KEM takes the implicit-rejection path, which must cost the same).
 * hybrid_xwing_decaps_valid: every key decapsulates its own valid ciphertext.
 * hybrid_x25519mlkem768_decaps_valid: secret = the client's private state (ML-KEM dk || X25519
 *   key), each with the server share made for it. */
static uint8_t hyx_sk[POOL + 1][NC_HYBRID_XWING_SECRETKEYBYTES], hyx_wsk[NC_HYBRID_XWING_SECRETKEYBYTES];
static uint8_t hyx_ct[POOL + 1][NC_HYBRID_XWING_CIPHERTEXTBYTES], hyx_wct[NC_HYBRID_XWING_CIPHERTEXTBYTES];
static uint8_t hyx_ss[NC_HYBRID_X25519MLKEM768_BYTES];
static int setup_hybrid_xwing(void) {
    static uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES];
    for (int i = POOL; i >= 0; i--)
        if (nc_hybrid_xwing_keypair(pk, hyx_sk[i]) != 0 || nc_hybrid_xwing_encaps(hyx_ct[i], hyx_ss, pk) != 0)
            return -1;
    return 0;
}
static void prep_hybrid_xwing(int i) {
    memcpy(hyx_wsk, hyx_sk[i], sizeof hyx_wsk);
    memcpy(hyx_wct, hyx_ct[0], sizeof hyx_wct);
}
static void prep_hybrid_xwing_valid(int i) {
    memcpy(hyx_wsk, hyx_sk[i], sizeof hyx_wsk);
    memcpy(hyx_wct, hyx_ct[i], sizeof hyx_wct);
}
static void op_hybrid_xwing(void) { nc_hybrid_xwing_decaps(hyx_ss, hyx_wct, hyx_wsk); }
static uint8_t hyt_sk[POOL + 1][NC_HYBRID_X25519MLKEM768_SECRETKEYBYTES], hyt_wsk[NC_HYBRID_X25519MLKEM768_SECRETKEYBYTES];
static uint8_t hyt_ct[POOL + 1][NC_HYBRID_X25519MLKEM768_CIPHERTEXTBYTES], hyt_wct[NC_HYBRID_X25519MLKEM768_CIPHERTEXTBYTES];
static int setup_hybrid_tls(void) {
    static uint8_t pk[NC_HYBRID_X25519MLKEM768_PUBLICKEYBYTES];
    for (int i = 0; i <= POOL; i++)
        if (nc_hybrid_x25519mlkem768_keypair(pk, hyt_sk[i]) != 0 ||
            nc_hybrid_x25519mlkem768_encaps(hyt_ct[i], hyx_ss, pk) != 0) return -1;
    return 0;
}
static void prep_hybrid_tls(int i) {
    memcpy(hyt_wsk, hyt_sk[i], sizeof hyt_wsk);
    memcpy(hyt_wct, hyt_ct[i], sizeof hyt_wct);
}
static void op_hybrid_tls(void) { nc_hybrid_x25519mlkem768_decaps(hyx_ss, hyt_wct, hyt_wsk); }

/* ---- "_secret" variants of the hybrid and HPKE targets above, and hpke_mlkem1024_p384_open.
 *
 * Why. In the targets above every pool entry is a fresh key PAIR, so the public half of the key
 * differs between the classes together with the secret half: for ML-KEM the seed rho, hence the
 * matrix A and the rejection sampling that expands it (FIPS 203 Alg. 7, variable time on public
 * data by design), the public key and the ciphertext made for it. dudect reports a difference
 * for them. The variants below hold ALL public material identical in both classes and vary only
 * secret material, as mlkem_768_decaps_secret does; mlkem_768_decaps_public is the opposite
 * control (only rho varies). If the "_secret" variant is clean while the mixed target is
 * flagged, the difference is not caused by the secret material that the variant varies.
 *
 * What can be isolated depends on the format of the private key:
 *
 * hybrid_x25519mlkem768_decaps_valid_secret - FULLY achievable, through the library function
 *   itself. The client's private state is the expanded ML-KEM decapsulation key followed by the
 *   X25519 key: dk = s || ek || H(ek) || z, then sk_X.
 *   Fixed: ek (t-hat and rho, so A and its expansion), H(ek), the server share (ML-KEM
 *   ciphertext and the server's X25519 public value).
 *   Varies: s (random coefficients < q), z (32 random bytes), sk_X (32 random bytes).
 *   Class 0 is the genuine key (ML-KEM accepts), class 1 takes the implicit rejection, as in
 *   mlkem_768_decaps_secret; the two paths are compared on their own by mlkem_768_decaps_reject.
 *
 * hybrid_xwing_decaps_secret, hybrid_xwing_decaps_valid_secret - NOT achievable through
 *   nc_hybrid_xwing_decaps: the X-Wing private key is a 32-byte seed, and rho, s, z and sk_X are
 *   all SHAKE256 output of that one seed. No bit of the key can change without rho changing.
 *   These two targets therefore time the steps that nc_hybrid_xwing_decaps performs AFTER
 *   expanding the seed, with the same public library functions and in the same order:
 *   nc_mlkem_768_decaps, nc_x25519_shared_secret_raw, SHA3-256 over ss_M || ss_X || ct_X || pk_X ||
 *   label. setup() checks that this sequence gives the shared secret of nc_hybrid_xwing_decaps
 *   for the genuine key. NOT measured by them: the expansion itself (SHAKE256 of the seed,
 *   ML-KEM-768 KeyGen_internal, X25519 of the base point), which cannot run with rho fixed and
 *   the rest varying.
 *   Fixed: ek_M (t-hat, rho), H(ek_M), pk_X (hashed only), the ciphertext (ct_M || ct_X).
 *   Varies, "_secret": s, z, sk_X (class 1 takes the implicit rejection, like the pool keys of
 *   hybrid_xwing_decaps). "_valid_secret": z and sk_X only; s is the genuine one in both
 *   classes, so ML-KEM accepts in both, like hybrid_xwing_decaps_valid.
 *
 * hpke_mlkem_768_open_secret_z - through nc_hpke_open itself. The HPKE private key of ML-KEM is
 *   the 64-byte seed d || z; rho and s both come from d, so only z can vary with rho fixed.
 *   Fixed: d (so rho, A, s, e, ek), enc, the AEAD ciphertext. Varies: z. Both classes accept.
 *
 * hpke_mlkem_768_open_secret, hpke_mlkem1024_p384_open_secret - the steps of nc_hpke_open after
 *   the expansion of the private key, with the public building blocks of nc_hpke: the KEM
 *   decapsulation (nc_mlkem_*_decaps; for the hybrid also nc_ecdh_p384_shared_secret and the
 *   SHA3-256 combiner), nc_hpke_key_schedule, nc_hpke_context_open. setup() checks with the
 *   genuine key that this sequence gives the shared secret of nc_hpke_kem_decap and opens the
 *   message. NOT measured: the expansion of the seed (as for X-Wing; for MLKEM1024-P384 the
 *   private key is a 32-byte seed and nothing in it can vary with rho fixed).
 *   Fixed: ek_PQ (t-hat, rho), H(ek_PQ), ek_T (hashed only), enc, the AEAD ciphertext.
 *   Varies: s, z, and for the hybrid the P-384 scalar (random valid scalars) - in BOTH classes
 *   a changed secret: class 0 is one fixed changed secret, class 1 random ones. A changed secret
 *   gives another shared secret, so every open is rejected by the AEAD tag; with the genuine key
 *   in class 0 the classes would differ in the public verdict (accepting decrypts, rejecting
 *   does not). The accepting path is the business of hpke_mlkem_768_open_secret_z and of the
 *   aead_*_decrypt targets.
 *
 * hpke_mlkem1024_p384_open - the mixed target for the KEM of the default suite of nc_keys
 *   (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM; PROVISIONAL), same shape as hpke_mlkem_768_open:
 *   fresh key pairs, so public material varies with the secret. */
static void mlkem_random_s_n(uint8_t *s_enc, size_t nbytes) {
    for (size_t j = 0; j < nbytes; j += 3) {            /* 2 coefficients per 3 bytes */
        uint32_t a, b;
        do { a = (uint32_t)(rnd64() & 0xFFF); } while (a >= 3329);
        do { b = (uint32_t)(rnd64() & 0xFFF); } while (b >= 3329);
        s_enc[j] = (uint8_t)a;
        s_enc[j + 1] = (uint8_t)((a >> 8) | (b << 4));
        s_enc[j + 2] = (uint8_t)(b >> 4);
    }
}

/* X25519MLKEM768: the library function, secret-only variation */
static uint8_t hys_sk[POOL + 1][NC_HYBRID_X25519MLKEM768_SECRETKEYBYTES];
static int setup_hybrid_tls_secret(void) {
    static uint8_t pk[NC_HYBRID_X25519MLKEM768_PUBLICKEYBYTES];
    if (NC_HYBRID_X25519MLKEM768_SECRETKEYBYTES != NC_MLKEM_768_SECRETKEYBYTES + NC_X25519_SECRETKEYBYTES) return -1;
    if (nc_hybrid_x25519mlkem768_keypair(pk, hys_sk[0]) != 0 ||
        nc_hybrid_x25519mlkem768_encaps(hyt_ct[0], hyx_ss, pk) != 0) return -1;
    if (nc_mlkem_768_check_sk(hys_sk[0]) != 0) return -1;          /* dk comes first: the layout assumed here */
    for (int i = 1; i <= POOL; i++) {
        memcpy(hys_sk[i], hys_sk[0], sizeof hys_sk[i]);
        mlkem_random_s_n(hys_sk[i], 1152);
        rnd_fill(hys_sk[i] + MLKEM768_OFF_Z, 32);
        rnd_fill(hys_sk[i] + NC_MLKEM_768_SECRETKEYBYTES, NC_X25519_SECRETKEYBYTES);
        /* ek and H(ek) untouched: the key still passes the FIPS 203 section 7.3 check */
        if (nc_mlkem_768_check_sk(hys_sk[i]) != 0 ||
            memcmp(hys_sk[i] + 1152, hys_sk[0] + 1152, NC_MLKEM_768_PUBLICKEYBYTES + 32) != 0) return -1;
    }
    return 0;
}
static void prep_hybrid_tls_secret(int i) {
    memcpy(hyt_wsk, hys_sk[i], sizeof hyt_wsk);
    memcpy(hyt_wct, hyt_ct[0], sizeof hyt_wct);
}

/* X-Wing: the steps of nc_hybrid_xwing_decaps behind the expansion of the seed */
static uint8_t xws_dk[POOL + 1][NC_MLKEM_768_SECRETKEYBYTES], xws_skx[POOL + 1][32];
static uint8_t xws_wdk[NC_MLKEM_768_SECRETKEYBYTES], xws_wskx[32], xws_pkx[32];
static void prep_hybrid_xwing_steps(int i) {
    memcpy(xws_wdk, xws_dk[i], sizeof xws_wdk);
    memcpy(xws_wskx, xws_skx[i], sizeof xws_wskx);
    memcpy(hyx_wct, hyx_ct[0], sizeof hyx_wct);
}
static void op_hybrid_xwing_steps(void) {
    static const uint8_t label[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
    uint8_t ss_m[32], ss_x[32], buf[32 * 4 + sizeof label];
    const uint8_t *ct_x = hyx_wct + NC_MLKEM_768_CIPHERTEXTBYTES;
    nc_mlkem_768_decaps(ss_m, hyx_wct, xws_wdk);
    nc_x25519_shared_secret_raw(ss_x, xws_wskx, ct_x);
    memcpy(buf, ss_m, 32);
    memcpy(buf + 32, ss_x, 32);
    memcpy(buf + 64, ct_x, 32);
    memcpy(buf + 96, xws_pkx, 32);
    memcpy(buf + 128, label, sizeof label);
    nc_hash_sha3_256(hyx_ss, buf, sizeof buf);
}
static int setup_hybrid_xwing_steps(int vary_s) {
    static uint8_t pk[NC_HYBRID_XWING_PUBLICKEYBYTES], pk_m[NC_MLKEM_768_PUBLICKEYBYTES];
    uint8_t seed[NC_HYBRID_XWING_SECRETKEYBYTES], expanded[96], want[NC_HYBRID_XWING_BYTES], got[NC_HYBRID_XWING_BYTES];
    if (nc_hybrid_xwing_keypair(pk, seed) != 0 || nc_hybrid_xwing_encaps(hyx_ct[0], want, pk) != 0) return -1;
    /* expandDecapsulationKey, as in nc_hybrid.c */
    if (nc_hash_shake256(expanded, sizeof expanded, seed, sizeof seed) != 0 ||
        nc_mlkem_768_keypair_derand(pk_m, xws_dk[0], expanded) != 0) return -1;
    memcpy(xws_skx[0], expanded + 64, 32);
    memcpy(xws_pkx, pk + NC_MLKEM_768_PUBLICKEYBYTES, 32);
    /* the timed sequence is what the library function computes: same shared secret */
    prep_hybrid_xwing_steps(0);
    op_hybrid_xwing_steps();
    if (nc_hybrid_xwing_decaps(got, hyx_ct[0], seed) != 0 || memcmp(got, want, sizeof want) != 0 ||
        memcmp(hyx_ss, want, sizeof want) != 0) return -1;
    for (int i = 1; i <= POOL; i++) {
        memcpy(xws_dk[i], xws_dk[0], sizeof xws_dk[i]);
        if (vary_s) mlkem_random_s_n(xws_dk[i], 1152);
        rnd_fill(xws_dk[i] + MLKEM768_OFF_Z, 32);
        rnd_fill(xws_skx[i], 32);
        if (nc_mlkem_768_check_sk(xws_dk[i]) != 0) return -1;
    }
    return 0;
}
static int setup_hybrid_xwing_secret(void) { return setup_hybrid_xwing_steps(1); }
static int setup_hybrid_xwing_valid_secret(void) { return setup_hybrid_xwing_steps(0); }

/* HPKE open with MLKEM1024-P384 (mixed), and ML-KEM-768 with only z varying (library function) */
static hpke_dd_t hpke_dd_p = {{NC_HPKE_KEM_MLKEM1024_P384, NC_HPKE_KDF_HKDF_SHA384, NC_HPKE_AEAD_AES_256_GCM}, {{0}}, {{0}}, {{0}}, {0}, {0}, {0}, {0}};
static hpke_dd_t hpke_dd_z = {{NC_HPKE_KEM_MLKEM_768, NC_HPKE_KDF_HKDF_SHA256, NC_HPKE_AEAD_AES_256_GCM}, {{0}}, {{0}}, {{0}}, {0}, {0}, {0}, {0}};
static int setup_hpke_p(void) { return hpke_dd_setup(&hpke_dd_p); }
static void prep_hpke_p(int i) { hpke_dd_prep(&hpke_dd_p, i); }
static void op_hpke_p(void) { hpke_dd_op(&hpke_dd_p); }
static int setup_hpke_z(void) {
    hpke_dd_t *d = &hpke_dd_z;
    static uint8_t pk[NC_HPKE_MAX_NPK], pk2[NC_HPKE_MAX_NPK];
    static const uint8_t msg[HPKE_DD_PT] = "dudect message for nc_hpke_open";
    size_t npk = nc_hpke_kem_npk(d->su.kem), nenc = nc_hpke_kem_nenc(d->su.kem);
    if (nc_hpke_kem_nsk(d->su.kem) != 64) return -1;               /* d || z */
    if (nc_hpke_generate_key_pair(d->su.kem, pk, d->sk[0]) != 0 ||
        nc_hpke_seal(&d->su, d->enc[0], d->ct[0], pk, npk, NULL, 0, NULL, 0, msg, sizeof msg) != 0) return -1;
    for (int i = 1; i <= POOL; i++) {
        memcpy(d->sk[i], d->sk[0], sizeof d->sk[i]);
        rnd_fill(d->sk[i] + 32, 32);                               /* z */
        memcpy(d->enc[i], d->enc[0], sizeof d->enc[i]);
        memcpy(d->ct[i], d->ct[0], sizeof d->ct[i]);
        /* same public key, and the message still opens */
        if (nc_hpke_public_from_private(d->su.kem, pk2, d->sk[i], 64) != 0 || memcmp(pk, pk2, npk) != 0 ||
            nc_hpke_open(&d->su, d->pt, d->enc[i], nenc, d->sk[i], 64, NULL, 0, NULL, 0, d->ct[i], sizeof d->ct[i]) != 0 ||
            memcmp(d->pt, msg, sizeof msg) != 0) return -1;
    }
    return 0;
}
static void prep_hpke_z(int i) { hpke_dd_prep(&hpke_dd_z, i); }
static void op_hpke_z(void) { hpke_dd_op(&hpke_dd_z); }

/* HPKE open behind the expansion of the private key: KEM decapsulation, key schedule, open */
#define HPKE_DS_DK NC_MLKEM_1024_SECRETKEYBYTES
typedef struct {
    nc_hpke_suite su;
    int hybrid;                         /* 1: ML-KEM-1024 + P-384, 0: ML-KEM-768 alone */
    uint8_t dk[POOL + 1][HPKE_DS_DK], skt[POOL + 1][NC_ECDH_P384_SECRETKEYBYTES];
    uint8_t wdk[HPKE_DS_DK], wskt[NC_ECDH_P384_SECRETKEYBYTES];
    uint8_t enc[NC_HPKE_MAX_NENC], ek_t[NC_ECDH_P384_PUBLICKEYBYTES], ct[HPKE_DD_PT + NC_HPKE_NT];
    uint8_t ss[32], pt[HPKE_DD_PT];
    int rc;
} hpke_ds_t;
static hpke_ds_t hpke_ds_m = {{NC_HPKE_KEM_MLKEM_768, NC_HPKE_KDF_HKDF_SHA256, NC_HPKE_AEAD_AES_256_GCM}, 0, {{0}}, {{0}}, {0}, {0}, {0}, {0}, {0}, {0}, {0}, 0};
static hpke_ds_t hpke_ds_p = {{NC_HPKE_KEM_MLKEM1024_P384, NC_HPKE_KDF_HKDF_SHA384, NC_HPKE_AEAD_AES_256_GCM}, 1, {{0}}, {{0}}, {0}, {0}, {0}, {0}, {0}, {0}, {0}, 0};
static void hpke_ds_prep(hpke_ds_t *d, int i) {
    memcpy(d->wdk, d->dk[i], sizeof d->wdk);
    memcpy(d->wskt, d->skt[i], sizeof d->wskt);
}
static void hpke_ds_op(hpke_ds_t *d) {
    nc_hpke_ctx ctx;
    int r;
    if (!d->hybrid) {
        r = nc_mlkem_768_decaps(d->ss, d->enc, d->wdk);            /* the HPKE shared secret itself */
    } else {                                                       /* hyb_decap of nc_hpke.c behind hyb_expand */
        static const char label[] = "MLKEM1024-P384";
        const uint8_t *ct_t = d->enc + NC_MLKEM_1024_CIPHERTEXTBYTES;
        uint8_t ss_pq[32], ss_t[NC_ECDH_P384_BYTES];
        nc_hash_ctx h;
        r = nc_mlkem_1024_decaps(ss_pq, d->enc, d->wdk);
        r |= nc_ecdh_p384_shared_secret(ss_t, d->wskt, ct_t);
        r |= nc_hash_init(&h, NC_HASH_SHA3_256);
        r |= nc_hash_update(&h, ss_pq, sizeof ss_pq);
        r |= nc_hash_update(&h, ss_t, sizeof ss_t);
        r |= nc_hash_update(&h, ct_t, NC_ECDH_P384_PUBLICKEYBYTES);
        r |= nc_hash_update(&h, d->ek_t, NC_ECDH_P384_PUBLICKEYBYTES);
        r |= nc_hash_update(&h, (const uint8_t *)label, sizeof label - 1);
        r |= nc_hash_final(&h, d->ss);
        nc_hash_clear(&h);
    }
    r |= nc_hpke_key_schedule(&ctx, &d->su, NC_HPKE_ROLE_RECEIVER, NC_HPKE_MODE_BASE, d->ss, sizeof d->ss,
                              NULL, 0, NULL, 0, NULL, 0, NULL);
    d->rc = r ? -1000 : nc_hpke_context_open(&ctx, NULL, 0, d->ct, sizeof d->ct, d->pt);
    nc_hpke_context_clear(&ctx);
}
static int hpke_ds_setup(hpke_ds_t *d, int public_only) {
    static uint8_t pk[NC_HPKE_MAX_NPK], ek[NC_MLKEM_1024_PUBLICKEYBYTES], pk_t[NC_ECDH_P384_PUBLICKEYBYTES];
    static const uint8_t msg[HPKE_DD_PT] = "dudect message for nc_hpke_open";
    uint8_t seed[NC_HPKE_MAX_NSK], full[64 + 48], want[32];
    const uint16_t kem = d->su.kem;
    const size_t npk = nc_hpke_kem_npk(kem), nenc = nc_hpke_kem_nenc(kem), nsk = nc_hpke_kem_nsk(kem);
    const size_t s_bytes = d->hybrid ? 1536 : 1152, dk_bytes = d->hybrid ? NC_MLKEM_1024_SECRETKEYBYTES : NC_MLKEM_768_SECRETKEYBYTES;
    const size_t ek_bytes = d->hybrid ? NC_MLKEM_1024_PUBLICKEYBYTES : NC_MLKEM_768_PUBLICKEYBYTES;
    if (nc_hpke_kem_nsecret(kem) != sizeof d->ss) return -1;
    if (nc_hpke_generate_key_pair(kem, pk, seed) != 0 ||
        nc_hpke_seal(&d->su, d->enc, d->ct, pk, npk, NULL, 0, NULL, 0, msg, sizeof msg) != 0 ||
        nc_hpke_kem_decap(kem, want, d->enc, nenc, seed, nsk, NULL, 0) != 0) return -1;
    /* the expansion of the private key, as in nc_hpke.c: the genuine dk (and P-384 scalar) */
    memset(d->dk, 0, sizeof d->dk);
    memset(d->skt, 0, sizeof d->skt);
    if (!d->hybrid) {
        if (nsk != 64 || nc_mlkem_768_keypair_derand(ek, d->dk[0], seed) != 0) return -1;
    } else {
        if (nsk != 32 || npk != NC_MLKEM_1024_PUBLICKEYBYTES + NC_ECDH_P384_PUBLICKEYBYTES ||
            nc_hash_shake256(full, sizeof full, seed, 32) != 0 ||
            nc_mlkem_1024_keypair_derand(ek, d->dk[0], full) != 0) return -1;
        memcpy(d->skt[0], full + 64, NC_ECDH_P384_SECRETKEYBYTES);   /* RandomScalar: the first candidate */
        memcpy(d->ek_t, pk + NC_MLKEM_1024_PUBLICKEYBYTES, sizeof d->ek_t);
        if (nc_ecdh_p384_public_from_private(pk_t, d->skt[0]) != 0 || memcmp(pk_t, d->ek_t, sizeof pk_t) != 0)
            return -1;                                               /* (first candidate rejected: 2^-190) */
    }
    if (memcmp(ek, pk, ek_bytes) != 0) return -1;
    /* the timed sequence is what nc_hpke_open computes: same shared secret, message opens */
    hpke_ds_prep(d, 0);
    hpke_ds_op(d);
    if (d->rc != 0 || memcmp(d->ss, want, sizeof want) != 0 || memcmp(d->pt, msg, sizeof msg) != 0) return -1;
    /* the pool: s, z and the scalar replaced in EVERY entry (0 = the fixed one of class 0);
     * public_only: s, z and the scalar are the genuine ones in every entry, and only rho inside
     * ek_PQ is replaced (H(ek_PQ) recomputed so that the FIPS 203 section 7.3 check passes) */
    for (int i = POOL; i >= 0; i--) {
        uint8_t z[32];
        if (i != 0) memcpy(d->dk[i], d->dk[0], dk_bytes);   /* entry 0 is changed last */
        if (public_only) {
            if (i != 0) memcpy(d->skt[i], d->skt[0], sizeof d->skt[i]);
            rnd_fill(d->dk[i] + s_bytes + ek_bytes - 32, 32);                 /* rho */
            if (nc_hash_sha3_256(d->dk[i] + s_bytes + ek_bytes, d->dk[i] + s_bytes, ek_bytes) != 0) return -1;
        } else {
            mlkem_random_s_n(d->dk[i], s_bytes);
            rnd_fill(z, sizeof z);
            memcpy(d->dk[i] + dk_bytes - 32, z, 32);
            if (d->hybrid && nc_ecdh_p384_keypair(pk_t, d->skt[i]) != 0) return -1;
        }
        if ((d->hybrid ? nc_mlkem_1024_check_sk(d->dk[i]) : nc_mlkem_768_check_sk(d->dk[i])) != 0) return -1;
        hpke_ds_prep(d, i);
        hpke_ds_op(d);
        if (d->rc != NC_HPKE_ERR_OPEN) return -1;                    /* rejected by the tag, in both classes */
    }
    if (public_only) {   /* no secret differs between any two entries: s, z, scalar are one value */
        for (int i = 1; i <= POOL; i++)
            if (memcmp(d->dk[i], d->dk[0], s_bytes) != 0 || memcmp(d->dk[i] + dk_bytes - 32, d->dk[0] + dk_bytes - 32, 32) != 0 ||
                memcmp(d->skt[i], d->skt[0], sizeof d->skt[i]) != 0 ||
                memcmp(d->dk[i] + s_bytes, d->dk[0] + s_bytes, ek_bytes - 32) != 0) return -1;   /* t-hat too */
    }
    return 0;
}
static int setup_hpke_ds_m(void) { return hpke_ds_setup(&hpke_ds_m, 0); }
static void prep_hpke_ds_m(int i) { hpke_ds_prep(&hpke_ds_m, i); }
static void op_hpke_ds_m(void) { hpke_ds_op(&hpke_ds_m); }
static int setup_hpke_ds_p(void) { return hpke_ds_setup(&hpke_ds_p, 0); }
static void prep_hpke_ds_p(int i) { hpke_ds_prep(&hpke_ds_p, i); }
static void op_hpke_ds_p(void) { hpke_ds_op(&hpke_ds_p); }

/* ---- Public-only controls for the default suite of nc_keys (MLKEM1024-P384), and the
 * ML-KEM-1024 analogue of the three ML-KEM-768 targets mlkem_768_decaps / _secret / _public.
 *
 * hpke_mlkem1024_p384_open_public - the opposite of hpke_mlkem1024_p384_open_secret, through the
 *   same recomposed steps (nc_mlkem_1024_decaps, nc_ecdh_p384_shared_secret, SHA3-256 combiner,
 *   nc_hpke_key_schedule, nc_hpke_context_open; setup() checks them against nc_hpke_kem_decap
 *   and the opened message for the genuine key, as there).
 *   Fixed, identical in every pool entry and so in both classes: ALL secrets - the ML-KEM-1024
 *   secret vector s, the implicit-rejection value z, the P-384 scalar - and also t-hat, ek_T,
 *   enc (ML-KEM ciphertext and the sender's P-384 point) and the AEAD ciphertext. setup()
 *   compares s, z, the scalar and t-hat of every entry with entry 0.
 *   Varies: only rho, the 32-byte public seed inside ek_PQ from which decapsulation expands the
 *   matrix A for the re-encryption, and H(ek_PQ), a hash of public data that has to follow it.
 *   Class 0 is one fixed replaced rho, class 1 random ones: with the genuine rho in class 0
 *   that class would open the message and the other would not (a public verdict, but a
 *   different path). With a replaced rho ML-KEM takes the implicit rejection and the AEAD tag
 *   rejects, in both classes. A difference reported here cannot come from a secret.
 *   NOT varied, although public and varying in hpke_mlkem1024_p384_open: t-hat, ek_T, enc and
 *   the ciphertext. And as for "_secret": the expansion of the 32-byte private seed is not in
 *   the timed steps.
 *
 * mlkem_1024_decaps          as mlkem_768_decaps: fresh key pairs, one ciphertext (for key 0)
 * mlkem_1024_decaps_secret   as mlkem_768_decaps_secret: only s varies (1536 bytes)
 * mlkem_1024_decaps_public   as mlkem_768_decaps_public: only rho (offset 3072) and H(ek)
 *                            (offset 3104) vary; s, z and the ciphertext are identical */
static hpke_ds_t hpke_ds_q = {{NC_HPKE_KEM_MLKEM1024_P384, NC_HPKE_KDF_HKDF_SHA384, NC_HPKE_AEAD_AES_256_GCM}, 1, {{0}}, {{0}}, {0}, {0}, {0}, {0}, {0}, {0}, {0}, 0};
static int setup_hpke_ds_q(void) { return hpke_ds_setup(&hpke_ds_q, 1); }
static void prep_hpke_ds_q(int i) { hpke_ds_prep(&hpke_ds_q, i); }
static void op_hpke_ds_q(void) { hpke_ds_op(&hpke_ds_q); }

#define MLKEM1024_S_BYTES 1536
#define MLKEM1024_OFF_RHO 3072
#define MLKEM1024_OFF_H   3104
static uint8_t m10_sk[POOL + 1][NC_MLKEM_1024_SECRETKEYBYTES], m10_wsk[NC_MLKEM_1024_SECRETKEYBYTES];
static uint8_t m10_ct[NC_MLKEM_1024_CIPHERTEXTBYTES], m10_ss[NC_MLKEM_1024_BYTES];
static int setup_mlkem1024(int mode) {            /* 0: fresh key pairs, 1: only s, 2: only rho */
    static uint8_t pk[NC_MLKEM_1024_PUBLICKEYBYTES];
    for (int i = (mode == 0 ? POOL : 0); i >= 0; i--)   /* key 0 last: pk is its public key */
        if (nc_mlkem_1024_keypair(pk, m10_sk[i]) != 0) return -1;
    if (nc_mlkem_1024_encaps(m10_ct, m10_ss, pk) != 0) return -1;
    if (memcmp(m10_sk[0] + MLKEM1024_S_BYTES, pk, sizeof pk) != 0) return -1;   /* the layout assumed here */
    for (int i = 1; i <= POOL && mode != 0; i++) {
        memcpy(m10_sk[i], m10_sk[0], sizeof m10_sk[i]);
        if (mode == 1) {
            mlkem_random_s_n(m10_sk[i], MLKEM1024_S_BYTES);
        } else {
            rnd_fill(m10_sk[i] + MLKEM1024_OFF_RHO, 32);
            if (nc_hash_sha3_256(m10_sk[i] + MLKEM1024_OFF_H, m10_sk[i] + MLKEM1024_S_BYTES, sizeof pk) != 0) return -1;
            if (memcmp(m10_sk[i], m10_sk[0], MLKEM1024_OFF_RHO) != 0 ||           /* s and t-hat */
                memcmp(m10_sk[i] + MLKEM1024_OFF_H + 32, m10_sk[0] + MLKEM1024_OFF_H + 32, 32) != 0) return -1;   /* z */
        }
        if (nc_mlkem_1024_check_sk(m10_sk[i]) != 0) return -1;
    }
    return 0;
}
static int setup_mlkem1024_mixed(void) { return setup_mlkem1024(0); }
static int setup_mlkem1024_secret(void) { return setup_mlkem1024(1); }
static int setup_mlkem1024_public(void) { return setup_mlkem1024(2); }
static void prep_mlkem1024(int i) { memcpy(m10_wsk, m10_sk[i], sizeof m10_wsk); }
static void op_mlkem1024(void) { nc_mlkem_1024_decaps(m10_ss, m10_ct, m10_wsk); }

/* ---- Two more controls for ML-KEM decapsulation, added when the "_secret" targets were
 * flagged on an arm64 machine and on no x86 machine (docs/CT_EVIDENCE.md, section 5e).
 * In "_secret" two things differ between the classes at once: class 0 is the GENUINE key, so
 * decapsulation accepts and every sample of class 0 repeats one and the same computation on
 * well-formed values (the decrypted polynomial is the message plus small noise); class 1 is a
 * key with a random s, so decapsulation rejects and works on values that look uniform.
 * "_reject" covers the accept/reject decision alone: its class 1 is the valid ciphertext with
 * one bit flipped, so both classes compute on almost the same values. The two controls take
 * the remaining combinations apart:
 *
 * mlkem_*_decaps_secret_rej - only the secret differs, and BOTH classes reject: as "_secret",
 *   but the fixed key of class 0 has a changed s as well (one fixed changed s against random
 *   ones). ek, rho, H(ek), z and the ciphertext are identical in both classes. No class holds
 *   the genuine key; what is compared is one wrong secret against sixteen others.
 * mlkem_*_decaps_ct - one genuine key, and BOTH classes accept: class 0 decapsulates one valid
 *   ciphertext, class 1 one of sixteen other valid ciphertexts for the same key. The key and
 *   with it rho and the matrix A are fixed; what varies is the ciphertext (public) and the
 *   message it carries (secret). This is NOT a secret-only target: a difference here can come
 *   from the public ciphertext. */
static int setup_mlkem_secret_rej(void) {
    if (setup_mlkem_secret() != 0) return -1;
    mlkem_random_s(mls_sk[0]);
    return nc_mlkem_768_check_sk(mls_sk[0]);      /* ek and H(ek) untouched: still a valid encoding */
}
static int setup_mlkem_ct(void) {
    uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES];
    if (nc_mlkem_768_keypair(pk, mlr_sk) != 0) return -1;
    for (int i = 0; i <= POOL; i++)
        if (nc_mlkem_768_encaps(mlr_ct[i], mlkem_ss, pk) != 0) return -1;
    return 0;
}
static int setup_mlkem1024_secret_rej(void) {
    if (setup_mlkem1024(1) != 0) return -1;
    mlkem_random_s_n(m10_sk[0], MLKEM1024_S_BYTES);
    return nc_mlkem_1024_check_sk(m10_sk[0]);
}
static uint8_t m10_cts[POOL + 1][NC_MLKEM_1024_CIPHERTEXTBYTES], m10_wct[NC_MLKEM_1024_CIPHERTEXTBYTES];
static int setup_mlkem1024_ct(void) {
    static uint8_t pk[NC_MLKEM_1024_PUBLICKEYBYTES];
    if (nc_mlkem_1024_keypair(pk, m10_sk[0]) != 0) return -1;
    for (int i = 0; i <= POOL; i++)
        if (nc_mlkem_1024_encaps(m10_cts[i], m10_ss, pk) != 0) return -1;
    return 0;
}
static void prep_mlkem1024_ct(int i) {
    memcpy(m10_wsk, m10_sk[0], sizeof m10_wsk);
    memcpy(m10_wct, m10_cts[i], sizeof m10_wct);
}
static void op_mlkem1024_ct(void) { nc_mlkem_1024_decaps(m10_ss, m10_wct, m10_wsk); }

/* ---- Null controls: NOTHING differs between the classes.
 * All 17 pool entries hold the same bytes (one genuine key, or one key pair for UOV), so the
 * timed operation gets identical input in every sample of both classes. What still differs
 * is what the harness itself does differently for the two classes: prep() copies from pool
 * entry 0 for class 0 and from one of 16 other entries for class 1, i.e. from other
 * addresses. A max|t| above the threshold on a null control is therefore produced by the
 * measurement on that machine (cache contents left behind by prep(), and whatever else
 * depends on the class), not by the library, and it is the yardstick for the other targets of
 * the same family in the same run: a secret-only target is evidence of a leak only where it
 * stands out against its null control.
 *   mlkem_768_decaps_null, mlkem_1024_decaps_null   against the "_secret", "_secret_rej",
 *                                                    "_reject" and "_ct" targets
 *   uov_ip_sign_null                                 against uov_ip_sign (signing draws a
 *                                                    fresh salt per call in both classes) */
static int setup_mlkem_null(void) {
    uint8_t pk[NC_MLKEM_768_PUBLICKEYBYTES];
    if (nc_mlkem_768_keypair(pk, mls_sk[0]) != 0 || nc_mlkem_768_encaps(mls_ct, mlkem_ss, pk) != 0) return -1;
    for (int i = 1; i <= POOL; i++) memcpy(mls_sk[i], mls_sk[0], sizeof mls_sk[i]);
    return 0;
}
static int setup_mlkem1024_null(void) {
    static uint8_t pk[NC_MLKEM_1024_PUBLICKEYBYTES];
    if (nc_mlkem_1024_keypair(pk, m10_sk[0]) != 0 || nc_mlkem_1024_encaps(m10_ct, m10_ss, pk) != 0) return -1;
    for (int i = 1; i <= POOL; i++) memcpy(m10_sk[i], m10_sk[0], sizeof m10_sk[i]);
    return 0;
}
static int setup_uov_ip_null(void) {
    if (setup_nc_uov_ip() != 0) return -1;
    for (int i = 1; i <= POOL; i++) memcpy(sig_sk[i], sig_sk[0], sig_skb);
    return 0;
}

/* ---- nc_kdf: secret = HMAC key / HKDF input keying material (class 0: one fixed secret,
 * class 1: random secrets) and the message (wpt, same classes); lengths, salt and info are
 * fixed and public. The verify target compares against one fixed public tag, which is wrong for
 * every key: the time to reject it must not depend on the key (that is, on where the right tag
 * first differs from it). Reuses the key pool of the symmetric targets. */
static void op_kdf_hmac_sha256(void) { nc_kdf_hmac(NC_HASH_SHA256, sout, wkey, 32, wpt, 100); }
static void op_kdf_hmac_sha3_256(void) { nc_kdf_hmac(NC_HASH_SHA3_256, sout, wkey, 32, wpt, 100); }
static void op_kdf_hmac_verify(void) { (void)nc_kdf_hmac_verify(NC_HASH_SHA512, MSG, 32, wkey, 32, wpt, 100); }
static void op_kdf_hkdf_sha256(void) { nc_kdf_hkdf(NC_HASH_SHA256, sout, 80, MSG, 16, wkey, 32, MSG + 16, 16); }
/* nc_hash SHA-256 on its own: secret = the 128-byte message wpt (two blocks with the padding). */
static void op_hash_sha256(void) { nc_hash_sha256(sout, wpt, sizeof wpt); }

/* Which SHA-224 / SHA-256 compression nc_hash runs (src/hash/nc_hash_internal.h; declared here
 * because the private headers are not on this program's include path). The targets without a
 * suffix remove the hardware features with the test mask (the portable code); the "_hw" targets
 * keep them. Where this machine has no hardware compression, the "_hw" targets say so and
 * measure the portable code again, like the "_hw" targets of nc_aead. run_target() clears the
 * mask before every target. */
uint32_t nc_hash_internal_sha256_hw_need(void);
int nc_hash_internal_sha256_hw_selected(void);
static int sha256_compression(int hw) {
    nc_cpu_internal_set_mask(hw ? 0 : nc_hash_internal_sha256_hw_need());
    if (hw && !nc_hash_internal_sha256_hw_selected())
        puts("(no nc_hash hardware SHA-256 compression on this CPU / in this build: measuring the portable code)");
    return !hw && nc_hash_internal_sha256_hw_selected() ? -1 : 0;
}
static int sha256_sym_setup(void) { return sha256_compression(0) ? -1 : sym_setup(); }
static int sha256_sym_setup_hw(void) { return sha256_compression(1) ? -1 : sym_setup(); }
/* SLH-DSA-SHA2-128f signing: slhdsa-c's SHA-256 (src/slhdsa/upstream/sha2_256.c) runs the
 * hardware compression of nc_hash where nc_hash selects it, its own portable code otherwise;
 * slhdsa_sha2_128f_sign forces the portable code, slhdsa_sha2_128f_sign_hw keeps the selection
 * (the same rule as above). Key generation of the pool runs on the same compression. */
static int setup_slhdsa_sha2_128f_portable(void) { return sha256_compression(0) ? -1 : setup_nc_slhdsa_sha2_128f(); }
static int setup_slhdsa_sha2_128f_hw(void) { return sha256_compression(1) ? -1 : setup_nc_slhdsa_sha2_128f(); }
/* Controls for the two SLH-DSA targets, built as the "_null" and "_fix2" controls above
 * (uov_ip_sign_null; the comment above sym_setup_fix2): "_null" puts the secret key of pool
 * entry 0 into every entry (both classes sign with one key), "_fix2" key A into entry 0 and one
 * other key B into all 16 others (both classes repeat one key, A against B). Signing is hedged
 * in all of them (a fresh opt_rand per call from det_rng), as in the targets. Added after
 * slhdsa_sha2_128f_sign and slhdsa_sha2_128f_sign_hw were flagged on a linux-arm64 runner
 * (docs/CT_EVIDENCE.md, section 13). */
static int slhdsa_pool_from(int from, int first) {
    for (int i = first; i <= POOL; i++) memcpy(sig_sk[i], sig_sk[from], sig_skb);
    return 0;
}
static int setup_slhdsa_sha2_128f_null(void) { return setup_slhdsa_sha2_128f_portable() ? -1 : slhdsa_pool_from(0, 1); }
static int setup_slhdsa_sha2_128f_fix2(void) { return setup_slhdsa_sha2_128f_portable() ? -1 : slhdsa_pool_from(1, 2); }
static int setup_slhdsa_sha2_128f_hw_null(void) { return setup_slhdsa_sha2_128f_hw() ? -1 : slhdsa_pool_from(0, 1); }
static int setup_slhdsa_sha2_128f_hw_fix2(void) { return setup_slhdsa_sha2_128f_hw() ? -1 : slhdsa_pool_from(1, 2); }

/* ---- nc_aead: AES-256-GCM, ChaCha20-Poly1305, AES-256 key wrap.
 * encrypt / wrap: secret = key and plaintext (sym_setup / prep_sym).
 * decrypt / unwrap: secret = key; every key has its own valid ciphertext and tag (as the wGCM
 * decryption target above); the timed operation is a successful decryption / unwrapping.
 * aead_aes_gcm_reject: ONE key and ciphertext, every tag is invalid. Class 0: the valid tag with
 * only its last bit flipped; class 1: random tags (wrong from the first byte on). A comparison
 * with an early exit, or a rejection path that depends on where the tag differs, shows up here.
 * (Valid against invalid tags is deliberately not a target: accepting runs the decryption and
 * rejecting does not, and that verdict is public.) */
static const uint8_t ANONCE[12] = {4};
static uint8_t akwct[POOL + 1][48], wakwct[48];
static void op_aead_gcm(void) { nc_aead_aes_gcm_encrypt(wkey, 32, ANONCE, MSG, 16, wpt, 100, sout, stag, 16); }
static void op_aead_chapoly(void) { nc_aead_chacha20_poly1305_encrypt(wkey, ANONCE, MSG, 16, wpt, 100, sout, stag); }
static void op_aead_kw_wrap(void) { nc_aead_aes_kw_wrap(wkey, 32, wpt, 40, sout); }
static int dec_setup_aead(int alg) {
    uint8_t pt[100];
    rnd_fill(pt, sizeof pt);
    for (int i = 0; i <= POOL; i++) {
        rnd_fill(dkey[i], 32);
        if (alg == 0 && nc_aead_aes_gcm_encrypt(dkey[i], 32, ANONCE, MSG, 16, pt, 100, dct[i], dtag[i], 16)) return -1;
        if (alg == 1 && nc_aead_chacha20_poly1305_encrypt(dkey[i], ANONCE, MSG, 16, pt, 100, dct[i], dtag[i])) return -1;
        if (alg == 2 && nc_aead_aes_kw_wrap(dkey[i], 32, pt, 40, akwct[i])) return -1;
    }
    return 0;
}
/* Backend of the AES targets. nc_aead chooses AES-NI + PCLMULQDQ (or ARMv8 CE) at run time when
 * the CPU has it; the plain targets force the PORTABLE code (bitsliced AES, integer-multiplication
 * GHASH), the "_hw" targets the hardware backend. The selector is the library's private test
 * entry point (src/aead/nc_aead_internal.h; declared here because that header is not on this
 * program's include path): 1 = portable, 2 = hardware. If no hardware backend is available the
 * "_hw" targets say so and measure the portable code again. */
int nc_aead_internal_set_backend(int backend);
static int aead_backend(int hw) {
    if (hw && nc_aead_internal_set_backend(2) == 0) return 0;
    if (hw) puts("(no nc_aead hardware backend on this CPU / in this build: measuring the portable code)");
    return nc_aead_internal_set_backend(1);
}
static int dec_setup_aead_reject_be(int hw);
static int aead_sym_setup(void) { return aead_backend(0) ? -1 : sym_setup(); }
static int aead_sym_setup_hw(void) { return aead_backend(1) ? -1 : sym_setup(); }
static int dec_setup_aead_gcm(void) { return aead_backend(0) ? -1 : dec_setup_aead(0); }
static int dec_setup_aead_gcm_hw(void) { return aead_backend(1) ? -1 : dec_setup_aead(0); }
static int dec_setup_aead_chapoly(void) { return dec_setup_aead(1); }
static int dec_setup_aead_kw(void) { return aead_backend(0) ? -1 : dec_setup_aead(2); }
static int dec_setup_aead_kw_hw(void) { return aead_backend(1) ? -1 : dec_setup_aead(2); }
static int dec_setup_aead_reject(void) { return dec_setup_aead_reject_be(0); }
static int dec_setup_aead_reject_hw(void) { return dec_setup_aead_reject_be(1); }
static int dec_setup_aead_reject_be(int hw) {
    if (aead_backend(hw)) return -1;
    if (dec_setup_aead(0)) return -1;
    for (int i = 1; i <= POOL; i++) {          /* one key and ciphertext; random (invalid) tags */
        memcpy(dkey[i], dkey[0], 32); memcpy(dct[i], dct[0], sizeof dct[0]);
        rnd_fill(dtag[i], 16);
    }
    dtag[0][15] ^= 1;                           /* class 0: wrong only in the last bit */
    return 0;
}
static void prep_aead_kw(int i) { memcpy(wdkey, dkey[i], sizeof wdkey); memcpy(wakwct, akwct[i], sizeof wakwct); }
static void op_aead_gcm_dec(void) { nc_aead_aes_gcm_decrypt(wdkey, 32, ANONCE, MSG, 16, wdct, 100, dout, wdtag, 16); }
static void op_aead_chapoly_dec(void) { nc_aead_chacha20_poly1305_decrypt(wdkey, ANONCE, MSG, 16, wdct, 100, dout, wdtag); }
static void op_aead_kw_unwrap(void) { nc_aead_aes_kw_unwrap(wdkey, 32, wakwct, 48, dout); }

/* aead_aes_gcm_encrypt_long_hw / aead_aes_gcm_decrypt_long_hw: the hardware backend on a 512-byte
 * message (four groups of eight blocks) with 200 bytes of AAD, so that the table of powers of H,
 * the aggregated GHASH, the interleaved encryption loop and the eight-block GCTR of decryption
 * are what is timed (the 100-byte targets above stay below eight blocks of message). Secret:
 * key and plaintext (encrypt), key (decrypt, each key with its own valid ciphertext and tag). */
static const uint8_t LAAD[200] = {5};
static uint8_t lpt[POOL + 1][512], wlpt[512], lsout[512];
static uint8_t lct[POOL + 1][512], ltag[POOL + 1][16], wlct[512], wltag[16], ldout[512];
static int aead_long_setup_hw(void) {
    if (aead_backend(1)) return -1;
    for (int i = 0; i <= POOL; i++) { rnd_fill(skey[i], 32); rnd_fill(lpt[i], 512); }
    return 0;
}
static void prep_aead_long(int i) { memcpy(wkey, skey[i], sizeof wkey); memcpy(wlpt, lpt[i], sizeof wlpt); }
static void op_aead_gcm_long(void) { nc_aead_aes_gcm_encrypt(wkey, 32, ANONCE, LAAD, sizeof LAAD, wlpt, 512, lsout, stag, 16); }
static int aead_long_dec_setup_hw(void) {
    uint8_t pt[512];
    if (aead_backend(1)) return -1;
    rnd_fill(pt, sizeof pt);
    for (int i = 0; i <= POOL; i++) {
        rnd_fill(dkey[i], 32);
        if (nc_aead_aes_gcm_encrypt(dkey[i], 32, ANONCE, LAAD, sizeof LAAD, pt, 512, lct[i], ltag[i], 16)) return -1;
    }
    return 0;
}
static void prep_aead_long_dec(int i) {
    memcpy(wdkey, dkey[i], sizeof wdkey); memcpy(wlct, lct[i], sizeof wlct); memcpy(wltag, ltag[i], sizeof wltag);
}
static void op_aead_gcm_long_dec(void) { nc_aead_aes_gcm_decrypt(wdkey, 32, ANONCE, LAAD, sizeof LAAD, wlct, 512, ldout, wltag, 16); }

/* ---- Null controls for the symmetric targets of nc_aead and nc_kdf: all 17 pool entries hold
 * the same key and plaintext (for decryption the same key, ciphertext and tag), so the timed
 * call gets identical input in both classes; see the comment above setup_mlkem_null for what
 * a null control is for. Added because on one kind of Windows x86_64 runner the targets
 * aead_aes_gcm_*, aead_chacha20_poly1305_*, aead_aes_kw_* and kdf_hkdf_sha256 were flagged in
 * some runs and not in others (docs/CT_EVIDENCE.md, section 5e). */
static int sym_setup_null(void) {
    rnd_fill(skey[0], 32); rnd_fill(spt[0], 128);
    for (int i = 1; i <= POOL; i++) { memcpy(skey[i], skey[0], 32); memcpy(spt[i], spt[0], 128); }
    return 0;
}
static int aead_sym_setup_null(void) { return aead_backend(0) ? -1 : sym_setup_null(); }
static int sha256_sym_setup_null(void) { return sha256_compression(0) ? -1 : sym_setup_null(); }
static int dec_setup_aead_gcm_null(void) {
    if (aead_backend(0) || dec_setup_aead(0)) return -1;
    for (int i = 1; i <= POOL; i++) {
        memcpy(dkey[i], dkey[0], sizeof dkey[0]); memcpy(dct[i], dct[0], sizeof dct[0]); memcpy(dtag[i], dtag[0], sizeof dtag[0]);
    }
    return 0;
}

/* ---- Two-fixed-values controls ("_fix2") for the same targets: pool entry 0 holds one value A
 * and all 16 other entries hold one other value B, so class 0 always computes on A and class 1
 * always on B. The three measurements of one function then separate three things:
 *   target   A against 16 changing values   differs in the VALUE and in whether it REPEATS
 *   _null    A against A                    differs in nothing: flags come from the harness
 *   _fix2    A against B                    differs in the value only: both classes repeat
 * A target that is flagged while its null control is clean (seen on one processor, the EPYC
 * 7763 runner under Windows, docs/CT_EVIDENCE.md section 5e) leaves two explanations: the time
 * of the function depends on the value of key or plaintext, or the processor treats data it
 * has seen in the previous calls differently from new data (the unchanging class is then
 * faster or slower whatever the code does). With _fix2 flagged as well, the first is
 * indicated; with _fix2 clean, the second, since a value-dependent time would have to be the
 * same for A and B by accident. One pair of values per run: a dependence that A and B happen
 * not to show is not excluded by one clean run; the values change with the seed of the
 * harness, not between runs. */
static int sym_setup_fix2(void) {
    rnd_fill(skey[0], 32); rnd_fill(spt[0], 128);
    rnd_fill(skey[1], 32); rnd_fill(spt[1], 128);
    for (int i = 2; i <= POOL; i++) { memcpy(skey[i], skey[1], 32); memcpy(spt[i], spt[1], 128); }
    return 0;
}
static int aead_sym_setup_fix2(void) { return aead_backend(0) ? -1 : sym_setup_fix2(); }
static int sha256_sym_setup_fix2(void) { return sha256_compression(0) ? -1 : sym_setup_fix2(); }
static int dec_setup_aead_gcm_fix2(void) {
    if (aead_backend(0) || dec_setup_aead(0)) return -1;
    for (int i = 2; i <= POOL; i++) {
        memcpy(dkey[i], dkey[1], sizeof dkey[0]); memcpy(dct[i], dct[1], sizeof dct[0]); memcpy(dtag[i], dtag[1], sizeof dtag[0]);
    }
    return 0;
}

static const target_t TARGETS[] = {
    {"aead_aes_gcm_encrypt", aead_sym_setup, prep_sym, op_aead_gcm, 1},
    {"aead_aes_gcm_decrypt", dec_setup_aead_gcm, prep_dec, op_aead_gcm_dec, 1},
    {"aead_aes_gcm_reject", dec_setup_aead_reject, prep_dec, op_aead_gcm_dec, 1},
    {"aead_chacha20_poly1305_encrypt", sym_setup, prep_sym, op_aead_chapoly, 1},
    {"aead_chacha20_poly1305_decrypt", dec_setup_aead_chapoly, prep_dec, op_aead_chapoly_dec, 1},
    {"aead_aes_kw_wrap", aead_sym_setup, prep_sym, op_aead_kw_wrap, 1},
    {"aead_aes_kw_unwrap", dec_setup_aead_kw, prep_aead_kw, op_aead_kw_unwrap, 1},
    {"aead_aes_gcm_encrypt_hw", aead_sym_setup_hw, prep_sym, op_aead_gcm, 1},
    {"aead_aes_gcm_decrypt_hw", dec_setup_aead_gcm_hw, prep_dec, op_aead_gcm_dec, 1},
    {"aead_aes_gcm_reject_hw", dec_setup_aead_reject_hw, prep_dec, op_aead_gcm_dec, 1},
    {"aead_aes_kw_wrap_hw", aead_sym_setup_hw, prep_sym, op_aead_kw_wrap, 1},
    {"aead_aes_kw_unwrap_hw", dec_setup_aead_kw_hw, prep_aead_kw, op_aead_kw_unwrap, 1},
    {"aead_aes_gcm_encrypt_long_hw", aead_long_setup_hw, prep_aead_long, op_aead_gcm_long, 1},
    {"aead_aes_gcm_decrypt_long_hw", aead_long_dec_setup_hw, prep_aead_long_dec, op_aead_gcm_long_dec, 1},
    {"rijndael256", sym_setup, prep_sym, op_r256, 1},
    {"hctr2_aes256", sym_setup, prep_sym, op_hctr2, 1},
    {"wgcm", sym_setup, prep_sym, op_wgcm, 1},
    {"ascon_aead128", sym_setup, prep_sym, op_ascon, 1},
    {"kdf_hmac_sha256", sha256_sym_setup, prep_sym, op_kdf_hmac_sha256, 1},
    {"kdf_hmac_sha3_256", sym_setup, prep_sym, op_kdf_hmac_sha3_256, 1},
    {"kdf_hmac_verify", sym_setup, prep_sym, op_kdf_hmac_verify, 1},
    {"kdf_hkdf_sha256", sha256_sym_setup, prep_sym, op_kdf_hkdf_sha256, 1},
    {"mlkem_768_decaps", setup_mlkem, prep_mlkem, op_mlkem, 2},
    {"mlkem_768_decaps_valid", setup_mlkem_valid, prep_mlkem_valid, op_mlkem_valid, 2},
    {"mlkem_768_decaps_reject", setup_mlkem_reject, prep_mlkem_reject, op_mlkem_valid, 2},
    {"mlkem_768_decaps_secret", setup_mlkem_secret, prep_mlkem_secret, op_mlkem_valid, 2},
    {"mldsa_65_sign", setup_mldsa_65_portable, prep_sign, op_sign, 10},
    {"slhdsa_sha2_128f_sign", setup_slhdsa_sha2_128f_portable, prep_sign, op_sign, 200},
    {"hqc_1_decaps", setup_hqc, prep_hqc, op_hqc, 10},
    {"mayo_1_sign", setup_nc_mayo_mayo_1, prep_sign, op_sign, 10},
    {"snova_i_k_sign", setup_nc_snova_i_k, prep_sign, op_sign, 10},
    {"uov_ip_sign", setup_nc_uov_ip, prep_sign, op_sign, 20},
    {"qruov_sign", setup_nc_qruov_1q127l3_aes, prep_sign, op_sign, 50},
    {"faest_128f_sign", setup_nc_faest_128f, prep_sign, op_sign, 50},
    {"mqom_sign", setup_nc_mqom_cat1_gf16_fast_ct, prep_sign, op_sign, 50},
    {"sdith_sign", setup_nc_sdith_cat1_fast, prep_sign, op_sign, 50},
    {"sqisign_sign", setup_nc_sqisign_lvl1, prep_sign, op_sign, 400},
    /* targets added for the code changed by the production-readiness audit */
    {"wgcm_decrypt", dec_setup_wgcm, prep_dec, op_wgcm_dec, 1},
    {"ascon_aead128_ex_enc", sym_setup, prep_sym, op_ascon_ex_enc, 1},
    {"ascon_aead128_ex_dec", dec_setup_ascon_ex, prep_dec, op_ascon_ex_dec, 1},
    {"hqc_1_keygen", setup_hqc_keygen, prep_hqc_keygen, op_hqc_keygen, 10},
    {"frodokem_640_shake_decaps", setup_frodo, prep_frodo, op_frodo, 20},
    {"mceliece348864_decaps", setup_mceliece, prep_mceliece, op_mceliece, 10},
    {"qruov_q7_sign", setup_nc_qruov_1q7l10_aes, prep_sign, op_sign, 50},
    {"mldsa_65_hash_sign_digest", setup_mldsa_65_portable, prep_sign, op_mldsa_hsign, 10},
    {"mldsa_65_sign_extmu", setup_mldsa_65_portable, prep_sign, op_mldsa_extmu, 10},
    {"mldsa_65_sign_ctx_det", setup_mldsa_65_portable, prep_sign, op_mldsa_ctxdet, 10},
    {"x25519_shared_secret", setup_x25519, prep_sym, op_x25519_shared, 10},
    {"x25519_public_from_private", setup_x25519, prep_sym, op_x25519_public, 10},
    {"ecdh_p256_shared_secret", setup_ecdh_p256, prep_ecdh, op_ecdh_shared, 20},
    {"ecdh_p256_public_from_private", setup_ecdh_p256, prep_ecdh, op_ecdh_public, 20},
    {"ecdh_p384_shared_secret", setup_ecdh_p384, prep_ecdh, op_ecdh_shared, 50},
    {"ecdh_p384_public_from_private", setup_ecdh_p384, prep_ecdh, op_ecdh_public, 50},
    {"hpke_x25519_open", setup_hpke_x, prep_hpke_x, op_hpke_x, 20},
    {"hpke_mlkem_768_open", setup_hpke_m, prep_hpke_m, op_hpke_m, 20},
    {"hybrid_xwing_decaps", setup_hybrid_xwing, prep_hybrid_xwing, op_hybrid_xwing, 20},
    {"hybrid_xwing_decaps_valid", setup_hybrid_xwing, prep_hybrid_xwing_valid, op_hybrid_xwing, 20},
    {"hybrid_x25519mlkem768_decaps_valid", setup_hybrid_tls, prep_hybrid_tls, op_hybrid_tls, 20},
    /* only public material varies (control), only secret material varies ("_secret"), and the
     * KEM of the default suite of nc_keys; see the comment above mlkem_random_s_n */
    {"mlkem_768_decaps_public", setup_mlkem_public, prep_mlkem_public, op_mlkem_valid, 2},
    {"hpke_mlkem_768_open_secret", setup_hpke_ds_m, prep_hpke_ds_m, op_hpke_ds_m, 20},
    {"hpke_mlkem_768_open_secret_z", setup_hpke_z, prep_hpke_z, op_hpke_z, 20},
    {"hybrid_xwing_decaps_secret", setup_hybrid_xwing_secret, prep_hybrid_xwing_steps, op_hybrid_xwing_steps, 20},
    {"hybrid_xwing_decaps_valid_secret", setup_hybrid_xwing_valid_secret, prep_hybrid_xwing_steps, op_hybrid_xwing_steps, 20},
    {"hybrid_x25519mlkem768_decaps_valid_secret", setup_hybrid_tls_secret, prep_hybrid_tls_secret, op_hybrid_tls, 20},
    {"hpke_mlkem1024_p384_open", setup_hpke_p, prep_hpke_p, op_hpke_p, 20},
    {"hpke_mlkem1024_p384_open_secret", setup_hpke_ds_p, prep_hpke_ds_p, op_hpke_ds_p, 20},
    /* public-only controls for the default suite of nc_keys, and ML-KEM-1024 on its own */
    {"hpke_mlkem1024_p384_open_public", setup_hpke_ds_q, prep_hpke_ds_q, op_hpke_ds_q, 20},
    {"mlkem_1024_decaps", setup_mlkem1024_mixed, prep_mlkem1024, op_mlkem1024, 2},
    {"mlkem_1024_decaps_secret", setup_mlkem1024_secret, prep_mlkem1024, op_mlkem1024, 2},
    {"mlkem_1024_decaps_public", setup_mlkem1024_public, prep_mlkem1024, op_mlkem1024, 2},
    /* ML-DSA-65 on the native build of mldsa-native (x86-64 AVX2 assembly); the four targets
     * above run the portable build (setup_mldsa_65_portable). Setup fails where the native
     * build is not selected. */
    {"mldsa_65_sign_native", setup_mldsa_65_native, prep_sign, op_sign, 10},
    {"mldsa_65_hash_sign_digest_native", setup_mldsa_65_native, prep_sign, op_mldsa_hsign, 10},
    {"mldsa_65_sign_extmu_native", setup_mldsa_65_native, prep_sign, op_mldsa_extmu, 10},
    {"mldsa_65_sign_ctx_det_native", setup_mldsa_65_native, prep_sign, op_mldsa_ctxdet, 10},
    /* both classes reject / both classes accept; see the comment above setup_mlkem_secret_rej */
    {"mlkem_768_decaps_secret_rej", setup_mlkem_secret_rej, prep_mlkem_secret, op_mlkem_valid, 2},
    {"mlkem_768_decaps_ct", setup_mlkem_ct, prep_mlkem_reject, op_mlkem_valid, 2},
    {"mlkem_1024_decaps_secret_rej", setup_mlkem1024_secret_rej, prep_mlkem1024, op_mlkem1024, 2},
    {"mlkem_1024_decaps_ct", setup_mlkem1024_ct, prep_mlkem1024_ct, op_mlkem1024_ct, 2},
    /* null controls: identical input in both classes; see the comment above setup_mlkem_null */
    {"mlkem_768_decaps_null", setup_mlkem_null, prep_mlkem_secret, op_mlkem_valid, 2},
    {"mlkem_1024_decaps_null", setup_mlkem1024_null, prep_mlkem1024, op_mlkem1024, 2},
    {"uov_ip_sign_null", setup_uov_ip_null, prep_sign, op_sign, 20},
    /* null controls of the symmetric targets; see the comment above sym_setup_null */
    {"aead_aes_gcm_encrypt_null", aead_sym_setup_null, prep_sym, op_aead_gcm, 1},
    {"aead_aes_gcm_decrypt_null", dec_setup_aead_gcm_null, prep_dec, op_aead_gcm_dec, 1},
    {"aead_chacha20_poly1305_encrypt_null", sym_setup_null, prep_sym, op_aead_chapoly, 1},
    {"aead_aes_kw_wrap_null", aead_sym_setup_null, prep_sym, op_aead_kw_wrap, 1},
    {"kdf_hkdf_sha256_null", sha256_sym_setup_null, prep_sym, op_kdf_hkdf_sha256, 1},
    /* nc_hash SHA-256 and the HMAC / HKDF of nc_kdf on the portable and on the hardware
     * SHA-256 compression; see the comment above sha256_compression */
    {"hash_sha256", sha256_sym_setup, prep_sym, op_hash_sha256, 1},
    {"hash_sha256_hw", sha256_sym_setup_hw, prep_sym, op_hash_sha256, 1},
    {"kdf_hmac_sha256_hw", sha256_sym_setup_hw, prep_sym, op_kdf_hmac_sha256, 1},
    {"kdf_hkdf_sha256_hw", sha256_sym_setup_hw, prep_sym, op_kdf_hkdf_sha256, 1},
    /* two fixed values, one per class; see the comment above sym_setup_fix2 */
    {"aead_aes_gcm_encrypt_fix2", aead_sym_setup_fix2, prep_sym, op_aead_gcm, 1},
    {"aead_aes_gcm_decrypt_fix2", dec_setup_aead_gcm_fix2, prep_dec, op_aead_gcm_dec, 1},
    {"aead_chacha20_poly1305_encrypt_fix2", sym_setup_fix2, prep_sym, op_aead_chapoly, 1},
    {"aead_aes_kw_wrap_fix2", aead_sym_setup_fix2, prep_sym, op_aead_kw_wrap, 1},
    {"kdf_hkdf_sha256_fix2", sha256_sym_setup_fix2, prep_sym, op_kdf_hkdf_sha256, 1},
    /* SLH-DSA-SHA2-128f signing on the hardware SHA-256 compression (portable: the target
     * slhdsa_sha2_128f_sign above); see the comment above setup_slhdsa_sha2_128f_hw */
    {"slhdsa_sha2_128f_sign_hw", setup_slhdsa_sha2_128f_hw, prep_sign, op_sign, 200},
    /* their controls; see the comment above slhdsa_pool_from */
    {"slhdsa_sha2_128f_sign_null", setup_slhdsa_sha2_128f_null, prep_sign, op_sign, 200},
    {"slhdsa_sha2_128f_sign_fix2", setup_slhdsa_sha2_128f_fix2, prep_sign, op_sign, 200},
    {"slhdsa_sha2_128f_sign_hw_null", setup_slhdsa_sha2_128f_hw_null, prep_sign, op_sign, 200},
    {"slhdsa_sha2_128f_sign_hw_fix2", setup_slhdsa_sha2_128f_hw_fix2, prep_sign, op_sign, 200},
};

/* Sample-count presets: the command line only selects one of these compile-time constants, so
 * no externally supplied number ever reaches a size computation. Largest buffer:
 * 1e6 * 8 bytes = 8 MB, far below SIZE_MAX on every supported target. */
static const size_t SAMPLE_LEVELS[] = {5000, 20000, 100000, 1000000};
static const char *const LEVEL_NAMES[] = {"quick", "normal", "thorough", "extreme"};
#define NLEVELS (sizeof SAMPLE_LEVELS / sizeof *SAMPLE_LEVELS)

DUDECT_ALWAYS_INLINE double run_target_impl(const target_t *t, size_t samples, const int prime) {
    nc_randombytes_set_hook(det_rng);
    nc_cpu_internal_set_mask(0);         /* a target that needs a build sets it in setup() */
    if (t->setup() != 0) { printf("%-18s setup failed\n", t->name); return -1; }
    size_t n = samples / (size_t)t->slow;
    if (n < 200) n = 200;
    if (n > SAMPLE_LEVELS[NLEVELS - 1]) return -1;
    uint64_t *dt = calloc(n, sizeof(uint64_t));
    uint8_t *cls = calloc(n, 1);
    uint64_t *sorted = calloc(n, sizeof(uint64_t));
    if (!dt || !cls || !sorted) { free(dt); free(cls); free(sorted); return -1; }
    for (size_t k = 0; k < 50 && k < n; k++) { t->prep(0); t->op(); } /* warm-up */
#if defined(DUDECT_ARM64)
    /* Calibration of the batch (see "batching"): fixed secret only, the fastest of five
     * tries (the one least disturbed), doubled until it lasts DUDECT_MIN_STEPS counter steps. */
    size_t batch = 1;
    while (batch_auto && batch < DUDECT_MAX_BATCH) {
        uint64_t best = UINT64_MAX;
        for (int r = 0; r < 5; r++) {
            t->prep(0);
            uint64_t a = cycles();
            for (size_t b = 0; b < batch; b++) t->op();
            uint64_t d = cycles() - a;
            if (d < best) best = d;
        }
        if (best >= DUDECT_MIN_STEPS * timer_gran) break;
        batch *= 2;
    }
#endif
    for (size_t k = 0; k < n; k++) {
        /* The class must not decide any branch of this loop: a pool slot is drawn for EVERY
         * sample and selected with a mask. With "cls ? 1 + rnd64() % POOL : 0" compilers emit a
         * conditional jump on the class bit; it is outside the timed region, but it leaves the
         * class in the branch-predictor history that the timed call starts with, and a short
         * target then shows a class-dependent time although both classes run the same
         * instructions on the same addresses. Measured on the zig 0.17.1 Windows binary,
         * ascon_aead128, 100,000 samples, one P-core of a Core i9-13905H: max|t| 8.5 to 15.4
         * with that jump even when both classes used the SAME key and plaintext; 0.8 to 1.5
         * without it. Check with objdump that this stays branch-free after changing it. */
        cls[k] = (uint8_t)(rnd64() & 1);
        int slot = 1 + (int)(rnd64() % POOL);
        int idx = slot & -(int)cls[k];
        if (prime) { t->prep(slot); t->prep(0); }   /* see "priming"; the same calls for both classes */
        t->prep(idx);                     /* not timed: same buffer for both classes */
#if defined(DUDECT_ARM64)
        /* The trip count is the same for both classes (calibrated above on slot 0). */
        uint64_t a = cycles();
        for (size_t b = 0; b < batch; b++) t->op();
        dt[k] = cycles() - a;
#else
        uint64_t a = cycles();
        t->op();
        dt[k] = cycles() - a;
#endif
    }
    memcpy(sorted, dt, n * sizeof(uint64_t));
    qsort(sorted, n, sizeof(uint64_t), cmp_u64);
    double maxt = 0;
#if defined(DUDECT_ARM64)
    double tcrop[NCROP];
#endif
    for (int c = 0; c < NCROP; c++) {
        uint64_t thr = sorted[(size_t)((double)(n - 1) * CROP_PCT[c])];
        welch_t w;
        memset(&w, 0, sizeof w);
        for (size_t k = 0; k < n; k++)
            if (dt[k] <= thr) welch_push(&w, cls[k], (double)dt[k]);
        double tv = fabs(welch_value(&w));
        if (tv > maxt) maxt = tv;
#if defined(DUDECT_ARM64)
        tcrop[c] = welch_value(&w);
#endif
    }
#if defined(DUDECT_ARM64)
    /* median: ticks of the time source per sample (= per batch); ns/op: per single call */
    printf("%-18s n=%-7zu batch=%-5zu median=%-10llu ns/op=%-12.1f max|t|=%7.2f  %s\n", t->name, n, batch,
           (unsigned long long)sorted[n / 2],
           timer_freq > 0 ? (double)sorted[n / 2] * 1e9 / timer_freq / (double)batch : 0.0, maxt,
           maxt > 10 ? "LEAK (strong evidence)" : maxt > 4.5 ? "suspicious - rerun with more samples"
                                                           : "no evidence of leak");
    /* For the analysis of a flag: the signed statistic at every crop (positive = the fixed
     * class is slower) and the median of each class. Lines that start with '#'. */
    {
        size_t n0 = 0, n1;
        for (size_t k = 0; k < n; k++) if (!cls[k]) sorted[n0++] = dt[k];
        n1 = n0;
        for (size_t k = 0; k < n; k++) if (cls[k]) sorted[n1++] = dt[k];
        n1 -= n0;
        if (n0 > 0 && n1 > 0) {
            qsort(sorted, n0, sizeof(uint64_t), cmp_u64);
            qsort(sorted + n0, n1, sizeof(uint64_t), cmp_u64);
            double m0 = (double)sorted[n0 / 2], m1 = (double)sorted[n0 + n1 / 2];
            printf("#   t (fixed - random) at the crops 100/99/95/90/75/50 %%: %.2f %.2f %.2f %.2f %.2f %.2f\n",
                   tcrop[0], tcrop[1], tcrop[2], tcrop[3], tcrop[4], tcrop[5]);
            printf("#   class medians: fixed %.0f, random %.0f ticks per sample (n %zu / %zu); random - fixed = %+.2f ns per call (%+.4f %%)\n",
                   m0, m1, n0, n1, timer_freq > 0 ? (m1 - m0) * 1e9 / timer_freq / (double)batch : 0.0,
                   m0 > 0 ? (m1 - m0) * 100.0 / m0 : 0.0);
        }
    }
#else
    printf("%-18s n=%-7zu median=%-10llu max|t|=%7.2f  %s\n", t->name, n,
           (unsigned long long)sorted[n / 2], maxt,
           maxt > 10 ? "LEAK (strong evidence)" : maxt > 4.5 ? "suspicious - rerun with more samples"
                                                           : "no evidence of leak");
#endif
    fflush(stdout);
    free(dt); free(cls); free(sorted);
    nc_randombytes_set_hook(NULL);
    return maxt;
}

/* ------------------------------------------------------------------ "timer" and "timer probe" */
#define TIMER_READS 1000000

#if defined(DUDECT_ARM64) && (defined(__GNUC__) || defined(__clang__))
/* Reads of system registers that an operating system or a hypervisor may refuse at EL0. Each
 * function holds exactly one instruction that can fault, so that the Windows handler can step
 * over it. noinline: the faulting instruction must not be merged into the caller. */
enum { REG_CNTVCT, REG_CNTFRQ, REG_PMCCNTR, REG_COUNT };
static const char *const REG_NAMES[REG_COUNT] = {"cntvct_el0", "cntfrq_el0", "pmccntr_el0"};
__attribute__((noinline)) static uint64_t read_cntvct(void) {
    uint64_t v = 0;
    __asm__ volatile("mrs %0, cntvct_el0" : "+r"(v));
    return v;
}
__attribute__((noinline)) static uint64_t read_cntfrq(void) {
    uint64_t v = 0;
    __asm__ volatile("mrs %0, cntfrq_el0" : "+r"(v));
    return v;
}
__attribute__((noinline)) static uint64_t read_pmccntr(void) {
    uint64_t v = 0;
    __asm__ volatile("mrs %0, pmccntr_el0" : "+r"(v));
    return v;
}
static uint64_t read_reg(int reg) {
    return reg == REG_CNTVCT ? read_cntvct() : reg == REG_CNTFRQ ? read_cntfrq() : read_pmccntr();
}
#if defined(_WIN32)
static volatile LONG probe_armed, probe_code;
static LONG CALLBACK probe_handler(EXCEPTION_POINTERS *e) {
    DWORD c = e->ExceptionRecord->ExceptionCode;
    if (!probe_armed || (c != EXCEPTION_ILLEGAL_INSTRUCTION && c != EXCEPTION_PRIV_INSTRUCTION))
        return EXCEPTION_CONTINUE_SEARCH;
    probe_code = (LONG)c;
    e->ContextRecord->Pc += 4;       /* step over the one mrs */
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* 0 = the read worked (value in *v), otherwise the exception code */
static unsigned long probe_reg(int reg, uint64_t *v) {
    void *h = AddVectoredExceptionHandler(1, probe_handler);
    probe_code = 0;
    probe_armed = 1;
    *v = read_reg(reg);
    probe_armed = 0;
    if (h) RemoveVectoredExceptionHandler(h);
    return (unsigned long)probe_code;
}
#define PROBE_FAULT_FMT "exception 0x%08lx"
#else
static sigjmp_buf probe_env;
static void probe_handler(int sig) { siglongjmp(probe_env, sig); }
/* 0 = the read worked (value in *v), otherwise the number of the signal it raised */
static unsigned long probe_reg(int reg, uint64_t *v) {
    static const int sigs[3] = {SIGILL, SIGSEGV, SIGBUS};
    struct sigaction sa, old[3];
    volatile int raised;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = probe_handler;
    sigemptyset(&sa.sa_mask);
    for (int i = 0; i < 3; i++) sigaction(sigs[i], &sa, &old[i]);
    raised = sigsetjmp(probe_env, 1);
    if (raised == 0) *v = read_reg(reg);
    for (int i = 0; i < 3; i++) sigaction(sigs[i], &old[i], NULL);
    return (unsigned long)raised;
}
#define PROBE_FAULT_FMT "signal %lu"
#endif

static void spin(void) {
    volatile uint64_t x = 0;
    for (int i = 0; i < 1000000; i++) x += (uint64_t)i;
}

#if !defined(_WIN32)
/* Granularity of a nanosecond clock of the C library, measured like timer_measure(). */
static void clock_probe(const char *name, clockid_t id) {
    struct timespec ts, res;
    uint64_t prev, first, gran = 0, mn = UINT64_MAX, zero = 0;
    if (clock_gettime(id, &ts) != 0 || clock_getres(id, &res) != 0) { printf("probe %s: not available\n", name); return; }
    first = prev = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
    for (int i = 0; i < TIMER_READS; i++) {
        clock_gettime(id, &ts);
        uint64_t c = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec, d = c - prev;
        prev = c;
        if (d == 0) { zero++; continue; }
        if (d < mn) mn = d;
        if (gran != 1) gran = gcd_u64(gran, d);
    }
    printf("probe %s: clock_getres %ld ns; %d reads: gcd of the steps %llu ns, smallest step %llu ns, "
           "%llu equal readings, %.1f ns per read\n", name, (long)res.tv_nsec, TIMER_READS,
           (unsigned long long)gran, (unsigned long long)mn, (unsigned long long)zero,
           (double)(prev - first) / TIMER_READS);
}
#endif

static void timer_probe(void) {
    for (int reg = 0; reg < REG_COUNT; reg++) {
        uint64_t a = 0, b = 0;
        unsigned long f = probe_reg(reg, &a);
        if (f) { printf("probe mrs %s at EL0: refused (" PROBE_FAULT_FMT ")\n", REG_NAMES[reg], f); continue; }
        spin();
        f = probe_reg(reg, &b);
        if (f) { printf("probe mrs %s at EL0: second read refused (" PROBE_FAULT_FMT ")\n", REG_NAMES[reg], f); continue; }
        if (reg == REG_CNTFRQ)
            printf("probe mrs %s at EL0: readable, value %llu\n", REG_NAMES[reg], (unsigned long long)(a & 0xffffffffu));
        else
            printf("probe mrs %s at EL0: readable, %llu then %llu after a fixed loop (difference %llu)\n",
                   REG_NAMES[reg], (unsigned long long)a, (unsigned long long)b, (unsigned long long)(b - a));
    }
#if defined(__APPLE__)
    {
        mach_timebase_info_data_t tb;
        if (mach_timebase_info(&tb) == KERN_SUCCESS)
            printf("probe mach_timebase_info: numer %u, denom %u (ns per tick = numer / denom)\n", tb.numer, tb.denom);
        clock_probe("clock_gettime(CLOCK_UPTIME_RAW)", CLOCK_UPTIME_RAW);
        clock_probe("clock_gettime(CLOCK_MONOTONIC_RAW)", CLOCK_MONOTONIC_RAW);
    }
#elif defined(__linux__)
    {
        /* The cycle counter of the PMU through perf_event_open, user-mode cycles of this
         * thread only: what a process may ask for at perf_event_paranoid <= 2. */
        struct perf_event_attr pa;
        uint64_t c1 = 0, c2 = 0;
        memset(&pa, 0, sizeof pa);
        pa.type = PERF_TYPE_HARDWARE;
        pa.size = sizeof pa;
        pa.config = PERF_COUNT_HW_CPU_CYCLES;
        pa.exclude_kernel = 1;
        pa.exclude_hv = 1;
        int fd = (int)syscall(SYS_perf_event_open, &pa, 0, -1, -1, 0UL);
        if (fd < 0) {
            printf("probe perf_event_open(PERF_COUNT_HW_CPU_CYCLES, user mode): failed, errno %d (%s)\n", errno, strerror(errno));
        } else {
            int ok = read(fd, &c1, sizeof c1) == (ssize_t)sizeof c1;
            spin();
            ok = ok && read(fd, &c2, sizeof c2) == (ssize_t)sizeof c2;
            if (ok) printf("probe perf_event_open(PERF_COUNT_HW_CPU_CYCLES, user mode): opened, %llu then %llu after a fixed loop (difference %llu)\n",
                           (unsigned long long)c1, (unsigned long long)c2, (unsigned long long)(c2 - c1));
            else printf("probe perf_event_open(PERF_COUNT_HW_CPU_CYCLES, user mode): opened, but read() failed\n");
            close(fd);
        }
        clock_probe("clock_gettime(CLOCK_MONOTONIC_RAW)", CLOCK_MONOTONIC_RAW);
    }
#endif
}
#endif /* arm64 probes */

static int timer_report(int probe) {
    timer_res_t r;
    timer_measure(&r, TIMER_READS);
    if (r.gran == 0) { printf("timer: the counter did not advance in %d reads\n", TIMER_READS); return 2; }
#if defined(DUDECT_ARM64)
    double hz = timer_hz();
    printf("timer: %s, %.0f ticks per second (%.3f ns per tick)\n", DUDECT_TIMER, hz, hz > 0 ? 1e9 / hz : 0.0);
    printf("timer: %d reads: gcd of the steps %llu ticks (%.3f ns), smallest step %llu ticks, "
           "%llu equal readings, %.2f ticks (%.1f ns) per read\n", TIMER_READS,
           (unsigned long long)r.gran, hz > 0 ? (double)r.gran * 1e9 / hz : 0.0,
           (unsigned long long)r.min_step, (unsigned long long)r.zero, r.per_read,
           hz > 0 ? r.per_read * 1e9 / hz : 0.0);
    printf("timer: batching: a sample lasts at least %d steps = %llu ticks (%.1f us)\n", DUDECT_MIN_STEPS,
           (unsigned long long)(DUDECT_MIN_STEPS * r.gran), hz > 0 ? (double)(DUDECT_MIN_STEPS * r.gran) * 1e6 / hz : 0.0);
#if defined(__GNUC__) || defined(__clang__)
    if (probe) timer_probe();
#else
    if (probe) puts("probe: not built with this compiler (needs GNU-style inline assembly)");
#endif
#else
    (void)probe;
    printf("timer: rdtscp (lfence; rdtscp; lfence), ticks of the time-stamp counter\n");
    printf("timer: %d reads: gcd of the steps %llu ticks, smallest step %llu ticks, "
           "%llu equal readings, %.2f ticks per read\n", TIMER_READS,
           (unsigned long long)r.gran, (unsigned long long)r.min_step, (unsigned long long)r.zero, r.per_read);
#endif
    return 0;
}

/* The two copies of the measurement loop: prime is a constant in each. The primed copy is
 * kept out of line so that the code around the unprimed copy ("prime=0") is what it was
 * before priming existed (compared in the machine code, docs/CT_EVIDENCE.md, section 5e). */
static double run_target(const target_t *t, size_t samples) { return run_target_impl(t, samples, 0); }
#if defined(_MSC_VER)
__declspec(noinline)
#else
__attribute__((noinline))
#endif
static double run_target_primed(const target_t *t, size_t samples) { return run_target_impl(t, samples, 1); }

int main(int argc, char **argv) {
    const char *which = argc > 1 ? argv[1] : "all";
    if (!strcmp(which, "timer")) {
        if (argc > 3 || (argc == 3 && strcmp(argv[2], "probe"))) { fprintf(stderr, "usage: ct_dudect timer [probe]\n"); return 2; }
        return timer_report(argc == 3);
    }
    for (int i = 3; i < argc; i++) {
        if (!strcmp(argv[i], "prime=1")) prime_pool = 1;
        else if (!strcmp(argv[i], "prime=0")) prime_pool = 0;
#if defined(DUDECT_ARM64)
        else if (!strcmp(argv[i], "batch=1")) batch_auto = 0;
        else if (!strcmp(argv[i], "batch=auto")) batch_auto = 1;
        else { fprintf(stderr, "options after the level: batch=auto|batch=1, prime=0|prime=1\n"); return 2; }
#else
        else { fprintf(stderr, "options after the level: prime=0|prime=1\n"); return 2; }
#endif
    }
    if (argc > 3) argc = 3;
    size_t samples = SAMPLE_LEVELS[1];
    if (argc > 2) {
        size_t lv = NLEVELS;
        for (size_t i = 0; i < NLEVELS; i++)
            if (!strcmp(argv[2], LEVEL_NAMES[i])) lv = i;
        if (lv == NLEVELS) { fprintf(stderr, "level must be quick|normal|thorough|extreme\n"); return 2; }
        samples = SAMPLE_LEVELS[lv];
    }
    size_t nt = sizeof TARGETS / sizeof *TARGETS;
    if (!strcmp(which, "list")) { for (size_t i = 0; i < nt; i++) puts(TARGETS[i].name); return 0; }
    /* What the library may use decides which code is measured: nc_mlkem (and everything built on
     * it) runs its native AVX2 build when "avx2" is in this list, its portable build otherwise
     * (NC_CPU_DISABLE=avx2 selects it); nc_aead's AES-GCM / key wrap run AES-NI with "aes". */
    {
        char cpu[256];
        nc_cpu_features(cpu, sizeof cpu);
        printf("cpu features in use: %s\n", cpu[0] ? cpu : "(none)");
    }
#if defined(DUDECT_ARM64)
    {
        timer_res_t r;
        timer_measure(&r, TIMER_READS);
        if (r.gran == 0) { fprintf(stderr, "the time source does not advance\n"); return 2; }
        timer_gran = r.gran;
        timer_freq = timer_hz();
        printf("# time source: %s, %.0f ticks per second, step %llu ticks (%.3f ns); ", DUDECT_TIMER,
               timer_freq, (unsigned long long)timer_gran, timer_freq > 0 ? (double)timer_gran * 1e9 / timer_freq : 0.0);
        if (batch_auto) printf("batch: auto (a sample lasts at least %d steps)", DUDECT_MIN_STEPS);
        else printf("batch: 1 (off)");
        printf("; priming: %s\n", prime_pool ? "on" : "off");
        fflush(stdout);
    }
#else
    printf("# priming: %s\n", prime_pool ? "on" : "off");
    fflush(stdout);
#endif
    int worst = 0, found = 0;
    for (size_t i = 0; i < nt; i++) {
        if (strcmp(which, "all") && strcmp(which, TARGETS[i].name)) continue;
        found = 1;
        double t = prime_pool ? run_target_primed(&TARGETS[i], samples) : run_target(&TARGETS[i], samples);
        if (t < 0) worst = 2;
        else if (t > 10 && worst < 1) worst = 1;
    }
    if (!found) { fprintf(stderr, "unknown target\n"); return 2; }
    return worst;
}
