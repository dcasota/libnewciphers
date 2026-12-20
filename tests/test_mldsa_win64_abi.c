/* libnewciphers - ML-DSA on Windows x86-64: does a call into the library preserve the
 * registers the Microsoft x64 calling convention makes callee-saved?  (CTest mldsa_win64_abi)
 *
 * mldsa-native's x86-64 assembly follows the System V convention, in which xmm6-xmm15, rdi and
 * rsi are caller-saved. Its prototypes carry __attribute__((sysv_abi)) on Windows (upstream
 * sys.h, MLD_SYSV_ABI), so the compiler must save those registers around every call into it.
 * Passing known-answer tests do not show a clobbered callee-saved register: only the caller of
 * the library notices, later. This program calls the public functions through
 * tests/regcheck_win64.S, which fills every callee-saved register (rbx, rbp, rdi, rsi, r12-r15,
 * xmm6-xmm15) with a pattern before the call and records them after it, and requires the
 * pattern back - on the native build (every assembly routine of the three parameter sets is
 * reached: key generation, signing, verification) and on the portable build. A negative control
 * clobbers xmm9 and xmm15 without telling the compiler and must be detected.
 * The program needs the native build to be selected; it fails where it is in the library but not
 * selected, unless the processor really lacks AVX2 or POPCNT. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "nc_mldsa.h"
#include "nc_mldsa_internal.h"

#define NREG 28
/* 8 general-purpose registers, then xmm6..xmm15 as two quadwords each */
const uint64_t nc_test_regcheck_pattern[NREG] = {
    0x1111111111111111ULL, 0x2222222222222222ULL, 0x3333333333333333ULL, 0x4444444444444444ULL,
    0x5555555555555555ULL, 0x6666666666666666ULL, 0x7777777777777777ULL, 0x8888888888888888ULL,
    0xa0a1a2a3a4a5a6a7ULL, 0xa8a9aaabacadaeafULL, 0xb0b1b2b3b4b5b6b7ULL, 0xb8b9babbbcbdbebfULL,
    0xc0c1c2c3c4c5c6c7ULL, 0xc8c9cacbcccdcecfULL, 0xd0d1d2d3d4d5d6d7ULL, 0xd8d9dadbdcdddedfULL,
    0xe0e1e2e3e4e5e6e7ULL, 0xe8e9eaebecedeeefULL, 0xf0f1f2f3f4f5f6f7ULL, 0xf8f9fafbfcfdfeffULL,
    0x0102030405060708ULL, 0x090a0b0c0d0e0f10ULL, 0x1112131415161718ULL, 0x191a1b1c1d1e1f20ULL,
    0x2122232425262728ULL, 0x292a2b2c2d2e2f30ULL, 0x3132333435363738ULL, 0x393a3b3c3d3e3f40ULL,
};
void nc_test_regcheck_call(void (*fn)(void *), void *ctx, uint64_t out[NREG]);

static const char *const REG_NAMES[] = {"rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15",
    "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"};

typedef struct {
    int set, errors;
} op_ctx;

static uint8_t pk[NC_MLDSA_87_PUBLICKEYBYTES], pk2[NC_MLDSA_87_PUBLICKEYBYTES];
static uint8_t sk[NC_MLDSA_87_SECRETKEYBYTES], sig[NC_MLDSA_87_BYTES];

/* key generation, deterministic signing, verification, HashML-DSA, external mu and pk_from_sk
 * of one parameter set: every assembly routine of that set runs (NTT, inverse NTT, the
 * samplers, decompose, use_hint, chknorm, polyz_unpack, pointwise, the 4-way Keccak) */
static void op_mldsa(void *p) {
    op_ctx *c = (op_ctx *)p;
    static const uint8_t xi[NC_MLDSA_SEEDBYTES] = {1, 2, 3}, msg[40] = {4, 5, 6}, ph[32] = {7};
    uint8_t mu[NC_MLDSA_MUBYTES];
    size_t l = 0;
    int e = 0;
#define RUN(PS)                                                                                     \
    e |= nc_mldsa_##PS##_keypair_internal(pk, sk, xi);                                              \
    e |= nc_mldsa_##PS##_sign_ctx_deterministic(sig, &l, msg, sizeof msg, msg, 3, sk);              \
    e |= nc_mldsa_##PS##_verify_ctx(sig, l, msg, sizeof msg, msg, 3, pk);                           \
    e |= nc_mldsa_##PS##_hash_sign_digest_deterministic(sig, &l, ph, 32, NULL, 0, NC_MLDSA_PH_SHA2_256, sk); \
    e |= nc_mldsa_##PS##_hash_verify_digest(sig, l, ph, 32, NULL, 0, NC_MLDSA_PH_SHA2_256, pk);     \
    e |= nc_mldsa_##PS##_compute_mu(mu, msg, sizeof msg, NULL, 0, pk);                              \
    e |= nc_mldsa_##PS##_sign_extmu_deterministic(sig, &l, mu, sk);                                 \
    e |= nc_mldsa_##PS##_verify_extmu(sig, l, mu, pk);                                              \
    e |= nc_mldsa_##PS##_pk_from_sk(pk2, sk);                                                       \
    e |= memcmp(pk, pk2, NC_MLDSA_##PS##_PUBLICKEYBYTES) != 0;
    if (c->set == 44) { RUN(44) }
    else if (c->set == 65) { RUN(65) }
    else { RUN(87) }
#undef RUN
    c->errors += e;
}

#if defined(__x86_64__) && defined(_WIN64)
/* Negative control: clobbers two callee-saved registers without declaring it. */
static void op_clobber(void *p) {
    (void)p;
    __asm__ volatile("xorps %%xmm9, %%xmm9\n\txorps %%xmm15, %%xmm15" ::: "memory");
}
#endif

/* Returns the number of registers that did not come back. */
static int check(const char *what, void (*fn)(void *), void *ctx, int quiet) {
    uint64_t out[NREG];
    int bad = 0;
    memset(out, 0, sizeof out);
    nc_test_regcheck_call(fn, ctx, out);
    for (int r = 0; r < 18; r++) {
        int q = r < 8 ? r : 8 + 2 * (r - 8), n = r < 8 ? 1 : 2;
        if (memcmp(out + q, nc_test_regcheck_pattern + q, 8 * (size_t)n) != 0) {
            bad++;
            if (!quiet) printf("  %s: %s not preserved\n", what, REG_NAMES[r]);
        }
    }
    if (!quiet) printf("%-40s %s\n", what, bad ? "FAIL" : "all 18 callee-saved registers preserved");
    return bad;
}

int main(void) {
#if !(defined(__x86_64__) && defined(_WIN64))
    printf("not Windows x86-64: nothing to test\n");
    return 0;
#else
    int fails = 0;
    uint32_t need = nc_mldsa_internal_native_need();
    printf("native build: %s; automatic selection: %s\n",
           nc_mldsa_internal_native_built() ? "present" : "not present", nc_mldsa_internal_backend_name());
    if (!nc_mldsa_internal_native_selected()) {
        if (nc_mldsa_internal_native_built() && (nc_cpu_internal_detected() & need) != need) {
            printf("the processor lacks AVX2 or POPCNT: the native build cannot be tested here\n");
            return 0;
        }
        printf("FAIL: the native build is not selected\n");
        return 1;
    }
    {   /* the harness must see a clobber */
        int bad = check("negative control (xmm9, xmm15 clobbered)", op_clobber, NULL, 1);
        printf("%-40s %s\n", "negative control (xmm9, xmm15 clobbered)",
               bad == 2 ? "detected (2 registers)" : "FAIL: not detected as 2 registers");
        fails += bad != 2;
    }
    for (int build = 1; build >= 0; build--) {
        nc_cpu_internal_set_mask(build ? 0 : need);
        for (int s = 0; s < 3; s++) {
            static const int SETS[3] = {44, 65, 87};
            op_ctx c = {SETS[s], 0};
            char what[64];
            snprintf(what, sizeof what, "ML-DSA-%d, %s", SETS[s], nc_mldsa_internal_backend_name());
            fails += check(what, op_mldsa, &c, 0);
            if (c.errors) { printf("  %s: an operation failed\n", what); fails++; }
        }
    }
    nc_cpu_internal_set_mask(0);
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
#endif
}
