/* libnewciphers - ML-DSA on Windows x86-64: does a call into the library preserve the
 * registers the Microsoft x64 calling convention makes callee-saved?  (CTest mldsa_win64_abi)
 *
 * mldsa-native's x86-64 assembly follows the System V convention, in which xmm6-xmm15, rdi and
 * rsi are caller-saved. Upstream declares every routine with MLD_SYSV_ABI, which its sys.h makes
 * __attribute__((sysv_abi)) on Windows with GCC and clang, so the compiler saves those registers
 * around every call into it. Passing known-answer tests do not show a clobbered callee-saved
 * register: only the caller of the library notices, later. This program calls the public
 * functions through the helper of the ML-KEM test, tests/test_mlkem_winabi.S
 * (nc_test_winabi_call: known values in rbx, rbp, rsi, rdi, r12-r15 and xmm6-xmm15 before the
 * call, a mask of the registers that changed after it), and requires every register back - on
 * the native build (every assembly routine of the three parameter sets is reached: key
 * generation, signing, verification) and on the portable build. The helper's deliberately
 * non-conforming function nc_test_winabi_clobber is the negative control, with the expected
 * mask of the ML-KEM test.
 * The program needs the native build to be selected; it fails where it is in the library but not
 * selected, unless the processor really lacks AVX2 or POPCNT. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "nc_mldsa.h"
#include "nc_mldsa_internal.h"

#if defined(_WIN32) && defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
/* the interface of tests/test_mlkem_winabi.S */
struct nc_winabi_call {
    void *fn;
    uint64_t a[4];
    int ret;
};
uint64_t nc_test_winabi_call(struct nc_winabi_call *c);
int nc_test_winabi_clobber(void);

static const char *const REG_NAMES[18] = {"rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15",
    "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"};

static uint8_t pk[NC_MLDSA_87_PUBLICKEYBYTES], pk2[NC_MLDSA_87_PUBLICKEYBYTES];
static uint8_t sk[NC_MLDSA_87_SECRETKEYBYTES], sig[NC_MLDSA_87_BYTES];

/* key generation, deterministic signing, verification, HashML-DSA, external mu and pk_from_sk
 * of one parameter set: every assembly routine of that set runs (NTT, inverse NTT, the
 * samplers, decompose, use_hint, chknorm, polyz_unpack, pointwise, the 4-way Keccak).
 * Called by the helper as fn(rcx = parameter set); returns the number of failed operations. */
static int op_mldsa(uint64_t set) {
    static const uint8_t xi[NC_MLDSA_SEEDBYTES] = {1, 2, 3}, msg[40] = {4, 5, 6}, ph[32] = {7};
    uint8_t mu[NC_MLDSA_MUBYTES];
    size_t l = 0;
    int e = 0;
#define RUN(PS)                                                                                     \
    e += nc_mldsa_##PS##_keypair_internal(pk, sk, xi) != 0;                                         \
    e += nc_mldsa_##PS##_sign_ctx_deterministic(sig, &l, msg, sizeof msg, msg, 3, sk) != 0;         \
    e += nc_mldsa_##PS##_verify_ctx(sig, l, msg, sizeof msg, msg, 3, pk) != 0;                      \
    e += nc_mldsa_##PS##_hash_sign_digest_deterministic(sig, &l, ph, 32, NULL, 0, NC_MLDSA_PH_SHA2_256, sk) != 0; \
    e += nc_mldsa_##PS##_hash_verify_digest(sig, l, ph, 32, NULL, 0, NC_MLDSA_PH_SHA2_256, pk) != 0; \
    e += nc_mldsa_##PS##_compute_mu(mu, msg, sizeof msg, NULL, 0, pk) != 0;                         \
    e += nc_mldsa_##PS##_sign_extmu_deterministic(sig, &l, mu, sk) != 0;                            \
    e += nc_mldsa_##PS##_verify_extmu(sig, l, mu, pk) != 0;                                         \
    e += nc_mldsa_##PS##_pk_from_sk(pk2, sk) != 0;                                                  \
    e += memcmp(pk, pk2, NC_MLDSA_##PS##_PUBLICKEYBYTES) != 0;
    if (set == 44) { RUN(44) }
    else if (set == 65) { RUN(65) }
    else { RUN(87) }
#undef RUN
    return e;
}

/* fn(a0) through the helper; returns the mask of registers that were not preserved */
static uint64_t winabi(void *fn, uint64_t a0, int *ret) {
    struct nc_winabi_call c;
    uint64_t m;
    memset(&c, 0, sizeof c);
    c.fn = fn;
    c.a[0] = a0;
    c.ret = -1000;
    m = nc_test_winabi_call(&c);
    *ret = c.ret;
    return m;
}
#define WFN(f) ((void *)(uintptr_t)(f))

static void print_mask(uint64_t m) {
    for (int r = 0; r < 18; r++)
        if (m & ((uint64_t)1 << r)) printf(" %s", REG_NAMES[r]);
}
#endif

int main(void) {
#if !(defined(_WIN32) && defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)))
    printf("not Windows x86-64 with GCC or clang: nothing to test\n");
    return 0;
#else
    int fails = 0, r;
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
    {   /* the helper must see a violation: the mask of the ML-KEM test (rsi, rdi, r12, xmm6, xmm15) */
        const uint64_t expect = (1u << 2) | (1u << 3) | (1u << 4) | (1u << 8) | (1u << 17);
        uint64_t m = winabi(WFN(nc_test_winabi_clobber), 0, &r);
        printf("%-40s %s (mask 0x%llx:", "negative control", m == expect && r == 0 ? "detected" : "FAIL",
               (unsigned long long)m);
        print_mask(m);
        printf(")\n");
        fails += !(m == expect && r == 0);
    }
    for (int build = 1; build >= 0; build--) {
        nc_cpu_internal_set_mask(build ? 0 : need);
        for (int s = 0; s < 3; s++) {
            static const int SETS[3] = {44, 65, 87};
            char what[64];
            uint64_t m = winabi(WFN(op_mldsa), (uint64_t)SETS[s], &r);
            snprintf(what, sizeof what, "ML-DSA-%d, %s", SETS[s], nc_mldsa_internal_backend_name());
            if (m) {
                printf("%-40s FAIL: not preserved:", what);
                print_mask(m);
                printf("\n");
                fails++;
            } else {
                printf("%-40s all 18 callee-saved registers preserved\n", what);
            }
            if (r != 0) { printf("  %s: %d operation(s) failed\n", what, r); fails++; }
        }
    }
    nc_cpu_internal_set_mask(0);
    printf(fails ? "FAILED\n" : "ALL OK\n");
    return fails ? 1 : 0;
#endif
}
