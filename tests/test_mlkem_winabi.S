/* libnewciphers - test helper for tests/test_mlkem.c, windows-x86_64 only: checks that a function
 * obeys the Microsoft x64 calling convention for the registers it must preserve.
 *
 * The x86_64 kernels of mlkem-native follow the System V convention: they may change xmm6-xmm15,
 * rsi and rdi, which the Microsoft convention says a callee keeps. Upstream declares every kernel
 * with __attribute__((sysv_abi)) on Windows (MLK_SYSV_ABI, upstream src/sys.h), so the compiler
 * saves those registers around each kernel call itself. This helper checks the result from the
 * outside: it calls a public ML-KEM function under the Microsoft convention with known values in
 * every register the convention makes callee-saved, and reports which of them changed.
 *
 *   uint64_t nc_test_winabi_call(struct nc_winabi_call *c);
 *     c->fn     the function, called as fn(c->a[0], c->a[1], c->a[2], c->a[3]) (rcx, rdx, r8, r9)
 *     c->ret    receives its 32-bit return value
 *   returns a bit mask of the registers whose value was NOT preserved:
 *     bit 0 rbx, 1 rbp, 2 rsi, 3 rdi, 4 r12, 5 r13, 6 r14, 7 r15, 8 + k xmm(6 + k) for k = 0..9
 *
 *   int nc_test_winabi_clobber(void);
 *     a deliberately non-conforming function (changes xmm6, xmm15, rsi, rdi and r12 and returns 0
 *     without restoring them), so the test can show that the helper detects a violation.
 *
 * Both functions save and restore every callee-saved register themselves, so they are correct
 * Microsoft-convention functions whatever the function they call does. (They have no unwind
 * information; nothing raises an exception inside them.) */
#if defined(_WIN32) && defined(__x86_64__)

        .section .rdata,"dr"
        .balign 16
nc_winabi_xmm_canary:                       /* 10 x 16 bytes, all different */
        .quad 0x0606060606060606, 0x6060606060606060
        .quad 0x0707070707070707, 0x7070707070707070
        .quad 0x0808080808080808, 0x8080808080808080
        .quad 0x0909090909090909, 0x9090909090909090
        .quad 0x0a0a0a0a0a0a0a0a, 0xa0a0a0a0a0a0a0a0
        .quad 0x0b0b0b0b0b0b0b0b, 0xb0b0b0b0b0b0b0b0
        .quad 0x0c0c0c0c0c0c0c0c, 0xc0c0c0c0c0c0c0c0
        .quad 0x0d0d0d0d0d0d0d0d, 0xd0d0d0d0d0d0d0d0
        .quad 0x0e0e0e0e0e0e0e0e, 0xe0e0e0e0e0e0e0e0
        .quad 0x0f0f0f0f0f0f0f0f, 0xf0f0f0f0f0f0f0f0

        .text
        .balign 16
        .globl nc_test_winabi_call
nc_test_winabi_call:
        push    %rbx
        push    %rbp
        push    %rdi
        push    %rsi
        push    %r12
        push    %r13
        push    %r14
        push    %r15
        /* rsp was 8 mod 16 at entry; 8 pushes keep it 8 mod 16; 200 bytes make it 0 mod 16 for
         * the call. Layout: [0,32) shadow space of the callee, [32,40) c, [40,200) xmm6-15. */
        sub     $200, %rsp
        movdqu  %xmm6,  40(%rsp)
        movdqu  %xmm7,  56(%rsp)
        movdqu  %xmm8,  72(%rsp)
        movdqu  %xmm9,  88(%rsp)
        movdqu  %xmm10, 104(%rsp)
        movdqu  %xmm11, 120(%rsp)
        movdqu  %xmm12, 136(%rsp)
        movdqu  %xmm13, 152(%rsp)
        movdqu  %xmm14, 168(%rsp)
        movdqu  %xmm15, 184(%rsp)
        mov     %rcx, 32(%rsp)
        mov     %rcx, %r10

        lea     nc_winabi_xmm_canary(%rip), %rax
        movdqa  0(%rax),   %xmm6
        movdqa  16(%rax),  %xmm7
        movdqa  32(%rax),  %xmm8
        movdqa  48(%rax),  %xmm9
        movdqa  64(%rax),  %xmm10
        movdqa  80(%rax),  %xmm11
        movdqa  96(%rax),  %xmm12
        movdqa  112(%rax), %xmm13
        movdqa  128(%rax), %xmm14
        movdqa  144(%rax), %xmm15
        movabs  $0x1111111111111111, %rbx
        movabs  $0x2222222222222222, %rbp
        movabs  $0x3333333333333333, %rsi
        movabs  $0x4444444444444444, %rdi
        movabs  $0x5555555555555555, %r12
        movabs  $0x6666666666666666, %r13
        movabs  $0x7777777777777777, %r14
        movabs  $0x8888888888888888, %r15

        mov     0(%r10), %rax               /* fn */
        mov     8(%r10), %rcx
        mov     16(%r10), %rdx
        mov     24(%r10), %r8
        mov     32(%r10), %r9
        call    *%rax

        mov     32(%rsp), %r10
        mov     %eax, 40(%r10)              /* c->ret */
        xor     %r11d, %r11d

#define NC_CHECK_GPR(reg, value, bit) \
        movabs  $value, %rax; cmp %rax, reg; je 1f; or $(1 << (bit)), %r11; 1:
        NC_CHECK_GPR(%rbx, 0x1111111111111111, 0)
        NC_CHECK_GPR(%rbp, 0x2222222222222222, 1)
        NC_CHECK_GPR(%rsi, 0x3333333333333333, 2)
        NC_CHECK_GPR(%rdi, 0x4444444444444444, 3)
        NC_CHECK_GPR(%r12, 0x5555555555555555, 4)
        NC_CHECK_GPR(%r13, 0x6666666666666666, 5)
        NC_CHECK_GPR(%r14, 0x7777777777777777, 6)
        NC_CHECK_GPR(%r15, 0x8888888888888888, 7)

        lea     nc_winabi_xmm_canary(%rip), %rcx
#define NC_CHECK_XMM(reg, off, bit) \
        pcmpeqb off(%rcx), reg; pmovmskb reg, %eax; cmp $0xffff, %eax; je 1f; or $(1 << (bit)), %r11; 1:
        NC_CHECK_XMM(%xmm6,  0,   8)
        NC_CHECK_XMM(%xmm7,  16,  9)
        NC_CHECK_XMM(%xmm8,  32,  10)
        NC_CHECK_XMM(%xmm9,  48,  11)
        NC_CHECK_XMM(%xmm10, 64,  12)
        NC_CHECK_XMM(%xmm11, 80,  13)
        NC_CHECK_XMM(%xmm12, 96,  14)
        NC_CHECK_XMM(%xmm13, 112, 15)
        NC_CHECK_XMM(%xmm14, 128, 16)
        NC_CHECK_XMM(%xmm15, 144, 17)
        mov     %r11, %rax

        movdqu  40(%rsp),  %xmm6
        movdqu  56(%rsp),  %xmm7
        movdqu  72(%rsp),  %xmm8
        movdqu  88(%rsp),  %xmm9
        movdqu  104(%rsp), %xmm10
        movdqu  120(%rsp), %xmm11
        movdqu  136(%rsp), %xmm12
        movdqu  152(%rsp), %xmm13
        movdqu  168(%rsp), %xmm14
        movdqu  184(%rsp), %xmm15
        add     $200, %rsp
        pop     %r15
        pop     %r14
        pop     %r13
        pop     %r12
        pop     %rsi
        pop     %rdi
        pop     %rbp
        pop     %rbx
        ret

        /* Negative control: violates the Microsoft convention on purpose. Only ever called through
         * nc_test_winabi_call, which restores everything afterwards. */
        .balign 16
        .globl nc_test_winabi_clobber
nc_test_winabi_clobber:
        pxor    %xmm6, %xmm6
        pxor    %xmm15, %xmm15
        xor     %esi, %esi
        xor     %edi, %edi
        xor     %r12d, %r12d
        xor     %eax, %eax
        ret

#endif /* _WIN32 && __x86_64__ */
