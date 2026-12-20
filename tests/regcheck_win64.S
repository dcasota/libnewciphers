/* libnewciphers - test harness: are the callee-saved registers of the Microsoft x64 calling
 * convention preserved across a call?  Windows x86-64 only (empty elsewhere).
 *
 *   void nc_test_regcheck_call(void (*fn)(void *), void *ctx, uint64_t out[28]);
 *
 * Loads the 28 quadwords of nc_test_regcheck_pattern (defined by the test program) into the
 * registers the convention requires a callee to preserve - rbx, rbp, rdi, rsi, r12, r13, r14,
 * r15 (8 quadwords) and xmm6 to xmm15 (10 x 2 quadwords) - calls fn(ctx), and stores the same
 * registers, as they are after the call, into out[] in the same order. The caller compares out[]
 * with the pattern. rsp is checked implicitly (a wrong rsp does not return here correctly).
 * The harness itself saves and restores all of these registers for its own caller.
 * Reference: Microsoft, "x64 calling convention", section "Callee-saved registers"
 * (https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention). */
#if defined(__x86_64__) && defined(_WIN64)
        .text
        .p2align 4
        .globl  nc_test_regcheck_call
nc_test_regcheck_call:
        pushq   %rbp
        pushq   %rbx
        pushq   %rdi
        pushq   %rsi
        pushq   %r12
        pushq   %r13
        pushq   %r14
        pushq   %r15
        /* entry rsp = 8 mod 16; 8 pushes keep 8 mod 16; 216 bytes make it 0 mod 16:
         * [rsp, rsp+32) shadow space of the call, [rsp+32] out, [rsp+48, rsp+208) xmm6..15 */
        subq    $216, %rsp
        movdqu  %xmm6, 48(%rsp)
        movdqu  %xmm7, 64(%rsp)
        movdqu  %xmm8, 80(%rsp)
        movdqu  %xmm9, 96(%rsp)
        movdqu  %xmm10, 112(%rsp)
        movdqu  %xmm11, 128(%rsp)
        movdqu  %xmm12, 144(%rsp)
        movdqu  %xmm13, 160(%rsp)
        movdqu  %xmm14, 176(%rsp)
        movdqu  %xmm15, 192(%rsp)
        movq    %r8, 32(%rsp)

        leaq    nc_test_regcheck_pattern(%rip), %rax
        movq    0(%rax), %rbx
        movq    8(%rax), %rbp
        movq    16(%rax), %rdi
        movq    24(%rax), %rsi
        movq    32(%rax), %r12
        movq    40(%rax), %r13
        movq    48(%rax), %r14
        movq    56(%rax), %r15
        movdqu  64(%rax), %xmm6
        movdqu  80(%rax), %xmm7
        movdqu  96(%rax), %xmm8
        movdqu  112(%rax), %xmm9
        movdqu  128(%rax), %xmm10
        movdqu  144(%rax), %xmm11
        movdqu  160(%rax), %xmm12
        movdqu  176(%rax), %xmm13
        movdqu  192(%rax), %xmm14
        movdqu  208(%rax), %xmm15

        movq    %rcx, %rax
        movq    %rdx, %rcx
        callq   *%rax

        movq    32(%rsp), %rax
        movq    %rbx, 0(%rax)
        movq    %rbp, 8(%rax)
        movq    %rdi, 16(%rax)
        movq    %rsi, 24(%rax)
        movq    %r12, 32(%rax)
        movq    %r13, 40(%rax)
        movq    %r14, 48(%rax)
        movq    %r15, 56(%rax)
        movdqu  %xmm6, 64(%rax)
        movdqu  %xmm7, 80(%rax)
        movdqu  %xmm8, 96(%rax)
        movdqu  %xmm9, 112(%rax)
        movdqu  %xmm10, 128(%rax)
        movdqu  %xmm11, 144(%rax)
        movdqu  %xmm12, 160(%rax)
        movdqu  %xmm13, 176(%rax)
        movdqu  %xmm14, 192(%rax)
        movdqu  %xmm15, 208(%rax)

        movdqu  48(%rsp), %xmm6
        movdqu  64(%rsp), %xmm7
        movdqu  80(%rsp), %xmm8
        movdqu  96(%rsp), %xmm9
        movdqu  112(%rsp), %xmm10
        movdqu  128(%rsp), %xmm11
        movdqu  144(%rsp), %xmm12
        movdqu  160(%rsp), %xmm13
        movdqu  176(%rsp), %xmm14
        movdqu  192(%rsp), %xmm15
        addq    $216, %rsp
        popq    %r15
        popq    %r14
        popq    %r13
        popq    %r12
        popq    %rsi
        popq    %rdi
        popq    %rbx
        popq    %rbp
        ret
#endif
