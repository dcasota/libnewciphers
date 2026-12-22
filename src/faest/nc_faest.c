/* libnewciphers - FAEST wrapper around the upstream reference implementation.
 * SPDX-License-Identifier: MIT
 *
 * Besides mapping the upstream API to the libnewciphers API, this file adds:
 *
 *  - A tracked heap. malloc / calloc / aligned_alloc / free of the upstream sources are
 *    redirected here (macros in nc_faest_namespace.h). Every block is wiped when it is freed
 *    (upstream clears some of the buffers that hold VOLE secrets, not all), and blocks that a
 *    call still holds when it returns are wiped and released by the API function.
 *  - Allocation failure. Since faest-ref 3.1.0 upstream checks its allocations and returns an
 *    error code, clearing its own stack buffers on the way out. A failed allocation is
 *    therefore reported to upstream as NULL and takes upstream's own error path.
 *    tests/test_faest.c makes every single allocation of a signature and of a verification
 *    fail in turn, for every parameter set and every field backend, to show that no
 *    allocation is left unchecked.
 *  - A last line of defence for upstream's remaining assert() conditions (assert.h is shadowed
 *    by nc_compat/assert.h; all of them test public values: sizes, the alignment of an output
 *    pointer, parameters of the parameter set). A false one would be a programming error; it
 *    ends the API call with longjmp() instead of being compiled out (NDEBUG) or aborting the
 *    process. The API function then wipes and frees every block, wipes its outputs and
 *    returns NC_ERR.
 *  - rand_bytes() on top of nc_randombytes(); a failure is recorded and turned into NC_ERR.
 *  - The private selectors of nc_faest_internal.h (tests only).
 *
 * All state of a call is per thread; nested calls (an RNG hook that itself signs) work. */
#include <config.h> /* nc_compat/config.h: which upstream code is compiled */

#include "nc_faest.h"
#include "nc_faest_internal.h"
#include "cpu.h"
#include "faest.h"
#include "field_dispatch.h"
#include "randomness.h"
#include <setjmp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* this file needs the real allocator */
#undef malloc
#undef calloc
#undef free
#undef aligned_alloc

/* ------------------------------------------------------------------ per-call state */

typedef struct nc_faest_blk {
  struct nc_faest_blk *prev, *next;
  void *raw;   /* pointer returned by malloc() */
  size_t size; /* user size in bytes */
} nc_faest_blk;

typedef struct {
  jmp_buf *jb;        /* where to go on failure; NULL outside an API call */
  nc_faest_blk *head; /* blocks allocated by the running call and not yet freed */
  int rng_failed;     /* sticky: nc_randombytes() failed during the running call */
} nc_faest_state;

static _Thread_local nc_faest_state nc_faest_tls;

/* Called when an assert() condition of the upstream code is false (nc_compat/assert.h). */
_Noreturn void nc_faest_fail(void) {
  if (nc_faest_tls.jb != NULL) {
    longjmp(*nc_faest_tls.jb, 1);
  }
  abort(); /* unreachable: upstream code only runs inside an API call */
}

#define NC_FAEST_MIN_ALIGN 16u

void *nc_faest_aligned_alloc(size_t alignment, size_t size) {
  if (alignment < NC_FAEST_MIN_ALIGN) {
    alignment = NC_FAEST_MIN_ALIGN;
  }
  /* power of two, and no overflow in the padded size */
  if ((alignment & (alignment - 1)) != 0 || alignment > 4096 ||
      size > SIZE_MAX - sizeof(nc_faest_blk) - alignment) {
    return NULL;
  }
  void *raw = malloc(size + sizeof(nc_faest_blk) + alignment);
  if (raw == NULL) {
    return NULL; /* upstream checks every allocation and returns FAEST_ERROR_MEMORY */
  }
  uintptr_t user = ((uintptr_t)raw + sizeof(nc_faest_blk) + alignment - 1) & ~(uintptr_t)(alignment - 1);
  nc_faest_blk *b = (nc_faest_blk *)(user - sizeof(nc_faest_blk));
  b->raw = raw;
  b->size = size;
  b->prev = NULL;
  b->next = nc_faest_tls.head;
  if (b->next != NULL) {
    b->next->prev = b;
  }
  nc_faest_tls.head = b;
  return (void *)user;
}

void *nc_faest_malloc(size_t size) { return nc_faest_aligned_alloc(NC_FAEST_MIN_ALIGN, size); }

void *nc_faest_calloc(size_t n, size_t size) {
  if (size != 0 && n > SIZE_MAX / size) {
    return NULL;
  }
  void *p = nc_faest_aligned_alloc(NC_FAEST_MIN_ALIGN, n * size);
  if (p != NULL) {
    memset(p, 0, n * size);
  }
  return p;
}

void nc_faest_free(void *p) {
  if (p == NULL) {
    return;
  }
  nc_faest_blk *b = (nc_faest_blk *)((uintptr_t)p - sizeof(nc_faest_blk));
  if (b->prev != NULL) {
    b->prev->next = b->next;
  } else {
    nc_faest_tls.head = b->next;
  }
  if (b->next != NULL) {
    b->next->prev = b->prev;
  }
  void *raw = b->raw;
  nc_memzero(p, b->size);
  free(raw);
}

/* Wipes and frees whatever the call left behind: nothing, unless upstream forgot a block on one
 * of its paths or a failed assert() ended the call. */
static void nc_faest_release_all(void) {
  while (nc_faest_tls.head != NULL) {
    nc_faest_free((void *)((uintptr_t)nc_faest_tls.head + sizeof(nc_faest_blk)));
  }
}

/* Upstream randomness.c is replaced by this: all randomness goes through nc_randombytes(). */
int rand_bytes(uint8_t *dst, size_t num_bytes) {
  if (nc_randombytes(dst, num_bytes) != NC_OK) {
    nc_faest_tls.rng_failed = 1;
    memset(dst, 0, num_bytes);
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ guarded calls
 * One function per shape of upstream call, so that there is one setjmp() site each. Objects
 * that are read after a longjmp() are either not modified in between or volatile. */

typedef int (*nc_faest_keygen_fn)(uint8_t *, uint8_t *);
typedef int (*nc_faest_sign_fn)(const uint8_t *, const uint8_t *, size_t, uint8_t *, size_t *);
typedef int (*nc_faest_sign_rnd_fn)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t,
                                    uint8_t *, size_t *);
typedef int (*nc_faest_verify_fn)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t);
typedef int (*nc_faest_validate_fn)(const uint8_t *, const uint8_t *);

#define NC_FAEST_GUARDED(CALL)                         \
  const nc_faest_state saved = nc_faest_tls;           \
  jmp_buf jb;                                          \
  volatile int rc = NC_ERR;                            \
  nc_faest_tls.jb = &jb;                               \
  nc_faest_tls.head = NULL;                            \
  nc_faest_tls.rng_failed = 0;                         \
  if (setjmp(jb) == 0) {                               \
    int r = (CALL);                                    \
    rc = (r == 0 && !nc_faest_tls.rng_failed) ? NC_OK : NC_ERR; \
  }                                                    \
  nc_faest_release_all();                              \
  nc_faest_tls = saved

static int nc_faest_keypair(nc_faest_keygen_fn f, uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen) {
  if (pk == NULL || sk == NULL) {
    return NC_ERR;
  }
  NC_FAEST_GUARDED(f(pk, sk));
  if (rc != NC_OK) {
    nc_memzero(sk, sklen);
    memset(pk, 0, pklen);
  }
  return rc;
}

static int nc_faest_sign(nc_faest_sign_fn f, nc_faest_sign_rnd_fn f_rnd, uint8_t *sig, size_t *siglen,
                         size_t sigsize, const uint8_t *m, size_t mlen, const uint8_t *sk,
                         const uint8_t *rho, size_t rholen) {
  size_t len = sigsize;
  if (sig == NULL || siglen == NULL || sk == NULL || (m == NULL && mlen != 0)) {
    return NC_ERR;
  }
  if (f == NULL && rho == NULL && rholen != 0) {
    return NC_ERR;
  }
  NC_FAEST_GUARDED(f != NULL ? f(sk, m, mlen, sig, &len) : f_rnd(sk, m, mlen, rho, rholen, sig, &len));
  if (rc != NC_OK) {
    nc_memzero(sig, sigsize);
    *siglen = 0;
    return rc;
  }
  *siglen = sigsize;
  return NC_OK;
}

static int nc_faest_verify(nc_faest_verify_fn f, const uint8_t *sig, size_t siglen, const uint8_t *m,
                           size_t mlen, const uint8_t *pk) {
  if (sig == NULL || pk == NULL || (m == NULL && mlen != 0)) {
    return NC_ERR;
  }
  NC_FAEST_GUARDED(f(pk, m, mlen, sig, siglen));
  return rc;
}

static int nc_faest_validate(nc_faest_validate_fn f, const uint8_t *pk, const uint8_t *sk) {
  if (pk == NULL || sk == NULL) {
    return NC_ERR;
  }
  NC_FAEST_GUARDED(f(pk, sk));
  return rc;
}

#define NC_FAEST_WRAP(lc, UC)                                                                    \
  int nc_faest_##lc##_keypair(uint8_t *pk, uint8_t *sk) {                                        \
    return nc_faest_keypair(faest_##lc##_keygen, pk, FAEST_##UC##_PUBLIC_KEY_SIZE, sk,           \
                            FAEST_##UC##_PRIVATE_KEY_SIZE);                                      \
  }                                                                                              \
  int nc_faest_##lc##_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,          \
                           const uint8_t *sk) {                                                  \
    return nc_faest_sign(faest_##lc##_sign, NULL, sig, siglen, FAEST_##UC##_SIGNATURE_SIZE, m,   \
                         mlen, sk, NULL, 0);                                                     \
  }                                                                                              \
  int nc_faest_##lc##_sign_with_randomness(uint8_t *sig, size_t *siglen, const uint8_t *m,       \
                                           size_t mlen, const uint8_t *sk, const uint8_t *rho,   \
                                           size_t rholen) {                                      \
    return nc_faest_sign(NULL, faest_##lc##_sign_with_randomness, sig, siglen,                   \
                         FAEST_##UC##_SIGNATURE_SIZE, m, mlen, sk, rho, rholen);                 \
  }                                                                                              \
  int nc_faest_##lc##_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,   \
                             const uint8_t *pk) {                                                \
    return nc_faest_verify(faest_##lc##_verify, sig, siglen, m, mlen, pk);                       \
  }                                                                                              \
  int nc_faest_##lc##_validate_keypair(const uint8_t *pk, const uint8_t *sk) {                   \
    return nc_faest_validate(faest_##lc##_validate_keypair, pk, sk);                             \
  }

NC_FAEST_WRAP(128s, 128S)
NC_FAEST_WRAP(128f, 128F)
NC_FAEST_WRAP(192s, 192S)
NC_FAEST_WRAP(192f, 192F)
NC_FAEST_WRAP(256s, 256S)
NC_FAEST_WRAP(256f, 256F)
NC_FAEST_WRAP(em_128s, EM_128S)
NC_FAEST_WRAP(em_128f, EM_128F)
NC_FAEST_WRAP(em_192s, EM_192S)
NC_FAEST_WRAP(em_192f, EM_192F)
NC_FAEST_WRAP(em_256s, EM_256S)
NC_FAEST_WRAP(em_256f, EM_256F)

/* ------------------------------------------------------------------ selectors (tests only)
 * See nc_faest_internal.h. upstream/cpu.c and upstream/field_dispatch.c each carry one marked
 * addition for this: the capability mask and the backend override. */

extern unsigned int nc_faest_cpu_mask;                    /* upstream/cpu.c */
unsigned int nc_faest_cpu_detected(void);                 /* upstream/cpu.c: without the mask */
extern const faest_field_backend_t *nc_faest_field_force; /* upstream/field_dispatch.c */

int nc_faest_internal_set_fields(int backend) {
  const unsigned int caps = nc_faest_cpu_detected();
  const faest_field_backend_t *b = NULL;
  (void)caps;
  switch (backend) {
  case NC_FAEST_FIELDS_AUTO:
    nc_faest_field_force = NULL;
    return NC_OK;
  case NC_FAEST_FIELDS_U64:
    b = &faest_backend_u64;
    break;
#if defined(FAEST_HAVE_BACKEND_SSE2)
  case NC_FAEST_FIELDS_SSE2:
    if ((caps & CPU_CAP_SSE2) != 0) {
      b = &faest_backend_sse2;
    }
    break;
#endif
#if defined(FAEST_HAVE_BACKEND_AVX2)
  case NC_FAEST_FIELDS_AVX2:
    if ((caps & (CPU_CAP_AVX2 | CPU_CAP_PCLMUL)) == (CPU_CAP_AVX2 | CPU_CAP_PCLMUL)) {
      b = &faest_backend_avx2;
    }
    break;
#endif
#if defined(FAEST_HAVE_BACKEND_NEON)
  case NC_FAEST_FIELDS_NEON:
    if ((caps & CPU_CAP_NEON) != 0) {
      b = &faest_backend_neon;
    }
    break;
#endif
  default:
    break;
  }
  if (b == NULL) {
    return NC_ERR;
  }
  nc_faest_field_force = b;
  return NC_OK;
}

const char *nc_faest_internal_fields_name(void) {
  const faest_field_backend_t *b = faest_get_field_backend();
#if defined(FAEST_HAVE_BACKEND_SSE2)
  if (b == &faest_backend_sse2) {
    return "sse2";
  }
#endif
#if defined(FAEST_HAVE_BACKEND_AVX2)
  if (b == &faest_backend_avx2) {
    return "avx2";
  }
#endif
#if defined(FAEST_HAVE_BACKEND_NEON)
  if (b == &faest_backend_neon) {
    return "neon";
  }
#endif
  return b == &faest_backend_u64 ? "u64" : "unknown";
}

int nc_faest_internal_set_isa(int level) {
  unsigned int want;
  switch (level) {
  case NC_FAEST_ISA_AUTO:
    nc_faest_cpu_mask = ~0u;
    return NC_OK;
  case NC_FAEST_ISA_PORTABLE:
    nc_faest_cpu_mask = 0;
    return NC_OK;
#if defined(HAVE_SSE2) /* x86-64 */
  case NC_FAEST_ISA_X86_SSE2:
    want = CPU_CAP_SSE2;
    break;
  case NC_FAEST_ISA_X86_AESNI:
    want = CPU_CAP_SSE2 | CPU_CAP_AESNI | CPU_CAP_PCLMUL;
    break;
  case NC_FAEST_ISA_X86_AVX2:
    want = CPU_CAP_SSE2 | CPU_CAP_AESNI | CPU_CAP_PCLMUL | CPU_CAP_AVX2;
    break;
#if defined(HAVE_VAES) /* CMake option NC_FAEST_VAES */
  case NC_FAEST_ISA_X86_VAES:
    want = CPU_CAP_SSE2 | CPU_CAP_AESNI | CPU_CAP_PCLMUL | CPU_CAP_AVX2 | CPU_CAP_VAES;
    break;
#endif
#endif
#if defined(HAVE_NEON) /* AArch64 */
  case NC_FAEST_ISA_ARM_NEON:
    want = CPU_CAP_NEON;
    break;
  case NC_FAEST_ISA_ARM_AES:
    want = CPU_CAP_NEON | CPU_CAP_ARM_AES;
    break;
#endif
  default:
    return NC_ERR;
  }
  if ((nc_faest_cpu_detected() & want) != want) {
    return NC_ERR;
  }
  nc_faest_cpu_mask = want;
  return NC_OK;
}

/* The two functions below repeat the order in which upstream/aes.c, upstream/owf.c and
 * upstream/utils.c test the same macros. */
const char *nc_faest_internal_aes_name(void) {
#if defined(HAVE_VAES)
  if (CPU_SUPPORTS_VAES_256) {
    return "vaes";
  }
#endif
#if defined(HAVE_AESNI)
#if defined(HAVE_AVX2)
  if (CPU_SUPPORTS_AESNI_AVX2) {
    return "aesni+avx2";
  }
#endif
  if (CPU_SUPPORTS_AESNI) {
    return "aesni";
  }
#endif
#if defined(HAVE_ARM_AES)
  if (CPU_SUPPORTS_ARM_AES) {
    return "armv8-aes";
  }
#endif
#if defined(_WIN32)
  return "cng";
#else
  return "c";
#endif
}

const char *nc_faest_internal_simd_name(void) {
#if defined(HAVE_AVX2)
  if (CPU_SUPPORTS_AVX2) {
    return "avx2";
  }
#endif
#if defined(HAVE_SSE2)
  if (CPU_SUPPORTS_SSE2) {
    return "sse2";
  }
#elif defined(HAVE_NEON)
  if (CPU_SUPPORTS_NEON) {
    return "neon";
  }
#endif
  return "c";
}
