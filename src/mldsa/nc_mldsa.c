/* libnewciphers - ML-DSA (FIPS 204) public wrapper around mldsa-native v2.1.0.
 *
 * Single compilation unit: mldsa_native.c (upstream "monolithic" build) is included once per
 * parameter set, following upstream examples/monolithic_build_multilevel. The configuration
 * (nc_mldsa_config.h) makes every upstream function static. This is the PORTABLE build; the
 * native build (nc_mldsa_native.c) and the choice between the two: see NC_MLDSA_IMPL below. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "nc_common.h"
#include "nc_ct.h"
#include "nc_mldsa.h"

#define MLD_CONFIG_FILE "nc_mldsa_config.h"

/* ML-DSA-44, together with the level-independent code (FIPS-202, NTT, reduction, ...) */
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

/* ML-DSA-65 and ML-DSA-87 reuse the shared code above */
#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"

/* Re-read the upstream size constants (the monolithic build #undef's them) and check them
 * against the public header. */
#define MLD_CONFIG_CONSTANTS_ONLY
#include "mldsa_native.h"

#define NC_MLDSA_ASSERT_SIZE(PS)                                                          \
  _Static_assert(NC_MLDSA_##PS##_PUBLICKEYBYTES == MLDSA##PS##_PUBLICKEYBYTES, "pk size"); \
  _Static_assert(NC_MLDSA_##PS##_SECRETKEYBYTES == MLDSA##PS##_SECRETKEYBYTES, "sk size"); \
  _Static_assert(NC_MLDSA_##PS##_BYTES == MLDSA##PS##_BYTES, "sig size")
NC_MLDSA_ASSERT_SIZE(44);
NC_MLDSA_ASSERT_SIZE(65);
NC_MLDSA_ASSERT_SIZE(87);
_Static_assert(NC_MLDSA_SEEDBYTES == MLDSA_SEEDBYTES, "seed size");
_Static_assert(NC_MLDSA_RNDBYTES == MLDSA_RNDBYTES, "rnd size");

/* Failure path of every signing wrapper: no partial signature is ever returned. */
static int nc_mldsa_sign_fail(uint8_t *sig, size_t sigbytes, size_t *siglen)
{
  if (sig != NULL) nc_memzero(sig, sigbytes);
  if (siglen != NULL) *siglen = 0;
  return NC_ERR;
}

/* ---- range check of s1 and s2 in a secret key, run by every signing function ----
 *
 * skEncode (FIPS 204 Algorithm 24) stores a coefficient c of s1 and s2 as eta - c in 3 bits
 * (eta = 2) or 4 bits (eta = 4), so a stored value above 2*eta is a coefficient below -eta. The
 * encoding has room for such values, and skDecode (Algorithm 25) is specified for trusted
 * input only. The rejection sampling of ML-DSA.Sign hides the secret key only if the
 * coefficients of s1 and s2 are in [-eta, eta] (the bound beta = tau*eta on c*s1 and c*s2
 * depends on it), so a signature made with a key outside that range can leak secret
 * information. Signing therefore refuses such a key. This is the range check alone; the full
 * consistency check of an imported key (t0 and tr against the recomputed public key) is
 * nc_mldsa_<ps>_pk_from_sk.
 *
 * s points to the packed s1 || s2, len bytes. Every stored value is looked at, without a
 * branch and without an index that depends on the key: 2*eta - value is negative exactly for
 * a value that is out of range, and the differences are OR-ed together. Only the final
 * verdict is made public. */
#define NC_MLDSA_SK_S_OFFSET ((size_t)(32 + 32 + 64)) /* rho || K || tr come first */
#define NC_MLDSA_POLYT0_BYTES ((size_t)416)

static int nc_mldsa_sk_range_ok(const uint8_t *s, size_t len, unsigned eta)
{
  uint32_t bad = 0;
  size_t i;
  unsigned j;
  if (eta == 2) {
    /* 3 bits per coefficient: 8 coefficients in 3 bytes, valid values 0..4 */
    for (i = 0; i + 3 <= len; i += 3) {
      uint32_t v = (uint32_t)s[i] | ((uint32_t)s[i + 1] << 8) | ((uint32_t)s[i + 2] << 16);
      for (j = 0; j < 8; j++) bad |= (uint32_t)4 - ((v >> (3 * j)) & 7u);
    }
  } else {
    /* eta = 4, 4 bits per coefficient: 2 coefficients in a byte, valid values 0..8 */
    for (i = 0; i < len; i++) {
      bad |= (uint32_t)8 - ((uint32_t)s[i] & 15u);
      bad |= (uint32_t)8 - ((uint32_t)s[i] >> 4);
    }
  }
  bad >>= 31; /* 1 if any difference was negative */
  /* Public: the verdict "this secret key is malformed". It is the return value of the
   * signing call, which fails for such a key and for no well-formed one. It says nothing
   * about a key that passes: every key made by key generation passes. */
  NC_CT_DECLASSIFY(&bad, sizeof bad);
  return bad == 0;
}

/* eta, k, l of the parameter sets (FIPS 204 Table 1), checked against the key size */
#define NC_MLDSA_44_ETA 2
#define NC_MLDSA_44_K 4
#define NC_MLDSA_44_L 4
#define NC_MLDSA_65_ETA 4
#define NC_MLDSA_65_K 6
#define NC_MLDSA_65_L 5
#define NC_MLDSA_87_ETA 2
#define NC_MLDSA_87_K 8
#define NC_MLDSA_87_L 7
#define NC_MLDSA_POLYETA_BYTES(PS) ((size_t)(NC_MLDSA_##PS##_ETA == 2 ? 96 : 128))
#define NC_MLDSA_S_BYTES(PS) \
  ((size_t)(NC_MLDSA_##PS##_K + NC_MLDSA_##PS##_L) * NC_MLDSA_POLYETA_BYTES(PS))
#define NC_MLDSA_SK_OK(PS) \
  nc_mldsa_sk_range_ok((sk) + NC_MLDSA_SK_S_OFFSET, NC_MLDSA_S_BYTES(PS), NC_MLDSA_##PS##_ETA)
#define NC_MLDSA_ASSERT_SK_LAYOUT(PS)                                                         \
  _Static_assert(NC_MLDSA_SK_S_OFFSET + NC_MLDSA_S_BYTES(PS) +                                \
                         (size_t)NC_MLDSA_##PS##_K * NC_MLDSA_POLYT0_BYTES ==                 \
                     NC_MLDSA_##PS##_SECRETKEYBYTES,                                          \
                 "sk layout");                                                                \
  _Static_assert(NC_MLDSA_S_BYTES(PS) % 3 == 0 || NC_MLDSA_##PS##_ETA == 4, "s1, s2 packing")
NC_MLDSA_ASSERT_SK_LAYOUT(44);
NC_MLDSA_ASSERT_SK_LAYOUT(65);
NC_MLDSA_ASSERT_SK_LAYOUT(87);

/* Failure path of keypair: upstream leaves pk/sk unmodified on RNG failure; wipe them so a
 * caller that ignores the return value never uses a stale or partial key. */
static int nc_mldsa_keypair_fail(uint8_t *pk, size_t pkbytes, uint8_t *sk, size_t skbytes)
{
  if (pk != NULL) nc_memzero(pk, pkbytes);
  if (sk != NULL) nc_memzero(sk, skbytes);
  return NC_ERR;
}

/* ---- portable or native build: decided once per operation ----
 *
 * NC_MLDSA_IMPL(PS, fn) is the upstream function fn of parameter set PS in the build that runs
 * this operation: the native one (nc_mldsa_nat<PS>_<fn>) if it exists and the processor has the
 * features it needs, otherwise the portable one (nc_mldsa_up<PS>_<fn>, compiled above). Each
 * wrapper evaluates it exactly once and makes exactly one upstream call with the result, so an
 * operation never mixes the two builds (docs/CONVENTIONS.md, "CPU features", rule 3). The
 * condition is nc_cpu_has() alone - two atomic loads of the CPU feature word, the same for every
 * caller - and never depends on keys, messages or other data. Both builds compute the same
 * function (FIPS 204); tests/test_mldsa.c compares their outputs on every vector.
 * nc_mldsa_compute_mu below always uses the portable SHAKE256: it hashes public data only. */
#include "nc_mldsa_internal.h" /* NC_MLDSA_HAVE_NATIVE, NC_MLDSA_NATIVE_NEED, the native build */

#if NC_MLDSA_HAVE_NATIVE
#define NC_MLDSA_IMPL(PS, fn) \
  (nc_cpu_has(NC_MLDSA_NATIVE_NEED) ? nc_mldsa_nat##PS##_##fn : nc_mldsa_up##PS##_##fn)
#else
#define NC_MLDSA_IMPL(PS, fn) nc_mldsa_up##PS##_##fn
#endif

int nc_mldsa_internal_native_built(void)
{
  return NC_MLDSA_HAVE_NATIVE;
}

uint32_t nc_mldsa_internal_native_need(void)
{
  return NC_MLDSA_NATIVE_NEED;
}

int nc_mldsa_internal_native_selected(void)
{
  return NC_MLDSA_HAVE_NATIVE && nc_cpu_has(NC_MLDSA_NATIVE_NEED);
}

const char *nc_mldsa_internal_backend_name(void)
{
  if (!nc_mldsa_internal_native_selected()) return "portable C";
#if defined(NC_MLDSA_NATIVE_X86_64)
  return "x86-64 AVX2";
#elif defined(__ARM_FEATURE_SHA3)
  return "AArch64 Neon + SHA3";
#else
  return "AArch64 Neon";
#endif
}

/* All length checks below are on public lengths and happen before any upstream call.
 * Upstream itself rejects ctxlen > 255 (MLD_ERR_INVALID_ARG); the explicit check keeps the
 * contract independent of that. */
#define NC_MLDSA_WRAP(PS)                                                                       \
  int nc_mldsa_##PS##_keypair(uint8_t *pk, uint8_t *sk)                                         \
  {                                                                                             \
    if (pk == NULL || sk == NULL) /* the other output is zeroed (header: keypair zeroizes) */   \
      return nc_mldsa_keypair_fail(pk, NC_MLDSA_##PS##_PUBLICKEYBYTES, sk,                      \
                                   NC_MLDSA_##PS##_SECRETKEYBYTES);                             \
    if (NC_MLDSA_IMPL(PS, keypair)(pk, sk) == 0) return NC_OK;                                  \
    return nc_mldsa_keypair_fail(pk, NC_MLDSA_##PS##_PUBLICKEYBYTES, sk,                        \
                                 NC_MLDSA_##PS##_SECRETKEYBYTES);                               \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_keypair_internal(uint8_t *pk, uint8_t *sk,                                \
                                       const uint8_t xi[NC_MLDSA_SEEDBYTES])                    \
  {                                                                                             \
    if (pk == NULL || sk == NULL || xi == NULL)                                                 \
      return nc_mldsa_keypair_fail(pk, NC_MLDSA_##PS##_PUBLICKEYBYTES, sk,                      \
                                   NC_MLDSA_##PS##_SECRETKEYBYTES);                             \
    if (NC_MLDSA_IMPL(PS, keypair_internal)(pk, sk, xi) == 0) return NC_OK;                     \
    return nc_mldsa_keypair_fail(pk, NC_MLDSA_##PS##_PUBLICKEYBYTES, sk,                        \
                                 NC_MLDSA_##PS##_SECRETKEYBYTES);                               \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_sign_ctx(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,     \
                               const uint8_t *ctx, size_t ctxlen, const uint8_t *sk)            \
  {                                                                                             \
    if (sig == NULL || siglen == NULL || sk == NULL || (m == NULL && mlen != 0) ||              \
        (ctx == NULL && ctxlen != 0) || ctxlen > NC_MLDSA_CTX_MAXBYTES)                         \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    if (!NC_MLDSA_SK_OK(PS)) /* s1 or s2 out of range: refused before anything else */         \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    /* hedged ML-DSA.Sign (FIPS 204 Alg. 2): rnd comes from nc_randombytes() */                 \
    if (NC_MLDSA_IMPL(PS, signature)(sig, m, mlen, ctx, ctxlen, sk) != 0)                       \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    *siglen = NC_MLDSA_##PS##_BYTES;                                                            \
    return NC_OK;                                                                               \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,         \
                           const uint8_t *sk)                                                   \
  {                                                                                             \
    return nc_mldsa_##PS##_sign_ctx(sig, siglen, m, mlen, NULL, 0, sk);                         \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_sign_internal(uint8_t *sig, size_t *siglen, const uint8_t *mprime,        \
                                    size_t mprimelen, const uint8_t rnd[NC_MLDSA_RNDBYTES],     \
                                    const uint8_t *sk)                                          \
  {                                                                                             \
    if (sig == NULL || siglen == NULL || sk == NULL || rnd == NULL ||                           \
        (mprime == NULL && mprimelen != 0))                                                     \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    if (!NC_MLDSA_SK_OK(PS)) /* s1 or s2 out of range: refused before anything else */         \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    /* ML-DSA.Sign_internal (FIPS 204 Alg. 7) on the caller-formatted M' */                     \
    if (NC_MLDSA_IMPL(PS, signature_internal)(sig, mprime, mprimelen, NULL, 0, rnd, sk,         \
                                              0) != 0)                                          \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    *siglen = NC_MLDSA_##PS##_BYTES;                                                            \
    return NC_OK;                                                                               \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *m,           \
                                 size_t mlen, const uint8_t *ctx, size_t ctxlen,                \
                                 const uint8_t *pk)                                             \
  {                                                                                             \
    /* FIPS 204 Section 3.6.2: reject signatures of the wrong length */                         \
    if (sig == NULL || pk == NULL || siglen != NC_MLDSA_##PS##_BYTES ||                         \
        (m == NULL && mlen != 0) || (ctx == NULL && ctxlen != 0) ||                             \
        ctxlen > NC_MLDSA_CTX_MAXBYTES)                                                         \
      return NC_ERR;                                                                            \
    return NC_MLDSA_IMPL(PS, verify)(sig, m, mlen, ctx, ctxlen, pk) == 0 ? NC_OK : NC_ERR;      \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,  \
                             const uint8_t *pk)                                                 \
  {                                                                                             \
    return nc_mldsa_##PS##_verify_ctx(sig, siglen, m, mlen, NULL, 0, pk);                       \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_verify_internal(const uint8_t *sig, size_t siglen, const uint8_t *mprime, \
                                      size_t mprimelen, const uint8_t *pk)                      \
  {                                                                                             \
    if (sig == NULL || pk == NULL || siglen != NC_MLDSA_##PS##_BYTES ||                         \
        (mprime == NULL && mprimelen != 0))                                                     \
      return NC_ERR;                                                                            \
    return NC_MLDSA_IMPL(PS, verify_internal)(sig, mprime, mprimelen, NULL, 0, pk, 0) == 0      \
               ? NC_OK                                                                          \
               : NC_ERR;                                                                        \
  }

NC_MLDSA_WRAP(44)
NC_MLDSA_WRAP(65)
NC_MLDSA_WRAP(87)

/* ---- deterministic signing, HashML-DSA, external mu, secret-key validation ---- */

_Static_assert(NC_MLDSA_MUBYTES == MLDSA_CRHBYTES, "mu size");
_Static_assert(NC_MLDSA_PH_SHA2_224 == MLD_PREHASH_SHA2_224 &&
               NC_MLDSA_PH_SHA2_256 == MLD_PREHASH_SHA2_256 &&
               NC_MLDSA_PH_SHA2_384 == MLD_PREHASH_SHA2_384 &&
               NC_MLDSA_PH_SHA2_512 == MLD_PREHASH_SHA2_512 &&
               NC_MLDSA_PH_SHA2_512_224 == MLD_PREHASH_SHA2_512_224 &&
               NC_MLDSA_PH_SHA2_512_256 == MLD_PREHASH_SHA2_512_256 &&
               NC_MLDSA_PH_SHA3_224 == MLD_PREHASH_SHA3_224 &&
               NC_MLDSA_PH_SHA3_256 == MLD_PREHASH_SHA3_256 &&
               NC_MLDSA_PH_SHA3_384 == MLD_PREHASH_SHA3_384 &&
               NC_MLDSA_PH_SHA3_512 == MLD_PREHASH_SHA3_512 &&
               NC_MLDSA_PH_SHAKE_128 == MLD_PREHASH_SHAKE_128 &&
               NC_MLDSA_PH_SHAKE_256 == MLD_PREHASH_SHAKE_256,
               "pre-hash identifiers");

/* Output length in bytes of a HashML-DSA pre-hash function, 0 for an unknown identifier.
 * (Upstream checks this again; the explicit check keeps MLD_PREHASH_NONE and unknown
 * values away from it.) */
static size_t nc_mldsa_ph_len(int hashalg)
{
  switch (hashalg) {
  case NC_MLDSA_PH_SHA2_224: case NC_MLDSA_PH_SHA2_512_224: case NC_MLDSA_PH_SHA3_224:
    return 28;
  case NC_MLDSA_PH_SHA2_256: case NC_MLDSA_PH_SHA2_512_256: case NC_MLDSA_PH_SHA3_256:
  case NC_MLDSA_PH_SHAKE_128:
    return 32;
  case NC_MLDSA_PH_SHA2_384: case NC_MLDSA_PH_SHA3_384:
    return 48;
  case NC_MLDSA_PH_SHA2_512: case NC_MLDSA_PH_SHA3_512: case NC_MLDSA_PH_SHAKE_256:
    return 64;
  default:
    return 0;
  }
}

/* rnd for a signing call: 0^32 for the deterministic variant (FIPS 204 Algorithm 2 line 7),
 * otherwise 32 fresh bytes; an RNG failure is reported and rnd is left all-zero but unused. */
static int nc_mldsa_get_rnd(uint8_t rnd[NC_MLDSA_RNDBYTES], int hedged)
{
  nc_memzero(rnd, NC_MLDSA_RNDBYTES);
  if (!hedged) return NC_OK;
  if (nc_randombytes(rnd, NC_MLDSA_RNDBYTES) != NC_OK) {
    nc_memzero(rnd, NC_MLDSA_RNDBYTES);
    return NC_ERR;
  }
  return NC_OK;
}

/* SHAKE256 of the level-independent upstream code (static, namespace prefix nc_mldsa_up). */
#define nc_mldsa_shake256ctx mld_shake256ctx
#define nc_mldsa_shake256_init nc_mldsa_up_shake256_init
#define nc_mldsa_shake256_absorb nc_mldsa_up_shake256_absorb
#define nc_mldsa_shake256_finalize nc_mldsa_up_shake256_finalize
#define nc_mldsa_shake256_squeeze nc_mldsa_up_shake256_squeeze
#define nc_mldsa_shake256_release nc_mldsa_up_shake256_release

/* mu = H(H(pk, 64) || 0x00 || ctxlen || ctx || M, 64): FIPS 204 Algorithm 7 line 6 with
 * tr = H(pk, 64) (Algorithm 6 line 9) and the M' of Algorithm 2 line 10. Public data only. */
static int nc_mldsa_compute_mu(uint8_t mu[NC_MLDSA_MUBYTES], const uint8_t *m, size_t mlen,
                               const uint8_t *ctx, size_t ctxlen, const uint8_t *pk,
                               size_t pkbytes)
{
  nc_mldsa_shake256ctx st;
  uint8_t tr[64], pre[2];
  if (mu == NULL) return NC_ERR;
  if (pk == NULL || (m == NULL && mlen != 0) || (ctx == NULL && ctxlen != 0) ||
      ctxlen > NC_MLDSA_CTX_MAXBYTES) {
    nc_memzero(mu, NC_MLDSA_MUBYTES);
    return NC_ERR;
  }
  nc_mldsa_shake256_init(&st);
  nc_mldsa_shake256_absorb(&st, pk, pkbytes);
  nc_mldsa_shake256_finalize(&st);
  nc_mldsa_shake256_squeeze(tr, sizeof tr, &st);
  nc_mldsa_shake256_release(&st);
  pre[0] = 0;
  pre[1] = (uint8_t)ctxlen;
  nc_mldsa_shake256_init(&st);
  nc_mldsa_shake256_absorb(&st, tr, sizeof tr);
  nc_mldsa_shake256_absorb(&st, pre, sizeof pre);
  if (ctxlen != 0) nc_mldsa_shake256_absorb(&st, ctx, ctxlen);
  if (mlen != 0) nc_mldsa_shake256_absorb(&st, m, mlen);
  nc_mldsa_shake256_finalize(&st);
  nc_mldsa_shake256_squeeze(mu, NC_MLDSA_MUBYTES, &st);
  nc_mldsa_shake256_release(&st);
  return NC_OK;
}

#define NC_MLDSA_WRAP_EXT(PS)                                                                   \
  int nc_mldsa_##PS##_sign_ctx_deterministic(uint8_t *sig, size_t *siglen, const uint8_t *m,    \
                                             size_t mlen, const uint8_t *ctx, size_t ctxlen,    \
                                             const uint8_t *sk)                                 \
  {                                                                                             \
    static const uint8_t zero_rnd[NC_MLDSA_RNDBYTES] = {0};                                     \
    uint8_t pre[2 + NC_MLDSA_CTX_MAXBYTES];                                                     \
    if (sig == NULL || siglen == NULL || sk == NULL || (m == NULL && mlen != 0) ||              \
        (ctx == NULL && ctxlen != 0) || ctxlen > NC_MLDSA_CTX_MAXBYTES)                         \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    if (!NC_MLDSA_SK_OK(PS)) /* s1 or s2 out of range: refused before anything else */         \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    /* M' = 0x00 || ctxlen || ctx || M, passed as prefix + message */                           \
    pre[0] = 0;                                                                                 \
    pre[1] = (uint8_t)ctxlen;                                                                   \
    if (ctxlen != 0) memcpy(pre + 2, ctx, ctxlen);                                              \
    if (NC_MLDSA_IMPL(PS, signature_internal)(sig, m, mlen, pre, 2 + ctxlen, zero_rnd, sk,      \
                                             0) != 0)                                           \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    *siglen = NC_MLDSA_##PS##_BYTES;                                                            \
    return NC_OK;                                                                               \
  }                                                                                             \
                                                                                                \
  static int nc_mldsa_##PS##_hash_sign_any(uint8_t *sig, size_t *siglen, const uint8_t *ph,     \
                                           size_t phlen, const uint8_t *ctx, size_t ctxlen,     \
                                           int hashalg, const uint8_t *sk, int hedged)          \
  {                                                                                             \
    uint8_t rnd[NC_MLDSA_RNDBYTES];                                                             \
    int r;                                                                                      \
    if (sig == NULL || siglen == NULL || sk == NULL || ph == NULL ||                            \
        (ctx == NULL && ctxlen != 0) || ctxlen > NC_MLDSA_CTX_MAXBYTES ||                       \
        nc_mldsa_ph_len(hashalg) == 0 || phlen != nc_mldsa_ph_len(hashalg))                     \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    if (!NC_MLDSA_SK_OK(PS)) /* s1 or s2 out of range: refused before anything else */         \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    if (nc_mldsa_get_rnd(rnd, hedged) != NC_OK)                                                 \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    /* HashML-DSA.Sign (FIPS 204 Alg. 4): M' = 0x01 || ctxlen || ctx || OID || PH(M) */         \
    r = NC_MLDSA_IMPL(PS, signature_pre_hash_internal)(sig, ph, phlen, ctx, ctxlen, rnd, sk,    \
                                                      hashalg);                                 \
    nc_memzero(rnd, sizeof rnd);                                                                \
    if (r != 0) return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                  \
    *siglen = NC_MLDSA_##PS##_BYTES;                                                            \
    return NC_OK;                                                                               \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_hash_sign_digest(uint8_t *sig, size_t *siglen, const uint8_t *ph,         \
                                       size_t phlen, const uint8_t *ctx, size_t ctxlen,         \
                                       int hashalg, const uint8_t *sk)                          \
  {                                                                                             \
    return nc_mldsa_##PS##_hash_sign_any(sig, siglen, ph, phlen, ctx, ctxlen, hashalg, sk, 1);  \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_hash_sign_digest_deterministic(uint8_t *sig, size_t *siglen,              \
                                                     const uint8_t *ph, size_t phlen,           \
                                                     const uint8_t *ctx, size_t ctxlen,         \
                                                     int hashalg, const uint8_t *sk)            \
  {                                                                                             \
    return nc_mldsa_##PS##_hash_sign_any(sig, siglen, ph, phlen, ctx, ctxlen, hashalg, sk, 0);  \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_hash_verify_digest(const uint8_t *sig, size_t siglen, const uint8_t *ph,  \
                                         size_t phlen, const uint8_t *ctx, size_t ctxlen,       \
                                         int hashalg, const uint8_t *pk)                        \
  {                                                                                             \
    if (sig == NULL || pk == NULL || ph == NULL || siglen != NC_MLDSA_##PS##_BYTES ||           \
        (ctx == NULL && ctxlen != 0) || ctxlen > NC_MLDSA_CTX_MAXBYTES ||                       \
        nc_mldsa_ph_len(hashalg) == 0 || phlen != nc_mldsa_ph_len(hashalg))                     \
      return NC_ERR;                                                                            \
    return NC_MLDSA_IMPL(PS, verify_pre_hash_internal)(sig, ph, phlen, ctx, ctxlen, pk,         \
                                                      hashalg) == 0                             \
               ? NC_OK                                                                          \
               : NC_ERR;                                                                        \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_compute_mu(uint8_t mu[NC_MLDSA_MUBYTES], const uint8_t *m, size_t mlen,   \
                                 const uint8_t *ctx, size_t ctxlen, const uint8_t *pk)          \
  {                                                                                             \
    return nc_mldsa_compute_mu(mu, m, mlen, ctx, ctxlen, pk, NC_MLDSA_##PS##_PUBLICKEYBYTES);   \
  }                                                                                             \
                                                                                                \
  static int nc_mldsa_##PS##_sign_extmu_any(uint8_t *sig, size_t *siglen, const uint8_t *mu,    \
                                            const uint8_t *sk, int hedged)                      \
  {                                                                                             \
    uint8_t rnd[NC_MLDSA_RNDBYTES];                                                             \
    int r;                                                                                      \
    if (sig == NULL || siglen == NULL || sk == NULL || mu == NULL)                              \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    if (!NC_MLDSA_SK_OK(PS)) /* s1 or s2 out of range: refused before anything else */         \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    if (nc_mldsa_get_rnd(rnd, hedged) != NC_OK)                                                 \
      return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                            \
    /* ML-DSA.Sign_internal with line 6 (mu) done by the caller */                              \
    r = NC_MLDSA_IMPL(PS, signature_internal)(sig, mu, NC_MLDSA_MUBYTES, NULL, 0, rnd, sk, 1);  \
    nc_memzero(rnd, sizeof rnd);                                                                \
    if (r != 0) return nc_mldsa_sign_fail(sig, NC_MLDSA_##PS##_BYTES, siglen);                  \
    *siglen = NC_MLDSA_##PS##_BYTES;                                                            \
    return NC_OK;                                                                               \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_sign_extmu(uint8_t *sig, size_t *siglen,                                  \
                                 const uint8_t mu[NC_MLDSA_MUBYTES], const uint8_t *sk)         \
  {                                                                                             \
    return nc_mldsa_##PS##_sign_extmu_any(sig, siglen, mu, sk, 1);                              \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_sign_extmu_deterministic(uint8_t *sig, size_t *siglen,                    \
                                               const uint8_t mu[NC_MLDSA_MUBYTES],              \
                                               const uint8_t *sk)                               \
  {                                                                                             \
    return nc_mldsa_##PS##_sign_extmu_any(sig, siglen, mu, sk, 0);                              \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_verify_extmu(const uint8_t *sig, size_t siglen,                           \
                                   const uint8_t mu[NC_MLDSA_MUBYTES], const uint8_t *pk)       \
  {                                                                                             \
    if (sig == NULL || pk == NULL || mu == NULL || siglen != NC_MLDSA_##PS##_BYTES)             \
      return NC_ERR;                                                                            \
    return NC_MLDSA_IMPL(PS, verify_extmu)(sig, mu, pk) == 0 ? NC_OK : NC_ERR;                  \
  }                                                                                             \
                                                                                                \
  int nc_mldsa_##PS##_pk_from_sk(uint8_t *pk, const uint8_t *sk)                                \
  {                                                                                             \
    if (pk == NULL) return NC_ERR;                                                              \
    if (sk == NULL || NC_MLDSA_IMPL(PS, pk_from_sk)(pk, sk) != 0) {                             \
      nc_memzero(pk, NC_MLDSA_##PS##_PUBLICKEYBYTES);                                           \
      return NC_ERR;                                                                            \
    }                                                                                           \
    return NC_OK;                                                                               \
  }

NC_MLDSA_WRAP_EXT(44)
NC_MLDSA_WRAP_EXT(65)
NC_MLDSA_WRAP_EXT(87)
