/* libnewciphers - SQIsign private namespace header (force-included into every library object).
 *
 * Upstream's include/sqisign_namespace.h (patched: prefix nc_sqisign_) maps most symbols to
 * nc_sqisign_<variant>_ref_<name>, and SQISIGN_NAMESPACE_GENERIC_AS_VARIANT makes "generic"
 * symbols variant-specific too. The symbols below are not covered by upstream's header
 * (common/generic: Keccak/SHAKE, PRNG, randombytes); they are mapped here the same way. */
#ifndef NC_SQISIGN_NAMESPACE_H
#define NC_SQISIGN_NAMESPACE_H

#define NC_SQ_JOIN_(v, s) nc_sqisign_##v##_ref_##s
#define NC_SQ_JOIN(v, s) NC_SQ_JOIN_(v, s)
#define NC_SQ_NS(s) NC_SQ_JOIN(SQISIGN_VARIANT, s)

#define randombytes        NC_SQ_NS(randombytes)
#define randombytes_init   NC_SQ_NS(randombytes_init)
#define randombytes_select NC_SQ_NS(randombytes_select)

/* common/generic/fips202.c and tools.c */
#define TAC                            NC_SQ_NS(TAC)
#define TOC                            NC_SQ_NS(TOC)
#define TOC_clock                      NC_SQ_NS(TOC_clock)
#define clock_print                    NC_SQ_NS(clock_print)
#define clock_to_time                  NC_SQ_NS(clock_to_time)
#define dclock                         NC_SQ_NS(dclock)
#define sha3_256                       NC_SQ_NS(sha3_256)
#define sha3_256_inc_absorb            NC_SQ_NS(sha3_256_inc_absorb)
#define sha3_256_inc_ctx_clone         NC_SQ_NS(sha3_256_inc_ctx_clone)
#define sha3_256_inc_ctx_release       NC_SQ_NS(sha3_256_inc_ctx_release)
#define sha3_256_inc_finalize          NC_SQ_NS(sha3_256_inc_finalize)
#define sha3_256_inc_init              NC_SQ_NS(sha3_256_inc_init)
#define sha3_384                       NC_SQ_NS(sha3_384)
#define sha3_384_inc_absorb            NC_SQ_NS(sha3_384_inc_absorb)
#define sha3_384_inc_ctx_clone         NC_SQ_NS(sha3_384_inc_ctx_clone)
#define sha3_384_inc_ctx_release       NC_SQ_NS(sha3_384_inc_ctx_release)
#define sha3_384_inc_finalize          NC_SQ_NS(sha3_384_inc_finalize)
#define sha3_384_inc_init              NC_SQ_NS(sha3_384_inc_init)
#define sha3_512                       NC_SQ_NS(sha3_512)
#define sha3_512_inc_absorb            NC_SQ_NS(sha3_512_inc_absorb)
#define sha3_512_inc_ctx_clone         NC_SQ_NS(sha3_512_inc_ctx_clone)
#define sha3_512_inc_ctx_release       NC_SQ_NS(sha3_512_inc_ctx_release)
#define sha3_512_inc_finalize          NC_SQ_NS(sha3_512_inc_finalize)
#define sha3_512_inc_init              NC_SQ_NS(sha3_512_inc_init)
#define shake128                       NC_SQ_NS(shake128)
#define shake128_absorb                NC_SQ_NS(shake128_absorb)
#define shake128_ctx_clone             NC_SQ_NS(shake128_ctx_clone)
#define shake128_ctx_release           NC_SQ_NS(shake128_ctx_release)
#define shake128_inc_absorb            NC_SQ_NS(shake128_inc_absorb)
#define shake128_inc_ctx_clone         NC_SQ_NS(shake128_inc_ctx_clone)
#define shake128_inc_ctx_release       NC_SQ_NS(shake128_inc_ctx_release)
#define shake128_inc_finalize          NC_SQ_NS(shake128_inc_finalize)
#define shake128_inc_init              NC_SQ_NS(shake128_inc_init)
#define shake128_inc_squeeze           NC_SQ_NS(shake128_inc_squeeze)
#define shake128_squeezeblocks         NC_SQ_NS(shake128_squeezeblocks)
#define shake256                       NC_SQ_NS(shake256)
#define shake256_absorb                NC_SQ_NS(shake256_absorb)
#define shake256_ctx_clone             NC_SQ_NS(shake256_ctx_clone)
#define shake256_ctx_release           NC_SQ_NS(shake256_ctx_release)
#define shake256_inc_absorb            NC_SQ_NS(shake256_inc_absorb)
#define shake256_inc_ctx_clone         NC_SQ_NS(shake256_inc_ctx_clone)
#define shake256_inc_ctx_release       NC_SQ_NS(shake256_inc_ctx_release)
#define shake256_inc_ctx_reset         NC_SQ_NS(shake256_inc_ctx_reset)
#define shake256_inc_finalize          NC_SQ_NS(shake256_inc_finalize)
#define shake256_inc_init              NC_SQ_NS(shake256_inc_init)
#define shake256_inc_squeeze           NC_SQ_NS(shake256_inc_squeeze)
#define shake256_squeezeblocks         NC_SQ_NS(shake256_squeezeblocks)
#define tac                            NC_SQ_NS(tac)
#define tic                            NC_SQ_NS(tic)
#define toc                            NC_SQ_NS(toc)

#endif
