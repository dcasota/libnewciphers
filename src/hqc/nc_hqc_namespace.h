/* libnewciphers - private symbol namespacing for the vendored HQC reference code.
 * Force-included into every HQC translation unit.
 *   - parameter-set dependent code is compiled once per level with
 *     -DNC_HQC_LEVEL=<1|3|5>; its symbols become nc_hqc_<level>_<name>
 *   - parameter-independent code (FIPS 202, memset_volatile) gets nc_hqc_<name>
 *   - upstream randombytes() is routed to nc_randombytes() from nc_common.h */
#ifndef NC_HQC_NAMESPACE_H
#define NC_HQC_NAMESPACE_H

#define NC_HQC_CAT_(a, b, c) a##b##_##c
#define NC_HQC_CAT(a, b, c) NC_HQC_CAT_(a, b, c)
#define NC_HQC_NS(x) NC_HQC_CAT(nc_hqc_, NC_HQC_LEVEL, x)

/* RNG */
#define randombytes nc_randombytes

/* parameter-independent */
#define memset_volatile nc_hqc_memset_volatile
#define sha3_256 nc_hqc_sha3_256
#define sha3_256_inc_absorb nc_hqc_sha3_256_inc_absorb
#define sha3_256_inc_finalize nc_hqc_sha3_256_inc_finalize
#define sha3_256_inc_init nc_hqc_sha3_256_inc_init
#define sha3_256_inc_ctx_clone nc_hqc_sha3_256_inc_ctx_clone
#define sha3_256_inc_ctx_release nc_hqc_sha3_256_inc_ctx_release
#define sha3_384 nc_hqc_sha3_384
#define sha3_384_inc_absorb nc_hqc_sha3_384_inc_absorb
#define sha3_384_inc_finalize nc_hqc_sha3_384_inc_finalize
#define sha3_384_inc_init nc_hqc_sha3_384_inc_init
#define sha3_512 nc_hqc_sha3_512
#define sha3_512_inc_absorb nc_hqc_sha3_512_inc_absorb
#define sha3_512_inc_finalize nc_hqc_sha3_512_inc_finalize
#define sha3_512_inc_init nc_hqc_sha3_512_inc_init
#define shake128 nc_hqc_shake128
#define shake128_absorb nc_hqc_shake128_absorb
#define shake128_inc_absorb nc_hqc_shake128_inc_absorb
#define shake128_inc_finalize nc_hqc_shake128_inc_finalize
#define shake128_inc_init nc_hqc_shake128_inc_init
#define shake128_inc_squeeze nc_hqc_shake128_inc_squeeze
#define shake128_squeezeblocks nc_hqc_shake128_squeezeblocks
#define shake256 nc_hqc_shake256
#define shake256_absorb nc_hqc_shake256_absorb
#define shake256_inc_absorb nc_hqc_shake256_inc_absorb
#define shake256_inc_finalize nc_hqc_shake256_inc_finalize
#define shake256_inc_init nc_hqc_shake256_inc_init
#define shake256_inc_squeeze nc_hqc_shake256_inc_squeeze
#define shake256_squeezeblocks nc_hqc_shake256_squeezeblocks

/* parameter-set dependent */
#define code_decode NC_HQC_NS(code_decode)
#define code_encode NC_HQC_NS(code_encode)
#define compute_generator_poly NC_HQC_NS(compute_generator_poly)
#define encode NC_HQC_NS(encode)
#define expand_and_sum NC_HQC_NS(expand_and_sum)
#define find_peaks NC_HQC_NS(find_peaks)
#define gf_carryless_mul NC_HQC_NS(gf_carryless_mul)
#define gf_generate NC_HQC_NS(gf_generate)
#define gf_inverse NC_HQC_NS(gf_inverse)
#define gf_mul NC_HQC_NS(gf_mul)
#define gf_square NC_HQC_NS(gf_square)
#define hadamard NC_HQC_NS(hadamard)
#define hash_g NC_HQC_NS(hash_g)
#define hash_h NC_HQC_NS(hash_h)
#define hash_i NC_HQC_NS(hash_i)
#define hash_j NC_HQC_NS(hash_j)
#define hqc_c_kem_from_string NC_HQC_NS(hqc_c_kem_from_string)
#define hqc_c_kem_to_string NC_HQC_NS(hqc_c_kem_to_string)
#define hqc_dk_pke_from_string NC_HQC_NS(hqc_dk_pke_from_string)
#define hqc_ek_pke_from_string NC_HQC_NS(hqc_ek_pke_from_string)
#define hqc_kem_decaps NC_HQC_NS(hqc_kem_decaps)
#define hqc_kem_encaps NC_HQC_NS(hqc_kem_encaps)
#define hqc_kem_keygen NC_HQC_NS(hqc_kem_keygen)
#define hqc_pke_decrypt NC_HQC_NS(hqc_pke_decrypt)
#define hqc_pke_encrypt NC_HQC_NS(hqc_pke_encrypt)
#define hqc_pke_keygen NC_HQC_NS(hqc_pke_keygen)
#define reed_muller_decode NC_HQC_NS(reed_muller_decode)
#define reed_muller_encode NC_HQC_NS(reed_muller_encode)
#define reed_solomon_decode NC_HQC_NS(reed_solomon_decode)
#define reed_solomon_encode NC_HQC_NS(reed_solomon_encode)
#define vect_add NC_HQC_NS(vect_add)
#define vect_compare NC_HQC_NS(vect_compare)
#define vect_generate_random_supports1 NC_HQC_NS(vect_generate_random_supports1)
#define vect_generate_random_support2 NC_HQC_NS(vect_generate_random_support2)
#define vect_mul NC_HQC_NS(vect_mul)
#define vect_sample_fixed_weight1 NC_HQC_NS(vect_sample_fixed_weight1)
#define vect_sample_fixed_weight1_pair NC_HQC_NS(vect_sample_fixed_weight1_pair)
#define vect_sample_fixed_weight2 NC_HQC_NS(vect_sample_fixed_weight2)
#define vect_set_random NC_HQC_NS(vect_set_random)
#define vect_truncate NC_HQC_NS(vect_truncate)
#define vect_write_support_to_vector NC_HQC_NS(vect_write_support_to_vector)
#define xof_get_bytes NC_HQC_NS(xof_get_bytes)
#define xof_init NC_HQC_NS(xof_init)
#define xof_init_dom_sep NC_HQC_NS(xof_init_dom_sep)

#endif
