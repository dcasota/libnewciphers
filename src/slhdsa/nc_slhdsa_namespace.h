/* libnewciphers - SLH-DSA private namespace header (force-included into every upstream object).
 * Renames every non-static upstream symbol to nc_slhdsa_* so the SHA-2 / SHA-3 / Keccak code of
 * slhdsa-c cannot clash with other schemes linked into the same binary. */
#ifndef NC_SLHDSA_NAMESPACE_H
#define NC_SLHDSA_NAMESPACE_H

/* zeroization: upstream's slh_zeroize() -> nc_memzero() (SLH_CONFIG_CUSTOM_ZEROIZE) */
#define slh_zeroize nc_memzero

/* sha2_256.c */
#define sha2_224 nc_slhdsa_sha2_224
#define sha2_224_init nc_slhdsa_sha2_224_init
#define sha2_256 nc_slhdsa_sha2_256
#define sha2_256_compress nc_slhdsa_sha2_256_compress
#define sha2_256_copy nc_slhdsa_sha2_256_copy
#define sha2_256_final_len nc_slhdsa_sha2_256_final_len
#define sha2_256_final_pad nc_slhdsa_sha2_256_final_pad
#define sha2_256_init nc_slhdsa_sha2_256_init
#define sha2_256_update nc_slhdsa_sha2_256_update
/* sha2_512.c */
#define sha2_384 nc_slhdsa_sha2_384
#define sha2_384_init nc_slhdsa_sha2_384_init
#define sha2_512 nc_slhdsa_sha2_512
#define sha2_512_224 nc_slhdsa_sha2_512_224
#define sha2_512_224_init nc_slhdsa_sha2_512_224_init
#define sha2_512_256 nc_slhdsa_sha2_512_256
#define sha2_512_256_init nc_slhdsa_sha2_512_256_init
#define sha2_512_compress nc_slhdsa_sha2_512_compress
#define sha2_512_copy nc_slhdsa_sha2_512_copy
#define sha2_512_final_len nc_slhdsa_sha2_512_final_len
#define sha2_512_final_pad nc_slhdsa_sha2_512_final_pad
#define sha2_512_init nc_slhdsa_sha2_512_init
#define sha2_512_update nc_slhdsa_sha2_512_update
/* sha3_api.c / sha3_f1600.c */
#define sha3 nc_slhdsa_sha3
#define sha3_final nc_slhdsa_sha3_final
#define sha3_init nc_slhdsa_sha3_init
#define sha3_update nc_slhdsa_sha3_update
#define shake nc_slhdsa_shake
#define shake_out nc_slhdsa_shake_out
#define keccak_f1600 nc_slhdsa_keccak_f1600
#define keccak_f1600_extract_bytes nc_slhdsa_keccak_f1600_extract_bytes
#define keccak_f1600_xor_bytes nc_slhdsa_keccak_f1600_xor_bytes
/* slh_dsa.c */
#define slh_alg_id nc_slhdsa_slh_alg_id
#define slh_keygen nc_slhdsa_slh_keygen
#define slh_keygen_internal nc_slhdsa_slh_keygen_internal
#define slh_pk_sz nc_slhdsa_slh_pk_sz
#define slh_sig_sz nc_slhdsa_slh_sig_sz
#define slh_sign nc_slhdsa_slh_sign
#define slh_sign_internal nc_slhdsa_slh_sign_internal
#define slh_sk_sz nc_slhdsa_slh_sk_sz
#define slh_verify nc_slhdsa_slh_verify
#define slh_verify_internal nc_slhdsa_slh_verify_internal
#define slh_do_sign nc_slhdsa_slh_do_sign
/* slh_prehash.c */
#define hash_slh_sign nc_slhdsa_hash_slh_sign
#define hash_slh_verify nc_slhdsa_hash_slh_verify
/* parameter-set descriptors (slh_sha2.c / slh_shake.c) */
#define slh_dsa_sha2_128s nc_slhdsa_prm_sha2_128s
#define slh_dsa_sha2_128f nc_slhdsa_prm_sha2_128f
#define slh_dsa_sha2_192s nc_slhdsa_prm_sha2_192s
#define slh_dsa_sha2_192f nc_slhdsa_prm_sha2_192f
#define slh_dsa_sha2_256s nc_slhdsa_prm_sha2_256s
#define slh_dsa_sha2_256f nc_slhdsa_prm_sha2_256f
#define slh_dsa_shake_128s nc_slhdsa_prm_shake_128s
#define slh_dsa_shake_128f nc_slhdsa_prm_shake_128f
#define slh_dsa_shake_192s nc_slhdsa_prm_shake_192s
#define slh_dsa_shake_192f nc_slhdsa_prm_shake_192f
#define slh_dsa_shake_256s nc_slhdsa_prm_shake_256s
#define slh_dsa_shake_256f nc_slhdsa_prm_shake_256f

#endif
