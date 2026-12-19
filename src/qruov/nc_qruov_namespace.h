/* libnewciphers - QR-UOV private namespace header (force-included into every QR-UOV object).
 * Parameter-dependent code is compiled once per parameter set with NC_QRUOV_PS=<ps>
 * (e.g. 1q127l3_aes) and gets the prefix nc_qruov_<ps>_; parameter-independent primitives
 * (SHAKE, AES-128-CTR, randombytes) are compiled once with the prefix nc_qruov_. */
#ifndef NC_QRUOV_NAMESPACE_H
#define NC_QRUOV_NAMESPACE_H

#define NC_QRUOV_PORTABLE_PRIM 1

#define NC_QRUOV_CAT4_(a, b, c, d) a##b##c##d
#define NC_QRUOV_CAT4(a, b, c, d) NC_QRUOV_CAT4_(a, b, c, d)
#define NC_QRUOV_NS(s) NC_QRUOV_CAT4(nc_qruov_, NC_QRUOV_PS, _, s)

/* --- shared primitives (src/qruov/portable) --- */
#define shake256_init         nc_qruov_shake256_init
#define shake256_reset        nc_qruov_shake256_reset
#define shake256_update       nc_qruov_shake256_update
#define shake256_digestfinal  nc_qruov_shake256_digestfinal
#define shake256_squeeze      nc_qruov_shake256_squeeze
#define shake256_free         nc_qruov_shake256_free
#define shake128_init         nc_qruov_shake128_init
#define shake128_update       nc_qruov_shake128_update
#define shake128_digestfinal  nc_qruov_shake128_digestfinal
#define shake128_free         nc_qruov_shake128_free
#define aes128ctr_init        nc_qruov_aes128ctr_init
#define aes128ctr_stream      nc_qruov_aes128ctr_stream
#define aes128ctr_free        nc_qruov_aes128ctr_free
#define aes128_keyschedule_ffs_lut    nc_qruov_aes128_keyschedule_ffs_lut
#define aes128_encrypt_ffs            nc_qruov_aes128_encrypt_ffs
#define aes128_4r_keyschedule_ffs_lut nc_qruov_aes128_4r_keyschedule_ffs_lut
#define aes128_4r_encrypt_ffs         nc_qruov_aes128_4r_encrypt_ffs
#define randombytes           nc_qruov_randombytes_
#define randombytes_init      nc_qruov_randombytes_init_unused
#define seedexpander_init     nc_qruov_seedexpander_init_unused
#define seedexpander          nc_qruov_seedexpander_unused
#define AES256_CTR_DRBG_Update nc_qruov_AES256_CTR_DRBG_Update_unused

/* --- per-parameter-set code (upstream/src) --- */
#define crypto_sign_keypair NC_QRUOV_NS(crypto_sign_keypair)
#define crypto_sign         NC_QRUOV_NS(crypto_sign)
#define crypto_sign_open    NC_QRUOV_NS(crypto_sign_open)
#define qruov_init          NC_QRUOV_NS(qruov_init)
#define qruov_keygen        NC_QRUOV_NS(qruov_keygen)
#define qruov_sign          NC_QRUOV_NS(qruov_sign)
#define qruov_verify        NC_QRUOV_NS(qruov_verify)
#define qruov_common_sig_s           NC_QRUOV_NS(qruov_common_sig_s)
#define qruov_common_is_canonical_s  NC_QRUOV_NS(qruov_common_is_canonical_s)
#define qruov_common_canonicalize_s  NC_QRUOV_NS(qruov_common_canonicalize_s)
#define qruov_common_sign_solve_oil  NC_QRUOV_NS(qruov_common_sign_solve_oil)
#define qruov_common_sign_scalar     NC_QRUOV_NS(qruov_common_sign_scalar)
#define linsys_lu_decompose               NC_QRUOV_NS(linsys_lu_decompose)
#define linsys_check_consistency          NC_QRUOV_NS(linsys_check_consistency)
#define linsys_prepare_consistency        NC_QRUOV_NS(linsys_prepare_consistency)
#define linsys_check_prepared_consistency NC_QRUOV_NS(linsys_check_prepared_consistency)
#define linsys_sample_solution            NC_QRUOV_NS(linsys_sample_solution)
#define rejection_sample             NC_QRUOV_NS(rejection_sample)
#define rejection_sample_secret      NC_QRUOV_NS(rejection_sample_secret)
#define qruov_ws_alloc               NC_QRUOV_NS(qruov_ws_alloc)
#define qruov_ws_free                NC_QRUOV_NS(qruov_ws_free)
#define compute_mu_and_hash          NC_QRUOV_NS(compute_mu_and_hash)
#define compute_mu                   NC_QRUOV_NS(compute_mu)
#define compute_hash                 NC_QRUOV_NS(compute_hash)
#define prepare_seed_pk_from_seed    NC_QRUOV_NS(prepare_seed_pk_from_seed)
#define prepare_sd_from_seed         NC_QRUOV_NS(prepare_sd_from_seed)
#define prepare_sdt_from_sd          NC_QRUOV_NS(prepare_sdt_from_sd)
#define prepare_y_from_seed          NC_QRUOV_NS(prepare_y_from_seed)
#define prepare_sol_from_seed        NC_QRUOV_NS(prepare_sol_from_seed)
#define prepare_sdt_from_seed        NC_QRUOV_NS(prepare_sdt_from_seed)
#define prepare_pi1_raw_from_prg     NC_QRUOV_NS(prepare_pi1_raw_from_prg)
#define prepare_pi2_raw_from_prg     NC_QRUOV_NS(prepare_pi2_raw_from_prg)
#define prepare_pi1_coeffs_from_prg  NC_QRUOV_NS(prepare_pi1_coeffs_from_prg)
#define prepare_pi2_coeffs_from_prg  NC_QRUOV_NS(prepare_pi2_coeffs_from_prg)
#define prepare_pi1_from_prg         NC_QRUOV_NS(prepare_pi1_from_prg)
#define prepare_pi2t_from_prg        NC_QRUOV_NS(prepare_pi2t_from_prg)
#define p3_store_upper_MxM           NC_QRUOV_NS(p3_store_upper_MxM)
#define unpack_upper_to_symm_VxV     NC_QRUOV_NS(unpack_upper_to_symm_VxV)
#define unpack_upper_to_symm_MxM     NC_QRUOV_NS(unpack_upper_to_symm_MxM)
#define load_fq_checked              NC_QRUOV_NS(load_fq_checked)
#define prg_init                     NC_QRUOV_NS(prg_init)
#define prg_yield                    NC_QRUOV_NS(prg_yield)
#define prg_free                     NC_QRUOV_NS(prg_free)

#endif
