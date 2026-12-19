/* libnewciphers: private namespace header for SNOVA, force-included into every SNOVA object.
 * Each parameter set is compiled separately with -DNC_SNOVA_PS=<i_k ... v_s>; every non-static
 * upstream symbol is renamed to nc_snova_<ps>_<name>. */
#ifndef NC_SNOVA_NAMESPACE_H
#define NC_SNOVA_NAMESPACE_H

#ifndef NC_SNOVA_PS
#error "NC_SNOVA_PS must be defined (i_k ... v_s)"
#endif

#define NC_SNOVA_JOIN_(ps, f) nc_snova_##ps##_##f
#define NC_SNOVA_JOIN(ps, f) NC_SNOVA_JOIN_(ps, f)
#define NC_SNOVA_NS(f) NC_SNOVA_JOIN(NC_SNOVA_PS, f)

/* symmetric.c */
#define snova_secure_clear NC_SNOVA_NS(snova_secure_clear)
#define shake128_init NC_SNOVA_NS(shake128_init)
#define shake256_init NC_SNOVA_NS(shake256_init)
#define shake_absorb NC_SNOVA_NS(shake_absorb)
#define shake_finalize NC_SNOVA_NS(shake_finalize)
#define shake_squeeze NC_SNOVA_NS(shake_squeeze)
#define shake256 NC_SNOVA_NS(shake256)
#define snova_pk_expand NC_SNOVA_NS(snova_pk_expand)
#define snova_pk_expander_init NC_SNOVA_NS(snova_pk_expander_init)
#define snova_pk_expander_squeeze NC_SNOVA_NS(snova_pk_expander_squeeze)
#define snova_pk_expander_goto NC_SNOVA_NS(snova_pk_expander_goto)
#define snova_pk_expander_free NC_SNOVA_NS(snova_pk_expander_free)

/* snova_opt.c: SNOVA_NAMESPACE(f) expands to _<SNOVA_NAME>_opt_<f>; map those tokens. */
#define _SNOVA_I_K_opt_genkeys nc_snova_i_k_core_genkeys
#define _SNOVA_I_K_opt_sk_expand nc_snova_i_k_core_sk_expand
#define _SNOVA_I_K_opt_sign nc_snova_i_k_core_sign
#define _SNOVA_I_K_opt_pk_expand nc_snova_i_k_core_pk_expand
#define _SNOVA_I_K_opt_verify nc_snova_i_k_core_verify
#define _SNOVA_I_B_opt_genkeys nc_snova_i_b_core_genkeys
#define _SNOVA_I_B_opt_sk_expand nc_snova_i_b_core_sk_expand
#define _SNOVA_I_B_opt_sign nc_snova_i_b_core_sign
#define _SNOVA_I_B_opt_pk_expand nc_snova_i_b_core_pk_expand
#define _SNOVA_I_B_opt_verify nc_snova_i_b_core_verify
#define _SNOVA_I_S_opt_genkeys nc_snova_i_s_core_genkeys
#define _SNOVA_I_S_opt_sk_expand nc_snova_i_s_core_sk_expand
#define _SNOVA_I_S_opt_sign nc_snova_i_s_core_sign
#define _SNOVA_I_S_opt_pk_expand nc_snova_i_s_core_pk_expand
#define _SNOVA_I_S_opt_verify nc_snova_i_s_core_verify
#define _SNOVA_III_K_opt_genkeys nc_snova_iii_k_core_genkeys
#define _SNOVA_III_K_opt_sk_expand nc_snova_iii_k_core_sk_expand
#define _SNOVA_III_K_opt_sign nc_snova_iii_k_core_sign
#define _SNOVA_III_K_opt_pk_expand nc_snova_iii_k_core_pk_expand
#define _SNOVA_III_K_opt_verify nc_snova_iii_k_core_verify
#define _SNOVA_III_B_opt_genkeys nc_snova_iii_b_core_genkeys
#define _SNOVA_III_B_opt_sk_expand nc_snova_iii_b_core_sk_expand
#define _SNOVA_III_B_opt_sign nc_snova_iii_b_core_sign
#define _SNOVA_III_B_opt_pk_expand nc_snova_iii_b_core_pk_expand
#define _SNOVA_III_B_opt_verify nc_snova_iii_b_core_verify
#define _SNOVA_III_S_opt_genkeys nc_snova_iii_s_core_genkeys
#define _SNOVA_III_S_opt_sk_expand nc_snova_iii_s_core_sk_expand
#define _SNOVA_III_S_opt_sign nc_snova_iii_s_core_sign
#define _SNOVA_III_S_opt_pk_expand nc_snova_iii_s_core_pk_expand
#define _SNOVA_III_S_opt_verify nc_snova_iii_s_core_verify
#define _SNOVA_V_K_opt_genkeys nc_snova_v_k_core_genkeys
#define _SNOVA_V_K_opt_sk_expand nc_snova_v_k_core_sk_expand
#define _SNOVA_V_K_opt_sign nc_snova_v_k_core_sign
#define _SNOVA_V_K_opt_pk_expand nc_snova_v_k_core_pk_expand
#define _SNOVA_V_K_opt_verify nc_snova_v_k_core_verify
#define _SNOVA_V_B_opt_genkeys nc_snova_v_b_core_genkeys
#define _SNOVA_V_B_opt_sk_expand nc_snova_v_b_core_sk_expand
#define _SNOVA_V_B_opt_sign nc_snova_v_b_core_sign
#define _SNOVA_V_B_opt_pk_expand nc_snova_v_b_core_pk_expand
#define _SNOVA_V_B_opt_verify nc_snova_v_b_core_verify
#define _SNOVA_V_S_opt_genkeys nc_snova_v_s_core_genkeys
#define _SNOVA_V_S_opt_sk_expand nc_snova_v_s_core_sk_expand
#define _SNOVA_V_S_opt_sign nc_snova_v_s_core_sign
#define _SNOVA_V_S_opt_pk_expand nc_snova_v_s_core_pk_expand
#define _SNOVA_V_S_opt_verify nc_snova_v_s_core_verify

#endif
