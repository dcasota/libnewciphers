/* libnewciphers - private symbol namespacing for the vendored FrodoKEM code (PQCrypto-LWEKE v1.1).
 * Force-included into every FrodoKEM translation unit.
 *   - the parameter-set dependent code (frodo<n>.c, which includes kem.c, noise.c and
 *     frodo_macrify.c, and nc_frodokem_api.c) is compiled once per set with
 *     -DNC_FRODOKEM_SET=<n>_<aes|shake>; upstream gives its symbols the suffix _Frodo<n>
 *     (frodo_macrify.h, api_frodo<n>.h), and those names become nc_frodokem_<n>_<gen>_<name>
 *   - parameter-independent code (util.c, FIPS 202, AES) gets nc_frodokem_<name>
 *   - upstream randombytes() becomes nc_frodokem_randombytes() (nc_frodokem_rng.c), which
 *     calls nc_randombytes() from nc_common.h */
#ifndef NC_FRODOKEM_NAMESPACE_H
#define NC_FRODOKEM_NAMESPACE_H

#define NC_FRODOKEM_CAT_(a, b, c) a##b##_##c
#define NC_FRODOKEM_CAT(a, b, c) NC_FRODOKEM_CAT_(a, b, c)
#define NC_FRODOKEM_NS(x) NC_FRODOKEM_CAT(nc_frodokem_, NC_FRODOKEM_SET, x)

/* RNG */
#define randombytes nc_frodokem_randombytes

/* parameter-independent: util.c */
#define frodo_pack nc_frodokem_frodo_pack
#define frodo_unpack nc_frodokem_frodo_unpack
#define ct_verify nc_frodokem_ct_verify
#define ct_select nc_frodokem_ct_select
#define clear_bytes nc_frodokem_clear_bytes

/* parameter-independent: common/sha3/fips202.c */
#define KeccakF1600_StatePermute nc_frodokem_KeccakF1600_StatePermute
#define shake128_absorb nc_frodokem_shake128_absorb
#define shake128_squeezeblocks nc_frodokem_shake128_squeezeblocks
#define shake128 nc_frodokem_shake128
#define shake256_absorb nc_frodokem_shake256_absorb
#define shake256_squeezeblocks nc_frodokem_shake256_squeezeblocks
#define shake256 nc_frodokem_shake256

/* parameter-independent: common/aes/aes_c.c */
#define AES128_load_schedule nc_frodokem_AES128_load_schedule
#define AES128_ECB_enc_sch nc_frodokem_AES128_ECB_enc_sch
#define AES128_free_schedule nc_frodokem_AES128_free_schedule
#define AES256_load_schedule nc_frodokem_AES256_load_schedule
#define AES256_ECB_enc_sch nc_frodokem_AES256_ECB_enc_sch
#define AES256_free_schedule nc_frodokem_AES256_free_schedule

/* parameter-set dependent: upstream's per-set names. Only the names of the set being compiled
 * occur in a translation unit, so NC_FRODOKEM_SET is that set. */
#define crypto_kem_keypair_Frodo640 NC_FRODOKEM_NS(crypto_kem_keypair)
#define crypto_kem_enc_Frodo640 NC_FRODOKEM_NS(crypto_kem_enc)
#define crypto_kem_dec_Frodo640 NC_FRODOKEM_NS(crypto_kem_dec)
#define frodo_sample_n_Frodo640 NC_FRODOKEM_NS(frodo_sample_n)
#define frodo_mul_add_as_plus_e_Frodo640 NC_FRODOKEM_NS(frodo_mul_add_as_plus_e)
#define frodo_mul_add_sa_plus_e_Frodo640 NC_FRODOKEM_NS(frodo_mul_add_sa_plus_e)
#define frodo_mul_add_sb_plus_e_Frodo640 NC_FRODOKEM_NS(frodo_mul_add_sb_plus_e)
#define frodo_mul_bs_Frodo640 NC_FRODOKEM_NS(frodo_mul_bs)
#define frodo_add_Frodo640 NC_FRODOKEM_NS(frodo_add)
#define frodo_sub_Frodo640 NC_FRODOKEM_NS(frodo_sub)
#define frodo_key_encode_Frodo640 NC_FRODOKEM_NS(frodo_key_encode)
#define frodo_key_decode_Frodo640 NC_FRODOKEM_NS(frodo_key_decode)

#define crypto_kem_keypair_Frodo976 NC_FRODOKEM_NS(crypto_kem_keypair)
#define crypto_kem_enc_Frodo976 NC_FRODOKEM_NS(crypto_kem_enc)
#define crypto_kem_dec_Frodo976 NC_FRODOKEM_NS(crypto_kem_dec)
#define frodo_sample_n_Frodo976 NC_FRODOKEM_NS(frodo_sample_n)
#define frodo_mul_add_as_plus_e_Frodo976 NC_FRODOKEM_NS(frodo_mul_add_as_plus_e)
#define frodo_mul_add_sa_plus_e_Frodo976 NC_FRODOKEM_NS(frodo_mul_add_sa_plus_e)
#define frodo_mul_add_sb_plus_e_Frodo976 NC_FRODOKEM_NS(frodo_mul_add_sb_plus_e)
#define frodo_mul_bs_Frodo976 NC_FRODOKEM_NS(frodo_mul_bs)
#define frodo_add_Frodo976 NC_FRODOKEM_NS(frodo_add)
#define frodo_sub_Frodo976 NC_FRODOKEM_NS(frodo_sub)
#define frodo_key_encode_Frodo976 NC_FRODOKEM_NS(frodo_key_encode)
#define frodo_key_decode_Frodo976 NC_FRODOKEM_NS(frodo_key_decode)

#define crypto_kem_keypair_Frodo1344 NC_FRODOKEM_NS(crypto_kem_keypair)
#define crypto_kem_enc_Frodo1344 NC_FRODOKEM_NS(crypto_kem_enc)
#define crypto_kem_dec_Frodo1344 NC_FRODOKEM_NS(crypto_kem_dec)
#define frodo_sample_n_Frodo1344 NC_FRODOKEM_NS(frodo_sample_n)
#define frodo_mul_add_as_plus_e_Frodo1344 NC_FRODOKEM_NS(frodo_mul_add_as_plus_e)
#define frodo_mul_add_sa_plus_e_Frodo1344 NC_FRODOKEM_NS(frodo_mul_add_sa_plus_e)
#define frodo_mul_add_sb_plus_e_Frodo1344 NC_FRODOKEM_NS(frodo_mul_add_sb_plus_e)
#define frodo_mul_bs_Frodo1344 NC_FRODOKEM_NS(frodo_mul_bs)
#define frodo_add_Frodo1344 NC_FRODOKEM_NS(frodo_add)
#define frodo_sub_Frodo1344 NC_FRODOKEM_NS(frodo_sub)
#define frodo_key_encode_Frodo1344 NC_FRODOKEM_NS(frodo_key_encode)
#define frodo_key_decode_Frodo1344 NC_FRODOKEM_NS(frodo_key_decode)

#endif
