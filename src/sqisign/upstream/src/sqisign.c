#include <sig.h>
#include <string.h>
#include <encoded_sizes.h>
#include <verification.h>
#if defined(ENABLE_SIGN)
#include <signature.h>
#include <mp.h>
#include <ct_testing.h>
#include "nc_common.h" /* libnewciphers: nc_memzero() wipes the expanded secret key */
#endif

#if defined(ENABLE_SIGN)
SQISIGN_API
int
sqisign_keypair(unsigned char *pk, unsigned char *sk)
{
    int ret = 0;
    secret_key_t skt;
    public_key_t pkt = { 0 };
    secret_key_init(&skt);

    // libnewciphers: fail closed. Upstream encoded and returned whatever was in the structures even when key
    // generation had failed. Now nothing is written unless key generation succeeded and the big-integer layer saw
    // no violated precondition (ibz_fault_*, see mp.h); on failure both outputs are zeroed.
    ibz_fault_clear();
    ret = -!protocols_keygen(&pkt, &skt);
    if (ret == 0 && ibz_fault_get())
        ret = -1;

    if (ret == 0) {
        secret_key_to_bytes(sk, &skt, &pkt);
        public_key_to_bytes(pk, &pkt);
    } else {
        memset(sk, 0, SECRETKEY_BYTES);
        memset(pk, 0, PUBLICKEY_BYTES);
    }
    nc_memzero(&skt, sizeof(skt)); // libnewciphers: wipe the secret key structure
    return ret;
}

SQISIGN_API
int
sqisign_sign_signature(unsigned char *sig,
                       unsigned long long *siglen,
                       const unsigned char *m,
                       unsigned long long mlen,
                       const unsigned char *sk)
{
    int ret = 0;
    secret_key_t skt;
    public_key_t pkt = { 0 };
    signature_t sigt;

    secret_key_init(&skt);
    // libnewciphers: fail closed.
    //  1. The secret key is validated (upstream decoded it unchecked: a corrupted key made signing divide by
    //     zero, loop forever, or return success with a signature that does not verify).
    //  2. A violated precondition of the big-integer layer (ibz_fault_*, see mp.h) fails the operation.
    //  3. The signature is verified against the public key stored in the secret key before it is released
    //     (catches a key whose parts do not belong together and any miscomputation; verification only handles
    //     public data and costs about 10% of a signature).
    // None of this changes the signature of a valid key.
    ibz_fault_clear();
    int sk_valid = secret_key_from_bytes_checked(&skt, &pkt, sk);
    // The outcome of the validation is public (an invalid key is reported to the caller); the checks themselves
    // run the variable-time big-integer code on the secret ideal, like the rest of signing (see README).
    CT_TESTING_MAKE_PUBLIC(&sk_valid, sizeof(sk_valid));
    if (!sk_valid || ibz_fault_get()) {
        nc_memzero(&skt, sizeof(skt));
        *siglen = 0;
        return -1;
    }

    ret = -!protocols_sign(&sigt, &pkt, &skt, m, mlen);
    nc_memzero(&skt, sizeof(skt)); // libnewciphers: wipe the decoded secret key
    if (ret == 0 && ibz_fault_get())
        ret = -1;
    if (ret == 0) {
        unsigned char enc[SIGNATURE_BYTES];
        signature_t chk;
        public_key_t pk_chk = { 0 };
        signature_to_bytes(enc, &sigt);
        // the encoded signature and the public-key part of the secret key are public values
        CT_TESTING_MAKE_PUBLIC(enc, sizeof(enc));
        CT_TESTING_MAKE_PUBLIC(sk, PUBLICKEY_BYTES);
        if (!public_key_from_bytes_checked(&pk_chk, sk) || !signature_from_bytes_checked(&chk, enc) ||
            !protocols_verify(&chk, &pk_chk, m, mlen))
            ret = -1;
        else
            memcpy(sig, enc, SIGNATURE_BYTES);
        nc_memzero(enc, sizeof(enc));
    }
    nc_memzero(&sigt, sizeof(sigt));
    if (ret != 0) {
        *siglen = 0;
        return ret;
    }

    *siglen = SIGNATURE_BYTES;

    return ret;
}

SQISIGN_API
int
sqisign_sign(unsigned char *sm,
             unsigned long long *smlen,
             const unsigned char *m,
             unsigned long long mlen,
             const unsigned char *sk)
{
    int ret = 0;

    memmove(sm + SIGNATURE_BYTES, m, mlen);

    ret = sqisign_sign_signature(sm, smlen, sm + SIGNATURE_BYTES, mlen, sk);
    if (ret != 0) {
        return ret;
    }

    *smlen += mlen;

    return ret;
}

#endif

SQISIGN_API
int
sqisign_open(unsigned char *m,
             unsigned long long *mlen,
             const unsigned char *sm,
             unsigned long long smlen,
             const unsigned char *pk)
{
    int ret = 0;
    public_key_t pkt = { 0 };
    signature_t sigt;

    if (smlen < SIGNATURE_BYTES) {
        *mlen = 0;
        return -1;
    }

    // libnewciphers: strict decoding, see sqisign_verify
    if (!public_key_from_bytes_checked(&pkt, pk) || !signature_from_bytes_checked(&sigt, sm))
        ret = -1;
    else
        ret = -!protocols_verify(&sigt, &pkt, sm + SIGNATURE_BYTES, smlen - SIGNATURE_BYTES);

    if (!ret) {
        *mlen = smlen - SIGNATURE_BYTES;
        memmove(m, sm + SIGNATURE_BYTES, *mlen);
    } else {
        *mlen = 0;
        memset(m, 0, smlen - SIGNATURE_BYTES);
    }

    return ret;
}

SQISIGN_API
int
sqisign_verify(const unsigned char *sig,
               unsigned long long siglen,
               const unsigned char *m,
               unsigned long long mlen,
               const unsigned char *pk)
{
    int ret = 0;
    public_key_t pkt = { 0 };
    signature_t sigt;

    if (siglen != SIGNATURE_BYTES) {
        return -1;
    }

    // libnewciphers: strict decoding. Upstream ignored the canonicity flag of fp2_decode, so a public key or
    // signature with a coordinate >= p was accepted with that coordinate silently replaced by 0. Honest encodings
    // are always canonical; non-canonical ones are now rejected.
    if (!public_key_from_bytes_checked(&pkt, pk) || !signature_from_bytes_checked(&sigt, sig))
        return -1;

    ret = -!protocols_verify(&sigt, &pkt, m, mlen);

    return ret;
}
