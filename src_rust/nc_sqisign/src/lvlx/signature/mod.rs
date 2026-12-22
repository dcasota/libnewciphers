//! Key generation and signing (C: `src/signature/ref/lvlx/{keygen.c,sign.c,encode_secret.c}` and
//! the signing half of `src/sqisign.c`).
//!
//! NOT constant-time (neither is the C code): the big-integer, quaternion and id2iso layers branch
//! on secret data.
#![allow(non_snake_case)]

use super::ec::*;
use super::gf::*;
use super::hd::*;
use super::id2iso::*;
use super::mp::*;
use super::params::*;
use super::quaternion::*;
use super::verification::*;
use crate::prng::{
    prng_clear, prng_seed, PrngDomain, DS_COMMITMENT_DOMAIN, DS_KEYGEN_DOMAIN, DS_RESPONSE_DOMAIN,
};

/// C: `secret_key_t`
#[derive(Clone, Copy, Default)]
pub struct SecretKey {
    /// the public curve, but with little precomputations
    pub curve: EcCurve,
    /// the secret ideal
    pub secret_ideal: QuatIdeal,
    /// mat_BA0_to_BAcan*BA0 = BAcan, where BAcan is the canonical basis of EA[2^e], and BA0 the
    /// image of the basis of E0[2^e] through the secret isogeny
    pub mat_BAcan_to_BA0_two: IbzMat2x2,
    /// the canonical basis of the public key curve
    pub canonical_basis: EcBasis,
}

/// Best-effort wipe of the expanded secret key (C: `nc_memzero(&skt, sizeof(skt))`).
fn secret_key_wipe(sk: &mut SecretKey) {
    *sk = std::hint::black_box(SecretKey::default());
}

/// C: `secret_key_init`
pub fn secret_key_init(sk: &mut SecretKey) {
    quat_ideal_init(&mut sk.secret_ideal);
    ibz_mat_2x2_init(&mut sk.mat_BAcan_to_BA0_two);
    ec_curve_init(&mut sk.curve);
}

fn mod2exp_in_place(a: &mut Ibz, e: u32) {
    let t = *a;
    ibz_mod2exp(a, &t, e);
}

/// Maximum number of key generation attempts (C: `NC_SQISIGN_KEYGEN_MAX_ATTEMPTS`).
const KEYGEN_MAX_ATTEMPTS: u32 = 64;

/// C: `protocols_keygen`. Returns 1 on success, 0 on failure and -1 if the randomness source failed
/// (the C function returns 0 for both failures).
pub fn protocols_keygen(pk: &mut PublicKey, sk: &mut SecretKey) -> i32 {
    let mut found: i32 = 0;
    let mut B_0_two = EcBasis::default();

    if prng_seed().is_err() {
        return -1;
    }

    let mut prng_keygen_domain = PrngDomain::unseeded();
    prng_keygen_domain.seed(DS_KEYGEN_DOMAIN);

    // iterating until a solution has been found
    // Bounded (upstream: while (!found)). An attempt fails only on negligible events, so honest runs
    // succeed in the first iteration; after KEYGEN_MAX_ATTEMPTS failures key generation reports an
    // error instead of spinning forever.
    let mut attempt = 0;
    while found == 0 && attempt < KEYGEN_MAX_ATTEMPTS {
        attempt += 1;
        found = (quat_random_ideal_O0_given_prime_norm(
            &mut sk.secret_ideal,
            &sec_degree(),
            &mut prng_keygen_domain,
        ) != 0) as i32;

        // replacing the secret key ideal by a shorter equivalent one for efficiency
        found = (found != 0 && {
            let ideal = sk.secret_ideal;
            quat_ideal_small_equivalent_coprime(
                None,
                &mut sk.secret_ideal,
                &ideal,
                Some(&ibz_const_zero()),
                &mut prng_keygen_domain,
            ) != 0
        }) as i32;
        found = (found != 0
            && dim2id2iso_arbitrary_isogeny_evaluation(
                &mut B_0_two,
                &mut sk.curve,
                &sk.secret_ideal,
            ) != 0) as i32;
    }
    prng_keygen_domain.clear();

    // stop here on failure (upstream went on to compute hints from an unset basis before returning 0)
    if found == 0 {
        prng_clear();
        return 0;
    }

    let f = (CHALLENGE_BITS + EC_EXTRA_TORSION) as i32;

    // Compute a deterministic basis with a hint to speed up verification
    pk.hint_pk = ec_curve_to_basis_2f_to_hint(&mut sk.canonical_basis, &mut sk.curve, f, 0);

    // Compute the 2x2 matrix basis change from the canonical basis to the evaluation of our
    // secret isogeny
    let canonical_basis = sk.canonical_basis;
    id2iso_change_of_basis_matrix_tate(
        &mut sk.mat_BAcan_to_BA0_two,
        &canonical_basis,
        &B_0_two,
        &mut sk.curve,
        f,
    );

    // adjusting the size
    for i in 0..2 {
        for j in 0..2 {
            mod2exp_in_place(&mut sk.mat_BAcan_to_BA0_two.m[i][j], CHALLENGE_BITS as u32);
        }
    }

    // normalize the matrix (modulo sign)
    ibz_mat_2x2_normalize(&mut sk.mat_BAcan_to_BA0_two, CHALLENGE_BITS as i32);

    prng_clear();

    // public: a keygen failure is observable anyway
    if found == 0 {
        return 0;
    }

    // Set the public key from the codomain curve
    ec_copy_curve(&mut pk.curve, &sk.curve);
    pk.curve.is_A24_computed_and_normalized = false; // We don't send any precomputation

    // Apply known bounds
    ibz_set_bound(&mut sk.secret_ideal.norm, (8 * FP_ENCODED_BYTES + 1) as i32);
    ibz_set_bound(&mut sk.secret_ideal.x, (8 * FP_ENCODED_BYTES + 1) as i32);
    ibz_set_bound(&mut sk.secret_ideal.y, (8 * FP_ENCODED_BYTES + 1) as i32);
    for i in 0..2 {
        for j in 0..2 {
            ibz_set_bound(
                &mut sk.mat_BAcan_to_BA0_two.m[i][j],
                (8 * CHALLENGE_BYTES + 1) as i32,
            );
        }
    }

    found
}

// ---------------------------------------------------------------------------------------------
// encode_secret.c
// ---------------------------------------------------------------------------------------------

// ibz_t: only works for non-negative inputs
fn sig_ibz_to_bytes(enc: &mut [u8], x: &Ibz, nbytes: usize) {
    let digits = (nbytes + 7) / 8;
    let mut d = vec![0u64; digits];
    ibz_to_digits_n(&mut d, digits as i32, x); // fixed-length copy
    for (i, b) in enc[..nbytes].iter_mut().enumerate() {
        *b = (d[i / 8] >> (8 * (i % 8))) as u8;
    }
    for w in d.iter_mut() {
        *w = std::hint::black_box(0);
    }
}

fn sig_ibz_from_bytes(x: &mut Ibz, enc: &[u8], nbytes: usize) {
    let ndigits = (nbytes + 7) / 8;
    let mut d = vec![0u64; ndigits];
    for (i, b) in enc[..nbytes].iter().enumerate() {
        d[i / 8] |= (*b as u64) << (8 * (i % 8));
    }
    // non-negative
    ibz_copy_digits(x, &d, ndigits as i32);
    for w in d.iter_mut() {
        *w = std::hint::black_box(0);
    }
}

/// C: `secret_key_to_bytes`. `enc` must hold `SECRETKEY_BYTES` bytes.
pub fn secret_key_to_bytes(enc: &mut [u8], sk: &SecretKey, pk: &PublicKey) {
    let mut off = 0;
    public_key_to_bytes(&mut enc[off..off + PUBLICKEY_BYTES], pk);
    off += PUBLICKEY_BYTES;
    for x in [
        &sk.secret_ideal.norm,
        &sk.secret_ideal.x,
        &sk.secret_ideal.y,
    ] {
        sig_ibz_to_bytes(&mut enc[off..off + FP_ENCODED_BYTES], x, FP_ENCODED_BYTES);
        off += FP_ENCODED_BYTES;
    }
    for (i, j) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        sig_ibz_to_bytes(
            &mut enc[off..off + CHALLENGE_BYTES],
            &sk.mat_BAcan_to_BA0_two.m[i][j],
            CHALLENGE_BYTES,
        );
        off += CHALLENGE_BYTES;
    }
    debug_assert_eq!(off, SECRETKEY_BYTES);
}

/// C: `secret_key_from_bytes`. `enc` must hold `SECRETKEY_BYTES` bytes.
pub fn secret_key_from_bytes(sk: &mut SecretKey, pk: &mut PublicKey, enc: &[u8]) {
    let mut off = 0;
    public_key_from_bytes(pk, &enc[off..off + PUBLICKEY_BYTES]);
    off += PUBLICKEY_BYTES;
    sig_ibz_from_bytes(&mut sk.secret_ideal.norm, &enc[off..], FP_ENCODED_BYTES);
    off += FP_ENCODED_BYTES;
    sig_ibz_from_bytes(&mut sk.secret_ideal.x, &enc[off..], FP_ENCODED_BYTES);
    off += FP_ENCODED_BYTES;
    sig_ibz_from_bytes(&mut sk.secret_ideal.y, &enc[off..], FP_ENCODED_BYTES);
    off += FP_ENCODED_BYTES;
    for (i, j) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        sig_ibz_from_bytes(
            &mut sk.mat_BAcan_to_BA0_two.m[i][j],
            &enc[off..],
            CHALLENGE_BYTES,
        );
        off += CHALLENGE_BYTES;
    }
    debug_assert_eq!(off, SECRETKEY_BYTES);
    sk.curve = pk.curve;
}

/// Decodes a secret key and validates its structure (C: `secret_key_from_bytes_checked`).
///
/// `secret_key_from_bytes` performs no validation at all; signing with a corrupted or malformed key
/// then divides by zero, loops forever or returns a signature that does not verify. This variant
/// checks everything that can be checked without the secret isogeny: canonical public-key encoding
/// and valid curve coefficient; the ideal norm n is an odd (BPSW probable) prime different from and
/// below p; 0 <= x, y < n; (2x)^2 + (2y+1)^2 + p = 0 mod 4n (the generator (2x + (2y+1)i + j)/2 has
/// norm divisible by n, i.e. (x, y, n) is a left O0-ideal of norm n in the inert form of
/// `QuatIdeal`); the basis-change matrix is invertible modulo 2 (odd determinant). It uses no
/// randomness. A key that passes may still not belong to the public key; `sqisign_sign_signature`
/// catches that by verifying the signature it produced.
pub fn secret_key_from_bytes_checked(sk: &mut SecretKey, pk: &mut PublicKey, enc: &[u8]) -> bool {
    let mut pk_chk = PublicKey::default();
    let mut ok = public_key_from_bytes_checked(&mut pk_chk, &enc[..PUBLICKEY_BYTES]);
    secret_key_from_bytes(sk, pk, enc);
    ok = ok && ec_curve_verify_A(&pk.curve.A) != 0;

    let n = sk.secret_ideal.norm;
    let x = sk.secret_ideal.x;
    let y = sk.secret_ideal.y;
    let p = quatalg_pinfty().p;

    // n odd, 3 <= n < p (the decoded values are non-negative by construction)
    ok = ok && ibz_is_odd(&n) != 0 && ibz_cmp(&n, &IBZ_CONST_THREE) >= 0 && ibz_cmp(&n, &p) < 0;
    // 0 <= x, y < n
    ok = ok && ibz_cmp(&x, &n) < 0 && ibz_cmp(&y, &n) < 0;
    if ok {
        // (2x)^2 + (2y+1)^2 + p = 0 mod 4n
        let mut t = Ibz::default();
        let mut u = Ibz::default();
        let mut n4 = Ibz::default();
        let mut s = Ibz::default();
        ibz_add(&mut s, &x, &x);
        ibz_mul(&mut t, &s, &s);
        ibz_add(&mut s, &y, &y);
        let c = s;
        ibz_add(&mut s, &c, &IBZ_CONST_ONE);
        ibz_mul(&mut u, &s, &s);
        let c = t;
        ibz_add(&mut t, &c, &u);
        let c = t;
        ibz_add(&mut t, &c, &p);
        ibz_mul_2exp(&mut n4, &n, 2);
        ibz_mod(&mut u, &t, &n4);
        ok = ibz_is_zero(&u) != 0;
    }
    // n prime: BPSW only (reps <= 24 draws no random witnesses, so the signing PRNG stream is untouched)
    ok = ok && ibz_probab_prime(&n, 1) != 0;
    // odd determinant of the basis-change matrix
    if ok {
        let m = &sk.mat_BAcan_to_BA0_two;
        let det = (ibz_get(&m.m[0][0]) & ibz_get(&m.m[1][1]))
            ^ (ibz_get(&m.m[0][1]) & ibz_get(&m.m[1][0]));
        ok = (det & 1) != 0;
    }
    ok
}

// ---------------------------------------------------------------------------------------------
// sign.c
// ---------------------------------------------------------------------------------------------

// The response modulus 'remain' is the public power of two 2^(RESPONSE_BITS + HD_EXTRA_TORSION).
const NC_SQ_REMAIN_EXP: usize = RESPONSE_BITS + HD_EXTRA_TORSION;

fn nc_invmod_remain(inv: &mut Ibz, a: &Ibz, remain: &Ibz) {
    ibz_invmod_2e(inv, a, NC_SQ_REMAIN_EXP as i32);
    ibz_set_bound(inv, ibz_get_bound(remain));
}

fn nc_mod_remain(r: &mut Ibz, a: &Ibz, remain: &Ibz) {
    ibz_mod2exp(r, a, NC_SQ_REMAIN_EXP as u32);
    ibz_set_bound(r, ibz_get_bound(remain));
}

// compute the commitment with ideal to isogeny and apply it to the basis of E0
fn commit(
    E_com: &mut EcCurve,
    basis_even_com: &mut EcBasis,
    ideal_com: &mut QuatIdeal,
    prng_commit_domain: &mut PrngDomain,
) -> bool {
    let mut found =
        quat_random_ideal_O0_given_prime_norm(ideal_com, &com_degree(), prng_commit_domain) != 0;
    // replacing it with a shorter prime norm equivalent ideal
    found = found && {
        let ideal = *ideal_com;
        quat_ideal_small_equivalent_coprime(
            None,
            ideal_com,
            &ideal,
            Some(&ibz_const_two()),
            prng_commit_domain,
        ) != 0
    };
    found = found && dim2id2iso_arbitrary_isogeny_evaluation(basis_even_com, E_com, ideal_com) != 0;
    found
}

fn compute_challenge_ideal_signature(
    ideal_chall_two: &mut QuatIdeal,
    chall_split: &mut QuatAlgElem,
    sig: &Signature,
    sk: &SecretKey,
) {
    let mut vec = IbzVec2::default();

    // vec is a vector [1, chall_coeff] coefficients encoding the kernel of the challenge isogeny
    // as B[0] + chall_coeff*B[1] where B is the canonical basis of the 2^TORSION_EVEN_POWER
    // torsion of EA
    ibz_set(&mut vec.v[0], 1, 2);
    ibz_copy_digits(&mut vec.v[1], &sig.chall_coeff, NWORDS_ORDER as i32);

    // now we compute the ideal associated to the challenge
    let t = vec;
    ibz_mat_2x2_eval(&mut vec, &sk.mat_BAcan_to_BA0_two, &t);

    // ideal_chall_two is the pullback of the ideal challenge through the secret key ideal
    id2iso_kernel_dlogs_to_ideal_even(ideal_chall_two, chall_split, &vec, CHALLENGE_BITS as i32);
}

fn compute_dim2_isogeny_challenge(
    codomain: &mut ThetaCoupleCurveWithBasis,
    domain: &ThetaCoupleCurveWithBasis,
    degree_resp_inv: &Ibz,
) -> i32 {
    // now, we compute the isogeny Phi : Ecom x Eaux -> Echl' x Eaux'
    // ker Phi = <(Bcom_can.P,Baux.P),(Bcom_can.Q,Baux.Q)>

    // preparing the domain
    let reduced_order = (RESPONSE_BITS + HD_EXTRA_TORSION) as i32;
    let mut EcomXEaux = ThetaCoupleCurve::default();
    ec_copy_curve(&mut EcomXEaux.E1, &domain.E1);
    ec_copy_curve(&mut EcomXEaux.E2, &domain.E2);

    // preparing the kernel
    let mut dim_two_ker = ThetaKernelCouplePoints::default();
    theta_copy_bases_to_kernel(&mut dim_two_ker, &domain.B1, &domain.B2);

    // dividing by the degree of the response
    let mut scalar = [0u64; NWORDS_ORDER];
    ibz_to_digits_n(&mut scalar, NWORDS_ORDER as i32, degree_resp_inv);
    let p = dim_two_ker.T1.P2;
    ec_mul(
        &mut dim_two_ker.T1.P2,
        &scalar,
        reduced_order,
        &p,
        &mut EcomXEaux.E2,
    );
    let p = dim_two_ker.T2.P2;
    ec_mul(
        &mut dim_two_ker.T2.P2,
        &scalar,
        reduced_order,
        &p,
        &mut EcomXEaux.E2,
    );

    let mut pushed_points = [ThetaCouplePoint::default(); 3];

    // Set points on the commitment curve
    ec_copy_point(&mut pushed_points[0].P1, &domain.B1.P);
    ec_copy_point(&mut pushed_points[1].P1, &domain.B1.Q);
    ec_copy_point(&mut pushed_points[2].P1, &domain.B1.PmQ);

    // Zero points on the aux curve
    ec_point_init(&mut pushed_points[0].P2);
    ec_point_init(&mut pushed_points[1].P2);
    ec_point_init(&mut pushed_points[2].P2);

    let mut codomain_product = ThetaCoupleCurve::default();

    // computation of the dim2 isogeny
    if theta_chain_compute_and_eval(
        RESPONSE_BITS as u16,
        &mut EcomXEaux,
        &dim_two_ker,
        &mut codomain_product,
        &mut pushed_points,
        3,
    ) == 0
    {
        return 0;
    }

    // Set the auxiliary curve
    ec_copy_curve(&mut codomain.E1, &codomain_product.E2);

    // Set the codomain curve from the dim 2 isogeny; it should always be the first curve
    ec_copy_curve(&mut codomain.E2, &codomain_product.E1);

    // Set the evaluated basis points
    ec_copy_point(&mut codomain.B1.P, &pushed_points[0].P2);
    ec_copy_point(&mut codomain.B1.Q, &pushed_points[1].P2);
    ec_copy_point(&mut codomain.B1.PmQ, &pushed_points[2].P2);

    ec_copy_point(&mut codomain.B2.P, &pushed_points[0].P1);
    ec_copy_point(&mut codomain.B2.Q, &pushed_points[1].P1);
    ec_copy_point(&mut codomain.B2.PmQ, &pushed_points[2].P1);
    1
}

fn set_aux_curve_signature(sig: &mut Signature, E_aux: &mut EcCurve) {
    ec_normalize_curve(E_aux);
    fp2_copy(&mut sig.E_aux_A, &E_aux.A);
}

fn compute_and_set_basis_change_matrix(
    sig: &mut Signature,
    B_aux_2: &EcBasis,
    B_chall_2: &mut EcBasis,
    E_aux_2: &mut EcCurve,
    E_chall: &mut EcCurve,
    f: i32,
) {
    // Matrices for change of bases matrices
    let mut mat_Baux2_to_Baux2_can = IbzMat2x2::default();
    let mut mat_Bchall_can_to_Bchall = IbzMat2x2::default();

    // Compute canonical bases
    let mut B_can_chall = EcBasis::default();
    let mut B_aux_2_can = EcBasis::default();
    sig.hint_chall =
        ec_curve_to_basis_2f_to_hint(&mut B_can_chall, E_chall, TORSION_EVEN_POWER as i32, f);
    sig.hint_aux =
        ec_curve_to_basis_2f_to_hint(&mut B_aux_2_can, E_aux_2, TORSION_EVEN_POWER as i32, f);

    // compute the matrix to go from B_aux_2 to B_aux_2_can
    id2iso_change_of_basis_matrix_tate_invert(
        &mut mat_Baux2_to_Baux2_can,
        &B_aux_2_can,
        B_aux_2,
        E_aux_2,
        f,
    );

    // apply the change of basis to B_chall_2
    id2iso_matrix_application_even_basis(B_chall_2, E_chall, &mut mat_Baux2_to_Baux2_can, f, true);

    // compute the matrix to go from B_chall_can to B_chall_2
    id2iso_change_of_basis_matrix_tate(
        &mut mat_Bchall_can_to_Bchall,
        B_chall_2,
        &B_can_chall,
        E_chall,
        f,
    );

    // normalize the matrix (modulo sign)
    ibz_mat_2x2_normalize(&mut mat_Bchall_can_to_Bchall, f);

    // Set the basis change matrix to signature
    for i in 0..2 {
        for j in 0..2 {
            ibz_to_digits_n(
                &mut sig.mat_Bchall_can_to_B_chall[i][j],
                NWORDS_ORDER as i32,
                &mat_Bchall_can_to_Bchall.m[i][j],
            );
        }
    }
}

/// C: `protocols_sign`. Returns 1 on success, 0 on failure and -1 if the randomness source failed
/// (the C function returns 0 for both failures).
pub fn protocols_sign(sig: &mut Signature, pk: &PublicKey, sk: &mut SecretKey, m: &[u8]) -> i32 {
    if prng_seed().is_err() {
        return -1;
    }
    let ret = protocols_sign_inner(sig, pk, sk, m);
    prng_clear();
    ret
}

fn protocols_sign_inner(sig: &mut Signature, pk: &PublicKey, sk: &mut SecretKey, m: &[u8]) -> i32 {
    let mut ret: i32;
    let reduced_order = (RESPONSE_BITS + HD_EXTRA_TORSION) as i32;

    let mut resp_aux_quat = QuatAlgElem::default();
    let mut ideal_skchall = QuatIdeal::default();
    let mut aux_split = QuatAlgElem::default();
    let mut chall_split = QuatAlgElem::default();
    let mut aux_ideal = QuatIdeal::default();

    let mut remain = Ibz::default();
    let mut tmp_int = Ibz::default();
    let mut tmp_int2 = Ibz::default();
    let mut random_aux_norm = Ibz::default();
    let mut degree_resp_inv = Ibz::default();
    let mut deg_odd = Ibz::default();

    let mut resp_quat = QuatAlgElem::default();
    let mut ideal_commit = QuatIdeal::default();
    let mut ideal_skchall_aux = QuatIdeal::default();

    // These structures hold two curves E1 x E2 together with a basis Bi of Ei[2^n]
    let mut Ecom_Eaux = ThetaCoupleCurveWithBasis::default();
    let mut Eaux2_Echall2 = ThetaCoupleCurveWithBasis::default();

    ec_curve_init(&mut Ecom_Eaux.E1);
    ec_curve_init(&mut Ecom_Eaux.E2);

    let mut prng_commit_domain = PrngDomain::unseeded();
    prng_commit_domain.seed(DS_COMMITMENT_DOMAIN);

    // computing the commitment
    ret = commit(
        &mut Ecom_Eaux.E1,
        &mut Ecom_Eaux.B1,
        &mut ideal_commit,
        &mut prng_commit_domain,
    ) as i32;
    prng_commit_domain.clear();
    // Fail closed. Upstream only asserted ("should never fail") and, in a release build, went on to sign
    // with an uninitialised commitment.
    if ret == 0 {
        return 0;
    }

    // Hash the message to a kernel generator i.e. a scalar such that ker = P + [s]Q
    hash_to_challenge(&mut sig.chall_coeff, pk, &Ecom_Eaux.E1, m);

    // Compute the challenge ideal and response quaternion element
    {
        let mut ideal_chall_two = QuatIdeal::default();
        let mut sk_chall_quat = QuatAlgElem::default();

        // computing the challenge ideal
        compute_challenge_ideal_signature(&mut ideal_chall_two, &mut chall_split, sig, sk);

        let mut prng_resp_domain = PrngDomain::unseeded();
        prng_resp_domain.seed(DS_RESPONSE_DOMAIN);

        quat_response_element(
            &mut ideal_skchall,
            &mut resp_quat,
            &mut deg_odd,
            &mut sk_chall_quat,
            &sk.secret_ideal,
            &ideal_chall_two,
            &chall_split,
            &ideal_commit,
            &mut prng_resp_domain,
            (RESPONSE_BITS - 1) as i32,
        );

        ibz_gcd(&mut tmp_int, &ideal_skchall.norm, &ideal_commit.norm);
        if ibz_is_one(&tmp_int) == 0 {
            // "Non-coprime resp norms. This should never happen."
            prng_resp_domain.clear();
            return 0;
        }

        // compute aux norm
        ibz_mul_2exp(&mut remain, &ibz_const_one(), RESPONSE_BITS as u32);
        ibz_sub(&mut random_aux_norm, &remain, &deg_odd);
        ibz_set_bound(&mut random_aux_norm, (RESPONSE_BITS + 1) as i32);

        // multiplying by 2^HD_EXTRA_TORSION to account for the fact that we use extra torsion
        // above the kernel
        let t = remain;
        ibz_mul_2exp(&mut remain, &t, HD_EXTRA_TORSION as u32);

        // sample aux
        if quat_random_ideal_O0_given_arbitrary_odd_norm(
            &mut aux_ideal,
            &mut aux_split,
            &random_aux_norm,
            &sk_chall_quat,
            &mut prng_resp_domain,
        ) == 0
        {
            prng_resp_domain.clear();
            return 0;
        }
        prng_resp_domain.clear();

        // Catch errors from negligible non-coprimality events
        ibz_gcd(&mut tmp_int, &aux_ideal.norm, &ideal_skchall.norm);
        ibz_gcd(&mut tmp_int2, &aux_ideal.norm, &sk.secret_ideal.norm);
        if ibz_is_one(&tmp_int) == 0 || ibz_is_one(&tmp_int2) == 0 {
            // "Non-coprime aux norms. This should never happen."
            return 0;
        }

        quat_ideal_intersect_O0(
            &mut ideal_skchall_aux,
            &aux_ideal,
            &ideal_skchall,
            Some(&aux_split),
        );
    }

    {
        let mut d1 = Ibz::default();
        let mut b1 = QuatAlgElem::default();

        // Id2iso
        let qlapoty = dim2id2iso_ideal_to_isogeny_qlapoty(
            &mut b1,
            &mut d1,
            &mut Ecom_Eaux.E2,
            &mut Ecom_Eaux.B2,
            &ideal_skchall_aux,
        );
        // fail closed (upstream: assert only; a failed ideal-to-isogeny step left E_aux unset)
        if qlapoty == 0 {
            return 0;
        }

        // apply matrix
        nc_invmod_remain(&mut degree_resp_inv, &ideal_skchall.norm, &remain);
        let t = aux_split.coord.v[0];
        ibz_mul(&mut aux_split.coord.v[0], &t, &degree_resp_inv);
        let t = aux_split.coord.v[0];
        nc_mod_remain(&mut aux_split.coord.v[0], &t, &remain);
        let t = aux_split.coord.v[1];
        ibz_mul(&mut aux_split.coord.v[1], &t, &degree_resp_inv);
        let t = aux_split.coord.v[1];
        nc_mod_remain(&mut aux_split.coord.v[1], &t, &remain);
        ibz_set_bound(&mut aux_split.coord.v[2], ibz_get_bound(&remain));
        ibz_set_bound(&mut aux_split.coord.v[3], ibz_get_bound(&remain));
        quat_alg_mul(
            &mut resp_aux_quat,
            &aux_split,
            &resp_quat,
            &quatalg_pinfty(),
        );
        id2iso_endomorphism_application_even_basis(
            &mut Ecom_Eaux.B2,
            &Ecom_Eaux.E2,
            &resp_aux_quat,
            TORSION_EVEN_POWER as i32,
            false,
        );

        // applying the matrix to compute Baux; first, we reduce to the relevant order
        let b = Ecom_Eaux.B1;
        ec_dbl_iter_basis(
            &mut Ecom_Eaux.B1,
            TORSION_EVEN_POWER as i32 - reduced_order,
            &b,
            &mut Ecom_Eaux.E1,
        );
        let b = Ecom_Eaux.B2;
        ec_dbl_iter_basis(
            &mut Ecom_Eaux.B2,
            TORSION_EVEN_POWER as i32 - reduced_order,
            &b,
            &mut Ecom_Eaux.E2,
        );

        // Given all the above data, compute a dim two isogeny with domain E_com x E_aux and
        // codomain E_aux_2 x E_chall_2 (note: E_chall_2 is isomorphic to E_chall) and evaluated
        // points stored as bases in B_aux_2 on E_aux_2, B_chall_2 on E_chall_2
        nc_invmod_remain(&mut degree_resp_inv, &deg_odd, &remain);
        ret = compute_dim2_isogeny_challenge(&mut Eaux2_Echall2, &Ecom_Eaux, &degree_resp_inv);
        if ret == 0 {
            return 0;
        }
    }

    // Set to the signature the Montgomery A-coefficient of E_aux_2
    set_aux_curve_signature(sig, &mut Eaux2_Echall2.E1);

    // Set the basis change matrix from canonical bases to the supplied bases
    let B1 = Eaux2_Echall2.B1;
    let ThetaCoupleCurveWithBasis { E1, E2, B2, .. } = &mut Eaux2_Echall2;
    compute_and_set_basis_change_matrix(sig, &B1, B2, E1, E2, reduced_order);

    ret
}

// ---------------------------------------------------------------------------------------------
// sqisign.c (signing half) + nc_sqisign_api.c
// ---------------------------------------------------------------------------------------------

/// C: `sqisign_keypair`. Returns `(pk, sk)`.
pub fn sqisign_keypair() -> Result<(Vec<u8>, Vec<u8>), nc_common::NcError> {
    let mut skt = SecretKey::default();
    let mut pkt = PublicKey::default();
    secret_key_init(&mut skt);
    // Fail closed: nothing is returned unless key generation succeeded and the big-integer layer saw no
    // violated precondition (ibz_fault_*).
    ibz_fault_clear();
    let ok = protocols_keygen(&mut pkt, &mut skt);
    if ok != 1 || ibz_fault_get() {
        secret_key_wipe(&mut skt);
        return Err(if ok < 0 {
            nc_common::NcError::Rng
        } else {
            nc_common::NcError::Internal
        });
    }
    let mut sk = vec![0u8; SECRETKEY_BYTES];
    let mut pk = vec![0u8; PUBLICKEY_BYTES];
    secret_key_to_bytes(&mut sk, &skt, &pkt);
    public_key_to_bytes(&mut pk, &pkt);
    secret_key_wipe(&mut skt);
    Ok((pk, sk))
}

/// C: `sqisign_sign_signature`. Returns the detached signature (`SIGNATURE_BYTES` bytes).
pub fn sqisign_sign_signature(m: &[u8], sk: &[u8]) -> Result<Vec<u8>, nc_common::NcError> {
    if sk.len() != SECRETKEY_BYTES {
        return Err(nc_common::NcError::InvalidLength);
    }
    let mut skt = SecretKey::default();
    let mut pkt = PublicKey::default();
    let mut sigt = Signature::default();
    secret_key_init(&mut skt);
    // Fail closed (as the C library):
    //  1. The secret key is validated (upstream decoded it unchecked: a corrupted key made signing divide
    //     by zero, loop forever, or return success with a signature that does not verify).
    //  2. A violated precondition of the big-integer layer (ibz_fault_*) fails the operation.
    //  3. The signature is verified against the public key stored in the secret key before it is
    //     released (catches a key whose parts do not belong together and any miscomputation;
    //     verification only handles public data and costs about 10% of a signature).
    // None of this changes the signature of a valid key.
    ibz_fault_clear();
    if !secret_key_from_bytes_checked(&mut skt, &mut pkt, sk) || ibz_fault_get() {
        secret_key_wipe(&mut skt);
        return Err(nc_common::NcError::InvalidInput);
    }
    let ok = protocols_sign(&mut sigt, &pkt, &mut skt, m);
    secret_key_wipe(&mut skt);
    if ok < 0 {
        return Err(nc_common::NcError::Rng);
    }
    if ok == 0 || ibz_fault_get() {
        return Err(nc_common::NcError::Internal);
    }
    let mut sig = vec![0u8; SIGNATURE_BYTES];
    signature_to_bytes(&mut sig, &sigt);
    if !sqisign_verify(&sig, m, &sk[..PUBLICKEY_BYTES]) {
        nc_common::ct::memzero(&mut sig);
        return Err(nc_common::NcError::Internal);
    }
    Ok(sig)
}
