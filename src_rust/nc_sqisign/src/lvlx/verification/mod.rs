//! The SQIsign verification protocol and the public encodings (C: `src/verification/ref`:
//! `verification.h`, `lvlx/{common,encode_public,verify}.c`, and `sqisign_verify` / `sqisign_open` of
//! `src/sqisign.c`).
//!
//! The C code uses `ibz_t` for two trivial range checks on the response matrix; here they are done on
//! fixed-width unsigned integers (`ec::scalar`), so verification does not depend on the `mp` layer.
#![allow(non_snake_case, clippy::needless_return)]

use super::ec::scalar::*;
use super::ec::*;
use super::gf::*;
use super::hd::*;
use super::params::*;
use nc_common::keccak::Shake256;

/// C: `scalar_t` (`digit_t[NWORDS_ORDER]`).
pub type Scalar = [u64; NWORDS_ORDER];
/// C: `scalar_mtx_2x2_t`.
pub type ScalarMtx2x2 = [[Scalar; 2]; 2];

/// Type for the signature (C: `signature_t`).
#[derive(Clone, Copy, Debug)]
pub struct Signature {
    /// the Montgomery A-coefficient for the auxiliary curve
    pub E_aux_A: Fp2,
    /// the matrix of the desired basis
    pub mat_Bchall_can_to_B_chall: ScalarMtx2x2,
    pub chall_coeff: Scalar,
    pub hint_aux: u8,
    pub hint_chall: u8,
}

impl Default for Signature {
    fn default() -> Self {
        Signature {
            E_aux_A: Fp2::default(),
            mat_Bchall_can_to_B_chall: [[[0u64; NWORDS_ORDER]; 2]; 2],
            chall_coeff: [0u64; NWORDS_ORDER],
            hint_aux: 0,
            hint_chall: 0,
        }
    }
}

/// Type for the public keys (C: `public_key_t`).
#[derive(Clone, Copy, Debug, Default)]
pub struct PublicKey {
    /// the normalized A-coefficient of the Montgomery curve
    pub curve: EcCurve,
    pub hint_pk: u8,
}

/* ------------------------------------------------------------------------------------------- */
/* common.c                                                                                    */
/* ------------------------------------------------------------------------------------------- */

pub fn public_key_init(pk: &mut PublicKey) {
    ec_curve_init(&mut pk.curve);
}

/// Computes the challenge as the hash of the message, the commitment curve and the public key.
pub fn hash_to_challenge(scalar: &mut Scalar, pk: &PublicKey, com_curve: &EcCurve, message: &[u8]) {
    // We hash H("SQI" || pk || j(E_com) || message)

    // First we encode the public key to bytes and append the Montgomery A-invariant of the commitment curve.
    // The message is absorbed directly into SHAKE to avoid allocating space and copying it into the buffer.
    let mut buf = [0u8; PUBLICKEY_BYTES + FP2_ENCODED_BYTES];
    public_key_to_bytes(&mut buf, pk);
    fp2_encode(&mut buf[PUBLICKEY_BYTES..], &com_curve.A);

    *scalar = [0u64; NWORDS_ORDER]; // we are usually not writing the full value

    let mut ctx = Shake256::new();
    ctx.absorb(b"SQI");
    ctx.absorb(&buf);
    ctx.absorb(message);
    ctx.finalize();
    let mut out = [0u8; CHALLENGE_BYTES];
    ctx.squeeze(&mut out);
    decode_digits(scalar, &out, CHALLENGE_BYTES, NWORDS_ORDER);
}

/* ------------------------------------------------------------------------------------------- */
/* encode_public.c                                                                             */
/* ------------------------------------------------------------------------------------------- */

// digits

fn encode_digits(enc: &mut [u8], x: &[u64], nbytes: usize) {
    for (i, byte) in enc.iter_mut().enumerate().take(nbytes) {
        *byte = (x[i / 8] >> (8 * (i % 8))) as u8;
    }
}

fn decode_digits(x: &mut [u64], enc: &[u8], nbytes: usize, ndigits: usize) {
    for limb in x.iter_mut().take(ndigits) {
        *limb = 0;
    }
    for (i, &byte) in enc.iter().enumerate().take(nbytes) {
        x[i / 8] |= (byte as u64) << (8 * (i % 8));
    }
}

// fp2_t

fn fp2_to_bytes(enc: &mut [u8], x: &Fp2) -> usize {
    fp2_encode(enc, x);
    FP2_ENCODED_BYTES
}

fn fp2_from_bytes(x: &mut Fp2, enc: &[u8]) -> usize {
    // NB: as in C, the canonicity flag of fp2_decode is ignored (a non-canonical component decodes to 0)
    fp2_decode(x, enc);
    FP2_ENCODED_BYTES
}

// curves and points

fn proj_to_bytes(enc: &mut [u8], x: &Fp2, z: &Fp2) -> usize {
    let mut tmp = *z;
    fp2_inv(&mut tmp);
    let t = tmp;
    fp2_mul(&mut tmp, x, &t);
    fp2_to_bytes(enc, &tmp)
}

fn proj_from_bytes(x: &mut Fp2, z: &mut Fp2, enc: &[u8]) -> usize {
    let n = fp2_from_bytes(x, enc);
    fp2_set_one(z);
    n
}

fn ec_curve_to_bytes(enc: &mut [u8], curve: &EcCurve) -> usize {
    proj_to_bytes(enc, &curve.A, &curve.C)
}

fn ec_curve_from_bytes(curve: &mut EcCurve, enc: &[u8]) -> usize {
    *curve = EcCurve::default(); // C: memset(curve, 0, sizeof(*curve))
    proj_from_bytes(&mut curve.A, &mut curve.C, enc)
}

// public API

/// Encodes a public key into `enc[..PUBLICKEY_BYTES]`; returns the number of bytes written
/// (C returns the advanced pointer).
pub fn public_key_to_bytes(enc: &mut [u8], pk: &PublicKey) -> usize {
    let n = ec_curve_to_bytes(enc, &pk.curve);
    enc[n] = pk.hint_pk;
    n + 1
}

/// Decodes a public key from `enc[..PUBLICKEY_BYTES]`; returns the number of bytes read
/// (C returns the advanced pointer).
pub fn public_key_from_bytes(pk: &mut PublicKey, enc: &[u8]) -> usize {
    let n = ec_curve_from_bytes(&mut pk.curve, enc);
    pk.hint_pk = enc[n];
    n + 1
}

/// Strict decoding of a public key (C: `public_key_from_bytes_checked`): like
/// [`public_key_from_bytes`], but reports whether the encoding is canonical (both coordinates of the
/// Montgomery coefficient below p). `public_key_from_bytes` ignores the canonicity flag of
/// `fp2_decode` and silently replaces a non-canonical coordinate by 0.
pub fn public_key_from_bytes_checked(pk: &mut PublicKey, enc: &[u8]) -> bool {
    let mut chk = Fp2::default();
    let canonical = fp2_decode(&mut chk, enc);
    public_key_from_bytes(pk, enc);
    canonical == 0xFFFF_FFFF
}

/// Strict decoding of a signature (C: `signature_from_bytes_checked`): canonical encoding of the
/// auxiliary curve coefficient. The range of the matrix entries is checked by `protocols_verify`.
pub fn signature_from_bytes_checked(sig: &mut Signature, enc: &[u8]) -> bool {
    let mut chk = Fp2::default();
    let canonical = fp2_decode(&mut chk, enc);
    signature_from_bytes(sig, enc);
    canonical == 0xFFFF_FFFF
}

/// Encodes a signature into `enc[..SIGNATURE_BYTES]`.
pub fn signature_to_bytes(enc: &mut [u8], sig: &Signature) {
    let mut pos = fp2_to_bytes(enc, &sig.E_aux_A);

    encode_digits(
        &mut enc[pos..],
        &sig.mat_Bchall_can_to_B_chall[0][0],
        RESPONSE_BYTES,
    );
    pos += RESPONSE_BYTES;
    encode_digits(
        &mut enc[pos..],
        &sig.mat_Bchall_can_to_B_chall[0][1],
        RESPONSE_BYTES,
    );
    pos += RESPONSE_BYTES;
    encode_digits(
        &mut enc[pos..],
        &sig.mat_Bchall_can_to_B_chall[1][0],
        RESPONSE_BYTES,
    );
    pos += RESPONSE_BYTES;
    encode_digits(
        &mut enc[pos..],
        &sig.mat_Bchall_can_to_B_chall[1][1],
        RESPONSE_BYTES,
    );
    pos += RESPONSE_BYTES;

    encode_digits(&mut enc[pos..], &sig.chall_coeff, CHALLENGE_BYTES);
    pos += CHALLENGE_BYTES;

    enc[pos] = sig.hint_aux;
    enc[pos + 1] = sig.hint_chall;
    debug_assert!(pos + 2 == SIGNATURE_BYTES);
}

/// Decodes a signature from `enc[..SIGNATURE_BYTES]`.
pub fn signature_from_bytes(sig: &mut Signature, enc: &[u8]) {
    let mut pos = fp2_from_bytes(&mut sig.E_aux_A, enc);

    decode_digits(
        &mut sig.mat_Bchall_can_to_B_chall[0][0],
        &enc[pos..],
        RESPONSE_BYTES,
        NWORDS_ORDER,
    );
    pos += RESPONSE_BYTES;
    decode_digits(
        &mut sig.mat_Bchall_can_to_B_chall[0][1],
        &enc[pos..],
        RESPONSE_BYTES,
        NWORDS_ORDER,
    );
    pos += RESPONSE_BYTES;
    decode_digits(
        &mut sig.mat_Bchall_can_to_B_chall[1][0],
        &enc[pos..],
        RESPONSE_BYTES,
        NWORDS_ORDER,
    );
    pos += RESPONSE_BYTES;
    decode_digits(
        &mut sig.mat_Bchall_can_to_B_chall[1][1],
        &enc[pos..],
        RESPONSE_BYTES,
        NWORDS_ORDER,
    );
    pos += RESPONSE_BYTES;

    decode_digits(
        &mut sig.chall_coeff,
        &enc[pos..],
        CHALLENGE_BYTES,
        NWORDS_ORDER,
    );
    pos += CHALLENGE_BYTES;

    sig.hint_aux = enc[pos];
    sig.hint_chall = enc[pos + 1];
    debug_assert!(pos + 2 == SIGNATURE_BYTES);
}

/* ------------------------------------------------------------------------------------------- */
/* verify.c                                                                                    */
/* ------------------------------------------------------------------------------------------- */

const _: () = assert!(
    CHALLENGE_BITS + EC_EXTRA_TORSION <= TORSION_EVEN_POWER,
    "challenge isogeny length exceeds the available 2-power torsion (TORSION_EVEN_POWER)"
);

// Check that the basis change matrix elements are canonical representatives modulo 2^(RESPONSE_BITS + 2),
// and that the matrix is normalized (see NormalizeMatrix() in the specification).
fn check_canonical_basis_change_matrix(sig: &Signature) -> i32 {
    let mut one: Scal = [0u64; SCAL_N];
    one[0] = 1;
    let mid = scal_shl(&one, (RESPONSE_BITS + HD_EXTRA_TORSION - 1) as u32);
    let bound = scal_shl(&mid, 1);

    let mut normal = false;
    for i in 0..2 {
        for j in 0..2 {
            let tmp = scal_copy_bits(
                &sig.mat_Bchall_can_to_B_chall[i][j],
                (NWORDS_ORDER * 64) as i32,
            );
            // (tmp is never negative)
            if scal_cmp(&tmp, &bound) >= 0 {
                return 0;
            }

            // normalized?
            if normal {
                continue;
            }
            let r = scal_cmp(&tmp, &mid);
            if r > 0 {
                return 0;
            }
            normal = r < 0 && !scal_is_zero(&tmp);
        }
    }

    return 1;
}

// Compute the 2^n isogeny from the signature with kernel P + [chall_coeff]Q and store the codomain in E_chall
fn compute_challenge_verify(
    E_chall: &mut EcCurve,
    sig: &Signature,
    Epk: &EcCurve,
    hint_pk: u8,
) -> i32 {
    let mut bas_EA = EcBasis::default();
    let mut phi_chall = EcIsogEven::default();

    // Set domain and length of 2^n isogeny
    ec_copy_curve(&mut phi_chall.curve, Epk);
    phi_chall.length = (CHALLENGE_BITS + EC_EXTRA_TORSION) as u32;

    // Compute the basis from the supplied hint
    if ec_curve_to_basis_2f_from_hint(
        &mut bas_EA,
        &mut phi_chall.curve,
        (CHALLENGE_BITS + EC_EXTRA_TORSION) as i32,
        hint_pk,
    ) == 0
    {
        // canonical
        return 0;
    }

    // recovering the exact challenge
    {
        if ec_ladder3pt(
            &mut phi_chall.kernel,
            &sig.chall_coeff,
            &bas_EA.P,
            &bas_EA.Q,
            &bas_EA.PmQ,
            &phi_chall.curve,
        ) == 0
        {
            return 0;
        };
    }

    // Compute the codomain
    ec_copy_curve(E_chall, &phi_chall.curve);
    if iso_isogeny_2chain(E_chall, &phi_chall) != 0 {
        return 0;
    }
    return 1;
}

// same as matrix_application_even_basis() in id2iso.c, with some modifications:
// - this version works with a matrix of scalars (not ibz_t).
// - reduction modulo 2^f of matrix elements is removed here, because it is
//   assumed that the elements are already cannonical representatives modulo
//   2^f; this is ensured by calling check_canonical_basis_change_matrix() at
//   the beginning of protocols_verify().
fn matrix_scalar_application_even_basis(
    bas: &mut EcBasis,
    E: &mut EcCurve,
    mat: &ScalarMtx2x2,
    f: i32,
) -> i32 {
    let tmp_bas = *bas;

    // For a matrix [[a, c], [b, d]] we compute:
    //
    // first basis element R = [a]P + [b]Q
    if ec_biscalar_mul_verif(&mut bas.P, &mat[0][0], &mat[1][0], f, &tmp_bas, E) == 0 {
        return 0;
    }
    // second basis element S = [c]P + [d]Q
    if ec_biscalar_mul_verif(&mut bas.Q, &mat[0][1], &mat[1][1], f, &tmp_bas, E) == 0 {
        return 0;
    }

    return 1;
}

// Compute the bases for the challenge and auxillary curve from the canonical bases. Challenge basis is reconstructed
// from the compressed scalars within the challenge.
fn challenge_and_aux_basis_verify(
    B_chall_can: &mut EcBasis,
    B_aux_can: &mut EcBasis,
    E_chall: &mut EcCurve,
    E_aux: &mut EcCurve,
    sig: &Signature,
) -> i32 {
    if ec_curve_to_basis_2f_from_hint(
        B_chall_can,
        E_chall,
        (RESPONSE_BITS + HD_EXTRA_TORSION) as i32,
        sig.hint_chall,
    ) == 0
    {
        return 0;
    }

    if ec_curve_to_basis_2f_from_hint(
        B_aux_can,
        E_aux,
        (RESPONSE_BITS + HD_EXTRA_TORSION) as i32,
        sig.hint_aux,
    ) == 0
    {
        return 0;
    }

    // applying the change matrix on the basis of E_chall
    return matrix_scalar_application_even_basis(
        B_chall_can,
        E_chall,
        &sig.mat_Bchall_can_to_B_chall,
        (RESPONSE_BITS + HD_EXTRA_TORSION) as i32,
    );
}

// The commitment curve can be recovered from the codomain of the 2D isogeny built from the bases computed during
// verification.
fn compute_commitment_curve_verify(
    E_com: &mut EcCurve,
    B_chall_can: &EcBasis,
    B_aux_can: &EcBasis,
    E_chall: &EcCurve,
    E_aux: &EcCurve,
) -> i32 {
    // now compute the dim2 isogeny from Echall x E_aux -> E_com x E_aux' of kernel B_chall_can x B_aux_can

    // first we set-up the kernel
    let mut EchallxEaux = ThetaCoupleCurve::default();
    ec_copy_curve(&mut EchallxEaux.E1, E_chall);
    ec_copy_curve(&mut EchallxEaux.E2, E_aux);

    let mut dim_two_ker = ThetaKernelCouplePoints::default();
    theta_copy_bases_to_kernel(&mut dim_two_ker, B_chall_can, B_aux_can);

    // computing the isogeny
    let mut codomain = ThetaCoupleCurve::default();

    let codomain_splits = theta_chain_compute_and_eval_verify(
        RESPONSE_BITS as u16,
        &mut EchallxEaux,
        &dim_two_ker,
        &mut codomain,
        &mut [],
        0,
    );

    // computing the commitment curve
    // its always the first one because of our (2^n,2^n)-isogeny formulae
    // on failure the chain leaves codomain unset, and the caller discards E_com
    if codomain_splits != 0 {
        ec_copy_curve(E_com, &codomain.E1);
    }

    return codomain_splits;
}

/// SQIsign verification: returns 1 if the signature verifies, 0 otherwise.
pub fn protocols_verify(sig: &mut Signature, pk: &PublicKey, m: &[u8]) -> i32 {
    if check_canonical_basis_change_matrix(sig) == 0 {
        return 0;
    }

    // check the public curve is valid
    if ec_curve_verify_A(&pk.curve.A) == 0 {
        return 0;
    }

    // Set auxiliary curve from the A-coefficient within the signature
    let mut E_aux = EcCurve::default();
    if ec_curve_init_from_A(&mut E_aux, &sig.E_aux_A) == 0 {
        return 0; // invalid curve
    }

    // computation of the challenge
    let mut E_chall = EcCurve::default();
    if compute_challenge_verify(&mut E_chall, sig, &pk.curve, pk.hint_pk) == 0 {
        return 0;
    }

    // Computation of the canonical bases for the challenge and aux curve
    let mut B_chall_can = EcBasis::default();
    let mut B_aux_can = EcBasis::default();

    if challenge_and_aux_basis_verify(
        &mut B_chall_can,
        &mut B_aux_can,
        &mut E_chall,
        &mut E_aux,
        sig,
    ) == 0
    {
        return 0;
    }

    // We can recover the commitment curve with a 2D isogeny
    // The supplied signature did not compute an isogeny between eliptic products and so definitely is an invalid
    // signature.
    let mut E_com = EcCurve::default();
    if compute_commitment_curve_verify(&mut E_com, &B_chall_can, &B_aux_can, &E_chall, &E_aux) == 0
    {
        return 0;
    }

    let mut chk_chall: Scalar = [0u64; NWORDS_ORDER];

    // recomputing the challenge vector
    hash_to_challenge(&mut chk_chall, pk, &E_com, m);

    // performing the final check
    for i in 0..NWORDS_ORDER {
        if sig.chall_coeff[i] != chk_chall[i] {
            return 0;
        }
    }
    return 1;
}

/* ------------------------------------------------------------------------------------------- */
/* sqisign.c (verification entry points)                                                       */
/* ------------------------------------------------------------------------------------------- */

/// Verifies the detached signature `sig` of `msg` under the encoded public key `pk`
/// (C: `sqisign_verify` plus the length checks of `nc_sqisign_api.c`). Wrong lengths give `false`.
pub fn sqisign_verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if sig.len() != SIGNATURE_BYTES || pk.len() != PUBLICKEY_BYTES {
        return false;
    }

    let mut pkt = PublicKey::default();
    let mut sigt = Signature::default();

    // Strict decoding: upstream ignored the canonicity flag of fp2_decode, so a public key or signature
    // with a coordinate >= p was accepted with that coordinate silently replaced by 0. Honest
    // encodings are always canonical; non-canonical ones are rejected.
    if !public_key_from_bytes_checked(&mut pkt, pk) || !signature_from_bytes_checked(&mut sigt, sig)
    {
        return false;
    }

    protocols_verify(&mut sigt, &pkt, msg) != 0
}

/// Verifies a signed message `sm = signature || message` and returns the message (C: `sqisign_open`).
pub fn sqisign_open(sm: &[u8], pk: &[u8]) -> Option<Vec<u8>> {
    if sm.len() < SIGNATURE_BYTES {
        return None;
    }
    let (sig, msg) = sm.split_at(SIGNATURE_BYTES);
    if sqisign_verify(sig, msg, pk) {
        Some(msg.to_vec())
    } else {
        None
    }
}

#[cfg(test)]
mod diff_tests;
#[cfg(test)]
mod tests;
