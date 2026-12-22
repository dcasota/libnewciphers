//! Key generation, signing and verification (port of `sdith_signature.c`).

use crate::field::{Fe, Field, FE_ZERO};
use crate::params::*;
use crate::piop::{prover_mux_circuit, verifier_mux_circuit};
use crate::rsd;
use crate::vole::*;
use nc_common::ct::{memzero, wipe};

/// Byte offsets of the signature fields.
struct SigLayout {
    salt: usize,
    sibling_path: usize,
    hidden_cmt: usize,
    corr_u: usize,
    cchk_u: usize,
    in_pub: usize,
    cz_pub: usize,
    hash_piop: usize,
    pow_ctr: usize,
    end: usize,
}

fn layout(e: &Ext) -> SigLayout {
    let lb = e.lb;
    let salt = 0;
    let sibling_path = salt + lb;
    let hidden_cmt = sibling_path + e.p.target_topen * lb;
    let corr_u = hidden_cmt + e.tau * 2 * lb;
    let cchk_u = corr_u + e.lbyte * (e.tau - 1);
    let in_pub = cchk_u + e.num_cchk_pairs / 8;
    let cz_pub = in_pub + e.num_inputs_pairs.div_ceil(8);
    let hash_piop = cz_pub + (e.degree - 1) * lb;
    let pow_ctr = hash_piop + 2 * lb;
    let end = pow_ctr + PROOFOW_CTR_REVEALED_BYTES;
    SigLayout {
        salt,
        sibling_path,
        hidden_cmt,
        corr_u,
        cchk_u,
        in_pub,
        cz_pub,
        hash_piop,
        pow_ctr,
        end,
    }
}

/// Key generation from `2 * lambda / 8` entropy bytes (pk seed, then sk seed).
/// Returns (pk, sk) with sk = pk seed | y | encoded solution.
pub(crate) fn keygen(e: &Ext, entropy: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let lb = e.lb;
    let pk_seed = &entropy[..lb];
    let sk_seed = &entropy[lb..2 * lb];
    let (y, mut solution) = rsd::generate_instance(e, sk_seed, pk_seed);
    let mut encoded = rsd::encode_solution(e, &solution);
    rsd::wipe_u32(&mut solution);
    let mut pk = Vec::with_capacity(e.pk_bytes);
    pk.extend_from_slice(pk_seed);
    pk.extend_from_slice(&y);
    let mut sk = Vec::with_capacity(e.sk_bytes);
    sk.extend_from_slice(&pk);
    sk.extend_from_slice(&encoded);
    memzero(&mut encoded);
    debug_assert_eq!(pk.len(), e.pk_bytes);
    debug_assert_eq!(sk.len(), e.sk_bytes);
    (pk, sk)
}

/// Signs `message` with `2 * lambda / 8` entropy bytes (global salt, then GGM root seed).
pub(crate) fn sign(e: &Ext, message: &[u8], sk: &[u8], entropy: &[u8]) -> Option<Vec<u8>> {
    let f = &e.field;
    let lb = e.lb;
    let lay = layout(e);
    debug_assert_eq!(lay.end, e.sig_bytes);
    let mut sig = vec![0u8; e.sig_bytes];

    let pkey_seed = &sk[..lb];
    let pkey_y = &sk[lb..lb + e.rsd_codim_bytes];
    let sk_encoded = &sk[lb + e.rsd_codim_bytes..];

    // public: the salt is a signature field (sent in the clear).
    let salt = entropy[..lb].to_vec();
    let mut root_seed = entropy[lb..2 * lb].to_vec();
    sig[lay.salt..lay.salt + lb].copy_from_slice(&salt);

    // ---- Phase 0: VOLE pairs ----
    let (hash_com, mut u, mut v) = prover_generate(e, &salt, &root_seed);
    // rows kappa*tau .. lambda of v are zero; transpose to L elements of F_lambda
    let mut v2 = transpose(e, &v);
    memzero(&mut v);
    // correction terms: u_{i+1} ^ u_0 (in place, as in C)
    {
        let (u0, rest) = u.split_at_mut(e.lslice);
        for i in 0..e.tau - 1 {
            for (d, s) in rest[i * e.lslice..(i + 1) * e.lslice]
                .iter_mut()
                .zip(u0.iter())
            {
                *d ^= *s;
            }
            let dst = lay.corr_u + i * e.lbyte;
            sig[dst..dst + e.lbyte].copy_from_slice(&rest[i * e.lslice..i * e.lslice + e.lbyte]);
        }
    }
    let corr_u = sig[lay.corr_u..lay.corr_u + (e.tau - 1) * e.lbyte].to_vec();

    // round 1 hash
    let mut hash_aux = vec![0u8; 2 * lb];
    e.hash(&[&[HASH_AUX_PREFIX], &hash_com, &corr_u], &mut hash_aux);
    // public: Fiat-Shamir challenge (round 1); the verifier recomputes it from signature
    // data, and it only seeds the public consistency-check matrix.

    let ncchk = e.num_cchk_pairs;
    let num_inputs = e.num_inputs_pairs;
    let num_inputs_padded = (num_inputs + 7) & !7;
    let u_in = ncchk / 8;
    let v_in = ncchk * lb;
    let u_cz = (ncchk + num_inputs_padded) / 8;
    let v_cz = (ncchk + num_inputs_padded) * lb;

    // VOLE consistency check
    let cmat = cchk_matrix(e, &hash_aux);
    let (cchk_u, mut cchk_res_v) = prover_cchk(e, &u[..e.lbyte], &v2, &cmat);
    sig[lay.cchk_u..lay.cchk_u + ncchk / 8].copy_from_slice(&cchk_u);

    // ---- Phase 1: witness / masking polynomials ----
    // f2 -> F_lambda, degree-1 polynomials: (sum_j v_j X^j, u packed)
    let dm1 = e.degree - 1;
    let mut rvp = vec![FE_ZERO; 2 * dm1];
    for i in 0..dm1 {
        rvp[2 * i] = f.sum_pow2(&v2[v_cz + lb * e.lambda * i..]);
        rvp[2 * i + 1] = f.load(&u[u_cz + lb * i..]);
    }
    // deg 1 -> deg d-1 (in place), then std -> cst (coefficient reversal)
    let mut rvp_f_cz = vec![FE_ZERO; e.degree];
    rvp_f_cz[0] = rvp[0];
    for i in 1..dm1 {
        rvp_f_cz[i] = Field::add(&rvp[2 * i], &rvp[2 * i - 1]);
    }
    rvp_f_cz[dm1] = rvp[2 * dm1 - 1];
    rvp_f_cz.reverse();
    wipe(&mut rvp);

    // secret inputs and their publication
    let in_pub_bytes = num_inputs.div_ceil(8);
    {
        let pubs = &mut sig[lay.in_pub..lay.in_pub + in_pub_bytes];
        for (k, p) in pubs.iter_mut().enumerate() {
            *p = u[u_in + k] ^ sk_encoded[k];
        }
        if num_inputs & 7 != 0 {
            pubs[in_pub_bytes - 1] &= (1u8 << (num_inputs & 7)) - 1;
        }
    }
    let mut inputs_f = vec![0u8; 2 * lb * num_inputs];
    for i in 0..num_inputs {
        inputs_f[2 * i * lb] = (sk_encoded[i >> 3] >> (i & 7)) & 1;
        inputs_f[(2 * i + 1) * lb..(2 * i + 2) * lb]
            .copy_from_slice(&v2[v_in + i * lb..v_in + (i + 1) * lb]);
    }
    memzero(&mut u);
    memzero(&mut v2);

    let mut hash_lines = vec![0u8; 2 * lb];
    e.hash(
        &[
            &[HASH_LINES_PREFIX],
            &hash_aux,
            &cchk_u,
            &cchk_res_v,
            &sig[lay.in_pub..lay.in_pub + in_pub_bytes],
        ],
        &mut hash_lines,
    );
    memzero(&mut cchk_res_v);
    // public: Fiat-Shamir challenge (round 2); recomputed by the verifier, it seeds the
    // public PIOP batching challenges chall_a / chall_unitary.

    // ---- PIOP (prover side) ----
    let mut chall = vec![0u8; lb * (e.rsd_codim_limbs + e.rsd_w)];
    e.hash(&[&hash_lines], &mut chall);
    let (chall_a, chall_unitary) = chall.split_at(lb * e.rsd_codim_limbs);
    let (chall_a_h, chall_a_y) = rsd::public_key_times_challenge(e, chall_a, pkey_seed, pkey_y);

    let mut res_f = vec![FE_ZERO; e.degree + 1];
    res_f[0] = chall_a_y;
    let mut mux_f = vec![0u8; (e.degree + 1) * lb];
    for i in 0..e.rsd_w {
        prover_mux_circuit(
            e,
            &mut mux_f,
            &inputs_f[2 * lb * e.mux_inputs * i..2 * lb * e.mux_inputs * (i + 1)],
            &chall_a_h[lb * e.rsd_npw * i..lb * e.rsd_npw * (i + 1)],
            &chall_unitary[lb * i..lb * (i + 1)],
        );
        for (k, r) in res_f.iter_mut().enumerate() {
            *r = Field::add(r, &f.load(&mux_f[k * lb..]));
        }
    }
    memzero(&mut inputs_f);
    memzero(&mut mux_f);
    // check-zero gate: publication of degree d-1 (the constant term of res_f is zero)
    let mut cz_pub_full = vec![0u8; e.degree * lb];
    for i in 0..e.degree {
        f.store(
            &mut cz_pub_full[i * lb..],
            &Field::add(&rvp_f_cz[i], &res_f[i + 1]),
        );
    }
    wipe(&mut res_f);
    wipe(&mut rvp_f_cz);
    sig[lay.cz_pub..lay.cz_pub + (e.degree - 1) * lb].copy_from_slice(&cz_pub_full[lb..]);

    let mut hash_piop = vec![0u8; 2 * lb];
    e.hash(
        &[
            &[HASH_PIOP_PREFIX],
            pkey_seed,
            pkey_y,
            &hash_lines,
            &cz_pub_full,
            message,
        ],
        &mut hash_piop,
    );
    sig[lay.hash_piop..lay.hash_piop + 2 * lb].copy_from_slice(&hash_piop);
    // public: Fiat-Shamir challenge (round 3), written into the signature. The proof-of-work
    // grinding, delta0/delta1 and the hidden-leaf indexes of the GGM opening are all derived
    // from it (the verifier recomputes them).

    // ---- open one random evaluation ----
    let mut pow = ProofOfWork::new(e, &hash_piop);
    let mut pow_ctr: u64 = 0;
    let (hidden, topen) = loop {
        let delta0 = pow.grind(&mut pow_ctr)?;
        if bitvec_is_zero(&delta0, e.tau * e.kappa) {
            // An all-zero delta0 is rejected by the verifier: move on to the next counter
            // (as the C library does; upstream retried the same counter forever).
            pow_ctr += 1;
            continue;
        }
        let hidden = hidden_leaves_indexes(e, &delta0);
        let topen = estimate_topen(&hidden);
        if topen <= e.p.target_topen {
            break (hidden, topen);
        }
        pow_ctr += 1;
    };
    sig[lay.pow_ctr..lay.pow_ctr + 4].copy_from_slice(&(pow_ctr as u32).to_le_bytes());

    let (sibling_seeds, hidden_commits) = open_sibling_path(e, &root_seed, &salt, &hidden, topen);
    memzero(&mut root_seed);
    // unused part of the sibling path stays zero
    sig[lay.sibling_path..lay.sibling_path + topen * lb].copy_from_slice(&sibling_seeds);
    sig[lay.hidden_cmt..lay.hidden_cmt + e.tau * 2 * lb].copy_from_slice(&hidden_commits);
    Some(sig)
}

/// Verifies a signature of exactly `sig_bytes` bytes.
pub(crate) fn verify(e: &Ext, sig: &[u8], message: &[u8], pk: &[u8]) -> bool {
    let f = &e.field;
    let lb = e.lb;
    let lay = layout(e);
    if sig.len() != e.sig_bytes || pk.len() != e.pk_bytes {
        return false;
    }
    let pkey_seed = &pk[..lb];
    let pkey_y = &pk[lb..];
    let salt = &sig[lay.salt..lay.salt + lb];
    let sibling_path = &sig[lay.sibling_path..lay.hidden_cmt];
    let hidden_cmt = &sig[lay.hidden_cmt..lay.corr_u];
    let corr_u = &sig[lay.corr_u..lay.cchk_u];
    let cchk_u = &sig[lay.cchk_u..lay.in_pub];
    let in_pub = &sig[lay.in_pub..lay.cz_pub];
    let cz_pub = &sig[lay.cz_pub..lay.hash_piop];
    let hash_piop = &sig[lay.hash_piop..lay.pow_ctr];
    let num_inputs = e.num_inputs_pairs;

    // the publication must have trailing zeros
    if num_inputs & 7 != 0 && in_pub[in_pub.len() - 1] >> (num_inputs & 7) != 0 {
        return false;
    }

    // ---- recompute the opening point ----
    let ctr = u32::from_le_bytes(sig[lay.pow_ctr..lay.pow_ctr + 4].try_into().unwrap()) as u64;
    let mut pow = ProofOfWork::new(e, hash_piop);
    let delta0 = match pow.verify(ctr) {
        Some(d) => d,
        None => return false,
    };
    if bitvec_is_zero(&delta0, e.tau * e.kappa) {
        return false;
    }
    let hidden = hidden_leaves_indexes(e, &delta0);
    let topen = estimate_topen(&hidden);
    if topen > e.p.target_topen {
        return false;
    }
    // the unused part of the sibling path must be zero
    if sibling_path[topen * lb..].iter().any(|&b| b != 0) {
        return false;
    }
    let delta1 = delta1_from_delta0(e, &delta0);
    let d1 = f.load(&delta1);
    let d2 = f.inv(&d1);

    // ---- VOLE reconstruction ----
    let mut corr = vec![0u8; e.lslice * e.tau];
    for i in 0..e.tau - 1 {
        corr[(i + 1) * e.lslice..(i + 1) * e.lslice + e.lbyte]
            .copy_from_slice(&corr_u[i * e.lbyte..(i + 1) * e.lbyte]);
    }
    let (hash_com, q) = verifier_open(
        e,
        &mut corr,
        &hidden,
        hidden_cmt,
        sibling_path,
        topen,
        salt,
        &delta1,
    );
    let q2 = transpose(e, &q);

    let ncchk = e.num_cchk_pairs;
    let num_inputs_padded = (num_inputs + 7) & !7;
    let q_in = ncchk * lb;
    let q_cz = (ncchk + num_inputs_padded) * lb;

    let mut hash_aux = vec![0u8; 2 * lb];
    e.hash(&[&[HASH_AUX_PREFIX], &hash_com, corr_u], &mut hash_aux);
    let cmat = cchk_matrix(e, &hash_aux);
    let cchk_res_v = verifier_cchk(e, cchk_u, &q2, &cmat, &delta1);
    let mut hash_lines = vec![0u8; 2 * lb];
    e.hash(
        &[&[HASH_LINES_PREFIX], &hash_aux, cchk_u, &cchk_res_v, in_pub],
        &mut hash_lines,
    );

    // ---- PIOP (verifier side), evaluated at delta2 = 1 / delta1 ----
    let dm1 = e.degree - 1;
    // f2 -> F_lambda, then deg 1 -> deg d-1 (Horner in delta1), then std -> cst
    let mut tmp: Fe = f.sum_pow2(&q2[q_cz + lb * e.lambda * (dm1 - 1)..]);
    for i in (0..dm1 - 1).rev() {
        tmp = f.mul(&tmp, &d1);
        tmp = Field::add(&tmp, &f.sum_pow2(&q2[q_cz + lb * e.lambda * i..]));
    }
    let rvp_q_cz = f.mul(&tmp, &f.pow(&d2, dm1 as u64));

    let mut inputs_q = vec![0u8; lb * num_inputs];
    for i in 0..num_inputs {
        let mut x = f.mul(&f.load(&q2[q_in + i * lb..]), &d2);
        x[0] ^= ((in_pub[i >> 3] >> (i & 7)) & 1) as u64;
        f.store(&mut inputs_q[i * lb..], &x);
    }

    let mut chall = vec![0u8; lb * (e.rsd_codim_limbs + e.rsd_w)];
    e.hash(&[&hash_lines], &mut chall);
    let (chall_a, chall_unitary) = chall.split_at(lb * e.rsd_codim_limbs);
    let (chall_a_h, chall_a_y) = rsd::public_key_times_challenge(e, chall_a, pkey_seed, pkey_y);
    let mut res_q = chall_a_y;
    for i in 0..e.rsd_w {
        let mux_q = verifier_mux_circuit(
            e,
            &inputs_q[lb * e.mux_inputs * i..lb * e.mux_inputs * (i + 1)],
            &chall_a_h[lb * e.rsd_npw * i..lb * e.rsd_npw * (i + 1)],
            &chall_unitary[lb * i..lb * (i + 1)],
        );
        res_q = Field::add(&res_q, &mux_q);
    }

    // check-zero: reconstruct alpha_1 from alpha_2..alpha_d and the VOLE evaluations
    let mut partial = f.load(&cz_pub[(e.degree - 2) * lb..]);
    for i in (0..e.degree - 2).rev() {
        partial = f.mul(&partial, &d2);
        partial = Field::add(&partial, &f.load(&cz_pub[i * lb..]));
    }
    partial = f.mul(&partial, &d2);
    partial = Field::add(&partial, &rvp_q_cz);
    partial = Field::add(&partial, &f.mul(&res_q, &d1));
    let mut cz_pub_full = vec![0u8; e.degree * lb];
    f.store(&mut cz_pub_full, &partial);
    cz_pub_full[lb..].copy_from_slice(cz_pub);

    let mut h = vec![0u8; 2 * lb];
    e.hash(
        &[
            &[HASH_PIOP_PREFIX],
            pkey_seed,
            pkey_y,
            &hash_lines,
            &cz_pub_full,
            message,
        ],
        &mut h,
    );
    // public data only: a plain comparison is fine (the C code uses memcmp)
    h.as_slice() == hash_piop
}
