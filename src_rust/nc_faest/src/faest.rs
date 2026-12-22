//! FAEST key generation, signing and verification (`faest_impl.c`, `faest_<ps>.c` and the
//! libnewciphers wrapper `nc_faest.c`).

use crate::bavc::{self, max_node_depth};
use crate::fields::{bf_add_assign, Gf};
use crate::owf_proof;
use crate::params::{Params, D_ZK, IV_SIZE, MAX_TAU, N_MASK};
use crate::rijndael::{extend_witness, owf};
use crate::ro::{h4, Xof, DS_H2_0, DS_H2_1, DS_H2_2, DS_H2_3, DS_H3};
use crate::uhash::vole_hash;
use crate::utils::{decode_all_chall_3, get_bit};
use crate::vole::{vole_commit, vole_reconstruct};
use nc_common::ct::memzero;
use nc_common::{randombytes, NcError};

const MAX_LAMBDA_BYTES: usize = 32;

/// Byte offsets of the signature fields:
/// `c || c_mult || u_tilde || d || a1toi_tilde || decom_i || chall_3 || iv_pre || ctr`.
struct Layout {
    c_mult: usize,
    u_tilde: usize,
    d: usize,
    a1toi: usize,
    decom_i: usize,
    chall_3: usize,
    iv_pre: usize,
    ctr: usize,
}

impl Layout {
    fn new(p: &Params) -> Layout {
        let lb = p.lambda_bytes();
        let c_mult = (p.tau - 1) * p.ell / 8;
        let u_tilde = c_mult + N_MASK * p.n_mult.div_ceil(8);
        let d = u_tilde + 4 * lb;
        let a1toi = d + p.ell / 8;
        let decom_i = a1toi + (D_ZK - 1) * lb;
        let ctr = p.sig_size - 4;
        let iv_pre = ctr - IV_SIZE;
        let chall_3 = iv_pre - lb;
        debug_assert_eq!(
            decom_i + (if p.is_em() { 2 } else { 3 }) * p.tau * lb + p.t_open * lb,
            chall_3
        );
        Layout {
            c_mult,
            u_tilde,
            d,
            a1toi,
            decom_i,
            chall_3,
            iv_pre,
            ctr,
        }
    }
}

fn hash_mu(mu: &mut [u8], owf_input: &[u8], owf_output: &[u8], msg: &[u8], lambda: usize) {
    let mut ctx = Xof::new(lambda);
    ctx.update(owf_input);
    ctx.update(owf_output);
    ctx.update(msg);
    ctx.finish(DS_H2_0, mu);
}

#[allow(clippy::too_many_arguments)]
fn hash_challenge_1(
    chall_1: &mut [u8],
    mu: &[u8],
    hcom: &[u8],
    c: &[u8],
    c_mult: &[u8],
    iv_pre: &[u8],
    lambda: usize,
) {
    let mut ctx = Xof::new(lambda);
    ctx.update(mu);
    ctx.update(hcom);
    ctx.update(c);
    ctx.update(c_mult);
    ctx.update(&iv_pre[..IV_SIZE]);
    ctx.finish(DS_H2_1, chall_1);
}

/// `true` if the bits `start..lambda` of `chall_3` are zero.
fn check_challenge_3(chall_3: &[u8], start: usize, lambda: usize) -> bool {
    let lambda_bytes = lambda / 8;
    let mut res: u8 = if start % 8 != 0 {
        chall_3[start / 8] >> (start % 8)
    } else {
        0
    };
    for b in chall_3[start.div_ceil(8)..lambda_bytes].iter() {
        res |= *b;
    }
    res == 0
}

fn valid_key(p: &Params, sk: &[u8]) -> bool {
    let key = &sk[p.owf_input_size..];
    (get_bit(key, 0) & get_bit(key, 1)) == 0
}

/// Key generation: `(pk, sk)` with `pk = owf_input || owf_output`, `sk = owf_input || owf_key`.
pub(crate) fn keypair(p: &Params) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let in_size = p.owf_input_size;
    let mut sk = vec![0u8; p.sk_size()];
    let res = (|| {
        loop {
            randombytes(&mut sk[in_size..])?;
            // public: the restart only reveals that a discarded key was rejected
            if valid_key(p, &sk) {
                break;
            }
        }
        randombytes(&mut sk[..in_size])
    })();
    if let Err(e) = res {
        // like the C wrapper: an RNG failure is an error and the secret key is wiped
        memzero(&mut sk);
        return Err(e);
    }
    let mut pk = vec![0u8; p.pk_size()];
    pk[..in_size].copy_from_slice(&sk[..in_size]);
    owf(p, &sk[in_size..], &sk[..in_size], &mut pk[in_size..]);
    Ok((pk, sk))
}

/// `faest_<ps>_validate_keypair`: `true` if `sk` obeys the key-generation rule and `pk` is the
/// public key that belongs to it. Wrong lengths give `false`.
pub(crate) fn validate_keypair(p: &Params, pk: &[u8], sk: &[u8]) -> bool {
    // public: lengths
    if pk.len() != p.pk_size() || sk.len() != p.sk_size() {
        return false;
    }
    // public: an honestly generated key always passes; only a malformed key is revealed as such
    if !valid_key(p, sk) {
        return false;
    }
    let in_size = p.owf_input_size;
    let mut pk_check = vec![0u8; p.pk_size()];
    pk_check[..in_size].copy_from_slice(&sk[..in_size]);
    owf(p, &sk[in_size..], &sk[..in_size], &mut pk_check[in_size..]);
    // comparison without early exit (faest_timingsafe_bcmp)
    let mut diff = 0u8;
    for (a, b) in pk_check.iter().zip(pk.iter()) {
        diff |= a ^ b;
    }
    memzero(&mut pk_check);
    diff == 0
}

/// FAEST.Sign with caller-supplied randomness `rho` (any length), with the checks of the
/// secret key: its length, and the key-generation rule on the OWF key. A key that breaks the
/// rule is outside the domain of the scheme (signing with it gives a signature that does not
/// verify); the C library refuses it since faest-ref 3.1.0, and so does this port.
pub(crate) fn sign_with_randomness_checked(
    p: &Params,
    msg: &[u8],
    sk: &[u8],
    rho: &[u8],
) -> Result<Vec<u8>, NcError> {
    if sk.len() != p.sk_size() {
        return Err(NcError::InvalidLength);
    }
    // public: an honestly generated key always passes; only a malformed key is revealed as such
    if !valid_key(p, sk) {
        return Err(NcError::InvalidInput);
    }
    Ok(sign_with_randomness(p, msg, sk, rho))
}

/// Signs `msg` with fresh randomness from `nc_common::randombytes`.
pub(crate) fn sign(p: &Params, msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    if sk.len() != p.sk_size() {
        return Err(NcError::InvalidLength);
    }
    let mut rho = [0u8; MAX_LAMBDA_BYTES];
    let lb = p.lambda_bytes();
    if let Err(e) = randombytes(&mut rho[..lb]) {
        memzero(&mut rho);
        return Err(e);
    }
    // like the C code: rho is drawn first, then the key is checked
    let sig = sign_with_randomness_checked(p, msg, sk, &rho[..lb]);
    memzero(&mut rho);
    sig
}

/// FAEST.Sign with the given randomness `rho`.
pub(crate) fn sign_with_randomness(p: &Params, msg: &[u8], sk: &[u8], rho: &[u8]) -> Vec<u8> {
    let in_size = p.owf_input_size;
    let (owf_input, owf_key) = sk.split_at(in_size);
    let mut owf_output = [0u8; 32];
    let owf_output = &mut owf_output[..p.owf_output_size];
    // public: the OWF output is part of the public key
    owf(p, owf_key, owf_input, owf_output);
    let mut witness = extend_witness(p, owf_key, owf_input);

    let gf = Gf::for_lambda(p.lambda);
    let lo = Layout::new(p);
    let ell = p.ell;
    let ell_bytes = ell / 8;
    let lambda = p.lambda;
    let lb = p.lambda_bytes();
    let ell_hat = ell + N_MASK * max_node_depth(0, p.tau1, p.k);
    let mut sig = vec![0u8; p.sig_size];

    let mut mu = [0u8; 2 * MAX_LAMBDA_BYTES];
    let mu = &mut mu[..2 * lb];
    hash_mu(mu, owf_input, owf_output, msg, lambda);

    let mut rootkey = [0u8; MAX_LAMBDA_BYTES];
    let mut iv = [0u8; IV_SIZE];
    {
        let mut ctx = Xof::new(lambda);
        ctx.update(owf_key);
        ctx.update(mu);
        ctx.update(rho);
        ctx.finalize(DS_H3);
        ctx.squeeze(&mut rootkey[..lb]);
        ctx.squeeze(&mut sig[lo.iv_pre..lo.iv_pre + IV_SIZE]);
    }
    h4(&mut iv, &sig[lo.iv_pre..], mu, lambda);

    let vc = {
        let (c, rest) = sig.split_at_mut(lo.c_mult);
        vole_commit(
            &rootkey[..lb],
            &iv,
            ell_hat,
            p,
            c,
            &mut rest[..lo.u_tilde - lo.c_mult],
        )
    };
    memzero(&mut rootkey);
    let (v_part, bars) = vc.v_rows.split_at(ell * lb);
    let (v_bar, u_bar) = bars.split_at(N_MASK * lb);

    let mut chall_1 = [0u8; 8 * MAX_LAMBDA_BYTES + 8];
    let chall_1 = &mut chall_1[..8 * lb + 8];
    hash_challenge_1(
        chall_1,
        mu,
        &vc.bavc.h,
        &sig[..lo.c_mult],
        &sig[lo.c_mult..lo.u_tilde],
        &sig[lo.iv_pre..],
        lambda,
    );

    {
        // [u[0], 0.., u[1], 0.., ...] followed by u_bar
        let mut uh = vec![0u8; (ell + N_MASK) * lb];
        for bit_idx in 0..ell {
            uh[bit_idx * lb] = get_bit(&vc.u, bit_idx);
        }
        uh[ell * lb..].copy_from_slice(u_bar);
        vole_hash(gf, &mut sig[lo.u_tilde..lo.d], chall_1, &uh, ell, D_ZK);
        memzero(&mut uh);
    }

    let mut h2_ctx = Xof::new(lambda);
    h2_ctx.update(chall_1);
    h2_ctx.update(&sig[lo.u_tilde..lo.d]);
    {
        let mut v_tilde = [0u8; 4 * MAX_LAMBDA_BYTES];
        // v_rows holds the transposed V followed by v_bar
        vole_hash(gf, &mut v_tilde[..4 * lb], chall_1, &vc.v_rows, ell, D_ZK);
        h2_ctx.update(&v_tilde[..4 * lb]);
        memzero(&mut v_tilde);
    }

    for i in 0..ell_bytes {
        sig[lo.d + i] = witness[i] ^ vc.u[i];
    }

    let mut chall_2 = [0u8; 3 * MAX_LAMBDA_BYTES + 8];
    let chall_2 = &mut chall_2[..3 * lb + 8];
    h2_ctx.update(&sig[lo.d..lo.a1toi]);
    h2_ctx.finish(DS_H2_2, chall_2);

    let mut a0_tilde = [0u8; MAX_LAMBDA_BYTES];
    owf_proof::prove(
        &mut a0_tilde[..lb],
        &mut sig[lo.a1toi..lo.decom_i],
        &witness,
        v_part,
        u_bar,
        v_bar,
        owf_input,
        owf_output,
        chall_2,
        p,
    );
    memzero(&mut witness);

    let mut h3_ctx = Xof::new(lambda);
    h3_ctx.update(chall_2);
    h3_ctx.update(&a0_tilde[..lb]);
    h3_ctx.update(&sig[lo.a1toi..lo.decom_i]);
    memzero(&mut a0_tilde);

    let mut ctr: u32 = 0;
    loop {
        let mut ctx = h3_ctx.clone();
        ctx.update(&ctr.to_le_bytes());
        ctx.finish(DS_H2_3, &mut sig[lo.chall_3..lo.iv_pre]);

        // public: chall_3 is part of the signature; the grinding loop, the decoded indices
        // and everything bavc::open does with them depend only on it
        if check_challenge_3(&sig[lo.chall_3..lo.iv_pre], lambda - p.w_grind, lambda) {
            let mut decoded_chall_3 = [0u16; MAX_TAU];
            decode_all_chall_3(&mut decoded_chall_3, &sig[lo.chall_3..lo.iv_pre], p);
            let (head, _) = sig.split_at_mut(lo.chall_3);
            if bavc::open(&mut head[lo.decom_i..], &vc.bavc, &decoded_chall_3, p) {
                break;
            }
        }
        ctr = ctr.wrapping_add(1);
    }

    sig[lo.ctr..].copy_from_slice(&ctr.to_le_bytes());
    sig
}

/// FAEST.Verify
pub(crate) fn verify(p: &Params, sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if sig.len() != p.sig_size || pk.len() != p.pk_size() {
        return false;
    }
    let (owf_input, owf_output) = pk.split_at(p.owf_input_size);
    let gf = Gf::for_lambda(p.lambda);
    let lo = Layout::new(p);
    let ell = p.ell;
    let lambda = p.lambda;
    let lb = p.lambda_bytes();
    let ell_hat = ell + N_MASK * max_node_depth(0, p.tau1, p.k);

    let c = &sig[..lo.c_mult];
    let c_mult = &sig[lo.c_mult..lo.u_tilde];
    let u_tilde = &sig[lo.u_tilde..lo.d];
    let d = &sig[lo.d..lo.a1toi];
    let a1toi_tilde = &sig[lo.a1toi..lo.decom_i];
    let decom_i = &sig[lo.decom_i..lo.chall_3];
    let chall_3 = &sig[lo.chall_3..lo.iv_pre];
    let iv_pre = &sig[lo.iv_pre..lo.ctr];
    let ctr = &sig[lo.ctr..];

    if !check_challenge_3(chall_3, lambda - p.w_grind, lambda) {
        return false;
    }

    let mut mu = [0u8; 2 * MAX_LAMBDA_BYTES];
    let mu = &mut mu[..2 * lb];
    hash_mu(mu, owf_input, owf_output, msg, lambda);

    let mut iv = [0u8; IV_SIZE];
    h4(&mut iv, iv_pre, mu, lambda);

    let rec = match vole_reconstruct(&iv, chall_3, decom_i, c, c_mult, ell_hat, p) {
        Some(r) => r,
        None => return false,
    };
    let q_bar = &rec.q_rows[ell * lb..];

    let mut chall_1 = [0u8; 8 * MAX_LAMBDA_BYTES + 8];
    let chall_1 = &mut chall_1[..8 * lb + 8];
    hash_challenge_1(chall_1, mu, &rec.hcom, c, c_mult, iv_pre, lambda);

    let mut chall_2_ctx = Xof::new(lambda);
    chall_2_ctx.update(chall_1);
    chall_2_ctx.update(u_tilde);
    {
        let mut q_tilde = [0u8; 4 * MAX_LAMBDA_BYTES];
        vole_hash(gf, &mut q_tilde[..4 * lb], chall_1, &rec.q_rows, ell, D_ZK);
        // D = Q_tilde + u_tilde * Delta
        let bf_delta = gf.load(&rec.delta);
        for i in 0..4 {
            let mut bf_q = gf.load(&q_tilde[i * lb..]);
            let bf_u = gf.mul(&gf.load(&u_tilde[i * lb..]), &bf_delta);
            bf_add_assign(&mut bf_q, &bf_u);
            gf.store(&mut q_tilde[i * lb..], &bf_q);
        }
        chall_2_ctx.update(&q_tilde[..4 * lb]);
    }

    let mut chall_2 = [0u8; 3 * MAX_LAMBDA_BYTES + 8];
    let chall_2 = &mut chall_2[..3 * lb + 8];
    chall_2_ctx.update(d);
    chall_2_ctx.finish(DS_H2_2, chall_2);

    let mut a0_tilde = [0u8; MAX_LAMBDA_BYTES];
    owf_proof::verify(
        &mut a0_tilde[..lb],
        d,
        &rec.q_rows[..ell * lb],
        q_bar,
        owf_input,
        owf_output,
        chall_2,
        &rec.delta[..lb],
        a1toi_tilde,
        p,
    );

    let mut chall_3_check = [0u8; MAX_LAMBDA_BYTES];
    let mut ctx = Xof::new(lambda);
    ctx.update(chall_2);
    ctx.update(&a0_tilde[..lb]);
    ctx.update(a1toi_tilde);
    ctx.update(ctr);
    ctx.finish(DS_H2_3, &mut chall_3_check[..lb]);

    chall_3_check[..lb] == *chall_3
}
