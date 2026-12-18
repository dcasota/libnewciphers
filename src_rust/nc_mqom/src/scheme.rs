//! KeyGen, Sign and Verify (the `_default` code path of the C library).

use crate::blc;
use crate::field::{base_lift_vec, ext_dot, ext_parse, ext_serialize, tri_inf_mat_mul, SecBytes, SecExt};
use crate::mq::{compute_p_alpha, expand_equations, recompute_p_alpha};
use crate::params::{Params, DIGEST, NONCE, SALT, SEED};
use crate::sym::{xof, DS_CHALLENGE, DS_COM2, DS_GRINDING, DS_MSGDIGEST, DS_PRESIGID, DS_SIGID};
use nc_common::aes::Aes;
use nc_common::ct::{ct_eq, memzero};
use nc_common::{randombytes, NcError};

/// Deterministic key generation from `seed_x` (secret) and `mseed_eq` (public).
fn keygen(p: &Params, seed_x: &[u8], mseed_eq: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let n = p.n;
    let x = base_lift_vec(p, seed_x, n);
    let eq = expand_equations(p, mseed_eq);
    let mut y = SecExt::new(p.m_mu());
    let mut t = SecExt::new(n);
    for i in 0..p.m_mu() {
        tri_inf_mat_mul(eq.a(p, i), &x, &mut t, n);
        y[i] = ext_dot(&x, &t) ^ ext_dot(&x, eq.b(p, i));
    }
    let mut pk = vec![0u8; p.pk_bytes()];
    pk[..2 * SEED].copy_from_slice(mseed_eq);
    ext_serialize(p, &y, &mut pk[2 * SEED..]);
    let mut sk = vec![0u8; p.sk_bytes()];
    sk[..p.pk_bytes()].copy_from_slice(&pk);
    sk[p.pk_bytes()..].copy_from_slice(seed_x);
    (pk, sk)
}

pub fn keypair(p: &Params) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let mut seed_x = SecBytes::new(p.x_bytes());
    let mut mseed_eq = [0u8; 2 * SEED];
    randombytes(&mut seed_x)?;
    // public: mseed_eq is the public seed, copied in clear into pk
    randombytes(&mut mseed_eq)?;
    Ok(keygen(p, &seed_x, &mseed_eq))
}

/// Grinding material derived from the (public) sig_id.
struct Grinding {
    g0: [u8; SEED - NONCE],
    g1: [u8; SEED - NONCE],
    k0: Aes,
    k1: Aes,
}

impl Grinding {
    fn new(sig_id: &[u8]) -> Self {
        let mut buf = [0u8; 2 * (SEED - NONCE) + 2 * SEED];
        xof(DS_GRINDING, &[sig_id], &mut buf);
        let h = SEED - NONCE;
        let mut g0 = [0u8; SEED - NONCE];
        let mut g1 = [0u8; SEED - NONCE];
        g0.copy_from_slice(&buf[..h]);
        g1.copy_from_slice(&buf[h..2 * h]);
        let mut k0 = [0u8; SEED];
        let mut k1 = [0u8; SEED];
        k0.copy_from_slice(&buf[2 * h..2 * h + SEED]);
        k1.copy_from_slice(&buf[2 * h + SEED..]);
        k0[SEED - 1] = (k0[SEED - 1] & 0x3f) | 0x80;
        k1[SEED - 1] = (k1[SEED - 1] & 0x3f) | 0xc0;
        Grinding { g0, g1, k0: Aes::new(&k0).expect("16-byte key"), k1: Aes::new(&k1).expect("16-byte key") }
    }

    /// Encrypts `g0 || nonce` and `g1 || nonce` for `count` consecutive nonces from `first`.
    fn encrypt(&self, first: u32, count: usize, ct0: &mut [u8], ct1: &mut [u8]) {
        let h = SEED - NONCE;
        for i in 0..count {
            let nonce = first.wrapping_add(i as u32).to_le_bytes();
            ct0[i * SEED..i * SEED + h].copy_from_slice(&self.g0);
            ct0[i * SEED + h..(i + 1) * SEED].copy_from_slice(&nonce);
            ct1[i * SEED..i * SEED + h].copy_from_slice(&self.g1);
            ct1[i * SEED + h..(i + 1) * SEED].copy_from_slice(&nonce);
        }
        self.k0.encrypt_blocks(&mut ct0[..count * SEED]);
        self.k1.encrypt_blocks(&mut ct1[..count * SEED]);
    }
}

/// The w - 1 low bits of ct0 ^ ct1 must vanish.
fn grinding_passes(p: &Params, ct0: &[u8], ct1: &[u8]) -> bool {
    let trunc_bytes = (p.w as usize - 1).div_ceil(8);
    let mut v = 0u32;
    for b in 0..trunc_bytes {
        v |= ((ct0[b] ^ ct1[b]) as u32) << (8 * b);
    }
    v & ((1u32 << (p.w - 1)) - 1) == 0
}

/// i* = XOF_6(sig_id, nonce, ct0, ct1); also checks the One-Tree opening-size condition.
fn challenge_from(p: &Params, sig_id: &[u8], nonce: &[u8], ct0: &[u8], ct1: &[u8]) -> Option<Vec<u16>> {
    let mut tmp = vec![0u8; 2 * p.tau];
    xof(DS_CHALLENGE, &[sig_id, nonce, &ct0[..SEED], &ct1[..SEED]], &mut tmp);
    let mask = (p.nb_evals() - 1) as u16;
    let i_star: Vec<u16> =
        tmp.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]) & mask).collect();
    if p.ot {
        let hidden: Vec<usize> = (0..p.tau).map(|e| p.tau * i_star[e] as usize + e).collect();
        if !blc::ot_is_valid_opening_set(p, &hidden) {
            return None;
        }
    }
    Some(i_star)
}

/// SampleChallenge: finds the smallest nonce that passes the grinding (and, for One-Tree,
/// gives an openable challenge). Everything here depends only on the public sig_id.
fn sample_challenge(p: &Params, sig_id: &[u8]) -> Option<(Vec<u16>, [u8; NONCE])> {
    const BATCH: usize = 64;
    let g = Grinding::new(sig_id);
    let mut ct0 = [0u8; BATCH * SEED];
    let mut ct1 = [0u8; BATCH * SEED];
    let mut first = 0u32;
    loop {
        g.encrypt(first, BATCH, &mut ct0, &mut ct1);
        for i in 0..BATCH {
            let (c0, c1) = (&ct0[i * SEED..(i + 1) * SEED], &ct1[i * SEED..(i + 1) * SEED]);
            if grinding_passes(p, c0, c1) {
                let nonce = first.wrapping_add(i as u32).to_le_bytes();
                if let Some(i_star) = challenge_from(p, sig_id, &nonce, c0, c1) {
                    return Some((i_star, nonce));
                }
            }
        }
        first = first.wrapping_add(BATCH as u32);
        if first == 0 {
            return None;
        }
    }
}

/// DeriveChallenge (verifier): checks the nonce and recomputes i*.
fn derive_challenge(p: &Params, sig_id: &[u8], nonce: &[u8]) -> Option<Vec<u16>> {
    let g = Grinding::new(sig_id);
    let mut ct0 = [0u8; SEED];
    let mut ct1 = [0u8; SEED];
    let first = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    g.encrypt(first, 1, &mut ct0, &mut ct1);
    if !grinding_passes(p, &ct0, &ct1) {
        return None;
    }
    challenge_from(p, sig_id, nonce, &ct0, &ct1)
}

/// com2 = Hash_1(alpha0[0], alpha1[0], ...); sig_id = Hash_4(Hash_2(pk, com1, com2), msg_hash).
fn fiat_shamir(p: &Params, pk: &[u8], com1: &[u8], alpha0: &[u16], alpha1: &[u16], msg_hash: &[u8]) -> [u8; DIGEST] {
    let (eta, ab) = (p.eta(), p.alpha_bytes());
    let mut pairs = SecBytes::new(p.tau * 2 * ab);
    for e in 0..p.tau {
        let (a0, a1) = pairs[e * 2 * ab..(e + 1) * 2 * ab].split_at_mut(ab);
        ext_serialize(p, &alpha0[e * eta..(e + 1) * eta], a0);
        ext_serialize(p, &alpha1[e * eta..(e + 1) * eta], a1);
    }
    let mut com2 = [0u8; DIGEST];
    xof(DS_COM2, &[&pairs], &mut com2);
    let mut presig_id = [0u8; DIGEST];
    xof(DS_PRESIGID, &[pk, com1, &com2], &mut presig_id);
    let mut sig_id = [0u8; DIGEST];
    xof(DS_SIGID, &[&presig_id, msg_hash], &mut sig_id);
    sig_id
}

/// Sign with explicit randomness (`mseed` secret, `salt` public).
fn sign_internal(p: &Params, sk: &[u8], msg: &[u8], salt: &[u8], mseed: &[u8]) -> Result<Vec<u8>, NcError> {
    let pk = &sk[..p.pk_bytes()];
    let x_packed = &sk[p.pk_bytes()..];
    let x = base_lift_vec(p, x_packed, p.n);

    let mut msg_hash = [0u8; DIGEST];
    xof(DS_MSGDIGEST, &[msg], &mut msg_hash);

    let c = blc::commit(p, mseed, salt, x_packed);
    let (alpha0, alpha1) = compute_p_alpha(p, &c.com1, &c.x0, &c.u0, &c.u1, &x, &pk[..2 * SEED]);

    // public: sig_id is the Fiat-Shamir digest written in clear at the head of the signature;
    // the grinding nonce and the challenge i_star derived from it are public.
    let sig_id = fiat_shamir(p, pk, &c.com1, &alpha0, &alpha1, &msg_hash);
    let (i_star, nonce) = sample_challenge(p, &sig_id).ok_or(NcError::Internal)?;

    let mut sig = vec![0u8; p.sig_bytes()];
    sig[..DIGEST].copy_from_slice(&sig_id);
    sig[DIGEST..DIGEST + SALT].copy_from_slice(salt);
    sig[DIGEST + SALT..DIGEST + SALT + NONCE].copy_from_slice(&nonce);
    // alpha1 is published in the opening
    if !blc::open(p, &c.key, &i_star, &alpha1, &mut sig[DIGEST + SALT + NONCE..]) {
        memzero(&mut sig);
        return Err(NcError::Internal);
    }
    Ok(sig)
}

pub fn sign(p: &Params, msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    let mut mseed = SecBytes::new(SEED);
    let mut salt = [0u8; SALT];
    randombytes(&mut mseed)?;
    // public: the salt is copied in clear into the signature
    randombytes(&mut salt)?;
    sign_internal(p, sk, msg, &salt, &mseed)
}

pub fn verify(p: &Params, sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if sig.len() != p.sig_bytes() || pk.len() != p.pk_bytes() {
        return false;
    }
    let mseed_eq = &pk[..2 * SEED];
    let mut y = vec![0u16; p.m_mu()];
    ext_parse(p, &pk[2 * SEED..], &mut y);
    let sig_id = &sig[..DIGEST];
    let salt = &sig[DIGEST..DIGEST + SALT];
    let nonce = &sig[DIGEST + SALT..DIGEST + SALT + NONCE];
    let opening = &sig[DIGEST + SALT + NONCE..];

    let mut msg_hash = [0u8; DIGEST];
    xof(DS_MSGDIGEST, &[msg], &mut msg_hash);

    let Some(i_star) = derive_challenge(p, sig_id, nonce) else {
        return false;
    };
    let Some(ev) = blc::eval(p, salt, opening, &i_star) else {
        return false;
    };
    let alpha0 =
        recompute_p_alpha(p, &ev.com1, &ev.alpha1, &i_star, &ev.x_eval, &ev.u_eval, mseed_eq, &y);
    let sig_id2 = fiat_shamir(p, pk, &ev.com1, &alpha0, &ev.alpha1, &msg_hash);
    ct_eq(sig_id, &sig_id2)
}
