//! ExpandEquations and the PIOP (ComputePAlpha / RecomputePAlpha).

use crate::field::{evaluation_point, ext_dot, ext_mul, ext_parse, tri_inf_mat_mul, SecExt};
use crate::params::{Params, MAX_SEED};
use crate::sym::{prg, xof, DS_GAMMA, DS_SEEDEQ};

/// The public MQ system: `a[i]` is a lower-triangular n x n matrix (row-major, n per row),
/// `b[i]` a vector of n elements, for i < M / mu.
pub struct Equations {
    pub a: Vec<u16>,
    pub b: Vec<u16>,
}

impl Equations {
    pub fn a(&self, p: &Params, i: usize) -> &[u16] {
        &self.a[i * p.n * p.n..(i + 1) * p.n * p.n]
    }
    pub fn b(&self, p: &Params, i: usize) -> &[u16] {
        &self.b[i * p.n..(i + 1) * p.n]
    }
}

/// ExpandEquations(mseed_eq). Everything here is public.
pub fn expand_equations(p: &Params, mseed_eq: &[u8]) -> Equations {
    let n = p.n;
    let eb = p.ext_bytes();
    let nb_eq = (n + n * (n + 1) / 2) * eb;
    let mut a = vec![0u16; p.m_mu() * n * n];
    let mut b = vec![0u16; p.m_mu() * n];
    let mut stream = vec![0u8; nb_eq];
    for i in 0..p.m_mu() {
        let mut seed_eq = [0u8; MAX_SEED];
        let seed_eq = &mut seed_eq[..p.seed()];
        xof(
            p,
            DS_SEEDEQ,
            &[mseed_eq, &(i as u16).to_le_bytes()],
            seed_eq,
        );
        prg(p, seed_eq, &mut stream);
        let mut k = 0;
        for j in 0..n {
            let row = &mut a[(i * n + j) * n..(i * n + j) * n + j + 1];
            ext_parse(p, &stream[k..], row);
            k += (j + 1) * eb;
        }
        ext_parse(p, &stream[k..], &mut b[i * n..(i + 1) * n]);
    }
    Equations { a, b }
}

/// Gamma = XOF_8(com1[e]): eta rows of M / mu extension-field elements.
fn expand_batching_challenge(p: &Params, com: &[u8]) -> Vec<u16> {
    let mut stream = vec![0u8; p.eta() * p.y_bytes()];
    xof(p, DS_GAMMA, &[&com[..p.digest()]], &mut stream);
    let mut gamma = vec![0u16; p.eta() * p.m_mu()];
    ext_parse(p, &stream, &mut gamma);
    gamma
}

/// ComputePAlpha: returns (alpha0, alpha1), each tau * eta elements.
/// `x` is the secret, lifted to the extension field; `x0`, `u0`, `u1` are tau rows.
pub fn compute_p_alpha(
    p: &Params,
    com1: &[u8],
    x0: &[u16],
    u0: &[u16],
    u1: &[u16],
    x: &[u16],
    mseed_eq: &[u8],
) -> (SecExt, SecExt) {
    let (n, mm, eta) = (p.n, p.m_mu(), p.eta());
    let eq = expand_equations(p, mseed_eq);
    // t1[i] = A_i x + b_i does not depend on the repetition
    let mut t1 = SecExt::new(mm * n);
    for i in 0..mm {
        let row = &mut t1[i * n..(i + 1) * n];
        tri_inf_mat_mul(eq.a(p, i), x, row, n);
        for (t, b) in row.iter_mut().zip(eq.b(p, i)) {
            *t ^= *b;
        }
    }
    let mut alpha0 = SecExt::new(p.tau * eta);
    let mut alpha1 = SecExt::new(p.tau * eta);
    let mut t0 = SecExt::new(n);
    let mut z0 = SecExt::new(mm);
    let mut z1 = SecExt::new(mm);
    for e in 0..p.tau {
        let gamma = expand_batching_challenge(p, &com1[e * p.digest()..]);
        let x0e = &x0[e * n..(e + 1) * n];
        for i in 0..mm {
            tri_inf_mat_mul(eq.a(p, i), x0e, &mut t0, n);
            z0[i] = ext_dot(&t0, x0e);
            z1[i] = ext_dot(&t0, x) ^ ext_dot(&t1[i * n..(i + 1) * n], x0e);
        }
        for k in 0..eta {
            let g = &gamma[k * mm..(k + 1) * mm];
            alpha0[e * eta + k] = ext_dot(g, &z0) ^ u0[e * eta + k];
            alpha1[e * eta + k] = ext_dot(g, &z1) ^ u1[e * eta + k];
        }
    }
    (alpha0, alpha1)
}

/// RecomputePAlpha (verification, public data only): returns alpha0 (tau * eta elements).
#[allow(clippy::too_many_arguments)]
pub fn recompute_p_alpha(
    p: &Params,
    com1: &[u8],
    alpha1: &[u16],
    i_star: &[u16],
    x_eval: &[u16],
    u_eval: &[u16],
    mseed_eq: &[u8],
    y: &[u16],
) -> Vec<u16> {
    let (n, mm, eta) = (p.n, p.m_mu(), p.eta());
    let eq = expand_equations(p, mseed_eq);
    let mut alpha0 = vec![0u16; p.tau * eta];
    let mut v_t = vec![0u16; n];
    let mut v_z = vec![0u16; mm];
    for e in 0..p.tau {
        let gamma = expand_batching_challenge(p, &com1[e * p.digest()..]);
        let r = evaluation_point(i_star[e]);
        let r2 = ext_mul(r, r);
        let v_x = &x_eval[e * n..(e + 1) * n];
        for i in 0..mm {
            tri_inf_mat_mul(eq.a(p, i), v_x, &mut v_t, n);
            for (t, b) in v_t.iter_mut().zip(eq.b(p, i)) {
                *t ^= ext_mul(r, *b);
            }
            v_z[i] = ext_dot(&v_t, v_x) ^ ext_mul(r2, y[i]);
        }
        for k in 0..eta {
            let g = &gamma[k * mm..(k + 1) * mm];
            let v_alpha = ext_dot(g, &v_z) ^ u_eval[e * eta + k];
            alpha0[e * eta + k] = ext_mul(r, alpha1[e * eta + k]) ^ v_alpha;
        }
    }
    alpha0
}
