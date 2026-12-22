//! Shortened Reed-Solomon code over GF(2^8) (`upstream/ref/reed_solomon.c`).
//!
//! The constant tables of the C headers (`RS_POLY_COEFS` in `parameters.h`, `alpha_ij_pow` and
//! `eval_alpha_pow` in `reed_solomon.h`) are public powers of the primitive element. They are
//! not copied; they are computed once per parameter set from their definitions (the tests
//! compare them entry by entry with the C headers). Every table access uses a public loop
//! index.
//!
//! Constant time: decoding always runs the full Berlekamp-Massey iteration, evaluates the
//! locator at all message positions and applies masked corrections; nothing branches on the
//! syndromes, the error positions or the error values.

use crate::gf::{gf_exp_table, gf_inverse, gf_mul};
use crate::params::{Params, GF_MUL_ORDER, HQC1, HQC3, HQC5};
use nc_common::ct::{value_barrier_u32, wipe};
use std::sync::OnceLock;

/// The public constant tables of one parameter set.
pub(crate) struct RsTables {
    /// `gf_exp` of `gf.h`: alpha^i, i = 0..=257.
    pub gf_exp: [u16; 258],
    /// `RS_POLY_COEFS`: the generator polynomial, 2t + 1 coefficients, lowest degree first.
    pub generator: Vec<u16>,
    /// `alpha_ij_pow[i][j]` = alpha^((i + 1) * (j + 1)), 2t rows, n1 - 1 columns.
    pub alpha_ij_pow: Vec<Vec<u16>>,
    /// `eval_alpha_pow[i][j - 1]` = beta_i^j with beta_i = alpha^(-(n1 - k + i)), k rows,
    /// t columns.
    pub eval_alpha_pow: Vec<Vec<u8>>,
}

impl RsTables {
    fn new(p: &Params) -> RsTables {
        let gf_exp = gf_exp_table();
        // generator polynomial: product of (x + alpha^i), i = 1..=2t
        let mut generator = vec![0u16; 2 * p.t + 1];
        generator[0] = 1;
        for i in 1..=2 * p.t {
            let root = gf_exp[i % GF_MUL_ORDER];
            for j in (1..=i).rev() {
                generator[j] = gf_mul(generator[j], root) ^ generator[j - 1];
            }
            generator[0] = gf_mul(generator[0], root);
        }
        let alpha_ij_pow = (0..2 * p.t)
            .map(|i| {
                (0..p.n1 - 1)
                    .map(|j| gf_exp[((i + 1) * (j + 1)) % GF_MUL_ORDER])
                    .collect()
            })
            .collect();
        let eval_alpha_pow = (0..p.k)
            .map(|i| {
                let pos = p.n1 - p.k + i;
                let e_beta = (GF_MUL_ORDER - pos % GF_MUL_ORDER) % GF_MUL_ORDER;
                (1..=p.t)
                    .map(|j| gf_exp[(e_beta * j) % GF_MUL_ORDER] as u8)
                    .collect()
            })
            .collect();
        RsTables {
            gf_exp,
            generator,
            alpha_ij_pow,
            eval_alpha_pow,
        }
    }
}

/// The tables of a parameter set, computed on first use.
pub(crate) fn tables(p: &Params) -> &'static RsTables {
    static T1: OnceLock<RsTables> = OnceLock::new();
    static T3: OnceLock<RsTables> = OnceLock::new();
    static T5: OnceLock<RsTables> = OnceLock::new();
    // public: the parameter set
    match p.level {
        1 => T1.get_or_init(|| RsTables::new(&HQC1)),
        3 => T3.get_or_init(|| RsTables::new(&HQC3)),
        _ => T5.get_or_init(|| RsTables::new(&HQC5)),
    }
}

/// 0xFFFF if `x != 0`, else 0; hidden from the optimizer.
#[inline(always)]
fn make_nonzero_mask(x: u16) -> u16 {
    let mask = (x ^ x.wrapping_neg()) >> 15;
    // x ^ -x has bit 15 set for every non-zero x below 2^15
    value_barrier_u32(mask.wrapping_neg() as u32) as u16
}

/// 1 if `x == 0`, else 0; hidden from the optimizer.
#[inline(always)]
fn is_zero(x: u8) -> u8 {
    let mut t = x as u16;
    t |= t.wrapping_neg();
    t = ((t >> 8) ^ 1) & 1;
    value_barrier_u32(t as u32) as u8
}

/// Systematic encoding of the k message bytes into the n1 codeword bytes (LFSR).
pub(crate) fn reed_solomon_encode(p: &Params, cdw: &mut [u8], msg: &[u8]) {
    let g = &tables(p).generator;
    let (n1, k) = (p.n1, p.k);
    let r = n1 - k;
    cdw[..r].fill(0);
    for i in 0..k {
        let gate_value = (msg[k - 1 - i] ^ cdw[r - 1]) as u16;
        for j in (1..r).rev() {
            cdw[j] = cdw[j - 1] ^ gf_mul(gate_value, g[j]) as u8;
        }
        cdw[0] = gf_mul(gate_value, g[0]) as u8;
    }
    cdw[r..n1].copy_from_slice(&msg[..k]);
}

fn compute_syndromes(p: &Params, syndromes: &mut [u16], cdw: &[u8]) {
    let tab = &tables(p).alpha_ij_pow;
    for i in 0..2 * p.t {
        for (&c, &t) in cdw[1..p.n1].iter().zip(&tab[i][..p.n1 - 1]) {
            syndromes[i] ^= gf_mul(c as u16, t);
        }
        syndromes[i] ^= cdw[0] as u16;
    }
}

/// Berlekamp-Massey with a fixed number of iterations and masked updates.
fn compute_error_locator_polynomial(p: &Params, sigma: &mut [u16], syndrome: &[u16]) {
    let t = p.t;
    let mut deg_sigma: u16 = 0;
    let mut sigma_mu = vec![0u16; t + 1];
    let mut x_sigma_rho = vec![0u16; t + 1];
    x_sigma_rho[1] = 1;
    let mut deg_sigma_rho: u16 = 0;
    let mut rho: u16 = u16::MAX;
    let mut d_rho: u16 = 1;
    let mut d_mu: u16 = syndrome[0];

    sigma[0] = 1;
    for mu in 0..2 * t {
        let mu16 = mu as u16;
        let d_nonzero_mask = (d_mu.wrapping_neg() >> 15).wrapping_neg();
        sigma_mu.copy_from_slice(&sigma[..t + 1]);
        let deg_sigma_mu = deg_sigma;

        let d_mu_over_d_rho = gf_mul(d_mu, gf_inverse(d_rho));
        let top = (mu + 1).min(t);
        for i in 1..=top {
            sigma[i] ^= gf_mul(d_mu_over_d_rho, x_sigma_rho[i]);
        }

        let deg_x_sigma_rho = mu16.wrapping_sub(rho).wrapping_add(deg_sigma_rho);
        let deg_would_grow_mask = (deg_sigma_mu.wrapping_sub(deg_x_sigma_rho) >> 15).wrapping_neg();
        // `volatile` in the C code: keep the combined mask opaque
        let promote_mask = value_barrier_u32((d_nonzero_mask & deg_would_grow_mask) as u32) as u16;

        deg_sigma ^= promote_mask & (deg_x_sigma_rho ^ deg_sigma);
        for i in (1..=t).rev() {
            x_sigma_rho[i] =
                (promote_mask & sigma_mu[i - 1]) ^ (!promote_mask & x_sigma_rho[i - 1]);
        }
        deg_sigma_rho ^= promote_mask & (deg_sigma_mu ^ deg_sigma_rho);
        rho ^= promote_mask & (mu16 ^ rho);
        d_rho ^= promote_mask & (d_mu ^ d_rho);

        // public: mu is a loop counter
        if mu + 1 < 2 * t {
            d_mu = syndrome[mu + 1];
            for i in 1..=top {
                d_mu ^= gf_mul(sigma[i], syndrome[mu + 1 - i]);
            }
        }
    }
    wipe(&mut sigma_mu);
    wipe(&mut x_sigma_rho);
}

/// Evaluates `poly` (degree t) at the point whose powers beta^1..beta^t are given.
fn evaluate_poly_at_powers(p: &Params, poly: &[u16], beta_inv_pows: &[u8]) -> u16 {
    let mut out = poly[0];
    for j in 1..=p.t {
        out ^= gf_mul(poly[j], beta_inv_pows[j - 1] as u16);
    }
    out
}

fn compute_error_positions(p: &Params, error_positions: &mut [u8], sigma: &[u16]) {
    let tab = &tables(p).eval_alpha_pow;
    for i in 0..p.k {
        let val = evaluate_poly_at_powers(p, sigma, &tab[i]);
        error_positions[i] = is_zero((val & 0xFF) as u8);
    }
}

/// Inverts all k values with one field inversion (zeros are replaced by one).
fn batch_inverse(p: &Params, inv: &mut [u8], a: &[u8]) {
    let k = p.k;
    let mut prefix = vec![0u8; k];
    let mut acc: u8 = 1;
    for i in 0..k {
        let a_is_zero = is_zero(a[i]);
        let safe_a = a[i] | a_is_zero;
        prefix[i] = acc;
        acc = gf_mul(acc as u16, safe_a as u16) as u8;
    }
    let inv_all = gf_inverse(acc as u16) as u8;
    let mut suffix: u8 = 1;
    for i in (0..k).rev() {
        let a_is_zero = is_zero(a[i]);
        let safe_a = a[i] | a_is_zero;
        let prod_except_i = gf_mul(prefix[i] as u16, suffix as u16) as u8;
        inv[i] = gf_mul(prod_except_i as u16, inv_all as u16) as u8;
        suffix = gf_mul(suffix as u16, safe_a as u16) as u8;
    }
    wipe(&mut prefix);
}

/// Forney: computes the error values at the message positions and corrects them under masks.
fn correct_errors(
    p: &Params,
    message: &mut [u8],
    cdw: &[u8],
    syndromes: &[u16],
    sigma: &[u16],
    error_positions: &[u8],
) {
    let (t, k) = (p.t, p.k);
    let tab = &tables(p).eval_alpha_pow;

    let mut z = vec![0u16; t + 1];
    z[0] = 1;
    for i in 0..t {
        z[i + 1] = syndromes[i];
        for j in 0..i {
            z[i + 1] ^= gf_mul(sigma[j + 1], syndromes[i - 1 - j]);
        }
        z[i + 1] ^= sigma[i + 1];
    }

    let mut sigma_odd = vec![0u16; t + 1];
    for i in (1..=t).step_by(2) {
        sigma_odd[i] = sigma[i];
    }

    let mut numerator = vec![0u8; k];
    let mut denominator = vec![0u8; k];
    for i in 0..k {
        numerator[i] = evaluate_poly_at_powers(p, &z, &tab[i]) as u8;
        denominator[i] = evaluate_poly_at_powers(p, &sigma_odd, &tab[i]) as u8;
    }

    let mut inverse_denominator = vec![0u8; k];
    batch_inverse(p, &mut inverse_denominator, &denominator);

    for i in 0..k {
        let has_error = make_nonzero_mask(error_positions[i] as u16);
        let den_nonzero = make_nonzero_mask(denominator[i] as u16);
        let valid = has_error & den_nonzero;
        let mag = gf_mul(numerator[i] as u16, inverse_denominator[i] as u16) as u8;
        let corr = (valid & mag as u16) as u8;
        message[i] = cdw[i + (p.n1 - k)] ^ corr;
    }

    wipe(&mut z);
    wipe(&mut sigma_odd);
    wipe(&mut numerator);
    wipe(&mut denominator);
    wipe(&mut inverse_denominator);
}

/// Decodes the n1 codeword bytes into the k message bytes (corrects up to t byte errors).
pub(crate) fn reed_solomon_decode(p: &Params, msg: &mut [u8], cdw: &[u8]) {
    let mut syndromes = vec![0u16; 2 * p.t];
    let mut sigma = vec![0u16; p.t + 1];
    let mut error_positions = vec![0u8; p.k];

    compute_syndromes(p, &mut syndromes, cdw);
    compute_error_locator_polynomial(p, &mut sigma, &syndromes);
    compute_error_positions(p, &mut error_positions, &sigma);
    correct_errors(p, msg, cdw, &syndromes, &sigma, &error_positions);

    wipe(&mut syndromes);
    wipe(&mut sigma);
    wipe(&mut error_positions);
}
