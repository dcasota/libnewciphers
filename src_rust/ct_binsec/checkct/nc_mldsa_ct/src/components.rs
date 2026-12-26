//! Probes of the parts of key generation and signing that lie behind a value the library
//! declassifies on purpose, and that a probe of the whole function therefore never reaches
//! (BINSEC stops at the first secret-dependent branch; see whole.rs).
//!
//! The arithmetic is the library's own: `src_rust/nc_mldsa/src/poly.rs` is compiled into this
//! driver (main.rs). The order of the calls repeats `src_rust/nc_mldsa/src/sign.rs`, whose
//! functions `keypair_internal` and `sign_mu` are single functions that cannot be entered in
//! the middle. A change to those two functions must be repeated here; the comments name the
//! lines of sign.rs that each block repeats (as of the commit that added this file).
//!
//! No probe declassifies anything: values the library treats as public after a check (the
//! rejection decisions, the number of hints) stay secret here, and the probe ends before the
//! branch on them.

use crate::harness::{probe, PrivateRng};
use crate::params::{Params, P44, P65, P87, POLYT0_BYTES, POLYT1_BYTES, SEEDBYTES, TRBYTES};
use crate::poly::*;
use crate::secrets::{
    public_small_poly, secret_eta_poly, secret_mask_poly, secret_mod_q_poly, secret_t0_poly, RHO,
};
use core::hint::black_box;
use nc_common::keccak::Shake256;

/// ExpandA of sign.rs (`expand_a`, private there) on the public seed [`RHO`].
fn expand_a(p: &Params) -> Vec<Poly> {
    let mut a = vec![ZERO; p.k * p.l];
    for i in 0..p.k {
        for j in 0..p.l {
            poly_uniform(&mut a[i * p.l + j], &RHO, ((i << 8) + j) as u16);
        }
    }
    a
}

/// `pack_eta` of sign.rs.
fn pack_eta(out: &mut [u8], a: &Poly, eta: u32) {
    let bits = if eta == 2 { 3 } else { 4 };
    pack_bits(out, a, bits, |c| (eta as i32 - c) as u32);
}

/// Key generation after ExpandS: sign.rs, `keypair_internal`, lines 120-166 (packing of s1
/// and s2, t = A * s1 + s2, Power2Round, packing of t1 and t0, tr = H(pk)). The inputs are
/// what the library has at that point: the public matrix A, the secret s1 and s2 with
/// coefficients in `[-eta, eta]`, and the secret K.
///
/// Not covered: the SHAKE256 of the seed (covered by `whole_keygen_*`, which reaches the end
/// of it) and RejBoundedPoly (`poly_uniform_eta`), whose rejection pattern the library
/// declassifies (docs/CT_EVIDENCE.md, section 14).
fn keygen_t(p: &Params) {
    let (k, l) = (p.k, p.l);
    let a = expand_a(p);
    let s1: Vec<Poly> = (0..l).map(|_| secret_eta_poly(p.eta)).collect();
    let s2: Vec<Poly> = (0..k).map(|_| secret_eta_poly(p.eta)).collect();
    let key: [u8; SEEDBYTES] = PrivateRng.bytes();

    let mut pk = vec![0u8; p.pk_bytes()];
    let mut sk = vec![0u8; p.sk_bytes()];
    let eb = p.eta_bytes();
    let off_s1 = 2 * SEEDBYTES + TRBYTES;
    let off_s2 = off_s1 + l * eb;
    let off_t0 = off_s2 + k * eb;
    for i in 0..l {
        pack_eta(
            &mut sk[off_s1 + i * eb..off_s1 + (i + 1) * eb],
            &s1[i],
            p.eta,
        );
    }
    for i in 0..k {
        pack_eta(
            &mut sk[off_s2 + i * eb..off_s2 + (i + 1) * eb],
            &s2[i],
            p.eta,
        );
    }
    let mut s1hat = s1.clone();
    for s in s1hat.iter_mut() {
        poly_ntt(s);
    }
    let mut t = ZERO;
    let mut t1 = ZERO;
    let mut t0 = ZERO;
    for i in 0..k {
        pointwise_acc(&mut t, &a[i * l..(i + 1) * l], &s1hat);
        poly_reduce(&mut t);
        poly_invntt_tomont(&mut t);
        poly_add(&mut t, &s2[i]);
        poly_caddq(&mut t);
        poly_power2round(&mut t1, &mut t0, &t);
        let o1 = SEEDBYTES + i * POLYT1_BYTES;
        pack_bits(&mut pk[o1..o1 + POLYT1_BYTES], &t1, 10, |c| c as u32);
        let o0 = off_t0 + i * POLYT0_BYTES;
        pack_bits(&mut sk[o0..o0 + POLYT0_BYTES], &t0, 13, |c| {
            ((1 << (D - 1)) - c) as u32
        });
    }
    pk[..SEEDBYTES].copy_from_slice(&RHO);
    sk[..SEEDBYTES].copy_from_slice(&RHO);
    sk[SEEDBYTES..2 * SEEDBYTES].copy_from_slice(&key);
    // tr = H(pk): t1 is public in the library, here it is still secret
    let mut h = Shake256::new();
    h.absorb(&pk);
    h.finalize();
    h.squeeze(&mut sk[2 * SEEDBYTES..2 * SEEDBYTES + TRBYTES]);
    black_box((&pk, &sk));
}

/// One attempt of the signing loop after SampleInBall: sign.rs, `sign_mu`, lines 355-405
/// (z = y + c * s1 and its norm check, r0 = LowBits(w - c * s2) and its norm check, c * t0,
/// its norm check and MakeHint with the number of hints). It ends before the three
/// rejection branches, whose decisions the library declassifies.
///
/// The inputs are what the library has at that point: s1, s2 and t0 in NTT form (made from
/// secret coefficients in their ranges, as skDecode leaves them), the secret mask y, the
/// secret Decompose output (w1, w0) of a secret w in `[0, q)`, and the challenge c in NTT
/// form. c is public in the library (it is computed from c~, which the library declassifies
/// before SampleInBall); here it is any public polynomial with coefficients in `-1..=2`.
///
/// Not covered by this probe: everything before SampleInBall (covered by `whole_sign_*`,
/// which reaches it) and sigEncode after an accepted attempt (all public).
fn sign_response(p: &Params) {
    let (k, l) = (p.k, p.l);
    let (gamma1, gamma2, beta) = (1i32 << p.gamma1_bits, p.gamma2(), p.beta());

    // skDecode output, NTT form (sign.rs lines 275-305)
    let mut s1: Vec<Poly> = (0..l).map(|_| secret_eta_poly(p.eta)).collect();
    let mut s2: Vec<Poly> = (0..k).map(|_| secret_eta_poly(p.eta)).collect();
    let mut t0: Vec<Poly> = (0..k).map(|_| secret_t0_poly()).collect();
    s1.iter_mut().for_each(poly_ntt);
    s2.iter_mut().for_each(poly_ntt);
    t0.iter_mut().for_each(poly_ntt);

    // y, and (w1, w0) = Decompose(w)
    let y: Vec<Poly> = (0..l).map(|_| secret_mask_poly(p.gamma1_bits)).collect();
    let mut w1 = vec![ZERO; k];
    let mut w0 = vec![ZERO; k];
    for i in 0..k {
        let w = secret_mod_q_poly();
        for j in 0..N {
            let (hi, lo) = decompose(w[j], gamma2);
            w1[i][j] = hi;
            w0[i][j] = lo;
        }
    }
    let mut cp = public_small_poly();
    poly_ntt(&mut cp);

    let mut z = vec![ZERO; l];
    let mut h = vec![ZERO; k];

    // z = y + c * s1 (lines 357-365)
    let mut reject = 0u32;
    for i in 0..l {
        poly_pointwise(&mut z[i], &cp, &s1[i]);
        poly_invntt_tomont(&mut z[i]);
        poly_add(&mut z[i], &y[i]);
        poly_reduce(&mut z[i]);
        reject |= poly_chknorm(&z[i], gamma1 - beta);
    }
    // (sign.rs branches on `reject` here; the probe does not)

    // r0 = LowBits(w - c * s2) (lines 371-378)
    for i in 0..k {
        poly_pointwise(&mut h[i], &cp, &s2[i]);
        poly_invntt_tomont(&mut h[i]);
        poly_sub(&mut w0[i], &h[i]);
        poly_reduce(&mut w0[i]);
        reject |= poly_chknorm(&w0[i], gamma2 - beta);
    }
    // (second branch on `reject`)

    // c * t0 and the hint (lines 384-405)
    let mut nhints = 0u32;
    for i in 0..k {
        poly_pointwise(&mut h[i], &cp, &t0[i]);
        poly_invntt_tomont(&mut h[i]);
        poly_reduce(&mut h[i]);
        reject |= poly_chknorm(&h[i], gamma2);
        poly_add(&mut w0[i], &h[i]);
        for j in 0..N {
            let (a0, a1) = (w0[i][j], w1[i][j]);
            let gt = ((gamma2 - a0) >> 31) & 1;
            let d = a0 + gamma2;
            let lt = (d >> 31) & 1;
            let eq = 1 ^ (((d | d.wrapping_neg()) >> 31) & 1);
            let nz = ((a1 | a1.wrapping_neg()) >> 31) & 1;
            let bit = gt | lt | (eq & nz);
            h[i][j] = bit;
            nhints += bit as u32;
        }
    }
    // (third branch, on `reject` and `nhints > omega`)
    black_box((reject, nhints, &z, &w0, &h));
}

probe!(keygen_t_44, { keygen_t(&P44) });
probe!(keygen_t_65, { keygen_t(&P65) });
probe!(keygen_t_87, { keygen_t(&P87) });
probe!(sign_response_44, { sign_response(&P44) });
probe!(sign_response_65, { sign_response(&P65) });
probe!(sign_response_87, { sign_response(&P87) });
