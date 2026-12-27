//! Probes of the part of key generation that lies behind the value the library declassifies
//! on purpose (rho), and that a probe of the whole function therefore never reaches (BINSEC
//! stops at the first secret-dependent branch; see whole.rs).
//!
//! The arithmetic is the library's own: `src_rust/nc_mlkem/src/poly.rs` is compiled into this
//! driver (main.rs). The order of the calls repeats `indcpa_keypair_derand` and
//! `keypair_derand` of `src_rust/nc_mlkem/src/kem.rs` (private functions there). A change to
//! those functions must be repeated here.

use crate::harness::{probe, PrivateRng};
use crate::poly::*;
use core::hint::black_box;
use nc_common::keccak::sha3_256;

/// The fixed public seed rho of the probes. A concrete value makes SampleNTT a concrete
/// computation; a symbolic one would make its rejection loop a path explosion.
const RHO: [u8; SYMBYTES] = [0x2a; SYMBYTES];

/// K-PKE.KeyGen after SampleNTT, then the rest of ML-KEM.KeyGen_internal: kem.rs,
/// `indcpa_keypair_derand` from the noise sampling on (SamplePolyCBD of the PRF of sigma, NTT,
/// t = A * s + e, ByteEncode of s and t) and `keypair_derand` (dk = dk_PKE || ek || H(ek) || z).
/// The inputs are what the library has at that point: the public matrix A (from [`RHO`]),
/// the secret sigma and the secret z.
fn keygen_pke(k: usize, eta1: usize) {
    // gen_matrix(a, rho, false, k): A[i][j] = SampleNTT(rho || j || i)
    let mut a = [ZERO_VEC; KMAX];
    for (i, row) in a.iter_mut().enumerate().take(k) {
        for (j, aij) in row.iter_mut().enumerate().take(k) {
            poly_rej_uniform(aij, &RHO, j as u8, i as u8);
        }
    }
    let sigma: [u8; SYMBYTES] = PrivateRng.bytes();
    let z: [u8; SYMBYTES] = PrivateRng.bytes();

    let mut skpv = ZERO_VEC;
    let mut e = ZERO_VEC;
    let mut pkpv = ZERO_VEC;
    for i in 0..k {
        poly_getnoise(&mut skpv[i], &sigma, i as u8, eta1);
        poly_getnoise(&mut e[i], &sigma, (k + i) as u8, eta1);
    }
    for i in 0..k {
        poly_ntt(&mut skpv[i]);
        poly_ntt(&mut e[i]);
    }
    for i in 0..k {
        polyvec_basemul_acc(&mut pkpv[i], &a[i], &skpv, k);
        poly_tomont(&mut pkpv[i]);
        poly_add(&mut pkpv[i], &e[i]);
        poly_reduce(&mut pkpv[i]);
    }
    let n = k * POLYBYTES;
    let mut pk = vec![0u8; n + SYMBYTES];
    let mut sk = vec![0u8; 2 * n + 3 * SYMBYTES];
    for i in 0..k {
        poly_tobytes(&mut sk[i * POLYBYTES..(i + 1) * POLYBYTES], &skpv[i]);
        poly_tobytes(&mut pk[i * POLYBYTES..(i + 1) * POLYBYTES], &pkpv[i]);
    }
    pk[n..].copy_from_slice(&RHO);
    // keypair_derand: dk = dk_PKE || ek || H(ek) || z (ek is public in the library; here t is
    // still secret)
    sk[n..2 * n + SYMBYTES].copy_from_slice(&pk);
    let h = sha3_256(&pk);
    sk[2 * n + SYMBYTES..2 * n + 2 * SYMBYTES].copy_from_slice(&h);
    sk[2 * n + 2 * SYMBYTES..].copy_from_slice(&z);
    black_box((&pk, &sk));
}

probe!(mlkem_keygen_pke_512, { keygen_pke(2, 3) });
probe!(mlkem_keygen_pke_768, { keygen_pke(3, 2) });
probe!(mlkem_keygen_pke_1024, { keygen_pke(4, 2) });
