//! Tests of the signing mask `y` (the Rust counterpart of `tests/test_mldsa_mask.c`).
//!
//! D. J. Bernstein, "Exploiting ML-DSA bugs" (2026), describes two bugs that pass every
//! sign-then-verify test but give a forgery from two signatures: a mask polynomial with pairs of
//! equal consecutive coefficients (sections 3 and 4), and a mask used twice (section 6). The tests
//! follow RustCrypto/signatures pull request 1567:
//!
//! * the mask is recovered from a signature and the signing key, `y = z - c*s1`: `z` and `c~`
//!   are decoded from the signature, `c = SampleInBall(c~)` (FIPS 204 Algorithm 29, recomputed
//!   here), `s1` from the secret key; `c*s1` is computed exactly over the integers in
//!   `Z[X]/(X^256 + 1)`, without the NTT;
//! * the masks of `NMASK` different messages under one key and one `rnd` share no polynomial;
//! * the masks of one message under `NMASK` different values of `rnd` share no polynomial;
//! * each mask polynomial has fewer than four pairs of equal coefficients at distance 1, fewer
//!   than four at distance 2 and fewer than four zero coefficients.
//!
//! "Share no polynomial" is stricter than in #1567: no polynomial of a mask may equal any
//! polynomial of any mask of the same group, at any position, within one mask too. That also
//! catches an ExpandMask that reuses its counter, and it does not need two signatures to accept
//! in the same iteration of the signing loop (a mask that does not depend on the message or on
//! `rnd` repeats only between signatures that accept in the same iteration; among 8 signatures
//! two do so with high probability).
//!
//! False positives: a coefficient of `y` is uniform in `[-gamma1 + 1, gamma1]`, so two
//! coefficients are equal, and a coefficient is 0, with probability `p = 1/(2*gamma1)` (2^-18
//! for ML-DSA-44, 2^-20 for ML-DSA-65 and -87). The pairs at distance d form paths, so 4 of them
//! impose 4 independent equalities; by the union bound P(>= 4 equal pairs at distance d) <=
//! C(256 - d, 4) * p^4 and P(>= 4 zeros) <= C(256, 4) * p^4. With C(255,4) = 172061505,
//! C(254,4) = 169362501, C(256,4) = 174792640 the three together are at most 5.17e8 * p^4:
//! 1.10e-13 per polynomial for gamma1 = 2^17, 4.3e-16 for gamma1 = 2^19. The condition that the
//! iteration was accepted (probability 1/4.25, 1/5.1, 1/3.85, FIPS 204 Table 1) raises that at
//! most by its inverse, to at most 5.6e-13 per polynomial; over the 15 masks of each set below
//! 1e-10 in total. The inputs are fixed, so a false positive would fail every run, never
//! intermittently.

use nc_common::keccak::Shake256;
use nc_common::NcError;

const N: usize = 256;
/// signatures per group
const NMASK: usize = 8;

type Poly = [i32; N];
type KeyPair = Result<(Vec<u8>, Vec<u8>), NcError>;
type Sig = Result<Vec<u8>, NcError>;

struct Ps {
    name: &'static str,
    l: usize,
    eta: i32,
    tau: usize,
    gamma1_bits: u32,
    ctilde: usize,
    keypair_internal: fn(&[u8; 32]) -> KeyPair,
    sign_internal: fn(&[u8], &[u8; 32], &[u8]) -> Sig,
    verify_internal: fn(&[u8], &[u8], &[u8]) -> bool,
}

macro_rules! ps {
    ($m:ident, $name:literal, $l:expr, $eta:expr, $tau:expr, $g1:expr, $ct:expr) => {
        Ps {
            name: $name,
            l: $l,
            eta: $eta,
            tau: $tau,
            gamma1_bits: $g1,
            ctilde: $ct,
            keypair_internal: nc_mldsa::$m::keypair_internal,
            sign_internal: nc_mldsa::$m::sign_internal,
            verify_internal: nc_mldsa::$m::verify_internal,
        }
    };
}

/// FIPS 204 Table 1: l, eta, tau, log2(gamma1), lambda/4
const SETS: [Ps; 3] = [
    ps!(mldsa_44, "ML-DSA-44", 4, 2, 39, 17, 32),
    ps!(mldsa_65, "ML-DSA-65", 5, 4, 49, 19, 48),
    ps!(mldsa_87, "ML-DSA-87", 7, 2, 60, 19, 64),
];

/// Bits `[off, off + bits)` of a little-endian bit string (FIPS 204 Algorithms 17 and 19).
fn get_bits(p: &[u8], off: usize, bits: usize) -> u32 {
    (0..bits).fold(0u32, |v, i| {
        let o = off + i;
        v | (u32::from((p[o >> 3] >> (o & 7)) & 1) << i)
    })
}

/// SampleInBall (FIPS 204 Algorithm 29).
fn sample_in_ball(ctilde: &[u8], tau: usize) -> Poly {
    let mut xof = Shake256::new();
    xof.absorb(ctilde);
    xof.finalize();
    let mut signs = [0u8; 8];
    xof.squeeze(&mut signs);
    let mut c = [0i32; N];
    for i in N - tau..N {
        let j = loop {
            let mut b = [0u8; 1];
            xof.squeeze(&mut b);
            if usize::from(b[0]) <= i {
                break usize::from(b[0]);
            }
        };
        let k = i + tau - N;
        c[i] = c[j];
        c[j] = if (signs[k >> 3] >> (k & 7)) & 1 == 1 {
            -1
        } else {
            1
        };
    }
    c
}

/// `y = z - c*s1`, exactly over the integers; checks that `y` is in `[-gamma1 + 1, gamma1]`.
fn recover_mask(p: &Ps, sig: &[u8], sk: &[u8]) -> Vec<Poly> {
    let gamma1 = 1i32 << p.gamma1_bits;
    let zbits = p.gamma1_bits as usize + 1;
    let ebits = if p.eta == 2 { 3 } else { 4 };
    let c = sample_in_ball(&sig[..p.ctilde], p.tau);
    (0..p.l)
        .map(|i| {
            let zp = &sig[p.ctilde + i * N * zbits / 8..];
            let sp = &sk[128 + i * N * ebits / 8..]; // rho, K, tr: 32 + 32 + 64 bytes
            let s1: Vec<i32> = (0..N)
                .map(|j| p.eta - get_bits(sp, j * ebits, ebits) as i32)
                .collect();
            let mut cs1 = [0i32; N];
            for (a, &ca) in c.iter().enumerate().filter(|&(_, &ca)| ca != 0) {
                for (b, &sb) in s1.iter().enumerate() {
                    // X^256 = -1
                    if a + b < N {
                        cs1[a + b] += ca * sb;
                    } else {
                        cs1[a + b - N] -= ca * sb;
                    }
                }
            }
            let mut y = [0i32; N];
            for (j, (yj, cj)) in y.iter_mut().zip(cs1).enumerate() {
                let z = gamma1 - get_bits(zp, j * zbits, zbits) as i32;
                *yj = z - cj;
                assert!(
                    *yj > -gamma1 && *yj <= gamma1,
                    "{}: recovered mask out of range",
                    p.name
                );
            }
            y
        })
        .collect()
}

fn key(p: &Ps) -> (Vec<u8>, Vec<u8>) {
    let xi: [u8; 32] = core::array::from_fn(|i| i as u8);
    (p.keypair_internal)(&xi).expect("keypair_internal")
}

fn sign_and_recover(p: &Ps, pk: &[u8], sk: &[u8], mprime: &[u8], rnd: &[u8; 32]) -> Vec<Poly> {
    let sig = (p.sign_internal)(mprime, rnd, sk).expect("sign_internal");
    assert!(
        (p.verify_internal)(&sig, mprime, pk),
        "{}: signature does not verify",
        p.name
    );
    recover_mask(p, &sig, sk)
}

/// The masks of `NMASK` messages under rnd = 0^32, and of the first message under `NMASK`
/// values of rnd (the first of them 0^32).
fn masks(p: &Ps) -> (Vec<Vec<Poly>>, Vec<Vec<Poly>>) {
    let (pk, sk) = key(p);
    let by_msg = (0..NMASK)
        .map(|s| sign_and_recover(p, &pk, &sk, format!("message {s}").as_bytes(), &[0u8; 32]))
        .collect();
    let by_rnd = (0..NMASK)
        .map(|s| sign_and_recover(p, &pk, &sk, b"message 0", &[s as u8; 32]))
        .collect();
    (by_msg, by_rnd)
}

/// Pairs of equal polynomials among all polynomials of all masks of a group, at any position.
fn shared_polynomials(masks: &[Vec<Poly>]) -> Vec<String> {
    let all: Vec<(usize, usize, &Poly)> = masks
        .iter()
        .enumerate()
        .flat_map(|(s, m)| m.iter().enumerate().map(move |(i, y)| (s, i, y)))
        .collect();
    let mut shared = Vec::new();
    for (a, &(sa, ia, ya)) in all.iter().enumerate() {
        for &(sb, ib, yb) in &all[a + 1..] {
            if ya == yb {
                shared.push(format!(
                    "polynomial {ia} of mask {sa} equals polynomial {ib} of mask {sb}"
                ));
            }
        }
    }
    shared
}

fn coefficient_faults(masks: &[Vec<Poly>]) -> Vec<String> {
    let mut faults = Vec::new();
    for (s, m) in masks.iter().enumerate() {
        for (i, y) in m.iter().enumerate() {
            let rep = |d: usize| y.iter().zip(&y[d..]).filter(|(a, b)| a == b).count();
            let (r1, r2) = (rep(1), rep(2));
            let zeros = y.iter().filter(|&&x| x == 0).count();
            if r1 >= 4 || r2 >= 4 || zeros >= 4 {
                faults.push(format!(
                    "mask {s} polynomial {i}: {r1} equal pairs at distance 1, {r2} at distance 2, {zeros} zeros"
                ));
            }
        }
    }
    faults
}

#[test]
fn masks_of_different_messages_share_no_polynomial() {
    let failures: Vec<String> = SETS
        .iter()
        .flat_map(|p| {
            let (by_msg, _) = masks(p);
            shared_polynomials(&by_msg)
                .into_iter()
                .map(move |s| format!("{}: {s}", p.name))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn masks_of_different_rnd_share_no_polynomial() {
    let failures: Vec<String> = SETS
        .iter()
        .flat_map(|p| {
            let (_, by_rnd) = masks(p);
            shared_polynomials(&by_rnd)
                .into_iter()
                .map(move |s| format!("{}: {s}", p.name))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn mask_coefficients_do_not_repeat() {
    let failures: Vec<String> = SETS
        .iter()
        .flat_map(|p| {
            let (by_msg, by_rnd) = masks(p);
            // by_rnd[0] is the mask of by_msg[0] (same message, same rnd)
            let mut f = coefficient_faults(&by_msg);
            f.extend(coefficient_faults(&by_rnd[1..]));
            f.into_iter().map(move |s| format!("{}: {s}", p.name))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}
