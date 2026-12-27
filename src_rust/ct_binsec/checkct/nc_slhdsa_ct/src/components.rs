//! Probes of the parts of signing that lie behind values the library treats as public after
//! computing them from secrets, and that the probe of the whole function therefore never
//! reaches (see whole.rs). They call the library's own functions of
//! `src_rust/nc_slhdsa/src/slh.rs` (compiled into this driver, main.rs) with those values
//! public, as the library has them; and once, to show how it appears, with such a value secret.
//!
//! The WOTS+ chain lengths. wots_sign (FIPS 205 Algorithm 7) runs chain i for as many F steps
//! as the base-16 digit i of the value it signs: the FORS public key at layer 0, the root of
//! the XMSS tree below at the other layers. The library treats these values as public (every
//! verifier recomputes each of them from the signature and the public key, Algorithm 8,
//! `wots_pk_from_sig`); this is the key-dependent signing time measured in
//! docs/CT_EVIDENCE.md, section 13. For BINSEC they are secret (computed from SK.seed), so the
//! loop bound of `chain` is a secret-dependent branch: `slhdsa_wots_sign_root_*` and
//! `slhdsa_ht_sign_*` are expected INSECURE there, `slhdsa_wots_sign_*` (the same function with
//! a public value) SECURE.

use crate::harness::{probe, PrivateRng, PublicRng};
use crate::hash::{Adrs, Ctx, Params, FORS_TREE, WOTS_HASH};
use crate::params::{SHA2_128F, SHAKE_128F};
use crate::slh::{ct_fors, ct_ht_sign, ct_wots_sign};
use core::hint::black_box;

const N: usize = 16;

/// The public value that `slhdsa_wots_sign_*` and `slhdsa_ht_sign_*` sign: fixed. A symbolic
/// public value would make every chain length a public branch with 16 outcomes, and BINSEC
/// would explore up to 16^35 paths (first run: time limit after 900 s with paths left).
const PUBLIC_MSG: [u8; N] = [0x3c; N];

/// A WOTS+ key-pair address of the bottom layer: layer 0, tree 5, key pair 3 (public; any
/// fixed value, the address only enters the hash inputs).
fn wots_adrs() -> Adrs {
    let mut adrs = Adrs::new();
    adrs.set_tree(5);
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(3);
    adrs
}

/// wots_sign of a public n-byte value (SK.seed secret, PK.seed public, the value
/// [`PUBLIC_MSG`]). Expected: SECURE.
fn wots_sign_public(p: &Params) {
    let sk_seed: [u8; N] = PrivateRng.bytes();
    let pk_seed: [u8; N] = PublicRng.bytes();
    let m = PUBLIC_MSG;
    let ctx = Ctx::new(p, &sk_seed, &[], &pk_seed, &[]);
    let mut adrs = wots_adrs();
    let mut sig = vec![0u8; p.len() * N];
    ct_wots_sign(&ctx, &mut adrs, &m, &mut sig);
    black_box(&sig);
}

/// wots_sign of a secret n-byte value: the value stands for the XMSS root of the layer below
/// (or the FORS public key), which the library computes from SK.seed and treats as public.
/// Expected first finding: the loop bound of `chain`.
fn wots_sign_root(p: &Params) {
    let sk_seed: [u8; N] = PrivateRng.bytes();
    let pk_seed: [u8; N] = PublicRng.bytes();
    let root: [u8; N] = PrivateRng.bytes();
    let ctx = Ctx::new(p, &sk_seed, &[], &pk_seed, &[]);
    let mut adrs = wots_adrs();
    let mut sig = vec![0u8; p.len() * N];
    ct_wots_sign(&ctx, &mut adrs, &root, &mut sig);
    black_box(&sig);
}

/// fors_sign and fors_pk_from_sig with public FORS indices, as sign_internal calls them after
/// H_msg (SK.seed secret; PK.seed public; the message digest md public and fixed, so that the
/// public branches of fors_pk_from_sig on its bits do not multiply the paths). Expected: SECURE.
fn fors_public_md(p: &Params) {
    let sk_seed: [u8; N] = PrivateRng.bytes();
    let pk_seed: [u8; N] = PublicRng.bytes();
    let ctx = Ctx::new(p, &sk_seed, &[], &pk_seed, &[]);
    let md = [0xa5u8; 25]; // ceil(k * a / 8) = ceil(33 * 6 / 8)
    let mut adrs = Adrs::new();
    adrs.set_tree(5);
    adrs.set_type_keep_keypair(FORS_TREE);
    adrs.set_keypair(3);
    let mut sig = vec![0u8; p.fors_bytes()];
    let mut pk = [0u8; N];
    ct_fors(&ctx, &mut adrs, &md, &mut sig, &mut pk);
    black_box((&sig, &pk));
}

/// ht_sign of a public value (the FORS public key; [`PUBLIC_MSG`]) at a public, fixed index
/// (SK.seed secret, PK.seed public). Layer 0 runs with public chain lengths; the root of layer 0, which the
/// library treats as public, is the value that layer 1 signs. Expected first finding: the
/// loop bound of `chain` in layer 1 (the analysis stops there).
fn ht_sign(p: &Params) {
    let sk_seed: [u8; N] = PrivateRng.bytes();
    let pk_seed: [u8; N] = PublicRng.bytes();
    let m = PUBLIC_MSG;
    let ctx = Ctx::new(p, &sk_seed, &[], &pk_seed, &[]);
    let mut sig = vec![0u8; p.d as usize * p.xmss_bytes()];
    ct_ht_sign(&ctx, &m, 5, 3, &mut sig);
    black_box(&sig);
}

probe!(slhdsa_wots_sign_sha2_128f, { wots_sign_public(&SHA2_128F) });
probe!(slhdsa_wots_sign_shake_128f, {
    wots_sign_public(&SHAKE_128F)
});
probe!(slhdsa_wots_sign_root_sha2_128f, {
    wots_sign_root(&SHA2_128F)
});
probe!(slhdsa_wots_sign_root_shake_128f, {
    wots_sign_root(&SHAKE_128F)
});
probe!(slhdsa_fors_sha2_128f, { fors_public_md(&SHA2_128F) });
probe!(slhdsa_fors_shake_128f, { fors_public_md(&SHAKE_128F) });
probe!(slhdsa_ht_sign_sha2_128f, { ht_sign(&SHA2_128F) });
