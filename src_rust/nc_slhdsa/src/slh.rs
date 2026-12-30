//! WOTS+, XMSS, the hypertree, FORS and the SLH-DSA top level (FIPS 205 sections 5 to 10).
//!
//! Constant-time notes, as in the C code: SLH-DSA needs no declassification of secret values.
//! The WOTS+ chain lengths, FORS indices and authentication-path orders are functions of the
//! message digest (derived from the public randomizer R) and of FORS / XMSS roots that every
//! verifier recomputes from the signature, so the branches on them are public.

use crate::hash::*;
use nc_common::ct::{ct_eq, memzero};
use nc_common::{randombytes, NcError};

const W1: u32 = 15; // w - 1 for lg_w = 4
const MAX_LEN: usize = 2 * MAX_N + 3;
const MAX_K: usize = 35;

/// base_2^b (Algorithm 4): `out.len()` integers of `b` bits each from the byte string `x`.
fn base_2b(out: &mut [u32], x: &[u8], b: u32) {
    let (mut pos, mut bits, mut total) = (0usize, 0u32, 0u64);
    for o in out.iter_mut() {
        while bits < b {
            total = (total << 8) | x[pos] as u64;
            pos += 1;
            bits += 8;
        }
        bits -= b;
        *o = ((total >> bits) & ((1u64 << b) - 1)) as u32;
    }
}

/// The `len` base-16 digits of a WOTS+ message: the message digits followed by the checksum.
fn wots_digits(p: &Params, m: &[u8]) -> [u32; MAX_LEN] {
    let mut d = [0u32; MAX_LEN];
    let len1 = 2 * p.n;
    base_2b(&mut d[..len1], m, 4);
    let csum: u32 = d[..len1].iter().map(|&x| W1 - x).sum();
    // csum << 4, as 2 bytes, read as 3 base-16 digits
    d[len1] = (csum >> 8) & 15;
    d[len1 + 1] = (csum >> 4) & 15;
    d[len1 + 2] = csum & 15;
    d
}

/// chain (Algorithm 5): applies F `steps` times to `x` (in place), starting at index `start`.
fn chain(ctx: &Ctx, adrs: &mut Adrs, x: &mut [u8], start: u32, steps: u32) {
    let n = ctx.p.n;
    let mut tmp = [0u8; MAX_N];
    for j in start..start + steps {
        adrs.set_hash_or_index(j);
        tmp[..n].copy_from_slice(&x[..n]);
        ctx.f(adrs, &tmp[..n], x);
    }
    memzero(&mut tmp);
}

/// Derives the WOTS+ secret value of chain `i` and advances it `steps` times.
/// `adrs` has type WOTS_HASH with the key-pair address set.
fn wots_chain_from_sk(ctx: &Ctx, adrs: &mut Adrs, out: &mut [u8], i: u32, steps: u32) {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_keep_keypair(WOTS_PRF);
    sk_adrs.set_chain_or_height(i);
    ctx.prf(&sk_adrs, out);
    adrs.set_chain_or_height(i);
    chain(ctx, adrs, out, 0, steps);
}

/// wots_pkGen (Algorithm 6). `adrs` has type WOTS_HASH with the key-pair address set.
fn wots_pk_gen(ctx: &Ctx, adrs: &mut Adrs, out: &mut [u8]) {
    let (n, len) = (ctx.p.n, ctx.p.len());
    let mut tmp = [0u8; MAX_LEN * MAX_N];
    for i in 0..len {
        wots_chain_from_sk(ctx, adrs, &mut tmp[i * n..(i + 1) * n], i as u32, W1);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_keep_keypair(WOTS_PK);
    ctx.t(&pk_adrs, &tmp[..len * n], out);
    memzero(&mut tmp);
}

/// wots_sign (Algorithm 7).
fn wots_sign(ctx: &Ctx, adrs: &mut Adrs, m: &[u8], sig: &mut [u8]) {
    let (n, len) = (ctx.p.n, ctx.p.len());
    let mut d = wots_digits(ctx.p, m);
    for i in 0..len {
        wots_chain_from_sk(ctx, adrs, &mut sig[i * n..(i + 1) * n], i as u32, d[i]);
    }
    nc_common::ct::wipe(&mut d);
}

/// wots_pkFromSig (Algorithm 8).
fn wots_pk_from_sig(ctx: &Ctx, adrs: &mut Adrs, sig: &[u8], m: &[u8], out: &mut [u8]) {
    let (n, len) = (ctx.p.n, ctx.p.len());
    let d = wots_digits(ctx.p, m);
    let mut tmp = [0u8; MAX_LEN * MAX_N];
    tmp[..len * n].copy_from_slice(&sig[..len * n]);
    for i in 0..len {
        adrs.set_chain_or_height(i as u32);
        chain(ctx, adrs, &mut tmp[i * n..(i + 1) * n], d[i], W1 - d[i]);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_keep_keypair(WOTS_PK);
    ctx.t(&pk_adrs, &tmp[..len * n], out);
}

/// xmss_node (Algorithm 9): the node with index `i` at height `z` of the XMSS tree selected by
/// the layer and tree address in `adrs`.
fn xmss_node(ctx: &Ctx, adrs: &mut Adrs, i: u32, z: u32, out: &mut [u8]) {
    if z == 0 {
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_keypair(i);
        wots_pk_gen(ctx, adrs, out);
    } else {
        let n = ctx.p.n;
        let (mut l, mut r) = ([0u8; MAX_N], [0u8; MAX_N]);
        xmss_node(ctx, adrs, 2 * i, z - 1, &mut l);
        xmss_node(ctx, adrs, 2 * i + 1, z - 1, &mut r);
        adrs.set_type_and_clear(TREE);
        adrs.set_chain_or_height(z);
        adrs.set_hash_or_index(i);
        ctx.h(adrs, &l[..n], &r[..n], out);
    }
}

/// xmss_sign (Algorithm 10): WOTS+ signature followed by the authentication path.
fn xmss_sign(ctx: &Ctx, adrs: &mut Adrs, m: &[u8], idx: u32, sig: &mut [u8]) {
    let n = ctx.p.n;
    let (wots, auth) = sig.split_at_mut(ctx.p.len() * n);
    for j in 0..ctx.p.hp {
        let k = (idx >> j) ^ 1;
        xmss_node(
            ctx,
            adrs,
            k,
            j,
            &mut auth[j as usize * n..(j as usize + 1) * n],
        );
    }
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(idx);
    wots_sign(ctx, adrs, m, wots);
}

/// xmss_pkFromSig (Algorithm 11).
fn xmss_pk_from_sig(ctx: &Ctx, adrs: &mut Adrs, idx: u32, sig: &[u8], m: &[u8], root: &mut [u8]) {
    let n = ctx.p.n;
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(idx);
    let mut node = [0u8; MAX_N];
    wots_pk_from_sig(ctx, adrs, sig, m, &mut node);
    adrs.set_type_and_clear(TREE);
    let auth = &sig[ctx.p.len() * n..];
    for k in 0..ctx.p.hp {
        adrs.set_chain_or_height(k + 1);
        adrs.set_hash_or_index(idx >> (k + 1));
        let a = &auth[k as usize * n..(k as usize + 1) * n];
        let cur = node;
        // public: the leaf index comes from the message digest
        if (idx >> k) & 1 == 0 {
            ctx.h(adrs, &cur[..n], a, &mut node);
        } else {
            ctx.h(adrs, a, &cur[..n], &mut node);
        }
    }
    root[..n].copy_from_slice(&node[..n]);
}

/// ht_sign (Algorithm 12).
fn ht_sign(ctx: &Ctx, m: &[u8], mut idx_tree: u64, mut idx_leaf: u32, sig: &mut [u8]) {
    let p = ctx.p;
    let xb = p.xmss_bytes();
    let mut adrs = Adrs::new();
    adrs.set_tree(idx_tree);
    let mut root = [0u8; MAX_N];
    root[..p.n].copy_from_slice(&m[..p.n]);
    for j in 0..p.d {
        let s = &mut sig[j as usize * xb..(j as usize + 1) * xb];
        if j > 0 {
            idx_leaf = (idx_tree & ((1u64 << p.hp) - 1)) as u32;
            idx_tree >>= p.hp;
            adrs.set_layer(j);
            adrs.set_tree(idx_tree);
        }
        let msg = root;
        xmss_sign(ctx, &mut adrs, &msg[..p.n], idx_leaf, s);
        if j + 1 < p.d {
            // public: every verifier recomputes this XMSS root from the signature
            xmss_pk_from_sig(ctx, &mut adrs, idx_leaf, s, &msg[..p.n], &mut root);
        }
    }
}

/// ht_verify (Algorithm 13).
fn ht_verify(ctx: &Ctx, m: &[u8], sig: &[u8], mut idx_tree: u64, mut idx_leaf: u32) -> bool {
    let p = ctx.p;
    let xb = p.xmss_bytes();
    let mut adrs = Adrs::new();
    adrs.set_tree(idx_tree);
    let mut node = [0u8; MAX_N];
    xmss_pk_from_sig(ctx, &mut adrs, idx_leaf, &sig[..xb], m, &mut node);
    for j in 1..p.d {
        idx_leaf = (idx_tree & ((1u64 << p.hp) - 1)) as u32;
        idx_tree >>= p.hp;
        adrs.set_layer(j);
        adrs.set_tree(idx_tree);
        let msg = node;
        xmss_pk_from_sig(
            ctx,
            &mut adrs,
            idx_leaf,
            &sig[j as usize * xb..(j as usize + 1) * xb],
            &msg[..p.n],
            &mut node,
        );
    }
    ct_eq(&node[..p.n], ctx.pk_root)
}

/// fors_skGen (Algorithm 14). `adrs` has type FORS_TREE with the key-pair address set.
fn fors_sk_gen(ctx: &Ctx, adrs: &Adrs, idx: u32, out: &mut [u8]) {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_keep_keypair(FORS_PRF);
    sk_adrs.set_hash_or_index(idx);
    ctx.prf(&sk_adrs, out);
}

/// fors_node (Algorithm 15).
fn fors_node(ctx: &Ctx, adrs: &mut Adrs, i: u32, z: u32, out: &mut [u8]) {
    let n = ctx.p.n;
    if z == 0 {
        let mut sk = [0u8; MAX_N];
        fors_sk_gen(ctx, adrs, i, &mut sk);
        adrs.set_chain_or_height(0);
        adrs.set_hash_or_index(i);
        ctx.f(adrs, &sk[..n], out);
        memzero(&mut sk);
    } else {
        let (mut l, mut r) = ([0u8; MAX_N], [0u8; MAX_N]);
        fors_node(ctx, adrs, 2 * i, z - 1, &mut l);
        fors_node(ctx, adrs, 2 * i + 1, z - 1, &mut r);
        adrs.set_chain_or_height(z);
        adrs.set_hash_or_index(i);
        ctx.h(adrs, &l[..n], &r[..n], out);
    }
}

/// fors_sign (Algorithm 16).
fn fors_sign(ctx: &Ctx, adrs: &mut Adrs, md: &[u8], sig: &mut [u8]) {
    let (n, a, k) = (ctx.p.n, ctx.p.a, ctx.p.k as usize);
    let mut ind = [0u32; MAX_K];
    base_2b(&mut ind[..k], md, a);
    let mut pos = 0;
    for (i, &ind_i) in ind[..k].iter().enumerate() {
        fors_sk_gen(ctx, adrs, ((i as u32) << a) + ind_i, &mut sig[pos..pos + n]);
        pos += n;
        for j in 0..a {
            let s = (ind_i >> j) ^ 1;
            fors_node(
                ctx,
                adrs,
                ((i as u32) << (a - j)) + s,
                j,
                &mut sig[pos..pos + n],
            );
            pos += n;
        }
    }
}

/// fors_pkFromSig (Algorithm 17).
fn fors_pk_from_sig(ctx: &Ctx, adrs: &mut Adrs, sig: &[u8], md: &[u8], pk: &mut [u8]) {
    let (n, a, k) = (ctx.p.n, ctx.p.a, ctx.p.k as usize);
    let mut ind = [0u32; MAX_K];
    base_2b(&mut ind[..k], md, a);
    let mut roots = [0u8; MAX_K * MAX_N];
    let mut pos = 0;
    for i in 0..k {
        let idx = ((i as u32) << a) + ind[i];
        adrs.set_chain_or_height(0);
        adrs.set_hash_or_index(idx);
        let mut node = [0u8; MAX_N];
        ctx.f(adrs, &sig[pos..pos + n], &mut node);
        pos += n;
        for j in 0..a {
            adrs.set_chain_or_height(j + 1);
            adrs.set_hash_or_index(idx >> (j + 1));
            let auth = &sig[pos..pos + n];
            let cur = node;
            // public: the FORS indices come from the message digest
            if (ind[i] >> j) & 1 == 0 {
                ctx.h(adrs, &cur[..n], auth, &mut node);
            } else {
                ctx.h(adrs, auth, &cur[..n], &mut node);
            }
            pos += n;
        }
        roots[i * n..(i + 1) * n].copy_from_slice(&node[..n]);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_keep_keypair(FORS_ROOTS);
    ctx.t(&pk_adrs, &roots[..k * n], pk);
}

/// Splits the message digest into (md, idx_tree, idx_leaf).
fn split_digest<'a>(p: &Params, digest: &'a [u8]) -> (&'a [u8], u64, u32) {
    let md_len = (p.k * p.a).div_ceil(8) as usize;
    let tree_len = (p.h - p.hp).div_ceil(8) as usize;
    let leaf_len = p.hp.div_ceil(8) as usize;
    let to_int = |b: &[u8]| b.iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
    let mut idx_tree = to_int(&digest[md_len..md_len + tree_len]);
    if p.h - p.hp != 64 {
        idx_tree &= (1u64 << (p.h - p.hp)) - 1;
    }
    let idx_leaf =
        to_int(&digest[md_len + tree_len..md_len + tree_len + leaf_len]) & ((1u64 << p.hp) - 1);
    (&digest[..md_len], idx_tree, idx_leaf as u32)
}

/// slh_keygen_internal (Algorithm 18).
pub(crate) fn keygen_internal(
    p: &Params,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let n = p.n;
    if sk_seed.len() != n || sk_prf.len() != n || pk_seed.len() != n {
        return Err(NcError::InvalidLength);
    }
    let ctx = Ctx::new(p, sk_seed, &[], pk_seed, &[]);
    let mut adrs = Adrs::new();
    adrs.set_layer(p.d - 1);
    let mut root = [0u8; MAX_N];
    xmss_node(&ctx, &mut adrs, 0, p.hp, &mut root);
    let mut pk = Vec::with_capacity(2 * n);
    pk.extend_from_slice(pk_seed);
    pk.extend_from_slice(&root[..n]);
    let mut sk = Vec::with_capacity(4 * n);
    sk.extend_from_slice(sk_seed);
    sk.extend_from_slice(sk_prf);
    sk.extend_from_slice(&pk);
    Ok((pk, sk))
}

/// slh_keygen (Algorithm 21): one `randombytes` call for `SK.seed || SK.prf || PK.seed`.
pub(crate) fn keygen(p: &Params) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let n = p.n;
    let mut seeds = [0u8; 3 * MAX_N];
    if let Err(e) = randombytes(&mut seeds[..3 * n]) {
        // the buffer content is unspecified after a failure: do not leave it behind
        memzero(&mut seeds);
        return Err(e);
    }
    let r = keygen_internal(p, &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..3 * n]);
    memzero(&mut seeds);
    r
}

/// slh_sign_internal (Algorithm 19). The message is given in parts; `addrnd = None` selects
/// the deterministic variant (`opt_rand = PK.seed`).
pub(crate) fn sign_internal(
    p: &Params,
    msg: &[&[u8]],
    sk: &[u8],
    addrnd: Option<&[u8]>,
) -> Result<Vec<u8>, NcError> {
    let n = p.n;
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    if let Some(r) = addrnd {
        if r.len() != n {
            return Err(NcError::InvalidLength);
        }
    }
    let (sk_seed, rest) = sk.split_at(n);
    let (sk_prf, rest) = rest.split_at(n);
    // public: PK.seed || PK.root is the public key
    let (pk_seed, pk_root) = rest.split_at(n);
    let ctx = Ctx::new(p, sk_seed, sk_prf, pk_seed, pk_root);
    let opt_rand = addrnd.unwrap_or(pk_seed);

    let mut sig = vec![0u8; p.sig_bytes()];
    let (r, rest) = sig.split_at_mut(n);
    let (sig_fors, sig_ht) = rest.split_at_mut(p.fors_bytes());

    // public: the randomizer R is the first part of the signature
    ctx.prf_msg(opt_rand, msg, r);
    let mut digest = [0u8; MAX_M];
    ctx.h_msg(r, msg, &mut digest);
    let (md, idx_tree, idx_leaf) = split_digest(p, &digest);

    let mut adrs = Adrs::new();
    adrs.set_tree(idx_tree);
    adrs.set_type_keep_keypair(FORS_TREE);
    adrs.set_keypair(idx_leaf);
    fors_sign(&ctx, &mut adrs, md, sig_fors);
    // public: every verifier recomputes the FORS public key from the signature
    let mut pk_fors = [0u8; MAX_N];
    fors_pk_from_sig(&ctx, &mut adrs, sig_fors, md, &mut pk_fors);
    ht_sign(&ctx, &pk_fors[..n], idx_tree, idx_leaf, sig_ht);
    memzero(&mut digest);
    Ok(sig)
}

/// slh_verify_internal (Algorithm 20). All inputs are public.
pub(crate) fn verify_internal(p: &Params, sig: &[u8], msg: &[&[u8]], pk: &[u8]) -> bool {
    let n = p.n;
    if sig.len() != p.sig_bytes() || pk.len() != p.pk_bytes() {
        return false;
    }
    let (pk_seed, pk_root) = pk.split_at(n);
    let ctx = Ctx::new(p, &[], &[], pk_seed, pk_root);
    let (r, rest) = sig.split_at(n);
    let (sig_fors, sig_ht) = rest.split_at(p.fors_bytes());
    let mut digest = [0u8; MAX_M];
    ctx.h_msg(r, msg, &mut digest);
    let (md, idx_tree, idx_leaf) = split_digest(p, &digest);
    let mut adrs = Adrs::new();
    adrs.set_tree(idx_tree);
    adrs.set_type_keep_keypair(FORS_TREE);
    adrs.set_keypair(idx_leaf);
    let mut pk_fors = [0u8; MAX_N];
    fors_pk_from_sig(&ctx, &mut adrs, sig_fors, md, &mut pk_fors);
    ht_verify(&ctx, &pk_fors[..n], sig_ht, idx_tree, idx_leaf)
}

/// How the message M' of the internal functions is built.
pub(crate) enum Mode {
    /// Pure SLH-DSA: `M' = 0 || |ctx| || ctx || M`.
    Pure,
    /// HashSLH-DSA: `M' = 1 || |ctx| || ctx || OID || PH(M)`.
    Prehash(Prehash),
}

/// Calls `f` with the parts of M'. Returns `None` if the context is longer than 255 bytes.
fn with_mprime<T>(mode: &Mode, msg: &[u8], ctx: &[u8], f: impl FnOnce(&[&[u8]]) -> T) -> Option<T> {
    if ctx.len() > 255 {
        return None;
    }
    Some(match mode {
        Mode::Pure => f(&[&[0u8, ctx.len() as u8], ctx, msg]),
        Mode::Prehash(ph) => {
            let digest = ph.digest(msg);
            f(&[&[1u8, ctx.len() as u8], ctx, &ph.oid(), &digest])
        }
    })
}

/// slh_sign / hash_slh_sign (Algorithms 22 and 23). `hedged`: `opt_rand` is `n` fresh bytes
/// from `randombytes`; otherwise the deterministic variant.
pub(crate) fn sign(
    p: &Params,
    mode: Mode,
    hedged: bool,
    msg: &[u8],
    ctx: &[u8],
    sk: &[u8],
) -> Result<Vec<u8>, NcError> {
    if ctx.len() > 255 || !strong_enough(&mode, p) {
        return Err(NcError::InvalidInput);
    }
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    let mut rnd = [0u8; MAX_N];
    let addrnd = if hedged {
        if let Err(e) = randombytes(&mut rnd[..p.n]) {
            memzero(&mut rnd);
            return Err(e);
        }
        Some(&rnd[..p.n])
    } else {
        None
    };
    let r = with_mprime(&mode, msg, ctx, |parts| sign_internal(p, parts, sk, addrnd))
        .expect("ctx length checked");
    memzero(&mut rnd);
    r
}

/// `false` for a pre-hash weaker than the parameter set (fewer than `8n` bits of collision
/// strength, FIPS 205 section 10.2). Signing and verification both refuse it: the verifier fails
/// closed, so a signature over a digest that could be collided below the strength of the key is
/// never accepted.
fn strong_enough(mode: &Mode, p: &Params) -> bool {
    match mode {
        Mode::Pure => true,
        Mode::Prehash(ph) => ph.strong_enough(p.n),
    }
}

/// slh_verify / hash_slh_verify (Algorithms 24 and 25). `false` for a pre-hash weaker than the
/// parameter set.
pub(crate) fn verify(
    p: &Params,
    mode: Mode,
    sig: &[u8],
    msg: &[u8],
    ctx: &[u8],
    pk: &[u8],
) -> bool {
    if !strong_enough(&mode, p) {
        return false;
    }
    with_mprime(&mode, msg, ctx, |parts| verify_internal(p, sig, parts, pk)).unwrap_or(false)
}
