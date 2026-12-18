//! Batch line commitment (BLC): GGM trees, seed commitments, leaf expansion and folding, for
//! both the Correlated-Trees (CT) and the One-Tree (OT) variants.
//!
//! The signer keeps all tree nodes and leaf commitments in memory (the C default,
//! `BLC_KEEP_ALL_TREES_IN_MEMORY`) and wipes them when the key is dropped.

use crate::field::{
    base_lift_at, evaluation_point, ext_mul, ext_parse, ext_serialize, SecBytes, SecExt,
};
use crate::params::{Params, DIGEST, SALT, SEED};
use crate::sym::{
    index_identifier, lin_ortho, seed_derive_level, tweaked_aes, xof, xor16, DS_COM1,
    SEL_BLC_LEFT, SEL_BLC_RIGHT, SEL_GGM, SEL_SEED_EXPAND,
};

/// Signer state kept between BLC.Commit and BLC.Open.
pub struct BlcKey {
    /// CT: tau trees of 2N nodes each (node k of tree e at `(e * 2N + k) * 16`).
    /// OT: one tree of 2 * tau * N nodes.
    nodes: SecBytes,
    /// tau * N leaf commitments.
    ls_com: SecBytes,
    /// tau serialized delta_x (CT: without its first 16 bytes).
    delta_x: Vec<u8>,
}

/// Output of BLC.Commit.
pub struct Commitment {
    pub com1: Vec<u8>,
    pub key: BlcKey,
    pub x0: SecExt,
    pub u0: SecExt,
    pub u1: SecExt,
}

fn delta_x_bytes(p: &Params) -> usize {
    if p.ot {
        p.x_bytes()
    } else {
        p.x_bytes() - SEED
    }
}

// ---------------------------------------------------------------------------------------
// Leaf commitment, expansion and folding (BLC_ConvertToLine / BLC_ConvertToLineEval)
// ---------------------------------------------------------------------------------------

/// Result of folding the N expanded leaves of one repetition.
struct Folded {
    /// Sum of all rows.
    acc: SecBytes,
    /// `nb_evals_log` partial sums, one per Gray-code bit position.
    folding: SecBytes,
}

/// Commits to every leaf seed (`ls_com`), expands it to a row and folds the rows.
/// `hidden`: the verifier's unknown leaf (public index) and its commitment from the signature.
fn fold_leaves(
    p: &Params,
    salt: &[u8],
    e: usize,
    lseed: &[u8],
    hidden: Option<(usize, &[u8])>,
    ls_com: &mut [u8],
) -> Folded {
    let n_ev = p.nb_evals();
    let row = p.row_bytes();

    // SeedCommit: Enc_{left}(s) ^ Psi(s) || Enc_{right}(s) ^ Psi(s)
    let mut enc = SecBytes::new(lseed.len());
    for (half, sel) in [SEL_BLC_LEFT, SEL_BLC_RIGHT].into_iter().enumerate() {
        let aes = tweaked_aes(p, salt, sel, e as u32);
        enc.copy_from_slice(lseed);
        aes.encrypt_blocks(&mut enc);
        for i in 0..n_ev {
            let lo = lin_ortho(&lseed[i * SEED..]);
            xor16(&enc[i * SEED..], &lo, &mut ls_com[i * DIGEST + half * SEED..]);
        }
    }

    // SeedExpand: one AES key per output block, shared by all leaves.
    // CT: row = seed || (Enc_1(s) ^ Enc_0(s)) || (Enc_2(s) ^ Enc_0(s)) ...
    // OT: row = (Enc_0(s) ^ Psi(s)) || (Enc_1(s) ^ Psi(s)) ...
    let mut rows = SecBytes::new(n_ev * row);
    let (prefix, first_idx) = if p.ot { (0, 0) } else { (SEED, 1) };
    let mut mask = SecBytes::new(lseed.len());
    if p.ot {
        for i in 0..n_ev {
            mask[i * SEED..(i + 1) * SEED].copy_from_slice(&lin_ortho(&lseed[i * SEED..]));
        }
    } else {
        let aes = tweaked_aes(p, salt, SEL_SEED_EXPAND, index_identifier(e, 0));
        mask.copy_from_slice(lseed);
        aes.encrypt_blocks(&mut mask);
        for i in 0..n_ev {
            rows[i * row..i * row + SEED].copy_from_slice(&lseed[i * SEED..(i + 1) * SEED]);
        }
    }
    let nblocks = (row - prefix).div_ceil(SEED);
    for blk in 0..nblocks {
        let aes = tweaked_aes(p, salt, SEL_SEED_EXPAND, index_identifier(e, first_idx + blk));
        enc.copy_from_slice(lseed);
        aes.encrypt_blocks(&mut enc);
        let off = prefix + blk * SEED;
        let len = SEED.min(row - off);
        for i in 0..n_ev {
            for b in 0..len {
                rows[i * row + off + b] = enc[i * SEED + b] ^ mask[i * SEED + b];
            }
        }
    }
    if let Some((i_star, com)) = hidden {
        // public: i_star is the Fiat-Shamir challenge
        ls_com[i_star * DIGEST..(i_star + 1) * DIGEST].copy_from_slice(&com[..DIGEST]);
        rows[i_star * row..(i_star + 1) * row].fill(0);
    }

    // Gray-code folding
    let mut acc = SecBytes::new(row);
    let mut folding = SecBytes::new(p.nb_evals_log * row);
    for i in 0..n_ev {
        // public: bit position that changes between gray(i) and gray(i + 1)
        let j = if i + 1 < n_ev { (i + 1).trailing_zeros() as usize } else { p.nb_evals_log - 1 };
        let r = &rows[i * row..(i + 1) * row];
        let f = &mut folding[j * row..(j + 1) * row];
        for b in 0..row {
            acc[b] ^= r[b];
            f[b] ^= acc[b];
        }
    }
    Folded { acc, folding }
}

/// `x_out[k] = sum_j 2^j * lift(folding_j.x[k])`, `u_out[k] = sum_j 2^j * folding_j.u[k]`.
fn combine_folding(p: &Params, folded: &Folded, x_out: &mut [u16], u_out: &mut [u16]) {
    let row = p.row_bytes();
    let xb = p.x_bytes();
    let mut bar_u = SecExt::new(p.eta());
    x_out.fill(0);
    u_out.fill(0);
    for j in 0..p.nb_evals_log {
        let f = &folded.folding[j * row..(j + 1) * row];
        let point = 1u16 << j;
        for (k, x) in x_out.iter_mut().enumerate() {
            *x ^= ext_mul(point, base_lift_at(p, f, k));
        }
        ext_parse(p, &f[xb..], &mut bar_u);
        for (u, b) in u_out.iter_mut().zip(bar_u.iter()) {
            *u ^= ext_mul(point, *b);
        }
    }
}

fn hash_com1(p: &Params, salt: &[u8], e: usize, ls_com: &[u8], delta_x: &[u8], out: &mut [u8]) {
    let _ = p;
    xof(DS_COM1, &[&[e as u8], &salt[..SALT], ls_com, delta_x], out);
}

// ---------------------------------------------------------------------------------------
// One-Tree helpers
// ---------------------------------------------------------------------------------------

/// Heap index of leaf `i` of the big tree (public index arithmetic).
fn leaf_position(p: &Params, i: usize) -> usize {
    let two_h = 1usize << p.ggm_h();
    let m = p.ot_leaves();
    let deep = 2 * m - two_h;
    if i < deep {
        two_h + i
    } else {
        two_h + i - m
    }
}

fn leaf_depth(p: &Params, i: usize) -> usize {
    let deep = 2 * p.ot_leaves() - (1usize << p.ggm_h());
    if i < deep {
        p.ggm_h()
    } else {
        p.ggm_h() - 1
    }
}

/// All nodes on the root paths of the hidden leaves (public: derived from the challenge).
fn sensitive_nodes(p: &Params, hidden_leaf_idxs: &[usize]) -> Vec<usize> {
    let mut sorted = hidden_leaf_idxs.to_vec();
    sorted.sort_unstable();
    let h = p.ggm_h();
    let mut leaf_path = vec![0usize; h + 1];
    let mut hidden = Vec::new();
    for &idx in &sorted {
        let mut node = leaf_position(p, idx);
        let depth = leaf_depth(p, idx);
        let mut merge_pos = depth as isize;
        while merge_pos >= 0 && leaf_path[merge_pos as usize] != node {
            leaf_path[merge_pos as usize] = node;
            node >>= 1;
            merge_pos -= 1;
        }
        for &n in &leaf_path[(merge_pos + 1) as usize..=depth] {
            hidden.push(n);
        }
    }
    hidden
}

/// `true` if the opening of these hidden leaves fits in T_open nodes.
pub fn ot_is_valid_opening_set(p: &Params, hidden_leaf_idxs: &[usize]) -> bool {
    let nb = sensitive_nodes(p, hidden_leaf_idxs).len() as isize;
    let size = nb - 2 * p.tau as isize + 1;
    size <= p.t_open as isize
}

/// The exactly T_open node indexes revealed for the given hidden nodes, or `None`.
fn nodes_in_path(p: &Params, hidden_nodes: &[usize]) -> Option<Vec<usize>> {
    let mut size = hidden_nodes.len() as isize - 2 * p.tau as isize + 1;
    if size > p.t_open as isize {
        return None;
    }
    let mut sorted = hidden_nodes.to_vec();
    sorted.sort_unstable();
    let is_leaf = |k: usize| k >= p.ot_leaves();
    let mut path = Vec::with_capacity(p.t_open);
    let mut stack = vec![1usize];
    while let Some(k) = stack.pop() {
        if sorted.binary_search(&k).is_err() {
            if size < p.t_open as isize && !is_leaf(k) {
                size += 1;
            } else {
                if path.len() >= p.t_open {
                    return None;
                }
                path.push(k);
                continue;
            }
        }
        if !is_leaf(k) {
            stack.push(2 * k + 1);
            stack.push(2 * k);
        }
    }
    if path.len() != p.t_open {
        return None;
    }
    Some(path)
}

/// Derives both children of big-tree node `k` in place (key = TweakSalt(salt, GGM, k)).
fn ot_derive_children(p: &Params, salt: &[u8], nodes: &mut [u8], k: usize) {
    let aes = tweaked_aes(p, salt, SEL_GGM, k as u32);
    let (parents, children) = nodes.split_at_mut(2 * k * SEED);
    seed_derive_level(&aes, &parents[k * SEED..(k + 1) * SEED], &mut children[..2 * SEED]);
}

/// Copies the leaves of repetition `e` out of the leaf list of the big tree.
fn ot_extract_lseed(p: &Params, nodes: &[u8], e: usize, lseed: &mut [u8]) {
    for i in 0..p.nb_evals() {
        let k = leaf_position(p, p.tau * i + e);
        lseed[i * SEED..(i + 1) * SEED].copy_from_slice(&nodes[k * SEED..(k + 1) * SEED]);
    }
}

// ---------------------------------------------------------------------------------------
// Commit / Open (signer)
// ---------------------------------------------------------------------------------------

/// BLC.Commit. `x` is the packed secret.
pub fn commit(p: &Params, mseed: &[u8], salt: &[u8], x: &[u8]) -> Commitment {
    let n_ev = p.nb_evals();
    let (tau, n, eta) = (p.tau, p.n, p.eta());
    let xb = p.x_bytes();
    let dxb = delta_x_bytes(p);
    let tree_bytes = 2 * n_ev * SEED;

    let mut nodes = SecBytes::new(tau * tree_bytes);
    if p.ot {
        nodes[SEED..2 * SEED].copy_from_slice(&mseed[..SEED]);
        for k in 1..p.ot_leaves() {
            ot_derive_children(p, salt, &mut nodes, k);
        }
    } else {
        // delta = first 16 bytes of x
        for e in 0..tau {
            let tree = &mut nodes[e * tree_bytes..(e + 1) * tree_bytes];
            let aes = tweaked_aes(p, salt, SEL_GGM, index_identifier(e, 0));
            let mut first = SecBytes::new(2 * SEED);
            seed_derive_level(&aes, &mseed[..SEED], &mut first);
            tree[2 * SEED..3 * SEED].copy_from_slice(&first[..SEED]);
            let (n2, n3) = tree[2 * SEED..4 * SEED].split_at_mut(SEED);
            xor16(n2, &x[..SEED], n3);
            for j in 1..p.nb_evals_log {
                let aes = tweaked_aes(p, salt, SEL_GGM, index_identifier(e, j));
                let level = 1usize << j;
                let (parents, children) = tree.split_at_mut(2 * level * SEED);
                seed_derive_level(&aes, &parents[level * SEED..], &mut children[..2 * level * SEED]);
            }
        }
    }

    let mut ls_com = SecBytes::new(tau * n_ev * DIGEST);
    let mut delta_x = vec![0u8; tau * dxb];
    let mut com1 = vec![0u8; tau * DIGEST];
    let mut x0 = SecExt::new(tau * n);
    let mut u0 = SecExt::new(tau * eta);
    let mut u1 = SecExt::new(tau * eta);
    let mut lseed = SecBytes::new(n_ev * SEED);
    let mut full_dx = SecBytes::new(xb);
    for e in 0..tau {
        if p.ot {
            ot_extract_lseed(p, &nodes, e, &mut lseed);
        } else {
            lseed.copy_from_slice(&nodes[e * tree_bytes + n_ev * SEED..(e + 1) * tree_bytes]);
        }
        let lsc = &mut ls_com[e * n_ev * DIGEST..(e + 1) * n_ev * DIGEST];
        let folded = fold_leaves(p, salt, e, &lseed, None, lsc);
        combine_folding(
            p,
            &folded,
            &mut x0[e * n..(e + 1) * n],
            &mut u0[e * eta..(e + 1) * eta],
        );
        ext_parse(p, &folded.acc[xb..], &mut u1[e * eta..(e + 1) * eta]);
        for b in 0..xb {
            full_dx[b] = x[b] ^ folded.acc[b];
        }
        // public: delta_x is published in the signature (CT omits its first 16 bytes, which
        // are zero by construction of the correlated tree)
        let dx = &mut delta_x[e * dxb..(e + 1) * dxb];
        dx.copy_from_slice(&full_dx[xb - dxb..]);
        hash_com1(p, salt, e, lsc, dx, &mut com1[e * DIGEST..(e + 1) * DIGEST]);
    }
    Commitment { com1, key: BlcKey { nodes, ls_com, delta_x }, x0, u0, u1 }
}

/// BLC.Open: writes the opening for the public challenge `i_star`.
/// Returns `false` if the challenge cannot be opened (One-Tree only; never happens for a
/// challenge accepted by the grinding).
pub fn open(p: &Params, key: &BlcKey, i_star: &[u16], alpha1: &[u16], opening: &mut [u8]) -> bool {
    let n_ev = p.nb_evals();
    let (tau, eta) = (p.tau, p.eta());
    let ab = p.alpha_bytes();
    let dxb = delta_x_bytes(p);
    let lsc = |e: usize| {
        let off = (e * n_ev + i_star[e] as usize) * DIGEST;
        &key.ls_com[off..off + DIGEST]
    };
    if p.ot {
        let hidden_leaves: Vec<usize> =
            (0..tau).map(|e| tau * i_star[e] as usize + e).collect();
        let Some(path) = nodes_in_path(p, &sensitive_nodes(p, &hidden_leaves)) else {
            return false;
        };
        let (path_out, rest) = opening.split_at_mut(p.t_open * SEED);
        let (lsc_out, rest) = rest.split_at_mut(tau * DIGEST);
        let (dx_out, alpha_out) = rest.split_at_mut(tau * dxb);
        for (pos, &k) in path.iter().enumerate() {
            path_out[pos * SEED..(pos + 1) * SEED]
                .copy_from_slice(&key.nodes[k * SEED..(k + 1) * SEED]);
        }
        for e in 0..tau {
            lsc_out[e * DIGEST..(e + 1) * DIGEST].copy_from_slice(lsc(e));
            ext_serialize(p, &alpha1[e * eta..(e + 1) * eta], &mut alpha_out[e * ab..(e + 1) * ab]);
        }
        dx_out.copy_from_slice(&key.delta_x);
    } else {
        let tree_bytes = 2 * n_ev * SEED;
        let chunk = p.ct_chunk();
        for e in 0..tau {
            let out = &mut opening[e * chunk..(e + 1) * chunk];
            let tree = &key.nodes[e * tree_bytes..(e + 1) * tree_bytes];
            // public: the sibling path is selected by the challenge
            let mut i = n_ev + i_star[e] as usize;
            for j in 0..p.nb_evals_log {
                let sib = i ^ 1;
                out[j * SEED..(j + 1) * SEED].copy_from_slice(&tree[sib * SEED..(sib + 1) * SEED]);
                i /= 2;
            }
            let mut off = p.nb_evals_log * SEED;
            out[off..off + DIGEST].copy_from_slice(lsc(e));
            off += DIGEST;
            out[off..off + dxb].copy_from_slice(&key.delta_x[e * dxb..(e + 1) * dxb]);
            off += dxb;
            ext_serialize(p, &alpha1[e * eta..(e + 1) * eta], &mut out[off..off + ab]);
        }
    }
    true
}

// ---------------------------------------------------------------------------------------
// Eval (verifier; public data only)
// ---------------------------------------------------------------------------------------

/// Output of BLC.Eval.
pub struct Evaluation {
    pub com1: Vec<u8>,
    pub x_eval: Vec<u16>,
    pub u_eval: Vec<u16>,
    pub alpha1: Vec<u16>,
}

/// BLC.Eval. Returns `None` if the opening is structurally invalid for this challenge.
pub fn eval(p: &Params, salt: &[u8], opening: &[u8], i_star: &[u16]) -> Option<Evaluation> {
    let n_ev = p.nb_evals();
    let (tau, n, eta) = (p.tau, p.n, p.eta());
    let (xb, ab) = (p.x_bytes(), p.alpha_bytes());
    let dxb = delta_x_bytes(p);
    let row = p.row_bytes();

    // One-Tree: rebuild every reachable node of the big tree first.
    let mut ot_nodes = Vec::new();
    if p.ot {
        let hidden_leaves: Vec<usize> =
            (0..tau).map(|e| tau * i_star[e] as usize + e).collect();
        let path = nodes_in_path(p, &sensitive_nodes(p, &hidden_leaves))?;
        let m = p.ot_leaves();
        ot_nodes = vec![0u8; 2 * m * SEED];
        let mut assigned = vec![false; 2 * m];
        for (pos, &k) in path.iter().enumerate() {
            ot_nodes[k * SEED..(k + 1) * SEED].copy_from_slice(&opening[pos * SEED..(pos + 1) * SEED]);
            assigned[k] = true;
        }
        for k in 1..m {
            if assigned[k] {
                ot_derive_children(p, salt, &mut ot_nodes, k);
                assigned[2 * k] = true;
                assigned[2 * k + 1] = true;
            }
        }
        // unknown (hidden) nodes are never derived and stay zero, as in the C code
    }

    let mut out = Evaluation {
        com1: vec![0u8; tau * DIGEST],
        x_eval: vec![0u16; tau * n],
        u_eval: vec![0u16; tau * eta],
        alpha1: vec![0u16; tau * eta],
    };
    let mut lseed = vec![0u8; n_ev * SEED];
    let mut ls_com = vec![0u8; n_ev * DIGEST];
    let mut tree = vec![0u8; 2 * n_ev * SEED];
    let mut delta_x = vec![0u8; xb];
    let mut acc_u = vec![0u16; eta];
    for e in 0..tau {
        let istar = i_star[e] as usize;
        let (lscom_e, dx_e, alpha1_e);
        if p.ot {
            let base = p.t_open * SEED;
            lscom_e = &opening[base + e * DIGEST..base + (e + 1) * DIGEST];
            let base = base + tau * DIGEST;
            dx_e = &opening[base + e * dxb..base + (e + 1) * dxb];
            let base = base + tau * dxb;
            alpha1_e = &opening[base + e * ab..base + (e + 1) * ab];
            ot_extract_lseed(p, &ot_nodes, e, &mut lseed);
        } else {
            let chunk = &opening[e * p.ct_chunk()..(e + 1) * p.ct_chunk()];
            let mut off = p.nb_evals_log * SEED;
            lscom_e = &chunk[off..off + DIGEST];
            off += DIGEST;
            dx_e = &chunk[off..off + dxb];
            off += dxb;
            alpha1_e = &chunk[off..off + ab];
            // SmallGGMTree_PartiallyExpand
            let mut i = n_ev + istar;
            for j in 0..p.nb_evals_log {
                let sib = i ^ 1;
                tree[sib * SEED..(sib + 1) * SEED].copy_from_slice(&chunk[j * SEED..(j + 1) * SEED]);
                i /= 2;
            }
            for j in 1..p.nb_evals_log {
                let aes = tweaked_aes(p, salt, SEL_GGM, index_identifier(e, j));
                let level = 1usize << j;
                let hole = (n_ev + istar) >> (p.nb_evals_log - j);
                for (start, end) in [(level, hole), (hole + 1, 2 * level)] {
                    if start < end {
                        let (parents, children) = tree.split_at_mut(2 * level * SEED);
                        seed_derive_level(
                            &aes,
                            &parents[start * SEED..end * SEED],
                            &mut children[2 * (start - level) * SEED..2 * (end - level) * SEED],
                        );
                    }
                }
            }
            lseed.copy_from_slice(&tree[n_ev * SEED..]);
            lseed[istar * SEED..(istar + 1) * SEED].fill(0);
        }

        let folded = fold_leaves(p, salt, e, &lseed, Some((istar, lscom_e)), &mut ls_com);
        let x_eval = &mut out.x_eval[e * n..(e + 1) * n];
        let u_eval = &mut out.u_eval[e * eta..(e + 1) * eta];
        combine_folding(p, &folded, x_eval, u_eval);
        let r = evaluation_point(i_star[e]);
        delta_x.fill(0);
        delta_x[xb - dxb..].copy_from_slice(dx_e);
        for (d, a) in delta_x.iter_mut().zip(folded.acc.iter()) {
            *d ^= *a;
        }
        for (k, x) in x_eval.iter_mut().enumerate() {
            *x ^= ext_mul(r, base_lift_at(p, &delta_x, k));
        }
        ext_parse(p, &folded.acc[xb..row], &mut acc_u);
        for (u, a) in u_eval.iter_mut().zip(&acc_u) {
            *u ^= ext_mul(r, *a);
        }
        hash_com1(p, salt, e, &ls_com, dx_e, &mut out.com1[e * DIGEST..(e + 1) * DIGEST]);
        ext_parse(p, alpha1_e, &mut out.alpha1[e * eta..(e + 1) * eta]);
    }
    Some(out)
}
