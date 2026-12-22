//! Batch all-but-one vector commitment (`bavc.c`): one GGM tree for all `tau` instances.

use crate::fields::leaf_hash;
use crate::params::{Params, IV_SIZE};
use crate::prg::prg;
use crate::ro::{Xof, DS_H0, DS_H1};
use crate::utils::{get_bit, set_bit};
use nc_common::ct::memzero;

/// The committer's state. Seeds and tree nodes are wiped on drop.
pub(crate) struct Bavc {
    /// The commitment (2 lambda bits).
    pub h: Vec<u8>,
    /// All `2 L - 1` tree nodes; node 0 is the root.
    pub nodes: Vec<u8>,
    /// The leaf commitments.
    pub com: Vec<u8>,
    /// The leaf seeds.
    pub sd: Vec<u8>,
}

impl Drop for Bavc {
    fn drop(&mut self) {
        memzero(&mut self.nodes);
        memzero(&mut self.sd);
        memzero(&mut self.com);
    }
}

#[inline]
pub(crate) fn max_node_depth(i: usize, tau_1: usize, k: usize) -> usize {
    if i < tau_1 {
        k
    } else {
        k - 1
    }
}

#[inline]
pub(crate) fn max_node_index(i: usize, tau_1: usize, k: usize) -> usize {
    1usize << max_node_depth(i, tau_1, k)
}

/// BAVC.PosInTree
#[inline]
fn pos_in_tree(i: usize, j: usize, p: &Params) -> usize {
    let tmp = 1usize << (p.k - 1);
    if j < tmp {
        return p.l - 1 + p.tau * j + i;
    }
    let mask = tmp - 1;
    p.l - 1 + p.tau * tmp + p.tau1 * (j & mask) + i
}

#[inline]
fn com_size(p: &Params) -> usize {
    (if p.is_em() { 2 } else { 3 }) * p.lambda_bytes()
}

fn compute_uhash(iv: &[u8], lambda: usize) -> Vec<u8> {
    let mut uhash = vec![0u8; 3 * lambda / 8];
    let mut ctx = Xof::new(lambda);
    ctx.update(&iv[..IV_SIZE]);
    ctx.finish(DS_H0, &mut uhash);
    uhash
}

/// LeafCommit for FAEST (`uhash` given) and FAEST-EM (`uhash` empty).
fn leaf_commit(
    sd: &mut [u8],
    com: &mut [u8],
    key: &[u8],
    iv: &[u8],
    tweak: u32,
    uhash: &[u8],
    p: &Params,
) {
    let lb = p.lambda_bytes();
    if p.is_em() {
        sd.copy_from_slice(key);
        prg(key, iv, tweak, &mut com[..2 * lb]);
    } else {
        let mut buffer = [0u8; 4 * 32];
        let buffer = &mut buffer[..4 * lb];
        prg(key, iv, tweak, buffer);
        leaf_hash(com, uhash, buffer, p.lambda);
        sd.copy_from_slice(&buffer[..lb]);
        memzero(buffer);
    }
}

/// BAVC.Commit
pub(crate) fn commit(p: &Params, root_key: &[u8], iv: &[u8]) -> Bavc {
    let lambda = p.lambda;
    let lb = p.lambda_bytes();
    let l = p.l;
    let cs = com_size(p);

    // the GGM tree
    let mut nodes = vec![0u8; (2 * l - 1) * lb];
    nodes[..lb].copy_from_slice(root_key);
    for alpha in 0..l - 1 {
        let (head, tail) = nodes.split_at_mut((2 * alpha + 1) * lb);
        prg(
            &head[alpha * lb..(alpha + 1) * lb],
            iv,
            alpha as u32,
            &mut tail[..2 * lb],
        );
    }

    let uhash = if p.is_em() {
        Vec::new()
    } else {
        compute_uhash(iv, lambda)
    };
    let mut h = vec![0u8; 2 * lb];
    let mut com = vec![0u8; l * cs];
    let mut sd = vec![0u8; l * lb];

    let mut h1_com_ctx = Xof::new(lambda);
    let mut offset = 0usize;
    let mut hi = [0u8; 64];
    for i in 0..p.tau {
        let mut h1_ctx = Xof::new(lambda);
        let n_i = max_node_index(i, p.tau1, p.k);
        for j in 0..n_i {
            let alpha = pos_in_tree(i, j, p);
            let com_ij = &mut com[offset * cs..(offset + 1) * cs];
            leaf_commit(
                &mut sd[offset * lb..(offset + 1) * lb],
                com_ij,
                &nodes[alpha * lb..(alpha + 1) * lb],
                iv,
                (i + l - 1) as u32,
                &uhash,
                p,
            );
            h1_ctx.update(com_ij);
            offset += 1;
        }
        h1_ctx.finish(DS_H1, &mut hi[..2 * lb]);
        h1_com_ctx.update(&hi[..2 * lb]);
    }
    h1_com_ctx.finish(DS_H1, &mut h);

    Bavc { h, nodes, com, sd }
}

/// BAVC.Open: writes the opening for the hidden indices `i_delta` to `decom_i`. Returns
/// `false` if the opening needs more than `T_open` nodes.
///
/// public: every branch and index here is a function of `i_delta`, which is decoded from the
/// challenge `chall_3` that is part of the signature.
pub(crate) fn open(decom_i: &mut [u8], vc: &Bavc, i_delta: &[u16], p: &Params) -> bool {
    let lb = p.lambda_bytes();
    let l = p.l;
    let tau = p.tau;
    let cs = com_size(p);
    let decom_len = cs * tau + p.t_open * lb;

    let mut s = vec![0u8; (2 * l - 1).div_ceil(8)];
    let mut nh: u32 = 0;
    for i in 0..tau {
        let mut alpha = pos_in_tree(i, i_delta[i] as usize, p);
        set_bit(&mut s, alpha, 1);
        nh += 1;
        while alpha > 0 && get_bit(&s, (alpha - 1) / 2) == 0 {
            alpha = (alpha - 1) / 2;
            set_bit(&mut s, alpha, 1);
            nh += 1;
        }
    }

    if nh.wrapping_sub(2 * tau as u32).wrapping_add(1) > p.t_open as u32 {
        return false;
    }

    let mut pos = 0usize;
    let mut com_off = 0usize;
    for i in 0..tau {
        let src = com_off + i_delta[i] as usize * cs;
        decom_i[pos..pos + cs].copy_from_slice(&vc.com[src..src + cs]);
        pos += cs;
        com_off += max_node_index(i, p.tau1, p.k) * cs;
    }

    for i in (0..l - 1).rev() {
        let (b1, b2) = (get_bit(&s, 2 * i + 1), get_bit(&s, 2 * i + 2));
        set_bit(&mut s, i, b1 | b2);
        if (b1 ^ b2) == 1 {
            let alpha = 2 * i + 1 + b1 as usize;
            decom_i[pos..pos + lb].copy_from_slice(&vc.nodes[alpha * lb..(alpha + 1) * lb]);
            pos += lb;
        }
    }

    for b in decom_i[pos..decom_len].iter_mut() {
        *b = 0;
    }
    true
}

/// Rebuilds all tree nodes that the opening determines. `s` marks the hidden nodes.
fn reconstruct_keys(
    s: &mut [u8],
    keys: &mut [u8],
    decom_i: &[u8],
    i_delta: &[u16],
    iv: &[u8],
    p: &Params,
) -> bool {
    let lb = p.lambda_bytes();
    let l = p.l;
    let tau = p.tau;

    let start = com_size(p) * tau;
    let end = start + p.t_open * lb;
    let mut nodes = start;

    for i in 0..tau {
        let alpha = pos_in_tree(i, i_delta[i] as usize, p);
        set_bit(s, alpha, 1);
    }

    for i in (0..l - 1).rev() {
        let (b1, b2) = (get_bit(s, 2 * i + 1), get_bit(s, 2 * i + 2));
        set_bit(s, i, b1 | b2);
        if (b1 ^ b2) == 1 {
            if nodes == end {
                return false;
            }
            let alpha = 2 * i + 1 + b1 as usize;
            keys[alpha * lb..(alpha + 1) * lb].copy_from_slice(&decom_i[nodes..nodes + lb]);
            nodes += lb;
        }
    }

    if decom_i[nodes..end].iter().any(|&b| b != 0) {
        return false;
    }

    for i in 0..l - 1 {
        if get_bit(s, i) == 0 {
            let (head, tail) = keys.split_at_mut((2 * i + 1) * lb);
            prg(
                &head[i * lb..(i + 1) * lb],
                iv,
                i as u32,
                &mut tail[..2 * lb],
            );
        }
    }
    true
}

/// BAVC.Reconstruct (verifier, public data only): writes the commitment to `h` and returns
/// the `L - tau` revealed leaf seeds, or `None` if the opening is malformed.
pub(crate) fn reconstruct(
    h: &mut [u8],
    decom_i: &[u8],
    i_delta: &[u16],
    iv: &[u8],
    p: &Params,
) -> Option<Vec<u8>> {
    let lambda = p.lambda;
    let lb = p.lambda_bytes();
    let l = p.l;
    let cs = com_size(p);

    let mut s = vec![0u8; (2 * l - 1).div_ceil(8)];
    let mut keys = vec![0u8; (2 * l - 1) * lb];
    if !reconstruct_keys(&mut s, &mut keys, decom_i, i_delta, iv, p) {
        return None;
    }

    let uhash = if p.is_em() {
        Vec::new()
    } else {
        compute_uhash(iv, lambda)
    };
    let mut rec_s = vec![0u8; (l - p.tau) * lb];
    let mut h1_com_ctx = Xof::new(lambda);
    let mut offset = 0usize;
    let mut hi = [0u8; 64];
    let mut com = [0u8; 96];
    for i in 0..p.tau {
        let mut h1_ctx = Xof::new(lambda);
        let n_i = max_node_index(i, p.tau1, p.k);
        for j in 0..n_i {
            let alpha = pos_in_tree(i, j, p);
            if get_bit(&s, alpha) != 0 {
                h1_ctx.update(&decom_i[i * cs..(i + 1) * cs]);
            } else {
                leaf_commit(
                    &mut rec_s[offset * lb..(offset + 1) * lb],
                    &mut com[..cs],
                    &keys[alpha * lb..(alpha + 1) * lb],
                    iv,
                    (i + l - 1) as u32,
                    &uhash,
                    p,
                );
                offset += 1;
                h1_ctx.update(&com[..cs]);
            }
        }
        h1_ctx.finish(DS_H1, &mut hi[..2 * lb]);
        h1_com_ctx.update(&hi[..2 * lb]);
    }
    h1_com_ctx.finish(DS_H1, &mut h[..2 * lb]);
    Some(rec_s)
}
