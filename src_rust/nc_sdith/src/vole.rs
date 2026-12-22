//! GGM tree (batch all-but-one vector commitment), VOLE generation / opening, the VOLE
//! consistency check and the proof of work (port of `vole_expansion.c`, `ggm.c` and the
//! GGM / VOLE / proof-of-work PRGs of `sdith_prng.c`).

use crate::field::{Fe, Field};
use crate::params::*;
use nc_common::ct::memzero;

// ---------------------------------------------------------------------------------------------
// small bit helpers
// ---------------------------------------------------------------------------------------------

/// Extracts `k <= 32` bits at bit position `bitpos` of a little-endian bit string (bytes beyond
/// the slice read as zero).
pub(crate) fn extract_bits(data: &[u8], bitpos: usize, k: usize) -> u32 {
    let first = bitpos >> 3;
    let mut w: u64 = 0;
    for i in 0..8 {
        if first + i < data.len() {
            w |= (data[first + i] as u64) << (8 * i);
        }
    }
    ((w >> (bitpos & 7)) & ((1u64 << k) - 1)) as u32
}

/// Xors the `k`-bit value into the bit string at `bitpos`.
fn xor_bits(data: &mut [u8], bitpos: usize, k: usize, value: u64) {
    let v = (value & ((1u64 << k) - 1)) << (bitpos & 7);
    let first = bitpos >> 3;
    for i in 0..8 {
        if first + i < data.len() {
            data[first + i] ^= (v >> (8 * i)) as u8;
        }
    }
}

/// `true` iff the first `num_bits` bits are zero (variable time, public data only).
pub(crate) fn bitvec_is_zero(x: &[u8], num_bits: usize) -> bool {
    let full = num_bits / 8;
    if x[..full].iter().any(|&b| b != 0) {
        return false;
    }
    let rem = num_bits & 7;
    rem == 0 || x[full] & ((1u8 << rem) - 1) == 0
}

/// delta1 = blockwise Gray code of delta0 (`kappa * tau` bits, the rest of delta1 is zero).
pub(crate) fn delta1_from_delta0(e: &Ext, delta0: &[u8]) -> Vec<u8> {
    let mut d1 = vec![0u8; e.lb];
    for i in 0..e.tau {
        let pos = extract_bits(delta0, i * e.kappa, e.kappa) as u64;
        xor_bits(&mut d1, i * e.kappa, e.kappa, pos ^ (pos >> 1));
    }
    d1
}

/// Node indexes of the hidden leaves, in increasing order.
pub(crate) fn hidden_leaves_indexes(e: &Ext, delta0: &[u8]) -> Vec<u32> {
    let start = (e.tau << e.kappa) as u32;
    let mut h: Vec<u32> = (0..e.tau)
        .map(|k| extract_bits(delta0, k * e.kappa, e.kappa) * e.tau as u32 + k as u32 + start)
        .collect();
    h.sort_unstable();
    h
}

/// Number of sibling seeds needed to open everything but the hidden leaves.
pub(crate) fn estimate_topen(hidden: &[u32]) -> usize {
    let mut q: Vec<u32> = hidden.iter().rev().copied().collect();
    let mut start = 0usize;
    let mut size = 0usize;
    while q.len() - start >= 2 {
        let first = q[start];
        start += 1;
        let second = q[start];
        if first ^ second == 1 {
            start += 1;
        } else {
            size += 1;
        }
        q.push(first >> 1);
    }
    let mut last = q[start];
    while last != 1 {
        size += 1;
        last >>= 1;
    }
    size
}

// ---------------------------------------------------------------------------------------------
// tweaked salts and node PRGs
// ---------------------------------------------------------------------------------------------

/// The two domain-separated salts (GGM tree, VOLE PRG), each zero-padded to a cipher block.
pub(crate) fn tweaked_salts(e: &Ext, global_salt: &[u8]) -> ([u8; 32], [u8; 32]) {
    let msb = e.lb - 1; // most significant byte of the lambda-bit salt
    let mut ggm = e.pad_block(global_salt);
    let mut vole = ggm;
    for s in [&mut ggm, &mut vole] {
        s[0] = 0;
        s[1] = 0;
        s[2] = 0; // low GGM_TWEAK_BITS = 24 bits
    }
    debug_assert_eq!(GGM_TWEAK_BITS, 24);
    if e.p.cipher_pow {
        ggm[msb] = (ggm[msb] & 0x3f) | 0x40;
        vole[msb] &= 0x3f;
    } else {
        ggm[msb] |= 0x80;
        vole[msb] &= 0x7f;
    }
    (ggm, vole)
}

/// Writes the counter block `salt | tweak` (tweak in the low 64 bits) into `out`.
#[inline]
fn tweak_block(e: &Ext, out: &mut [u8], salt: &[u8; 32], tweak: u64) {
    let bl = e.cipher.block;
    out.copy_from_slice(&salt[..bl]);
    let lo = u64::from_le_bytes(out[..8].try_into().unwrap()) | tweak;
    out[..8].copy_from_slice(&lo.to_le_bytes());
}

/// For `n` seeds: expands each seed into a cipher key and encrypts the two counter blocks
/// `salt | tweak_i` and `salt | tweak_i + 1`. `out` receives `2 * lambda / 8` bytes per seed
/// (the first `lambda / 8` bytes of each block). Used for the left/right children
/// (tweak = index of the left child) and for the leaf commitments (tweak = 2 * leaf index).
fn two_blocks_many(
    e: &Ext,
    out: &mut [u8],
    salt: &[u8; 32],
    seeds: &[u8],
    tweak: impl Fn(usize) -> u64,
    n: usize,
) {
    let c = &e.cipher;
    let (bl, lb, rkb) = (c.block, e.lb, c.rk_bytes());
    let mut keys = vec![0u8; n * bl];
    for i in 0..n {
        keys[i * bl..i * bl + lb].copy_from_slice(&seeds[i * lb..(i + 1) * lb]);
    }
    let mut rks = vec![0u8; n * rkb];
    c.key_schedule_many(&mut rks, &keys, n);
    let mut blocks = vec![0u8; n * 2 * bl];
    for i in 0..n {
        let t = tweak(i);
        tweak_block(e, &mut blocks[2 * i * bl..(2 * i + 1) * bl], salt, t);
        tweak_block(
            e,
            &mut blocks[(2 * i + 1) * bl..(2 * i + 2) * bl],
            salt,
            t + 1,
        );
    }
    c.encrypt_many(&mut blocks, |b| &rks[(b / 2) * rkb..(b / 2 + 1) * rkb]);
    for i in 0..2 * n {
        out[i * lb..(i + 1) * lb].copy_from_slice(&blocks[i * bl..i * bl + lb]);
    }
    memzero(&mut keys);
    memzero(&mut rks);
    memzero(&mut blocks);
}

/// Expands the whole tree in `seeds` (node `i` at `seeds[i * lb ..]`, root = node 1) in
/// breadth-first order. `patch(seeds, next)` is called after each batch, when all nodes with
/// index `< next` have been written.
fn expand_tree(
    e: &Ext,
    ggm_salt: &[u8; 32],
    seeds: &mut [u8],
    mut patch: impl FnMut(&mut [u8], usize),
) {
    let lb = e.lb;
    let total_leaves = e.tau << e.kappa;
    let mut p = 1usize;
    let mut children = vec![0u8; 32 * lb];
    while p < total_leaves {
        let c = p.min(16).min(total_leaves - p);
        {
            let (parents, _) = seeds.split_at(2 * p * lb);
            two_blocks_many(
                e,
                &mut children,
                ggm_salt,
                &parents[p * lb..(p + c) * lb],
                |i| 2 * (p + i) as u64,
                c,
            );
        }
        seeds[2 * p * lb..2 * (p + c) * lb].copy_from_slice(&children[..2 * c * lb]);
        p += c;
        patch(seeds, 2 * p);
    }
    memzero(&mut children);
}

/// Leaf commitments and VOLE PRG outputs for the leaves `first .. first + n` (node indexes).
/// `commits`: `2 * lb` bytes per leaf; `rs`: `lslice` bytes per leaf.
#[allow(clippy::too_many_arguments)] // the buffers and ranges of the C leaf expansion, passed separately
fn expand_leaves(
    e: &Ext,
    ggm_salt: &[u8; 32],
    vole_salt: &[u8; 32],
    leaf_seeds: &[u8],
    first: usize,
    n: usize,
    commits: &mut [u8],
    rs: &mut [u8],
) {
    let c = &e.cipher;
    let (bl, lb, rkb) = (c.block, e.lb, c.rk_bytes());
    let nv = e.lslice / bl; // VOLE PRG blocks per leaf
    let per = 2 + nv;
    let mut keys = vec![0u8; n * bl];
    for i in 0..n {
        keys[i * bl..i * bl + lb].copy_from_slice(&leaf_seeds[i * lb..(i + 1) * lb]);
    }
    let mut rks = vec![0u8; n * rkb];
    c.key_schedule_many(&mut rks, &keys, n);
    let mut blocks = vec![0u8; n * per * bl];
    let mut ctr = [0u8; 32];
    for i in 0..n {
        let node = first + i;
        let rep = (node % e.tau) as u64; // total_leaves is a multiple of tau
        let base = i * per * bl;
        tweak_block(e, &mut ctr[..bl], ggm_salt, (node as u64) << 1);
        c.fill_ctr(&mut blocks[base..base + 2 * bl], &ctr[..bl]);
        tweak_block(e, &mut ctr[..bl], vole_salt, rep << VOLE_RNG_REPET_SHIFT);
        c.fill_ctr(&mut blocks[base + 2 * bl..base + per * bl], &ctr[..bl]);
    }
    c.encrypt_many(&mut blocks, |b| &rks[(b / per) * rkb..(b / per + 1) * rkb]);
    for i in 0..n {
        let base = i * per * bl;
        commits[2 * i * lb..(2 * i + 1) * lb].copy_from_slice(&blocks[base..base + lb]);
        commits[(2 * i + 1) * lb..(2 * i + 2) * lb]
            .copy_from_slice(&blocks[base + bl..base + bl + lb]);
        rs[i * e.lslice..(i + 1) * e.lslice]
            .copy_from_slice(&blocks[base + 2 * bl..base + per * bl]);
    }
    memzero(&mut keys);
    memzero(&mut rks);
    memzero(&mut blocks);
}

#[inline]
fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

const LEAF_CHUNK: usize = 16;

/// Hash of the `tau` per-repetition commitment hashes.
fn commits_hash(e: &Ext, xofs: &mut [Xof], global_salt: &[u8]) -> Vec<u8> {
    let lb = e.lb;
    let mut sub = vec![0u8; e.tau * 2 * lb];
    for (i, x) in xofs.iter_mut().enumerate() {
        x.squeeze(&mut sub[i * 2 * lb..(i + 1) * 2 * lb]);
    }
    let mut out = vec![0u8; 2 * lb];
    e.hash(&[&[HASH_BAVC_PREFIX], &global_salt[..lb], &sub], &mut out);
    out
}

/// Prover: generates the mid-size VOLE pairs from the GGM tree.
/// Returns (commitment hash, u: tau x lslice bytes, v: tau x kappa x lslice bytes).
pub(crate) fn prover_generate(
    e: &Ext,
    global_salt: &[u8],
    root_seed: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (lb, tau, kappa, ls) = (e.lb, e.tau, e.kappa, e.lslice);
    let total_leaves = tau << kappa;
    let nleaves = 1usize << kappa;
    let (ggm_salt, vole_salt) = tweaked_salts(e, global_salt);

    let mut seeds = vec![0u8; 2 * total_leaves * lb];
    seeds[lb..2 * lb].copy_from_slice(&root_seed[..lb]);
    expand_tree(e, &ggm_salt, &mut seeds, |_, _| {});

    let mut u = vec![0u8; tau * ls];
    // lambda rows are allocated: rows kappa*tau .. lambda stay zero for the transposition
    let mut v = vec![0u8; e.lambda * ls];
    let mut xofs: Vec<Xof> = (0..tau)
        .map(|_| {
            let mut x = e.xof();
            x.absorb(&[HASH_BAVC_PREFIX]);
            x
        })
        .collect();
    let mut commits = vec![0u8; LEAF_CHUNK * 2 * lb];
    let mut rs = vec![0u8; LEAF_CHUNK * ls];
    let mut done = 0usize;
    while done < total_leaves {
        let n = (total_leaves - done).min(LEAF_CHUNK);
        let first = total_leaves + done;
        expand_leaves(
            e,
            &ggm_salt,
            &vole_salt,
            &seeds[first * lb..(first + n) * lb],
            first,
            n,
            &mut commits,
            &mut rs,
        );
        for k in 0..n {
            let idx = done + k;
            let (l, i) = (idx / tau, idx % tau);
            let loc = if l + 1 < nleaves {
                (l + 1).trailing_zeros() as usize
            } else {
                kappa - 1
            };
            xofs[i].absorb(&commits[2 * k * lb..(2 * k + 2) * lb]);
            // u_i ^= r ; v_i[loc] ^= u_i
            xor_into(&mut u[i * ls..(i + 1) * ls], &rs[k * ls..(k + 1) * ls]);
            let row = (i * kappa + loc) * ls;
            xor_into(&mut v[row..row + ls], &u[i * ls..(i + 1) * ls]);
        }
        done += n;
    }
    let h = commits_hash(e, &mut xofs, global_salt);
    memzero(&mut seeds);
    memzero(&mut rs);
    (h, u, v)
}

/// Prover: opens the tree for the given hidden leaves. Returns the sibling seeds (in
/// decreasing node-index order, `topen` seeds) and the commitments of the hidden leaves
/// (in increasing leaf order).
pub(crate) fn open_sibling_path(
    e: &Ext,
    root_seed: &[u8],
    global_salt: &[u8],
    hidden: &[u32],
    topen: usize,
) -> (Vec<u8>, Vec<u8>) {
    // Everything here is driven by the hidden-leaf indexes.
    // public: the hidden leaves are derived from hash_piop (a signature field) and the
    // verifier recomputes them.
    const HIDDEN_RIGHT: u8 = 1;
    const HIDDEN_LEFT: u8 = 2;
    const HIDDEN_RIGHT_SIBLING_LEFT: u8 = 3;
    const HIDDEN_LEFT_SIBLING_RIGHT: u8 = 4;
    let (lb, tau) = (e.lb, e.tau);
    let buf_max = 2 * tau - 1 + topen;
    let (ggm_salt, _) = tweaked_salts(e, global_salt);

    let mut node_indexes = vec![0u32; buf_max + 1];
    let mut node_actions = vec![0u8; buf_max + 1];
    for i in 0..tau {
        node_indexes[tau - i - 1] = hidden[i];
    }
    let mut istart = 0usize;
    let mut iend = tau;
    while iend - istart >= 2 {
        let first = node_indexes[istart];
        let second = node_indexes[istart + 1];
        if first ^ second == 1 {
            node_actions[istart] = HIDDEN_RIGHT;
            node_actions[istart + 1] = HIDDEN_LEFT;
            istart += 2;
        } else {
            node_actions[istart] = if first & 1 == 1 {
                HIDDEN_RIGHT_SIBLING_LEFT
            } else {
                HIDDEN_LEFT_SIBLING_RIGHT
            };
            istart += 1;
        }
        node_indexes[iend] = first >> 1;
        iend += 1;
    }
    loop {
        let first = node_indexes[istart];
        if first == 1 {
            break;
        }
        node_actions[istart] = if first & 1 == 1 {
            HIDDEN_RIGHT_SIBLING_LEFT
        } else {
            HIDDEN_LEFT_SIBLING_RIGHT
        };
        istart += 1;
        node_indexes[iend] = first >> 1;
        iend += 1;
    }
    assert_eq!(iend, buf_max, "sibling path size mismatch");

    let mut seeds = vec![0u8; buf_max * lb];
    let mut sibling_seeds = vec![0u8; topen * lb];
    let mut lr = vec![0u8; 2 * lb];
    let mut dend = buf_max - 1;
    let mut spath = topen;
    seeds[dend * lb..(dend + 1) * lb].copy_from_slice(&root_seed[..lb]);
    for dstart in (0..buf_max - 1).rev() {
        let act = node_actions[dstart];
        if act != HIDDEN_RIGHT {
            let left = (node_indexes[dstart] & !1) as u64;
            let parent = seeds[dend * lb..(dend + 1) * lb].to_vec();
            two_blocks_many(e, &mut lr, &ggm_salt, &parent, |_| left, 1);
            dend -= 1;
        }
        let dst = dstart * lb;
        match act {
            HIDDEN_LEFT => seeds[dst..dst + lb].copy_from_slice(&lr[..lb]),
            HIDDEN_RIGHT => seeds[dst..dst + lb].copy_from_slice(&lr[lb..]),
            HIDDEN_LEFT_SIBLING_RIGHT => {
                seeds[dst..dst + lb].copy_from_slice(&lr[..lb]);
                spath -= 1;
                sibling_seeds[spath * lb..(spath + 1) * lb].copy_from_slice(&lr[lb..]);
            }
            HIDDEN_RIGHT_SIBLING_LEFT => {
                seeds[dst..dst + lb].copy_from_slice(&lr[lb..]);
                spath -= 1;
                sibling_seeds[spath * lb..(spath + 1) * lb].copy_from_slice(&lr[..lb]);
            }
            _ => unreachable!("unknown node action"),
        }
    }
    assert_eq!(spath, 0);
    let mut commits = vec![0u8; tau * 2 * lb];
    for i in 0..tau {
        let j = tau - i - 1;
        let node = node_indexes[j] as u64;
        two_blocks_many(
            e,
            &mut commits[i * 2 * lb..(i + 1) * 2 * lb],
            &ggm_salt,
            &seeds[j * lb..(j + 1) * lb],
            |_| node << 1,
            1,
        );
    }
    memzero(&mut seeds);
    memzero(&mut lr);
    (sibling_seeds, commits)
}

/// Verifier: rebuilds the tree from the sibling seeds and recomputes the commitment hash and
/// the VOLE evaluations `q` (lambda x lslice bytes, rows >= kappa*tau zero). `corr` (tau x
/// lslice bytes, row 0 zero) holds the correction terms.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verifier_open(
    e: &Ext,
    corr: &mut [u8],
    hidden: &[u32],
    hidden_commits: &[u8],
    sibling_seeds: &[u8],
    topen: usize,
    global_salt: &[u8],
    delta1: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let (lb, tau, kappa, ls) = (e.lb, e.tau, e.kappa, e.lslice);
    let total_leaves = tau << kappa;
    let nleaves = 1usize << kappa;
    let (ggm_salt, vole_salt) = tweaked_salts(e, global_salt);

    // indexes of the sibling nodes (decreasing), index 0 is a delimiter
    let mut hq: Vec<u32> = hidden.iter().rev().copied().collect();
    let mut sib: Vec<u32> = vec![u32::MAX];
    let mut istart = 0usize;
    while hq.len() - istart >= 2 {
        let first = hq[istart];
        let second = hq[istart + 1];
        if first ^ second == 1 {
            istart += 2;
        } else {
            sib.push(first ^ 1);
            istart += 1;
        }
        hq.push(first >> 1);
    }
    let mut h = hq[istart];
    while h != 1 {
        sib.push(h ^ 1);
        h >>= 1;
    }
    assert_eq!(sib.len(), topen + 1);

    let mut seeds = vec![0u8; 2 * total_leaves * lb];
    let mut next_sib = topen; // sib[k] <-> sibling_seeds[k - 1]
    expand_tree(e, &ggm_salt, &mut seeds, |seeds, next| {
        while (sib[next_sib] as usize) < next {
            let node = sib[next_sib] as usize;
            seeds[node * lb..(node + 1) * lb]
                .copy_from_slice(&sibling_seeds[(next_sib - 1) * lb..next_sib * lb]);
            next_sib -= 1;
        }
    });

    let mut q = vec![0u8; e.lambda * ls];
    let mut xofs: Vec<Xof> = (0..tau)
        .map(|_| {
            let mut x = e.xof();
            x.absorb(&[HASH_BAVC_PREFIX]);
            x
        })
        .collect();
    let mut commits = vec![0u8; LEAF_CHUNK * 2 * lb];
    let mut rs = vec![0u8; LEAF_CHUNK * ls];
    let mut next_hidden = 0usize; // hidden is increasing
    let mut done = 0usize;
    while done < total_leaves {
        let n = (total_leaves - done).min(LEAF_CHUNK);
        let first = total_leaves + done;
        expand_leaves(
            e,
            &ggm_salt,
            &vole_salt,
            &seeds[first * lb..(first + n) * lb],
            first,
            n,
            &mut commits,
            &mut rs,
        );
        for k in 0..n {
            let idx = done + k;
            let (l, i) = (idx / tau, idx % tau);
            let loc = if l + 1 < nleaves {
                (l + 1).trailing_zeros() as usize
            } else {
                kappa - 1
            };
            let row = (i * kappa + loc) * ls;
            if next_hidden < tau && (first + k) as u32 == hidden[next_hidden] {
                xofs[i].absorb(&hidden_commits[next_hidden * 2 * lb..(next_hidden + 1) * 2 * lb]);
                xor_into(&mut q[row..row + ls], &corr[i * ls..(i + 1) * ls]);
                next_hidden += 1;
            } else {
                xofs[i].absorb(&commits[2 * k * lb..(2 * k + 2) * lb]);
                xor_into(&mut corr[i * ls..(i + 1) * ls], &rs[k * ls..(k + 1) * ls]);
                xor_into(&mut q[row..row + ls], &corr[i * ls..(i + 1) * ls]);
            }
        }
        done += n;
    }
    assert_eq!(next_hidden, tau);
    let hcom = commits_hash(e, &mut xofs, global_salt);
    for i in 0..tau {
        let delta_i = extract_bits(delta1, i * kappa, kappa);
        for j in 0..kappa {
            if (delta_i >> j) & 1 == 1 {
                let row = (i * kappa + j) * ls;
                xor_into(&mut q[row..row + ls], &corr[i * ls..(i + 1) * ls]);
            }
        }
    }
    (hcom, q)
}

// ---------------------------------------------------------------------------------------------
// transposition and consistency check
// ---------------------------------------------------------------------------------------------

/// Transposes `lambda` rows of `L` bits (stride `lslice` bytes) into `L` elements of `lambda`
/// bits: bit `j` of output element `i` is bit `i` of input row `j`. Fixed access pattern.
pub(crate) fn transpose(e: &Ext, input: &[u8]) -> Vec<u8> {
    let (lb, ls) = (e.lb, e.lslice);
    let mut out = vec![0u8; e.l * lb];
    for j in 0..e.lambda {
        let row = &input[j * ls..j * ls + e.lbyte];
        let (jb, jr) = (j >> 3, j & 7);
        for (ib, &byte) in row.iter().enumerate() {
            let base = ib * 8 * lb + jb;
            for b in 0..8 {
                out[base + b * lb] |= ((byte >> b) & 1) << jr;
            }
        }
    }
    out
}

/// The public consistency-check matrix: `lambda + 16` rows of `cchk_ncols` bits (byte rows).
pub(crate) fn cchk_matrix(e: &Ext, seed: &[u8]) -> Vec<u8> {
    assert_eq!(e.cchk_ncols % 8, 0);
    let mut m = vec![0u8; e.num_cchk_pairs * (e.cchk_ncols / 8)];
    e.hash(&[seed], &mut m);
    m
}

/// `res[i] = sum_j M[i][j] * b[j] + head[i]` over F_lambda elements (`b`, `head` contiguous).
/// The matrix is public, so its bits may be branched on.
fn matrix_times_flambda(e: &Ext, m: &[u8], v: &[u8]) -> Vec<u8> {
    let lb = e.lb;
    let nrows = e.num_cchk_pairs;
    let cb = e.cchk_ncols / 8;
    let tail = &v[nrows * lb..];
    let mut res = v[..nrows * lb].to_vec();
    for i in 0..nrows {
        let mut acc: Fe = [0; 4];
        for (jb, &byte) in m[i * cb..(i + 1) * cb].iter().enumerate() {
            let mut bits = byte;
            while bits != 0 {
                let j = jb * 8 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let x = e.field.load(&tail[j * lb..]);
                acc = Field::add(&acc, &x);
            }
        }
        let cur = e.field.load(&res[i * lb..]);
        e.field.store(&mut res[i * lb..], &Field::add(&cur, &acc));
    }
    res
}

/// Prover side of the VOLE consistency check: returns (chk_u, chk_v).
pub(crate) fn prover_cchk(e: &Ext, u: &[u8], v: &[u8], m: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let nrows = e.num_cchk_pairs;
    let cb = e.cchk_ncols / 8;
    let nb = nrows / 8;
    let mut chk_u = u[..nb].to_vec();
    let utail = &u[nb..nb + cb];
    for i in 0..nrows {
        // parity of <row_i, u_tail>, branch free (u is secret)
        let mut acc = 0u8;
        for (a, b) in m[i * cb..(i + 1) * cb].iter().zip(utail.iter()) {
            acc ^= a & b;
        }
        acc ^= acc >> 4;
        acc ^= acc >> 2;
        acc ^= acc >> 1;
        chk_u[i >> 3] ^= (acc & 1) << (i & 7);
    }
    (chk_u, matrix_times_flambda(e, m, v))
}

/// Verifier side of the VOLE consistency check: returns chk_v.
pub(crate) fn verifier_cchk(e: &Ext, chk_u: &[u8], q: &[u8], m: &[u8], delta1: &[u8]) -> Vec<u8> {
    let lb = e.lb;
    let mut chk_v = matrix_times_flambda(e, m, q);
    for i in 0..e.num_cchk_pairs {
        if (chk_u[i >> 3] >> (i & 7)) & 1 == 1 {
            xor_into(&mut chk_v[i * lb..(i + 1) * lb], &delta1[..lb]);
        }
    }
    chk_v
}

// ---------------------------------------------------------------------------------------------
// proof of work
// ---------------------------------------------------------------------------------------------

/// Proof-of-work context (SHAKE variant or block-cipher variant). Everything in here derives
/// from hash_piop.
// public: hash_piop is a signature field; the verifier recomputes the grinding.
pub(crate) struct ProofOfWork {
    e: Ext,
    h_piop: Vec<u8>,
    /// cipher variant: plaintexts p0, p1 and round keys rk0, rk1
    p: [[u8; 32]; 2],
    rk: Vec<u8>,
    mask_w: u64,
}

impl ProofOfWork {
    pub fn new(e: &Ext, h_piop: &[u8]) -> Self {
        let mut s = ProofOfWork {
            e: *e,
            h_piop: h_piop[..2 * e.lb].to_vec(),
            p: [[0; 32]; 2],
            rk: Vec::new(),
            mask_w: 0,
        };
        if e.p.cipher_pow {
            let bl = e.cipher.block;
            let mut buf = vec![0u8; 4 * bl]; // p0, p1, k0, k1
            e.hash(&[&[PROOFOW_H0_PREFIX], &s.h_piop], &mut buf);
            buf[bl - 1] |= 0x80; // msb of p0 is 1
            buf[2 * bl - 1] |= 0x80; // msb of p1 is 1
            buf[2 * bl] &= 0xfe; // lsb of k0 is 0
            buf[3 * bl] |= 0x01; // lsb of k1 is 1
            s.p[0][..bl].copy_from_slice(&buf[..bl]);
            s.p[1][..bl].copy_from_slice(&buf[bl..2 * bl]);
            s.rk = vec![0u8; 2 * e.cipher.rk_bytes()];
            e.cipher.key_schedule_many(&mut s.rk, &buf[2 * bl..], 2);
            s.mask_w = (1u64 << (e.p.proofow_w - 1)) - 1;
        }
        s
    }

    /// Evaluates one counter; returns delta0 (`ceil(kappa*tau/8)` bytes) if it passes.
    fn try_ctr(&mut self, ctr: u64) -> Option<Vec<u8>> {
        let e = &self.e;
        let kt = e.kappa * e.tau;
        let out_bytes = kt.div_ceil(8);
        let ctr4 = (ctr as u32).to_le_bytes();
        if e.p.cipher_pow {
            let bl = e.cipher.block;
            let rkb = e.cipher.rk_bytes();
            let mut c = [0u8; 64];
            for k in 0..2 {
                let lo = u64::from_le_bytes(self.p[k][..8].try_into().unwrap());
                let lo = (lo & (u64::MAX << 32)) | ctr;
                self.p[k][..8].copy_from_slice(&lo.to_le_bytes());
                c[k * bl..(k + 1) * bl].copy_from_slice(&self.p[k][..bl]);
            }
            let rk = &self.rk;
            e.cipher
                .encrypt_many(&mut c[..2 * bl], |b| &rk[b * rkb..(b + 1) * rkb]);
            let c0 = u64::from_le_bytes(c[..8].try_into().unwrap());
            let c1 = u64::from_le_bytes(c[bl..bl + 8].try_into().unwrap());
            if (c0 ^ c1) & self.mask_w != 0 {
                return None;
            }
            let mut d = vec![0u8; out_bytes];
            e.hash(
                &[&[PROOFOW_H1_PREFIX], &self.h_piop, &ctr4, &c[..2 * bl]],
                &mut d,
            );
            Some(d)
        } else {
            let w = e.p.proofow_w;
            let mut buf = vec![0u8; (kt + w).div_ceil(8)];
            e.hash(&[&self.h_piop, &ctr4], &mut buf);
            if extract_bits(&buf, kt, w) != 0 {
                return None;
            }
            buf.truncate(out_bytes);
            Some(buf)
        }
    }

    /// Smallest counter `>= *ctr` (below 2^32) that passes; updates `*ctr`.
    pub fn grind(&mut self, ctr: &mut u64) -> Option<Vec<u8>> {
        while *ctr < (1u64 << 32) {
            if let Some(d) = self.try_ctr(*ctr) {
                return Some(d);
            }
            *ctr += 1;
        }
        None
    }

    pub fn verify(&mut self, ctr: u64) -> Option<Vec<u8>> {
        self.try_ctr(ctr)
    }
}
