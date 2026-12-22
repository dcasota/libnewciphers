//! VOLE commitment and reconstruction with the round-3 grinding / masking layer (`vole.c`).

use crate::bavc::{self, max_node_depth, max_node_index, Bavc};
use crate::fields::{bf2_matrix_mul_tbl, bf2_poly_mul, bf2_poly_reduce, bit_word_mask, parity64};
use crate::params::{Params, MAX_TAU, N_MASK, N_MASK_BYTES};
use crate::prg::prg;
use crate::ro::h5;
use crate::utils::{
    decode_all_chall_3, extract_bit_slice, insert_bit_slice, transpose_matrix, xor_into,
};
use nc_common::ct::memzero;
use std::cmp::Ordering;

const TWEAK_OFFSET: u32 = 0x8000_0000; // 2^31
const MAX_DEPTH: usize = 12;
const ACC_BYTES: usize = (MAX_DEPTH * 2).div_ceil(8);

/// ConvertToVOLE for instance `i`: expands the `N_i` seeds in `sd` (the first one is skipped
/// if `sd0_bot`) to `outlen` bytes each and folds them into `u` and the `depth` rows of `v`
/// (`outlen` bytes each). Returns `depth`.
#[allow(clippy::too_many_arguments)]
fn convert_to_vole(
    iv: &[u8],
    sd: &[u8],
    sd0_bot: bool,
    i: usize,
    outlen: usize,
    u: Option<&mut [u8]>,
    v: &mut [u8],
    p: &Params,
) -> usize {
    let lb = p.lambda_bytes();
    let num_instances = max_node_index(i, p.tau1, p.k);
    let depth = max_node_depth(i, p.tau1, p.k);

    // two rows of num_instances entries
    let mut r = vec![0u8; 2 * num_instances * outlen];
    let tweak = i as u32 ^ TWEAK_OFFSET;

    if !sd0_bot {
        prg(&sd[..lb], iv, tweak, &mut r[..outlen]);
    }
    for j in 1..num_instances {
        prg(
            &sd[lb * j..lb * (j + 1)],
            iv,
            tweak,
            &mut r[j * outlen..(j + 1) * outlen],
        );
    }

    for b in v[..depth * outlen].iter_mut() {
        *b = 0;
    }
    let row_len = num_instances * outlen;
    for j in 0..depth {
        let depthloop = num_instances >> (j + 1);
        let (r0, r1) = r.split_at_mut(row_len);
        let (cur, next) = if j % 2 == 0 { (&*r0, r1) } else { (&*r1, r0) };
        let vj = &mut v[j * outlen..(j + 1) * outlen];
        for idx in 0..depthloop {
            let a = &cur[2 * idx * outlen..(2 * idx + 1) * outlen];
            let b = &cur[(2 * idx + 1) * outlen..(2 * idx + 2) * outlen];
            let n = &mut next[idx * outlen..(idx + 1) * outlen];
            for t in 0..outlen {
                vj[t] ^= b[t];
                n[t] = a[t] ^ b[t];
            }
        }
    }

    if !sd0_bot {
        if let Some(u) = u {
            let off = (depth % 2) * row_len;
            u[..outlen].copy_from_slice(&r[off..off + outlen]);
        }
    }
    memzero(&mut r);
    depth
}

/// `acc(X) = sum_d (bits of column ell_m + d) X^d` reduced modulo the tree modulus.
fn reduce_tree(
    columns: &[u8],
    stride: usize,
    ell_m: usize,
    idx: usize,
    deg: usize,
    modulus: &u64,
) -> u16 {
    let mut acc_value: u32 = 0;
    for d in 0..deg {
        let col = &columns[(ell_m + d) * stride..(ell_m + d + 1) * stride];
        acc_value ^= (extract_bit_slice(col, idx, deg) as u32) << d;
    }
    let mut acc = [0u8; ACC_BYTES];
    for (byte, a) in acc.iter_mut().enumerate() {
        *a = (acc_value >> (8 * byte)) as u8;
    }
    let mut reduced_out = [0u8; ACC_BYTES];
    bf2_poly_reduce(
        &mut reduced_out,
        &acc,
        deg * 2,
        std::slice::from_ref(modulus),
        deg + 1,
    );
    extract_bit_slice(&reduced_out, 0, deg)
}

/// Output of [`vole_commit`]. Secret parts are wiped on drop.
pub(crate) struct VoleCommitment {
    pub bavc: Bavc,
    /// `u`, `ell / 8` bytes.
    pub u: Vec<u8>,
    /// `ell` rows of lambda bits (the tags of the witness bits), followed by `v_bar`
    /// (`N_MASK` rows) and `u_bar` (`N_MASK` rows).
    pub v_rows: Vec<u8>,
}

impl Drop for VoleCommitment {
    fn drop(&mut self) {
        memzero(&mut self.u);
        memzero(&mut self.v_rows);
    }
}

/// VOLECommit. Writes the corrections `c` and `c_mult` (parts of the signature).
pub(crate) fn vole_commit(
    root_key: &[u8],
    iv: &[u8],
    ellhat: usize,
    p: &Params,
    c: &mut [u8],
    c_mult: &mut [u8],
) -> VoleCommitment {
    let lambda = p.lambda;
    let lb = p.lambda_bytes();
    let ell_hat_bytes = ellhat.div_ceil(8);
    let ell = p.ell;
    let ell_bytes = ell / 8;
    let tau = p.tau;
    let (tau_1, k) = (p.tau1, p.k);
    let n_mult = p.n_mult;
    let n_mult_bytes = n_mult.div_ceil(8);
    let w_grind = p.w_grind;
    let w_grind_bytes = w_grind.div_ceil(8);
    let lmw = lambda - w_grind;
    let lmw_bytes = lmw.div_ceil(8);
    let t = p.tables;

    let bavc = bavc::commit(p, root_key, iv);

    let mut ui = vec![0u8; tau * ell_hat_bytes];
    // V: lambda - w_grind rows of ellhat bits
    let mut v = vec![0u8; lambda * ell_hat_bytes];
    let mut v_idx = 0usize;
    let mut sd_off = 0usize;
    for i in 0..tau {
        let n_i = max_node_index(i, tau_1, k);
        v_idx += convert_to_vole(
            iv,
            &bavc.sd[sd_off..sd_off + n_i * lb],
            false,
            i,
            ell_hat_bytes,
            Some(&mut ui[i * ell_hat_bytes..(i + 1) * ell_hat_bytes]),
            &mut v[v_idx * ell_hat_bytes..],
            p,
        );
        sd_off += lb * n_i;
    }

    let mut v_columns = vec![0u8; ellhat * lmw_bytes];
    transpose_matrix(&v, ell_hat_bytes, &mut v_columns, lmw_bytes, lmw, ellhat);

    let mut u = ui[..ell_bytes].to_vec();
    for i in 1..tau {
        let ci = &mut c[(i - 1) * ell_bytes..i * ell_bytes];
        let uii = &ui[i * ell_hat_bytes..i * ell_hat_bytes + ell_bytes];
        for j in 0..ell_bytes {
            ci[j] = u[j] ^ uii[j];
        }
    }

    // the grinding part of the masks
    let mut u_hi_all = vec![0u8; (N_MASK * w_grind).div_ceil(8)];
    let mut u_hi = vec![0u8; N_MASK * w_grind_bytes];
    prg(root_key, iv, TWEAK_OFFSET - 1, &mut u_hi_all);
    for m in 0..N_MASK {
        insert_bit_slice(
            &mut u_hi[m * w_grind_bytes..],
            0,
            extract_bit_slice(&u_hi_all, m * w_grind, w_grind),
            w_grind,
        );
    }

    let mut out = VoleCommitment {
        bavc,
        u: Vec::new(),
        v_rows: vec![0u8; (ell + 2 * N_MASK) * lb],
    };
    let depth0 = max_node_depth(0, tau_1, k);
    let mut u_low = vec![0u8; N_MASK * lb];
    let mut r_tilde = vec![0u8; N_MASK * lmw_bytes];
    {
        let (_, bars) = out.v_rows.split_at_mut(ell * lb);
        let (_v_bar, u_bar) = bars.split_at_mut(N_MASK * lb);
        for m in 0..N_MASK {
            let ell_m = ell + m * depth0;
            let mut bit_idx = 0usize;
            for tt in 0..tau {
                let depth = max_node_depth(tt, tau_1, k);
                insert_bit_slice(
                    &mut u_low[m * lb..(m + 1) * lb],
                    bit_idx,
                    extract_bit_slice(
                        &ui[tt * ell_hat_bytes..(tt + 1) * ell_hat_bytes],
                        ell_m,
                        depth,
                    ),
                    depth,
                );
                bit_idx += depth;
            }

            let mut first_prod = [0u8; 32];
            bf2_matrix_mul_tbl(
                &mut first_prod,
                &u_low[m * lb..(m + 1) * lb],
                t.w_crt,
                lmw,
                lambda,
                t.w_crt_words,
            );
            let mut second_prod = [0u8; 32];
            bf2_poly_mul(
                &mut second_prod,
                &u_hi[m * w_grind_bytes..],
                w_grind,
                t.m_tree,
                lmw + 1,
            );
            for j in 0..lb {
                u_bar[m * lb + j] = first_prod[j] ^ second_prod[j];
            }
            memzero(&mut first_prod);
            memzero(&mut second_prod);

            bit_idx = 0;
            let mut vi = 0usize;
            for tau_idx in 0..tau {
                let deg = max_node_depth(tau_idx, tau_1, k);
                let red = reduce_tree(
                    &v_columns,
                    lmw_bytes,
                    ell_m,
                    vi,
                    deg,
                    &t.tree_moduli[tau_idx],
                );
                vi += deg;
                insert_bit_slice(
                    &mut r_tilde[m * lmw_bytes..(m + 1) * lmw_bytes],
                    bit_idx,
                    red,
                    deg,
                );
                bit_idx += deg;
            }
        }

        for m in 0..N_MASK {
            let c_mult_m = &mut c_mult[m * n_mult_bytes..(m + 1) * n_mult_bytes];
            for b in c_mult_m.iter_mut() {
                *b = 0;
            }
            bf2_matrix_mul_tbl(
                c_mult_m,
                &u_bar[m * lb..(m + 1) * lb],
                t.f,
                lambda,
                n_mult,
                t.f_words,
            );
        }
    }

    let mut v_tilde = vec![0u8; n_mult * N_MASK_BYTES];
    let mut c_mult_diff = vec![0u8; n_mult * N_MASK_BYTES];
    let mut l_e_zero = [0u8; 32];
    let mut l_e_one = [0u8; 32];
    for e in 0..n_mult {
        l_e_zero[..lb].fill(0);
        let g_e = &t.g[e * t.g_words..(e + 1) * t.g_words];
        for (word_idx, &gw) in g_e.iter().enumerate() {
            let row_offset = word_idx * 64;
            let word_bits = (lmw - row_offset).min(64);
            let mut coefficients = gw & bit_word_mask(word_bits);
            let mut bit = 0usize;
            // public: G is a public table
            while coefficients != 0 {
                if coefficients & 1 != 0 {
                    let row = (row_offset + bit) * ell_hat_bytes;
                    xor_into(&mut l_e_zero[..lb], &v[row..row + lb]);
                }
                bit += 1;
                coefficients >>= 1;
            }
        }
        for j in 0..lb {
            l_e_one[j] = l_e_zero[j] ^ u[j];
        }
        let vt = h5(iv, e as u32, &l_e_zero, lambda);
        let h_e_one = h5(iv, e as u32, &l_e_one, lambda);
        for j in 0..N_MASK_BYTES {
            v_tilde[e * N_MASK_BYTES + j] = vt[j];
            c_mult_diff[e * N_MASK_BYTES + j] = vt[j] ^ h_e_one[j];
        }
    }
    memzero(&mut l_e_zero);
    memzero(&mut l_e_one);
    memzero(&mut v);

    let mut gate_inputs = vec![0u8; N_MASK * n_mult_bytes];
    transpose_matrix(
        &c_mult_diff,
        N_MASK_BYTES,
        &mut gate_inputs,
        n_mult_bytes,
        n_mult,
        N_MASK,
    );
    xor_into(&mut c_mult[..N_MASK * n_mult_bytes], &gate_inputs);
    gate_inputs.fill(0);
    transpose_matrix(
        &v_tilde,
        N_MASK_BYTES,
        &mut gate_inputs,
        n_mult_bytes,
        n_mult,
        N_MASK,
    );

    {
        let (rows, bars) = out.v_rows.split_at_mut(ell * lb);
        let (v_bar, _u_bar) = bars.split_at_mut(N_MASK * lb);
        for m in 0..N_MASK {
            let mut first_prod = [0u8; 32];
            bf2_matrix_mul_tbl(
                &mut first_prod,
                &r_tilde[m * lmw_bytes..(m + 1) * lmw_bytes],
                t.w_tree,
                lmw,
                lambda,
                t.w_tree_words,
            );
            let mut second_prod = [0u8; 32];
            bf2_matrix_mul_tbl(
                &mut second_prod,
                &gate_inputs[m * n_mult_bytes..(m + 1) * n_mult_bytes],
                t.w_gate,
                n_mult,
                lambda,
                t.w_gate_words,
            );
            for j in 0..lb {
                v_bar[m * lb + j] = first_prod[j] ^ second_prod[j];
            }
            memzero(&mut first_prod);
            memzero(&mut second_prod);
        }

        // apply W_crt to every row of the witness part; the result is the row-major V
        for ell_idx in 0..ell {
            let row = &mut rows[ell_idx * lb..(ell_idx + 1) * lb];
            bf2_matrix_mul_tbl(
                row,
                &v_columns[ell_idx * lmw_bytes..(ell_idx + 1) * lmw_bytes],
                t.w_crt,
                lmw,
                lmw,
                t.w_crt_words,
            );
        }
    }

    memzero(&mut ui);
    memzero(&mut v_columns);
    memzero(&mut u_hi_all);
    memzero(&mut u_hi);
    memzero(&mut u_low);
    memzero(&mut r_tilde);
    memzero(&mut v_tilde);
    memzero(&mut c_mult_diff);
    memzero(&mut gate_inputs);
    out.u = std::mem::take(&mut u);
    out
}

/// Output of [`vole_reconstruct`] (public values).
pub(crate) struct VoleReconstruction {
    /// The commitment `h` (2 lambda bits).
    pub hcom: Vec<u8>,
    /// `ell` rows of lambda bits followed by `q_bar` (`N_MASK` rows).
    pub q_rows: Vec<u8>,
    /// Delta (lambda bits).
    pub delta: [u8; 32],
}

/// VOLEReconstruct (verifier; everything here is public). `None` if the opening is invalid.
pub(crate) fn vole_reconstruct(
    iv: &[u8],
    chall_3: &[u8],
    decom_i: &[u8],
    c: &[u8],
    c_mult: &[u8],
    ellhat: usize,
    p: &Params,
) -> Option<VoleReconstruction> {
    let lambda = p.lambda;
    let lb = p.lambda_bytes();
    let ellhat_bytes = ellhat.div_ceil(8);
    let ell = p.ell;
    let ell_bytes = ell / 8;
    let tau = p.tau;
    let (tau_1, k) = (p.tau1, p.k);
    let n_mult = p.n_mult;
    let n_mult_bytes = n_mult.div_ceil(8);
    let lmw = lambda - p.w_grind;
    let lmw_bytes = lmw.div_ceil(8);
    let t = p.tables;

    let mut i_delta = [0u16; MAX_TAU];
    decode_all_chall_3(&mut i_delta, chall_3, p);

    // Delta = W_crt * Delta'
    let mut delta = [0u8; 32];
    bf2_matrix_mul_tbl(&mut delta, chall_3, t.w_crt, lmw, lambda, t.w_crt_words);

    let mut hcom = vec![0u8; 2 * lb];
    let rec_s = bavc::reconstruct(&mut hcom, decom_i, &i_delta, iv, p)?;

    let mut sd = vec![0u8; (1usize << k) * lb];
    let mut qtmp = vec![0u8; MAX_DEPTH * ellhat_bytes];
    let mut q = vec![0u8; lambda * ellhat_bytes];
    let mut q_idx = 0usize;
    let mut sd_off = 0usize;
    for i in 0..tau {
        let n_i = max_node_index(i, tau_1, k);
        let d_i = i_delta[i] as usize;
        for j in 0..n_i {
            match j.cmp(&d_i) {
                Ordering::Less => sd[(j ^ d_i) * lb..(j ^ d_i) * lb + lb]
                    .copy_from_slice(&rec_s[sd_off + lb * j..sd_off + lb * (j + 1)]),
                Ordering::Greater => sd[(j ^ d_i) * lb..(j ^ d_i) * lb + lb]
                    .copy_from_slice(&rec_s[sd_off + lb * (j - 1)..sd_off + lb * j]),
                Ordering::Equal => {}
            }
        }
        let ki = convert_to_vole(iv, &sd, true, i, ellhat_bytes, None, &mut qtmp, p);
        for d in 0..ki {
            let row = &mut q[q_idx * ellhat_bytes..(q_idx + 1) * ellhat_bytes];
            row.copy_from_slice(&qtmp[d * ellhat_bytes..(d + 1) * ellhat_bytes]);
            if i != 0 {
                let mask = 0u8.wrapping_sub(((d_i >> d) & 1) as u8);
                let ci = &c[(i - 1) * ell_bytes..i * ell_bytes];
                for j in 0..ell_bytes {
                    row[j] ^= ci[j] & mask;
                }
            }
            q_idx += 1;
        }
        sd_off += lb * (n_i - 1);
    }
    drop(sd);
    drop(rec_s);

    let mut q_columns = vec![0u8; ellhat * lmw_bytes];
    transpose_matrix(&q, ellhat_bytes, &mut q_columns, lmw_bytes, lmw, ellhat);

    let depth0 = max_node_depth(0, tau_1, k);
    let mut r_tilde_prime = vec![0u8; N_MASK * lmw_bytes];
    for m in 0..N_MASK {
        let ell_m = ell + m * depth0;
        let mut bit_idx = 0usize;
        let mut qi = 0usize;
        for tau_idx in 0..tau {
            let deg = max_node_depth(tau_idx, tau_1, k);
            let red = reduce_tree(
                &q_columns,
                lmw_bytes,
                ell_m,
                qi,
                deg,
                &t.tree_moduli[tau_idx],
            );
            qi += deg;
            insert_bit_slice(
                &mut r_tilde_prime[m * lmw_bytes..(m + 1) * lmw_bytes],
                bit_idx,
                red,
                deg,
            );
            bit_idx += deg;
        }
    }

    let mut c_mult_by_e = vec![0u8; n_mult * N_MASK_BYTES];
    let mut q_tilde = vec![0u8; n_mult * N_MASK_BYTES];
    transpose_matrix(
        c_mult,
        n_mult_bytes,
        &mut c_mult_by_e,
        N_MASK_BYTES,
        N_MASK,
        n_mult,
    );
    let mut l_e_prime = [0u8; 32];
    for e in 0..n_mult {
        l_e_prime[..lb].fill(0);
        let mut gamma_e = 0u8;
        let g_e = &t.g[e * t.g_words..(e + 1) * t.g_words];
        for (word_idx, &gw) in g_e.iter().enumerate() {
            let row_offset = word_idx * 64;
            let word_bits = (lmw - row_offset).min(64);
            let mut coefficients = gw & bit_word_mask(word_bits);
            let mut cw = [0u8; 8];
            let nbytes = word_bits.div_ceil(8);
            cw[..nbytes].copy_from_slice(&chall_3[word_idx * 8..word_idx * 8 + nbytes]);
            let chall_word = u64::from_le_bytes(cw) & bit_word_mask(word_bits);
            gamma_e ^= parity64(coefficients & chall_word);
            let mut bit = 0usize;
            while coefficients != 0 {
                if coefficients & 1 != 0 {
                    let row = (row_offset + bit) * ellhat_bytes;
                    xor_into(&mut l_e_prime[..lb], &q[row..row + lb]);
                }
                bit += 1;
                coefficients >>= 1;
            }
        }
        let h_e = h5(iv, e as u32, &l_e_prime, lambda);
        let mask = 0u8.wrapping_sub(gamma_e & 1);
        for j in 0..N_MASK_BYTES {
            q_tilde[e * N_MASK_BYTES + j] = h_e[j] ^ (c_mult_by_e[e * N_MASK_BYTES + j] & mask);
        }
    }
    drop(q);

    let mut gate_inputs = vec![0u8; N_MASK * n_mult_bytes];
    transpose_matrix(
        &q_tilde,
        N_MASK_BYTES,
        &mut gate_inputs,
        n_mult_bytes,
        n_mult,
        N_MASK,
    );

    let mut q_rows = vec![0u8; (ell + N_MASK) * lb];
    let (rows, q_bar) = q_rows.split_at_mut(ell * lb);
    for m in 0..N_MASK {
        let mut first_prod = [0u8; 32];
        bf2_matrix_mul_tbl(
            &mut first_prod,
            &r_tilde_prime[m * lmw_bytes..(m + 1) * lmw_bytes],
            t.w_tree,
            lmw,
            lambda,
            t.w_tree_words,
        );
        let mut second_prod = [0u8; 32];
        bf2_matrix_mul_tbl(
            &mut second_prod,
            &gate_inputs[m * n_mult_bytes..(m + 1) * n_mult_bytes],
            t.w_gate,
            n_mult,
            lambda,
            t.w_gate_words,
        );
        for j in 0..lb {
            q_bar[m * lb + j] = first_prod[j] ^ second_prod[j];
        }
    }

    for ell_idx in 0..ell {
        bf2_matrix_mul_tbl(
            &mut rows[ell_idx * lb..(ell_idx + 1) * lb],
            &q_columns[ell_idx * lmw_bytes..(ell_idx + 1) * lmw_bytes],
            t.w_crt,
            lmw,
            lmw,
            t.w_crt_words,
        );
    }

    Some(VoleReconstruction {
        hcom,
        q_rows,
        delta,
    })
}
