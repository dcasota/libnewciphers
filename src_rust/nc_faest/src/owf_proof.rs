//! The zero-knowledge proof of the OWF relation (`faest_aes_*.c`): AES / Rijndael-EM
//! constraints of degree 7 for the prover and the matching key-side checks of the verifier.
//!
//! Prover values come in two forms: bits (`u8` slices, the witness side) and tags (`Bf`
//! slices, the VOLE side). All prover arithmetic is branch-free in the secrets; the only
//! data-dependent control flow uses public values (round indices, parameter-set constants,
//! the public OWF input / output and round constants).

use crate::fields::{
    bf_add, bf_add_assign, bf_mul_bit, sq_bit, sq_bit_inplace, Bf, Gf, BF_ONE, BF_ZERO,
};
use crate::params::{Params, D_ZK};
use crate::rijndael::expand_key;
use crate::uhash::{ZkHash, ZkHash7};
use crate::utils::get_bit;
use nc_common::ct::{memzero, wipe};

const RCON: [u8; 30] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f,
    0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91,
];

/// Per-security-level constants of the template (`FAEST_SSS_*`).
struct Lvl {
    gf: &'static Gf,
    lambda: usize,
    nk: usize,
    r: usize,
    rcon_every: usize,
    iwd_inc: usize,
}

impl Lvl {
    fn new(p: &Params) -> Lvl {
        let lambda = p.lambda;
        Lvl {
            gf: Gf::for_lambda(lambda),
            lambda,
            nk: lambda / 32,
            r: p.r,
            rcon_every: 4 * (lambda / 128),
            iwd_inc: if lambda == 192 { 192 } else { 128 },
        }
    }
}

/// A polynomial of degree <= 7 per state byte: `d[m][j]` is the coefficient of degree `m`
/// for byte `j`.
type Deg8 = [Vec<Bf>; 8];

fn deg8_zero(n: usize) -> Deg8 {
    std::array::from_fn(|_| vec![BF_ZERO; n])
}

fn deg8_wipe(d: &mut Deg8) {
    for v in d.iter_mut() {
        wipe(v);
    }
}

// ---------------------------------------------------------------- shared tag-side helpers

fn add_tags(out: &mut [Bf], a: &[Bf], b: &[Bf]) {
    for ((o, x), y) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
        *o = bf_add(x, y);
    }
}

fn xor_bytes(out: &mut [u8], a: &[u8], b: &[u8]) {
    for ((o, x), y) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
        *o = *x ^ *y;
    }
}

/// F256/F2.Conjugates of bytes: `y[8 i + j] = ByteCombine(state[i])^(2^j)`.
fn conjugates_bits(gf: &Gf, state: &[u8]) -> Vec<Bf> {
    let mut y = vec![BF_ZERO; 8 * state.len()];
    for (i, &s) in state.iter().enumerate() {
        y[i * 8] = gf.byte_combine_bits(s);
        for j in 1..8 {
            y[i * 8 + j] = gf.square(&y[i * 8 + j - 1]);
        }
    }
    y
}

/// F256/F2.Conjugates of tags / keys (8 per byte in, 8 per byte out).
fn conjugates_tags(gf: &Gf, state: &[Bf]) -> Vec<Bf> {
    let nbytes = state.len() / 8;
    let mut y = vec![BF_ZERO; 8 * nbytes];
    for i in 0..nbytes {
        let st = &state[i * 8..i * 8 + 8];
        y[i * 8] = gf.byte_combine(st);
        let mut x = sq_bit(st);
        for j in 1..7 {
            y[i * 8 + j] = gf.byte_combine(&x);
            sq_bit_inplace(&mut x);
        }
        y[i * 8 + 7] = gf.byte_combine(&x);
        wipe(&mut x);
    }
    y
}

/// Index of the source byte of ShiftRows for row `r`, column `c`.
#[inline]
fn shiftrows_index(r: usize, c: usize, nst: usize) -> usize {
    if nst != 8 || r <= 1 {
        4 * ((c + r) % nst) + r
    } else {
        4 * ((c + r + 1) % nst) + r
    }
}

/// Index of the source byte of InverseShiftRows for row `r`, column `c`.
#[inline]
fn inverse_shiftrows_index(r: usize, c: usize, nst: usize) -> usize {
    if nst != 8 || r <= 1 {
        4 * ((c + nst - r) % nst) + r
    } else {
        4 * ((c + nst - r - 1) % nst) + r
    }
}

fn shiftrows(out: &mut [Bf], inp: &[Bf], nst: usize) {
    for r in 0..4 {
        for c in 0..nst {
            out[4 * c + r] = inp[shiftrows_index(r, c, nst)];
        }
    }
}

fn mix_columns(gf: &Gf, y: &mut [Bf], inp: &[Bf], nst: usize) {
    for c in 0..nst {
        let i = &inp[4 * c..4 * c + 4];
        let mut sum = bf_add(&i[0], &i[1]);
        bf_add_assign(&mut sum, &i[2]);
        bf_add_assign(&mut sum, &i[3]);
        for r in 0..4 {
            let adjacent = bf_add(&i[r], &i[(r + 1) % 4]);
            let product = gf.mul(&adjacent, &gf.bc2);
            y[4 * c + r] = bf_add(&i[r], &sum);
            bf_add_assign(&mut y[4 * c + r], &product);
        }
    }
}

fn inverse_shiftrows_tags(out: &mut [Bf], inp: &[Bf], nst: usize) {
    for r in 0..4 {
        for c in 0..nst {
            let i = inverse_shiftrows_index(r, c, nst);
            out[8 * (4 * c + r)..8 * (4 * c + r) + 8].copy_from_slice(&inp[8 * i..8 * i + 8]);
        }
    }
}

/// Tags of `xtime` applied to one byte.
fn xtime_tags(b: &mut [Bf], a: &[Bf]) {
    b[0] = a[7];
    b[1] = bf_add(&a[0], &a[7]);
    b[2] = a[1];
    b[3] = bf_add(&a[2], &a[7]);
    b[4] = bf_add(&a[3], &a[7]);
    b[5] = a[4];
    b[6] = a[5];
    b[7] = a[6];
}

/// Bit-wise MixColumns on tags / keys (one bit per element).
fn bitwise_mix_column_tags(out: &mut [Bf], s: &[Bf], nst: usize) {
    for c in 0..nst {
        let a = &s[32 * c..32 * c + 32];
        let mut b = [BF_ZERO; 32];
        for r in 0..4 {
            xtime_tags(&mut b[r * 8..r * 8 + 8], &a[r * 8..r * 8 + 8]);
        }
        let o = &mut out[32 * c..32 * c + 32];
        for i_bit in 0..8 {
            let mut column_sum = bf_add(&a[i_bit], &a[8 + i_bit]);
            bf_add_assign(&mut column_sum, &a[16 + i_bit]);
            bf_add_assign(&mut column_sum, &a[24 + i_bit]);
            for r in 0..4 {
                o[8 * r + i_bit] = bf_add(&a[8 * r + i_bit], &column_sum);
                bf_add_assign(&mut o[8 * r + i_bit], &b[8 * r + i_bit]);
                bf_add_assign(&mut o[8 * r + i_bit], &b[8 * ((r + 1) % 4) + i_bit]);
            }
        }
        wipe(&mut b);
    }
}

/// Linear part of the inverse affine map on the tags / keys of one byte.
fn inverse_affine_tags(y: &mut [Bf], x: &[Bf]) {
    for bit_i in 0..8 {
        y[bit_i] = bf_add(&x[(bit_i + 7) % 8], &x[(bit_i + 5) % 8]);
        bf_add_assign(&mut y[bit_i], &x[(bit_i + 2) % 8]);
    }
}

#[inline]
fn inverse_affine_byte(x: u8) -> u8 {
    x.rotate_right(7) ^ x.rotate_right(5) ^ x.rotate_right(2) ^ 0x5
}

fn keyexp_forward_tags(lv: &Lvl, y: &mut [Bf], w: &[Bf]) {
    let (lambda, nk) = (lv.lambda, lv.nk);
    y[..lambda].copy_from_slice(&w[..lambda]);
    let mut i_wd = lambda;
    for j in nk..4 * (lv.r + 1) {
        if j % nk == 0 || (nk > 6 && j % nk == 4) {
            y[32 * j..32 * j + 32].copy_from_slice(&w[i_wd..i_wd + 32]);
            i_wd += 32;
        } else {
            for word_idx in 0..32 {
                y[32 * j + word_idx] =
                    bf_add(&y[32 * (j - nk) + word_idx], &y[32 * (j - 1) + word_idx]);
            }
        }
    }
}

// ---------------------------------------------------------------- prover

fn sbox_eval_prover(gf: &Gf, state_deg7: &mut Deg8, state_bits: &[u8], state_bits_tag: &[Bf]) {
    let nbytes = state_bits.len();
    let mut conj = conjugates_bits(gf, state_bits);
    let mut conj_tag = conjugates_tags(gf, state_bits_tag);
    let c = gf.c;

    for j in 0..nbytes {
        let mut p1 = [[BF_ZERO; 4]; 3];
        let mut f1 = [[BF_ZERO; 4]; 2];
        let mut p2 = [[BF_ZERO; 2]; 5];
        let mut f2 = [[BF_ZERO; 2]; 4];

        for i in 0..4 {
            let a_t = &conj_tag[j * 8 + i * 2];
            let b_t = &conj_tag[j * 8 + i * 2 + 1];
            let a_v = &conj[j * 8 + i * 2];
            let b_v = &conj[j * 8 + i * 2 + 1];
            p1[0][i] = gf.mul(a_t, b_t); // deg-0 * deg-0
            let tmp = gf.mul(a_v, b_t); // deg-1 * deg-0
            p1[1][i] = gf.mul(a_t, b_v); // deg-0 * deg-1
            bf_add_assign(&mut p1[1][i], &tmp);
            p1[2][i] = gf.mul(a_v, b_v); // deg-1 * deg-1

            let prod_1_0 = gf.mul(&c[i * 2], b_t);
            let prod_2_0 = gf.mul(&c[i * 2 + 1], a_t);
            let prod_1_1 = gf.mul(&c[i * 2], b_v);
            let prod_2_1 = gf.mul(&c[i * 2 + 1], a_v);
            f1[0][i] = bf_add(&prod_1_0, &prod_2_0);
            f1[1][i] = bf_add(&prod_1_1, &prod_2_1);
        }

        for i in 0..2 {
            for m in 0..3 {
                for n in 0..3 {
                    let tmp = gf.mul(&p1[m][2 * i], &p1[n][2 * i + 1]);
                    bf_add_assign(&mut p2[m + n][i], &tmp);
                }
            }
            for m in 0..2 {
                for n in 0..3 {
                    let tmp = gf.mul(&f1[m][2 * i], &p1[n][2 * i + 1]);
                    bf_add_assign(&mut f2[m + n][i], &tmp);
                }
            }
            for m in 0..2 {
                for n in 0..3 {
                    let tmp = gf.mul(&f1[m][2 * i + 1], &p1[n][2 * i]);
                    bf_add_assign(&mut f2[m + n][i], &tmp);
                }
            }
        }

        for d in state_deg7.iter_mut() {
            d[j] = BF_ZERO;
        }
        for m in 0..4 {
            for n in 0..5 {
                let tmp = gf.mul(&f2[m][0], &p2[n][1]);
                bf_add_assign(&mut state_deg7[n + m][j], &tmp);
            }
        }
        for m in 0..4 {
            for n in 0..5 {
                let tmp = gf.mul(&f2[m][1], &p2[n][0]);
                bf_add_assign(&mut state_deg7[n + m][j], &tmp);
            }
        }
        bf_add_assign(&mut state_deg7[7][j], &c[8]);

        for x in p1.iter_mut() {
            wipe(x);
        }
        for x in f1.iter_mut() {
            wipe(x);
        }
        for x in p2.iter_mut() {
            wipe(x);
        }
        for x in f2.iter_mut() {
            wipe(x);
        }
    }
    wipe(&mut conj);
    wipe(&mut conj_tag);
}

fn inverse_sbox_eval_prover(gf: &Gf, b_deg: &mut Deg8, s_dash_dash: &[u8], s_dash_dash_tag: &[Bf]) {
    let nbytes = s_dash_dash.len();
    let mut s = vec![0u8; nbytes];
    let mut s_tag = vec![BF_ZERO; nbytes * 8];
    for i in 0..nbytes {
        s[i] = inverse_affine_byte(s_dash_dash[i]);
        inverse_affine_tags(
            &mut s_tag[i * 8..i * 8 + 8],
            &s_dash_dash_tag[i * 8..i * 8 + 8],
        );
    }
    let mut conj = conjugates_bits(gf, &s);
    let mut conj_tag = conjugates_tags(gf, &s_tag);
    memzero(&mut s);
    wipe(&mut s_tag);

    for j in 0..nbytes {
        b_deg[0][j] = conj_tag[j * 8 + 1];
        b_deg[1][j] = conj[j * 8 + 1];
        for d in b_deg.iter_mut().skip(2) {
            d[j] = BF_ZERO;
        }
        for i in 2..8 {
            let t = &conj_tag[j * 8 + i];
            let v = &conj[j * 8 + i];
            let mut tmp_v = [BF_ZERO; 8];
            let mut tmp_tag = [BF_ZERO; 8];
            for m in 0..i {
                tmp_tag[m] = gf.mul(&b_deg[m][j], t); // deg-n * deg-0 -> deg-n
                tmp_v[m + 1] = gf.mul(&b_deg[m][j], v); // deg-n * deg-1 -> deg-n+1
            }
            for m in 0..8 {
                b_deg[m][j] = bf_add(&tmp_tag[m], &tmp_v[m]);
            }
            wipe(&mut tmp_v);
            wipe(&mut tmp_tag);
        }
    }
    wipe(&mut conj);
    wipe(&mut conj_tag);
}

fn bitwise_mix_column_prover(
    out: &mut [u8],
    out_tag: &mut [Bf],
    s: &[u8],
    s_tag: &[Bf],
    nst: usize,
) {
    for c in 0..nst {
        let a = &s[4 * c..4 * c + 4];
        let mut b = [0u8; 4];
        for r in 0..4 {
            let high_bit_mask = 0u8.wrapping_sub(a[r] >> 7);
            b[r] = (a[r] << 1) ^ (high_bit_mask & 0x1b);
        }
        let column_sum = a[0] ^ a[1] ^ a[2] ^ a[3];
        for r in 0..4 {
            out[c * 4 + r] = a[r] ^ column_sum ^ b[r] ^ b[(r + 1) % 4];
        }
        memzero(&mut b);
    }
    bitwise_mix_column_tags(out_tag, s_tag, nst);
}

fn keyexp_forward_prover(lv: &Lvl, y: &mut [u8], y_tag: &mut [Bf], w: &[u8], w_tag: &[Bf]) {
    let (lambda, nk) = (lv.lambda, lv.nk);
    y[..lambda / 8].copy_from_slice(&w[..lambda / 8]);
    let mut i_wd = lambda;
    for j in nk..4 * (lv.r + 1) {
        if j % nk == 0 || (nk > 6 && j % nk == 4) {
            y[4 * j..4 * j + 4].copy_from_slice(&w[i_wd / 8..i_wd / 8 + 4]);
            i_wd += 32;
        } else {
            for t in 0..4 {
                y[4 * j + t] = y[4 * (j - nk) + t] ^ y[4 * (j - 1) + t];
            }
        }
    }
    keyexp_forward_tags(lv, y_tag, w_tag);
}

#[allow(clippy::too_many_arguments)]
fn keyexp_backward_prover(
    lv: &Lvl,
    y: &mut [u8],
    y_tag: &mut [Bf],
    x: &[u8],
    x_tag: &[Bf],
    key: &[u8],
    key_tag: &[Bf],
    ske: usize,
) {
    let mut iwd = 0usize;
    for j in 0..ske {
        let mut x_tilde = x[j] ^ key[(iwd + (j % 4) * 8) / 8];
        let mut x_tilde_tag = [BF_ZERO; 8];
        for bit_i in 0..8 {
            x_tilde_tag[bit_i] = bf_add(&x_tag[j * 8 + bit_i], &key_tag[iwd + (j % 4) * 8 + bit_i]);
        }
        // public: round-constant positions
        if j % lv.rcon_every == 0 {
            x_tilde ^= RCON[j / lv.rcon_every];
        }
        y[j] = inverse_affine_byte(x_tilde);
        inverse_affine_tags(&mut y_tag[8 * j..8 * j + 8], &x_tilde_tag);
        if j % 4 == 3 {
            iwd += lv.iwd_inc;
        }
        wipe(&mut x_tilde_tag);
    }
}

fn expkey_constraints_prover(
    lv: &Lvl,
    hasher: &mut ZkHash7,
    k: &mut [u8],
    k_tag: &mut [Bf],
    w: &[u8],
    w_tag: &[Bf],
    p: &Params,
) {
    let gf = lv.gf;
    let ske = p.ske;
    let lambda = lv.lambda;

    keyexp_forward_prover(lv, k, k_tag, w, w_tag);

    let mut w_flat = vec![0u8; ske];
    let mut w_flat_tag = vec![BF_ZERO; 8 * ske];
    keyexp_backward_prover(
        lv,
        &mut w_flat,
        &mut w_flat_tag,
        &w[lambda / 8..],
        &w_tag[lambda..],
        k,
        k_tag,
        ske,
    );

    let mut iwd = 32 * (lv.nk - 1);
    let mut j = 0usize;
    while j < ske {
        for r in 0..4 {
            // public: depends only on indices
            let r_prime = if lambda == 256 && j % 8 != 0 {
                r
            } else {
                (r + 1) % 4
            };
            let k_hat = gf.byte_combine_bits(k[(iwd + 8 * r_prime) / 8]);
            let k_hat_sq = gf.square(&k_hat);
            let w_hat = gf.byte_combine_bits(w_flat[(8 * j + 8 * r) / 8]);
            let w_hat_sq = gf.square(&w_hat);

            let kt = &k_tag[iwd + 8 * r_prime..iwd + 8 * r_prime + 8];
            let wt = &w_flat_tag[8 * j + 8 * r..8 * j + 8 * r + 8];
            let k_hat_tag = gf.byte_combine(kt);
            let k_hat_tag_sq = gf.byte_combine_sq(kt);
            let w_hat_tag = gf.byte_combine(wt);
            let w_hat_tag_sq = gf.byte_combine_sq(wt);

            let mut v1 = gf.mul(&k_hat_sq, &w_hat_tag);
            let mut tmp = gf.mul(&k_hat_tag_sq, &w_hat);
            bf_add_assign(&mut v1, &k_hat_tag);
            bf_add_assign(&mut v1, &tmp);
            tmp = gf.mul(&k_hat_tag_sq, &w_hat_tag);
            hasher.raise_and_update(&tmp, &v1);

            v1 = gf.mul(&k_hat, &w_hat_tag_sq);
            tmp = gf.mul(&k_hat_tag, &w_hat_sq);
            bf_add_assign(&mut v1, &w_hat_tag);
            bf_add_assign(&mut v1, &tmp);
            tmp = gf.mul(&k_hat_tag, &w_hat_tag_sq);
            hasher.raise_and_update(&tmp, &v1);
        }
        j += 4;
        iwd += lv.iwd_inc;
    }
    memzero(&mut w_flat);
    wipe(&mut w_flat_tag);
}

#[allow(clippy::too_many_arguments)]
fn enc_constraints_prover(
    lv: &Lvl,
    hasher: &mut ZkHash7,
    owf_in: &[u8],
    owf_in_tag: &[Bf],
    owf_out: &[u8],
    owf_out_tag: &[Bf],
    w: &[u8],
    w_tag: &[Bf],
    k: &[u8],
    k_tag: &[Bf],
    nst: usize,
) {
    let gf = lv.gf;
    let nstbits = 32 * nst;
    let nstbytes = 4 * nst;
    let rounds = lv.r;

    let mut state_bits = vec![0u8; nstbytes];
    let mut state_bits_tag = vec![BF_ZERO; nstbits];
    xor_bytes(&mut state_bits, &owf_in[..nstbytes], &k[..nstbytes]);
    add_tags(
        &mut state_bits_tag,
        &owf_in_tag[..nstbits],
        &k_tag[..nstbits],
    );

    let mut s_tilde = vec![0u8; nstbytes];
    let mut s_tilde_tag = vec![BF_ZERO; nstbits];
    let mut s_dash_dash = vec![0u8; nstbytes];
    let mut s_dash_dash_tag = vec![BF_ZERO; nstbits];
    let mut s = vec![0u8; nstbytes];
    let mut s_tag = vec![BF_ZERO; nstbits];
    let mut b_deg = deg8_zero(nstbytes);
    let mut state_deg7 = deg8_zero(nstbytes);
    let mut state_deg7_tmp = deg8_zero(nstbytes);
    let mut k_deg0 = vec![BF_ZERO; nstbytes];
    let mut k_deg1 = vec![BF_ZERO; nstbytes];

    for r in 0..rounds / 2 {
        sbox_eval_prover(gf, &mut state_deg7, &state_bits, &state_bits_tag);
        for m in 0..8 {
            shiftrows(&mut state_deg7_tmp[m], &state_deg7[m], nst);
        }
        for m in 0..8 {
            mix_columns(gf, &mut state_deg7[m], &state_deg7_tmp[m], nst);
        }
        // StateToBytes of the round key
        let rk = &k[(2 * r + 1) * nstbytes..(2 * r + 2) * nstbytes];
        let rk_tag = &k_tag[(2 * r + 1) * nstbits..(2 * r + 2) * nstbits];
        for i in 0..nstbytes {
            k_deg1[i] = gf.byte_combine_bits(rk[i]);
            k_deg0[i] = gf.byte_combine(&rk_tag[i * 8..i * 8 + 8]);
        }
        // AddRoundKey on degree-7 values
        for m in 0..6 {
            state_deg7_tmp[m].copy_from_slice(&state_deg7[m]);
        }
        for i in 0..nstbytes {
            state_deg7_tmp[7][i] = bf_add(&state_deg7[7][i], &k_deg1[i]);
            state_deg7_tmp[6][i] = bf_add(&state_deg7[6][i], &k_deg0[i]);
        }

        if r == rounds / 2 - 1 {
            xor_bytes(
                &mut s_tilde,
                &owf_out[..nstbytes],
                &k[rounds * nstbytes..(rounds + 1) * nstbytes],
            );
            add_tags(
                &mut s_tilde_tag,
                &owf_out_tag[..nstbits],
                &k_tag[rounds * nstbits..(rounds + 1) * nstbits],
            );
        } else {
            s_tilde.copy_from_slice(&w[nstbytes * r..nstbytes * (r + 1)]);
            s_tilde_tag.copy_from_slice(&w_tag[nstbits * r..nstbits * (r + 1)]);
        }

        // InverseShiftRows
        for rr in 0..4 {
            for c in 0..nst {
                s_dash_dash[4 * c + rr] = s_tilde[inverse_shiftrows_index(rr, c, nst)];
            }
        }
        inverse_shiftrows_tags(&mut s_dash_dash_tag, &s_tilde_tag, nst);

        inverse_sbox_eval_prover(gf, &mut b_deg, &s_dash_dash, &s_dash_dash_tag);

        let mut tmp = [BF_ZERO; 8];
        for byte_i in 0..nstbytes {
            for m in 0..8 {
                tmp[m] = bf_add(&b_deg[m][byte_i], &state_deg7_tmp[m][byte_i]);
            }
            hasher.update(&tmp);
        }
        wipe(&mut tmp);

        if r != rounds / 2 - 1 {
            bitwise_mix_column_prover(&mut s, &mut s_tag, &s_tilde, &s_tilde_tag, nst);
            let rk = &k[(2 * r + 2) * nstbytes..(2 * r + 3) * nstbytes];
            let rk_tag = &k_tag[(2 * r + 2) * nstbits..(2 * r + 3) * nstbits];
            xor_bytes(&mut state_bits, &s, rk);
            add_tags(&mut state_bits_tag, &s_tag, rk_tag);
        }
    }

    memzero(&mut state_bits);
    memzero(&mut s_tilde);
    memzero(&mut s_dash_dash);
    memzero(&mut s);
    wipe(&mut state_bits_tag);
    wipe(&mut s_tilde_tag);
    wipe(&mut s_dash_dash_tag);
    wipe(&mut s_tag);
    wipe(&mut k_deg0);
    wipe(&mut k_deg1);
    deg8_wipe(&mut b_deg);
    deg8_wipe(&mut state_deg7);
    deg8_wipe(&mut state_deg7_tmp);
}

fn constraints_prover(
    lv: &Lvl,
    hasher: &mut ZkHash7,
    w: &[u8],
    w_tag: &[Bf],
    owf_in: &[u8],
    owf_out: &[u8],
    p: &Params,
) {
    let gf = lv.gf;
    let (lke, lenc, nst) = (p.lke, p.lenc, p.nst);
    let blocksize = 32 * nst;
    let bs_bytes = blocksize / 8;
    let beta = lv.lambda.div_ceil(blocksize);
    let rounds = lv.r;

    // the first two key bits must not both be 1
    let mut v1 = bf_mul_bit(&w_tag[0], get_bit(w, 1));
    let mut tmp = bf_mul_bit(&w_tag[1], get_bit(w, 0));
    bf_add_assign(&mut v1, &tmp);
    tmp = gf.mul(&w_tag[0], &w_tag[1]);
    hasher.raise_and_update(&tmp, &v1);

    let mut inp = vec![0u8; bs_bytes];
    let mut out = vec![0u8; beta * bs_bytes];
    let mut rkeys = vec![0u8; (rounds + 1) * bs_bytes];
    let mut in_tag = vec![BF_ZERO; blocksize];
    let mut out_tag = vec![BF_ZERO; beta * blocksize];
    let mut rkeys_tag = vec![BF_ZERO; (rounds + 1) * blocksize];

    if p.is_em() {
        // the round keys are public: expanded from the public OWF input
        let round_keys = expand_key(owf_in, lv.nk, lv.nk, rounds);
        rkeys.copy_from_slice(&round_keys.bytes[..(rounds + 1) * bs_bytes]);
        inp.copy_from_slice(&w[..bs_bytes]);
        in_tag.copy_from_slice(&w_tag[..blocksize]);
        xor_bytes(&mut out, &w[..bs_bytes], &owf_out[..bs_bytes]);
        out_tag.copy_from_slice(&w_tag[..blocksize]);
    } else {
        inp.copy_from_slice(&owf_in[..bs_bytes]);
        out.copy_from_slice(&owf_out[..beta * bs_bytes]);
        expkey_constraints_prover(lv, hasher, &mut rkeys, &mut rkeys_tag, w, w_tag, p);
    }

    for b in 0..beta {
        if b == 1 {
            inp[0] ^= 0x01;
        }
        enc_constraints_prover(
            lv,
            hasher,
            &inp,
            &in_tag,
            &out[b * bs_bytes..],
            &out_tag[b * blocksize..],
            &w[(lke + b * lenc) / 8..],
            &w_tag[lke + b * lenc..],
            &rkeys,
            &rkeys_tag,
            nst,
        );
    }

    memzero(&mut inp);
    memzero(&mut out);
    memzero(&mut rkeys);
    wipe(&mut in_tag);
    wipe(&mut out_tag);
    wipe(&mut rkeys_tag);
    wipe(&mut v1);
    wipe(&mut tmp);
}

/// The prover: writes `a0_tilde` (lambda bits) and `a1toi_tilde` (6 lambda bits).
///
/// `w` is the witness, `v_rows` its `ell` tags, `u_bar` / `v_bar` the masks.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prove(
    a0_tilde: &mut [u8],
    a1toi_tilde: &mut [u8],
    w: &[u8],
    v_rows: &[u8],
    u_bar: &[u8],
    v_bar: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    chall_2: &[u8],
    p: &Params,
) {
    let lv = Lvl::new(p);
    let gf = lv.gf;
    let ell = p.ell;
    let lb = p.lambda_bytes();

    let mut w_tag: Vec<Bf> = (0..ell).map(|row| gf.load(&v_rows[row * lb..])).collect();

    let mut hasher7 = ZkHash7::new(gf, chall_2);
    for tag in w_tag.iter() {
        // w (1 - w) = 0 for every witness bit: the degree-0 term is tag^2; the degree-1 term
        // tag * (1 ^ w) + tag * w is the tag itself, whatever the secret bit is
        let bf_deg_0 = gf.square(tag);
        hasher7.raise_and_update(&bf_deg_0, tag);
    }

    constraints_prover(&lv, &mut hasher7, w, &w_tag, owf_in, owf_out, p);

    let mut x1_sum = [BF_ZERO; 7];
    x1_sum[0] = gf.load(v_bar);
    for j in 1..D_ZK - 1 {
        x1_sum[j] = gf.load(&u_bar[(j - 1) * lb..]);
        let tmp = gf.load(&v_bar[j * lb..]);
        bf_add_assign(&mut x1_sum[j], &tmp);
    }
    x1_sum[D_ZK - 1] = gf.load(&u_bar[(D_ZK - 2) * lb..]);

    hasher7.finalize(a0_tilde, a1toi_tilde, &x1_sum);
    wipe(&mut x1_sum);
    wipe(&mut w_tag);
}

// ---------------------------------------------------------------- verifier (public data)

fn constant_to_vole_verifier(key: &mut [Bf], val: &[u8], delta: &Bf) {
    for (i, k) in key.iter_mut().enumerate() {
        *k = bf_mul_bit(delta, get_bit(val, i));
    }
}

fn sbox_eval_verifier(gf: &Gf, state_key: &mut [Bf], state_bits_key: &[Bf], delta_i: &[Bf]) {
    let nbytes = state_key.len();
    let conj = conjugates_tags(gf, state_bits_key);
    let c = gf.c;
    let zeta_delta_i = gf.mul(&c[8], &delta_i[7]);

    for j in 0..nbytes {
        let mut p1 = [BF_ZERO; 4];
        let mut f1 = [BF_ZERO; 4];
        let mut p2 = [BF_ZERO; 2];
        let mut f2 = [BF_ZERO; 2];
        for i in 0..4 {
            p1[i] = gf.mul(&conj[j * 8 + i * 2], &conj[j * 8 + i * 2 + 1]);
            let prod_1 = gf.mul(&c[i * 2], &conj[j * 8 + i * 2 + 1]);
            let prod_2 = gf.mul(&c[i * 2 + 1], &conj[j * 8 + i * 2]);
            f1[i] = bf_add(&prod_1, &prod_2);
        }
        for i in 0..2 {
            p2[i] = gf.mul(&p1[2 * i], &p1[2 * i + 1]);
            f2[i] = gf.mul(&f1[2 * i], &p1[2 * i + 1]);
            let tmp = gf.mul(&f1[2 * i + 1], &p1[2 * i]);
            bf_add_assign(&mut f2[i], &tmp);
        }
        state_key[j] = gf.mul(&f2[0], &p2[1]);
        let tmp = gf.mul(&f2[1], &p2[0]);
        bf_add_assign(&mut state_key[j], &tmp);
        bf_add_assign(&mut state_key[j], &zeta_delta_i);
    }
}

fn inverse_affine_byte_verifier(y: &mut [Bf], x: &[Bf], delta: &Bf) {
    inverse_affine_tags(y, x);
    bf_add_assign(&mut y[0], delta);
    bf_add_assign(&mut y[2], delta);
}

fn inverse_sbox_eval_verifier(gf: &Gf, b_key: &mut [Bf], s_dash_dash_key: &[Bf], delta_i: &[Bf]) {
    let nbytes = b_key.len();
    let mut s_key = vec![BF_ZERO; nbytes * 8];
    for i in 0..nbytes {
        inverse_affine_byte_verifier(
            &mut s_key[i * 8..i * 8 + 8],
            &s_dash_dash_key[i * 8..i * 8 + 8],
            &delta_i[1],
        );
    }
    let conj = conjugates_tags(gf, &s_key);
    for j in 0..nbytes {
        b_key[j] = conj[j * 8 + 1];
        for i in 2..8 {
            b_key[j] = gf.mul(&b_key[j], &conj[j * 8 + i]);
        }
    }
}

fn keyexp_backward_verifier(
    lv: &Lvl,
    y_key: &mut [Bf],
    x_key: &[Bf],
    key_key: &[Bf],
    delta: &Bf,
    ske: usize,
) {
    let mut iwd = 0usize;
    for j in 0..ske {
        let mut x_tilde_key = [BF_ZERO; 8];
        for bit_i in 0..8 {
            x_tilde_key[bit_i] = bf_add(&x_key[j * 8 + bit_i], &key_key[iwd + (j % 4) * 8 + bit_i]);
            if j % lv.rcon_every == 0 {
                let rcon_key = bf_mul_bit(delta, RCON[j / lv.rcon_every] >> bit_i);
                bf_add_assign(&mut x_tilde_key[bit_i], &rcon_key);
            }
        }
        inverse_affine_byte_verifier(&mut y_key[8 * j..8 * j + 8], &x_tilde_key, delta);
        if j % 4 == 3 {
            iwd += lv.iwd_inc;
        }
    }
}

fn expkey_constraints_verifier(
    lv: &Lvl,
    hasher: &mut ZkHash,
    k_key: &mut [Bf],
    w_key: &[Bf],
    delta_i: &[Bf],
    p: &Params,
) {
    let gf = lv.gf;
    let ske = p.ske;
    let lambda = lv.lambda;

    keyexp_forward_tags(lv, k_key, w_key);
    let mut w_flat_key = vec![BF_ZERO; 8 * ske];
    keyexp_backward_verifier(
        lv,
        &mut w_flat_key,
        &w_key[lambda..],
        k_key,
        &delta_i[1],
        ske,
    );

    let mut iwd = 32 * (lv.nk - 1);
    let mut j = 0usize;
    while j < ske {
        for r in 0..4 {
            let r_prime = if lambda == 256 && j % 8 != 0 {
                r
            } else {
                (r + 1) % 4
            };
            let kk = &k_key[iwd + 8 * r_prime..iwd + 8 * r_prime + 8];
            let wk = &w_flat_key[8 * j + 8 * r..8 * j + 8 * r + 8];
            let k_hat_key = gf.byte_combine(kk);
            let k_hat_key_sq = gf.byte_combine_sq(kk);
            let w_hat_key = gf.byte_combine(wk);
            let w_hat_key_sq = gf.byte_combine_sq(wk);

            let mut v = gf.mul(&k_hat_key_sq, &w_hat_key);
            let mut tmp = gf.mul(&delta_i[1], &k_hat_key);
            bf_add_assign(&mut v, &tmp);
            v = gf.mul(&v, &delta_i[5]);
            hasher.update(&v);

            v = gf.mul(&k_hat_key, &w_hat_key_sq);
            tmp = gf.mul(&delta_i[1], &w_hat_key);
            bf_add_assign(&mut v, &tmp);
            v = gf.mul(&v, &delta_i[5]);
            hasher.update(&v);
        }
        j += 4;
        iwd += lv.iwd_inc;
    }
}

#[allow(clippy::too_many_arguments)]
fn enc_constraints_verifier(
    lv: &Lvl,
    hasher: &mut ZkHash,
    owf_in_key: &[Bf],
    owf_out_key: &[Bf],
    w_key: &[Bf],
    rkeys_key: &[Bf],
    delta_i: &[Bf],
    nst: usize,
) {
    let gf = lv.gf;
    let nstbits = 32 * nst;
    let nstbytes = 4 * nst;
    let rounds = lv.r;

    let mut state_bits_key = vec![BF_ZERO; nstbits];
    add_tags(
        &mut state_bits_key,
        &owf_in_key[..nstbits],
        &rkeys_key[..nstbits],
    );
    let mut s_tilde_key = vec![BF_ZERO; nstbits];
    let mut s_dash_dash_key = vec![BF_ZERO; nstbits];
    let mut s_key = vec![BF_ZERO; nstbits];
    let mut b_key = vec![BF_ZERO; nstbytes];
    let mut state_key = vec![BF_ZERO; nstbytes];
    let mut state_key_tmp = vec![BF_ZERO; nstbytes];
    let mut k_key = vec![BF_ZERO; nstbytes];

    for r in 0..rounds / 2 {
        sbox_eval_verifier(gf, &mut state_key, &state_bits_key, delta_i);
        shiftrows(&mut state_key_tmp, &state_key, nst);
        mix_columns(gf, &mut state_key, &state_key_tmp, nst);
        let rk = &rkeys_key[(2 * r + 1) * nstbits..(2 * r + 2) * nstbits];
        for i in 0..nstbytes {
            k_key[i] = gf.byte_combine(&rk[i * 8..i * 8 + 8]);
        }
        for i in 0..nstbytes {
            // multiply the key by delta to align degrees
            let tmp = gf.mul(&k_key[i], &delta_i[6]);
            state_key_tmp[i] = bf_add(&state_key[i], &tmp);
        }

        if r == rounds / 2 - 1 {
            add_tags(
                &mut s_tilde_key,
                &owf_out_key[..nstbits],
                &rkeys_key[rounds * nstbits..(rounds + 1) * nstbits],
            );
        } else {
            s_tilde_key.copy_from_slice(&w_key[nstbits * r..nstbits * (r + 1)]);
        }

        inverse_shiftrows_tags(&mut s_dash_dash_key, &s_tilde_key, nst);
        inverse_sbox_eval_verifier(gf, &mut b_key, &s_dash_dash_key, delta_i);

        for byte_i in 0..nstbytes {
            let tmp = bf_add(&b_key[byte_i], &state_key_tmp[byte_i]);
            hasher.update(&tmp);
        }

        if r != rounds / 2 - 1 {
            bitwise_mix_column_tags(&mut s_key, &s_tilde_key, nst);
            add_tags(
                &mut state_bits_key,
                &s_key,
                &rkeys_key[(2 * r + 2) * nstbits..(2 * r + 3) * nstbits],
            );
        }
    }
}

fn constraints_verifier(
    lv: &Lvl,
    hasher: &mut ZkHash,
    w_key: &[Bf],
    owf_in: &[u8],
    owf_out: &[u8],
    delta_i: &[Bf],
    p: &Params,
) {
    let gf = lv.gf;
    let (lke, lenc, nst) = (p.lke, p.lenc, p.nst);
    let blocksize = 32 * nst;
    let beta = lv.lambda.div_ceil(blocksize);
    let rounds = lv.r;

    let mut v = gf.mul(&w_key[0], &w_key[1]);
    v = gf.mul(&v, &delta_i[5]);
    hasher.update(&v);

    let mut rkeys_key = vec![BF_ZERO; (rounds + 1) * blocksize];
    let mut in_key = vec![BF_ZERO; blocksize];
    let mut out_key = vec![BF_ZERO; beta * blocksize];

    if p.is_em() {
        let round_keys = expand_key(owf_in, lv.nk, lv.nk, rounds);
        constant_to_vole_verifier(
            &mut rkeys_key,
            &round_keys.bytes[..(rounds + 1) * blocksize / 8],
            &delta_i[1],
        );
        in_key.copy_from_slice(&w_key[..blocksize]);
        for i in 0..blocksize {
            out_key[i] = bf_mul_bit(&delta_i[1], get_bit(owf_out, i));
            bf_add_assign(&mut out_key[i], &w_key[i]);
        }
    } else {
        constant_to_vole_verifier(&mut in_key, owf_in, &delta_i[1]);
        constant_to_vole_verifier(&mut out_key, owf_out, &delta_i[1]);
        expkey_constraints_verifier(lv, hasher, &mut rkeys_key, w_key, delta_i, p);
    }

    for b in 0..beta {
        if b == 1 {
            // adding one and multiplying with delta
            let d1 = delta_i[1];
            bf_add_assign(&mut in_key[0], &d1);
        }
        enc_constraints_verifier(
            lv,
            hasher,
            &in_key,
            &out_key[b * blocksize..],
            &w_key[lke + b * lenc..],
            &rkeys_key,
            delta_i,
            nst,
        );
    }
}

/// The verifier: recomputes `a0_tilde` from the VOLE keys `q_rows`, the masked witness `d`,
/// the masks `q_bar`, `Delta` and the prover's `a1toi_tilde`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify(
    a0_tilde: &mut [u8],
    d: &[u8],
    q_rows: &[u8],
    q_bar: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    chall_2: &[u8],
    delta: &[u8],
    a1toi_tilde: &[u8],
    p: &Params,
) {
    let lv = Lvl::new(p);
    let gf = lv.gf;
    let ell = p.ell;
    let lb = p.lambda_bytes();

    let mut q_key: Vec<Bf> = (0..ell).map(|row| gf.load(&q_rows[row * lb..])).collect();
    let mut b_ctx = ZkHash::new(gf, chall_2);

    let mut bf_delta = [BF_ZERO; D_ZK + 1];
    bf_delta[0] = BF_ONE;
    bf_delta[1] = gf.load(delta);
    for j in 2..D_ZK + 1 {
        bf_delta[j] = if j & 1 == 0 {
            gf.square(&bf_delta[j / 2])
        } else {
            gf.mul(&bf_delta[j - 1], &bf_delta[1])
        };
    }

    for (i, q) in q_key.iter_mut().enumerate() {
        let tmp = bf_mul_bit(&bf_delta[1], get_bit(d, i));
        bf_add_assign(q, &tmp);
    }

    let mut q_star = gf.load(q_bar);
    for j in 1..D_ZK - 1 {
        let mut tmp = gf.load(&q_bar[j * lb..]);
        tmp = gf.mul(&tmp, &bf_delta[j]);
        bf_add_assign(&mut q_star, &tmp);
    }

    for q in q_key.iter() {
        let u = bf_add(q, &bf_delta[1]);
        let mut t = gf.mul(q, &u);
        t = gf.mul(&t, &bf_delta[5]);
        b_ctx.update(&t);
    }

    constraints_verifier(&lv, &mut b_ctx, &q_key, owf_in, owf_out, &bf_delta, p);

    let q_tilde = b_ctx.finalize(&q_star);

    let mut acc = gf.load(a1toi_tilde);
    acc = gf.mul(&acc, &bf_delta[1]);
    bf_add_assign(&mut acc, &q_tilde);
    for j in 2..D_ZK {
        let mut tmp = gf.load(&a1toi_tilde[(j - 1) * lb..]);
        tmp = gf.mul(&tmp, &bf_delta[j]);
        bf_add_assign(&mut acc, &tmp);
    }
    gf.store(a0_tilde, &acc);
}
