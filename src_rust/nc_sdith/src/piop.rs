//! The PIOP mux circuits (port of `piop_circuit.c`).
//!
//! Prover values are polynomials over F_lambda stored coefficient by coefficient
//! (`lambda / 8` bytes each); verifier values are single evaluations.

use crate::field::{Fe, Field, FE_ONE, FE_ZERO};
use crate::params::{Ext, MUX_DEPTH};
use nc_common::ct::wipe;

const FE_2P32: Fe = [1 << 32, 0, 0, 0];

/// Extended control vectors of a q-ary mux (prover): `ctrl0` = constant terms, `ctrl1` =
/// degree-1 terms; entry 0 is `1 + sum c_i` resp. `sum c_i`.
fn prover_prepare_ctrl(f: &Field, arity: usize, c: &[u8], ctrl0: &mut [Fe], ctrl1: &mut [Fe]) {
    let lb = f.bytes();
    ctrl0[0] = FE_ONE;
    ctrl1[0] = FE_ZERO;
    for i in 1..arity {
        let ci = &c[(i - 1) * 2 * lb..];
        let c0 = f.load(ci);
        let c1 = f.load(&ci[lb..]);
        ctrl0[i] = c0;
        ctrl1[i] = c1;
        ctrl0[0] = Field::add(&ctrl0[0], &c0);
        ctrl1[0] = Field::add(&ctrl1[0], &c1);
    }
}

/// q-ary mux on prepared controls: `res` (degree `in_degree + 1`) from `arity` inputs of
/// degree `in_degree`. The constant terms of the controls are bits (mask products).
fn prover_mux_gate(
    f: &Field,
    arity: usize,
    in_degree: usize,
    res: &mut [u8],
    ctrl0: &[Fe],
    ctrl1: &[Fe],
    a: &[u8],
) {
    let lb = f.bytes();
    let a_poly = (in_degree + 1) * lb;
    let mut out = [FE_ZERO; MUX_DEPTH + 2];
    for j in 0..=in_degree {
        let mut acc0 = out[j];
        let mut acc1 = out[j + 1];
        for i in 0..arity {
            let x = f.load(&a[i * a_poly + j * lb..]);
            acc0 = Field::add(&acc0, &Field::mul_f2(&x, &ctrl0[i]));
            acc1 = Field::add(&acc1, &f.mul(&x, &ctrl1[i]));
        }
        out[j] = acc0;
        out[j + 1] = acc1;
    }
    for j in 0..in_degree + 2 {
        f.store(&mut res[j * lb..], &out[j]);
    }
    wipe(&mut out);
}

/// Check-unitary gate (prover): degree-2 polynomial
/// `coeff * ((sum a_i X^i) * (sum a_i X^{k i}) + sum a_i X^{(k+1) i})`.
fn prover_check_unitary(f: &Field, arity: usize, a: &[u8], coeff: &Fe) -> [Fe; 3] {
    let lb = f.bytes();
    let st = 2 * lb;
    let t1 = [
        f.echelon_pow2(1, a, arity, st),
        f.echelon_pow2(1, &a[lb..], arity, st),
    ];
    let t2 = [
        f.echelon_pow2(arity, a, arity - 1, st),
        f.echelon_pow2(arity, &a[lb..], arity - 1, st),
    ];
    let r0 = f.mul(&t1[0], &t2[0]);
    let r1 = Field::add(&f.mul(&t1[0], &t2[1]), &f.mul(&t1[1], &t2[0]));
    let r2 = f.mul(&t1[1], &t2[1]);
    let t3 = [
        f.echelon_pow2(arity + 1, a, arity - 1, st),
        f.echelon_pow2(arity + 1, &a[lb..], arity - 1, st),
    ];
    [
        f.mul(&Field::add(&r0, &t3[0]), coeff),
        f.mul(&Field::add(&r1, &t3[1]), coeff),
        f.mul(&r2, coeff),
    ]
}

/// Prover mux circuit for one block of the solution.
/// `res` gets `MUX_DEPTH + 1` coefficients; `c` = `mux_inputs` control polynomials of degree 1;
/// `a` = `n/w` challenge values; `chall_c` = unitary-check challenge.
pub(crate) fn prover_mux_circuit(e: &Ext, res: &mut [u8], c: &[u8], a: &[u8], chall_c: &[u8]) {
    let f = &e.field;
    let lb = e.lb;
    let depth = MUX_DEPTH;
    let arities = &e.p.mux_arities;
    let num_inputs = e.rsd_npw;
    let max_inputs = num_inputs.div_ceil(arities[0]);
    let mut q1 = vec![0u8; (depth + 2) * max_inputs * lb];
    let mut q2 = vec![0u8; (depth + 2) * max_inputs * lb];
    let mut ctrl0 = [FE_ZERO; 32];
    let mut ctrl1 = [FE_ZERO; 32];
    let mut ctrl0_last = [FE_ZERO; 32];
    let mut ctrl1_last = [FE_ZERO; 32];
    let c_bytes = 2 * lb;
    let mut res_acc = [FE_ZERO; MUX_DEPTH + 1];
    let mut cur_chall = FE_ZERO;
    let mut next_chall_power = 0;
    let mut c_pos = 0;
    let mut n_at_depth = num_inputs;
    for (d, &ar) in arities[..depth].iter().enumerate() {
        if ar > 2 {
            cur_chall = if next_chall_power == 0 {
                f.load(chall_c)
            } else {
                f.mul(&cur_chall, &FE_2P32)
            };
            next_chall_power += 32;
            let un = prover_check_unitary(f, ar - 1, &c[c_pos * c_bytes..], &cur_chall);
            for k in 0..3 {
                res_acc[k] = Field::add(&res_acc[k], &un[k]);
            }
        }
        let num_out = n_at_depth.div_ceil(ar);
        let in_size = (d + 1) * lb;
        let out_size = (d + 2) * lb;
        let (a_in, out): (&[u8], &mut [u8]) = match d {
            0 => (a, &mut q1[..]),
            _ if d % 2 == 1 => (&q1[..], &mut q2[..]),
            _ => (&q2[..], &mut q1[..]),
        };
        prover_prepare_ctrl(f, ar, &c[c_pos * c_bytes..], &mut ctrl0, &mut ctrl1);
        for j in 0..num_out - 1 {
            prover_mux_gate(
                f,
                ar,
                d,
                &mut out[j * out_size..(j + 1) * out_size],
                &ctrl0,
                &ctrl1,
                &a_in[j * ar * in_size..],
            );
        }
        {
            let j = num_out - 1;
            let last_arity = n_at_depth - j * ar;
            prover_prepare_ctrl(
                f,
                last_arity,
                &c[c_pos * c_bytes..],
                &mut ctrl0_last,
                &mut ctrl1_last,
            );
            prover_mux_gate(
                f,
                last_arity,
                d,
                &mut out[j * out_size..(j + 1) * out_size],
                &ctrl0_last,
                &ctrl1_last,
                &a_in[j * ar * in_size..],
            );
        }
        if d == depth - 1 {
            for k in 0..=d + 1 {
                res_acc[k] = Field::add(&res_acc[k], &f.load(&out[k * lb..]));
            }
        }
        c_pos += ar - 1;
        n_at_depth = num_out;
    }
    for k in 0..=depth {
        f.store(&mut res[k * lb..], &res_acc[k]);
    }
    nc_common::ct::memzero(&mut q1);
    nc_common::ct::memzero(&mut q2);
    wipe(&mut ctrl0);
    wipe(&mut ctrl1);
    wipe(&mut ctrl0_last);
    wipe(&mut ctrl1_last);
    wipe(&mut res_acc);
}

fn verifier_prepare_ctrl(f: &Field, arity: usize, c: &[u8], ctrl: &mut [Fe]) {
    let lb = f.bytes();
    ctrl[0] = FE_ONE;
    for i in 1..arity {
        let ci = f.load(&c[(i - 1) * lb..]);
        ctrl[i] = ci;
        ctrl[0] = Field::add(&ctrl[0], &ci);
    }
}

fn verifier_mux_gate(f: &Field, arity: usize, ctrl: &[Fe], a: &[u8]) -> Fe {
    let lb = f.bytes();
    let mut acc = FE_ZERO;
    for i in 0..arity {
        acc = Field::add(&acc, &f.mul(&f.load(&a[i * lb..]), &ctrl[i]));
    }
    acc
}

fn verifier_check_unitary(f: &Field, arity: usize, a: &[u8], coeff: &Fe) -> Fe {
    let lb = f.bytes();
    let t1 = f.echelon_pow2(1, a, arity, lb);
    let t2 = f.echelon_pow2(arity, a, arity - 1, lb);
    let r = f.mul(&t1, &t2);
    let t3 = f.echelon_pow2(arity + 1, a, arity - 1, lb);
    f.mul(&Field::add(&r, &t3), coeff)
}

/// Verifier mux circuit: evaluation of the prover's polynomial at the verifier's point.
pub(crate) fn verifier_mux_circuit(e: &Ext, c: &[u8], a: &[u8], chall_c: &[u8]) -> Fe {
    let f = &e.field;
    let lb = e.lb;
    let depth = MUX_DEPTH;
    let arities = &e.p.mux_arities;
    let num_inputs = e.rsd_npw;
    let max_inputs = num_inputs.div_ceil(arities[0]);
    let mut q1 = vec![0u8; max_inputs * lb];
    let mut q2 = vec![0u8; max_inputs * lb];
    let mut ctrl = [FE_ZERO; 32];
    let mut ctrl_last = [FE_ZERO; 32];
    let mut res = FE_ZERO;
    let mut cur_chall = FE_ZERO;
    let mut next_chall_power = 0;
    let mut c_pos = 0;
    let mut n_at_depth = num_inputs;
    for (d, &ar) in arities[..depth].iter().enumerate() {
        if ar > 2 {
            cur_chall = if next_chall_power == 0 {
                f.load(chall_c)
            } else {
                f.mul(&cur_chall, &FE_2P32)
            };
            next_chall_power += 32;
            let un = verifier_check_unitary(f, ar - 1, &c[c_pos * lb..], &cur_chall);
            res = Field::add(&res, &un);
        }
        let num_out = n_at_depth.div_ceil(ar);
        let (a_in, out): (&[u8], &mut [u8]) = match d {
            0 => (a, &mut q1[..]),
            _ if d % 2 == 1 => (&q1[..], &mut q2[..]),
            _ => (&q2[..], &mut q1[..]),
        };
        verifier_prepare_ctrl(f, ar, &c[c_pos * lb..], &mut ctrl);
        for j in 0..num_out - 1 {
            let r = verifier_mux_gate(f, ar, &ctrl, &a_in[j * ar * lb..]);
            f.store(&mut out[j * lb..], &r);
        }
        {
            let j = num_out - 1;
            let last_arity = n_at_depth - j * ar;
            verifier_prepare_ctrl(f, last_arity, &c[c_pos * lb..], &mut ctrl_last);
            let r = verifier_mux_gate(f, last_arity, &ctrl_last, &a_in[j * ar * lb..]);
            f.store(&mut out[j * lb..], &r);
        }
        if d == depth - 1 {
            res = Field::add(&res, &f.load(out));
        }
        c_pos += ar - 1;
        n_at_depth = num_out;
    }
    res
}
