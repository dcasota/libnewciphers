//! Per-level integer and precision bounds for the constant-time lattice reduction
//! (C: `lll/lll_config.h`; the library build passes no overriding `-D`, so the defaults apply).
#![allow(dead_code)]

use super::super::super::mp::{IBZ_MAX_BITS, LIMB_ALIGN, LOG2, MAXB};
use super::super::super::params::{QUAT_P_BITS, QUAT_SQRT_P_BITS as P_SQRT_P_BITS, SECURITY_BITS};

pub(super) use super::super::super::params::QUAT_SQRT_P_HEX;

// --- Problem shape
pub(super) const FP_LAMBDA: i32 = SECURITY_BITS as i32;
pub(super) const FP_PRIME: i32 = QUAT_P_BITS as i32;
pub(super) const QUAT_SQRT_P_BITS: i32 = P_SQRT_P_BITS as i32;
/// Bound on double ideal norm 2N+1.
pub(super) const FP_NORM: i32 = FP_PRIME + FP_LAMBDA;
/// Public bound, in bits, on the D-profile gap.
pub(super) const FP_GAP_PUB: i32 = 2 * FP_NORM - FP_PRIME;

// --- Fixed-point scale
pub(super) const FP_U_BITS: i32 = LIMB_ALIGN(FP_GAP_PUB / 4 + FP_LAMBDA / 2);
pub(super) const FP_P_BITS: i32 = LIMB_ALIGN(2 * FP_U_BITS + FP_LAMBDA);
pub(super) const FP_HEAD: i32 = FP_U_BITS;
pub(super) const FP_L_BITS: i32 = LIMB_ALIGN(FP_P_BITS + FP_HEAD);
pub(super) const FP_D_SHIFT: i32 = FP_PRIME - FP_LAMBDA - FP_LAMBDA / 2;
pub(super) const FP_E_BITS: i32 = LIMB_ALIGN(2 * FP_NORM) - FP_D_SHIFT;

// --- Per-block LG transform entries
pub(super) const BLOCK_U_BITS: i32 = LIMB_ALIGN(FP_GAP_PUB / 4 + FP_LAMBDA / 2);
pub(super) const LG_OUTER_ITS: i32 = BLOCK_U_BITS / 8;
pub(super) const LG_OUTER_MIN: i32 = 4;
pub(super) const LG_OUTER_HALVE_ROUNDS: i32 = 3;

/// C `lg_outer_its_for_round`: outer passes for block-reduction round `round` (public).
pub(super) fn lg_outer_its_for_round(round: i32) -> i32 {
    let shift = (if round > 1 { round - 1 } else { 0 }) / LG_OUTER_HALVE_ROUNDS;
    let its = LG_OUTER_ITS >> (if shift > 24 { 24 } else { shift });
    if its > LG_OUTER_MIN {
        its
    } else {
        LG_OUTER_MIN
    }
}

// --- The truncated 2x2 block Gram the LG kernel operates on
pub(super) const GRAM_TOT_BITS: i32 = LIMB_ALIGN(MAXB(FP_GAP_PUB + FP_LAMBDA, 0));
pub(super) const GRAM_WORK_BITS: i32 = GRAM_TOT_BITS + 32;

// --- Newton reciprocal
pub(super) const FP_NR_ROUNDS: i32 = 5;

// --- LLL
pub(super) const CT_LLL_TOURS: i32 = LOG2(FP_GAP_PUB as u64) + 4;

// --- Public ideal-level entry point (quat_lll_dual_reduce_ideal)
pub(super) const QUAT_HNF_BITS: i32 = FP_NORM + 2;
pub(super) const QUAT_AINV_BITS: i32 = FP_U_BITS + 32;
pub(super) const QUAT_AINVOUT_BITS: i32 = QUAT_AINV_BITS;
pub(super) const QUAT_BASIS_BITS: i32 = LIMB_ALIGN(QUAT_HNF_BITS + QUAT_AINVOUT_BITS + 2);
pub(super) const QUAT_GRAM_BITS: i32 = FP_E_BITS + 40;
pub(super) const QUAT_GRAM_SHIFT: i32 = FP_D_SHIFT;
pub(super) const QUAT_GRAM_OUT_BITS: i32 = QUAT_GRAM_BITS + QUAT_GRAM_SHIFT;

// --- Static asserts
const _: () = assert!(
    ((61i64 - 2) << FP_NR_ROUNDS) + 2 >= (FP_P_BITS + 4) as i64,
    "FP_NR_ROUNDS too small"
);
const _: () = assert!(
    GRAM_WORK_BITS <= IBZ_MAX_BITS,
    "bsum must fit a single ibz_t"
);
const _: () = assert!(FP_GAP_PUB > 0, "(2N)^2 must exceed p");
const _: () = assert!(FP_L_BITS >= FP_P_BITS + FP_HEAD, "FP_L_BITS under-sized");
const _: () = assert!(FP_E_BITS + FP_D_SHIFT >= 2 * FP_NORM, "D must hold (2N)^2");
const _: () = assert!(
    GRAM_TOT_BITS >= FP_GAP_PUB + FP_LAMBDA,
    "GRAM_TOT_BITS: precision"
);
const _: () = assert!(
    BLOCK_U_BITS > FP_GAP_PUB / 4 + 1,
    "BLOCK_U_BITS below the proven worst-case |U|"
);
const _: () = assert!(IBZ_MAX_BITS >= FP_E_BITS + BLOCK_U_BITS);
const _: () = assert!(IBZ_MAX_BITS >= FP_L_BITS + BLOCK_U_BITS);
const _: () = assert!(IBZ_MAX_BITS >= QUAT_HNF_BITS + QUAT_AINVOUT_BITS);
const _: () = assert!(IBZ_MAX_BITS >= QUAT_BASIS_BITS);
const _: () = assert!(IBZ_MAX_BITS >= QUAT_GRAM_BITS);
const _: () = assert!(IBZ_MAX_BITS >= QUAT_GRAM_OUT_BITS);

// ==== dimension-2 reductions

// --- dimension 2 over Z
pub(super) const DIM2_THRESHOLD: i32 = 30;
/// Bits extracted per window, 2*THRESHOLD + 3.
pub(super) const DIM2_W: i32 = 2 * DIM2_THRESHOLD + 3;

pub(super) const fn DIM2_OUTER_ITS(inb: i32) -> i32 {
    inb / (DIM2_THRESHOLD - 1) + 1
}
pub(super) const fn DIM2_VAL_BITS(inb: i32) -> i32 {
    inb + 1
}
pub(super) const fn DIM2_WORK_BITS(inb: i32) -> i32 {
    DIM2_VAL_BITS(inb) + 32
}
pub(super) const fn DIM2_SHIFT_MAX(inb: i32) -> i32 {
    MAXB(DIM2_VAL_BITS(inb) - DIM2_THRESHOLD, 0)
}

// --- dimension 2 over Z[i]
pub(super) const DIM2I_THRESHOLD: i32 = 27;
pub(super) const DIM2I_W: i32 = 2 * DIM2I_THRESHOLD + 5;
pub(super) const DIM2I_UP_SHIFT: i32 = 3;

pub(super) const fn DIM2I_REQ_DROP(inb: i32) -> i32 {
    (MAXB(inb - QUAT_SQRT_P_BITS, 0) + 1) / 2 + 1
}
pub(super) const fn DIM2I_OUTER_ITS(inb: i32) -> i32 {
    (DIM2I_REQ_DROP(inb) + DIM2I_THRESHOLD - 2) / (DIM2I_THRESHOLD - 1) + 4
}
pub(super) const DIM2I_INNER_ITS: i32 = DIM2I_THRESHOLD + 1;
pub(super) const fn DIM2I_SHIFT_MAX(inb: i32) -> i32 {
    MAXB(DIM2_VAL_BITS(inb) - DIM2I_THRESHOLD, 0)
}
/// Width of every intermediate of `ct_zi_hermitian`.
pub(super) const fn DIM2I_HERM_BITS(inb: i32) -> i32 {
    2 * DIM2_VAL_BITS(inb) + FP_PRIME + 3
}

const _: () = assert!(DIM2_W <= 63, "the Z window must fit a signed 64-bit word");
const _: () = assert!(
    DIM2I_W <= 63,
    "the Z[i] window must fit a signed 64-bit word"
);
const _: () = assert!(
    DIM2I_OUTER_ITS(QUAT_SQRT_P_BITS + 1) >= 1,
    "DIM2I_OUTER_ITS must be positive"
);
