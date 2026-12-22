//! SNOVA key generation, signing and verification (`snova_opt.c`, `symmetric.c` and the
//! wrapper `nc_snova_api.c` of the C library).
//!
//! The C code is a heavily optimized implementation (16-multiple tables indexed by public
//! values, bitsliced Karatsuba products for secret operands). This port computes the same
//! field operations with plain dense matrices over GF(16) and one branch-free, table-free
//! multiplication for every product, so no table is ever indexed and both operands of a
//! product may be secret. The results are identical bit for bit.
//!
//! Notation (all matrices over GF(16), "element level"): a block is an `l x l`
//! matrix; `P11` is `vl x vl`, `P12` and `T12` are `vl x ol`, `P21` is `ol x vl`, `P22` is
//! `ol x ol` (one each per `mi < m1`). A signature is `n` blocks of `l x r` elements.

//!
//! The code lives in `snova_core.rs` and is compiled once per `(l, m1)` pair of the
//! specification: [`l4m5`] (level I), [`l4m7`] (level III) and [`l5m6`] (level V).

/// The powers `S^0 .. S^3` of the symmetric matrix `S` for `l = 4` (`gf_S` of the C code).
#[rustfmt::skip]
const GF_S_L4: [u8; 64] = [
    0x1, 0x0, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0, 0x1,
    0x8, 0x7, 0x6, 0x5, 0x7, 0x6, 0x5, 0x4, 0x6, 0x5, 0x4, 0x3, 0x5, 0x4, 0x3, 0x2,
    0xf, 0x6, 0x9, 0x1, 0x6, 0x0, 0x7, 0x4, 0x9, 0x7, 0x3, 0x0, 0x1, 0x4, 0x0, 0x0,
    0x6, 0x3, 0x8, 0x7, 0x3, 0xa, 0x4, 0xc, 0x8, 0x4, 0x7, 0x1, 0x7, 0xc, 0x1, 0x6,
];

macro_rules! snova_core {
    ($(#[$doc:meta])* $module:ident, $l:expr, $m1:expr, $gf_s:path) => {
        $(#[$doc])*
        pub mod $module {
            /// Rank of the ring (`l`); the blocks are `l x l`.
            pub const L: usize = $l;
            const L2: usize = L * L;
            /// Number of public matrices (`m1`).
            pub const M1: usize = $m1;
            /// The powers `S^0 .. S^(l-1)` of the symmetric matrix `S`.
            static GF_S: [u8; L * L2] = $gf_s;

            include!("snova_core.rs");
        }
    };
}

snova_core!(
    /// `l = 4`, `m1 = 5`: the level-I parameter sets.
    l4m5,
    4,
    5,
    super::GF_S_L4
);
snova_core!(
    /// `l = 4`, `m1 = 7`: the level-III parameter sets.
    l4m7,
    4,
    7,
    super::GF_S_L4
);
snova_core!(
    /// `l = 5`, `m1 = 6`: the level-V parameter sets.
    l5m6,
    5,
    6,
    crate::abq::GF_S_L5
);

pub use l4m5::Params;
