//! Signed big integers of fixed capacity (C: the `mp` layer, `mp/ref/include/mp.h`,
//! `mp/ref/lvlx/mp.c`, `modqx.c`, `mp_ct.h`, `primality_test.h`).
//!
//! An [`Ibz`] is a two's complement integer in `IBZ_NLIMBS` 64-bit limbs together with a bound
//! `bitlen` (sign bit included): `-2^(bitlen-1) < value < 2^(bitlen-1)`. Only the low
//! `NLIMBS(bitlen)` limbs are meaningful; exactly as in C the limbs above them are not maintained
//! and may hold stale data. All functions reproduce the C results including `bitlen`.
//!
//! Calling convention: outputs first as `&mut`, inputs as `&`. Where C passes the same object as
//! output and input, the caller copies the input first (`let t = a; ibz_add(&mut a, &t, &b);`).
#![allow(non_snake_case)]
#![allow(
    clippy::needless_range_loop,
    clippy::too_many_arguments,
    clippy::many_single_char_names
)]

use super::params::IBZ_NLIMBS;

mod ct;
mod ibz;
mod modqx;
mod primality;

#[allow(unused_imports)]
pub use ct::*;
#[allow(unused_imports)]
pub use ibz::*;
#[allow(unused_imports)]
pub use modqx::*;

/// C: `ibz_t`.
#[derive(Clone, Copy, Debug)]
pub struct Ibz {
    /// Bound on the number of bits of the value in two's complement, sign bit included.
    pub bitlen: i32,
    /// Little-endian two's complement limbs.
    pub limbs: [u64; IBZ_NLIMBS],
}

impl Default for Ibz {
    /// The value C `ibz_init` produces: 0 with `bitlen == 1`.
    #[inline]
    fn default() -> Self {
        Ibz {
            bitlen: 1,
            limbs: [0; IBZ_NLIMBS],
        }
    }
}

impl Ibz {
    /// Rebuilds an `Ibz` from a generated table: `w[0]` is `bitlen`, then `IBZ_NLIMBS` limbs.
    pub const fn from_words(w: &[u64]) -> Ibz {
        let mut limbs = [0u64; IBZ_NLIMBS];
        let mut i = 0;
        while i < IBZ_NLIMBS {
            limbs[i] = w[1 + i];
            i += 1;
        }
        Ibz {
            bitlen: w[0] as i32,
            limbs,
        }
    }

    /// Number of `u64` words `from_words` consumes.
    pub const WORDS: usize = IBZ_NLIMBS + 1;

    const fn small(v: u64, bitlen: i32) -> Ibz {
        let mut limbs = [0u64; IBZ_NLIMBS];
        limbs[0] = v;
        Ibz { bitlen, limbs }
    }
}

/// C: `ibz_const_zero` (value 0, bitlen 1).
pub const IBZ_CONST_ZERO: Ibz = Ibz::small(0, 1);
/// C: `ibz_const_one` (value 1, bitlen 2).
pub const IBZ_CONST_ONE: Ibz = Ibz::small(1, 2);
/// C: `ibz_const_two` (value 2, bitlen 3).
pub const IBZ_CONST_TWO: Ibz = Ibz::small(2, 3);
/// C: `ibz_const_three` (value 3, bitlen 3).
pub const IBZ_CONST_THREE: Ibz = Ibz::small(3, 3);

/// C: `ibz_const_zero`.
#[inline]
pub const fn ibz_const_zero() -> Ibz {
    IBZ_CONST_ZERO
}
/// C: `ibz_const_one`.
#[inline]
pub const fn ibz_const_one() -> Ibz {
    IBZ_CONST_ONE
}
/// C: `ibz_const_two`.
#[inline]
pub const fn ibz_const_two() -> Ibz {
    IBZ_CONST_TWO
}
/// C: `ibz_const_three`.
#[inline]
pub const fn ibz_const_three() -> Ibz {
    IBZ_CONST_THREE
}

/// C: `NUM_BITS_LIMB`.
pub const NUM_BITS_LIMB: i32 = 64;
/// C: `IBZ_MAX_BITS`. The full width of an `Ibz` in bits.
pub const IBZ_MAX_BITS: i32 = (IBZ_NLIMBS as i32) * NUM_BITS_LIMB;

/// C: `NLIMBS(bits)`. Number of limbs needed to hold `bits` bits.
#[inline(always)]
pub const fn NLIMBS(bits: i32) -> i32 {
    (bits + (NUM_BITS_LIMB - 1)) / NUM_BITS_LIMB
}

/// C: `LIMB_ALIGN(bits)`. `bits` rounded up to a whole limb.
#[inline(always)]
pub const fn LIMB_ALIGN(bits: i32) -> i32 {
    NLIMBS(bits) * NUM_BITS_LIMB
}

/// C: `MAXB(a, b)`.
#[inline(always)]
pub const fn MAXB(a: i32, b: i32) -> i32 {
    if a > b {
        a
    } else {
        b
    }
}

/// C: `LOG2(x)`. floor(log2(x)) for x > 0.
#[inline(always)]
pub const fn LOG2(x: u64) -> i32 {
    63 - (x.leading_zeros() as i32)
}

#[cfg(test)]
mod tests;
