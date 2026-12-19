//! Field layer: one type per prime field and limb size, all behind the trait [`Field`].
//!
//! The arithmetic is the unchanged fiat-crypto code in `src/fiat/`. P-256 and P-384 use the
//! word-by-word Montgomery form (elements are kept in the Montgomery domain, fully reduced);
//! P-521 uses the unsaturated Solinas form (elements are kept within the "tight" bounds: every
//! addition and subtraction is followed by a carry).

use nc_common::ct::wipe;

/// An element of a prime field. All operations are constant time.
pub(crate) trait Field: Copy {
    /// Zero.
    const ZERO: Self;
    /// One.
    fn one() -> Self;
    fn mul(&self, b: &Self) -> Self;
    fn sqr(&self) -> Self;
    fn add(&self, b: &Self) -> Self;
    fn sub(&self, b: &Self) -> Self;
    /// Big-endian bytes to field element. The caller guarantees a value `< p`.
    fn from_be(bytes: &[u8]) -> Self;
    /// Canonical big-endian bytes (full reduction, constant time).
    fn to_be(&self, out: &mut [u8]);
    /// `self |= src & mask` on every limb; `mask` is `0` or all ones.
    fn or_masked(&mut self, src: &Self, mask: u64);
    /// Overwrite with zeros (best effort, see `nc_common::ct::wipe`).
    fn wipe(&mut self);
}

/// `out` (little-endian) = `inp` (big-endian) reversed.
fn reversed<const N: usize>(inp: &[u8]) -> [u8; N] {
    let mut le = [0u8; N];
    for (i, b) in inp.iter().enumerate() {
        le[N - 1 - i] = *b;
    }
    le
}

macro_rules! mont_field {
    ($name:ident, $limb:ty, $n:expr, $flen:expr, [$($m:ident)::+],
     $mont:ident, $nonmont:ident, $mul:ident, $square:ident, $add:ident, $sub:ident,
     $to_mont:ident, $from_mont:ident, $to_bytes:ident, $from_bytes:ident, $set_one:ident) => {
        #[derive(Clone, Copy)]
        pub(crate) struct $name([$limb; $n]);

        impl Field for $name {
            const ZERO: Self = $name([0; $n]);
            fn one() -> Self {
                use $($m)::+ as f;
                let mut o = f::$mont([0; $n]);
                f::$set_one(&mut o);
                $name(o.0)
            }
            #[inline]
            fn mul(&self, b: &Self) -> Self {
                use $($m)::+ as f;
                let mut o = f::$mont([0; $n]);
                f::$mul(&mut o, &f::$mont(self.0), &f::$mont(b.0));
                $name(o.0)
            }
            #[inline]
            fn sqr(&self) -> Self {
                use $($m)::+ as f;
                let mut o = f::$mont([0; $n]);
                f::$square(&mut o, &f::$mont(self.0));
                $name(o.0)
            }
            #[inline]
            fn add(&self, b: &Self) -> Self {
                use $($m)::+ as f;
                let mut o = f::$mont([0; $n]);
                f::$add(&mut o, &f::$mont(self.0), &f::$mont(b.0));
                $name(o.0)
            }
            #[inline]
            fn sub(&self, b: &Self) -> Self {
                use $($m)::+ as f;
                let mut o = f::$mont([0; $n]);
                f::$sub(&mut o, &f::$mont(self.0), &f::$mont(b.0));
                $name(o.0)
            }
            fn from_be(bytes: &[u8]) -> Self {
                use $($m)::+ as f;
                let le: [u8; $flen] = reversed(bytes);
                let mut t = [0 as $limb; $n];
                f::$from_bytes(&mut t, &le);
                let mut o = f::$mont([0; $n]);
                f::$to_mont(&mut o, &f::$nonmont(t));
                $name(o.0)
            }
            fn to_be(&self, out: &mut [u8]) {
                use $($m)::+ as f;
                let mut t = f::$nonmont([0; $n]);
                f::$from_mont(&mut t, &f::$mont(self.0));
                let mut le = [0u8; $flen];
                f::$to_bytes(&mut le, &t.0);
                for (i, b) in le.iter().enumerate() {
                    out[$flen - 1 - i] = *b;
                }
                wipe(&mut le);
                wipe(&mut t.0);
            }
            #[inline]
            fn or_masked(&mut self, src: &Self, mask: u64) {
                let m = mask as $limb;
                for (d, s) in self.0.iter_mut().zip(src.0.iter()) {
                    *d |= *s & m;
                }
            }
            fn wipe(&mut self) {
                wipe(&mut self.0);
            }
        }
    };
}

macro_rules! solinas_field {
    ($name:ident, $limb:ty, $n:expr, $flen:expr, [$($m:ident)::+],
     $tight:ident, $loose:ident, $carry_mul:ident, $carry_square:ident, $carry:ident,
     $add:ident, $sub:ident, $to_bytes:ident, $from_bytes:ident) => {
        #[derive(Clone, Copy)]
        pub(crate) struct $name([$limb; $n]);

        impl Field for $name {
            const ZERO: Self = $name([0; $n]);
            fn one() -> Self {
                let mut o = [0 as $limb; $n];
                o[0] = 1;
                $name(o)
            }
            #[inline]
            fn mul(&self, b: &Self) -> Self {
                use $($m)::+ as f;
                let mut o = f::$tight([0; $n]);
                // tight bounds are within the loose bounds the function accepts
                f::$carry_mul(&mut o, &f::$loose(self.0), &f::$loose(b.0));
                $name(o.0)
            }
            #[inline]
            fn sqr(&self) -> Self {
                use $($m)::+ as f;
                let mut o = f::$tight([0; $n]);
                f::$carry_square(&mut o, &f::$loose(self.0));
                $name(o.0)
            }
            #[inline]
            fn add(&self, b: &Self) -> Self {
                use $($m)::+ as f;
                let mut l = f::$loose([0; $n]);
                f::$add(&mut l, &f::$tight(self.0), &f::$tight(b.0));
                let mut o = f::$tight([0; $n]);
                f::$carry(&mut o, &l);
                $name(o.0)
            }
            #[inline]
            fn sub(&self, b: &Self) -> Self {
                use $($m)::+ as f;
                let mut l = f::$loose([0; $n]);
                f::$sub(&mut l, &f::$tight(self.0), &f::$tight(b.0));
                let mut o = f::$tight([0; $n]);
                f::$carry(&mut o, &l);
                $name(o.0)
            }
            fn from_be(bytes: &[u8]) -> Self {
                use $($m)::+ as f;
                // value < p < 2^521: the first big-endian byte is 0 or 1, the fiat input bound
                let le: [u8; $flen] = reversed(bytes);
                let mut o = f::$tight([0; $n]);
                f::$from_bytes(&mut o, &le);
                $name(o.0)
            }
            fn to_be(&self, out: &mut [u8]) {
                use $($m)::+ as f;
                let mut le = [0u8; $flen];
                f::$to_bytes(&mut le, &f::$tight(self.0));
                for (i, b) in le.iter().enumerate() {
                    out[$flen - 1 - i] = *b;
                }
                wipe(&mut le);
            }
            #[inline]
            fn or_masked(&mut self, src: &Self, mask: u64) {
                let m = mask as $limb;
                for (d, s) in self.0.iter_mut().zip(src.0.iter()) {
                    *d |= *s & m;
                }
            }
            fn wipe(&mut self) {
                wipe(&mut self.0);
            }
        }
    };
}

mont_field!(P256F64, u64, 4, 32, [crate::fiat::p256_64],
    fiat_p256_montgomery_domain_field_element, fiat_p256_non_montgomery_domain_field_element,
    fiat_p256_mul, fiat_p256_square, fiat_p256_add, fiat_p256_sub, fiat_p256_to_montgomery,
    fiat_p256_from_montgomery, fiat_p256_to_bytes, fiat_p256_from_bytes, fiat_p256_set_one);
mont_field!(P256F32, u32, 8, 32, [crate::fiat::p256_32],
    fiat_p256_montgomery_domain_field_element, fiat_p256_non_montgomery_domain_field_element,
    fiat_p256_mul, fiat_p256_square, fiat_p256_add, fiat_p256_sub, fiat_p256_to_montgomery,
    fiat_p256_from_montgomery, fiat_p256_to_bytes, fiat_p256_from_bytes, fiat_p256_set_one);
mont_field!(P384F64, u64, 6, 48, [crate::fiat::p384_64],
    fiat_p384_montgomery_domain_field_element, fiat_p384_non_montgomery_domain_field_element,
    fiat_p384_mul, fiat_p384_square, fiat_p384_add, fiat_p384_sub, fiat_p384_to_montgomery,
    fiat_p384_from_montgomery, fiat_p384_to_bytes, fiat_p384_from_bytes, fiat_p384_set_one);
mont_field!(P384F32, u32, 12, 48, [crate::fiat::p384_32],
    fiat_p384_montgomery_domain_field_element, fiat_p384_non_montgomery_domain_field_element,
    fiat_p384_mul, fiat_p384_square, fiat_p384_add, fiat_p384_sub, fiat_p384_to_montgomery,
    fiat_p384_from_montgomery, fiat_p384_to_bytes, fiat_p384_from_bytes, fiat_p384_set_one);
solinas_field!(P521F64, u64, 9, 66, [crate::fiat::p521_64],
    fiat_p521_tight_field_element, fiat_p521_loose_field_element, fiat_p521_carry_mul,
    fiat_p521_carry_square, fiat_p521_carry, fiat_p521_add, fiat_p521_sub, fiat_p521_to_bytes,
    fiat_p521_from_bytes);
solinas_field!(P521F32, u32, 19, 66, [crate::fiat::p521_32],
    fiat_p521_tight_field_element, fiat_p521_loose_field_element, fiat_p521_carry_mul,
    fiat_p521_carry_square, fiat_p521_carry, fiat_p521_add, fiat_p521_sub, fiat_p521_to_bytes,
    fiat_p521_from_bytes);
