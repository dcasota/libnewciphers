//! Differential tests of the mp layer against the C reference library.
//!
//! `tests/data/mp_<variant>.txt` was produced by the C harness `tests/data/mp_harness.c.txt` linked
//! against the C reference build of the same level (flags as in the library build: RADIX_64,
//! NDEBUG, REF, no NC_SQISIGN_VT_MODEXP), run as `harness <ncases>`. The harness draws its
//! inputs from a xorshift generator, seeds the NIST CTR-DRBG / SQIsign PRNG with a fixed seed,
//! runs one randomly chosen group of mp functions per case and prints `<op> <hash>` where the
//! hash is an FNV-style hash over every result (return values, `bitlen` and the
//! `NLIMBS(bitlen)` meaningful limbs of every output). `one_case` below is a line-by-line
//! mirror of the C `one_case`; the test recomputes every hash.

use super::super::params::{IBZ_NLIMBS, VARIANT};
use super::*;
use crate::prng::{prng_seed, PrngDomain, DS_RESPONSE_DOMAIN};

const CAP: i32 = (IBZ_NLIMBS as i32) * 64;
const N: i32 = IBZ_NLIMBS as i32;

fn nlz(b: i32) -> usize {
    ((b + 63) / 64) as usize
}

fn imin(a: i32, b: i32) -> i32 {
    if a < b {
        a
    } else {
        b
    }
}

fn imax(a: i32, b: i32) -> i32 {
    if a > b {
        a
    } else {
        b
    }
}

struct T {
    s: u64,
    h: u64,
    trace: bool,
    dom: PrngDomain,
}

fn z() -> Ibz {
    Ibz {
        bitlen: 1,
        limbs: [0; IBZ_NLIMBS],
    }
}

impl T {
    fn rng(&mut self) -> u64 {
        self.s ^= self.s << 13;
        self.s ^= self.s >> 7;
        self.s ^= self.s << 17;
        self.s.wrapping_mul(0x2545F4914F6CDD1D)
    }

    fn rnd(&mut self, n: i32) -> i32 {
        (self.rng() % (n as u64)) as i32
    }

    fn hw(&mut self, w: u64) {
        self.h = (self.h ^ w).wrapping_mul(0x100000001b3);
        if self.trace {
            println!("  hw {:016x}", w);
        }
    }

    fn hs(&mut self, v: i32) {
        self.hw(v as i64 as u64);
    }

    fn hi(&mut self, x: &Ibz) {
        self.hw(x.bitlen as i64 as u64);
        for i in 0..nlz(x.bitlen) {
            self.hw(x.limbs[i]);
        }
    }

    fn gen(&mut self, x: &mut Ibz, maxbits: i32, nonneg: bool) {
        let kind = self.rnd(16);
        let nbits = 1 + self.rnd(maxbits);
        let mut mag = [0u64; IBZ_NLIMBS];
        if kind == 0 {
        } else if kind == 1 {
            mag[0] = 1;
        } else if kind == 2 {
            mag[((nbits - 1) / 64) as usize] = 1u64 << ((nbits - 1) % 64);
        } else {
            for i in 0..nlz(nbits) {
                mag[i] = if kind == 3 { !0u64 } else { self.rng() };
            }
            if nbits % 64 != 0 {
                mag[nlz(nbits) - 1] &= (1u64 << (nbits % 64)) - 1;
            }
        }
        let s = self.rnd(8);
        let mut slack = 0;
        if s == 3 {
            slack = 1;
        } else if s == 4 {
            slack = self.rnd(64);
        } else if s == 5 {
            slack = 64;
        } else if s == 6 {
            slack = self.rnd(200);
        }
        let bitlen = imin(nbits + 1 + slack, CAP);
        let mut neg = self.rnd(2) != 0;
        if nonneg {
            neg = false;
        }
        let garbage = self.rnd(2) != 0;
        for i in 0..IBZ_NLIMBS {
            x.limbs[i] = if garbage { self.rng() } else { 0 };
        }
        let n = nlz(bitlen);
        let mut carry = 1u64;
        for i in 0..n {
            let mut w = mag[i];
            if neg {
                w = (!w).wrapping_add(carry);
                carry = if carry != 0 && w == 0 { 1 } else { 0 };
            }
            x.limbs[i] = w;
        }
        x.bitlen = bitlen;
    }

    fn mb(&mut self) -> i32 {
        match self.rnd(8) {
            0 => 8,
            1 => 64,
            2 => 130,
            3 => 300,
            4 => 600,
            5 => CAP / 2,
            6 => CAP - 1,
            _ => CAP - 70,
        }
    }

    fn mbg(&mut self) -> i32 {
        match self.rnd(7) {
            0 => 8,
            1 => 64,
            2 => 130,
            3 => 300,
            4 => 600,
            5 => CAP / 2 - 340,
            _ => CAP - 700,
        }
    }

    fn mbp(&mut self) -> i32 {
        match self.rnd(8) {
            0 => 8,
            1 => 64,
            2 | 3 => 130,
            4 | 5 => 300,
            6 => 600,
            _ => CAP - 300,
        }
    }
}

fn to_spint(a: &mut Spint, x: &Ibz) {
    for i in 0..MODQLIMBS {
        let mut v = 0u64;
        for k in 0..61 {
            let bit = (i * 61 + k) as i32;
            if bit < x.bitlen {
                v |= ((x.limbs[(bit / 64) as usize] >> (bit % 64)) & 1) << k;
            }
        }
        a[i] = v;
    }
}

const WEIGHTS: [i32; 28] = [
    3, 4, 2, 3, 8, 6, 8, 5, 8, 2, 2, 4, 6, 3, 2, 3, 2, 3, 1, 4, 4, 4, 4, 2, 2, 2, 4, 3,
];

fn one_case(t_: &mut T, op: i32) {
    let mut a = z();
    let mut b = z();
    let mut c = z();
    let mut d = z();
    let mut e = z();
    let mut f = z();
    let mut g = z();
    let mut t = z();
    match op {
        0 => {
            let x = t_.rng() as i64;
            let bl = t_.rnd(33);
            ibz_set(&mut a, x, bl);
            t_.hi(&a);
            ibz_init(&mut b);
            t_.hi(&b);
            assert_eq!(Ibz::default().bitlen, b.bitlen);
            assert_eq!(Ibz::default().limbs[0], b.limbs[0]);
            t_.hi(&ibz_const_zero());
            t_.hi(&ibz_const_one());
            t_.hi(&ibz_const_two());
            t_.hi(&ibz_const_three());
        }
        1 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            ibz_copy(&mut b, &a);
            t_.hi(&b);
            let nb = t_.rnd(CAP + 1);
            ibz_set_bound(&mut b, nb);
            t_.hi(&b);
            c = a;
            let nb = t_.rnd(CAP + 1);
            ibz_set_bound_ct(&mut c, nb);
            t_.hi(&c);
            t_.hs(ibz_get_bound(&c));
            t_.hs(ibz_get(&a));
        }
        2 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let m = t_.mb();
            t_.gen(&mut b, m, false);
            ibz_swap(&mut a, &mut b);
            t_.hi(&a);
            t_.hi(&b);
            let m = if t_.rnd(2) != 0 { !0u64 } else { 0 };
            ibz_cswap(&mut a, &mut b, m);
            t_.hi(&a);
            t_.hi(&b);
        }
        3 => {
            let mut dg = [0u64; IBZ_NLIMBS];
            let mut out = [0u64; IBZ_NLIMBS + 2];
            for i in 0..IBZ_NLIMBS {
                dg[i] = t_.rng();
            }
            let bl = t_.rnd(CAP);
            ibz_copy_bits(&mut a, &dg, bl);
            t_.hi(&a);
            let nw = t_.rnd(N);
            ibz_copy_digits(&mut b, &dg, nw);
            t_.hi(&b);
            let m = t_.mb();
            t_.gen(&mut c, m, true);
            let nwo = imin(nlz(ibz_bitsize(&c)) as i32 + t_.rnd(4), N + 2);
            for i in 0..IBZ_NLIMBS + 2 {
                out[i] = 0x5555;
            }
            ibz_to_digits_n(&mut out, nwo, &c);
            for i in 0..IBZ_NLIMBS + 2 {
                t_.hw(out[i]);
            }
            for i in 0..IBZ_NLIMBS + 2 {
                out[i] = 0;
            }
            ibz_to_digits(&mut out, &c);
            for i in 0..IBZ_NLIMBS + 2 {
                t_.hw(out[i]);
            }
        }
        4 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let m = t_.mb();
            t_.gen(&mut b, m, false);
            ibz_add(&mut c, &a, &b);
            t_.hi(&c);
            ibz_sub(&mut d, &a, &b);
            t_.hi(&d);
            ibz_neg(&mut e, &a);
            t_.hi(&e);
            ibz_abs(&mut f, &b);
            t_.hi(&f);
            let m = if t_.rnd(2) != 0 { !0u64 } else { 0 };
            ibz_cneg(&mut g, &a, m);
            t_.hi(&g);
        }
        5 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let m = t_.mb();
            t_.gen(&mut b, m, false);
            ibz_mul(&mut c, &a, &b);
            t_.hi(&c);
        }
        6 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let m = t_.mb();
            t_.gen(&mut b, m, false);
            if ibz_is_zero(&b) != 0 {
                ibz_set(&mut b, 1, 2);
            }
            if t_.rnd(4) == 0 {
                t_.gen(&mut t, 130, false);
                ibz_mul(&mut a, &t, &b);
            }
            ibz_div(&mut c, &mut d, &a, &b);
            t_.hi(&c);
            t_.hi(&d);
            ibz_mod(&mut e, &a, &b);
            t_.hi(&e);
            t_.hs(ibz_divides(&a, &b));
        }
        7 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let ex = imin(t_.rnd(a.bitlen + 70), CAP);
            ibz_div_2exp(&mut b, &a, ex as u32);
            t_.hi(&b);
            let ex = t_.rnd(CAP + 1);
            ibz_mul_2exp(&mut c, &a, ex as u32);
            t_.hi(&c);
            let ex = t_.rnd(CAP - 1);
            ibz_mod2exp(&mut d, &a, ex as u32);
            t_.hi(&d);
            t_.hs(ibz_two_adic(&a));
        }
        8 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let m = t_.mb();
            t_.gen(&mut b, m, false);
            if t_.rnd(3) == 0 {
                b = a;
                let nb = imin(a.bitlen + t_.rnd(130), CAP);
                ibz_set_bound(&mut b, nb);
            }
            t_.hs(ibz_cmp(&a, &b));
            let mut y = t_.rng() as u32 as i32;
            if y == i32::MIN {
                y = 0;
            }
            if t_.rnd(4) == 0 {
                y = ibz_get(&a);
            }
            if y == i32::MIN {
                y = 0;
            }
            t_.hs(ibz_cmp_int32(&a, y));
            t_.hs(ibz_is_zero(&a));
            t_.hs(ibz_is_one(&a));
            t_.hs(ibz_is_positive(&a));
            t_.hs(ibz_is_even(&a));
            t_.hs(ibz_is_odd(&a));
            t_.hs(ibz_bitsize(&a));
            t_.hs(ibz_bitsize_ct(&a));
            t_.hs(ibz_size_in_base(&a, 2));
            t_.hs(ibz_size_in_base(&a, 16));
            t_.hs(ibz_size_in_base(&a, 10));
            t_.hs(ibz_size_in_base(&a, 256));
            t_.hs(ibz_size_in_base(&a, 3));
            t_.hw(ibz_ct_lt_mask(&a, &b));
            t_.hw(ibz_ct_nonzero_mask(&a));
            let off = t_.rnd(a.bitlen);
            t_.hw(ibz_extract_u64(&a, off));
            t_.hw(ibz_extract_i64(&a, off) as u64);
        }
        9 => {
            let m = 1 + t_.rnd(64);
            t_.gen(&mut a, m, false);
            let ex = t_.rnd(40);
            ibz_pow(&mut c, &a, ex as u32, 6);
            t_.hi(&c);
        }
        10 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let dd = (t_.rng() & 0xffff_ffff) | 1;
            t_.hw(ibz_mod_ui(&a, dd));
        }
        11 => {
            let m = t_.mb();
            t_.gen(&mut a, m, true);
            if t_.rnd(3) == 0 {
                t_.gen(&mut b, CAP / 2 - 1, true);
                ibz_mul(&mut a, &b, &b);
                if t_.rnd(2) != 0 && ibz_is_zero(&a) == 0 {
                    t = a;
                    ibz_sub(&mut a, &t, &ibz_const_one());
                }
            }
            ibz_sqrt_floor(&mut c, &a);
            t_.hi(&c);
        }
        12 => {
            let m = t_.mbg();
            t_.gen(&mut a, m, false);
            let m = t_.mbg();
            t_.gen(&mut b, m, false);
            let r = t_.rnd(4);
            if r == 0 {
                let m = 1 + t_.rnd(200);
                t_.gen(&mut t, m, false);
                c = a;
                ibz_mul(&mut a, &c, &t);
                c = b;
                ibz_mul(&mut b, &c, &t);
            } else if r == 1 {
                b = a;
            }
            c = z();
            ibz_gcd(&mut c, &a, &b);
            t_.hi(&c);
            ibz_xgcd(&mut d, &mut e, &mut f, &a, &b);
            t_.hi(&d);
            t_.hi(&e);
            t_.hi(&f);
            ibz_abs(&mut t, &b);
            if ibz_is_zero(&t) != 0 {
                ibz_set(&mut t, 1, 2);
            }
            let ret = ibz_invmod(&mut g, &a, &t);
            t_.hs(ret);
            t_.hi(&g);
        }
        13 => {
            let m = t_.mbg();
            t_.gen(&mut a, m, false);
            let ex = t_.rnd(600);
            let ret = ibz_invmod_2e(&mut b, &a, ex);
            t_.hs(ret);
            t_.hi(&b);
            let m = t_.mbg();
            t_.gen(&mut c, m, false);
            let m = t_.mbg();
            t_.gen(&mut d, m, false);
            let m = t_.mbg();
            t_.gen(&mut e, m, false);
            let m = t_.mbg();
            t_.gen(&mut f, m, false);
            let ex = 1 + t_.rnd(500);
            let ret = ibz_invmat(&mut c, &mut d, &mut e, &mut f, ex);
            t_.hs(ret);
            t_.hi(&c);
            t_.hi(&d);
            t_.hi(&e);
            t_.hi(&f);
        }
        14 => {
            let m = t_.rnd(5);
            let bits = match m {
                0 => 8,
                1 => 64,
                2 => 130,
                3 => 300,
                _ => CAP / 2 - 280,
            };
            loop {
                t_.gen(&mut a, bits, true);
                if ibz_is_zero(&a) != 0 || ibz_is_one(&a) != 0 {
                    ibz_set(&mut a, 3, 3);
                }
                t_.gen(&mut b, bits, true);
                if ibz_is_zero(&b) != 0 || ibz_is_one(&b) != 0 {
                    ibz_set(&mut b, 5, 4);
                }
                ibz_gcd(&mut g, &a, &b);
                if ibz_is_one(&g) != 0 {
                    break;
                }
            }
            let m = t_.mb();
            t_.gen(&mut t, m, false);
            ibz_mod(&mut c, &t, &a);
            let m = t_.mb();
            t_.gen(&mut t, m, false);
            ibz_mod(&mut d, &t, &b);
            ibz_crt(&mut e, &c, &d, &a, &b);
            t_.hi(&e);
        }
        15 => {
            let m = t_.mbg();
            t_.gen(&mut a, m, true);
            a.limbs[0] |= 1;
            let m = t_.mb();
            t_.gen(&mut t, m, true);
            ibz_mod(&mut b, &t, &a);
            ibz_gcd(&mut g, &b, &a);
            t_.hi(&g);
            if ibz_is_zero(&b) != 0 || ibz_is_one(&g) != 0 {
                t_.hs(ibz_legendre(&b, &a));
            }
        }
        16 => {
            let m = t_.mbp();
            t_.gen(&mut a, m, true);
            a.limbs[0] |= 1;
            let m = t_.mb();
            t_.gen(&mut t, m, true);
            ibz_mod(&mut b, &t, &a);
            let m = t_.mb();
            t_.gen(&mut t, m, true);
            ibz_mod(&mut c, &t, &a);
            ibz_pow_mod(&mut d, &b, &c, &a);
            t_.hi(&d);
        }
        17 => {
            let m = t_.rnd(8);
            let bits = match m {
                0 => 8,
                1 => 11,
                2 => 30,
                3 => 40,
                4 => 64,
                5 => 130,
                6 => 300,
                _ => 600,
            };
            let nn = t_.rnd(8) != 0;
            t_.gen(&mut a, bits, nn);
            if t_.rnd(4) != 0 {
                a.limbs[0] |= 1;
            }
            let reps = if t_.rnd(2) != 0 { 1 } else { 30 };
            t_.hs(ibz_probab_prime(&a, reps));
            t_.gen(&mut b, bits, true);
            b.limbs[0] = (b.limbs[0] & !3u64) | 1;
            let ret = ibz_sqrt_m1_mod_verified(&mut c, &b);
            t_.hs(ret);
            if ret != 0 {
                t_.hi(&c);
            }
        }
        18 => {
            let m = t_.rnd(6);
            let bits = match m {
                0 => 20,
                1 => 40,
                2 => 64,
                3 => 130,
                4 => 260,
                _ => 500,
            };
            let reps = if t_.rnd(2) != 0 { 1 } else { 30 };
            t_.gen(&mut a, bits, true);
            a.limbs[0] |= 1;
            ibz_set(&mut t, 2, 3);
            loop {
                let pr = ibz_probab_prime(&a, reps);
                t_.hs(pr);
                if pr != 0 {
                    break;
                }
                b = a;
                ibz_add(&mut a, &b, &t);
            }
            t_.hi(&a);
            if ibz_cmp_int32(&a, 7) < 0 {
                return;
            }
            for _ in 0..3 {
                let m = t_.mb();
                t_.gen(&mut t, m, true);
                ibz_mod(&mut b, &t, &a);
                t_.hs(ibz_legendre(&b, &a));
                c = z();
                let ret = ibz_sqrt_mod_p(&mut c, &b, &a);
                t_.hs(ret);
                if ret != 0 {
                    t_.hi(&c);
                }
            }
            let m = t_.mb();
            t_.gen(&mut t, m, true);
            ibz_mod(&mut b, &t, &a);
            let m = t_.mb();
            t_.gen(&mut t, m, true);
            ibz_mod(&mut c, &t, &a);
            ibz_pow_mod(&mut d, &b, &c, &a);
            t_.hi(&d);
            if (a.limbs[0] & 3) == 1 {
                ibz_sqrt_m1_mod(&mut e, &a);
                t_.hi(&e);
                let ret = ibz_sqrt_m1_mod_verified(&mut f, &a);
                t_.hs(ret);
                if ret != 0 {
                    t_.hi(&f);
                }
            }
            // direct modqx tests
            {
                let mut pp = [0u64; MODQLIMBS];
                let mut two_p = [0u64; MODQLIMBS];
                let mut one = [0u64; MODQLIMBS];
                let mut xm = [0u64; MODQLIMBS];
                let mut ee = [0u64; MODQLIMBS];
                let mut s = [0u64; MODQLIMBS];
                let mut tm = [0u64; MODQLIMBS];
                let mut r = [0u64; MODQLIMBS];
                let numwords = (a.bitlen + MODQRADIX + 1) / MODQRADIX;
                let nw = numwords as usize;
                to_spint(&mut pp, &a);
                modqx_modcpy(&pp, &mut two_p, numwords);
                modqx_modshl(1, &mut two_p, numwords);
                let ndash = modqx_getndash(pp[0]);
                t_.hw(ndash);
                modqx_modone(&mut one, &two_p, numwords);
                to_spint(&mut xm, &b);
                let cp = xm;
                modqx_nresx(&cp, &mut xm, &two_p, numwords);
                to_spint(&mut ee, &c);
                modqx_modxpowe(&pp, &one, ndash, &xm, &ee, &mut s, numwords);
                for i in 0..nw {
                    t_.hw(s[i]);
                }
                let cp = s;
                modqx_redc(&cp, &mut s, &pp, ndash, numwords);
                for i in 0..nw {
                    t_.hw(s[i]);
                }
                to_spint(&mut tm, &d);
                let cp = tm;
                modqx_nresx(&cp, &mut tm, &two_p, numwords);
                let ret = modqx_modcipolla(&xm, &tm, &mut r, &pp, &two_p, &one, ndash, numwords);
                t_.hs(ret);
                for i in 0..nw {
                    t_.hw(r[i]);
                }
                modqx_modsub(&xm, &tm, &mut s, &two_p, numwords);
                for i in 0..nw {
                    t_.hw(s[i]);
                }
                t_.hs(modqx_modis0(&s, &pp, ndash, numwords));
                t_.hs(modqx_modcmp(&xm, &tm, &pp, ndash, numwords));
                t_.hs(modqx_modshr(3, &mut s, numwords));
                for i in 0..nw {
                    t_.hw(s[i]);
                }
            }
        }
        19 => {
            let bits = imin(t_.mb(), CAP - 270);
            t_.gen(&mut a, bits, false);
            t_.gen(&mut b, bits, false);
            if ibz_cmp(&a, &b) > 0 {
                ibz_swap(&mut a, &mut b);
            }
            let bl = imax(a.bitlen, b.bitlen);
            ibz_set_bound(&mut a, bl);
            ibz_set_bound(&mut b, bl);
            let ret = if t_.rnd(2) != 0 {
                ibz_rand_interval(&mut c, &a, &b)
            } else {
                ibz_rand_interval_with_domain(&mut c, &a, &b, &mut t_.dom)
            };
            t_.hs(ret);
            t_.hi(&c);
            let mut mm = (t_.rng() >> 34) as i32 + 1;
            if t_.rnd(2) != 0 {
                mm = 1 + t_.rnd(1000);
            }
            let ret = if t_.rnd(2) != 0 {
                ibz_rand_interval_minm_m(&mut d, mm)
            } else {
                ibz_rand_interval_minm_m_with_domain(&mut d, mm, &mut t_.dom)
            };
            t_.hs(ret);
            t_.hi(&d);
        }
        20 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let m = t_.mb();
            t_.gen(&mut b, m, false);
            let rb = if t_.rnd(2) != 0 {
                imin(imax(a.bitlen, b.bitlen) + 1, CAP)
            } else {
                1 + t_.rnd(CAP)
            };
            ibz_add_and_set_bound(&mut c, &a, &b, rb);
            t_.hi(&c);
            let mut k = t_.rng() as u32 as i32;
            if k == i32::MIN {
                k = 1;
            }
            if t_.rnd(3) == 0 {
                k = t_.rnd(5) - 2;
            }
            let rb = if t_.rnd(2) != 0 {
                imin(a.bitlen + 32, CAP)
            } else {
                1 + t_.rnd(CAP)
            };
            ibz_mul_by_int_and_set_bound(&mut d, &a, k, rb);
            t_.hi(&d);
            let rb = if t_.rnd(2) != 0 {
                imin(imax(a.bitlen, 32) + 1, CAP)
            } else {
                1 + t_.rnd(CAP)
            };
            ibz_add_int_and_set_bound(&mut e, &a, k, rb);
            t_.hi(&e);
        }
        21 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let maxs = t_.rnd(CAP);
            let sh = t_.rnd(2 * maxs + 1) - maxs;
            let ob = 1 + t_.rnd(CAP);
            ibz_ct_shift(&mut c, &a, sh, maxs, ob);
            t_.hi(&c);
            let sh = t_.rnd(maxs + 1);
            let ob = 1 + t_.rnd(CAP);
            ibz_ct_shl(&mut d, &a, sh, maxs, ob);
            t_.hi(&d);
        }
        22 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let m = t_.mb();
            t_.gen(&mut b, m, false);
            let p = t_.rnd(a.bitlen + b.bitlen);
            let lim = imin(CAP, 64 * (nlz(a.bitlen) as i32 + nlz(b.bitlen) as i32 + 1));
            let ob = 1 + t_.rnd(lim);
            ibz_ct_highmul_p(&mut c, &a, &b, p, ob);
            t_.hi(&c);
            let maxs = t_.rnd(CAP);
            let sh = t_.rnd(2 * maxs + 1) - maxs;
            let ob = 1 + t_.rnd(lim);
            ibz_ct_highmul_s(&mut d, &a, &b, sh, maxs, ob);
            t_.hi(&d);
        }
        23 => {
            let m = imin(t_.mb(), CAP - 270);
            t_.gen(&mut a, m, true);
            if ibz_is_zero(&a) != 0 {
                ibz_set(&mut a, 1, 2);
            }
            let p = 64 + t_.rnd(CAP - 140);
            let nr = t_.rnd(7);
            let mut so = 0i32;
            ibz_ct_fp_recip(&mut c, &mut so, &a, p, nr);
            t_.hs(so);
            t_.hi(&c);
        }
        24 => {
            let m = t_.mb();
            t_.gen(&mut a, m, false);
            let pl = t_.rnd(N - 1);
            let nq = 1 + t_.rnd(N - pl);
            ibz_ct_round_shift_limb(&mut c, &a, pl * 64, nq * 64);
            t_.hi(&c);
        }
        25 => {
            let mut buf = String::new();
            let m = 1 + t_.rnd(700);
            t_.gen(&mut a, m, false);
            let ret = ibz_convert_to_str(&a, &mut buf, 16);
            t_.hs(ret);
            for ch in buf.bytes() {
                t_.hw(ch as u64);
            }
            let ret = ibz_set_from_str(&mut b, &buf, 16);
            t_.hs(ret);
            t_.hi(&b);
            let ret = ibz_convert_to_str(&a, &mut buf, 10);
            t_.hs(ret);
            for ch in buf.bytes() {
                t_.hw(ch as u64);
            }
            let ret = ibz_set_from_str(&mut c, &buf, 10);
            t_.hs(ret);
            t_.hi(&c);
        }
        26 => {
            // structured limb patterns (stress the quotient-digit corrections of the divisions)
            for q in 0..2 {
                let mut v = z();
                let n = 1 + t_.rnd(N - 2);
                for i in 0..n as usize {
                    let k = t_.rnd(6);
                    let mut w = 0u64;
                    if k == 1 {
                        w = 1;
                    } else if k == 2 {
                        w = !0u64;
                    } else if k == 3 {
                        w = 1u64 << 63;
                    } else if k == 4 {
                        w = !0u64 << 32;
                    } else if k == 5 {
                        w = t_.rng();
                    }
                    v.limbs[i] = w;
                }
                v.bitlen = n * 64 + 1 + t_.rnd(64);
                if t_.rnd(2) != 0 {
                    t = v;
                    ibz_neg(&mut v, &t);
                }
                if q == 0 {
                    a = v;
                } else {
                    b = v;
                }
            }
            if ibz_is_zero(&b) != 0 {
                ibz_set(&mut b, 1, 2);
            }
            ibz_div(&mut c, &mut d, &a, &b);
            t_.hi(&c);
            t_.hi(&d);
            ibz_mod(&mut e, &a, &b);
            t_.hi(&e);
            ibz_gcd(&mut f, &a, &b);
            t_.hi(&f);
            c = z();
            d = z();
            e = z();
            ibz_xgcd(&mut c, &mut d, &mut e, &a, &b);
            t_.hi(&c);
            t_.hi(&d);
            t_.hi(&e);
            ibz_abs(&mut t, &b);
            let ret = ibz_invmod(&mut g, &a, &t);
            t_.hs(ret);
            t_.hi(&g);
            ibz_abs(&mut t, &a);
            c = z();
            ibz_sqrt_floor(&mut c, &t);
            t_.hi(&c);
        }
        27 => {
            let mut x = t_.rng();
            let mut y = t_.rng();
            if t_.rnd(4) == 0 {
                x >>= t_.rnd(64);
            }
            if t_.rnd(4) == 0 {
                y >>= t_.rnd(64);
            }
            let sr = t_.rnd(130);
            t_.hw(ct_isqrt_32(x as u32));
            t_.hw(ct_mul_high_halves(x as i64, y as i64) as u64);
            t_.hw(ct_mul_high(x as i64, y as i64) as u64);
            t_.hw(ct_sqr_high_halves(x as i64));
            t_.hw(ct_sqr_high(x as i64));
            t_.hw(ct_div_unsigned_nonzero(x, y | 1));
            t_.hw(ct_div_unsigned_nonzero(x, (y >> 1) + 1));
            t_.hw(ct_abs64(x as i64));
            t_.hw(ct_shr_sat64(x, sr as u32));
            t_.hs(ct_max0(x as i32));
            t_.hw(ct_mask(x & 1));
            t_.hw(ct_mask(x));
            t_.hs(ct_select32(
                (x & 1) as i32,
                (x >> 8) as i32,
                (y >> 8) as i32,
            ));
            t_.hs(ct_max(x as i32, y as i32));
            t_.hs(ct_min(x as i32, y as i32));
            t_.hw(ct_select_u32((x & 1) as u32, (x >> 8) as u32, (y >> 8) as u32) as u64);
            t_.hw(ct_select_u64(x & 1, x, y));
            t_.hw(ct_max_u32(x as u32, y as u32) as u64);
            t_.hw(ct_min_u32(x as u32, y as u32) as u64);
            t_.hw(ct_max_u64(x, y));
            t_.hw(ct_limb_bit_length(x) as u64);
            t_.hw(ct_is_digit_lessthan(x, y) as u64);
            t_.hw(ct_is_u64_lessthan(y, x) as u64);
            t_.hw(ct_is_digit_nonzero(x) as u64);
            t_.hw(ct_is_digit_zero(x >> 63) as u64);
            let mut av = 0u64;
            let mut sg = 0u64;
            ct_abs_sign_i64(x as i64, &mut av, &mut sg);
            t_.hw(av);
            t_.hw(sg);
            let mut i1 = x as i32;
            let mut i2 = y as i32;
            ct_negate_mask_i32_inplace(0u32.wrapping_sub((y & 1) as u32), &mut i1);
            t_.hs(i1);
            ct_swap_i32(0u32.wrapping_sub(((y >> 1) & 1) as u32), &mut i1, &mut i2);
            t_.hs(i1);
            t_.hs(i2);
            let mut u1 = x;
            let mut u2 = y;
            ct_swap_u64(0u64.wrapping_sub((y >> 2) & 1), &mut u1, &mut u2);
            t_.hw(u1);
            t_.hw(u2);
            let mut s1 = x as i64;
            let mut s2 = y as i64;
            ct_swap_i64(0u64.wrapping_sub((y >> 3) & 1), &mut s1, &mut s2);
            t_.hw(s1 as u64);
            t_.hw(s2 as u64);
        }
        _ => {}
    }
}

#[test]
fn mp_differential_vs_c() {
    let path = format!(
        "{}/tests/data/mp_{}.txt",
        env!("CARGO_MANIFEST_DIR"),
        VARIANT
    );
    let text = std::fs::read_to_string(&path).expect("vector file");
    let trace: i64 = std::env::var("MP_TRACE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(-1);

    let mut seed = [0u8; 48];
    for i in 0..48 {
        seed[i] = (i * 7 + 1) as u8;
    }
    nc_common::set_randombytes_nist_drbg(&seed);
    prng_seed().expect("prng_seed");
    let mut t_ = T {
        s: 0x9E3779B97F4A7C15,
        h: 0,
        trace: false,
        dom: PrngDomain::unseeded(),
    };
    assert_eq!(t_.dom.seed(DS_RESPONSE_DOMAIN), 0);

    let total: i32 = WEIGHTS.iter().sum();
    let mut ncases = 0usize;
    let mut per_op = [0usize; 28];
    for (n, line) in text.lines().enumerate() {
        let mut it = line.split_whitespace();
        let c_op = i32::from_str_radix(it.next().unwrap(), 16).unwrap();
        let c_hash = u64::from_str_radix(it.next().unwrap(), 16).unwrap();

        let mut r = t_.rnd(total);
        let mut op = 0usize;
        while r >= WEIGHTS[op] {
            r -= WEIGHTS[op];
            op += 1;
        }
        t_.h = 0xcbf29ce484222325;
        t_.trace = n as i64 == trace;
        one_case(&mut t_, op as i32);
        assert_eq!(op as i32, c_op, "case {}: op stream out of sync", n);
        assert_eq!(
            t_.h, c_hash,
            "case {} (op {}): result differs from C",
            n, op
        );
        ncases += 1;
        per_op[op] += 1;
    }
    crate::prng::prng_clear();
    nc_common::set_randombytes_hook(None);
    assert!(ncases >= 1000, "vector file too short");
    for (op, &cnt) in per_op.iter().enumerate() {
        assert!(WEIGHTS[op] == 0 || cnt > 0, "op {} not covered", op);
    }
}

#[test]
fn mp_constants_and_from_words() {
    let mut w = [0u64; IBZ_NLIMBS + 1];
    w[0] = 3;
    w[1] = 2;
    let x = Ibz::from_words(&w);
    assert_eq!(ibz_cmp(&x, &ibz_const_two()), 0);
    assert_eq!(x.bitlen, 3);
    assert_eq!(Ibz::default().bitlen, 1);
    assert_eq!(ibz_is_zero(&Ibz::default()), -1);
    assert_eq!(NLIMBS(65), 2);
    assert_eq!(LIMB_ALIGN(65), 128);
    assert_eq!(MAXB(3, 7), 7);
    assert_eq!(LOG2(1024), 10);
    assert_eq!(IBZ_MAX_BITS, CAP);
}

#[test]
fn mp_string_edge_cases() {
    let mut x = z();
    assert_eq!(ibz_set_from_str(&mut x, "", 16), 0);
    assert_eq!(ibz_set_from_str(&mut x, "-", 10), 0);
    assert_eq!(ibz_set_from_str(&mut x, "12g", 16), 0);
    assert_eq!(ibz_set_from_str(&mut x, "12a", 10), 0);
    assert_eq!(ibz_set_from_str(&mut x, "ff", 7), 0);
    assert_eq!(ibz_set_from_str(&mut x, "+FF", 16), -1);
    assert_eq!(ibz_cmp_int32(&x, 255), 0);
    assert_eq!(x.bitlen, 9);
    assert_eq!(ibz_set_from_str(&mut x, "-255", 10), -1);
    assert_eq!(ibz_cmp_int32(&x, -255), 0);
    let mut s = String::new();
    assert_eq!(ibz_convert_to_str(&x, &mut s, 10), -1);
    assert_eq!(s, "-255");
    assert_eq!(ibz_convert_to_str(&x, &mut s, 16), -1);
    assert_eq!(s, "-ff");
    assert_eq!(ibz_convert_to_str(&x, &mut s, 2), 0);
    assert_eq!(ibz_convert_to_str(&ibz_const_zero(), &mut s, 10), -1);
    assert_eq!(s, "0");
    // the hex constants of the level parse (used by the quaternion layer)
    assert_eq!(
        ibz_set_from_str(&mut x, super::super::params::QUAT_SQRT_P_HEX, 16),
        -1
    );
    assert_eq!(ibz_convert_to_str(&x, &mut s, 16), -1);
    assert_eq!(s, super::super::params::QUAT_SQRT_P_HEX);
}

/// The fail-closed checks of the big-integer layer (`ibz_fault_*`): violated preconditions set the sticky
/// flag and return a defined value instead of wrapping, panicking, dividing by zero or looping forever;
/// in-range operations never set it.
#[test]
fn fault_flag() {
    let cap = CAP;
    let mut big = Ibz::default(); // 2^(cap-2): the largest power of two an Ibz can hold
    ibz_mul_2exp(&mut big, &IBZ_CONST_ONE, (cap - 2) as u32);
    let mut r = Ibz::default();
    let mut q = Ibz::default();

    // in range: no fault
    ibz_fault_clear();
    ibz_add(&mut r, &big, &IBZ_CONST_ONE);
    ibz_sub(&mut r, &big, &big);
    assert_ne!(ibz_is_zero(&r), 0);
    // a product whose bound is clamped but whose value fits
    let mut wide = Ibz::default();
    ibz_mul_2exp(&mut wide, &IBZ_CONST_ONE, (cap - 4) as u32);
    ibz_set_bound(&mut wide, cap);
    ibz_mul(&mut r, &wide, &IBZ_CONST_ONE);
    assert_eq!(ibz_cmp(&r, &wide), 0);
    let mut neg = Ibz::default();
    ibz_neg(&mut neg, &big);
    let mut neg1 = Ibz::default(); // -2^(cap-2) - 1
    ibz_sub(&mut neg1, &neg, &IBZ_CONST_ONE);
    ibz_add(&mut r, &big, &neg); // operands of opposite sign cannot wrap
    assert_ne!(ibz_is_zero(&r), 0);
    ibz_div(&mut q, &mut r, &big, &IBZ_CONST_THREE);
    ibz_mod(&mut r, &big, &IBZ_CONST_THREE);
    assert_eq!(ibz_legendre(&IBZ_CONST_TWO, &IBZ_CONST_THREE), -1);
    assert!(
        !ibz_fault_get(),
        "in-range operations must not set the fault flag"
    );

    // every violation sets it
    let check = |name: &str, f: &dyn Fn()| {
        ibz_fault_clear();
        f();
        assert!(ibz_fault_get(), "{name}: fault flag not set");
        ibz_fault_clear();
    };
    check("add wraps", &|| {
        let mut r = Ibz::default();
        ibz_add(&mut r, &big, &big);
    });
    check("sub wraps", &|| {
        let mut r = Ibz::default();
        ibz_sub(&mut r, &neg1, &big);
    });
    check("mul overflows", &|| {
        let mut r = Ibz::default();
        ibz_mul(&mut r, &big, &IBZ_CONST_TWO);
    });
    check("mul overflows (large operands)", &|| {
        let mut half = Ibz::default();
        ibz_mul_2exp(&mut half, &IBZ_CONST_ONE, (cap / 2) as u32);
        let mut r = Ibz::default();
        ibz_mul(&mut r, &half, &half);
    });
    check("shift overflows", &|| {
        let mut r = Ibz::default();
        ibz_mul_2exp(&mut r, &big, 1);
    });
    check("division by zero", &|| {
        let (mut q, mut r) = (Ibz::default(), Ibz::default());
        ibz_div(&mut q, &mut r, &big, &IBZ_CONST_ZERO);
        assert_ne!(ibz_is_zero(&q), 0);
    });
    check("reduction modulo zero", &|| {
        let mut r = Ibz::default();
        ibz_mod(&mut r, &big, &IBZ_CONST_ZERO);
        assert_ne!(ibz_is_zero(&r), 0);
    });
    check("copy_bits beyond the capacity", &|| {
        let mut r = Ibz::default();
        let src = [u64::MAX; IBZ_NLIMBS + 1];
        ibz_copy_bits(&mut r, &src, cap);
    });
    check("Jacobi symbol with an even modulus", &|| {
        let mut four = Ibz::default();
        ibz_set(&mut four, 4, 4);
        assert_eq!(ibz_legendre(&IBZ_CONST_THREE, &four), 0);
    });
    check("primality test of an oversized candidate", &|| {
        assert_eq!(ibz_probab_prime(&big, 64), 0);
    });
    check("inverse modulo 2^e with e beyond the capacity", &|| {
        let mut r = Ibz::default();
        assert_eq!(ibz_invmod_2e(&mut r, &IBZ_CONST_THREE, cap), 0);
    });
    check("square root of a negative number", &|| {
        let mut r = Ibz::default();
        ibz_sqrt_floor(&mut r, &neg);
    });
    check("modular exponentiation with an even modulus", &|| {
        let mut r = Ibz::default();
        let mut six = Ibz::default();
        ibz_set(&mut six, 6, 4);
        assert_eq!(ibz_sqrt_mod_p(&mut r, &IBZ_CONST_ONE, &six), 0); // 6 = 2 mod 4: returns 0, no fault
        ibz_pow_mod(&mut r, &IBZ_CONST_ONE, &IBZ_CONST_ONE, &six);
    });

    // gcd(a, p) != 1: the Jacobi symbol is 0 (upstream looped forever), and this is not a fault
    ibz_fault_clear();
    let mut nine = Ibz::default();
    ibz_set(&mut nine, 9, 5);
    let mut fifteen = Ibz::default();
    ibz_set(&mut fifteen, 15, 5);
    assert_eq!(ibz_legendre(&nine, &fifteen), 0);
    let mut six = Ibz::default();
    ibz_set(&mut six, 6, 4);
    assert_eq!(ibz_legendre(&six, &fifteen), 0);
    assert!(!ibz_fault_get());

    // sampling from an empty interval fails
    assert!(prng_seed().is_ok());
    let mut dom = PrngDomain::unseeded();
    assert_eq!(dom.seed(DS_RESPONSE_DOMAIN), 0);
    assert_eq!(
        ibz_rand_interval_with_domain(&mut r, &IBZ_CONST_THREE, &IBZ_CONST_ONE, &mut dom),
        0
    );
    assert!(ibz_fault_get());
    ibz_fault_clear();
    assert_eq!(
        ibz_rand_interval_with_domain(&mut r, &IBZ_CONST_ONE, &IBZ_CONST_THREE, &mut dom),
        -1
    );
    assert!(!ibz_fault_get());
    crate::prng::prng_clear();
}
