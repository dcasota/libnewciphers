//! BPSW probable-prime test and the small-prime helpers of qlapoty
//! (C: `mp/ref/include/primality_test.h`, RADIX_64; all functions are `static` in C).

use super::ibz::*;
use super::modqx::*;
use super::{Ibz, IBZ_CONST_ONE, IBZ_CONST_THREE, IBZ_CONST_TWO};

use super::super::params::IBZ_NLIMBS;

#[inline(always)]
fn num_limbs(bits: i32) -> i32 {
    (bits + 63) / 64
}

// Every small odd prime up to 1021.
static QLAPOTY_AGGRESSIVE_PRIMES: [u32; 171] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547,
    557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659,
    661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797,
    809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929,
    937, 941, 947, 953, 967, 971, 977, 983, 991, 997, 1009, 1013, 1019, 1021,
];

// These primes are used to find (a/n) = -1
static QLAPOTY_JACOBI_BASES: [u32; 34] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139,
];

struct ProbprimeCtx {
    numwords: i32,
    n: Spint,
    two_n: Spint,
    one: Spint,
    minus_one: Spint,
    ndash: u64,
    d: Ibz,
    s: i32,
}

const PROBPRIME_SPLIT_A: u64 = 0xf60059af; // 3*5*7*11*13*17*19*23*37
const PROBPRIME_SPLIT_B: u64 = 0xeb52e3f3; // 29*31*41*43*47*53

fn probprime_mod_split_internal(n: &Ibz, split: u64) -> u32 {
    let nlimbs = num_limbs(n.bitlen);
    let mut r: u64 = 0;

    for i in (0..nlimbs as usize).rev() {
        let w = n.limbs[i];

        r = ((r << 32) | (w >> 32)) % split;
        r = ((r << 32) | (w & 0xffff_ffff)) % split;
    }

    r as u32
}

struct SieveBatch {
    d: u64,
    di: u64,
    shift: u32,
    first: u32,
    last: u32,
}

const fn sb(d: u64, di: u64, shift: u32, first: u32, last: u32) -> SieveBatch {
    SieveBatch {
        d,
        di,
        shift,
        first,
        last,
    }
}

// Covers primes 59..487.
static PROBPRIME_SIEVE_BATCHES_COMMON: [SieveBatch; 10] = [
    sb(0x6329899ea9f2714b, 0x4a72c477c0963cdb, 1, 15, 25), // 59..101
    sb(0x58edcb4c9ed39c8b, 0x707965cc3eac798e, 1, 25, 34), // 103..149
    sb(0x09966ff94fd516fb, 0xab37686a5d6e1835, 4, 34, 42), // 151..191
    sb(0x3bd7632c1f36eb51, 0x11ca639fffb1f62a, 2, 42, 50), // 193..233
    sb(0x00fd14b3c90d88a9, 0x02f3ead63d941e0e, 8, 50, 57), // 239..271
    sb(0x02ad3dbe0cca85ff, 0x7e8ea9abc0c5a2d6, 6, 57, 64), // 277..313
    sb(0x0787f9a02c3388a7, 0x0fefe739af03fd10, 5, 64, 71), // 317..359
    sb(0x1113c5cc6d101657, 0xdfb3f0f9b8c8b7b1, 3, 71, 78), // 367..401
    sb(0x2456c94f936bdb15, 0xc2dd8758870f9711, 2, 78, 85), // 409..443
    sb(0x4236a30b85ffe139, 0xeee270a9d031bebc, 1, 85, 92), // 449..487
];
static PROBPRIME_SIEVE_BATCHES_509: [SieveBatch; 1] = [
    sb(0x0000000e9aef58cb, 0x1872a19b47be8fb4, 28, 92, 96), // 491..509
];
static PROBPRIME_SIEVE_BATCHES_1021: [SieveBatch; 13] = [
    sb(0x805437b38eada69d, 0xfeaffe452003a47e, 0, 92, 99), // 491..541
    sb(0x00723e97bddcd2af, 0x1ed2cc34bc0c181d, 9, 99, 105), // 547..577
    sb(0x00a5a792ee239667, 0x8b9e4e9bcd5b9458, 8, 105, 111), // 587..613
    sb(0x00e451352ebca269, 0x1f0a0b7149843601, 8, 111, 117), // 617..647
    sb(0x013a7955f14b7805, 0xa0cc308fcfbd3e0d, 7, 117, 123), // 653..683
    sb(0x01d37cbd653b06ff, 0x1860242e63e661d6, 7, 123, 129), // 691..733
    sb(0x0288fe4eca4d7cdf, 0x93ec8aa98a84de0b, 6, 129, 135), // 739..769
    sb(0x039fddb60d3af63d, 0x1a8606753dac09b2, 6, 135, 141), // 773..821
    sb(0x04cd73f19080fb03, 0xaa70a958c486716c, 5, 141, 147), // 823..857
    sb(0x0639c390b9313f05, 0x48f64f21c7ab90db, 5, 147, 153), // 859..887
    sb(0x08a1c420d25d388f, 0xda84dcd209b64d3f, 4, 153, 159), // 907..941
    sb(0x0b4b5322977db499, 0x6aa9aee2cab2fcf9, 4, 159, 165), // 947..983
    sb(0x0e94c170a802ee29, 0x18e97b7f459899fe, 4, 165, 171), // 991..1021
];

// n mod m for a single-word modulus m.
fn qlapoty_mod_digit(n: &Ibz, m: u64) -> u64 {
    let nlimbs = num_limbs(n.bitlen);
    let mut r: u64 = 0;

    for i in (0..nlimbs as usize).rev() {
        let x = ((r as u128) << 64) + (n.limbs[i] as u128);
        r = (x % (m as u128)) as u64;
    }

    r
}

// Searches a short fixed list of small primes and returns one prime a such that (n/a) = -1,
// or 0 if none is found.
pub(super) fn qlapoty_find_jacobi_minus_one(n: &Ibz) -> u32 {
    for &a in QLAPOTY_JACOBI_BASES.iter() {
        if a == 2 {
            if (n.limbs[0] & 7) == 5 {
                return 2;
            }
            continue;
        }

        let r = qlapoty_mod_digit(n, a as u64) as u32;
        if r == 0 {
            continue;
        }

        let mut e = (a - 1) >> 1;
        let mut base: u64 = r as u64;
        let mut acc: u64 = 1;

        while e != 0 {
            if e & 1 != 0 {
                acc = (acc * base) % (a as u64);
            }
            base = (base * base) % (a as u64);
            e >>= 1;
        }

        if acc == (a - 1) as u64 {
            return a;
        }
    }

    0
}

// Exact remainder of nh*2^64+nl modulo normalized d, using the preinverse di.
#[inline]
fn probprime_rem_2by1_preinv_internal(nh: u64, nl: u64, d: u64, di: u64) -> u64 {
    let p = (nh as u128) * (di as u128);
    let mut qh = (p >> 64) as u64;
    let mut ql = p as u64;
    let suml = ql.wrapping_add(nl);
    let carry = (suml < ql) as u64;

    ql = suml;
    qh = qh.wrapping_add(nh.wrapping_add(1).wrapping_add(carry));

    let mut r = nl.wrapping_sub(qh.wrapping_mul(d));

    if r > ql {
        r = r.wrapping_add(d);
    }

    if r >= d {
        r = r.wrapping_sub(d);
    }

    r
}

fn probprime_mod_u64_preinv_internal(n: &Ibz, b: &SieveBatch) -> u64 {
    let nlimbs = num_limbs(n.bitlen);
    let mut r: u64 = 0;
    let s = b.shift;
    let dn = b.d << s;

    for i in (0..nlimbs as usize).rev() {
        let w = n.limbs[i];
        let nh;
        let nl;

        if s == 0 {
            nh = r;
            nl = w;
        } else {
            nh = (r << s) | (w >> (64 - s));
            nl = w << s;
        }

        let rn = probprime_rem_2by1_preinv_internal(nh, nl, dn, b.di);

        r = if s == 0 { rn } else { rn >> s };
    }

    r
}

// Fast small-prime sieve. Returns 1 only if n survives all small-prime tests.
fn probprime_sieve_fast_internal(n: &Ibz, sieve_bound: u32) -> i32 {
    let ra = probprime_mod_split_internal(n, PROBPRIME_SPLIT_A);

    if ra % 3 == 0
        || ra % 5 == 0
        || ra % 7 == 0
        || ra % 11 == 0
        || ra % 13 == 0
        || ra % 17 == 0
        || ra % 19 == 0
        || ra % 23 == 0
        || ra % 37 == 0
    {
        return 0;
    }

    let rb = probprime_mod_split_internal(n, PROBPRIME_SPLIT_B);

    if rb % 29 == 0 || rb % 31 == 0 || rb % 41 == 0 || rb % 43 == 0 || rb % 47 == 0 || rb % 53 == 0
    {
        return 0;
    }

    let second: &[SieveBatch] = if sieve_bound == 509 {
        &PROBPRIME_SIEVE_BATCHES_509
    } else {
        &PROBPRIME_SIEVE_BATCHES_1021
    };
    let tables: [&[SieveBatch]; 2] = [&PROBPRIME_SIEVE_BATCHES_COMMON, second];

    for table in tables.iter() {
        for b in table.iter() {
            let r = probprime_mod_u64_preinv_internal(n, b);

            for k in b.first..b.last {
                if r % (QLAPOTY_AGGRESSIVE_PRIMES[k as usize] as u64) == 0 {
                    return 0;
                }
            }
        }
    }

    1
}

// Aggressively reject candidates divisible by some small odd primes.
fn probprime_sieve_internal(n: &Ibz, sieve_bound: u32) -> i32 {
    if ibz_bitsize(n) > 32 && (sieve_bound == 509 || sieve_bound == 1021) {
        return probprime_sieve_fast_internal(n, sieve_bound);
    }

    let max_product: u64 = u64::MAX;
    let count = QLAPOTY_AGGRESSIVE_PRIMES.len();
    let mut i = 0usize;

    while i < count && QLAPOTY_AGGRESSIVE_PRIMES[i] <= sieve_bound {
        let mut product: u64 = 1;
        let mut j = i;

        while j < count && QLAPOTY_AGGRESSIVE_PRIMES[j] <= sieve_bound {
            let q = QLAPOTY_AGGRESSIVE_PRIMES[j] as u64;

            if product > max_product / q {
                break;
            }

            product *= q;
            j += 1;
        }

        let r = qlapoty_mod_digit(n, product);

        for k in i..j {
            let q = QLAPOTY_AGGRESSIVE_PRIMES[k];

            if r % (q as u64) == 0 {
                if ibz_bitsize(n) <= 32 && n.limbs[0] == q as u64 {
                    continue;
                }

                return 0;
            }
        }

        i = j;
    }

    1
}

// Initialize the Montgomery constants shared by Miller-Rabin and Lucas.
fn probprime_ctx_init_internal(ctx: &mut ProbprimeCtx, n: &Ibz) -> i32 {
    *ctx = ProbprimeCtx {
        numwords: 0,
        n: [0; MODQLIMBS],
        two_n: [0; MODQLIMBS],
        one: [0; MODQLIMBS],
        minus_one: [0; MODQLIMBS],
        ndash: 0,
        d: Ibz {
            bitlen: 0,
            limbs: [0; IBZ_NLIMBS],
        },
        s: 0,
    };

    ctx.numwords = (n.bitlen + MODQRADIX + 1) / MODQRADIX;

    if ctx.numwords <= 0 || ctx.numwords >= MODQLIMBS as i32 {
        return 0;
    }

    ibz_to_modq(&mut ctx.n, n);
    modqx_modcpy(&ctx.n, &mut ctx.two_n, ctx.numwords);
    modqx_modshl(1, &mut ctx.two_n, ctx.numwords);
    ctx.ndash = modqx_getndash(ctx.n[0]);

    modqx_modone(&mut ctx.one, &ctx.two_n, ctx.numwords);

    let mut zero = [0u64; MODQLIMBS];
    modqx_modzer(&mut zero, ctx.numwords);
    modqx_modsub(
        &zero,
        &ctx.one,
        &mut ctx.minus_one,
        &ctx.two_n,
        ctx.numwords,
    );

    let mut nm1 = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_sub(&mut nm1, n, &IBZ_CONST_ONE);

    ctx.s = ibz_two_adic(&nm1);
    ibz_div_2exp(&mut ctx.d, &nm1, ctx.s as u32);

    1
}

// Compare two Montgomery residues modulo n without converting from Montgomery form.
fn probprime_mont_equal_internal(a: &Spint, b: &Spint, ctx: &ProbprimeCtx) -> i32 {
    let nw = ctx.numwords as usize;
    let mut vals = [[0u64; MODQLIMBS]; 2];

    modqx_modcpy(a, &mut vals[0], ctx.numwords);
    modqx_modcpy(b, &mut vals[1], ctx.numwords);

    for v in vals.iter_mut() {
        let mut diff = [0u64; MODQLIMBS];
        let mut borrow: u64 = 0;
        for i in 0..nw {
            let t = (v[i] & MODQLIMBMASK)
                .wrapping_sub(ctx.n[i] & MODQLIMBMASK)
                .wrapping_sub(borrow);
            borrow = t >> 63;
            diff[i] = t & MODQLIMBMASK;
        }
        let take = 0u64.wrapping_sub(borrow ^ 1); // all-ones iff v >= n
        for i in 0..nw {
            v[i] = (diff[i] & take) | (v[i] & !take);
        }
    }

    let mut acc: u64 = 0;
    for i in (0..nw).rev() {
        acc |= (vals[0][i] ^ vals[1][i]) & MODQLIMBMASK;
    }
    (1 & (acc.wrapping_sub(1) >> 63)) as i32
}

// Perform one strong Miller-Rabin round using an encoded witness.
fn probprime_mr_round_internal(ctx: &ProbprimeCtx, x: &mut Spint, window: i32) -> i32 {
    let t = *x;
    modxpowe_non_ct(
        x,
        &t,
        &ctx.d,
        &ctx.n,
        &ctx.two_n,
        ctx.ndash,
        ctx.numwords,
        window,
    );

    if probprime_mont_equal_internal(x, &ctx.one, ctx) != 0
        || probprime_mont_equal_internal(x, &ctx.minus_one, ctx) != 0
    {
        return 1;
    }

    for _ in 1..ctx.s {
        modsqr_assign(x, &ctx.n, ctx.ndash, ctx.numwords);

        if probprime_mont_equal_internal(x, &ctx.minus_one, ctx) != 0 {
            return 1;
        }

        if probprime_mont_equal_internal(x, &ctx.one, ctx) != 0 {
            return 0;
        }
    }

    0
}

// Jacobi symbol (a/n) for one-word odd n.
fn probprime_jacobi_u64_internal(a: u64, n: u64) -> i32 {
    let mut a = a;
    let mut n = n;
    if n == 0 || (n & 1) == 0 {
        return 0;
    }

    a %= n;
    let mut sign = 1;

    while a != 0 {
        while (a & 1) == 0 {
            a >>= 1;
            let r = n & 7;

            if r == 3 || r == 5 {
                sign = -sign;
            }
        }

        core::mem::swap(&mut a, &mut n);

        if (a & 3) == 3 && (n & 3) == 3 {
            sign = -sign;
        }

        a %= n;
    }

    if n == 1 {
        sign
    } else {
        0
    }
}

// Return 1 iff n is a perfect square.
fn probprime_perfect_square_internal(n: &Ibz) -> i32 {
    const MODS: [u32; 6] = [8, 3, 5, 7, 11, 13];

    for &m in MODS.iter() {
        let r = qlapoty_mod_digit(n, m as u64) as u32;
        let mut residue = false;

        for x in 0..m {
            if (x * x) % m == r {
                residue = true;
                break;
            }
        }

        if !residue {
            return 0;
        }
    }

    let mut root = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut sq = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_sqrt_floor(&mut root, n);

    ibz_mul(&mut sq, &root, &root);

    (ibz_cmp(&sq, n) == 0) as i32
}

// Divide a Montgomery residue by two modulo n.
fn probprime_half_mod_internal(a: &mut Spint, ctx: &ProbprimeCtx) {
    let nw = ctx.numwords as usize;
    let mut ge = 0;

    for i in (0..nw).rev() {
        let ai = a[i] & MODQLIMBMASK;
        let ni = ctx.n[i] & MODQLIMBMASK;

        if ai > ni {
            ge = 1;
            break;
        }

        if ai < ni {
            ge = -1;
            break;
        }
    }

    if ge >= 0 {
        let base: u128 = 1u128 << MODQRADIX;
        let mut borrow: u64 = 0;

        for i in 0..nw {
            let ai = (a[i] & MODQLIMBMASK) as u128;
            let ni = ((ctx.n[i] & MODQLIMBMASK) as u128) + (borrow as u128);

            if ai >= ni {
                a[i] = ((ai - ni) as u64) & MODQLIMBMASK;
                borrow = 0;
            } else {
                a[i] = ((base + ai - ni) as u64) & MODQLIMBMASK;
                borrow = 1;
            }
        }
    }

    if a[0] & 1 != 0 {
        let mut carry: u64 = 0;

        for i in 0..nw {
            let z = ((a[i] & MODQLIMBMASK) as u128)
                + ((ctx.n[i] & MODQLIMBMASK) as u128)
                + (carry as u128);

            a[i] = (z as u64) & MODQLIMBMASK;
            carry = (z >> MODQRADIX) as u64;
        }
    }

    let mut carry: u64 = 0;

    for i in (0..nw).rev() {
        let next = a[i] & 1;

        a[i] = ((a[i] >> 1) | (carry << (MODQRADIX - 1))) & MODQLIMBMASK;

        carry = next;
    }
}

// Multiply a Montgomery residue by a small signed Lucas integer.
fn probprime_scale_small_internal(a: &Spint, k: i64, out: &mut Spint, ctx: &ProbprimeCtx) {
    let mut acc = [0u64; MODQLIMBS];
    let mut base = [0u64; MODQLIMBS];
    let mut tmp = [0u64; MODQLIMBS];

    modqx_modzer(&mut acc, ctx.numwords);
    modqx_modcpy(a, &mut base, ctx.numwords);

    let mut mag: u64 = if k < 0 {
        ((-(k + 1)) as u64).wrapping_add(1)
    } else {
        k as u64
    };

    while mag != 0 {
        if mag & 1 != 0 {
            modqx_modadd(&acc, &base, &mut tmp, &ctx.two_n, ctx.numwords);
            modqx_modcpy(&tmp, &mut acc, ctx.numwords);
        }

        mag >>= 1;

        if mag != 0 {
            modqx_modadd(&base, &base, &mut tmp, &ctx.two_n, ctx.numwords);
            modqx_modcpy(&tmp, &mut base, ctx.numwords);
        }
    }

    if k < 0 {
        let mut zero = [0u64; MODQLIMBS];
        modqx_modzer(&mut zero, ctx.numwords);
        modqx_modsub(&zero, &acc, out, &ctx.two_n, ctx.numwords);
    } else {
        modqx_modcpy(&acc, out, ctx.numwords);
    }
}

// Perform one Lucas-sequence doubling step on V and Q^k.
fn probprime_lucas_double_internal(v: &mut Spint, qk: &mut Spint, ctx: &ProbprimeCtx) {
    let mut v2 = [0u64; MODQLIMBS];
    let mut twoq = [0u64; MODQLIMBS];
    let mut q2 = [0u64; MODQLIMBS];

    modqx_modsqr(v, &mut v2, &ctx.n, ctx.ndash, ctx.numwords);
    modqx_modadd(qk, qk, &mut twoq, &ctx.two_n, ctx.numwords);
    modqx_modsub(&v2, &twoq, v, &ctx.two_n, ctx.numwords);

    modqx_modsqr(qk, &mut q2, &ctx.n, ctx.ndash, ctx.numwords);
    modqx_modcpy(&q2, qk, ctx.numwords);
}

// Perform the strong Lucas-Selfridge probable-prime test.
fn probprime_strong_lucas_internal(n: &Ibz, ctx: &ProbprimeCtx) -> i32 {
    if probprime_perfect_square_internal(n) != 0 {
        return 0;
    }

    // Step 1. Search D = 5, -7, 9, -11, ... until Jacobi(D/n) = -1, Q = (1 - D) / 4.
    let mut dabs: u64 = 5;
    let q: i64;

    loop {
        let r = qlapoty_mod_digit(n, dabs);

        if r == 0 {
            return 0;
        }

        let j = probprime_jacobi_u64_internal(r, dabs);

        if j == 0 {
            return 0;
        }

        if j == -1 {
            q = if dabs & 2 != 0 {
                ((dabs >> 2) as i64) + 1
            } else {
                -((dabs >> 2) as i64)
            };
            break;
        }

        dabs += 2;

        if dabs > 1_000_001 {
            return 0;
        }
    }

    // Step 2. n + 1 = d * 2^s.
    let mut np1 = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    let mut d = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_add(&mut np1, n, &IBZ_CONST_ONE);
    let s = ibz_two_adic(&np1);
    ibz_div_2exp(&mut d, &np1, s as u32);

    // Step 3. Initialize U, V, Q^k and Q.
    let mut u = [0u64; MODQLIMBS];
    let mut v = [0u64; MODQLIMBS];
    let mut qk = [0u64; MODQLIMBS];
    let mut qmont = [0u64; MODQLIMBS];
    let zero = [0u64; MODQLIMBS];

    modqx_modcpy(&ctx.one, &mut u, ctx.numwords);
    modqx_modcpy(&ctx.one, &mut v, ctx.numwords);

    probprime_scale_small_internal(&ctx.one, q, &mut qk, ctx);
    modqx_modcpy(&qk, &mut qmont, ctx.numwords);

    let nb = ibz_bitsize(&d);

    // Step 4. Scan the bits of d from most significant to least significant.
    let mut pos = nb - 2;
    while pos >= 0 {
        let mut u2 = [0u64; MODQLIMBS];

        // Step 5. Lucas doubling step.
        modqx_modmul(&u, &v, &mut u2, &ctx.n, ctx.ndash, ctx.numwords);
        probprime_lucas_double_internal(&mut v, &mut qk, ctx);
        modqx_modcpy(&u2, &mut u, ctx.numwords);

        // Step 6. Lucas addition step.
        if ibz_bit_at(&d, pos) != 0 {
            let mut old_u = [0u64; MODQLIMBS];
            let mut sum = [0u64; MODQLIMBS];
            let mut term = [0u64; MODQLIMBS];
            let mut vnew = [0u64; MODQLIMBS];
            let mut qnew = [0u64; MODQLIMBS];

            modqx_modcpy(&u, &mut old_u, ctx.numwords);

            modqx_modadd(&u, &v, &mut sum, &ctx.two_n, ctx.numwords);
            modqx_modcpy(&sum, &mut u, ctx.numwords);
            probprime_half_mod_internal(&mut u, ctx);

            probprime_scale_small_internal(&old_u, -2 * q, &mut term, ctx);

            modqx_modadd(&u, &term, &mut vnew, &ctx.two_n, ctx.numwords);
            modqx_modcpy(&vnew, &mut v, ctx.numwords);

            modqx_modmul(&qk, &qmont, &mut qnew, &ctx.n, ctx.ndash, ctx.numwords);
            modqx_modcpy(&qnew, &mut qk, ctx.numwords);
        }
        pos -= 1;
    }

    // Step 7. U_d == 0 modulo n?
    if probprime_mont_equal_internal(&u, &zero, ctx) != 0 {
        return 1;
    }

    // Step 8. One of V_d, V_2d, ..., V_(2^(s-1)d) is 0 modulo n?
    for r in 0..s {
        if probprime_mont_equal_internal(&v, &zero, ctx) != 0 {
            return 1;
        }

        if r + 1 < s {
            probprime_lucas_double_internal(&mut v, &mut qk, ctx);
        }
    }

    0
}

// The complete probable prime procedure: small-prime sieve -> strong MR base 2 -> strong
// Lucas-Selfridge -> max(reps-24,0) additional random strong-MR rounds.
pub(super) fn probprime_bpsw_internal(n: &Ibz, reps: i32) -> i32 {
    // Step 0. Trivial cases.
    if ibz_cmp(n, &IBZ_CONST_TWO) < 0 {
        return 0;
    }

    if ibz_cmp(n, &IBZ_CONST_TWO) == 0 || ibz_cmp(n, &IBZ_CONST_THREE) == 0 {
        return 1;
    }

    if ibz_is_even(n) != 0 {
        return 0;
    }

    // Step 1. Sieve bound and window size for the level.
    let sieve_bound: u32;
    let window: i32;

    if MODQBITS < 1200 {
        sieve_bound = 509;
        window = 4;
    } else if MODQBITS < 1800 {
        sieve_bound = 1021;
        window = 6;
    } else {
        sieve_bound = 509;
        window = 6;
    }

    // Step 2. Small-prime sieving.
    if probprime_sieve_internal(n, sieve_bound) == 0 {
        return 0;
    }

    // Step 3. Accept a surviving small candidate below the sieve bound.
    if ibz_bitsize(n) <= 32 && n.limbs[0] <= sieve_bound as u64 {
        return 1;
    }

    // Step 4. Montgomery constants.
    let mut ctx = ProbprimeCtx {
        numwords: 0,
        n: [0; MODQLIMBS],
        two_n: [0; MODQLIMBS],
        one: [0; MODQLIMBS],
        minus_one: [0; MODQLIMBS],
        ndash: 0,
        d: Ibz {
            bitlen: 0,
            limbs: [0; IBZ_NLIMBS],
        },
        s: 0,
    };

    if probprime_ctx_init_internal(&mut ctx, n) == 0 {
        return 0;
    }

    // Step 5. Miller-Rabin with base 2.
    let mut x = [0u64; MODQLIMBS];
    modqx_modadd(&ctx.one, &ctx.one, &mut x, &ctx.two_n, ctx.numwords);

    if probprime_mr_round_internal(&ctx, &mut x, window) == 0 {
        return 0;
    }

    // Step 6. Lucas-Selfridge.
    if probprime_strong_lucas_internal(n, &ctx) == 0 {
        return 0;
    }

    // Step 7. Additional Miller-Rabin rounds: max(reps - 24, 0).
    let extra = if reps > 24 { reps - 24 } else { 0 };

    if extra == 0 {
        return 1;
    }

    // Step 8. R^2 for the Montgomery encoding of the extra witnesses.
    let mut r2 = [0u64; MODQLIMBS];
    modqx_nresx(&ctx.one, &mut r2, &ctx.two_n, ctx.numwords);

    let mut n_m2 = Ibz {
        bitlen: 0,
        limbs: [0; IBZ_NLIMBS],
    };
    ibz_sub(&mut n_m2, n, &IBZ_CONST_TWO);

    for _ in 0..extra {
        let mut a = Ibz {
            bitlen: 0,
            limbs: [0; IBZ_NLIMBS],
        };

        // Step 9. Random witness in [2, n - 2].
        if ibz_rand_interval(&mut a, &IBZ_CONST_TWO, &n_m2) == 0 {
            return 0;
        }

        let mut normal = [0u64; MODQLIMBS];
        let mut witness = [0u64; MODQLIMBS];

        // Step 10. Montgomery form through one multiplication by R^2.
        ibz_to_modq(&mut normal, &a);
        modqx_modmul(&normal, &r2, &mut witness, &ctx.n, ctx.ndash, ctx.numwords);

        // Step 11. One Miller-Rabin round.
        if probprime_mr_round_internal(&ctx, &mut witness, window) == 0 {
            return 0;
        }
    }

    1
}
