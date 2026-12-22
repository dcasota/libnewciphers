//! Variable-width Montgomery arithmetic in an unsaturated radix 2^61 representation
//! (C: `mp/ref/include/modqx.h`, `mp/ref/lvlx/modqx.c`, RADIX_64).
//!
//! As in C the output parameter is NOT the first parameter here; the C parameter order is kept
//! one to one. Where C passes the same array as input and output the Rust caller copies the
//! input first (every function below is alias-safe in C).

use super::super::params::IBZ_NLIMBS;

/// C: `MODQRADIX`.
pub const MODQRADIX: i32 = 61;
/// C: `MODQLIMBMASK`.
pub const MODQLIMBMASK: u64 = 0x1fff_ffff_ffff_ffff;
/// C: `MODQBITS`.
pub const MODQBITS: i32 = (IBZ_NLIMBS as i32) * 64 - 1;
/// C: `MODQLIMBS`.
pub const MODQLIMBS: usize = ((MODQBITS + MODQRADIX - 1) / MODQRADIX) as usize;
/// C: `WINDOW_SIZE`.
pub const WINDOW_SIZE: i32 = 3;
/// C: `TABLE_SIZE`.
pub const TABLE_SIZE: usize = 1 << WINDOW_SIZE;

/// One residue: `spint[MODQLIMBS]`.
pub type Spint = [u64; MODQLIMBS];

// propagate carries
#[inline]
fn prop(n: &mut Spint, numwords: i32) -> u64 {
    let nw = numwords as usize;
    let mask: u64 = (1u64 << MODQRADIX) - 1;
    let mut carry: i64 = n[0] as i64;
    carry >>= MODQRADIX;
    if nw == 1 {
        return ((n[0] >> 1) >> 62).wrapping_neg();
    }
    n[0] &= mask;
    for i in 1..nw - 1 {
        carry = carry.wrapping_add(n[i] as i64);
        n[i] = (carry as u64) & mask;
        carry >>= MODQRADIX;
    }
    n[nw - 1] = n[nw - 1].wrapping_add(carry as u64);
    ((n[nw - 1] >> 1) >> 62).wrapping_neg()
}

// propagate carries and add p if negative, propagate carries again
fn flatten(n: &mut Spint, p: &Spint, numwords: i32) -> u64 {
    let carry = prop(n, numwords);
    for i in 0..numwords as usize {
        n[i] = n[i].wrapping_add(p[i] & carry);
    }
    let _ = prop(n, numwords);
    carry & 1
}

// Montgomery final subtract
fn modfsb(n: &mut Spint, p: &Spint, numwords: i32) -> u64 {
    for i in 0..numwords as usize {
        n[i] = n[i].wrapping_sub(p[i]);
    }
    flatten(n, p, numwords)
}

/// C: `modqx_modadd`. n = a + b, reduced to less than 2p.
pub fn modqx_modadd(a: &Spint, b: &Spint, n: &mut Spint, two_p: &Spint, numwords: i32) {
    let nw = numwords as usize;
    for i in 0..nw {
        n[i] = a[i].wrapping_add(b[i]);
        n[i] = n[i].wrapping_sub(two_p[i]);
    }
    let carry = prop(n, numwords);
    for i in 0..nw {
        n[i] = n[i].wrapping_add(two_p[i] & carry);
    }
    let _ = prop(n, numwords);
}

// n = 2n mod 2p (C: modqx_modadd(n, n, n, ...)).
#[inline]
fn moddbl_inplace(n: &mut Spint, two_p: &Spint, numwords: i32) {
    let nw = numwords as usize;
    for i in 0..nw {
        n[i] = n[i].wrapping_add(n[i]);
        n[i] = n[i].wrapping_sub(two_p[i]);
    }
    let carry = prop(n, numwords);
    for i in 0..nw {
        n[i] = n[i].wrapping_add(two_p[i] & carry);
    }
    let _ = prop(n, numwords);
}

/// C: `modqx_modsub`. n = a - b, reduced to less than 2p.
pub fn modqx_modsub(a: &Spint, b: &Spint, n: &mut Spint, two_p: &Spint, numwords: i32) {
    let nw = numwords as usize;
    for i in 0..nw {
        n[i] = a[i].wrapping_sub(b[i]);
    }
    let carry = prop(n, numwords);
    for i in 0..nw {
        n[i] = n[i].wrapping_add(two_p[i] & carry);
    }
    let _ = prop(n, numwords);
}

/// C: `modqx_modmul`. c = a*b mod 2p (Montgomery).
pub fn modqx_modmul(a: &Spint, b: &Spint, c: &mut Spint, p: &Spint, ndash: u64, numwords: i32) {
    let nw = numwords as usize;
    let mut t: u128 = 0;
    let mask: u64 = (1u64 << MODQRADIX) - 1;
    let mut v = [0u64; MODQLIMBS];

    for i in 0..nw {
        for j in 0..i {
            t = t
                .wrapping_add((a[j] as u128).wrapping_mul(b[i - j] as u128))
                .wrapping_add((v[j] as u128).wrapping_mul(p[i - j] as u128));
        }
        t = t.wrapping_add((a[i] as u128).wrapping_mul(b[0] as u128));
        v[i] = (t as u64).wrapping_mul(ndash) & mask;
        t = t.wrapping_add((v[i] as u128).wrapping_mul(p[0] as u128));
        t >>= MODQRADIX;
    }
    for i in nw..(2 * nw - 1) {
        let jlo = i - nw + 1;
        for j in jlo..nw {
            t = t
                .wrapping_add((a[j] as u128).wrapping_mul(b[i - j] as u128))
                .wrapping_add((v[j] as u128).wrapping_mul(p[i - j] as u128));
        }
        c[i - nw] = (t as u64) & mask;
        t >>= MODQRADIX;
    }
    c[nw - 1] = t as u64;
}

/// C: `modqx_modsqr`. c = a*a mod 2p (Montgomery).
pub fn modqx_modsqr(a: &Spint, c: &mut Spint, p: &Spint, ndash: u64, numwords: i32) {
    let nw = numwords as usize;
    let mut t: u128 = 0;
    let mask: u64 = (1u64 << MODQRADIX) - 1;
    let mut v = [0u64; MODQLIMBS];

    for i in 0..nw {
        let mut tot: u128 = 0;
        let mut j = 0usize;
        while 2 * j < i {
            tot = tot.wrapping_add((a[j] as u128).wrapping_mul(a[i - j] as u128));
            j += 1;
        }
        tot = tot.wrapping_mul(2);
        if (i & 1) == 0 {
            let mid = i / 2;
            tot = tot.wrapping_add((a[mid] as u128).wrapping_mul(a[mid] as u128));
        }
        t = t.wrapping_add(tot);

        for j in 0..i {
            t = t.wrapping_add((v[j] as u128).wrapping_mul(p[i - j] as u128));
        }
        v[i] = (t as u64).wrapping_mul(ndash) & mask;
        t = t.wrapping_add((v[i] as u128).wrapping_mul(p[0] as u128));
        t >>= MODQRADIX;
    }

    for i in nw..(2 * nw - 1) {
        let jlo = i - nw + 1;
        let mut tot: u128 = 0;
        let mut j = jlo;
        while 2 * j < i {
            tot = tot.wrapping_add((a[j] as u128).wrapping_mul(a[i - j] as u128));
            j += 1;
        }
        tot = tot.wrapping_mul(2);
        if (i & 1) == 0 {
            let mid = i / 2;
            tot = tot.wrapping_add((a[mid] as u128).wrapping_mul(a[mid] as u128));
        }
        t = t.wrapping_add(tot);

        for j in jlo..nw {
            t = t.wrapping_add((v[j] as u128).wrapping_mul(p[i - j] as u128));
        }
        c[i - nw] = (t as u64) & mask;
        t >>= MODQRADIX;
    }
    c[nw - 1] = t as u64;
}

// c = a*c (C: modqx_modmul(a, c, c, ...) / modqx_modmul(c, a, c, ...)).
#[inline]
pub(super) fn modmul_assign(c: &mut Spint, a: &Spint, p: &Spint, ndash: u64, numwords: i32) {
    let t = *c;
    modqx_modmul(&t, a, c, p, ndash, numwords);
}

// c = c*c (C: modqx_modsqr(c, c, ...)).
#[inline]
pub(super) fn modsqr_assign(c: &mut Spint, p: &Spint, ndash: u64, numwords: i32) {
    let t = *c;
    modqx_modsqr(&t, c, p, ndash, numwords);
}

/// C: `modqx_modcpy`. c = a (first `numwords` limbs).
#[inline]
pub fn modqx_modcpy(a: &Spint, c: &mut Spint, numwords: i32) {
    let nw = numwords as usize;
    c[..nw].copy_from_slice(&a[..nw]);
}

/// C: `modqx_nresx`. Convert m to n-residue form knowing only 2p.
pub fn modqx_nresx(m: &Spint, n: &mut Spint, two_p: &Spint, numwords: i32) {
    modqx_modadd(m, m, n, two_p, numwords);
    for _ in 0..(MODQRADIX * numwords - 1) {
        moddbl_inplace(n, two_p, numwords);
    }
}

/// C: `modqx_redc`. Convert n back to normal form, m = redc(n).
pub fn modqx_redc(n: &Spint, m: &mut Spint, p: &Spint, ndash: u64, numwords: i32) {
    let mut c = [0u64; MODQLIMBS];
    c[0] = 1;
    modqx_modmul(n, &c, m, p, ndash, numwords);
    let _ = modfsb(m, p, numwords);
}

/// C: `modqx_modis0`. 1 iff a == 0 mod p.
pub fn modqx_modis0(a: &Spint, p: &Spint, ndash: u64, numwords: i32) -> i32 {
    let mut c = [0u64; MODQLIMBS];
    let mut d: u64 = 0;
    modqx_redc(a, &mut c, p, ndash, numwords);
    for i in 0..numwords as usize {
        d |= c[i];
    }
    (1 & (d.wrapping_sub(1) >> MODQRADIX)) as i32
}

/// C: `modqx_modzer`.
#[inline]
pub fn modqx_modzer(a: &mut Spint, numwords: i32) {
    for i in 0..numwords as usize {
        a[i] = 0;
    }
}

/// C: `modqx_modone`. a = R mod two_p (Montgomery 1) by repeated modular doubling.
pub fn modqx_modone(a: &mut Spint, two_p: &Spint, numwords: i32) {
    a[0] = 1;
    for i in 1..numwords as usize {
        a[i] = 0;
    }
    for _ in 0..(numwords * MODQRADIX) {
        moddbl_inplace(a, two_p, numwords);
    }
}

// conditional move g to f if b=1.
// C blinds the selection with a running counter (static R); the stored result is exactly
// `b ? g : f`, which is what the mask form below computes.
#[inline(never)]
fn modcmv(b: i32, g: &Spint, f: &mut Spint, numwords: i32) {
    let m = nc_common::ct::value_barrier_u64((b as u64) & 1).wrapping_neg();
    for i in 0..numwords as usize {
        f[i] ^= (f[i] ^ g[i]) & m;
    }
}

// conditional swap g and f if b=1 (see modcmv).
#[inline(never)]
fn modcsw(b: i32, g: &mut Spint, f: &mut Spint, numwords: i32) {
    let m = nc_common::ct::value_barrier_u64((b as u64) & 1).wrapping_neg();
    for i in 0..numwords as usize {
        let t = (f[i] ^ g[i]) & m;
        f[i] ^= t;
        g[i] ^= t;
    }
}

// Squares an F_p^2 element z=x+sqrt(w)*y (with w a non-square over F_p)
fn modp2sqr(
    x: &mut Spint,
    y: &mut Spint,
    w: &Spint,
    p: &Spint,
    two_p: &Spint,
    ndash: u64,
    numwords: i32,
) {
    let mut t0 = [0u64; MODQLIMBS];
    let mut t1 = [0u64; MODQLIMBS];
    let mut t2 = [0u64; MODQLIMBS];
    modqx_modsqr(x, &mut t0, p, ndash, numwords);
    modqx_modsqr(y, &mut t1, p, ndash, numwords);
    let t1c = t1;
    modqx_modmul(&t1c, w, &mut t1, p, ndash, numwords);
    modqx_modmul(x, y, &mut t2, p, ndash, numwords);
    modqx_modadd(&t0, &t1, x, two_p, numwords);
    modqx_modadd(&t2, &t2, y, two_p, numwords);
}

// Given an F_p^2 element z=x+sqrt(w)*y, computes xr+sqrt(w)*yr := z*(t+sqrt(w))
#[allow(clippy::too_many_arguments)]
fn modp2mul(
    x: &Spint,
    y: &Spint,
    t: &Spint,
    w: &Spint,
    xr: &mut Spint,
    yr: &mut Spint,
    p: &Spint,
    two_p: &Spint,
    ndash: u64,
    numwords: i32,
) {
    let mut t0 = [0u64; MODQLIMBS];
    let mut t1 = [0u64; MODQLIMBS];
    let mut t2 = [0u64; MODQLIMBS];
    modqx_modmul(x, t, &mut t0, p, ndash, numwords);
    modqx_modmul(y, w, &mut t1, p, ndash, numwords);
    modqx_modmul(y, t, &mut t2, p, ndash, numwords);
    modqx_modadd(x, &t2, yr, two_p, numwords);
    modqx_modadd(&t0, &t1, xr, two_p, numwords);
}

/// C: `modqx_modcipolla`. Cipolla square root of x; needs t such that t^2-x is a non-square.
/// Returns -1 if x is a square, else 0.
#[allow(clippy::too_many_arguments)]
pub fn modqx_modcipolla(
    x: &Spint,
    t: &Spint,
    r: &mut Spint,
    p: &Spint,
    two_p: &Spint,
    one: &Spint,
    ndash: u64,
    numwords: i32,
) -> i32 {
    let nw = numwords as usize;
    let mut e = [0u64; MODQLIMBS];
    let mut r0 = [0u64; MODQLIMBS];
    let mut r1 = [0u64; MODQLIMBS];
    let mut tx = [0u64; MODQLIMBS];
    let mut ty = [0u64; MODQLIMBS];
    let mut w = [0u64; MODQLIMBS];
    modqx_modsqr(t, &mut w, p, ndash, numwords);
    let wc = w;
    modqx_modsub(&wc, x, &mut w, two_p, numwords);
    modqx_modcpy(p, &mut e, numwords);
    modqx_modshr(1, &mut e, numwords);
    let mut carry: u64 = 1;
    for i in 0..nw {
        e[i] = e[i].wrapping_add(carry);
        carry = e[i] >> MODQRADIX;
        e[i] &= (1u64 << MODQRADIX) - 1;
    }
    modqx_modcpy(one, &mut r0, numwords);
    modqx_modzer(&mut r1, numwords);
    for _ in 0..(numwords * MODQRADIX - 1) {
        modp2sqr(&mut r0, &mut r1, &w, p, two_p, ndash, numwords);
        modp2mul(&r0, &r1, t, &w, &mut tx, &mut ty, p, two_p, ndash, numwords);
        let b = ((e[nw - 1] >> (MODQRADIX - 2)) & 1) as i32;
        modqx_modshl(1, &mut e, numwords);
        modcmv(b, &tx, &mut r0, numwords);
        modcmv(b, &ty, &mut r1, numwords);
    }
    modqx_modcpy(&r0, r, numwords);
    -(1 & modqx_modis0(&r1, p, ndash, numwords))
}

/// C: `modqx_modshl`. Shift left by less than a word.
pub fn modqx_modshl(n: u32, a: &mut Spint, numwords: i32) {
    let nw = numwords as usize;
    if nw == 1 {
        a[0] <<= n;
        return;
    }
    a[nw - 1] = (a[nw - 1] << n).wrapping_add(a[nw - 2] >> (MODQRADIX as u32 - n));
    for i in (1..nw - 1).rev() {
        a[i] = ((a[i] << n) & MODQLIMBMASK).wrapping_add(a[i - 1] >> (MODQRADIX as u32 - n));
    }
    a[0] = (a[0] << n) & MODQLIMBMASK;
}

/// C: `modqx_modshr`. Shift right by less than a word; returns the shifted-out part.
pub fn modqx_modshr(n: u32, a: &mut Spint, numwords: i32) -> i32 {
    let nw = numwords as usize;
    let r = a[0] & ((1u64 << n) - 1);
    for i in 0..nw - 1 {
        a[i] = (a[i] >> n).wrapping_add((a[i + 1] << (MODQRADIX as u32 - n)) & MODQLIMBMASK);
    }
    a[nw - 1] >>= n;
    r as i32
}

/// C: `modqx_modcmp`. 1 iff a == b mod p.
pub fn modqx_modcmp(a: &Spint, b: &Spint, p: &Spint, ndash: u64, numwords: i32) -> i32 {
    let mut c = [0u64; MODQLIMBS];
    let mut d = [0u64; MODQLIMBS];
    let mut eq: i32 = 1;
    modqx_redc(a, &mut c, p, ndash, numwords);
    modqx_redc(b, &mut d, p, ndash, numwords);
    for i in 0..numwords as usize {
        eq &= (((c[i] ^ d[i]).wrapping_sub(1) >> MODQRADIX) & 1) as i32;
    }
    eq
}

/// C: `modqx_getndash`. ndash := (-p)^(-1) mod 2^MODQRADIX.
pub fn modqx_getndash(p0: u64) -> u64 {
    let q: u64 = 1u64 << MODQRADIX;
    let mask: u64 = q - 1;
    let a = q.wrapping_sub(p0 & mask);
    let mut x: u64 = 1;
    for _ in 0..6 {
        let mut t = a.wrapping_mul(x);
        t = 2u64.wrapping_sub(t);
        x = x.wrapping_mul(t);
    }
    x & mask
}

/// C: `modqx_modxpowe`. Montgomery ladder s = x^e mod p.
pub fn modqx_modxpowe(
    p: &Spint,
    one: &Spint,
    ndash: u64,
    x: &Spint,
    e: &Spint,
    s: &mut Spint,
    numwords: i32,
) {
    let nw = numwords as usize;
    let mut r0 = [0u64; MODQLIMBS];
    let mut r1 = [0u64; MODQLIMBS];
    let mut ee = [0u64; MODQLIMBS];
    modqx_modcpy(one, &mut r0, numwords);
    modqx_modcpy(x, &mut r1, numwords);
    modqx_modcpy(e, &mut ee, numwords);
    for _ in 0..(numwords * MODQRADIX) {
        let b = ((ee[nw - 1] >> (MODQRADIX - 1)) & 1) as i32;
        modcsw(b, &mut r0, &mut r1, numwords);
        modmul_assign(&mut r1, &r0, p, ndash, numwords);
        modsqr_assign(&mut r0, p, ndash, numwords);
        modcsw(b, &mut r0, &mut r1, numwords);
        modqx_modshl(1, &mut ee, numwords);
    }
    modqx_modcpy(&r0, s, numwords);
}

// Precomputed table for x^e. Assumes montgomery 1 is already stored to table[0]
fn modxpowe_precomp_table(
    table: &mut [Spint; TABLE_SIZE],
    x: &Spint,
    p: &Spint,
    ndash: u64,
    numwords: i32,
) {
    for i in 1..TABLE_SIZE {
        let prev = table[i - 1];
        modqx_modmul(&prev, x, &mut table[i], p, ndash, numwords);
    }
}

// Constant time table lookup
fn modtablelookup(table: &[Spint; TABLE_SIZE], index: i32, a: &mut Spint, numwords: i32) {
    for i in 0..TABLE_SIZE {
        let mut b: i32 = (index ^ (i as i32)) & ((1 << WINDOW_SIZE) - 1);
        for k in 0..WINDOW_SIZE {
            b |= b >> k;
        }
        b = 1 - (b & 1);
        modcmv(b, &table[i], a, numwords);
    }
}

/// C: `modqx_modxpowe_windowed`. s = x^e mod p with a fixed window; Montgomery 1 must already be
/// in `table[0]`.
#[allow(clippy::too_many_arguments)]
pub fn modqx_modxpowe_windowed(
    p: &Spint,
    _two_p: &Spint,
    ndash: u64,
    x: &Spint,
    e: &Spint,
    table: &mut [Spint; TABLE_SIZE],
    s: &mut Spint,
    numwords: i32,
) {
    let nw = numwords as usize;
    let mut ee = [0u64; MODQLIMBS];
    let mut tmp = [0u64; MODQLIMBS];
    let num_windows = (MODQRADIX * numwords + WINDOW_SIZE - 1) / WINDOW_SIZE;
    let shiftr = num_windows * WINDOW_SIZE - MODQRADIX * (numwords - 1) - WINDOW_SIZE;
    modxpowe_precomp_table(table, x, p, ndash, numwords);
    modqx_modcpy(&table[0], s, numwords);
    modqx_modcpy(e, &mut ee, numwords);
    for _ in 0..num_windows {
        for _ in 0..WINDOW_SIZE {
            modsqr_assign(s, p, ndash, numwords);
        }
        let index = ((ee[nw - 1] >> shiftr) & ((1 << WINDOW_SIZE) - 1)) as i32;
        modtablelookup(table, index, &mut tmp, numwords);
        modmul_assign(s, &tmp, p, ndash, numwords);
        modqx_modshl(WINDOW_SIZE as u32, &mut ee, numwords);
    }
}
