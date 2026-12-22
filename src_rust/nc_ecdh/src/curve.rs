//! ECDH on a prime-order Weierstrass curve `y^2 = x^3 - 3x + b` (cofactor 1), generic over the
//! field implementation. Port of `src/ecdh/ecdh_curve.inc`; the step numbers in the group law
//! are those of Renes, Costello, Batina, "Complete addition formulas for prime order elliptic
//! curves" (EUROCRYPT 2016), Algorithm 4 (addition) and Algorithm 6 (doubling) for a = -3.

use crate::field::Field;
use nc_common::ct::{ct_is_zero_u64, ct_mask_u64, memzero};
use nc_common::{randombytes, NcError};

/// Largest field element in bytes (P-384).
const MAXF: usize = 48;

/// Candidates `keypair` draws before it reports an error (same bound as the C library).
pub(crate) const KEYPAIR_MAX_TRIES: usize = 64;

/// Domain parameters as big-endian byte strings of `flen` bytes.
pub(crate) struct Params {
    /// Bytes of a field element, of a scalar and of a shared secret.
    pub flen: usize,
    /// Mask of the first byte of a key-generation candidate (0xff on both curves: the bit
    /// length of n is a multiple of 8).
    pub topmask: u8,
    pub p: &'static [u8],
    pub b: &'static [u8],
    pub gx: &'static [u8],
    pub gy: &'static [u8],
    pub n: &'static [u8],
}

/// Homogeneous projective point (x = X/Z, y = Y/Z); infinity = (0 : 1 : 0).
#[derive(Clone, Copy)]
struct Point<F: Field> {
    x: F,
    y: F,
    z: F,
}

impl<F: Field> Point<F> {
    fn infinity() -> Self {
        Point {
            x: F::ZERO,
            y: F::one(),
            z: F::ZERO,
        }
    }
    fn wipe(&mut self) {
        self.x.wipe();
        self.y.wipe();
        self.z.wipe();
    }
}

// ---- byte-string helpers (constant time; big-endian numbers of equal length) ------------------

/// 1 if a < b, else 0.
fn bytes_lt(a: &[u8], b: &[u8]) -> u8 {
    let mut borrow = 0u32;
    for (x, y) in a.iter().rev().zip(b.iter().rev()) {
        borrow = ((*x as u32).wrapping_sub(*y as u32).wrapping_sub(borrow) >> 31) & 1;
    }
    borrow as u8
}

/// 1 if a != 0, else 0.
fn bytes_nonzero(a: &[u8]) -> u8 {
    let mut acc = 0u8;
    for x in a {
        acc |= *x;
    }
    1 ^ ct_is_zero_u64(acc as u64)
}

/// 1 if the scalar is a valid private key (1 <= d <= n - 1), else 0.
fn scalar_valid(c: &Params, d: &[u8]) -> u8 {
    bytes_nonzero(d) & bytes_lt(d, c.n)
}

// ---- group law ---------------------------------------------------------------------------------

/// p + q for ANY two points of the curve. RCB 2016, Algorithm 4.
fn add<F: Field>(p: &Point<F>, q: &Point<F>, b: &F) -> Point<F> {
    let mut t0 = p.x.mul(&q.x); //  1
    let mut t1 = p.y.mul(&q.y); //  2
    let mut t2 = p.z.mul(&q.z); //  3
    let mut t3 = p.x.add(&p.y); //  4
    let mut t4 = q.x.add(&q.y); //  5
    t3 = t3.mul(&t4); //  6
    t4 = t0.add(&t1); //  7
    t3 = t3.sub(&t4); //  8
    t4 = p.y.add(&p.z); //  9
    let mut x3 = q.y.add(&q.z); // 10
    t4 = t4.mul(&x3); // 11
    x3 = t1.add(&t2); // 12
    t4 = t4.sub(&x3); // 13
    x3 = p.x.add(&p.z); // 14
    let mut y3 = q.x.add(&q.z); // 15
    x3 = x3.mul(&y3); // 16
    y3 = t0.add(&t2); // 17
    y3 = x3.sub(&y3); // 18
    let mut z3 = b.mul(&t2); // 19
    x3 = y3.sub(&z3); // 20
    z3 = x3.add(&x3); // 21
    x3 = x3.add(&z3); // 22
    z3 = t1.sub(&x3); // 23
    x3 = t1.add(&x3); // 24
    y3 = b.mul(&y3); // 25
    t1 = t2.add(&t2); // 26
    t2 = t1.add(&t2); // 27
    y3 = y3.sub(&t2); // 28
    y3 = y3.sub(&t0); // 29
    t1 = y3.add(&y3); // 30
    y3 = t1.add(&y3); // 31
    t1 = t0.add(&t0); // 32
    t0 = t1.add(&t0); // 33
    t0 = t0.sub(&t2); // 34
    t1 = t4.mul(&y3); // 35
    t2 = t0.mul(&y3); // 36
    y3 = x3.mul(&z3); // 37
    y3 = y3.add(&t2); // 38
    x3 = t3.mul(&x3); // 39
    x3 = x3.sub(&t1); // 40
    z3 = t4.mul(&z3); // 41
    t1 = t3.mul(&t0); // 42
    z3 = z3.add(&t1); // 43
    for t in [&mut t0, &mut t1, &mut t2, &mut t3, &mut t4] {
        t.wipe();
    }
    Point {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// 2p for ANY point of the curve. RCB 2016, Algorithm 6.
fn double<F: Field>(p: &Point<F>, b: &F) -> Point<F> {
    let mut t0 = p.x.sqr(); //  1
    let mut t1 = p.y.sqr(); //  2
    let mut t2 = p.z.sqr(); //  3
    let mut t3 = p.x.mul(&p.y); //  4
    t3 = t3.add(&t3); //  5
    let mut z3 = p.x.mul(&p.z); //  6
    z3 = z3.add(&z3); //  7
    let mut y3 = b.mul(&t2); //  8
    y3 = y3.sub(&z3); //  9
    let mut x3 = y3.add(&y3); // 10
    y3 = x3.add(&y3); // 11
    x3 = t1.sub(&y3); // 12
    y3 = t1.add(&y3); // 13
    y3 = x3.mul(&y3); // 14
    x3 = x3.mul(&t3); // 15
    t3 = t2.add(&t2); // 16
    t2 = t2.add(&t3); // 17
    z3 = b.mul(&z3); // 18
    z3 = z3.sub(&t2); // 19
    z3 = z3.sub(&t0); // 20
    t3 = z3.add(&z3); // 21
    z3 = z3.add(&t3); // 22
    t3 = t0.add(&t0); // 23
    t0 = t3.add(&t0); // 24
    t0 = t0.sub(&t2); // 25
    t0 = t0.mul(&z3); // 26
    y3 = y3.add(&t0); // 27
    t0 = p.y.mul(&p.z); // 28
    t0 = t0.add(&t0); // 29
    z3 = t0.mul(&z3); // 30
    x3 = x3.sub(&z3); // 31
    z3 = t0.mul(&t1); // 32
    z3 = z3.add(&z3); // 33
    z3 = z3.add(&z3); // 34
    for t in [&mut t0, &mut t1, &mut t2, &mut t3] {
        t.wipe();
    }
    Point {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// `table[index]`, index in 0..15 secret: every entry is read, the wanted one is kept by a mask
/// that went through a value barrier (`ct_mask_u64`).
fn table_select<F: Field>(table: &[Point<F>; 16], index: u8) -> Point<F> {
    let mut r = Point {
        x: F::ZERO,
        y: F::ZERO,
        z: F::ZERO,
    };
    for (j, entry) in table.iter().enumerate() {
        let mask = ct_mask_u64(ct_is_zero_u64((j as u8 ^ index) as u64));
        r.x.or_masked(&entry.x, mask);
        r.y.or_masked(&entry.y, mask);
        r.z.or_masked(&entry.z, mask);
    }
    r
}

/// k * base. `k`: big-endian bytes, secret, any value. Fixed 4-bit windows (the hex digits of
/// k), most significant first; the complete formulas make leading zero windows and the table
/// entry 0 (infinity) ordinary cases.
fn scalar_mult<F: Field>(k: &[u8], base: &Point<F>, b: &F) -> Point<F> {
    let mut table = [Point::<F>::infinity(); 16];
    table[1] = *base;
    for i in (2..16).step_by(2) {
        table[i] = double(&table[i / 2], b);
        table[i + 1] = add(&table[i], base, b);
    }
    let mut acc = Point::<F>::infinity();
    for byte in k {
        for shift in [4u8, 0u8] {
            let nibble = (*byte >> shift) & 15;
            acc = double(&acc, b);
            acc = double(&acc, b);
            acc = double(&acc, b);
            acc = double(&acc, b);
            let mut sel = table_select(&table, nibble);
            acc = add(&acc, &sel, b);
            sel.wipe();
        }
    }
    for t in table.iter_mut() {
        t.wipe();
    }
    acc
}

/// a^(p-2) = 1/a (0 for a = 0): square-and-multiply over the bits of the PUBLIC exponent p - 2.
fn invert<F: Field>(c: &Params, a: &F) -> F {
    let mut acc = F::one();
    let last = c.flen - 1;
    for (i, pb) in c.p.iter().enumerate() {
        // the last byte of p is 0xff on both curves
        let e = if i == last { pb.wrapping_sub(2) } else { *pb };
        for bit in (0..8).rev() {
            acc = acc.sqr();
            if (e >> bit) & 1 == 1 {
                // public: a bit of the exponent p - 2
                acc = acc.mul(a);
            }
        }
    }
    acc
}

/// Affine coordinates as big-endian bytes (`y` optional). Returns 1 for a finite point, 0 for
/// the point at infinity. Constant time; the returned flag is still secret here.
fn to_affine<F: Field>(c: &Params, p: &Point<F>, x: &mut [u8], y: Option<&mut [u8]>) -> u8 {
    let mut zb = [0u8; MAXF];
    p.z.to_be(&mut zb[..c.flen]);
    let finite = bytes_nonzero(&zb[..c.flen]);
    let mut zi = invert(c, &p.z);
    let mut t = p.x.mul(&zi);
    t.to_be(x);
    if let Some(y) = y {
        t = p.y.mul(&zi);
        t.to_be(y);
    }
    zi.wipe();
    t.wipe();
    memzero(&mut zb);
    finite
}

// ---- public keys (public data: this part may take data-dependent time) ------------------------

/// Full public-key validation (SP 800-56A Rev. 3 Sec. 5.6.2.3.3) of `0x04 || X || Y`; the point
/// with Z = 1 if the key is valid. See [`crate`] documentation of `validate_public`.
fn decode_public<F: Field>(c: &Params, b: &F, pk: &[u8]) -> Option<Point<F>> {
    if pk.len() != 1 + 2 * c.flen || pk[0] != 0x04 {
        return None; // public: length and form of the encoding
    }
    let (xb, yb) = pk[1..].split_at(c.flen);
    if bytes_lt(xb, c.p) == 0 || bytes_lt(yb, c.p) == 0 {
        return None; // public: a coordinate is not reduced
    }
    let x = F::from_be(xb);
    let y = F::from_be(yb);
    let lhs = y.sqr();
    let rhs = x.sqr().mul(&x).sub(&x.add(&x).add(&x)).add(b);
    let mut lb = [0u8; MAXF];
    let mut rb = [0u8; MAXF];
    lhs.to_be(&mut lb[..c.flen]);
    rhs.to_be(&mut rb[..c.flen]);
    if lb != rb {
        return None; // public: the point is not on the curve
    }
    Some(Point { x, y, z: F::one() })
}

/// `0x04 || X || Y` of d * G; d must already be known to be in [1, n-1].
fn base_mult<F: Field>(c: &Params, d: &[u8]) -> Result<Vec<u8>, NcError> {
    let b = F::from_be(c.b);
    let g = Point {
        x: F::from_be(c.gx),
        y: F::from_be(c.gy),
        z: F::one(),
    };
    let mut r = scalar_mult(d, &g, &b);
    let mut out = vec![0u8; 1 + 2 * c.flen];
    out[0] = 0x04;
    let (xo, yo) = out[1..].split_at_mut(c.flen);
    let finite = to_affine(c, &r, xo, Some(yo));
    r.wipe();
    // public: "d * G is the point at infinity" never holds for d in [1, n-1] (G has prime order
    // n); the flag is the constant 1 for every valid key. Kept as a defence against a fault.
    if finite != 1 {
        memzero(&mut out);
        return Err(NcError::Internal);
    }
    Ok(out) // public: the public key
}

// ---- API (called by the per-curve modules of lib.rs) ------------------------------------------

pub(crate) fn validate_public<F: Field>(c: &Params, pk: &[u8]) -> bool {
    let b = F::from_be(c.b);
    decode_public::<F>(c, &b, pk).is_some()
}

pub(crate) fn public_from_private<F: Field>(c: &Params, sk: &[u8]) -> Result<Vec<u8>, NcError> {
    if sk.len() != c.flen {
        return Err(NcError::InvalidLength);
    }
    // public: "the private key is in [1, n-1]" (constant-time comparison). Every key made by
    // keypair() gives 1; a 0 says only that the caller passed a value that is not a private key.
    if scalar_valid(c, sk) != 1 {
        return Err(NcError::InvalidInput);
    }
    base_mult::<F>(c, sk)
}

pub(crate) fn keypair<F: Field>(c: &Params) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let mut cand = [0u8; MAXF];
    let mut nm1 = [0u8; MAXF];
    nm1[..c.flen].copy_from_slice(c.n);
    nm1[c.flen - 1] -= 1; // n - 1 (n is odd)
                          // FIPS 186-5 A.2.2 / SP 800-56A Rev. 3 Sec. 5.6.1.2.2: c = len(n) random bits; if c > n - 2
                          // start again; d = c + 1.
    for _ in 0..KEYPAIR_MAX_TRIES {
        if let Err(e) = randombytes(&mut cand[..c.flen]) {
            memzero(&mut cand);
            return Err(e);
        }
        cand[0] &= c.topmask;
        // public: the rejection flag of the candidate (constant-time comparison). A rejected
        // candidate is discarded and wiped; for the accepted one the flag says "c <= n - 2",
        // which holds for every private key. The candidates are independent.
        if bytes_lt(&cand[..c.flen], &nm1[..c.flen]) != 1 {
            continue;
        }
        let mut carry = 1u32; // d = c + 1 <= n - 1: no overflow
        for byte in cand[..c.flen].iter_mut().rev() {
            carry += *byte as u32;
            *byte = carry as u8;
            carry >>= 8;
        }
        let pk = base_mult::<F>(c, &cand[..c.flen]);
        let sk = cand[..c.flen].to_vec();
        memzero(&mut cand);
        return match pk {
            Ok(pk) => Ok((pk, sk)),
            Err(e) => {
                let mut sk = sk;
                memzero(&mut sk);
                Err(e)
            }
        };
    }
    memzero(&mut cand);
    Err(NcError::Rng) // 64 rejected candidates in a row: the generator is broken
}

pub(crate) fn shared_secret<F: Field>(
    c: &Params,
    sk: &[u8],
    peer_pk: &[u8],
) -> Result<Vec<u8>, NcError> {
    if sk.len() != c.flen || peer_pk.len() != 1 + 2 * c.flen {
        return Err(NcError::InvalidLength);
    }
    let b = F::from_be(c.b);
    // 1. full validation of the peer key (public data) - before the private key is touched
    let q = decode_public::<F>(c, &b, peer_pk).ok_or(NcError::InvalidInput)?;
    // 2. the private key must be in [1, n-1]
    // public: the verdict, see public_from_private
    if scalar_valid(c, sk) != 1 {
        return Err(NcError::InvalidInput);
    }
    // 3. P = d * Q; z = x-coordinate of P (SP 800-56A Rev. 3 Sec. 5.7.1.2 with h = 1)
    let mut r = scalar_mult(sk, &q, &b);
    let mut ss = vec![0u8; c.flen];
    let finite = to_affine(c, &r, &mut ss, None);
    r.wipe();
    // public: "P is the point at infinity" never holds (Q has prime order n, 0 < d < n); the
    // flag is the constant 1 for all valid inputs. Kept as a defence against a fault or a bug.
    if finite != 1 {
        memzero(&mut ss);
        return Err(NcError::Internal);
    }
    Ok(ss)
}
