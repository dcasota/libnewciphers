//! Differential tests of the quat-base port against the C reference library.
//!
//! The vector files `tests/data/qb_base_<variant>.txt` and `tests/data/qb_lll_<variant>.txt` were
//! produced by the C harness stored as `tests/data/qb_harness_c.txt` (a C source file; its header
//! describes how it is built and which groups go into which file), linked against the C reference
//! build of the same parameter set. It calls the C functions on deterministic pseudo-random
//! inputs, on lattices of ideals produced by the upstream ideal code, and (group `real`) on the
//! inputs that the lattice-reduction entry points receive during real key generation + signing
//! runs. Every line holds the inputs in full, followed by running FNV-1a marks over all outputs
//! (the `bitlen` and the `NLIMBS(bitlen)` significant limbs of every `ibz_t`, plus all integer
//! return values and, where randomness is consumed, the next bytes of the PRNG stream). The tests
//! recompute every line with the Rust port and compare the marks, so values, `bitlen` bounds and
//! PRNG consumption must all agree with C.
//!
//! Marks of functions that need the quat-top layer (`quat_ideal_reduce_basis`,
//! `quat_lattice_sample_from_ball`) are only checked when the feature `quat2` is enabled.

use super::*;
use crate::prng::PrngDomain;

struct Tok<'a> {
    it: std::str::SplitWhitespace<'a>,
}

impl<'a> Tok<'a> {
    fn word(&mut self) -> &'a str {
        self.it.next().expect("missing token")
    }
    fn int(&mut self) -> i64 {
        self.word().parse::<i64>().expect("bad integer")
    }
    fn ibz(&mut self) -> Ibz {
        let w = self.word();
        let (bl, limbs) = w.split_once(':').expect("bad ibz token");
        let mut x = Ibz {
            bitlen: bl.parse::<i32>().expect("bad bitlen"),
            limbs: [0; IBZ_NLIMBS],
        };
        for (i, l) in limbs.split(',').enumerate() {
            x.limbs[i] = u64::from_str_radix(l, 16).expect("bad limb");
        }
        x
    }
    fn vec2(&mut self) -> IbzVec2 {
        IbzVec2 {
            v: [self.ibz(), self.ibz()],
        }
    }
    fn vec4(&mut self) -> IbzVec4 {
        IbzVec4 {
            v: [self.ibz(), self.ibz(), self.ibz(), self.ibz()],
        }
    }
    fn mat2(&mut self) -> IbzMat2x2 {
        let mut m = IbzMat2x2::default();
        for i in 0..2 {
            for j in 0..2 {
                m.m[i][j] = self.ibz();
            }
        }
        m
    }
    fn mat4(&mut self) -> IbzMat4x4 {
        let mut m = IbzMat4x4::default();
        for i in 0..4 {
            for j in 0..4 {
                m.m[i][j] = self.ibz();
            }
        }
        m
    }
    fn elem(&mut self) -> QuatAlgElem {
        let denom = self.ibz();
        let coord = self.vec4();
        QuatAlgElem { denom, coord }
    }
    fn lat(&mut self) -> QuatLattice {
        let denom = self.ibz();
        let basis = self.mat4();
        QuatLattice { denom, basis }
    }
    fn seed(&mut self) -> [u8; 48] {
        let w = self.word();
        let mut s = [0u8; 48];
        for i in 0..48 {
            s[i] = u8::from_str_radix(&w[2 * i..2 * i + 2], 16).expect("bad seed");
        }
        s
    }
}

struct Hs {
    h: u64,
    marks: Vec<u64>,
}

impl Hs {
    fn new() -> Self {
        Hs {
            h: 0xcbf29ce484222325,
            marks: Vec::new(),
        }
    }
    fn u64(&mut self, v: u64) {
        for i in 0..8 {
            self.h ^= (v >> (8 * i)) & 0xff;
            self.h = self.h.wrapping_mul(0x100000001b3);
        }
    }
    fn int(&mut self, v: i32) {
        self.u64(v as i64 as u64);
    }
    fn ibz(&mut self, a: &Ibz) {
        self.u64(a.bitlen as i64 as u64);
        for i in 0..(NLIMBS(a.bitlen) as usize) {
            self.u64(a.limbs[i]);
        }
    }
    fn vec2(&mut self, v: &IbzVec2) {
        self.ibz(&v.v[0]);
        self.ibz(&v.v[1]);
    }
    fn vec4(&mut self, v: &IbzVec4) {
        for i in 0..4 {
            self.ibz(&v.v[i]);
        }
    }
    fn mat2(&mut self, m: &IbzMat2x2) {
        for i in 0..2 {
            for j in 0..2 {
                self.ibz(&m.m[i][j]);
            }
        }
    }
    fn mat4(&mut self, m: &IbzMat4x4) {
        for i in 0..4 {
            for j in 0..4 {
                self.ibz(&m.m[i][j]);
            }
        }
    }
    fn elem(&mut self, e: &QuatAlgElem) {
        self.ibz(&e.denom);
        self.vec4(&e.coord);
    }
    fn lat(&mut self, l: &QuatLattice) {
        self.ibz(&l.denom);
        self.mat4(&l.basis);
    }
    fn mark(&mut self) {
        self.marks.push(self.h);
    }
}

fn seed_prng(seed: &[u8; 48]) {
    nc_common::set_randombytes_nist_drbg(seed);
    crate::prng::prng_seed().expect("prng_seed");
}

/// The initial states of finit.c (`Default` impls and `*_init` functions).
fn t_init(h: &mut Hs) {
    let mut e = QuatAlgElem {
        denom: QB_IBZ_ZEROED,
        coord: IbzVec4 {
            v: [QB_IBZ_ZEROED; 4],
        },
    };
    quat_alg_elem_init(&mut e);
    let mut l = QuatLattice {
        denom: QB_IBZ_ZEROED,
        basis: IbzMat4x4 {
            m: [[QB_IBZ_ZEROED; 4]; 4],
        },
    };
    quat_lattice_init(&mut l);
    let mut id = QuatIdeal {
        x: QB_IBZ_ZEROED,
        y: QB_IBZ_ZEROED,
        norm: QB_IBZ_ZEROED,
    };
    quat_ideal_init(&mut id);
    let mut v2 = IbzVec2 {
        v: [QB_IBZ_ZEROED; 2],
    };
    ibz_vec_2_init(&mut v2);
    let mut v4 = IbzVec4 {
        v: [QB_IBZ_ZEROED; 4],
    };
    ibz_vec_4_init(&mut v4);
    let mut m2 = IbzMat2x2 {
        m: [[QB_IBZ_ZEROED; 2]; 2],
    };
    ibz_mat_2x2_init(&mut m2);
    let mut m4 = IbzMat4x4 {
        m: [[QB_IBZ_ZEROED; 4]; 4],
    };
    ibz_mat_4x4_init(&mut m4);
    let mut x = QB_IBZ_ZEROED;
    ibz_init(&mut x);
    h.elem(&e);
    h.lat(&l);
    h.ibz(&id.x);
    h.ibz(&id.y);
    h.ibz(&id.norm);
    h.vec2(&v2);
    h.vec4(&v4);
    h.mat2(&m2);
    h.mat4(&m4);
    h.ibz(&x);
    h.ibz(&qb_quatalg_pinfty().p);
    h.mark();
}

fn t_alg(t: &mut Tok, h: &mut Hs) {
    let pui = t.int();
    let p = t.ibz();
    let a = t.elem();
    let b = t.elem();
    let mut s = [0i32; 5];
    for x in s.iter_mut() {
        *x = t.int() as i32;
    }
    let mut alg = QuatAlg::default();
    if pui < 0 {
        quat_alg_init_set(&mut alg, &p);
    } else {
        quat_alg_init_set_ui(&mut alg, pui as u32);
    }
    h.ibz(&alg.p);
    h.mark();
    let mut r = QuatAlgElem::default();
    quat_alg_coord_mul(&mut r.coord, &a.coord, &b.coord, &alg);
    h.vec4(&r.coord);
    h.mark();
    let mut ra = QuatAlgElem::default();
    let mut rb = QuatAlgElem::default();
    quat_alg_equal_denom(&mut ra, &mut rb, &a, &b);
    h.elem(&ra);
    h.elem(&rb);
    h.mark();
    quat_alg_add(&mut r, &a, &b);
    h.elem(&r);
    h.mark();
    quat_alg_sub(&mut r, &a, &b);
    h.elem(&r);
    h.mark();
    quat_alg_mul(&mut r, &a, &b, &alg);
    h.elem(&r);
    h.mark();
    let mut num = Ibz::default();
    let mut den = Ibz::default();
    quat_alg_norm(&mut num, &mut den, &a, &alg);
    h.ibz(&num);
    h.ibz(&den);
    h.mark();
    quat_alg_scalar(&mut r, &a.coord.v[0], &b.denom);
    h.elem(&r);
    h.mark();
    quat_alg_conj(&mut r, &a);
    h.elem(&r);
    h.mark();
    quat_alg_elem_copy(&mut r, &a);
    quat_alg_normalize(&mut r);
    h.elem(&r);
    h.mark();
    let mut a2 = QuatAlgElem::default();
    quat_alg_elem_scalar_mul(&mut a2, &b.denom, &a);
    ibz_mul(&mut a2.denom, &a.denom, &b.denom);
    h.elem(&a2);
    h.int(quat_alg_elem_equal(&a, &b));
    h.int(quat_alg_elem_equal(&a, &a2));
    h.int(quat_alg_elem_is_zero(&a));
    h.mark();
    quat_alg_elem_scalar_mul(&mut r, &b.coord.v[1], &a);
    h.elem(&r);
    h.mark();
    quat_alg_elem_copy(&mut r, &b);
    h.elem(&r);
    quat_alg_elem_copy_ibz(
        &mut r,
        &a.denom,
        &b.coord.v[3],
        &b.coord.v[2],
        &a.coord.v[1],
        &a.coord.v[0],
    );
    h.elem(&r);
    h.mark();
    quat_alg_elem_set(&mut r, s[0], s[1], s[2], s[3], s[4]);
    h.elem(&r);
    h.mark();
}

fn t_lat(t: &mut Tok, h: &mut Hs) {
    let a = t.lat();
    let b = t.lat();
    let x = t.elem();
    h.int(ibz_mat_4x4_is_triangular(&a.basis));
    h.int(ibz_mat_4x4_is_hnf(&a.basis));
    h.mark();
    let mut red = QuatLattice::default();
    quat_lattice_reduce_denom(&mut red, &a);
    h.lat(&red);
    h.mark();
    let mut c = IbzVec4::default();
    let in_a = quat_lattice_contains(Some(&mut c), &a, &x);
    h.int(in_a);
    h.vec4(&c);
    h.int(quat_lattice_contains(None, &b, &x));
    h.mark();
    h.int(quat_lattice_inclusion(&b, &a));
    h.int(quat_lattice_inclusion(&a, &b));
    h.int(quat_lattice_equal(&a, &b));
    h.int(quat_lattice_equal(&a, &a));
    h.mark();
    let mut g = IbzMat4x4::default();
    quat_lattice_gram(&mut g, &a);
    h.mat4(&g);
    h.mark();
    let mut prim = IbzVec4::default();
    let mut content = Ibz::default();
    if in_a != 0 {
        // precondition of quat_alg_make_primitive: x is in the lattice
        quat_alg_make_primitive(&mut prim, &mut content, &x, &a);
        h.vec4(&prim);
        h.ibz(&content);
    }
    h.mark();
}

fn t_hnf(t: &mut Tok, h: &mut Hs) {
    let m = t.mat4();
    h.int(ibz_mat_4x4_is_hnf(&m));
    h.int(ibz_mat_4x4_is_triangular(&m));
    h.mark();
}

fn t_dim2(t: &mut Tok, h: &mut Hs) {
    let a = t.mat2();
    let b = t.mat2();
    let v = t.vec2();
    let w = t.vec2();
    let m = t.ibz();
    let a0 = t.int() as i32;
    let a1 = t.int() as i32;
    let mut det = Ibz::default();
    let mut r = IbzVec2::default();
    let mut rm = IbzMat2x2::default();
    ibz_mat_2x2_det_from_ibz(&mut det, &a.m[0][0], &a.m[0][1], &a.m[1][0], &a.m[1][1]);
    h.ibz(&det);
    h.mark();
    ibz_mat_2x2_eval(&mut r, &a, &v);
    h.vec2(&r);
    h.mark();
    ibz_mat_2x2_scalar_mul(&mut rm, &m, &a);
    h.mat2(&rm);
    h.mark();
    ibz_mat_2x2_mul(&mut rm, &a, &b);
    h.mat2(&rm);
    h.mark();
    let mut inv = IbzMat2x2::default();
    let mut det = Ibz::default();
    h.int(ibz_mat_2x2_inv_with_det_as_denom(
        Some(&mut inv),
        Some(&mut det),
        &a,
    ));
    h.mat2(&inv);
    h.ibz(&det);
    h.int(ibz_mat_2x2_inv_with_det_as_denom(None, None, &b));
    h.mark();
    ibz_mat_2x2_mul_mod(&mut rm, &a, &b, &m);
    h.mat2(&rm);
    h.mark();
    let mut inv = IbzMat2x2::default();
    h.int(ibz_mat_2x2_inv_mod(&mut inv, &a, &m));
    h.mat2(&inv);
    h.mark();
    ibz_vec_2_add(&mut r, &v, &w);
    h.vec2(&r);
    ibz_vec_2_sub(&mut r, &v, &w);
    h.vec2(&r);
    h.int(ibz_vec_2_is_zero(&v));
    h.int(ibz_vec_2_is_zero(&w));
    h.int(ibz_vec_2_gaussian_is_unit(&v));
    h.mark();
    ibz_vec_2_gaussian_mul(&mut r, &v, &w);
    h.vec2(&r);
    h.mark();
    if ibz_vec_2_is_zero(&w) == 0 {
        let mut q = IbzVec2::default();
        let mut rr = IbzVec2::default();
        ibz_vec_2_gaussian_euclidean_division(Some(&mut q), Some(&mut rr), &v, &w);
        h.vec2(&q);
        h.vec2(&rr);
    }
    h.mark();
    ibz_vec_2_gaussian_gcd(&mut r, &v, &w);
    h.vec2(&r);
    h.mark();
    ibz_mat_2x2_copy(&mut rm, &b);
    h.mat2(&rm);
    ibz_mat_2x2_set(&mut rm, a0, a1, -a1, a0 / 2);
    h.mat2(&rm);
    ibz_vec_2_set(&mut r, a1, a0);
    h.vec2(&r);
    ibz_vec_2_copy(&mut r, &w);
    h.vec2(&r);
    h.mark();
}

fn t_norm2(t: &mut Tok, h: &mut Hs) {
    let mut a = t.mat2();
    let e = t.int() as i32;
    ibz_mat_2x2_normalize(&mut a, e);
    h.mat2(&a);
    h.mark();
}

fn t_dim4(t: &mut Tok, h: &mut Hs) {
    let a = t.mat4();
    let b = t.mat4();
    let v = t.vec4();
    let w = t.vec4();
    let s = t.ibz();
    let mut si = [0i32; 4];
    for x in si.iter_mut() {
        *x = t.int() as i32;
    }
    let mut rm = IbzMat4x4::default();
    let mut r = IbzVec4::default();
    let mut c = Ibz::default();
    ibz_mat_4x4_mul(&mut rm, &a, &b);
    h.mat4(&rm);
    h.mark();
    ibz_vec_4_add(&mut r, &v, &w);
    h.vec4(&r);
    ibz_vec_4_sub(&mut r, &v, &w);
    h.vec4(&r);
    h.mark();
    ibz_vec_4_content(&mut c, &v);
    h.ibz(&c);
    h.int(ibz_vec_4_is_zero(&v));
    h.int(ibz_vec_4_is_zero(&w));
    h.mark();
    ibz_vec_4_scalar_mul(&mut r, &s, &w);
    h.vec4(&r);
    let tmp = r;
    h.int(ibz_vec_4_scalar_div(&mut r, &s, &tmp));
    h.vec4(&r);
    h.int(ibz_vec_4_scalar_div(&mut r, &s, &v));
    h.vec4(&r);
    h.mark();
    ibz_mat_4x4_transpose(&mut rm, &a);
    h.mat4(&rm);
    ibz_mat_4x4_zero(&mut rm);
    h.mat4(&rm);
    ibz_mat_4x4_identity(&mut rm);
    h.mat4(&rm);
    h.int(ibz_mat_4x4_equal(&a, &b));
    h.int(ibz_mat_4x4_equal(&a, &a));
    h.mark();
    ibz_mat_4x4_scalar_mul(&mut rm, &s, &a);
    h.mat4(&rm);
    ibz_mat_4x4_gcd(&mut c, &b);
    h.ibz(&c);
    h.int(ibz_mat_4x4_scalar_div(&mut rm, &s, &b));
    h.mat4(&rm);
    h.mark();
    let mut inv = IbzMat4x4::default();
    let mut det = Ibz::default();
    h.int(ibz_mat_4x4_inv_with_det_as_denom(
        Some(&mut inv),
        Some(&mut det),
        &a,
    ));
    h.mat4(&inv);
    h.ibz(&det);
    h.int(ibz_mat_4x4_inv_with_det_as_denom(None, Some(&mut det), &b));
    h.ibz(&det);
    h.int(ibz_mat_4x4_inv_with_det_as_denom(None, None, &b));
    h.mark();
    ibz_mat_4x4_eval(&mut r, &a, &v);
    h.vec4(&r);
    ibz_mat_4x4_eval_t(&mut r, &v, &a);
    h.vec4(&r);
    quat_qf_eval(&mut c, &a, &v);
    h.ibz(&c);
    h.mark();
    ibz_mat_4x4_copy(&mut rm, &b);
    h.mat4(&rm);
    ibz_vec_4_set(&mut r, si[0], si[1], si[2], si[3]);
    h.vec4(&r);
    ibz_vec_4_copy(&mut r, &w);
    h.vec4(&r);
    ibz_vec_4_copy_ibz(&mut r, &v.v[3], &w.v[2], &v.v[1], &w.v[0]);
    h.vec4(&r);
    ibz_mat_4x4_inv_make_coeff_pmp(&mut c, &v.v[0], &v.v[1], &v.v[2], &w.v[0], &w.v[1], &w.v[2]);
    h.ibz(&c);
    ibz_mat_4x4_inv_make_coeff_mpm(&mut c, &v.v[0], &v.v[1], &v.v[2], &w.v[0], &w.v[1], &w.v[2]);
    h.ibz(&c);
    h.mark();
}

fn t_int(t: &mut Tok, h: &mut Hs) {
    let a = t.ibz();
    let b = t.ibz();
    let mut r = Ibz::default();
    ibz_sum_two_squares(&mut r, &a, &b);
    h.ibz(&r);
    h.mark();
    ibz_rounded_div(&mut r, &a, &b);
    h.ibz(&r);
    h.mark();
}

fn t_corn(t: &mut Tok, h: &mut Hs) {
    let p = t.ibz();
    let mut x = Ibz::default();
    let mut y = Ibz::default();
    h.int(ibz_cornacchia_prime(&mut x, &mut y, &p));
    h.ibz(&x);
    h.ibz(&y);
    h.mark();
}

fn t_sos(t: &mut Tok, h: &mut Hs) {
    let p = t.ibz();
    let r = t.ibz();
    let mut x = Ibz::default();
    let mut y = Ibz::default();
    quat_lll_dim2_sumofsquares(&mut x, &mut y, &p, &r);
    h.ibz(&x);
    h.ibz(&y);
    h.mark();
}

fn t_prime(t: &mut Tok, h: &mut Hs) {
    let seed = t.seed();
    let is3 = t.int() as i32;
    let bits = t.int() as i32;
    seed_prng(&seed);
    let mut p = Ibz::default();
    h.int(ibz_generate_random_prime(&mut p, is3, bits));
    h.ibz(&p);
    let mut nx = [0u8; 8];
    crate::prng::with_default_domain(|d| d.random_bytes(&mut nx));
    for b in nx {
        h.int(b as i32);
    }
    h.mark();
    crate::prng::prng_clear();
    nc_common::set_randombytes_hook(None);
}

fn t_sb(t: &mut Tok, h: &mut Hs) {
    let l = t.mat2();
    let det_bits = t.int() as i32;
    let mut r = IbzMat2x2::default();
    quat_lll_dim2_short_basis(&mut r, &l, det_bits);
    h.mat2(&r);
    h.mark();
}

fn t_o0(t: &mut Tok, h: &mut Hs) {
    let ideal = QuatIdeal {
        x: t.ibz(),
        y: t.ibz(),
        norm: t.ibz(),
    };
    let hnf = t.lat();
    let bound = t.int() as i32;
    let alg = qb_quatalg_pinfty();
    let mut red = QuatLattice::default();
    quat_lll_reduce_O0_ideal(&mut red, &hnf, &alg, bound);
    h.lat(&red);
    h.mark();
    #[cfg(feature = "quat2")]
    {
        let mut red = QuatLattice::default();
        quat_ideal_reduce_basis(&mut red, &ideal);
        h.lat(&red);
        h.mark();
    }
    let _ = ideal;
}

fn t_dual(t: &mut Tok, h: &mut Hs) {
    let prod = t.lat();
    let radius = t.ibz();
    let seed = t.seed();
    let alg = qb_quatalg_pinfty();
    let mut red = QuatLattice::default();
    let mut gd = [Ibz::default(); 4];
    let mut ainv = IbzMat4x4::default();
    quat_lll_dual_reduce_ideal(&mut red, &mut gd, &mut ainv, &prod, &alg);
    h.lat(&red);
    h.mark();
    for g in gd.iter() {
        h.ibz(g);
    }
    h.mark();
    h.mat4(&ainv);
    h.mark();
    let mut rad = Ibz::default();
    ibz_mul_2exp(&mut rad, &radius, 1);
    let mut box_ = IbzVec4::default();
    let mut u = IbzMat4x4::default();
    h.int(quat_lattice_bound_parallelogram(
        &mut box_, &mut u, &prod, &rad,
    ));
    h.vec4(&box_);
    h.mat4(&u);
    h.mark();
    #[cfg(feature = "quat2")]
    {
        seed_prng(&seed);
        let mut dom = PrngDomain::unseeded();
        assert_eq!(dom.seed(crate::prng::DS_RESPONSE_DOMAIN), 0);
        let mut res = QuatAlgElem::default();
        let mut rn = Ibz::default();
        let ok = quat_lattice_sample_from_ball(&mut res, Some(&mut rn), &prod, &radius, &mut dom);
        h.int(ok);
        if ok != 0 {
            h.elem(&res);
            h.ibz(&rn);
        }
        let mut nx = [0u8; 8];
        dom.random_bytes(&mut nx);
        for b in nx {
            h.int(b as i32);
        }
        h.mark();
        let ok = quat_lattice_sample_from_ball(&mut res, None, &prod, &radius, &mut dom);
        h.int(ok);
        if ok != 0 {
            h.elem(&res);
        }
        h.mark();
        crate::prng::prng_clear();
        nc_common::set_randombytes_hook(None);
    }
    let _ = (seed, PrngDomain::unseeded());
}

fn t_lg2(t: &mut Tok, h: &mut Hs) {
    let dk = t.ibz();
    let dkp1 = t.ibz();
    let mu = t.ibz();
    let p = t.int() as i32;
    let its = t.int() as i32;
    let mut g = QuatLllGram2::default();
    quat_lll_materialise_block(&mut g, &dk, &dkp1, &mu, p);
    h.ibz(&g.a);
    h.ibz(&g.b);
    h.ibz(&g.c);
    h.int(g.e);
    h.mark();
    let mut u = [[QB_IBZ_ZEROED; 2]; 2];
    quat_lll_gram_lehmer(&mut g, &mut u, its);
    h.ibz(&g.a);
    h.ibz(&g.b);
    h.ibz(&g.c);
    h.int(g.e);
    for row in u.iter() {
        for x in row.iter() {
            h.ibz(x);
        }
    }
    h.mark();
}

/// Runs all lines of a vector file; returns the number of lines per test name.
fn run_file(kind: &str) -> std::collections::BTreeMap<String, usize> {
    // QB_VECTOR_DIR may point to a directory with (larger) vector files of the same format.
    let dir = std::env::var("QB_VECTOR_DIR")
        .unwrap_or_else(|_| format!("{}/tests/data", env!("CARGO_MANIFEST_DIR")));
    let path = format!("{}/qb_{}_{}.txt", dir, kind, super::super::params::VARIANT);
    // The file must really be inside that directory (links and ".." resolved).
    let base = std::fs::canonicalize(&dir).unwrap_or_else(|e| panic!("cannot resolve {dir}: {e}"));
    let real = std::fs::canonicalize(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    if !real.starts_with(&base) {
        panic!("{path} is outside {dir}");
    }
    let text = std::fs::read_to_string(&real).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    let mut counts = std::collections::BTreeMap::new();
    for (ln, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let (lhs, rhs) = line
            .split_once(" = ")
            .unwrap_or_else(|| panic!("{path}:{}: no marks", ln + 1));
        let expected: Vec<u64> = rhs
            .split_whitespace()
            .map(|w| u64::from_str_radix(w, 16).expect("bad mark"))
            .collect();
        let mut t = Tok {
            it: lhs.split_whitespace(),
        };
        let name = t.word();
        let mut h = Hs::new();
        // number of trailing marks that need the quat-top layer (feature `quat2`)
        let mut top_marks = 0usize;
        match name {
            "init" => t_init(&mut h),
            "alg" => t_alg(&mut t, &mut h),
            "lat" => t_lat(&mut t, &mut h),
            "hnf" => t_hnf(&mut t, &mut h),
            "dim2" => t_dim2(&mut t, &mut h),
            "norm2" => t_norm2(&mut t, &mut h),
            "dim4" => t_dim4(&mut t, &mut h),
            "int" => t_int(&mut t, &mut h),
            "corn" => t_corn(&mut t, &mut h),
            "sos" => t_sos(&mut t, &mut h),
            "prime" => t_prime(&mut t, &mut h),
            "sb" => t_sb(&mut t, &mut h),
            "o0" => {
                top_marks = 1;
                t_o0(&mut t, &mut h)
            }
            "dual" => {
                top_marks = 2;
                t_dual(&mut t, &mut h)
            }
            "lg2" => t_lg2(&mut t, &mut h),
            other => panic!("{path}:{}: unknown test {other}", ln + 1),
        }
        assert!(
            t.it.next().is_none(),
            "{path}:{}: {name}: unconsumed input tokens",
            ln + 1
        );
        if cfg!(feature = "quat2") {
            top_marks = 0;
        }
        assert_eq!(
            h.marks.len() + top_marks,
            expected.len(),
            "{path}:{}: {name}: number of marks",
            ln + 1
        );
        for (i, m) in h.marks.iter().enumerate() {
            assert_eq!(
                *m,
                expected[i],
                "{path}:{}: {name}: mark {i} differs from the C reference",
                ln + 1
            );
        }
        *counts.entry(name.to_string()).or_insert(0) += 1;
    }
    counts
}

#[test]
fn qb_base_vectors_match_c() {
    let counts = run_file("base");
    for name in [
        "init", "alg", "lat", "hnf", "dim2", "norm2", "dim4", "int", "corn", "sos", "prime", "sb",
    ] {
        assert!(
            counts.get(name).copied().unwrap_or(0) > 0,
            "no {name} vectors"
        );
    }
}

#[test]
fn qb_lll_vectors_match_c() {
    let counts = run_file("lll");
    // "sb" and "corn" lines of this file, and part of the "o0" and "dual" lines, are inputs captured
    // from real key generation + signing runs of the C library.
    for name in ["o0", "dual", "lg2", "sb", "corn"] {
        assert!(
            counts.get(name).copied().unwrap_or(0) > 0,
            "no {name} vectors"
        );
    }
}
