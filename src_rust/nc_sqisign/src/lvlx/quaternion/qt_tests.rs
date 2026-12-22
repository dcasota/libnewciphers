//! Differential tests of the quat-top layer (ideal / qlapoty / stdorder / protocol / consts) against the C
//! reference library.
//!
//! The transcripts `tests/data/qt_flow_lvl{1,3,5}.txt` were produced by a C harness linked against the
//! reference build of the same source tree (RADIX_64, NDEBUG, ref implementation). For every seed index `i`
//! the harness seeds the NIST CTR_DRBG with `seed[j] = i*37 + j*11 + 5`, calls `prng_seed()` and then runs
//! the quaternion part of key generation and signing exactly as `keygen.c` / `sign.c` / `id2iso.c` /
//! `dim2id2iso.c` call it (random prime-norm ideal in the "key" / "com" domains, small equivalent ideals,
//! qlapoty, a challenge ideal built like `id2iso_kernel_dlogs_to_ideal_even` from a kernel vector that the
//! harness derives by a 2-adic Hensel lift, `quat_response_element` and the auxiliary ideal in the "res"
//! domain, the final intersection and qlapoty), printing every output as `label bitlen limb0 limb1 ...`
//! (hex limbs, `ceil(bitlen/64)` of them). Lines starting with `in.` are inputs that the test parses; all
//! other lines must be reproduced exactly (values and `bitlen` bounds). `end.rand` / `end2.rand` are draws
//! from the default domain, which pin the total randomness consumption of that domain.
//!
//! After the flow, each seed has a block of direct calls (`d1` .. `d6`) that reach the branches the realistic
//! flow never takes (gcov on the C side: all lines of the four C files except `quat_ideal_copy`, three
//! `continue`s and the "loop2 found no solution" exit): the random sampling of `quat_qlapoty_loop_one` on
//! enlarged intervals (+ `quat_qlapoty_loop_two` on its result), `quat_qlapoty_initialize_bounds` on
//! synthetic bases (powers of 5, big interval, failure), ideals with a 2-power part, the product / Gram
//! matrix of small-norm ideals, `coprime_to` = NULL / composite, and a failing `quat_represent_integer`.
//! The library prints its "should never happen" diagnostics on stderr in the intended failure cases.
//! Harness source: `tests/data/qt_harness_c.txt` (a C file; link it against the reference library of the
//! level and run `qt_harness 0 <count>` with count = 9 / 6 / 5 for level 1 / 3 / 5).

use super::super::super::mp::*;
use super::super::super::params::{
    QUAT_qlapoty_used_power_of_two, CHALLENGE_BITS, IBZ_NLIMBS, RESPONSE_BITS, TORSION_EVEN_POWER,
};
use super::super::*;
use crate::prng::{PrngDomain, DS_COMMITMENT_DOMAIN, DS_KEYGEN_DOMAIN, DS_RESPONSE_DOMAIN};

struct Tr<'a> {
    lines: Vec<&'a str>,
    pos: usize,
}

fn fmt_z(label: &str, x: &Ibz) -> String {
    let n = ((x.bitlen + 63) / 64) as usize;
    let mut s = format!("{} {}", label, x.bitlen);
    for limb in &x.limbs[..n] {
        s.push_str(&format!(" {:x}", limb));
    }
    s
}

impl<'a> Tr<'a> {
    fn next(&mut self) -> &'a str {
        let l = self.lines[self.pos];
        self.pos += 1;
        l
    }
    fn done(&self) -> bool {
        self.pos >= self.lines.len()
    }
    fn expect(&mut self, got: String) {
        let pos = self.pos;
        let want = self.next();
        assert_eq!(got, want, "transcript line {}", pos + 1);
    }
    fn int(&mut self, label: &str, v: i32) {
        self.expect(format!("{} {}", label, v));
    }
    fn z(&mut self, label: &str, x: &Ibz) {
        self.expect(fmt_z(label, x));
    }
    fn elem(&mut self, label: &str, e: &QuatAlgElem) {
        self.z(&format!("{}.denom", label), &e.denom);
        for (i, c) in e.coord.v.iter().enumerate() {
            self.z(&format!("{}.c{}", label, i), c);
        }
    }
    fn ideal(&mut self, label: &str, e: &QuatIdeal) {
        self.z(&format!("{}.x", label), &e.x);
        self.z(&format!("{}.y", label), &e.y);
        self.z(&format!("{}.norm", label), &e.norm);
    }
    fn input(&mut self, label: &str) -> Ibz {
        let l = self.next();
        let mut it = l.split(' ');
        assert_eq!(it.next().unwrap(), label);
        let bitlen: i32 = it.next().unwrap().parse().unwrap();
        let mut limbs = [0u64; IBZ_NLIMBS];
        for (i, w) in it.enumerate() {
            limbs[i] = u64::from_str_radix(w, 16).unwrap();
        }
        Ibz { bitlen, limbs }
    }
}

fn qlap(tr: &mut Tr, label: &str, id: &QuatIdeal) -> i32 {
    let mut beta1 = QuatAlgElem::default();
    let mut theta = QuatAlgElem::default();
    let mut d1 = Ibz::default();
    let r = quat_qlapoty(&mut beta1, &mut d1, &mut theta, id);
    tr.int(&format!("{}.found", label), r);
    if r != 0 {
        tr.elem(&format!("{}.beta1", label), &beta1);
        tr.z(&format!("{}.d1", label), &d1);
        tr.elem(&format!("{}.theta", label), &theta);
    }
    r
}

fn run(tr: &mut Tr, idx: i32) {
    let alg = quatalg_pinfty();
    let mut seed = [0u8; 48];
    for (j, s) in seed.iter_mut().enumerate() {
        *s = (idx * 37 + (j as i32) * 11 + 5) as u8;
    }
    nc_common::set_randombytes_nist_drbg(&seed);
    crate::prng::prng_seed().unwrap();

    // ---- keygen ----
    let mut sk = QuatIdeal::default();
    let mut dom = PrngDomain::unseeded();
    assert_eq!(dom.seed(DS_KEYGEN_DOMAIN), 0);
    let found = quat_random_ideal_O0_given_prime_norm(&mut sk, &sec_degree(), &mut dom);
    tr.int("k1.found", found);
    tr.ideal("k1.sk", &sk);
    let c = sk;
    let found =
        quat_ideal_small_equivalent_coprime(None, &mut sk, &c, Some(&IBZ_CONST_ZERO), &mut dom);
    tr.int("k2.found", found);
    tr.ideal("k2.sk", &sk);
    dom.clear();
    qlap(tr, "k3", &sk);

    // ---- extra direct calls ----
    {
        let mut gen = QuatAlgElem::default();
        let mut equiv = QuatAlgElem::default();
        let mut red = QuatIdeal::default();
        let mut lat = QuatLattice::default();
        quat_ideal_shortest_equivalent(Some(&mut gen), Some(&mut equiv), &mut red, &sk);
        tr.elem("x1.gen", &gen);
        tr.elem("x1.equiv", &equiv);
        tr.ideal("x1.red", &red);
        quat_to_lattice(&mut lat, &sk);
        tr.z("x2.denom", &lat.denom);
        for (i, row) in lat.basis.m.iter().enumerate() {
            for (j, x) in row.iter().enumerate() {
                tr.z(&format!("x2.m{}{}", i, j), x);
            }
        }
        quat_ideal_odd_inert_gen(&mut gen, &sk);
        tr.elem("x3.gen", &gen);
        let r = quat_ideal_create_O0_inert(&mut red, &gen, &sk.norm);
        tr.int("x4.r", r);
        tr.ideal("x4.red", &red);
    }

    // ---- commitment ----
    let mut ideal_commit = QuatIdeal::default();
    assert_eq!(dom.seed(DS_COMMITMENT_DOMAIN), 0);
    let found = quat_random_ideal_O0_given_prime_norm(&mut ideal_commit, &com_degree(), &mut dom);
    tr.int("c1.found", found);
    tr.ideal("c1.com", &ideal_commit);
    let c = ideal_commit;
    let found = quat_ideal_small_equivalent_coprime(
        None,
        &mut ideal_commit,
        &c,
        Some(&IBZ_CONST_TWO),
        &mut dom,
    );
    tr.int("c2.found", found);
    tr.ideal("c2.com", &ideal_commit);
    dom.clear();
    qlap(tr, "c3", &ideal_commit);

    // ---- challenge ideal (tail of id2iso_kernel_dlogs_to_ideal_even) ----
    let f = CHALLENGE_BITS as i32;
    let vec = IbzVec2 {
        v: [tr.input("in.vec0"), tr.input("in.vec1")],
    };
    let mut ideal_chall_two = QuatIdeal::default();
    let mut chall_split = QuatAlgElem::default();
    {
        let mut two_pow = Ibz::default();
        let mut n = Ibz::default();
        let mut content = IbzVec4::default();
        let mut gen = QuatAlgElem::default();
        let mut split_test = QuatAlgElem::default();
        ibz_copy(&mut two_pow, &two_to_challenge_bits());
        ibz_set(&mut gen.denom, 2, 3);
        ibz_add(&mut gen.coord.v[0], &vec.v[0], &vec.v[0]);
        ibz_set(&mut gen.coord.v[1], -2, 3);
        ibz_add(&mut gen.coord.v[2], &vec.v[1], &vec.v[1]);
        ibz_copy(&mut gen.coord.v[3], &vec.v[1]);
        let c = gen.coord.v[0];
        ibz_add(&mut gen.coord.v[0], &c, &vec.v[1]);
        for x in gen.coord.v.iter_mut() {
            ibz_set_bound(x, f + 10);
        }
        quat_alg_elem_set(&mut split_test, 1, 1, 1, 0, 0);
        let c = split_test;
        quat_alg_mul(&mut split_test, &gen, &c, &alg);
        quat_alg_make_primitive(&mut content, &mut n, &split_test, &maxord_o0());
        if ibz_is_odd(&n) == 0 {
            let c = split_test.coord;
            ibz_vec_4_scalar_div(&mut split_test.coord, &n, &c);
            quat_alg_elem_copy(&mut gen, &split_test);
            quat_alg_elem_set(&mut chall_split, 1, 1, -1, 0, 0);
            ibz_mul_2exp(&mut two_pow, &IBZ_CONST_ONE, (f - 1) as _);
        } else {
            quat_alg_elem_set(&mut chall_split, 1, 1, 0, 0, 0);
        }
        let ec = quat_ideal_create_O0_pow_two(&mut ideal_chall_two, &gen, &two_pow);
        tr.int("h1.r", ec);
        tr.ideal("h1.chall", &ideal_chall_two);
        tr.elem("h1.split", &chall_split);
    }

    // ---- response ----
    let mut ideal_skchall = QuatIdeal::default();
    let mut aux_ideal = QuatIdeal::default();
    let mut ideal_skchall_aux = QuatIdeal::default();
    let mut resp_quat = QuatAlgElem::default();
    let mut sk_chall_quat = QuatAlgElem::default();
    let mut aux_split = QuatAlgElem::default();
    let mut deg_odd = Ibz::default();
    let mut remain = Ibz::default();
    let mut random_aux_norm = Ibz::default();
    let mut g = Ibz::default();
    let rb = RESPONSE_BITS as i32;
    assert_eq!(dom.seed(DS_RESPONSE_DOMAIN), 0);
    quat_response_element(
        &mut ideal_skchall,
        &mut resp_quat,
        &mut deg_odd,
        &mut sk_chall_quat,
        &sk,
        &ideal_chall_two,
        &chall_split,
        &ideal_commit,
        &mut dom,
        rb - 1,
    );
    tr.ideal("r1.skchall", &ideal_skchall);
    tr.elem("r1.resp", &resp_quat);
    tr.z("r1.deg", &deg_odd);
    tr.elem("r1.skq", &sk_chall_quat);
    ibz_gcd(&mut g, &ideal_skchall.norm, &ideal_commit.norm);
    tr.int("r1.coprime", ibz_is_one(&g));
    ibz_mul_2exp(&mut remain, &IBZ_CONST_ONE, rb as _);
    ibz_sub(&mut random_aux_norm, &remain, &deg_odd);
    ibz_set_bound(&mut random_aux_norm, rb + 1);
    let found = quat_random_ideal_O0_given_arbitrary_odd_norm(
        &mut aux_ideal,
        &mut aux_split,
        &random_aux_norm,
        &sk_chall_quat,
        &mut dom,
    );
    dom.clear();
    tr.int("r2.found", found);
    if found != 0 {
        tr.ideal("r2.aux", &aux_ideal);
        tr.elem("r2.split", &aux_split);
        quat_ideal_intersect_O0(
            &mut ideal_skchall_aux,
            &aux_ideal,
            &ideal_skchall,
            Some(&aux_split),
        );
        tr.ideal("r3.int", &ideal_skchall_aux);
        qlap(tr, "r4", &ideal_skchall_aux);
    }
    // state of the default domain after everything
    {
        let mut x = Ibz::default();
        ibz_rand_interval(&mut x, &IBZ_CONST_ZERO, &torsion_plus_2power());
        tr.z("end.rand", &x);
    }

    // ================= direct tests of rarely taken branches =================
    // ---- D1: qlapoty internals with enlarged sampling intervals ----
    {
        let mut gen = QuatAlgElem::default();
        let mut sm = QuatAlgElem::default();
        let mut alpha0 = QuatAlgElem::default();
        let mut small = QuatIdeal::default();
        let mut li = IbzMat2x2::default();
        let mut ab = IbzVec2::default();
        let mut omega = IbzVec2::default();
        let mut st0 = IbzVec2::default();
        let mut absq = IbzVec2::default();
        let mut fb: [u32; 2] = [0, 0];
        let mut twoe = Ibz::default();
        let mut tmp = Ibz::default();
        let mut r = Ibz::default();
        let mut t = Ibz::default();
        let mut l = Ibz::default();
        let mut s = Ibz::default();
        let mut sc = Ibz::default();
        let mut tc = Ibz::default();
        quat_ideal_shortest_equivalent(None, Some(&mut sm), &mut small, &sk);
        ibz_set_bound(&mut small.norm, ibz_bitsize(&alg.p) / 2 + 10);
        quat_ideal_odd_inert_gen(&mut gen, &small);
        ibz_set_bound(&mut gen.coord.v[0], ibz_get_bound(&small.norm));
        ibz_set_bound(&mut gen.coord.v[1], ibz_get_bound(&small.norm));
        ibz_set_bound(&mut gen.coord.v[2], 2);
        ibz_set_bound(&mut gen.coord.v[3], 1);
        ibz_set_bound(&mut gen.denom, 3);
        quat_qlapoty_gen_to_dim2_lattice(&mut li, None, &gen, &small.norm);
        ibz_copy(&mut tmp, &li.m[0][0]);
        let c = li.m[0][1];
        ibz_copy(&mut li.m[0][0], &c);
        ibz_copy(&mut li.m[0][1], &tmp);
        ibz_copy(&mut tmp, &li.m[1][0]);
        let c = li.m[1][1];
        ibz_copy(&mut li.m[1][0], &c);
        ibz_copy(&mut li.m[1][1], &tmp);
        let c = li;
        quat_lll_dim2_short_basis(&mut li, &c, ibz_get_bound(&small.norm) + 2);
        tr.z("d1.li00", &li.m[0][0]);
        tr.z("d1.li01", &li.m[0][1]);
        tr.z("d1.li10", &li.m[1][0]);
        tr.z("d1.li11", &li.m[1][1]);
        ibz_mul_2exp(
            &mut twoe,
            &IBZ_CONST_ONE,
            QUAT_qlapoty_used_power_of_two as _,
        );
        let mut gen0 = QuatAlgElem::default();
        quat_alg_elem_copy(&mut gen0, &gen);
        let mut fnd = quat_qlapoty_initialize_bounds(
            &mut ab,
            &mut omega,
            &mut gen,
            &mut fb,
            &small.norm,
            &li,
            &twoe,
        );
        tr.int("d1.init", fnd);
        tr.z("d1.a", &ab.v[0]);
        tr.z("d1.b", &ab.v[1]);
        tr.z("d1.om0", &omega.v[0]);
        tr.z("d1.om1", &omega.v[1]);
        tr.elem("d1.gen", &gen);
        tr.int("d1.f", fb[0] as i32);
        tr.int("d1.big", fb[1] as i32);
        let js = [4u32, 9, 15];
        for (ji, &j) in js[..3].iter().enumerate() {
            for big in 0..2 {
                for f1 in 0..2u32 {
                    ibz_mul_2exp(&mut absq.v[0], &IBZ_CONST_ONE, 2 * j);
                    ibz_set(&mut tmp, 5, 4);
                    ibz_mul_2exp(&mut absq.v[1], &tmp, 2 * j);
                    quat_qlapoty_loop_one(
                        &mut alpha0,
                        &mut st0,
                        &gen,
                        &small.norm,
                        &absq,
                        &omega,
                        f1,
                        big,
                    );
                    tr.elem("d1.alpha0", &alpha0);
                    tr.z("d1.st0", &st0.v[0]);
                    tr.z("d1.st1", &st0.v[1]);
                    if f1 == 0 && ji < 1 {
                        quat_alg_norm(&mut r, &mut t, &alpha0, &alg);
                        let c = r;
                        ibz_div(&mut r, &mut t, &c, &small.norm);
                        tr.z("d1.r", &r);
                        tr.z("d1.rem", &t);
                        if ibz_is_zero(&t) != 0 {
                            fnd = quat_qlapoty_loop_two(
                                &mut l,
                                &mut s,
                                &mut t,
                                &mut sc,
                                &mut tc,
                                &alpha0,
                                &r,
                                &st0,
                                &small.norm,
                                &twoe,
                            );
                            tr.int("d1.l2", fnd);
                            if fnd != 0 {
                                tr.z("d1.l", &l);
                                tr.z("d1.s", &s);
                                tr.z("d1.t", &t);
                                tr.z("d1.sc", &sc);
                                tr.z("d1.tc", &tc);
                            }
                        }
                    }
                }
            }
        }
        // ---- D2: initialize_bounds on synthetic reduced bases ----
        for _cs in 0..9 {
            let mut l2 = IbzMat2x2::default();
            let w0 = tr.input("in.w0");
            let w1 = tr.input("in.w1");
            ibz_copy(&mut l2.m[0][0], &w0);
            ibz_copy(&mut l2.m[1][0], &w1);
            let mut g2 = QuatAlgElem::default();
            quat_alg_elem_copy(&mut g2, &gen0);
            let mut ab2 = IbzVec2::default();
            let mut om2 = IbzVec2::default();
            fb = [7, 7];
            fnd = quat_qlapoty_initialize_bounds(
                &mut ab2,
                &mut om2,
                &mut g2,
                &mut fb,
                &small.norm,
                &l2,
                &twoe,
            );
            tr.int("d2.init", fnd);
            if fnd != 0 {
                tr.z("d2.a", &ab2.v[0]);
                tr.z("d2.b", &ab2.v[1]);
                tr.z("d2.om0", &om2.v[0]);
                tr.z("d2.om1", &om2.v[1]);
                tr.elem("d2.gen", &g2);
                tr.int("d2.f", fb[0] as i32);
                tr.int("d2.big", fb[1] as i32);
            }
        }
    }
    // ---- D3: ideals with a 2-power part ----
    {
        let mut g0 = QuatAlgElem::default();
        let mut gen = QuatAlgElem::default();
        let mut opi = QuatAlgElem::default();
        let mut nrm = Ibz::default();
        let mut pw = Ibz::default();
        quat_ideal_odd_inert_gen(&mut g0, &sk);
        quat_alg_elem_set(&mut opi, 1, 1, 1, 0, 0);
        for side in 0..2 {
            quat_alg_elem_copy(&mut gen, &g0);
            for m in 1..=3u32 {
                let c = gen;
                if side == 0 {
                    quat_alg_mul(&mut gen, &opi, &c, &alg);
                } else {
                    quat_alg_mul(&mut gen, &c, &opi, &alg);
                }
                ibz_mul_2exp(&mut pw, &IBZ_CONST_ONE, m);
                ibz_mul(&mut nrm, &pw, &sk.norm);
                let mut red = QuatIdeal::default();
                let r = quat_ideal_create_O0_inert(&mut red, &gen, &nrm);
                tr.int("d3.inert", r);
                tr.ideal("d3.red", &red);
                let mut red = QuatIdeal::default();
                let r = quat_ideal_create_O0_pow_two(&mut red, &gen, &pw);
                tr.int("d3.pow2", r);
                tr.ideal("d3.red2", &red);
            }
        }
    }
    // ---- D4: products / gram matrices ----
    {
        let mut a = QuatIdeal::default();
        let mut b = QuatIdeal::default();
        let mut prod = QuatLattice::default();
        let mut gram = IbzMat4x4::default();
        let mut n1 = Ibz::default();
        let mut n2 = Ibz::default();
        ibz_set(&mut n1, 1000003, 21);
        ibz_set(&mut n2, 998244353, 31);
        assert_eq!(dom.seed(DS_KEYGEN_DOMAIN), 0);
        let r1 = quat_random_ideal_O0_given_prime_norm(&mut a, &n1, &mut dom);
        let r2 = quat_random_ideal_O0_given_prime_norm(&mut b, &n2, &mut dom);
        tr.int("d4.r1", r1);
        tr.int("d4.r2", r2);
        tr.ideal("d4.a", &a);
        tr.ideal("d4.b", &b);
        for k in 0..2 {
            if k == 0 {
                quat_ideal_mul_O0(&mut prod, &a, &b);
            } else {
                quat_ideal_mul_O0(&mut prod, &sk, &ideal_commit);
            }
            tr.z("d4.denom", &prod.denom);
            for (i, row) in prod.basis.m.iter().enumerate() {
                for (j, x) in row.iter().enumerate() {
                    tr.z(&format!("d4.p{}{}", i, j), x);
                }
            }
            quat_ideal_product_gram_matrix(&mut gram, &prod);
            for (i, row) in gram.m.iter().enumerate() {
                for (j, x) in row.iter().enumerate() {
                    tr.z(&format!("d4.g{}{}", i, j), x);
                }
            }
        }
        // ---- D6: small equivalent ideals with gen / other coprimality requests ----
        let mut gen = QuatAlgElem::default();
        let mut eq = QuatIdeal::default();
        let mut cp = Ibz::default();
        let r = quat_ideal_small_equivalent_coprime(Some(&mut gen), &mut eq, &sk, None, &mut dom);
        tr.int("d6.r", r);
        tr.elem("d6.gen", &gen);
        tr.ideal("d6.eq", &eq);
        ibz_set(&mut cp, 255255, 19);
        let c = cp;
        ibz_mul(&mut cp, &c, &ideal_commit.norm);
        let r =
            quat_ideal_small_equivalent_coprime(Some(&mut gen), &mut eq, &sk, Some(&cp), &mut dom);
        tr.int("d6.r", r);
        tr.elem("d6.gen", &gen);
        tr.ideal("d6.eq", &eq);
        // ---- D5: RepresentInteger on a (too) small norm ----
        let mut nn = Ibz::default();
        let mut rem = Ibz::default();
        ibz_set(&mut nn, 3, 3);
        let c = nn;
        ibz_mul(&mut nn, &c, &alg.p);
        let c = nn;
        ibz_div(&mut nn, &mut rem, &c, &quat_prime_cofactor());
        if ibz_is_even(&nn) != 0 {
            let c = nn;
            ibz_add(&mut nn, &c, &IBZ_CONST_ONE);
        }
        tr.z("d5.norm", &nn);
        let mut eq = QuatIdeal::default();
        let mut gen = QuatAlgElem::default();
        let r = quat_random_ideal_O0_given_arbitrary_odd_norm(
            &mut eq,
            &mut gen,
            &nn,
            &sk_chall_quat,
            &mut dom,
        );
        tr.int("d5.r", r);
        if r != 0 {
            tr.ideal("d5.id", &eq);
            tr.elem("d5.split", &gen);
        }
        dom.clear();
    }
    {
        let mut x = Ibz::default();
        ibz_rand_interval(&mut x, &IBZ_CONST_ZERO, &torsion_plus_2power());
        tr.z("end2.rand", &x);
    }
    crate::prng::prng_clear();
    nc_common::set_randombytes_hook(None);
}

#[test]
fn qt_flow_matches_c() {
    let data: &str = match TORSION_EVEN_POWER {
        324 => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/qt_flow_lvl1.txt"
        )),
        500 => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/qt_flow_lvl3.txt"
        )),
        664 => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/qt_flow_lvl5.txt"
        )),
        _ => panic!("unknown level"),
    };
    let mut tr = Tr {
        lines: data
            .lines()
            .map(|l| l.trim_end())
            .filter(|l| !l.is_empty())
            .collect(),
        pos: 0,
    };

    // typed constants
    tr.z("const.cofactor", &quat_prime_cofactor());
    tr.z("const.p", &quatalg_pinfty().p);
    let o0 = maxord_o0();
    tr.z("const.o0denom", &o0.denom);
    for (i, row) in o0.basis.m.iter().enumerate() {
        for (j, x) in row.iter().enumerate() {
            tr.z(&format!("const.o0m{}{}", i, j), x);
        }
    }
    tr.z("const.sec", &two_to_security_bits());
    tr.z("const.chall", &two_to_challenge_bits());
    tr.z("const.chall2", &two_to_challenge_plus_two_bits());
    tr.z("const.tors", &torsion_plus_2power());
    tr.z("const.secdeg", &sec_degree());
    tr.z("const.comdeg", &com_degree());

    let mut nseeds = 0;
    while !tr.done() {
        let l = tr.next();
        let idx: i32 = l.strip_prefix("seed ").expect("seed line").parse().unwrap();
        run(&mut tr, idx);
        nseeds += 1;
    }
    assert!(nseeds >= 3);
}

/// `quat_lattice_O0_set` must give the precomputed `MAXORD_O0` (values and bounds).
#[test]
fn qt_o0_set_equals_maxord_o0() {
    let mut l = QuatLattice::default();
    quat_lattice_O0_set(&mut l);
    let o0 = maxord_o0();
    assert_eq!(fmt_z("d", &l.denom), fmt_z("d", &o0.denom));
    for i in 0..4 {
        for j in 0..4 {
            assert_eq!(fmt_z("m", &l.basis.m[i][j]), fmt_z("m", &o0.basis.m[i][j]));
        }
    }
}
