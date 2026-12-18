//! Universal hashes (`universal_hashing.c`): VOLEHash and the ZK hashes of degree 1 and 7.

use crate::fields::{bf_add_assign, Bf, Gf, BF_ZERO};

/// VOLEHash: hashes the `ell + d_zk - 1 + 4` field elements in `x` to four elements in `h`.
/// `sd` holds `r_0..r_3 || s_0..s_3 || t` (8 lambda + 64 bits).
pub(crate) fn vole_hash(gf: &Gf, h: &mut [u8], sd: &[u8], x: &[u8], ell: usize, d_zk: usize) {
    let nb = gf.bytes;
    let ell_prime = ell + d_zk - 1;
    let s0 = &sd[4 * nb..];
    let t = &sd[8 * nb..8 * nb + 8];

    let mut bf_s = [BF_ZERO; 5];
    for (i, s) in bf_s.iter_mut().enumerate().take(4) {
        *s = gf.load(&s0[i * nb..]);
    }
    bf_s[4][0] = u64::from_le_bytes(t.try_into().expect("8 bytes"));

    let mut bf_y = [gf.load(x); 5];
    for i in 1..ell_prime {
        let bf_x0 = gf.load(&x[i * nb..]);
        for j in 0..5 {
            bf_y[j] = gf.mul(&bf_y[j], &bf_s[j]);
            bf_add_assign(&mut bf_y[j], &bf_x0);
        }
    }

    for i in 0..4 {
        let mut bf_h = gf.load(&sd[i * nb..]);
        bf_h = gf.mul(&bf_h, &bf_y[0]);
        bf_add_assign(&mut bf_h, &bf_y[i + 1]);
        let x1i = gf.load(&x[(ell_prime + i) * nb..]);
        bf_add_assign(&mut bf_h, &x1i);
        gf.store(&mut h[i * nb..], &bf_h);
    }
    nc_common::ct::wipe(&mut bf_y);
}

/// Degree-1 ZK hash (verifier side).
pub(crate) struct ZkHash<'a> {
    gf: &'static Gf,
    h0: Bf,
    h1: Bf,
    s: Bf,
    t: u64,
    sd: &'a [u8],
}

impl<'a> ZkHash<'a> {
    pub fn new(gf: &'static Gf, sd: &'a [u8]) -> Self {
        let nb = gf.bytes;
        ZkHash {
            gf,
            h0: BF_ZERO,
            h1: BF_ZERO,
            s: gf.load(&sd[2 * nb..]),
            t: u64::from_le_bytes(sd[3 * nb..3 * nb + 8].try_into().expect("8 bytes")),
            sd,
        }
    }

    pub fn update(&mut self, v: &Bf) {
        self.h0 = self.gf.mul(&self.h0, &self.s);
        bf_add_assign(&mut self.h0, v);
        self.h1 = self.gf.mul_64(&self.h1, self.t);
        bf_add_assign(&mut self.h1, v);
    }

    pub fn finalize(&self, x1: &Bf) -> Bf {
        let gf = self.gf;
        let mut r0 = gf.load(self.sd);
        let mut r1 = gf.load(&self.sd[gf.bytes..]);
        r0 = gf.mul(&r0, &self.h0);
        r1 = gf.mul(&r1, &self.h1);
        bf_add_assign(&mut r0, &r1);
        bf_add_assign(&mut r0, x1);
        r0
    }
}

/// Degree-7 ZK hash (prover side): seven parallel hashes, one per coefficient.
pub(crate) struct ZkHash7<'a> {
    gf: &'static Gf,
    h0: [Bf; 7],
    h1: [Bf; 7],
    s: Bf,
    t: u64,
    sd: &'a [u8],
}

impl<'a> ZkHash7<'a> {
    pub fn new(gf: &'static Gf, sd: &'a [u8]) -> Self {
        let nb = gf.bytes;
        ZkHash7 {
            gf,
            h0: [BF_ZERO; 7],
            h1: [BF_ZERO; 7],
            s: gf.load(&sd[2 * nb..]),
            t: u64::from_le_bytes(sd[3 * nb..3 * nb + 8].try_into().expect("8 bytes")),
            sd,
        }
    }

    /// Absorbs the seven coefficients `v[0..7]`.
    pub fn update(&mut self, v: &[Bf]) {
        for d in 0..7 {
            self.h0[d] = self.gf.mul(&self.h0[d], &self.s);
            bf_add_assign(&mut self.h0[d], &v[d]);
            self.h1[d] = self.gf.mul_64(&self.h1[d], self.t);
            bf_add_assign(&mut self.h1[d], &v[d]);
        }
    }

    /// Absorbs a degree-1 polynomial `v_1 + v_2 X` multiplied by `X^5`.
    pub fn raise_and_update(&mut self, v_1: &Bf, v_2: &Bf) {
        for d in 0..7 {
            self.h0[d] = self.gf.mul(&self.h0[d], &self.s);
            self.h1[d] = self.gf.mul_64(&self.h1[d], self.t);
        }
        bf_add_assign(&mut self.h0[5], v_1);
        bf_add_assign(&mut self.h1[5], v_1);
        bf_add_assign(&mut self.h0[6], v_2);
        bf_add_assign(&mut self.h1[6], v_2);
    }

    /// Writes `a_0` and `a_1..a_6`.
    pub fn finalize(&mut self, a0: &mut [u8], a1toi: &mut [u8], x1: &[Bf; 7]) {
        let gf = self.gf;
        let nb = gf.bytes;
        let mut r0 = gf.load(self.sd);
        let mut r1 = gf.load(&self.sd[nb..]);
        for i in 0..7 {
            let mut t0 = gf.mul(&r0, &self.h0[i]);
            let mut t1 = gf.mul(&r1, &self.h1[i]);
            bf_add_assign(&mut t0, &t1);
            bf_add_assign(&mut t0, &x1[i]);
            if i == 0 {
                gf.store(a0, &t0);
            } else {
                gf.store(&mut a1toi[(i - 1) * nb..], &t0);
            }
            nc_common::ct::wipe(&mut t0);
            nc_common::ct::wipe(&mut t1);
        }
        nc_common::ct::wipe(&mut r0);
        nc_common::ct::wipe(&mut r1);
        nc_common::ct::wipe(&mut self.h0);
        nc_common::ct::wipe(&mut self.h1);
    }
}
