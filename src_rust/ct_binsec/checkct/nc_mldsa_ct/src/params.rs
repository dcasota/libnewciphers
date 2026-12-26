//! The three parameter sets, with the values of `src_rust/nc_mldsa/src/lib.rs` and the sizes of
//! `src_rust/nc_mldsa/src/sign.rs` (whose `Params` methods are private to that module).

use crate::poly::Q;

pub const SEEDBYTES: usize = 32;
pub const TRBYTES: usize = 64;
pub const POLYT1_BYTES: usize = 320;
pub const POLYT0_BYTES: usize = 416;

pub struct Params {
    pub k: usize,
    pub l: usize,
    pub eta: u32,
    pub tau: usize,
    pub gamma1_bits: u32,
    pub gamma2_div: i32,
}

impl Params {
    pub const fn eta_bytes(&self) -> usize {
        if self.eta == 2 {
            96
        } else {
            128
        }
    }
    pub const fn gamma2(&self) -> i32 {
        (Q - 1) / self.gamma2_div
    }
    pub const fn beta(&self) -> i32 {
        (self.tau as i32) * (self.eta as i32)
    }
    pub const fn pk_bytes(&self) -> usize {
        SEEDBYTES + self.k * POLYT1_BYTES
    }
    pub const fn sk_bytes(&self) -> usize {
        2 * SEEDBYTES + TRBYTES + (self.k + self.l) * self.eta_bytes() + self.k * POLYT0_BYTES
    }
}

pub const P44: Params = Params {
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    gamma1_bits: 17,
    gamma2_div: 88,
};
pub const P65: Params = Params {
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    gamma1_bits: 19,
    gamma2_div: 32,
};
pub const P87: Params = Params {
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    gamma1_bits: 19,
    gamma2_div: 32,
};

// The sizes must be those of the library.
const _: () = {
    assert!(P44.pk_bytes() == nc_mldsa::mldsa_44::PUBLICKEYBYTES);
    assert!(P44.sk_bytes() == nc_mldsa::mldsa_44::SECRETKEYBYTES);
    assert!(P65.pk_bytes() == nc_mldsa::mldsa_65::PUBLICKEYBYTES);
    assert!(P65.sk_bytes() == nc_mldsa::mldsa_65::SECRETKEYBYTES);
    assert!(P87.pk_bytes() == nc_mldsa::mldsa_87::PUBLICKEYBYTES);
    assert!(P87.sk_bytes() == nc_mldsa::mldsa_87::SECRETKEYBYTES);
};
