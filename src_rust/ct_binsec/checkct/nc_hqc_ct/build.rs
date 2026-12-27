//! 1. The fixed public key of the encapsulation and decapsulation probes, made with nc_hqc on
//!    the build machine (`keypair` with a randombytes hook that returns fixed bytes): every
//!    build writes the same bytes.
//! 2. A copy of `src_rust/nc_hqc/src/kem.rs` in OUT_DIR for `include!` (see
//!    `../common/include_private.rs`): the probes call its private functions through
//!    forwarding functions that main.rs adds to the included module.

#[path = "../common/include_private.rs"]
mod include_private;

use std::{env, fs, path::Path};

fn main() {
    let out = env::var_os("OUT_DIR").expect("OUT_DIR");
    nc_common::set_randombytes_hook(Some(Box::new(|buf: &mut [u8]| buf.fill(0x5a))));
    let (pk, _sk) = nc_hqc::hqc_1::keypair().expect("keypair");
    nc_common::set_randombytes_hook(None);
    fs::write(Path::new(&out).join("hqc_1_pk.bin"), &pk).expect("write pk");
    include_private::copy_module("../../../nc_hqc/src/kem.rs", "kem.rs");
    println!("cargo:rerun-if-changed=build.rs");
}
