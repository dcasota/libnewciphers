//! The fixed X-Wing public key of the encapsulation probe, made with nc_hybrid on the build
//! machine from a fixed seed: every build writes the same bytes.

use std::{env, fs, path::Path};

fn main() {
    let out = env::var_os("OUT_DIR").expect("OUT_DIR");
    let (pk, _sk) = nc_hybrid::xwing::keypair_derand(&[0x5a; 32]).expect("keypair_derand");
    fs::write(Path::new(&out).join("xwing_pk.bin"), &pk).expect("write pk");
    println!("cargo:rerun-if-changed=build.rs");
}
