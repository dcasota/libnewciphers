//! A copy of `src_rust/nc_hqc/src/kem.rs` in OUT_DIR for `include!` (see
//! `../common/include_private.rs`): the probes call its private functions through forwarding
//! functions that main.rs adds to the included module.

#[path = "../common/include_private.rs"]
mod include_private;

fn main() {
    include_private::copy_module("../../../nc_hqc/src/kem.rs", "kem.rs");
    println!("cargo:rerun-if-changed=build.rs");
}
