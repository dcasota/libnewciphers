//! Copies `src_rust/nc_slhdsa/src/slh.rs` to OUT_DIR for `include!` (see
//! `../common/include_private.rs`): the component probes call its private functions
//! (`wots_sign`, `fors_sign`, `fors_pk_from_sig`, `ht_sign`) through forwarding functions
//! that main.rs adds to the included module.

#[path = "../common/include_private.rs"]
mod include_private;

fn main() {
    include_private::copy_module("../../../nc_slhdsa/src/slh.rs", "slh.rs");
    println!("cargo:rerun-if-changed=build.rs");
}
