//! BINSEC drivers of nc_mlkem (cargo-checkct). Each `probe!` is one entry point that BINSEC
//! analyses on the compiled machine code for secret-dependent branches, memory addresses and
//! divisions, for all values of the inputs marked secret (`PrivateRng`) and public
//! (`PublicRng`). Run by .github/workflows/ct-binsec.yml; docs/CT_EVIDENCE.md, section 15.
//!
//! The program itself does nothing: BINSEC starts at the probes, not at `main`.

// The hooks, entry-point descriptors and allocator that every driver of this workspace shares.
#[path = "../../common/harness.rs"]
mod harness;
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_mlkem/src/poly.rs"]
mod poly;

mod components;
mod whole;

fn main() {
    eprintln!(
        "nc_mlkem_ct is analysed by BINSEC (cargo-checkct run --dir src_rust/ct_binsec), not run."
    );
    std::process::exit(2);
}
