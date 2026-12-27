//! BINSEC drivers of nc_mldsa (cargo-checkct). Each `probe!` is one entry point that BINSEC
//! analyses on the compiled machine code for secret-dependent branches, memory addresses and
//! divisions, for all values of the inputs marked secret (`PrivateRng`) and public
//! (`PublicRng`). Run by .github/workflows/ct-binsec.yml; docs/CT_EVIDENCE.md, section 14.
//!
//! The program itself does nothing: BINSEC starts at the probes, not at `main`.

mod harness;
mod params;
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_mldsa/src/poly.rs"]
mod poly;
mod secrets;

mod components;
// throwaway validation: whole-function probes left out
// mod whole;

fn main() {
    eprintln!(
        "nc_mldsa_ct is analysed by BINSEC (cargo-checkct run --dir src_rust/ct_binsec), not run."
    );
    std::process::exit(2);
}
