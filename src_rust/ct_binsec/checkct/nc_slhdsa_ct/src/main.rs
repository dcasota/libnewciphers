//! BINSEC drivers of nc_slhdsa (cargo-checkct). Each `probe!` is one entry point that BINSEC
//! analyses on the compiled machine code for secret-dependent branches, memory addresses and
//! divisions, for all values of the inputs marked secret (`PrivateRng`) and public
//! (`PublicRng`). Run by .github/workflows/ct-binsec.yml; docs/CT_EVIDENCE.md, section 15.
//!
//! The program itself does nothing: BINSEC starts at the probes, not at `main`.

// The hooks, entry-point descriptors and allocator that every driver of this workspace shares.
#[path = "../../common/harness.rs"]
mod harness;

// The library's modules, compiled into the driver for the component probes. slh.rs is
// included from the copy that build.rs makes (inner doc comments turned into comments), inside
// a module that adds forwarding functions to the private functions the probes call.
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_slhdsa/src/hash.rs"]
mod hash;
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_slhdsa/src/sha512t.rs"]
mod sha512t;
#[allow(dead_code, unused_imports, clippy::all)]
mod slh {
    include!(concat!(env!("OUT_DIR"), "/slh.rs"));

    /// `wots_sign` (FIPS 205 Algorithm 7).
    pub(crate) fn ct_wots_sign(ctx: &Ctx, adrs: &mut Adrs, m: &[u8], sig: &mut [u8]) {
        wots_sign(ctx, adrs, m, sig)
    }

    /// `fors_sign` followed by `fors_pk_from_sig`, as `sign_internal` calls them.
    pub(crate) fn ct_fors(ctx: &Ctx, adrs: &mut Adrs, md: &[u8], sig: &mut [u8], pk: &mut [u8]) {
        fors_sign(ctx, adrs, md, sig);
        fors_pk_from_sig(ctx, adrs, sig, md, pk)
    }

    /// `ht_sign` (FIPS 205 Algorithm 12).
    pub(crate) fn ct_ht_sign(ctx: &Ctx, m: &[u8], idx_tree: u64, idx_leaf: u32, sig: &mut [u8]) {
        ht_sign(ctx, m, idx_tree, idx_leaf, sig)
    }
}

mod components;
mod params;
mod whole;

fn main() {
    eprintln!(
        "nc_slhdsa_ct is analysed by BINSEC (cargo-checkct run --dir src_rust/ct_binsec), not run."
    );
    std::process::exit(2);
}
