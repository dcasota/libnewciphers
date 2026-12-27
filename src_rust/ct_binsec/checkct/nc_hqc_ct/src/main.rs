//! BINSEC drivers of nc_hqc (cargo-checkct). Each `probe!` is one entry point that BINSEC
//! analyses on the compiled machine code for secret-dependent branches, memory addresses and
//! divisions, for all values of the inputs marked secret (`PrivateRng`) and public
//! (`PublicRng`). Run by .github/workflows/ct-binsec.yml; docs/CT_EVIDENCE.md, section 15.
//!
//! The program itself does nothing: BINSEC starts at the probes, not at `main`.

// The hooks, entry-point descriptors and allocator that every driver of this workspace shares.
#[path = "../../common/harness.rs"]
mod harness;

// The library's modules, compiled into the driver for the probes that need its private
// functions. kem.rs is included from the copy that build.rs makes (inner doc comments turned
// into comments), inside a module that adds the functions the probes call.
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_hqc/src/gf.rs"]
mod gf;
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_hqc/src/gf2x.rs"]
mod gf2x;
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_hqc/src/params.rs"]
mod params;
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_hqc/src/reed_muller.rs"]
mod reed_muller;
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_hqc/src/reed_solomon.rs"]
mod reed_solomon;
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_hqc/src/symmetric.rs"]
mod symmetric;
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../nc_hqc/src/vector.rs"]
mod vector;
#[allow(dead_code, unused_imports, clippy::all)]
mod kem {
    include!(concat!(env!("OUT_DIR"), "/kem.rs"));

    /// `keygen_internal` (hqc_kem_keygen_internal): the key pair from the master seed.
    pub(crate) fn ct_keygen(p: &Params, seed_kem: &[u8; SEED_BYTES]) -> (Vec<u8>, Vec<u8>) {
        keygen_internal(p, seed_kem)
    }

    /// `pke_keygen` after `vect_sample_fixed_weight1_pair`, from the supports of y and x
    /// (`support[..omega]` and `support[omega..]`, as the sampler leaves them) and the public
    /// seed_ek. The lines repeat `pke_keygen` of kem.rs.
    pub(crate) fn ct_pke_keygen_after_sampler(
        p: &Params,
        support: &[u32],
        seed_ek: &[u8],
    ) -> Vec<u8> {
        let n64 = p.vec_n_64();
        let mut x = vec![0u64; n64];
        let mut y = vec![0u64; n64];
        let mut h = vec![0u64; n64];
        let mut s = vec![0u64; n64];
        // vect_sample_fixed_weight1_pair after vect_generate_random_supports1
        vect_write_support_to_vector(p, &mut y, &support[..p.omega], p.omega);
        vect_write_support_to_vector(p, &mut x, &support[p.omega..], p.omega);
        // s = x + y.h
        let mut ek_xof = xof_init(seed_ek);
        vect_set_random(p, &mut ek_xof, &mut h);
        vect_mul(p, &mut s, &y, &h);
        vect_add_assign(&mut s, &x, n64);
        let mut ek_pke = vec![0u8; p.public_key_bytes()];
        ek_pke[..SEED_BYTES].copy_from_slice(seed_ek);
        store_words(&mut ek_pke[SEED_BYTES..], &s);
        wipe(&mut x);
        wipe(&mut y);
        ek_pke
    }
}

mod components;
mod whole;

fn main() {
    eprintln!(
        "nc_hqc_ct is analysed by BINSEC (cargo-checkct run --dir src_rust/ct_binsec), not run."
    );
    std::process::exit(2);
}
