//! The public key and signature of the verification control (`whole::verify_control_44`),
//! made with nc_mldsa on the build machine. Fixed seed, fixed message, deterministic signing:
//! every build writes the same bytes.

use nc_mldsa::mldsa_44;
use std::{env, fs, path::Path};

/// `M'` of pure ML-DSA with an empty context: `0 || 0 || message`.
pub const CONTROL_MPRIME: &[u8; 34] = b"\x00\x00BINSEC control message, 32 bytes";

fn main() {
    let out = env::var_os("OUT_DIR").expect("OUT_DIR");
    let (pk, sk) = mldsa_44::keypair_internal(&[0x5a; 32]).expect("keypair_internal");
    let sig = mldsa_44::sign_internal(CONTROL_MPRIME, &[0; 32], &sk).expect("sign_internal");
    assert!(mldsa_44::verify_internal(&sig, CONTROL_MPRIME, &pk));
    fs::write(Path::new(&out).join("control_44_pk.bin"), &pk).expect("write pk");
    fs::write(Path::new(&out).join("control_44_sig.bin"), &sig).expect("write sig");
    println!("cargo:rerun-if-changed=build.rs");
}
