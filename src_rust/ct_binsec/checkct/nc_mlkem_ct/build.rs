//! The fixed public keys of the encapsulation and decapsulation probes (`whole.rs`), made with
//! nc_mlkem on the build machine from a fixed seed: every build writes the same bytes.

use nc_mlkem::{mlkem_1024, mlkem_512, mlkem_768};
use std::{env, fs, path::Path};

fn main() {
    let out = env::var_os("OUT_DIR").expect("OUT_DIR");
    let coins = [0x5a; 64];
    let keys = [
        (
            "512",
            mlkem_512::keypair_derand(&coins).expect("keypair_derand 512"),
        ),
        (
            "768",
            mlkem_768::keypair_derand(&coins).expect("keypair_derand 768"),
        ),
        (
            "1024",
            mlkem_1024::keypair_derand(&coins).expect("keypair_derand 1024"),
        ),
    ];
    for (name, (pk, sk)) in keys {
        fs::write(Path::new(&out).join(format!("mlkem_{name}_pk.bin")), &pk).expect("write pk");
        fs::write(Path::new(&out).join(format!("mlkem_{name}_sk.bin")), &sk).expect("write sk");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
