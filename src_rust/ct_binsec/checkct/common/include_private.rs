//! Build-script helper of the drivers that call private functions of a library module: copies
//! the module's source file to OUT_DIR with its inner doc comments (`//!`) turned into plain
//! comments, so that the driver can `include!` it inside a module of its own and add forwarding
//! functions there (an included file may not start with inner attributes). The code is not
//! changed otherwise; the copy is compiled exactly as the library's file is.
//!
//! Used as `#[path = "../common/include_private.rs"] mod include_private;` in a build.rs.

use std::{env, fs, path::Path};

/// Copies `src` (relative to the driver's manifest directory) to `OUT_DIR/<name>`.
pub fn copy_module(src: &str, name: &str) {
    let text = fs::read_to_string(src).unwrap_or_else(|e| panic!("read {src}: {e}"));
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        match line.trim_start().strip_prefix("//!") {
            Some(rest) => {
                out.push_str("//");
                out.push_str(rest);
            }
            None => out.push_str(line),
        }
        out.push('\n');
    }
    assert!(
        !out.lines().any(|l| l.trim_start().starts_with("#![")),
        "{src}: inner attributes cannot be included"
    );
    let dir = env::var_os("OUT_DIR").expect("OUT_DIR");
    fs::write(Path::new(&dir).join(name), out).expect("write the copy");
    println!("cargo:rerun-if-changed={src}");
}
