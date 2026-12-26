//! Stack use of key generation, signing and verification (after RustCrypto/signatures
//! `ml-dsa/tests/stack.rs`; the Rust counterpart of `tests/test_mldsa_stack.c`).
//!
//! `small_stack_*`: every operation of a parameter set (keypair, keypair_internal, sign,
//! sign_ctx_deterministic, verify of a valid and of a modified signature) runs on a thread whose
//! stack is `STACK_LIMIT` bytes. A stack overflow aborts the test program.
//!
//! `measure_stack_peaks` (ignored by default) measures the stack each operation needs: it runs
//! the operation on a thread of a given stack size in a child process (this test program, test
//! `stack_child`, the size in `NC_MLDSA_STACK_PROBE`) and bisects the size to 1 KiB (64 KiB on
//! Windows, which rounds a thread's stack reservation up to that). It prints the smallest size
//! that works. Run it in both profiles:
//!
//! ```text
//! cargo test -p nc_mldsa --test stack --release -- --include-ignored --nocapture
//! CARGO_PROFILE_DEV_OPT_LEVEL=0 CARGO_PROFILE_TEST_OPT_LEVEL=0 \
//!     cargo test -p nc_mldsa --test stack -- --include-ignored --nocapture
//! ```
//!
//! Measured in CI (run 52008856918, Linux x86_64, Rust 1.100.1 and 1.83.0) and on Windows x86_64
//! (Rust 1.97.0, x86_64-pc-windows-gnu): the port keeps its polynomials on the heap, so in
//! release every operation fits into the smallest thread stack std creates (on Linux
//! PTHREAD_STACK_MIN, 16 KiB, plus the thread-local storage; the bisection cannot go below it).
//! At opt-level 0 signing needs 26 KiB (Rust 1.100.1) and 27 KiB (Rust 1.83.0); key generation
//! and verification still fit into the minimum. On Windows every operation fits into 64 KiB,
//! the smallest reservation there, in both profiles. `STACK_LIMIT` = 64 KiB is 2.3 times the
//! largest peak, and the smallest size Windows can give.

use nc_common::NcError;
use std::process::Command;

/// The stack of the small-stack threads, chosen from the measured peaks with a margin (see the
/// top of the file).
const STACK_LIMIT: usize = 64 * 1024;

type KeyPair = Result<(Vec<u8>, Vec<u8>), NcError>;
type Sig = Result<Vec<u8>, NcError>;

#[derive(Clone, Copy)]
struct Ps {
    name: &'static str,
    keypair: fn() -> KeyPair,
    keypair_internal: fn(&[u8; 32]) -> KeyPair,
    sign: fn(&[u8], &[u8]) -> Sig,
    sign_ctx_det: fn(&[u8], &[u8], &[u8]) -> Sig,
    verify: fn(&[u8], &[u8], &[u8]) -> bool,
}

macro_rules! ps {
    ($m:ident, $name:literal) => {
        Ps {
            name: $name,
            keypair: nc_mldsa::$m::keypair,
            keypair_internal: nc_mldsa::$m::keypair_internal,
            sign: nc_mldsa::$m::sign,
            sign_ctx_det: nc_mldsa::$m::sign_ctx_deterministic,
            verify: nc_mldsa::$m::verify,
        }
    };
}

const SETS: [Ps; 3] = [
    ps!(mldsa_44, "ML-DSA-44"),
    ps!(mldsa_65, "ML-DSA-65"),
    ps!(mldsa_87, "ML-DSA-87"),
];

const OPS: [&str; 3] = ["keypair", "sign", "verify"];

/// Runs `f` on a thread with a stack of `size` bytes and returns its result.
fn on_stack<T: Send + 'static>(size: usize, f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(size)
        .spawn(f)
        .expect("create small-stack thread")
        .join()
        .expect("small-stack thread panicked")
}

/// One operation of `OPS` on a thread of `size` bytes; the inputs are made outside of it.
fn run_op(p: Ps, op: &str, size: usize) {
    let (pk, sk) = (p.keypair_internal)(&[7; 32]).expect("keypair_internal");
    let sig = (p.sign)(b"message", &sk).expect("sign");
    match op {
        "keypair" => on_stack(size, move || {
            (p.keypair)().expect("keypair");
            (p.keypair_internal)(&[7; 32]).expect("keypair_internal");
        }),
        "sign" => on_stack(size, move || {
            (p.sign)(b"message", &sk).expect("sign");
            (p.sign_ctx_det)(b"message", b"context", &sk).expect("sign_ctx_deterministic");
        }),
        "verify" => on_stack(size, move || {
            let mut bad = sig.clone();
            bad[sig.len() / 2] ^= 1;
            assert!((p.verify)(&sig, b"message", &pk));
            assert!(!(p.verify)(&bad, b"message", &pk));
        }),
        _ => unreachable!(),
    }
}

fn small_stack(p: Ps) {
    let (pk, sk) = on_stack(STACK_LIMIT, move || {
        let _ = (p.keypair)().expect("keypair");
        (p.keypair_internal)(&[7; 32]).expect("keypair_internal")
    });
    on_stack(STACK_LIMIT, move || {
        let sig = (p.sign)(b"message", &sk).expect("sign");
        assert!((p.verify)(&sig, b"message", &pk), "{}", p.name);
        let det = (p.sign_ctx_det)(b"message", b"context", &sk).expect("sign_ctx_deterministic");
        let mut bad = det.clone();
        bad[det.len() / 2] ^= 1;
        assert!(!(p.verify)(&bad, b"message", &pk), "{}", p.name);
    });
}

#[test]
fn small_stack_44() {
    small_stack(SETS[0]);
}

#[test]
fn small_stack_65() {
    small_stack(SETS[1]);
}

#[test]
fn small_stack_87() {
    small_stack(SETS[2]);
}

/// The child of `measure_stack_peaks`: `NC_MLDSA_STACK_PROBE=<set index>,<op>,<bytes>`.
/// Without the variable it does nothing.
#[test]
#[ignore]
fn stack_child() {
    let Ok(probe) = std::env::var("NC_MLDSA_STACK_PROBE") else {
        return;
    };
    let f: Vec<&str> = probe.split(',').collect();
    run_op(
        SETS[f[0].parse::<usize>().unwrap()],
        f[1],
        f[2].parse().unwrap(),
    );
}

fn child_ok(set: usize, op: &str, size: usize) -> bool {
    Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "stack_child",
            "--exact",
            "--ignored",
            "--test-threads",
            "1",
            "-q",
        ])
        .env("NC_MLDSA_STACK_PROBE", format!("{set},{op},{size}"))
        .output()
        .expect("run child")
        .status
        .success()
}

#[test]
#[ignore]
fn measure_stack_peaks() {
    let profile = if cfg!(debug_assertions) {
        "debug assertions on"
    } else {
        "release"
    };
    // Windows rounds the reservation up to 64 KiB (std passes STACK_SIZE_PARAM_IS_A_RESERVATION),
    // so there the bisection can only resolve 64 KiB. On Linux std raises a size below
    // PTHREAD_STACK_MIN plus the thread-local storage to that minimum.
    let step: usize = if cfg!(windows) { 64 * 1024 } else { 1024 };
    println!("smallest thread stack that works, bytes ({profile}, bisected to {step} bytes):");
    for (i, p) in SETS.iter().enumerate() {
        for op in OPS {
            let (mut lo, mut hi) = (0usize, 4 * 1024 * 1024);
            assert!(
                child_ok(i, op, hi),
                "{} {op}: fails even with {hi} bytes",
                p.name
            );
            while hi - lo > step {
                let mid = (lo + hi) / 2 / step * step;
                if child_ok(i, op, mid) {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            if hi == step {
                println!(
                    "  {} {op:<7} fits into the smallest stack std creates",
                    p.name
                );
            } else {
                println!("  {} {op:<7} {hi:>8}", p.name);
            }
            assert!(
                hi <= STACK_LIMIT,
                "{} {op}: needs more than STACK_LIMIT",
                p.name
            );
        }
    }
}
