//! Speed of the Rust port: `cargo run --release -p nc_aead --example bench`.
use nc_aead::*;
use std::time::Instant;

fn rate(label: &str, bytes: usize, mut f: impl FnMut()) {
    let t0 = Instant::now();
    let mut reps = 0u32;
    while t0.elapsed().as_secs_f64() < 1.0 {
        f();
        reps += 1;
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "  {label:<36} {:9.2} MB/s",
        bytes as f64 * reps as f64 / dt / 1e6
    );
}

fn main() {
    const N: usize = 1 << 16;
    let (k, n) = ([1u8; 32], [2u8; 12]);
    let mut b = vec![0u8; N];
    let mut t = [0u8; 16];
    rate("AES-128-GCM encrypt (64 KiB)", N, || {
        aead_aes_gcm_encrypt_in_place(&k[..16], &n, &[], &mut b, &mut t).unwrap()
    });
    rate("AES-256-GCM encrypt (64 KiB)", N, || {
        aead_aes_gcm_encrypt_in_place(&k, &n, &[], &mut b, &mut t).unwrap()
    });
    rate("AES-256-GCM encrypt (1 KiB)", 1024, || {
        aead_aes_gcm_encrypt_in_place(&k, &n, &[], &mut b[..1024], &mut t).unwrap()
    });
    let aad = b.clone();
    rate("AES-256-GCM, AAD only (GHASH)", N, || {
        aead_aes_gcm_encrypt_in_place(&k, &n, &aad, &mut [], &mut t).unwrap()
    });
    rate("ChaCha20-Poly1305 encrypt (64 KiB)", N, || {
        aead_chacha20_poly1305_encrypt_in_place(&k, &n, &[], &mut b, &mut t).unwrap()
    });
    let t0 = Instant::now();
    let mut reps = 0u32;
    while t0.elapsed().as_secs_f64() < 1.0 {
        for _ in 0..100 {
            let _ = aead_aes_kw_wrap(&k, &aad[..32]).unwrap();
        }
        reps += 100;
    }
    println!(
        "  {:<36} {:9.2} us per call",
        "AES-256-KW wrap (32-byte key)",
        t0.elapsed().as_secs_f64() / reps as f64 * 1e6
    );
}
