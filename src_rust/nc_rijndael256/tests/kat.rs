//! Rijndael-256 tests, mirroring `tests/test_rijndael256.c`:
//! 1. the published Gladman vector (Bouncy Castle `RijndaelTest` #21),
//! 2. the `ecb_vk` / `ecb_vt` / `ecb_tbl` KAT files (576 vectors),
//! 3. a 1000-fold iterated chain, random round trips, multi-block ECB, bad key lengths.

use nc_common::hex;
use nc_rijndael256::*;

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).try_into().expect("32 bytes")
}

fn run_kat_file(name: &str) -> usize {
    let path = format!(
        "{}/../../tests/kat/rijndael256/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"));
    let (mut key, mut pt) = ([0u8; 32], [0u8; 32]);
    let mut n = 0;
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("KEY=") {
            key = h32(v);
        } else if let Some(v) = line.strip_prefix("PT=") {
            pt = h32(v);
        } else if let Some(v) = line.strip_prefix("CT=") {
            let ct = h32(v);
            let ctx = Rijndael256::new(&key).unwrap();
            let mut out = pt;
            ctx.encrypt_block(&mut out);
            assert_eq!(out, ct, "{name} vector {} encrypt", n + 1);
            ctx.decrypt_block(&mut out);
            assert_eq!(out, pt, "{name} vector {} decrypt", n + 1);
            n += 1;
        }
    }
    n
}

#[test]
fn published_vector() {
    let key = h32("2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfe");
    let pt = h32("3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8");
    let exp = h32("a49406115dfb30a40418aafa4869b7c6a886ff31602a7dd19c889dc64f7e4e7a");
    let mut ctx = rijndael256_init(&key).unwrap();
    let (mut ct, mut out) = ([0u8; 32], [0u8; 32]);
    rijndael256_encrypt_block(&ctx, &mut ct, &pt);
    assert_eq!(ct, exp);
    rijndael256_decrypt_block(&ctx, &mut out, &ct);
    assert_eq!(out, pt);
    rijndael256_clear(&mut ctx);
}

#[test]
fn kat_ecb_vk() {
    assert_eq!(run_kat_file("ecb_vk.txt"), 256);
}

#[test]
fn kat_ecb_vt() {
    assert_eq!(run_kat_file("ecb_vt.txt"), 256);
}

#[test]
fn kat_ecb_tbl() {
    assert_eq!(run_kat_file("ecb_tbl.txt"), 64);
}

#[test]
fn iterated_chain() {
    let key: Vec<u8> = (0u8..32).collect();
    let ctx = Rijndael256::new(&key).unwrap();
    let mut out = [0u8; 32];
    for _ in 0..1000 {
        ctx.encrypt_block(&mut out);
    }
    assert_eq!(
        out,
        h32("5577542b847d3417be4008e5288f7efbcbb6a626a23733898610d30cff4be40a")
    );
    for _ in 0..1000 {
        ctx.decrypt_block(&mut out);
    }
    assert_eq!(out, [0u8; 32]);
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 24) as u8
    }
}

#[test]
fn random_round_trips_and_multi_block() {
    let mut rng = Rng(0x0123456789abcdef);
    for n in 0..200 {
        let (mut key, mut pt) = ([0u8; 32], [0u8; 32]);
        for i in 0..32 {
            key[i] = rng.next();
            pt[i] = rng.next();
        }
        let ctx = Rijndael256::new(&key).unwrap();
        let mut ct = pt;
        ctx.encrypt_block(&mut ct);
        assert_ne!(ct, pt, "round trip {n}");
        let mut out = ct;
        ctx.decrypt_block(&mut out);
        assert_eq!(out, pt, "round trip {n}");
    }
    // multi-block ECB agrees with the single-block function for every block count 0..=9
    let key: Vec<u8> = (0..32).map(|_| rng.next()).collect();
    let ctx = Rijndael256::new(&key).unwrap();
    for blocks in 0..=9usize {
        let data: Vec<u8> = (0..32 * blocks).map(|_| rng.next()).collect();
        let mut multi = data.clone();
        ctx.encrypt_blocks(&mut multi);
        for (m, d) in multi.chunks(32).zip(data.chunks(32)) {
            let mut b: [u8; 32] = d.try_into().unwrap();
            ctx.encrypt_block(&mut b);
            assert_eq!(m, b);
        }
        ctx.decrypt_blocks(&mut multi);
        assert_eq!(multi, data);
    }
}

#[test]
fn bad_key_lengths_are_rejected() {
    let key = [0u8; 40];
    for len in [0usize, 16, 24, 31, 33, 40] {
        assert_eq!(
            Rijndael256::new(&key[..len]).err(),
            Some(nc_common::NcError::InvalidLength),
            "keylen {len}"
        );
    }
    assert!(Rijndael256::new(&key[..32]).is_ok());
}

/// The `try_` variants report a length that is not a multiple of the block size as an error
/// (no panic, data unchanged) and otherwise equal the panicking variants.
#[test]
fn try_blocks_reject_partial_blocks() {
    let ctx = Rijndael256::new(&[0x42u8; 32]).unwrap();
    for len in [1usize, 31, 33, 63, 95] {
        let mut d = vec![0x11u8; len];
        assert_eq!(
            ctx.try_encrypt_blocks(&mut d),
            Err(nc_common::NcError::InvalidLength)
        );
        assert_eq!(
            ctx.try_decrypt_blocks(&mut d),
            Err(nc_common::NcError::InvalidLength)
        );
        assert!(d.iter().all(|&b| b == 0x11));
    }
    for len in [0usize, 32, 64, 160, 320] {
        let src: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let (mut a, mut b) = (src.clone(), src.clone());
        ctx.try_encrypt_blocks(&mut a).unwrap();
        ctx.encrypt_blocks(&mut b);
        assert_eq!(a, b);
        ctx.try_decrypt_blocks(&mut a).unwrap();
        assert_eq!(a, src);
    }
}
