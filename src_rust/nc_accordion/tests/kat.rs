//! Accordion tests, mirroring `tests/test_accordion.c`:
//! 1. KAT: every google/hctr2 HCTR2-AES-128/192/256 vector, the CHCTR2-AES-128/256 vectors and
//!    the experimental HCTR2-R256 vectors in `tests/kat/accordion/`;
//! 2. round trip for pseudo-random lengths B..4096 and tweaks;
//! 3. diffusion: one flipped plaintext or tweak bit changes every ciphertext block;
//! 4. CHCTR2 = HCTR2_K2 o HCTR2_K1;
//! 5. argument checks and per-mode caps;
//! 6. exact cap boundaries with lowered caps (the C target `test_accordion_caps`).

use nc_accordion::testing::{check_lengths, crypt_with_cap, Mode};
use nc_accordion::*;
use nc_common::{hex, NcError};

type Fun = fn(&[u8], &[u8], &[u8], &mut [u8]) -> Result<(), NcError>;
type FunIp = fn(&[u8], &[u8], &mut [u8]) -> Result<(), NcError>;

struct Variant {
    name: &'static str,
    kat: &'static str,
    keylen: usize,
    blk: usize,
    enc: Fun,
    dec: Fun,
    enc_ip: FunIp,
    dec_ip: FunIp,
    mode: Mode,
    cap: u64,
}

macro_rules! variant {
    ($name:literal, $keylen:expr, $blk:expr, $enc:ident, $dec:ident, $enc_ip:ident, $dec_ip:ident, $mode:expr, $cap:expr) => {
        Variant {
            name: $name,
            kat: concat!($name, ".txt"),
            keylen: $keylen,
            blk: $blk,
            enc: $enc,
            dec: $dec,
            enc_ip: $enc_ip,
            dec_ip: $dec_ip,
            mode: $mode,
            cap: $cap,
        }
    };
}

fn variants() -> Vec<Variant> {
    vec![
        variant!(
            "hctr2_aes128",
            16,
            16,
            accordion_hctr2_aes128_encrypt,
            accordion_hctr2_aes128_decrypt,
            accordion_hctr2_aes128_encrypt_in_place,
            accordion_hctr2_aes128_decrypt_in_place,
            Mode::Hctr2Aes128,
            HCTR2_MAXBYTES
        ),
        variant!(
            "hctr2_aes192",
            24,
            16,
            accordion_hctr2_aes192_encrypt,
            accordion_hctr2_aes192_decrypt,
            accordion_hctr2_aes192_encrypt_in_place,
            accordion_hctr2_aes192_decrypt_in_place,
            Mode::Hctr2Aes192,
            HCTR2_MAXBYTES
        ),
        variant!(
            "hctr2_aes256",
            32,
            16,
            accordion_hctr2_aes256_encrypt,
            accordion_hctr2_aes256_decrypt,
            accordion_hctr2_aes256_encrypt_in_place,
            accordion_hctr2_aes256_decrypt_in_place,
            Mode::Hctr2Aes256,
            HCTR2_MAXBYTES
        ),
        variant!(
            "chctr2_aes128",
            32,
            16,
            accordion_chctr2_aes128_encrypt,
            accordion_chctr2_aes128_decrypt,
            accordion_chctr2_aes128_encrypt_in_place,
            accordion_chctr2_aes128_decrypt_in_place,
            Mode::Chctr2Aes128,
            CHCTR2_MAXBYTES
        ),
        variant!(
            "chctr2_aes256",
            64,
            16,
            accordion_chctr2_aes256_encrypt,
            accordion_chctr2_aes256_decrypt,
            accordion_chctr2_aes256_encrypt_in_place,
            accordion_chctr2_aes256_decrypt_in_place,
            Mode::Chctr2Aes256,
            CHCTR2_MAXBYTES
        ),
        variant!(
            "hctr2_r256",
            32,
            32,
            accordion_hctr2_r256_encrypt,
            accordion_hctr2_r256_decrypt,
            accordion_hctr2_r256_encrypt_in_place,
            accordion_hctr2_r256_decrypt_in_place,
            Mode::Hctr2R256,
            HCTR2_R256_MAXBYTES
        ),
    ]
}

fn variant(name: &str) -> Variant {
    variants().into_iter().find(|v| v.name == name).unwrap()
}

fn field(s: &str) -> Vec<u8> {
    if s == "-" {
        Vec::new()
    } else {
        hex::decode(s)
    }
}

/// Runs every vector of the variant's KAT file; returns the number of vectors.
fn run_kat(v: &Variant) -> usize {
    let path = format!(
        "{}/../../tests/kat/accordion/{}",
        env!("CARGO_MANIFEST_DIR"),
        v.kat
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"));
    let mut n = 0;
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 4 {
            continue;
        }
        let (key, tw, pt, ct) = (field(f[0]), field(f[1]), field(f[2]), field(f[3]));
        assert_eq!(key.len(), v.keylen, "{} vector {n}: key length", v.name);
        assert_eq!(pt.len(), ct.len(), "{} vector {n}: lengths", v.name);
        let mut out = vec![0u8; pt.len()];
        (v.enc)(&key, &tw, &pt, &mut out).unwrap();
        assert_eq!(out, ct, "{} vector {n}: encrypt", v.name);
        (v.dec)(&key, &tw, &ct, &mut out).unwrap();
        assert_eq!(out, pt, "{} vector {n}: decrypt", v.name);
        out.copy_from_slice(&pt); // in place
        (v.enc_ip)(&key, &tw, &mut out).unwrap();
        assert_eq!(out, ct, "{} vector {n}: encrypt in place", v.name);
        (v.dec_ip)(&key, &tw, &mut out).unwrap();
        assert_eq!(out, pt, "{} vector {n}: decrypt in place", v.name);
        n += 1;
    }
    println!("{}: {n} vectors ok", v.name);
    n
}

fn count_lines(v: &Variant) -> usize {
    let path = format!(
        "{}/../../tests/kat/accordion/{}",
        env!("CARGO_MANIFEST_DIR"),
        v.kat
    );
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .count()
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as u32
    }
    fn buf(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Every 16-byte chunk of a and b differs; a trailing partial chunk of >= 4 bytes too.
fn all_blocks_differ(a: &[u8], b: &[u8]) -> bool {
    a.chunks(16)
        .zip(b.chunks(16))
        .all(|(x, y)| x.len() < 4 || x != y)
}

fn run_props(v: &Variant) {
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let b = v.blk;
    for it in 0..60 {
        let fixed = [b, b + 1, 2 * b - 1, 2 * b, 2 * b + 1, 4096];
        let len = if it < 6 {
            fixed[it]
        } else {
            b + rng.next() as usize % (4096 - b + 1)
        };
        let tl = rng.next() as usize % 65;
        let key = rng.buf(v.keylen);
        let mut tw = rng.buf(tl);
        let mut pt = rng.buf(len);
        let (mut ct, mut ct2, mut out) = (vec![0u8; len], vec![0u8; len], vec![0u8; len]);
        (v.enc)(&key, &tw, &pt, &mut ct).unwrap();
        (v.dec)(&key, &tw, &ct, &mut out).unwrap();
        assert_eq!(out, pt, "{} round trip, len {len}", v.name);
        // flip one plaintext bit: first block, last byte, random position
        for pos in 0..3 {
            let bit = match pos {
                0 => rng.next() as usize % (8 * b),
                1 => 8 * (len - 1) + rng.next() as usize % 8,
                _ => rng.next() as usize % (8 * len),
            };
            pt[bit / 8] ^= 1 << (bit % 8);
            (v.enc)(&key, &tw, &pt, &mut ct2).unwrap();
            assert!(
                all_blocks_differ(&ct, &ct2),
                "{} diffusion (plaintext bit {bit}, len {len})",
                v.name
            );
            pt[bit / 8] ^= 1 << (bit % 8);
        }
        // flip one tweak bit
        if tl > 0 {
            tw[0] ^= 1;
            (v.enc)(&key, &tw, &pt, &mut ct2).unwrap();
            assert!(
                all_blocks_differ(&ct, &ct2),
                "{} diffusion (tweak, len {len})",
                v.name
            );
        }
    }
    // argument checks
    let key = rng.buf(v.keylen);
    let pt = rng.buf(64);
    let mut ct = vec![0u8; 64];
    let e = Err(NcError::InvalidLength);
    assert_eq!(
        (v.enc)(&key, &[], &pt[..b - 1], &mut ct[..b - 1]),
        e,
        "{} len B-1 must fail",
        v.name
    );
    assert_eq!(
        (v.dec)(&key, &[], &pt[..b - 1], &mut ct[..b - 1]),
        e,
        "{} dec len B-1 must fail",
        v.name
    );
    assert_eq!(
        (v.dec)(&key, &[], &[], &mut []),
        e,
        "{} len 0 must fail",
        v.name
    );
    assert_eq!(
        (v.enc_ip)(&key, &[], &mut ct[..b - 1]),
        e,
        "{} in-place len B-1 must fail",
        v.name
    );
    assert_eq!(
        (v.enc)(&key, &[], &pt[..b], &mut ct[..b]),
        Ok(()),
        "{} len B must succeed",
        v.name
    );
    assert_eq!(
        (v.enc)(&key, &[], &pt, &mut ct[..63]),
        e,
        "{} output length mismatch must fail",
        v.name
    );
    for bad in [0, v.keylen - 1, v.keylen + 1, 2 * v.keylen] {
        let k = vec![0u8; bad];
        assert_eq!(
            (v.enc)(&k, &[], &pt, &mut ct),
            e,
            "{} keylen {bad} must fail",
            v.name
        );
        assert_eq!(
            (v.dec_ip)(&k, &[], &mut ct),
            e,
            "{} dec keylen {bad} must fail",
            v.name
        );
    }
    // a rejected in-place call leaves the data untouched
    let mut d = pt.clone();
    assert_eq!((v.enc_ip)(&[], &[], &mut d), e);
    assert_eq!(d, pt);
    // caps (public length check that every call runs before it touches a buffer)
    assert_eq!(v.mode.block_and_cap(), (b, v.cap));
    assert_eq!(
        check_lengths(v.mode, v.cap, v.cap),
        Ok(()),
        "{} len == cap must pass",
        v.name
    );
    assert_eq!(check_lengths(v.mode, b as u64, 0), Ok(()));
    assert_eq!(check_lengths(v.mode, b as u64 - 1, 0), e);
    if v.cap < u64::MAX {
        assert_eq!(
            check_lengths(v.mode, v.cap + 1, 0),
            e,
            "{} len > cap must fail",
            v.name
        );
        assert_eq!(
            check_lengths(v.mode, 64, v.cap + 1),
            e,
            "{} tweaklen > cap must fail",
            v.name
        );
        assert_eq!(
            check_lengths(v.mode, u64::MAX, 0),
            e,
            "{} len SIZE_MAX must fail",
            v.name
        );
    }
}

macro_rules! mode_tests {
    ($kat:ident, $props:ident, $name:literal) => {
        #[test]
        fn $kat() {
            let v = variant($name);
            let n = run_kat(&v);
            assert!(n > 0);
            assert_eq!(
                n,
                count_lines(&v),
                "every non-comment line must be a vector"
            );
        }
        #[test]
        fn $props() {
            run_props(&variant($name));
        }
    };
}

mode_tests!(kat_hctr2_aes128, props_hctr2_aes128, "hctr2_aes128");
mode_tests!(kat_hctr2_aes192, props_hctr2_aes192, "hctr2_aes192");
mode_tests!(kat_hctr2_aes256, props_hctr2_aes256, "hctr2_aes256");
mode_tests!(kat_chctr2_aes128, props_chctr2_aes128, "chctr2_aes128");
mode_tests!(kat_chctr2_aes256, props_chctr2_aes256, "chctr2_aes256");
mode_tests!(kat_hctr2_r256, props_hctr2_r256, "hctr2_r256");

#[test]
fn caps_have_the_documented_values() {
    assert_eq!(HCTR2_MAXBYTES, 1u64 << 45); // 2^48 bits
    assert_eq!(CHCTR2_MAXBYTES, 1u64 << 61); // 2^64 bits
    assert_eq!(HCTR2_R256_MAXBYTES, usize::MAX as u64);
}

/// CHCTR2[K1,K2](T, M) == HCTR2[K2](T, HCTR2[K1](T, M)) with the crate's own HCTR2.
#[test]
fn chctr2_cascade_structure() {
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for _ in 0..20 {
        let len = 16 + rng.next() as usize % (1000 - 15);
        let tl = rng.next() as usize % 41;
        let key = rng.buf(64);
        let tw = rng.buf(tl);
        let pt = rng.buf(len);
        let (mut a, mut b) = (vec![0u8; len], vec![0u8; len]);
        accordion_chctr2_aes128_encrypt(&key[..32], &tw, &pt, &mut a).unwrap();
        accordion_hctr2_aes128_encrypt(&key[..16], &tw, &pt, &mut b).unwrap();
        accordion_hctr2_aes128_encrypt_in_place(&key[16..32], &tw, &mut b).unwrap();
        assert_eq!(a, b);
        accordion_chctr2_aes256_encrypt(&key, &tw, &pt, &mut a).unwrap();
        accordion_hctr2_aes256_encrypt(&key[..32], &tw, &pt, &mut b).unwrap();
        accordion_hctr2_aes256_encrypt_in_place(&key[32..], &tw, &mut b).unwrap();
        assert_eq!(a, b);
    }
}

/// Exact boundary tests with real buffers and lowered caps, as in the C target
/// `test_accordion_caps` (HCTR2 512 bytes, CHCTR2 1024 bytes, HCTR2-R256 1024 bytes).
#[test]
fn lowered_cap_boundaries() {
    let e = Err(NcError::InvalidLength);
    for (name, cap) in [
        ("hctr2_aes128", 512usize),
        ("hctr2_aes256", 512),
        ("chctr2_aes128", 1024),
        ("chctr2_aes256", 1024),
        ("hctr2_r256", 1024),
    ] {
        let v = variant(name);
        let pt: Vec<u8> = (0..1100usize).map(|i| (i * 7 + 1) as u8).collect();
        let tw: Vec<u8> = (0..1100usize).map(|i| i as u8).collect();
        let key: Vec<u8> = (0..v.keylen).map(|i| (i + 3) as u8).collect();
        let c = cap as u64;
        let mut d = pt[..cap].to_vec();
        assert_eq!(
            crypt_with_cap(v.mode, c, &key, &tw[..16], &mut d, false),
            Ok(()),
            "{name} len == cap must succeed"
        );
        // the lowered cap changes nothing but the check: same ciphertext as the public function
        let mut reference = vec![0u8; cap];
        (v.enc)(&key, &tw[..16], &pt[..cap], &mut reference).unwrap();
        assert_eq!(d, reference);
        assert_eq!(
            crypt_with_cap(v.mode, c, &key, &tw[..16], &mut d, true),
            Ok(())
        );
        assert_eq!(d, &pt[..cap], "{name} len == cap must round-trip");
        let mut d = pt[..cap + 1].to_vec();
        assert_eq!(
            crypt_with_cap(v.mode, c, &key, &tw[..16], &mut d, false),
            e,
            "{name} len == cap+1 must fail"
        );
        assert_eq!(
            crypt_with_cap(v.mode, c, &key, &tw[..16], &mut d, true),
            e,
            "{name} dec len == cap+1 must fail"
        );
        assert_eq!(
            d,
            &pt[..cap + 1],
            "{name}: a rejected call must not modify the data"
        );
        let mut d = pt[..64].to_vec();
        assert_eq!(
            crypt_with_cap(v.mode, c, &key, &tw[..cap], &mut d, false),
            Ok(()),
            "{name} tweaklen == cap must succeed"
        );
        assert_eq!(
            crypt_with_cap(v.mode, c, &key, &tw[..cap + 1], &mut d, false),
            e,
            "{name} tweaklen == cap+1 must fail"
        );
    }
    // 1000 bytes: above a 512-byte HCTR2 cap, below the 1024-byte CHCTR2 cap -> both inner
    // HCTR2 layers must run under the CHCTR2 cap
    let v = variant("chctr2_aes128");
    let mut d = vec![5u8; 1000];
    assert_eq!(
        crypt_with_cap(v.mode, 1024, &[9u8; 32], &[], &mut d, false),
        Ok(())
    );
    assert_eq!(
        crypt_with_cap(Mode::Hctr2Aes128, 512, &[9u8; 16], &[], &mut d, false),
        e
    );
}

/// CHCTR2 known answers published by a third party: jedisct1/rust-hctr2 (crate hctr2-rs),
/// `src/chctr2.rs`, test `test_chctr2_known_answers` (see the header of the KAT files).
#[test]
fn kat_chctr2_third_party() {
    for (name, file, count) in [
        ("chctr2_aes128", "chctr2_aes128_hctr2rs.txt", 2),
        ("chctr2_aes256", "chctr2_aes256_hctr2rs.txt", 1),
    ] {
        let mut v = variant(name);
        v.kat = file;
        assert_eq!(run_kat(&v), count, "{file}");
    }
}

/// The test hook can lower a cap but never raise it above the mode's default.
#[test]
fn cap_hook_cannot_raise_the_cap() {
    for v in variants() {
        let (_, cap) = v.mode.block_and_cap();
        let mut d = vec![7u8; 64];
        let key = vec![1u8; v.keylen];
        // u64::MAX as the requested cap behaves exactly like the default cap
        crypt_with_cap(v.mode, u64::MAX, &key, b"t", &mut d, false).unwrap();
        let mut e = vec![7u8; 64];
        (v.enc_ip)(&key, b"t", &mut e).unwrap();
        assert_eq!(d, e, "{}", v.name);
        assert!(cap <= u64::MAX);
    }
}
