//! ML-KEM known-answer and behaviour tests (the Rust counterpart of `tests/test_mlkem.c`).
//!
//! 1. All NIST ACVP vectors of `tests/kat/mlkem/acvp_mlkem.txt` (240 test cases).
//! 2. Round trips, tampered ciphertexts and keys, wrong lengths, randomized == derandomized.

use nc_common::{hex, set_randombytes_hook, NcError};

type KeyPair = Result<(Vec<u8>, Vec<u8>), NcError>;
type Secret = Result<Vec<u8>, NcError>;

struct Ps {
    name: &'static str,
    tag: &'static str,
    pklen: usize,
    sklen: usize,
    ctlen: usize,
    keypair: fn() -> KeyPair,
    keypair_derand: fn(&[u8; 64]) -> KeyPair,
    encaps: fn(&[u8]) -> KeyPair,
    encaps_derand: fn(&[u8], &[u8; 32]) -> KeyPair,
    decaps: fn(&[u8], &[u8]) -> Secret,
    check_pk: fn(&[u8]) -> Result<(), NcError>,
    check_sk: fn(&[u8]) -> Result<(), NcError>,
}

macro_rules! ps {
    ($m:ident, $name:literal, $tag:literal) => {
        Ps {
            name: $name,
            tag: $tag,
            pklen: nc_mlkem::$m::PUBLICKEYBYTES,
            sklen: nc_mlkem::$m::SECRETKEYBYTES,
            ctlen: nc_mlkem::$m::CIPHERTEXTBYTES,
            keypair: nc_mlkem::$m::keypair,
            keypair_derand: nc_mlkem::$m::keypair_derand,
            encaps: nc_mlkem::$m::encaps,
            encaps_derand: nc_mlkem::$m::encaps_derand,
            decaps: nc_mlkem::$m::decaps,
            check_pk: nc_mlkem::$m::check_pk,
            check_sk: nc_mlkem::$m::check_sk,
        }
    };
}

fn sets() -> [Ps; 3] {
    [
        ps!(mlkem_512, "ML-KEM-512", "512"),
        ps!(mlkem_768, "ML-KEM-768", "768"),
        ps!(mlkem_1024, "ML-KEM-1024", "1024"),
    ]
}

#[test]
fn sizes() {
    use nc_mlkem::*;
    assert_eq!(
        (
            mlkem_512::PUBLICKEYBYTES,
            mlkem_512::SECRETKEYBYTES,
            mlkem_512::CIPHERTEXTBYTES,
            mlkem_512::BYTES
        ),
        (800, 1632, 768, 32)
    );
    assert_eq!(
        (
            mlkem_768::PUBLICKEYBYTES,
            mlkem_768::SECRETKEYBYTES,
            mlkem_768::CIPHERTEXTBYTES,
            mlkem_768::BYTES
        ),
        (1184, 2400, 1088, 32)
    );
    assert_eq!(
        (
            mlkem_1024::PUBLICKEYBYTES,
            mlkem_1024::SECRETKEYBYTES,
            mlkem_1024::CIPHERTEXTBYTES,
            mlkem_1024::BYTES
        ),
        (1568, 3168, 1568, 32)
    );
}

fn seed32(tok: &str) -> [u8; 32] {
    hex::decode(tok).try_into().expect("32-byte token")
}

fn flag(tok: &str) -> bool {
    match tok {
        "1" => true,
        "0" => false,
        _ => panic!("bad flag {tok}"),
    }
}

#[test]
fn acvp_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/kat/mlkem/acvp_mlkem.txt"
    );
    let text = std::fs::read_to_string(path).expect("cannot read acvp_mlkem.txt");
    let sets = sets();
    // keygen, encaps, decaps(valid), decaps(modified), dkcheck, ekcheck
    let mut counts = [[0usize; 6]; 3];
    let mut total = 0;
    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tok: Vec<&str> = line.split(' ').collect();
        assert!(tok.len() >= 4, "line {}: malformed", lineno + 1);
        let pi = sets
            .iter()
            .position(|s| s.tag == tok[1])
            .expect("unknown parameter set");
        let p = &sets[pi];
        let tc = tok[2];
        match (tok[0], tok.len()) {
            ("keygen", 7) => {
                let mut coins = [0u8; 64];
                coins[..32].copy_from_slice(&seed32(tok[3]));
                coins[32..].copy_from_slice(&seed32(tok[4]));
                let (ek, dk) = (hex::decode(tok[5]), hex::decode(tok[6]));
                assert_eq!((ek.len(), dk.len()), (p.pklen, p.sklen));
                let (pk, sk) = (p.keypair_derand)(&coins).unwrap();
                assert_eq!(pk, ek, "{} keygen tc {tc} ek mismatch", p.name);
                assert_eq!(sk, dk, "{} keygen tc {tc} dk mismatch", p.name);
                counts[pi][0] += 1;
            }
            ("encaps", 7) => {
                let ek = hex::decode(tok[3]);
                let m = seed32(tok[4]);
                let (c, k) = (hex::decode(tok[5]), hex::decode(tok[6]));
                assert_eq!((ek.len(), c.len(), k.len()), (p.pklen, p.ctlen, 32));
                let (ct, ss) = (p.encaps_derand)(&ek, &m).unwrap();
                assert_eq!(ct, c, "{} encaps tc {tc} c mismatch", p.name);
                assert_eq!(ss, k, "{} encaps tc {tc} K mismatch", p.name);
                counts[pi][1] += 1;
            }
            ("decaps", 7) => {
                let valid = flag(tok[3]);
                let (dk, c, k) = (
                    hex::decode(tok[4]),
                    hex::decode(tok[5]),
                    hex::decode(tok[6]),
                );
                assert_eq!((dk.len(), c.len(), k.len()), (p.sklen, p.ctlen, 32));
                // valid and modified ciphertexts both succeed; a modified one yields J(z || c)
                let ss = (p.decaps)(&c, &dk).unwrap();
                assert_eq!(ss, k, "{} decaps tc {tc} K mismatch", p.name);
                counts[pi][if valid { 2 } else { 3 }] += 1;
            }
            ("dkcheck", 5) => {
                let valid = flag(tok[3]);
                let dk = hex::decode(tok[4]);
                assert_eq!(dk.len(), p.sklen);
                let ct = vec![0x5a; p.ctlen];
                let r = (p.decaps)(&ct, &dk);
                if valid {
                    assert!(
                        (p.check_sk)(&dk).is_ok() && r.is_ok(),
                        "{} dkcheck tc {tc}",
                        p.name
                    );
                } else {
                    assert_eq!(
                        (p.check_sk)(&dk),
                        Err(NcError::InvalidInput),
                        "{} dkcheck tc {tc}",
                        p.name
                    );
                    assert_eq!(r, Err(NcError::InvalidInput), "{} dkcheck tc {tc}", p.name);
                }
                counts[pi][4] += 1;
            }
            ("ekcheck", 5) => {
                let valid = flag(tok[3]);
                let ek = hex::decode(tok[4]);
                assert_eq!(ek.len(), p.pklen);
                let r = (p.encaps_derand)(&ek, &[0x33; 32]);
                if valid {
                    assert!(
                        (p.check_pk)(&ek).is_ok() && r.is_ok(),
                        "{} ekcheck tc {tc}",
                        p.name
                    );
                } else {
                    assert_eq!(
                        (p.check_pk)(&ek),
                        Err(NcError::InvalidInput),
                        "{} ekcheck tc {tc}",
                        p.name
                    );
                    assert_eq!(
                        r.err(),
                        Some(NcError::InvalidInput),
                        "{} ekcheck tc {tc}",
                        p.name
                    );
                }
                counts[pi][5] += 1;
            }
            _ => panic!("line {}: unknown record", lineno + 1),
        }
        total += 1;
    }
    for (p, c) in sets.iter().zip(counts.iter()) {
        println!(
            "{} ACVP: keygen={} encaps={} decaps(valid)={} decaps(modified ct)={} dkcheck={} ekcheck={}",
            p.name, c[0], c[1], c[2], c[3], c[4], c[5]
        );
        assert!(
            c.iter().all(|&n| n > 0),
            "{}: a vector category is missing",
            p.name
        );
    }
    assert_eq!(total, 240, "expected 240 ACVP vectors");
}

fn roundtrip(p: &Ps, iters: usize) {
    for i in 0..iters {
        let (pk, sk) = (p.keypair)().unwrap();
        assert_eq!((pk.len(), sk.len()), (p.pklen, p.sklen));
        assert!(
            (p.check_pk)(&pk).is_ok() && (p.check_sk)(&sk).is_ok(),
            "{}",
            p.name
        );
        assert_eq!(
            &sk[p.sklen - 64 - p.pklen..p.sklen - 64],
            &pk[..],
            "{} dk does not embed ek",
            p.name
        );
        let (mut ct, ss) = (p.encaps)(&pk).unwrap();
        assert_eq!((ct.len(), ss.len()), (p.ctlen, 32));
        assert_eq!((p.decaps)(&ct, &sk).unwrap(), ss, "{} round trip", p.name);

        // tampered ciphertext -> implicit rejection: Ok, different key
        let pos = (i * 997) % p.ctlen;
        ct[pos] ^= 0x04;
        assert_ne!((p.decaps)(&ct, &sk).unwrap(), ss, "{} tampered ct", p.name);
        ct[pos] ^= 0x04;

        // tampered dk_PKE (hash check still passes) -> different key
        let mut sk2 = sk.clone();
        sk2[i % 64] ^= 0x01;
        assert_ne!(
            (p.decaps)(&ct, &sk2).unwrap(),
            ss,
            "{} wrong dk_PKE",
            p.name
        );

        // tampered ek copy / H(ek) inside dk -> section 7.3 check fails
        let mut sk2 = sk.clone();
        sk2[p.sklen - 64 - p.pklen + i] ^= 0x10;
        assert_eq!((p.decaps)(&ct, &sk2), Err(NcError::InvalidInput));
        let mut sk2 = sk.clone();
        sk2[p.sklen - 64 + i] ^= 0x80;
        assert_eq!((p.decaps)(&ct, &sk2), Err(NcError::InvalidInput));
        assert_eq!((p.check_sk)(&sk2), Err(NcError::InvalidInput));

        // tampered z: a valid ciphertext still decapsulates (z is only used on rejection)
        let mut sk2 = sk.clone();
        sk2[p.sklen - 1] ^= 0x01;
        assert_eq!((p.decaps)(&ct, &sk2).unwrap(), ss);

        // ek with a coefficient >= q -> section 7.2 check fails
        let mut pk2 = pk.clone();
        pk2[3 * i] = 0xFF;
        pk2[3 * i + 1] |= 0x0F;
        assert_eq!((p.encaps)(&pk2).err(), Some(NcError::InvalidInput));
        assert_eq!((p.check_pk)(&pk2), Err(NcError::InvalidInput));
        // coefficient q-1 = 0xD00 is still valid
        let mut pk2 = pk.clone();
        pk2[0] = 0x00;
        pk2[1] = (pk2[1] & 0xF0) | 0x0D;
        assert!((p.check_pk)(&pk2).is_ok());
    }

    // wrong lengths
    let (pk, sk) = (p.keypair)().unwrap();
    let (ct, _) = (p.encaps)(&pk).unwrap();
    assert_eq!((p.encaps)(&pk[1..]).err(), Some(NcError::InvalidLength));
    assert_eq!(
        (p.encaps_derand)(&pk[1..], &[0; 32]).err(),
        Some(NcError::InvalidLength)
    );
    assert_eq!((p.decaps)(&ct[1..], &sk), Err(NcError::InvalidLength));
    assert_eq!((p.decaps)(&ct, &sk[1..]), Err(NcError::InvalidLength));
    assert_eq!((p.check_pk)(&[]), Err(NcError::InvalidLength));
    assert_eq!((p.check_sk)(&[]), Err(NcError::InvalidLength));

    // randomized keypair/encaps consume exactly d||z (64 bytes) / m (32 bytes) from randombytes
    let mut fixed = [0u8; 64];
    for (i, b) in fixed.iter_mut().enumerate() {
        *b = (3 * i + 1) as u8;
    }
    set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
        let n = buf.len();
        assert!(n <= 64);
        buf.copy_from_slice(&fixed[..n]);
    })));
    let (pk, sk) = (p.keypair)().unwrap();
    let (ct, ss) = (p.encaps)(&pk).unwrap();
    set_randombytes_hook(None);
    assert_eq!((p.keypair_derand)(&fixed).unwrap(), (pk.clone(), sk));
    let m: [u8; 32] = fixed[..32].try_into().unwrap();
    assert_eq!((p.encaps_derand)(&pk, &m).unwrap(), (ct, ss));
}

#[test]
fn roundtrip_512() {
    roundtrip(&sets()[0], 10);
}

#[test]
fn roundtrip_768() {
    roundtrip(&sets()[1], 10);
}

#[test]
fn roundtrip_1024() {
    roundtrip(&sets()[2], 10);
}

/// Runs `f` with a fallible `randombytes` hook on this thread: the first `good` requests are
/// filled (deterministically, another stream for every request), every later one overwrites
/// the buffer with a marker and fails. The hook is removed afterwards, also if `f` panics.
/// Returns the result of `f` and the number of requests it made.
fn with_failing_rng<T>(good: usize, f: impl FnOnce() -> T) -> (T, usize) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    struct Unhook;
    impl Drop for Unhook {
        fn drop(&mut self) {
            nc_common::set_randombytes_try_hook(None);
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let _unhook = Unhook;
    nc_common::set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
        let n = seen.fetch_add(1, Ordering::Relaxed);
        if n >= good {
            buf.fill(0xA5);
            return Err(NcError::Rng);
        }
        let mut x = 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(n as u64 + 1);
        for b in buf.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 24) as u8;
        }
        Ok(())
    })));
    let r = f();
    (r, calls.load(Ordering::Relaxed))
}

/// RNG-failure check of one randomized operation. With a working RNG `op` succeeds and makes
/// `expect_calls` requests; when request 0, 1, ... fails, `op` returns `Err(NcError::Rng)` and
/// stops at the failing request. Returns the output of the successful run.
fn check_rng_failure<T>(what: &str, expect_calls: usize, op: impl Fn() -> Result<T, NcError>) -> T {
    let (ok, calls) = with_failing_rng(usize::MAX, &op);
    let ok = ok.unwrap_or_else(|e| panic!("{what}: failed with a working RNG: {e:?}"));
    assert_eq!(
        calls, expect_calls,
        "{what}: number of randombytes requests"
    );
    for k in 0..calls {
        let (r, n) = with_failing_rng(k, &op);
        assert_eq!(
            r.err(),
            Some(NcError::Rng),
            "{what}: request {k} failed, so the operation must fail"
        );
        assert_eq!(
            n,
            k + 1,
            "{what}: no request may follow the failed request {k}"
        );
    }
    ok
}

/// Runs a deterministic operation under a failing RNG: it must not ask for randomness.
fn check_no_rng<T>(what: &str, op: impl FnOnce() -> T) -> T {
    let (r, calls) = with_failing_rng(0, op);
    assert_eq!(
        calls, 0,
        "{what}: a deterministic function called randombytes"
    );
    r
}

/// A failing random number generator makes `keypair` and `encaps` return `Err(NcError::Rng)`
/// (one request each, no panic, no output); the derandomized functions and `decaps` never ask
/// for randomness.
#[test]
fn rng_failure() {
    for p in sets().iter() {
        let (pk, sk) = check_rng_failure(&format!("{} keypair", p.name), 1, || (p.keypair)());
        assert_eq!((pk.len(), sk.len()), (p.pklen, p.sklen));
        let (ct, ss) = check_rng_failure(&format!("{} encaps", p.name), 1, || (p.encaps)(&pk));
        assert_eq!(ct.len(), p.ctlen);
        // length and key checks come before the RNG: their errors are reported, not Rng
        let (r, calls) = with_failing_rng(0, || (p.encaps)(&pk[1..]));
        assert_eq!(
            (r.err(), calls),
            (Some(NcError::InvalidLength), 0),
            "{}",
            p.name
        );

        assert_eq!(
            check_no_rng("decaps", || (p.decaps)(&ct, &sk)).unwrap(),
            ss,
            "{}",
            p.name
        );
        let kp = check_no_rng("keypair_derand", || (p.keypair_derand)(&[0x11; 64])).unwrap();
        let (ct2, ss2) =
            check_no_rng("encaps_derand", || (p.encaps_derand)(&kp.0, &[0x22; 32])).unwrap();
        assert_eq!(
            check_no_rng("decaps", || (p.decaps)(&ct2, &kp.1)).unwrap(),
            ss2,
            "{}",
            p.name
        );
        assert!(check_no_rng("check_pk", || (p.check_pk)(&pk)).is_ok());
        assert!(check_no_rng("check_sk", || (p.check_sk)(&sk)).is_ok());
    }
    // the hook is gone: the system RNG works again on this thread
    let p = &sets()[0];
    assert_ne!((p.keypair)().unwrap(), (p.keypair)().unwrap());
}
