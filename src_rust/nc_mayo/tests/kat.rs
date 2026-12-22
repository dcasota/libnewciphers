//! MAYO tests: round trip, tamper rejection, wrong lengths, and the upstream KAT vectors in
//! `tests/kat/mayo/` (the same files and the same procedure as `tests/test_mayo.c`): the first
//! three vectors of every set field by field, and all 100 vectors through the SHA-256 of the
//! regenerated `.rsp` file (`tests/kat/mayo/SHA256SUMS`: digests of upstream's KAT files).

use nc_common::sha2::Sha256;
use nc_common::{hex, set_randombytes_hook, set_randombytes_nist_drbg, NcError, NistCtrDrbg};

type Keypair = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
type Sign = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;
type Verify = fn(&[u8], &[u8], &[u8]) -> bool;
/// One record of a KAT file: msg, pk, sk, sig.
type Record = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

struct Set {
    name: &'static str,
    file: &'static str,
    kat: &'static str,
    pklen: usize,
    sklen: usize,
    siglen: usize,
    keypair: Keypair,
    sign: Sign,
    verify: Verify,
}

macro_rules! set {
    ($m:ident, $name:expr, $file:expr) => {
        Set {
            name: $name,
            file: $file,
            kat: concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/mayo/", $file),
            pklen: nc_mayo::$m::PUBLICKEYBYTES,
            sklen: nc_mayo::$m::SECRETKEYBYTES,
            siglen: nc_mayo::$m::BYTES,
            keypair: nc_mayo::$m::keypair,
            sign: nc_mayo::$m::sign,
            verify: nc_mayo::$m::verify,
        }
    };
}

fn sets() -> Vec<Set> {
    vec![
        set!(mayo_1, "MAYO-1", "PQCsignKAT_24_MAYO_1.rsp"),
        set!(mayo_2, "MAYO-2", "PQCsignKAT_24_MAYO_2.rsp"),
        set!(mayo_3, "MAYO-3", "PQCsignKAT_32_MAYO_3.rsp"),
        set!(mayo_5, "MAYO-5", "PQCsignKAT_40_MAYO_5.rsp"),
    ]
}

#[test]
fn sizes_match_c_header() {
    let expect = [
        (1456, 24, 464),
        (2928, 24, 239),
        (2986, 32, 681),
        (5554, 40, 964),
    ];
    for (s, e) in sets().iter().zip(expect.iter()) {
        assert_eq!((s.pklen, s.sklen, s.siglen), *e, "{}", s.name);
    }
}

fn roundtrip(s: &Set) {
    for i in 0..5usize {
        let mut msg = [0u8; 64];
        nc_common::randombytes(&mut msg).unwrap();
        let mlen = (i * 13) % msg.len();
        let (pk, sk) = (s.keypair)().unwrap();
        assert_eq!(pk.len(), s.pklen);
        assert_eq!(sk.len(), s.sklen);
        let mut sig = (s.sign)(&msg[..mlen], &sk).unwrap();
        assert_eq!(sig.len(), s.siglen);
        assert!(
            (s.verify)(&sig, &msg[..mlen], &pk),
            "{} valid signature",
            s.name
        );
        if mlen > 0 {
            msg[0] ^= 1;
            assert!(
                !(s.verify)(&sig, &msg[..mlen], &pk),
                "{} modified message",
                s.name
            );
            msg[0] ^= 1;
        }
        let mid = s.siglen / 2;
        sig[mid] ^= 0x10;
        assert!(
            !(s.verify)(&sig, &msg[..mlen], &pk),
            "{} modified signature",
            s.name
        );
        sig[mid] ^= 0x10;
        assert!(
            !(s.verify)(&sig[..s.siglen - 1], &msg[..mlen], &pk),
            "{} short signature",
            s.name
        );
        let mut long = sig.clone();
        long.push(0);
        assert!(
            !(s.verify)(&long, &msg[..mlen], &pk),
            "{} long signature",
            s.name
        );
        // wrong key lengths
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk[..s.pklen - 1]));
        assert_eq!(
            (s.sign)(&msg[..mlen], &sk[..s.sklen - 1]),
            Err(NcError::InvalidLength)
        );
        // a different key pair does not verify
        let (pk2, _) = (s.keypair)().unwrap();
        assert!(
            !(s.verify)(&sig, &msg[..mlen], &pk2),
            "{} wrong public key",
            s.name
        );
    }
}

/// Many signatures with one key, so that the "system not of full rank, next counter" restart
/// of the solver is exercised (about 1/15 per attempt for MAYO-1).
#[test]
fn many_signatures_all_sets() {
    for s in sets().iter() {
        let (pk, sk) = (s.keypair)().unwrap();
        for i in 0..48u32 {
            let msg = i.to_le_bytes();
            let sig = (s.sign)(&msg, &sk).unwrap();
            assert!((s.verify)(&sig, &msg, &pk), "{} signature {}", s.name, i);
        }
    }
}

#[test]
fn roundtrip_mayo_1() {
    roundtrip(&sets()[0]);
}
#[test]
fn roundtrip_mayo_2() {
    roundtrip(&sets()[1]);
}
#[test]
fn roundtrip_mayo_3() {
    roundtrip(&sets()[2]);
}
#[test]
fn roundtrip_mayo_5() {
    roundtrip(&sets()[3]);
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key).map(|r| r.trim())
}

/// Reproduces every record of the `.rsp` file: seed the NIST DRBG, generate the key pair, sign,
/// and compare pk, sk and sm = sig || msg byte for byte. Returns the number of vectors.
fn kat(s: &Set) -> usize {
    let text = std::fs::read_to_string(s.kat).unwrap_or_else(|e| panic!("{}: {}", s.kat, e));
    let mut done = 0;
    let mut mlen = 0usize;
    let mut cur: Option<Record> = None;
    let mut count = String::new();
    for line in text.lines() {
        if let Some(v) = field(line, "count = ") {
            count = v.to_string();
            cur = None;
        } else if let Some(v) = field(line, "seed = ") {
            let seed: [u8; 48] = hex::decode(v).try_into().expect("48-byte seed");
            set_randombytes_nist_drbg(&seed);
        } else if let Some(v) = field(line, "mlen = ") {
            mlen = v.parse().unwrap();
        } else if let Some(v) = field(line, "msg = ") {
            let msg = hex::decode(v);
            assert_eq!(msg.len(), mlen);
            let (pk, sk) = (s.keypair)().unwrap();
            let sig = (s.sign)(&msg, &sk).unwrap();
            cur = Some((msg, pk, sk, sig));
        } else if let Some(v) = field(line, "pk = ") {
            let c = cur.as_ref().expect("msg before pk");
            assert_eq!(hex::decode(v), c.1, "{} count {} pk", s.name, count);
        } else if let Some(v) = field(line, "sk = ") {
            let c = cur.as_ref().expect("msg before sk");
            assert_eq!(hex::decode(v), c.2, "{} count {} sk", s.name, count);
        } else if let Some(v) = field(line, "sm = ") {
            let c = cur.as_ref().expect("msg before sm");
            let sm = hex::decode(v);
            assert_eq!(
                sm.len(),
                s.siglen + c.0.len(),
                "{} count {} smlen",
                s.name,
                count
            );
            assert_eq!(
                &sm[..s.siglen],
                &c.3[..],
                "{} count {} signature",
                s.name,
                count
            );
            assert_eq!(
                &sm[s.siglen..],
                &c.0[..],
                "{} count {} message",
                s.name,
                count
            );
            assert!(
                (s.verify)(&c.3, &c.0, &c.1),
                "{} count {} verify",
                s.name,
                count
            );
            done += 1;
        }
    }
    set_randombytes_hook(None);
    done
}

#[test]
fn kat_mayo_1() {
    assert_eq!(kat(&sets()[0]), 3);
}
#[test]
fn kat_mayo_2() {
    assert_eq!(kat(&sets()[1]), 3);
}
#[test]
fn kat_mayo_3() {
    assert_eq!(kat(&sets()[2]), 3);
}
#[test]
fn kat_mayo_5() {
    assert_eq!(kat(&sets()[3]), 3);
}

/// The SHA-256 of upstream's complete KAT file, from `tests/kat/mayo/SHA256SUMS`.
fn official_digest(file: &str) -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/kat/mayo/SHA256SUMS"
    );
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {}", path, e));
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let digest = it.next();
        if it.next() == Some(file) {
            return digest.unwrap().to_string();
        }
    }
    panic!("no entry {} in SHA256SUMS", file);
}

fn hbstr(h: &mut Sha256, label: &str, data: &[u8]) {
    h.update(label.as_bytes());
    if data.is_empty() {
        h.update(b"00");
    } else {
        h.update(hex::encode_upper(data).as_bytes());
    }
    h.update(b"\n");
}

/// All 100 official vectors: regenerates the `.rsp` text of the NIST KAT tool and compares its
/// SHA-256 with the digest of upstream's file.
fn kat_full(s: &Set) {
    const NVEC: usize = 100;
    let mut entropy = [0u8; 48];
    for (i, e) in entropy.iter_mut().enumerate() {
        *e = i as u8;
    }
    let mut drbg = NistCtrDrbg::new(&entropy);
    let mut reqs = Vec::new();
    for i in 0..NVEC {
        let mut seed = [0u8; 48];
        drbg.fill(&mut seed);
        let mut msg = vec![0u8; 33 * (i + 1)];
        drbg.fill(&mut msg);
        reqs.push((seed, msg));
    }
    let mut h = Sha256::new();
    h.update(format!("# {}\n\n", s.name).as_bytes());
    for (i, (seed, msg)) in reqs.iter().enumerate() {
        h.update(format!("count = {}\n", i).as_bytes());
        hbstr(&mut h, "seed = ", seed);
        h.update(format!("mlen = {}\n", msg.len()).as_bytes());
        hbstr(&mut h, "msg = ", msg);
        set_randombytes_nist_drbg(seed);
        let (pk, sk) = (s.keypair)().unwrap();
        hbstr(&mut h, "pk = ", &pk);
        hbstr(&mut h, "sk = ", &sk);
        // upstream crypto_sign(): sm = sig || m
        let mut sm = (s.sign)(msg, &sk).unwrap();
        set_randombytes_hook(None);
        assert!((s.verify)(&sm, msg, &pk), "{} vector {} verify", s.name, i);
        sm.extend_from_slice(msg);
        h.update(format!("smlen = {}\n", sm.len()).as_bytes());
        hbstr(&mut h, "sm = ", &sm);
        h.update(b"\n");
    }
    assert_eq!(
        hex::encode(&h.finalize()),
        official_digest(s.file),
        "{}: sha256 of the regenerated .rsp",
        s.name
    );
}

#[test]
fn kat_full_mayo_1_100_vectors() {
    kat_full(&sets()[0]);
}
#[test]
fn kat_full_mayo_2_100_vectors() {
    kat_full(&sets()[1]);
}
#[test]
fn kat_full_mayo_3_100_vectors() {
    kat_full(&sets()[2]);
}
#[test]
fn kat_full_mayo_5_100_vectors() {
    kat_full(&sets()[3]);
}

/// Every set works on a thread with a 256 KB stack (the Windows default is 1 MB).
#[test]
fn all_sets_run_on_a_small_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            for s in sets().iter() {
                roundtrip(s);
            }
        })
        .unwrap();
    handle.join().unwrap();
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

/// A failing random number generator makes `keypair` and `sign` return `Err(NcError::Rng)`
/// (one request each, no panic, no output); `verify` never asks for randomness.
#[test]
fn rng_failure() {
    let msg = b"a failing RNG must fail the operation";
    for s in sets().iter() {
        let (pk, sk) = check_rng_failure(&format!("{} keypair", s.name), 1, || (s.keypair)());
        assert_eq!((pk.len(), sk.len()), (s.pklen, s.sklen));
        let sig = check_rng_failure(&format!("{} sign", s.name), 1, || (s.sign)(msg, &sk));
        assert!(
            check_no_rng("verify", || (s.verify)(&sig, msg, &pk)),
            "{}",
            s.name
        );
        // a wrong key length is found before the RNG is asked
        let (r, calls) = with_failing_rng(0, || (s.sign)(msg, &sk[1..]));
        assert_eq!((r, calls), (Err(NcError::InvalidLength), 0), "{}", s.name);
    }
    // the hook is gone: the system RNG works again on this thread
    let s = &sets()[0];
    assert_ne!((s.keypair)().unwrap(), (s.keypair)().unwrap());
}
