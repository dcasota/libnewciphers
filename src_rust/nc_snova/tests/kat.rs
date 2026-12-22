//! SNOVA tests: round trip, tamper rejection, wrong lengths, and the official known answers
//! (the same files and the same procedure as `tests/test_snova.c`):
//!
//! * the first three vectors of every set, field by field (`tests/kat/snova/*_first3.rsp`);
//! * all 100 vectors of every set: the complete `PQCsignKAT_<name>.rsp` is regenerated in
//!   memory with the NIST CTR_DRBG and its SHAKE256 digest (24 bytes) is compared with the
//!   official value in `tests/kat/snova/KATs` (upstream `dist/KATs`).
//!
//! The Rust port is not a line-by-line port of the table-driven C code, so the 900 official
//! vectors (nine sets) are the evidence that it computes the same function.

use nc_common::keccak::Shake256;
use nc_common::{hex, set_randombytes_hook, set_randombytes_nist_drbg, NcError, NistCtrDrbg};

type Keypair = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
type Sign = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;
type Verify = fn(&[u8], &[u8], &[u8]) -> bool;

struct Set {
    name: &'static str,
    kat: &'static str,
    pklen: usize,
    sklen: usize,
    siglen: usize,
    keypair: Keypair,
    sign: Sign,
    verify: Verify,
}

macro_rules! set {
    ($m:ident, $name:expr) => {
        Set {
            name: $name,
            kat: concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/kat/snova/PQCsignKAT_",
                $name,
                "_first3.rsp"
            ),
            pklen: nc_snova::$m::PUBLICKEYBYTES,
            sklen: nc_snova::$m::SECRETKEYBYTES,
            siglen: nc_snova::$m::BYTES,
            keypair: nc_snova::$m::keypair,
            sign: nc_snova::$m::sign,
            verify: nc_snova::$m::verify,
        }
    };
}

fn sets() -> Vec<Set> {
    vec![
        set!(i_k, "SNOVA_I_K"),
        set!(i_b, "SNOVA_I_B"),
        set!(i_s, "SNOVA_I_S"),
        set!(iii_k, "SNOVA_III_K"),
        set!(iii_b, "SNOVA_III_B"),
        set!(iii_s, "SNOVA_III_S"),
        set!(v_k, "SNOVA_V_K"),
        set!(v_b, "SNOVA_V_B"),
        set!(v_s, "SNOVA_V_S"),
    ]
}

#[test]
fn sizes_match_c_header() {
    let expect = [
        (376, 96, 528),
        (656, 96, 388),
        (1016, 96, 272),
        (912, 96, 688),
        (1416, 96, 532),
        (2032, 96, 456),
        (1216, 96, 896),
        (1891, 96, 691),
        (2716, 96, 591),
    ];
    assert_eq!(sets().len(), expect.len());
    for (s, e) in sets().iter().zip(expect.iter()) {
        assert_eq!((s.pklen, s.sklen, s.siglen), *e, "{}", s.name);
    }
}

fn roundtrip(s: &Set, iters: usize) {
    for it in 0..iters {
        let mlen = it * 37 % 128;
        let mut msg: Vec<u8> = (0..mlen).map(|i| (i * 7 + it) as u8).collect();
        let (pk, sk) = (s.keypair)().unwrap();
        assert_eq!(pk.len(), s.pklen);
        assert_eq!(sk.len(), s.sklen);
        let mut sig = (s.sign)(&msg, &sk).unwrap();
        assert_eq!(sig.len(), s.siglen);
        assert!((s.verify)(&sig, &msg, &pk), "{} valid signature", s.name);
        if mlen > 0 {
            msg[0] ^= 1;
            assert!(!(s.verify)(&sig, &msg, &pk), "{} modified message", s.name);
            msg[0] ^= 1;
        }
        let pos = (it * 13) % s.siglen;
        sig[pos] ^= 0x10;
        assert!(
            !(s.verify)(&sig, &msg, &pk),
            "{} modified signature",
            s.name
        );
        sig[pos] ^= 0x10;
        // modified salt
        sig[s.siglen - 1] ^= 0x01;
        assert!(!(s.verify)(&sig, &msg, &pk), "{} modified salt", s.name);
        sig[s.siglen - 1] ^= 0x01;
        assert!(
            !(s.verify)(&sig[..s.siglen - 1], &msg, &pk),
            "{} short signature",
            s.name
        );
        // modified public key (seed part and P22 part)
        let mut pk2 = pk.clone();
        pk2[0] ^= 1;
        assert!(
            !(s.verify)(&sig, &msg, &pk2),
            "{} modified public seed",
            s.name
        );
        let mut pk2 = pk.clone();
        pk2[s.pklen - 1] ^= 1;
        assert!(!(s.verify)(&sig, &msg, &pk2), "{} modified P22", s.name);
        // wrong lengths
        assert!(!(s.verify)(&sig, &msg, &pk[..s.pklen - 1]));
        assert_eq!(
            (s.sign)(&msg, &sk[..s.sklen - 1]),
            Err(NcError::InvalidLength)
        );
    }
}

/// Many signatures with one key: with about 1/16 per attempt, the "singular system, next
/// vinegar counter" restart is practically certain to be exercised.
fn many_signatures(s: &Set) {
    let (pk, sk) = (s.keypair)().unwrap();
    for i in 0..64u32 {
        let msg = i.to_le_bytes();
        let sig = (s.sign)(&msg, &sk).unwrap();
        assert!((s.verify)(&sig, &msg, &pk), "{} signature {}", s.name, i);
    }
}

#[test]
fn many_signatures_all_sets() {
    for s in sets().iter() {
        many_signatures(s);
    }
}

macro_rules! per_set {
    ($idx:expr, $rt:ident, $kat3:ident, $kat100:ident) => {
        #[test]
        fn $rt() {
            roundtrip(&sets()[$idx], 8);
        }
        #[test]
        fn $kat3() {
            assert_eq!(kat(&sets()[$idx]), 3);
        }
        #[test]
        fn $kat100() {
            kat_full(&sets()[$idx]);
        }
    };
}

per_set!(0, roundtrip_i_k, kat_i_k, kat_full_i_k_100_vectors);
per_set!(1, roundtrip_i_b, kat_i_b, kat_full_i_b_100_vectors);
per_set!(2, roundtrip_i_s, kat_i_s, kat_full_i_s_100_vectors);
per_set!(3, roundtrip_iii_k, kat_iii_k, kat_full_iii_k_100_vectors);
per_set!(4, roundtrip_iii_b, kat_iii_b, kat_full_iii_b_100_vectors);
per_set!(5, roundtrip_iii_s, kat_iii_s, kat_full_iii_s_100_vectors);
per_set!(6, roundtrip_v_k, kat_v_k, kat_full_v_k_100_vectors);
per_set!(7, roundtrip_v_b, kat_v_b, kat_full_v_b_100_vectors);
per_set!(8, roundtrip_v_s, kat_v_s, kat_full_v_s_100_vectors);

/// Every set works on a thread with a 256 KB stack (the Windows default is 1 MB).
#[test]
fn all_sets_run_on_a_small_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            for s in sets().iter() {
                roundtrip(s, 1);
            }
        })
        .unwrap();
    handle.join().unwrap();
}

/// The official digest of `PQCsignKAT_<name>.rsp` from `tests/kat/snova/KATs`
/// (lines `<name>.rsp  <48 hex digits>`, the name without the `PQCsignKAT_` prefix).
fn official_digest(name: &str) -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/snova/KATs");
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {}", path, e));
    let want = format!("{}.rsp", name);
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some(want.as_str()) {
            return it.next().expect("digest").to_string();
        }
    }
    panic!("no entry {} in {}", want, path);
}

fn absorb_hex(h: &mut Shake256, label: &str, data: &[u8]) {
    h.absorb(label.as_bytes());
    if data.is_empty() {
        h.absorb(b"00");
    } else {
        h.absorb(hex::encode_upper(data).as_bytes());
    }
    h.absorb(b"\n");
}

/// All 100 official vectors: regenerates the `.rsp` text of the NIST KAT tool and compares its
/// SHAKE256 digest (24 bytes) with the official one.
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
    let mut h = Shake256::new();
    h.absorb(format!("# {}\n\n", s.name).as_bytes());
    for (i, (seed, msg)) in reqs.iter().enumerate() {
        h.absorb(format!("count = {}\n", i).as_bytes());
        absorb_hex(&mut h, "seed = ", seed);
        h.absorb(format!("mlen = {}\n", msg.len()).as_bytes());
        absorb_hex(&mut h, "msg = ", msg);
        set_randombytes_nist_drbg(seed);
        let (pk, sk) = (s.keypair)().unwrap();
        absorb_hex(&mut h, "pk = ", &pk);
        absorb_hex(&mut h, "sk = ", &sk);
        // upstream crypto_sign(): sm = sig || m
        let mut sm = (s.sign)(msg, &sk).unwrap();
        set_randombytes_hook(None);
        assert!((s.verify)(&sm, msg, &pk), "{} vector {} verify", s.name, i);
        sm.extend_from_slice(msg);
        h.absorb(format!("smlen = {}\n", sm.len()).as_bytes());
        absorb_hex(&mut h, "sm = ", &sm);
        h.absorb(b"\n");
    }
    h.finalize();
    let mut digest = [0u8; 24];
    h.squeeze(&mut digest);
    assert_eq!(
        hex::encode(&digest),
        official_digest(s.name),
        "{}: SHAKE256 of the regenerated .rsp",
        s.name
    );
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key).map(|r| r.trim())
}

/// Replays every record of the `.rsp` file: seed the NIST DRBG, generate the key pair, sign,
/// and compare pk, sk and sm = sig || msg byte for byte. Returns the number of vectors.
fn kat(s: &Set) -> usize {
    let text = std::fs::read_to_string(s.kat).unwrap_or_else(|e| panic!("{}: {}", s.kat, e));
    let mut done = 0;
    let mut count = String::new();
    let (mut seed, mut msg, mut epk, mut esk) = (None, None, None, None);
    let (mut mlen, mut smlen) = (0usize, 0usize);
    for line in text.lines() {
        if let Some(v) = field(line, "count = ") {
            count = v.to_string();
        } else if let Some(v) = field(line, "seed = ") {
            seed = Some(hex::decode(v));
        } else if let Some(v) = field(line, "mlen = ") {
            mlen = v.parse().unwrap();
        } else if let Some(v) = field(line, "msg = ") {
            msg = Some(hex::decode(v));
        } else if let Some(v) = field(line, "pk = ") {
            epk = Some(hex::decode(v));
        } else if let Some(v) = field(line, "sk = ") {
            esk = Some(hex::decode(v));
        } else if let Some(v) = field(line, "smlen = ") {
            smlen = v.parse().unwrap();
        } else if let Some(v) = field(line, "sm = ") {
            let esm = hex::decode(v);
            let seed: [u8; 48] = seed.take().expect("seed").try_into().expect("48-byte seed");
            let msg = msg.take().expect("msg");
            let epk = epk.take().expect("pk");
            let esk = esk.take().expect("sk");
            assert_eq!(msg.len(), mlen);
            assert_eq!(esm.len(), smlen);
            assert_eq!(
                smlen,
                mlen + s.siglen,
                "{} count {}: sm must be sig || msg",
                s.name,
                count
            );

            set_randombytes_nist_drbg(&seed);
            let (pk, sk) = (s.keypair)().unwrap();
            assert_eq!(pk, epk, "{} count {} pk", s.name, count);
            assert_eq!(sk, esk, "{} count {} sk", s.name, count);
            let sig = (s.sign)(&msg, &sk).unwrap();
            set_randombytes_hook(None);
            assert_eq!(
                &sig[..],
                &esm[..s.siglen],
                "{} count {} signature",
                s.name,
                count
            );
            assert_eq!(
                &msg[..],
                &esm[s.siglen..],
                "{} count {} message",
                s.name,
                count
            );
            assert!(
                (s.verify)(&sig, &msg, &pk),
                "{} count {} verify",
                s.name,
                count
            );
            done += 1;
        }
    }
    done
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
