//! UOV tests: round trip, tamper rejection, wrong lengths, and the full KAT reproduction.
//!
//! KAT (same procedure as `tests/test_uov.c`): the complete `PQCsignKAT_*.rsp` (100 vectors) is
//! regenerated in memory with the NIST AES-256 CTR_DRBG, and its SHA-256 is compared with the
//! digest in upstream's `SHA256SUMS` (read from `tests/kat/uov/SHA256SUMS`).

use nc_common::sha2::Sha256;
use nc_common::{hex, set_randombytes_hook, set_randombytes_nist_drbg, NcError, NistCtrDrbg};

type Keypair = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
type Sign = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;
type Verify = fn(&[u8], &[u8], &[u8]) -> bool;

struct Set {
    name: &'static str,
    algname: &'static str,
    /// Name of the entry in upstream's SHA256SUMS.
    sums_entry: &'static str,
    pklen: usize,
    sklen: usize,
    siglen: usize,
    keypair: Keypair,
    sign: Sign,
    verify: Verify,
}

macro_rules! set {
    ($m:ident, $entry:expr) => {
        Set {
            name: stringify!($m),
            algname: nc_uov::$m::ALGNAME,
            sums_entry: $entry,
            pklen: nc_uov::$m::PUBLICKEYBYTES,
            sklen: nc_uov::$m::SECRETKEYBYTES,
            siglen: nc_uov::$m::BYTES,
            keypair: nc_uov::$m::keypair,
            sign: nc_uov::$m::sign,
            verify: nc_uov::$m::verify,
        }
    };
}

fn ip() -> Set {
    set!(ip, "KAT/Ip")
}
fn ip_pkc() -> Set {
    set!(ip_pkc, "KAT/Ip-pkc")
}
fn ip_pkc_skc() -> Set {
    set!(ip_pkc_skc, "KAT/Ip-pkc-skc")
}
fn is() -> Set {
    set!(is, "KAT/Is")
}
fn is_pkc() -> Set {
    set!(is_pkc, "KAT/Is-pkc")
}
fn is_pkc_skc() -> Set {
    set!(is_pkc_skc, "KAT/Is-pkc-skc")
}
fn iii() -> Set {
    set!(iii, "KAT/III")
}
fn iii_pkc() -> Set {
    set!(iii_pkc, "KAT/III-pkc")
}
fn iii_pkc_skc() -> Set {
    set!(iii_pkc_skc, "KAT/III-pkc-skc")
}
fn v() -> Set {
    set!(v, "KAT/V")
}
fn v_pkc() -> Set {
    set!(v_pkc, "KAT/V-pkc")
}
fn v_pkc_skc() -> Set {
    set!(v_pkc_skc, "KAT/V-pkc-skc")
}

fn all_sets() -> Vec<Set> {
    vec![
        ip(),
        ip_pkc(),
        ip_pkc_skc(),
        is(),
        is_pkc(),
        is_pkc_skc(),
        iii(),
        iii_pkc(),
        iii_pkc_skc(),
        v(),
        v_pkc(),
        v_pkc_skc(),
    ]
}

#[test]
fn sizes_match_c_header() {
    let expect = [
        (321300, 278087, 135),
        (46591, 278087, 135),
        (46591, 32, 135),
        (412160, 348704, 96),
        (66576, 348704, 96),
        (66576, 32, 96),
        (1347912, 1167440, 209),
        (189232, 1167440, 209),
        (189232, 32, 209),
        (3232320, 2801024, 275),
        (446992, 2801024, 275),
        (446992, 32, 275),
    ];
    let sets = all_sets();
    assert_eq!(sets.len(), expect.len());
    for (s, e) in sets.iter().zip(expect.iter()) {
        assert_eq!((s.pklen, s.sklen, s.siglen), *e, "{}", s.name);
    }
}

fn roundtrip(s: &Set) {
    roundtrip_n(s, 5)
}

fn roundtrip_n(s: &Set, iterations: usize) {
    for it in 0..iterations {
        let mut msg = [0u8; 64];
        nc_common::randombytes(&mut msg).unwrap();
        let mlen = (it * 13) % msg.len();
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
        msg[0] ^= 1;
        assert!(
            !(s.verify)(&sig, &msg[..mlen.max(1)], &pk),
            "{} modified message",
            s.name
        );
        msg[0] ^= 1;
        let pos = it % s.siglen;
        sig[pos] ^= 0x10;
        assert!(
            !(s.verify)(&sig, &msg[..mlen], &pk),
            "{} modified signature",
            s.name
        );
        sig[pos] ^= 0x10;
        // a modified salt is rejected too
        sig[s.siglen - 1] ^= 1;
        assert!(
            !(s.verify)(&sig, &msg[..mlen], &pk),
            "{} modified salt",
            s.name
        );
        sig[s.siglen - 1] ^= 1;
        assert!(
            !(s.verify)(&sig[..s.siglen - 1], &msg[..mlen], &pk),
            "{} short signature",
            s.name
        );
        // wrong key lengths
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk[..s.pklen - 1]));
        assert_eq!(
            (s.sign)(&msg[..mlen], &sk[..s.sklen - 1]),
            Err(NcError::InvalidLength)
        );
    }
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

/// The digest of `entry` in upstream's SHA256SUMS file.
fn expected_digest(entry: &str) -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/kat/uov/SHA256SUMS"
    );
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {}", path, e));
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let digest = it.next();
        if it.last() == Some(entry) {
            return digest.unwrap().to_string();
        }
    }
    panic!("no entry {} in SHA256SUMS", entry);
}

fn kat(s: &Set) {
    const NVEC: usize = 100;
    // the .req generation pass
    let mut entropy = [0u8; 48];
    for (i, e) in entropy.iter_mut().enumerate() {
        *e = i as u8;
    }
    let mut drbg = NistCtrDrbg::new(&entropy);
    let mut seeds = Vec::new();
    let mut msgs = Vec::new();
    for i in 0..NVEC {
        let mut seed = [0u8; 48];
        drbg.fill(&mut seed);
        let mut msg = vec![0u8; 33 * (i + 1)];
        drbg.fill(&mut msg);
        seeds.push(seed);
        msgs.push(msg);
    }

    let mut h = Sha256::new();
    h.update(format!("# {}\n\n", s.algname).as_bytes());
    for i in 0..NVEC {
        let msg = &msgs[i];
        h.update(format!("count = {}\n", i).as_bytes());
        hbstr(&mut h, "seed = ", &seeds[i]);
        set_randombytes_nist_drbg(&seeds[i]);
        h.update(format!("mlen = {}\n", msg.len()).as_bytes());
        hbstr(&mut h, "msg = ", msg);
        let (pk, sk) = (s.keypair)().unwrap();
        hbstr(&mut h, "pk = ", &pk);
        hbstr(&mut h, "sk = ", &sk);
        // crypto_sign(): sm = m || sig
        let sig = (s.sign)(msg, &sk).unwrap();
        let mut sm = msg.clone();
        sm.extend_from_slice(&sig);
        h.update(format!("smlen = {}\n", sm.len()).as_bytes());
        hbstr(&mut h, "sm = ", &sm);
        h.update(b"\n");
        assert!(
            (s.verify)(&sig, msg, &pk),
            "{} KAT vector {} verify",
            s.name,
            i
        );
    }
    set_randombytes_hook(None);
    let got = hex::encode(&h.finalize());
    assert_eq!(
        got,
        expected_digest(s.sums_entry),
        "{}: sha256 of the regenerated .rsp",
        s.name
    );
}

macro_rules! tests {
    ($rt:ident, $kat:ident, $set:ident) => {
        #[test]
        fn $rt() {
            roundtrip(&$set());
        }
        #[test]
        fn $kat() {
            kat(&$set());
        }
    };
}

tests!(roundtrip_ip, kat_ip_100_vectors, ip);
tests!(roundtrip_ip_pkc, kat_ip_pkc_100_vectors, ip_pkc);
tests!(roundtrip_ip_pkc_skc, kat_ip_pkc_skc_100_vectors, ip_pkc_skc);
tests!(roundtrip_is, kat_is_100_vectors, is);
tests!(roundtrip_is_pkc, kat_is_pkc_100_vectors, is_pkc);
tests!(roundtrip_is_pkc_skc, kat_is_pkc_skc_100_vectors, is_pkc_skc);
tests!(roundtrip_iii, kat_iii_100_vectors, iii);
tests!(roundtrip_iii_pkc, kat_iii_pkc_100_vectors, iii_pkc);
tests!(
    roundtrip_iii_pkc_skc,
    kat_iii_pkc_skc_100_vectors,
    iii_pkc_skc
);
tests!(roundtrip_v, kat_v_100_vectors, v);
tests!(roundtrip_v_pkc, kat_v_pkc_100_vectors, v_pkc);
tests!(roundtrip_v_pkc_skc, kat_v_pkc_skc_100_vectors, v_pkc_skc);

/// Every set works on a thread with a 256 KB stack (the Windows default is 1 MB): no expanded
/// key or matrix lives on the stack.
#[test]
fn all_sets_run_on_a_small_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            for s in all_sets() {
                roundtrip_n(&s, 1);
            }
        })
        .unwrap();
    handle.join().unwrap();
}

/// The three key formats of one family encode the same key pair and give the same signature.
#[test]
fn key_formats_agree() {
    for fam in [
        [ip(), ip_pkc(), ip_pkc_skc()],
        [is(), is_pkc(), is_pkc_skc()],
        [iii(), iii_pkc(), iii_pkc_skc()],
    ] {
        let seed = [0x5au8; 48];
        let mut res = Vec::new();
        for s in fam.iter() {
            set_randombytes_nist_drbg(&seed);
            let (pk, sk) = (s.keypair)().unwrap();
            let sig = (s.sign)(b"same message", &sk).unwrap();
            set_randombytes_hook(None);
            res.push((pk, sk, sig));
        }
        assert_eq!(res[0].2, res[1].2);
        assert_eq!(res[1].2, res[2].2);
        assert_eq!(res[0].1, res[1].1);
        assert_eq!(res[1].0, res[2].0);
        assert_eq!(&res[0].1[..32], &res[2].1[..]);
        assert!((fam[1].verify)(&res[0].2, b"same message", &res[2].0));
        // empty message and empty signature
        assert!(!(fam[1].verify)(&[], b"same message", &res[2].0));
    }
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
/// (one request each, no panic, no output); `verify` never asks for randomness. All 12 sets
/// for the failure itself (an arbitrary secret key of the right length will do: the salt is
/// drawn before the key is used), the three Ip formats for the complete check with real keys.
#[test]
fn rng_failure() {
    let msg = b"a failing RNG must fail the operation";
    for s in all_sets().iter() {
        let fake_sk = vec![0x3Cu8; s.sklen];
        let (r, calls) = with_failing_rng(0, || (s.keypair)());
        assert_eq!(
            (r.err(), calls),
            (Some(NcError::Rng), 1),
            "{} keypair",
            s.name
        );
        let (r, calls) = with_failing_rng(0, || (s.sign)(msg, &fake_sk));
        assert_eq!((r, calls), (Err(NcError::Rng), 1), "{} sign", s.name);
        // a wrong key length is found before the RNG is asked
        let (r, calls) = with_failing_rng(0, || (s.sign)(msg, &fake_sk[1..]));
        assert_eq!((r, calls), (Err(NcError::InvalidLength), 0), "{}", s.name);
    }
    for s in [ip(), ip_pkc(), ip_pkc_skc()].iter() {
        let (pk, sk) = check_rng_failure(&format!("{} keypair", s.name), 1, || (s.keypair)());
        assert_eq!((pk.len(), sk.len()), (s.pklen, s.sklen));
        let sig = check_rng_failure(&format!("{} sign", s.name), 1, || (s.sign)(msg, &sk));
        assert!(
            check_no_rng("verify", || (s.verify)(&sig, msg, &pk)),
            "{}",
            s.name
        );
    }
    // the hook is gone: the system RNG works again on this thread
    let s = ip_pkc_skc();
    assert_ne!((s.keypair)().unwrap().1, (s.keypair)().unwrap().1);
}
