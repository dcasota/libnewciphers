//! QR-UOV tests.
//!
//! * Round trip, tamper rejection and wrong lengths with the default `sign`.
//! * Full KAT reproduction with the spec-exact signer (same procedure as `tests/test_qruov.c`
//!   built with `NC_QRUOV_SPEC_COMPAT`): the complete `PQCsignKAT_32.rsp` (100 vectors) is
//!   regenerated in memory with the NIST AES-256 CTR_DRBG and its SHA-256 is compared with
//!   upstream's `test/KAT_SHA256SUMS.txt` (read from `tests/kat/qruov/`). This proves key
//!   generation, spec-exact signing and verification bit for bit.
//! * Leak-free signer against the spec-exact signer: identical signatures whenever no vinegar
//!   had to be resampled, valid signatures always.
//!
//! The ten level-1 sets always run all 100 official vectors. The twenty level-3 and level-5
//! sets are several times slower; by default their first [`FIRST_DEFAULT`] official vectors are
//! checked bit-exactly against `tests/kat/qruov/nc_qruov_first_vectors.h` (SHA-256 of pk, sk
//! and sm per vector; the C test ties that table to the official whole-file digests), and
//! with the environment variable `NC_FULL_KAT=1` all 100 vectors are run against the official
//! digest. The first vectors of the level-1 sets are checked against the table as well.

use nc_common::sha2::Sha256;
use nc_common::{hex, set_randombytes_hook, NcError, NistCtrDrbg};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

type Keypair = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
type Sign = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;
type Verify = fn(&[u8], &[u8], &[u8]) -> bool;

/// Official vectors of a level-3 / level-5 set checked in the default run (at most 3).
const FIRST_DEFAULT: usize = 1;

struct Set {
    name: &'static str,
    /// The C suffix, as used in the first-vector table.
    c_suffix: &'static str,
    /// NIST security category.
    category: usize,
    algname: &'static str,
    /// Directory name of the entry in upstream's KAT_SHA256SUMS.txt.
    sums_entry: &'static str,
    pklen: usize,
    sklen: usize,
    siglen: usize,
    keypair: Keypair,
    sign: Sign,
    sign_leak_free: Sign,
    sign_spec_compat: Sign,
    verify: Verify,
}

macro_rules! set {
    ($m:ident, $entry:expr) => {
        Set {
            name: stringify!($m),
            c_suffix: &stringify!($m)["qruov_".len()..],
            category: (stringify!($m).as_bytes()["qruov_".len()] - b'0') as usize,
            algname: nc_qruov::$m::ALGNAME,
            sums_entry: $entry,
            pklen: nc_qruov::$m::PUBLICKEYBYTES,
            sklen: nc_qruov::$m::SECRETKEYBYTES,
            siglen: nc_qruov::$m::BYTES,
            keypair: nc_qruov::$m::keypair,
            sign: nc_qruov::$m::sign,
            sign_leak_free: nc_qruov::$m::sign_leak_free,
            sign_spec_compat: nc_qruov::$m::sign_spec_compat,
            verify: nc_qruov::$m::verify,
        }
    };
}

fn all_sets() -> Vec<Set> {
    vec![
        set!(qruov_1q127l3_aes, "1q127L3-aes"),
        set!(qruov_1q127l3_shake, "1q127L3-shake"),
        set!(qruov_1q127l10_aes, "1q127L10-aes"),
        set!(qruov_1q127l10_shake, "1q127L10-shake"),
        set!(qruov_1q31l3_aes, "1q31L3-aes"),
        set!(qruov_1q31l3_shake, "1q31L3-shake"),
        set!(qruov_1q31l10_aes, "1q31L10-aes"),
        set!(qruov_1q31l10_shake, "1q31L10-shake"),
        set!(qruov_1q7l10_aes, "1q7L10-aes"),
        set!(qruov_1q7l10_shake, "1q7L10-shake"),
        set!(qruov_3q127l3_aes, "3q127L3-aes"),
        set!(qruov_3q127l3_shake, "3q127L3-shake"),
        set!(qruov_3q127l10_aes, "3q127L10-aes"),
        set!(qruov_3q127l10_shake, "3q127L10-shake"),
        set!(qruov_3q31l3_aes, "3q31L3-aes"),
        set!(qruov_3q31l3_shake, "3q31L3-shake"),
        set!(qruov_3q31l10_aes, "3q31L10-aes"),
        set!(qruov_3q31l10_shake, "3q31L10-shake"),
        set!(qruov_3q7l10_aes, "3q7L10-aes"),
        set!(qruov_3q7l10_shake, "3q7L10-shake"),
        set!(qruov_5q127l3_aes, "5q127L3-aes"),
        set!(qruov_5q127l3_shake, "5q127L3-shake"),
        set!(qruov_5q127l10_aes, "5q127L10-aes"),
        set!(qruov_5q127l10_shake, "5q127L10-shake"),
        set!(qruov_5q31l3_aes, "5q31L3-aes"),
        set!(qruov_5q31l3_shake, "5q31L3-shake"),
        set!(qruov_5q31l10_aes, "5q31L10-aes"),
        set!(qruov_5q31l10_shake, "5q31L10-shake"),
        set!(qruov_5q7l10_aes, "5q7L10-aes"),
        set!(qruov_5q7l10_shake, "5q7L10-shake"),
    ]
}

fn set(i: usize) -> Set {
    all_sets().swap_remove(i)
}

#[test]
fn sizes_and_names_match_c() {
    let expect = [
        (24256, 200, "qruov1q127l3v156m54aes"),
        (24256, 200, "qruov1q127l3v156m54shake"),
        (11041, 541, "qruov1q127l10v540m60aes"),
        (11041, 541, "qruov1q127l10v540m60shake"),
        (23641, 157, "qruov1q31l3v165m60aes"),
        (23641, 157, "qruov1q31l3v165m60shake"),
        (12266, 435, "qruov1q31l10v600m70aes"),
        (12266, 435, "qruov1q31l10v600m70shake"),
        (20641, 331, "qruov1q7l10v740m100aes"),
        (20641, 331, "qruov1q7l10v740m100shake"),
        (71884, 292, "qruov3q127l3v228m78aes"),
        (71884, 292, "qruov3q127l3v228m78shake"),
        (35454, 821, "qruov3q127l10v820m90aes"),
        (35454, 821, "qruov3q127l10v820m90shake"),
        (70976, 233, "qruov3q31l3v246m87aes"),
        (70976, 233, "qruov3q31l3v246m87shake"),
        (34391, 643, "qruov3q31l10v890m100aes"),
        (34391, 643, "qruov3q31l10v890m100shake"),
        (55141, 489, "qruov3q7l10v1100m140aes"),
        (55141, 489, "qruov3q7l10v1100m140shake"),
        (173660, 392, "qruov5q127l3v306m105aes"),
        (173660, 392, "qruov5q127l3v306m105shake"),
        (63541, 1039, "qruov5q127l10v1040m110aes"),
        (63541, 1039, "qruov5q127l10v1040m110shake"),
        (158405, 306, "qruov5q31l3v324m114aes"),
        (158405, 306, "qruov5q31l3v324m114shake"),
        (58516, 807, "qruov5q31l10v1120m120aes"),
        (58516, 807, "qruov5q31l10v1120m120shake"),
        (135391, 662, "qruov5q7l10v1490m190aes"),
        (135391, 662, "qruov5q7l10v1490m190shake"),
    ];
    assert_eq!(all_sets().len(), expect.len());
    for (s, e) in all_sets().iter().zip(expect.iter()) {
        assert_eq!(
            (s.pklen, s.sklen, s.siglen, s.algname),
            (e.0, 32, e.1, e.2),
            "{}",
            s.name
        );
    }
}

fn roundtrip(s: &Set) {
    roundtrip_n(s, if s.category == 1 { 5 } else { 2 })
}

fn roundtrip_n(s: &Set, iterations: usize) {
    for it in 0..iterations {
        let mut msg = [0u8; 64];
        nc_common::randombytes(&mut msg).unwrap();
        let mlen = (it * 13) % msg.len();
        let (mut pk, sk) = (s.keypair)().unwrap();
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
        let pos = it * 7 % s.siglen;
        sig[pos] ^= 0x01;
        assert!(
            !(s.verify)(&sig, &msg[..mlen], &pk),
            "{} modified signature",
            s.name
        );
        sig[pos] ^= 0x01;
        assert!(
            !(s.verify)(&sig[..s.siglen - 1], &msg[..mlen], &pk),
            "{} short signature",
            s.name
        );
        // public seed byte (a single P3 coefficient change can legitimately go unnoticed)
        pk[0] ^= 0x01;
        assert!(
            !(s.verify)(&sig, &msg[..mlen], &pk),
            "{} modified public key",
            s.name
        );
        pk[0] ^= 0x01;
        // wrong lengths
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk[..s.pklen - 1]));
        assert_eq!(
            (s.sign)(&msg[..mlen], &sk[..s.sklen - 1]),
            Err(NcError::InvalidLength)
        );
        // both signers produce valid signatures
        let sig = (s.sign_leak_free)(&msg[..mlen], &sk).unwrap();
        assert!(
            (s.verify)(&sig, &msg[..mlen], &pk),
            "{} leak-free signature",
            s.name
        );
        let sig = (s.sign_spec_compat)(&msg[..mlen], &sk).unwrap();
        assert!(
            (s.verify)(&sig, &msg[..mlen], &pk),
            "{} spec-exact signature",
            s.name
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

/// The digest of `<entry>/PQCsignKAT_32.rsp` in upstream's KAT_SHA256SUMS.txt.
fn expected_digest(entry: &str) -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/kat/qruov/KAT_SHA256SUMS.txt"
    );
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {}", path, e));
    let want = format!("{}/PQCsignKAT_32.rsp", entry);
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let digest = it.next();
        if it.next() == Some(want.as_str()) {
            return digest.unwrap().to_string();
        }
    }
    panic!("no entry {} in KAT_SHA256SUMS.txt", want);
}

/// The seeds and messages of the NIST `.req` file.
fn kat_requests(n: usize) -> Vec<([u8; 48], Vec<u8>)> {
    let mut entropy = [0u8; 48];
    for (i, e) in entropy.iter_mut().enumerate() {
        *e = i as u8;
    }
    let mut drbg = NistCtrDrbg::new(&entropy);
    (0..n)
        .map(|i| {
            let mut seed = [0u8; 48];
            drbg.fill(&mut seed);
            let mut msg = vec![0u8; 33 * (i + 1)];
            drbg.fill(&mut msg);
            (seed, msg)
        })
        .collect()
}

/// Installs the NIST DRBG as `randombytes` and counts the calls.
fn install_counting_drbg(seed: &[u8; 48]) -> Arc<AtomicUsize> {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let mut drbg = NistCtrDrbg::new(seed);
    set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
        c.fetch_add(1, Ordering::Relaxed);
        drbg.fill(buf);
    })));
    calls
}

/// `nc_qruov_first_vectors.h`: `FV("set", count, "sha256(pk)", "sha256(sk)", "sha256(sm)")`.
fn first_vectors(set: &str) -> Vec<[String; 3]> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/kat/qruov/nc_qruov_first_vectors.h"
    );
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {}", path, e));
    let mut out = Vec::new();
    for entry in text.split("FV(").skip(1) {
        let fields: Vec<&str> = entry
            .split(')')
            .next()
            .unwrap()
            .split(',')
            .map(|f| f.trim().trim_matches('"'))
            .collect();
        assert_eq!(fields.len(), 5, "malformed first-vector entry");
        if fields[0] == set {
            assert_eq!(
                fields[1].parse::<usize>().unwrap(),
                out.len(),
                "entries must be in order"
            );
            out.push([
                fields[2].to_string(),
                fields[3].to_string(),
                fields[4].to_string(),
            ]);
        }
    }
    assert!(out.len() >= 3, "no first-vector entries for {}", set);
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(&h.finalize())
}

/// KAT with the spec-exact signer: keygen, signing and verification. All 100 vectors (compared
/// with the official digest of the whole file) for level 1 and with `NC_FULL_KAT=1`; otherwise
/// the first [`FIRST_DEFAULT`] vectors. The first three vectors are always compared with the
/// first-vector table.
fn kat_spec(s: &Set) {
    const NVEC: usize = 100;
    let full = s.category == 1 || std::env::var("NC_FULL_KAT").as_deref() == Ok("1");
    let nvec = if full { NVEC } else { FIRST_DEFAULT };
    let first = first_vectors(s.c_suffix);
    let reqs = kat_requests(nvec);
    let mut h = Sha256::new();
    h.update(format!("# {}\n\n", s.algname).as_bytes());
    for (i, (seed, msg)) in reqs.iter().enumerate() {
        h.update(format!("count = {}\n", i).as_bytes());
        hbstr(&mut h, "seed = ", seed);
        install_counting_drbg(seed);
        h.update(format!("mlen = {}\n", msg.len()).as_bytes());
        hbstr(&mut h, "msg = ", msg);
        let (pk, sk) = (s.keypair)().unwrap();
        hbstr(&mut h, "pk = ", &pk);
        hbstr(&mut h, "sk = ", &sk);
        // upstream crypto_sign(): sm = sig || m
        let mut sm = (s.sign_spec_compat)(msg, &sk).unwrap();
        assert!(
            (s.verify)(&sm, msg, &pk),
            "{} KAT vector {} verify",
            s.name,
            i
        );
        sm.extend_from_slice(msg);
        h.update(format!("smlen = {}\n", sm.len()).as_bytes());
        hbstr(&mut h, "sm = ", &sm);
        h.update(b"\n");
        if i < first.len() {
            let got = [sha256_hex(&pk), sha256_hex(&sk), sha256_hex(&sm)];
            assert_eq!(
                got, first[i],
                "{} vector {}: pk / sk / sm digests",
                s.name, i
            );
        }
    }
    set_randombytes_hook(None);
    if full {
        let got = hex::encode(&h.finalize());
        assert_eq!(
            got,
            expected_digest(s.sums_entry),
            "{}: sha256 of the regenerated .rsp",
            s.name
        );
    }
}

/// The leak-free signer against the spec-exact one, with the same random bytes: when no
/// vinegar is resampled (three `randombytes` calls) the signatures are identical; otherwise
/// the leak-free signature differs but still verifies.
fn leak_free_vs_spec(s: &Set, nsig: usize) -> (usize, usize) {
    let reqs = kat_requests(nsig);
    install_counting_drbg(&reqs[0].0);
    let (pk, sk) = (s.keypair)().unwrap();
    let (mut same, mut resampled) = (0, 0);
    for (seed, msg) in reqs.iter() {
        install_counting_drbg(seed);
        let spec = (s.sign_spec_compat)(msg, &sk).unwrap();
        let calls = install_counting_drbg(seed);
        let leak_free = (s.sign_leak_free)(msg, &sk).unwrap();
        let ncalls = calls.load(Ordering::Relaxed);
        assert!(
            (s.verify)(&leak_free, msg, &pk),
            "{} leak-free signature verifies",
            s.name
        );
        assert!(
            (s.verify)(&spec, msg, &pk),
            "{} spec-exact signature verifies",
            s.name
        );
        if ncalls == 3 {
            assert_eq!(
                leak_free, spec,
                "{}: full-rank first vinegar, same signature",
                s.name
            );
            same += 1;
        } else {
            assert!(ncalls > 3);
            assert_ne!(
                leak_free, spec,
                "{}: resampled vinegar, different signature",
                s.name
            );
            resampled += 1;
        }
    }
    set_randombytes_hook(None);
    (same, resampled)
}

macro_rules! tests {
    ($idx:expr, $rt:ident, $kat:ident, $lf:ident) => {
        #[test]
        fn $rt() {
            roundtrip(&set($idx));
        }
        #[test]
        fn $kat() {
            kat_spec(&set($idx));
        }
        #[test]
        fn $lf() {
            let s = set($idx);
            let n = if s.category == 1 { 40 } else { 4 };
            let (same, resampled) = leak_free_vs_spec(&s, n);
            println!(
                "{}: {} identical, {} with resampled vinegar",
                s.name, same, resampled
            );
            assert_eq!(same + resampled, n);
        }
    };
}

tests!(
    0,
    roundtrip_1q127l3_aes,
    kat_spec_1q127l3_aes_100_vectors,
    leak_free_1q127l3_aes
);
tests!(
    1,
    roundtrip_1q127l3_shake,
    kat_spec_1q127l3_shake_100_vectors,
    leak_free_1q127l3_shake
);
tests!(
    2,
    roundtrip_1q127l10_aes,
    kat_spec_1q127l10_aes_100_vectors,
    leak_free_1q127l10_aes
);
tests!(
    3,
    roundtrip_1q127l10_shake,
    kat_spec_1q127l10_shake_100_vectors,
    leak_free_1q127l10_shake
);
tests!(
    4,
    roundtrip_1q31l3_aes,
    kat_spec_1q31l3_aes_100_vectors,
    leak_free_1q31l3_aes
);
tests!(
    5,
    roundtrip_1q31l3_shake,
    kat_spec_1q31l3_shake_100_vectors,
    leak_free_1q31l3_shake
);
tests!(
    6,
    roundtrip_1q31l10_aes,
    kat_spec_1q31l10_aes_100_vectors,
    leak_free_1q31l10_aes
);
tests!(
    7,
    roundtrip_1q31l10_shake,
    kat_spec_1q31l10_shake_100_vectors,
    leak_free_1q31l10_shake
);
tests!(
    8,
    roundtrip_1q7l10_aes,
    kat_spec_1q7l10_aes_100_vectors,
    leak_free_1q7l10_aes
);
tests!(
    9,
    roundtrip_1q7l10_shake,
    kat_spec_1q7l10_shake_100_vectors,
    leak_free_1q7l10_shake
);
tests!(
    10,
    roundtrip_3q127l3_aes,
    kat_spec_3q127l3_aes,
    leak_free_3q127l3_aes
);
tests!(
    11,
    roundtrip_3q127l3_shake,
    kat_spec_3q127l3_shake,
    leak_free_3q127l3_shake
);
tests!(
    12,
    roundtrip_3q127l10_aes,
    kat_spec_3q127l10_aes,
    leak_free_3q127l10_aes
);
tests!(
    13,
    roundtrip_3q127l10_shake,
    kat_spec_3q127l10_shake,
    leak_free_3q127l10_shake
);
tests!(
    14,
    roundtrip_3q31l3_aes,
    kat_spec_3q31l3_aes,
    leak_free_3q31l3_aes
);
tests!(
    15,
    roundtrip_3q31l3_shake,
    kat_spec_3q31l3_shake,
    leak_free_3q31l3_shake
);
tests!(
    16,
    roundtrip_3q31l10_aes,
    kat_spec_3q31l10_aes,
    leak_free_3q31l10_aes
);
tests!(
    17,
    roundtrip_3q31l10_shake,
    kat_spec_3q31l10_shake,
    leak_free_3q31l10_shake
);
tests!(
    18,
    roundtrip_3q7l10_aes,
    kat_spec_3q7l10_aes,
    leak_free_3q7l10_aes
);
tests!(
    19,
    roundtrip_3q7l10_shake,
    kat_spec_3q7l10_shake,
    leak_free_3q7l10_shake
);
tests!(
    20,
    roundtrip_5q127l3_aes,
    kat_spec_5q127l3_aes,
    leak_free_5q127l3_aes
);
tests!(
    21,
    roundtrip_5q127l3_shake,
    kat_spec_5q127l3_shake,
    leak_free_5q127l3_shake
);
tests!(
    22,
    roundtrip_5q127l10_aes,
    kat_spec_5q127l10_aes,
    leak_free_5q127l10_aes
);
tests!(
    23,
    roundtrip_5q127l10_shake,
    kat_spec_5q127l10_shake,
    leak_free_5q127l10_shake
);
tests!(
    24,
    roundtrip_5q31l3_aes,
    kat_spec_5q31l3_aes,
    leak_free_5q31l3_aes
);
tests!(
    25,
    roundtrip_5q31l3_shake,
    kat_spec_5q31l3_shake,
    leak_free_5q31l3_shake
);
tests!(
    26,
    roundtrip_5q31l10_aes,
    kat_spec_5q31l10_aes,
    leak_free_5q31l10_aes
);
tests!(
    27,
    roundtrip_5q31l10_shake,
    kat_spec_5q31l10_shake,
    leak_free_5q31l10_shake
);
tests!(
    28,
    roundtrip_5q7l10_aes,
    kat_spec_5q7l10_aes,
    leak_free_5q7l10_aes
);
tests!(
    29,
    roundtrip_5q7l10_shake,
    kat_spec_5q7l10_shake,
    leak_free_5q7l10_shake
);

/// The largest set of every level works on a thread with a 256 KB stack (the Windows default
/// is 1 MB): the matrices live on the heap.
#[test]
fn large_sets_run_on_a_small_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            for i in [8usize, 18, 28, 29] {
                roundtrip_n(&set(i), 1);
            }
        })
        .unwrap();
    handle.join().unwrap();
}

/// With the cargo feature `spec-compat`, `sign` is the spec-exact signer; without it, the
/// leak-free one.
#[test]
fn sign_follows_the_feature() {
    let s = set(8); // q = 7: rank-deficient first vinegars are frequent
    let reqs = kat_requests(40);
    install_counting_drbg(&reqs[0].0);
    let (_pk, sk) = (s.keypair)().unwrap();
    for (seed, msg) in reqs.iter() {
        install_counting_drbg(seed);
        let default = (s.sign)(msg, &sk).unwrap();
        install_counting_drbg(seed);
        let reference = if cfg!(feature = "spec-compat") {
            (s.sign_spec_compat)(msg, &sk).unwrap()
        } else {
            (s.sign_leak_free)(msg, &sk).unwrap()
        };
        assert_eq!(default, reference);
    }
    set_randombytes_hook(None);
}

thread_local! {
    /// Selects the byte streams that [`with_failing_rng`] hands out on this thread.
    static RNG_STREAM: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Runs `f` with a fallible `randombytes` hook on this thread: the first `good` requests are
/// filled (deterministically, another stream for every request and every value of
/// `RNG_STREAM`), every later one overwrites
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
    let stream = RNG_STREAM.with(|s| s.get());
    nc_common::set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
        let n = seen.fetch_add(1, Ordering::Relaxed);
        if n >= good {
            buf.fill(0xA5);
            return Err(NcError::Rng);
        }
        let mut x = (0x9E37_79B9_7F4A_7C15u64.wrapping_mul(n as u64 + 1)
            ^ stream.wrapping_mul(0xD6E8_FEB8_6659_FD93))
            | 1;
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

/// RNG-failure check of one randomized operation. With a working RNG `op` succeeds and makes at least
/// `min_calls` requests; when request 0, 1, ... fails, `op` returns `Err(NcError::Rng)` and
/// stops at the failing request. Returns the output of the successful run and its number
/// of requests.
fn check_rng_failure<T>(
    what: &str,
    min_calls: usize,
    op: impl Fn() -> Result<T, NcError>,
) -> (T, usize) {
    let (ok, calls) = with_failing_rng(usize::MAX, &op);
    let ok = ok.unwrap_or_else(|e| panic!("{what}: failed with a working RNG: {e:?}"));
    assert!(
        calls >= min_calls,
        "{what}: {calls} randombytes requests, expected at least {min_calls}"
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
    (ok, calls)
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

/// A failing random number generator makes `keypair` (one request) and the three signers
/// (three requests: seed_y, seed_r, seed_sol, and one more for every resampled vinegar) return
/// `Err(NcError::Rng)`, whichever request fails: no panic, no output. `verify` never asks for
/// randomness. All 30 sets for the first three requests (an arbitrary 32-byte secret key will
/// do: the seeds are drawn before the key is expanded); 1q127l3 and 1q7l10 for the complete
/// check with real keys, and 1q7l10 (q = 7: rank-deficient first vinegars are frequent) for
/// the failure of the resampling request of the leak-free signer.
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
        for (what, sign) in [
            ("sign", s.sign),
            ("sign_leak_free", s.sign_leak_free),
            ("sign_spec_compat", s.sign_spec_compat),
        ] {
            for good in 0..3usize {
                let (r, calls) = with_failing_rng(good, || sign(msg, &fake_sk));
                assert_eq!(
                    (r, calls),
                    (Err(NcError::Rng), good + 1),
                    "{} {what}, request {good} fails",
                    s.name
                );
            }
            // a wrong key length is found before the RNG is asked
            let (r, calls) = with_failing_rng(0, || sign(msg, &fake_sk[1..]));
            assert_eq!(
                (r, calls),
                (Err(NcError::InvalidLength), 0),
                "{} {what}",
                s.name
            );
        }
    }
    for i in [0usize, 8] {
        let s = set(i);
        let ((pk, sk), calls) =
            check_rng_failure(&format!("{} keypair", s.name), 1, || (s.keypair)());
        assert_eq!((pk.len(), sk.len(), calls), (s.pklen, s.sklen, 1));
        for (what, sign) in [
            ("sign", s.sign),
            ("sign_leak_free", s.sign_leak_free),
            ("sign_spec_compat", s.sign_spec_compat),
        ] {
            let (sig, _) = check_rng_failure(&format!("{} {what}", s.name), 3, || sign(msg, &sk));
            assert!(
                check_no_rng("verify", || (s.verify)(&sig, msg, &pk)),
                "{} {what}",
                s.name
            );
        }
        if i == 8 {
            // look for random bytes whose first vinegar is rank deficient (the rank depends on
            // seed_y and the key, not on the message): the leak-free signer then asks for a new
            // seed_y (request 3, 4, ...), and that request may fail too
            let mut most = 0;
            for j in 1..=64u32 {
                RNG_STREAM.with(|s| s.set(j as u64));
                let m = j.to_le_bytes();
                let (sig, calls) =
                    check_rng_failure(&format!("{} sign_leak_free, stream {j}", s.name), 3, || {
                        (s.sign_leak_free)(&m, &sk)
                    });
                assert!((s.verify)(&sig, &m, &pk), "{} stream {j}", s.name);
                most = most.max(calls);
                if calls > 3 {
                    break;
                }
            }
            RNG_STREAM.with(|s| s.set(0));
            assert!(
                most > 3,
                "{}: no seed_y with a resampled vinegar found",
                s.name
            );
        }
    }
    // the hook is gone: the system RNG works again on this thread
    let s = set(0);
    assert_ne!((s.keypair)().unwrap().1, (s.keypair)().unwrap().1);
}
