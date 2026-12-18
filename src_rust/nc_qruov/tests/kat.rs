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

use nc_common::sha2::Sha256;
use nc_common::{hex, set_randombytes_hook, NcError, NistCtrDrbg};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

type Keypair = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
type Sign = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;
type Verify = fn(&[u8], &[u8], &[u8]) -> bool;

struct Set {
    name: &'static str,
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
    ];
    for (s, e) in all_sets().iter().zip(expect.iter()) {
        assert_eq!((s.pklen, s.sklen, s.siglen, s.algname), (e.0, 32, e.1, e.2), "{}", s.name);
    }
}

fn roundtrip(s: &Set) {
    for it in 0..5usize {
        let mut msg = [0u8; 64];
        nc_common::randombytes(&mut msg).unwrap();
        let mlen = (it * 13) % msg.len();
        let (mut pk, sk) = (s.keypair)().unwrap();
        assert_eq!(pk.len(), s.pklen);
        assert_eq!(sk.len(), s.sklen);
        let mut sig = (s.sign)(&msg[..mlen], &sk).unwrap();
        assert_eq!(sig.len(), s.siglen);
        assert!((s.verify)(&sig, &msg[..mlen], &pk), "{} valid signature", s.name);
        msg[0] ^= 1;
        assert!(!(s.verify)(&sig, &msg[..mlen.max(1)], &pk), "{} modified message", s.name);
        msg[0] ^= 1;
        let pos = it * 7 % s.siglen;
        sig[pos] ^= 0x01;
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk), "{} modified signature", s.name);
        sig[pos] ^= 0x01;
        assert!(!(s.verify)(&sig[..s.siglen - 1], &msg[..mlen], &pk), "{} short signature", s.name);
        // public seed byte (a single P3 coefficient change can legitimately go unnoticed)
        pk[0] ^= 0x01;
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk), "{} modified public key", s.name);
        pk[0] ^= 0x01;
        // wrong lengths
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk[..s.pklen - 1]));
        assert_eq!((s.sign)(&msg[..mlen], &sk[..s.sklen - 1]), Err(NcError::InvalidLength));
        // both signers produce valid signatures
        let sig = (s.sign_leak_free)(&msg[..mlen], &sk).unwrap();
        assert!((s.verify)(&sig, &msg[..mlen], &pk), "{} leak-free signature", s.name);
        let sig = (s.sign_spec_compat)(&msg[..mlen], &sk).unwrap();
        assert!((s.verify)(&sig, &msg[..mlen], &pk), "{} spec-exact signature", s.name);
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
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/qruov/KAT_SHA256SUMS.txt");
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

/// Full KAT with the spec-exact signer: keygen, signing and verification, 100 vectors.
fn kat_spec(s: &Set) {
    const NVEC: usize = 100;
    let reqs = kat_requests(NVEC);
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
        assert!((s.verify)(&sm, msg, &pk), "{} KAT vector {} verify", s.name, i);
        sm.extend_from_slice(msg);
        h.update(format!("smlen = {}\n", sm.len()).as_bytes());
        hbstr(&mut h, "sm = ", &sm);
        h.update(b"\n");
    }
    set_randombytes_hook(None);
    let got = hex::encode(&h.finalize());
    assert_eq!(got, expected_digest(s.sums_entry), "{}: sha256 of the regenerated .rsp", s.name);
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
        assert!((s.verify)(&leak_free, msg, &pk), "{} leak-free signature verifies", s.name);
        assert!((s.verify)(&spec, msg, &pk), "{} spec-exact signature verifies", s.name);
        if ncalls == 3 {
            assert_eq!(leak_free, spec, "{}: full-rank first vinegar, same signature", s.name);
            same += 1;
        } else {
            assert!(ncalls > 3);
            assert_ne!(leak_free, spec, "{}: resampled vinegar, different signature", s.name);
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
            let (same, resampled) = leak_free_vs_spec(&s, 40);
            println!("{}: {} identical, {} with resampled vinegar", s.name, same, resampled);
            assert_eq!(same + resampled, 40);
        }
    };
}

tests!(0, roundtrip_1q127l3_aes, kat_spec_1q127l3_aes_100_vectors, leak_free_1q127l3_aes);
tests!(1, roundtrip_1q127l3_shake, kat_spec_1q127l3_shake_100_vectors, leak_free_1q127l3_shake);
tests!(2, roundtrip_1q127l10_aes, kat_spec_1q127l10_aes_100_vectors, leak_free_1q127l10_aes);
tests!(3, roundtrip_1q127l10_shake, kat_spec_1q127l10_shake_100_vectors, leak_free_1q127l10_shake);
tests!(4, roundtrip_1q31l3_aes, kat_spec_1q31l3_aes_100_vectors, leak_free_1q31l3_aes);
tests!(5, roundtrip_1q31l3_shake, kat_spec_1q31l3_shake_100_vectors, leak_free_1q31l3_shake);
tests!(6, roundtrip_1q31l10_aes, kat_spec_1q31l10_aes_100_vectors, leak_free_1q31l10_aes);
tests!(7, roundtrip_1q31l10_shake, kat_spec_1q31l10_shake_100_vectors, leak_free_1q31l10_shake);
tests!(8, roundtrip_1q7l10_aes, kat_spec_1q7l10_aes_100_vectors, leak_free_1q7l10_aes);
tests!(9, roundtrip_1q7l10_shake, kat_spec_1q7l10_shake_100_vectors, leak_free_1q7l10_shake);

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
