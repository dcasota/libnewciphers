//! Known-answer and behaviour tests for `nc_faest`.
//!
//! The KAT follows `../../tests/test_faest.c`: it regenerates the first `KAT_N` records of the
//! official round-3 `PQCsignKAT_faest_<ps>.rsp` files (NIST AES-256 CTR_DRBG) and compares
//! them field by field with `../../tests/kat/faest/PQCsignKAT_faest_<ps>.rsp`, which holds
//! the first `KAT_N` records of the official files. The SHA-256 of each stored file is checked
//! against the reference digest in the C test (read from there, not copied into this file).
//! The `kat_full` tests (`cargo test -- --ignored`) regenerate all 100 records of an official
//! file and compare the SHA-256 of the text with the digest of the complete official file.

use nc_common::sha2::Sha256;
use nc_common::{
    hex, set_randombytes_hook, set_randombytes_nist_drbg, set_randombytes_try_hook, NcError,
    NistCtrDrbg,
};

const C_TEST: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/test_faest.c"
));

type KeypairFn = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
type SignFn = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;
type SignRndFn = fn(&[u8], &[u8], &[u8]) -> Result<Vec<u8>, NcError>;
type VerifyFn = fn(&[u8], &[u8], &[u8]) -> bool;
type ValidateFn = fn(&[u8], &[u8]) -> bool;

struct Ps {
    name: &'static str,
    pklen: usize,
    sklen: usize,
    siglen: usize,
    /// lambda / 8: size of the OWF key and of the randomness `rho` that `sign` draws
    lambda_bytes: usize,
    keypair: KeypairFn,
    sign: SignFn,
    sign_rnd: SignRndFn,
    verify: VerifyFn,
    validate: ValidateFn,
}

macro_rules! ps {
    ($name:literal, $m:ident) => {
        Ps {
            name: $name,
            pklen: nc_faest::$m::PUBLICKEYBYTES,
            sklen: nc_faest::$m::SECRETKEYBYTES,
            siglen: nc_faest::$m::BYTES,
            lambda_bytes: if $name.contains("128") {
                16
            } else if $name.contains("192") {
                24
            } else {
                32
            },
            keypair: nc_faest::$m::keypair,
            sign: nc_faest::$m::sign,
            sign_rnd: nc_faest::$m::sign_with_randomness,
            verify: nc_faest::$m::verify,
            validate: nc_faest::$m::validate_keypair,
        }
    };
}

fn param_set(name: &str) -> Ps {
    match name {
        "128s" => ps!("128s", faest_128s),
        "128f" => ps!("128f", faest_128f),
        "192s" => ps!("192s", faest_192s),
        "192f" => ps!("192f", faest_192f),
        "256s" => ps!("256s", faest_256s),
        "256f" => ps!("256f", faest_256f),
        "em_128s" => ps!("em_128s", faest_em_128s),
        "em_128f" => ps!("em_128f", faest_em_128f),
        "em_192s" => ps!("em_192s", faest_em_192s),
        "em_192f" => ps!("em_192f", faest_em_192f),
        "em_256s" => ps!("em_256s", faest_em_256s),
        "em_256f" => ps!("em_256f", faest_em_256f),
        _ => panic!("unknown parameter set {name}"),
    }
}

/// `KAT_N` of the C test.
fn kat_n() -> usize {
    let line = C_TEST
        .lines()
        .find(|l| l.starts_with("#define KAT_N "))
        .expect("KAT_N in test_faest.c");
    line["#define KAT_N ".len()..]
        .trim()
        .parse()
        .expect("KAT_N is a number")
}

/// The reference digests of the C test for one parameter set,
/// `PS(<name>, <NAME>, <lambda/8>, "<sha256 of the first KAT_N records>", "<sha256 of the file>")`:
/// returns `(prefix digest, full digest)`.
fn reference_digests(name: &str) -> (String, String) {
    let needle = format!("PS({}, {}, ", name, name.to_uppercase());
    let start = C_TEST
        .find(&needle)
        .unwrap_or_else(|| panic!("no digest for {name} in test_faest.c"))
        + needle.len();
    let entry = &C_TEST[start..C_TEST[start..].find("),").expect("end of PS entry") + start];
    let digests: Vec<&str> = entry.split('"').skip(1).step_by(2).collect();
    assert_eq!(digests.len(), 2, "malformed PS entry for {name}");
    for d in &digests {
        assert!(
            d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()),
            "malformed digest for {name}"
        );
    }
    (digests[0].to_string(), digests[1].to_string())
}

fn hash_hex(h: &mut Sha256, label: &str, a: &[u8]) {
    h.update(label.as_bytes());
    if a.is_empty() {
        h.update(b"00");
    }
    h.update(hex::encode_upper(a).as_bytes());
    h.update(b"\n");
}

/// The inputs of the first `n` KAT records: `(seed, message)` from the master DRBG.
fn kat_inputs(n: usize) -> Vec<([u8; 48], Vec<u8>)> {
    let mut entropy = [0u8; 48];
    for (i, e) in entropy.iter_mut().enumerate() {
        *e = i as u8;
    }
    let mut drbg = NistCtrDrbg::new(&entropy);
    let mut inputs = Vec::new();
    for i in 0..n {
        let mut seed = [0u8; 48];
        drbg.fill(&mut seed);
        let mut msg = vec![0u8; 33 * (i + 1)];
        drbg.fill(&mut msg);
        inputs.push((seed, msg));
    }
    inputs
}

/// What `PQCgenKAT_sign` does for one record: key pair and signature under the DRBG seeded
/// with `seed`. Returns `(pk, sk, sig)`.
fn kat_record(p: &Ps, seed: &[u8; 48], msg: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    set_randombytes_nist_drbg(seed);
    let (pk, sk) = (p.keypair)().expect("keypair");
    let sig = (p.sign)(msg, &sk).expect("sign");
    set_randombytes_hook(None);
    assert_eq!(pk.len(), p.pklen);
    assert_eq!(sk.len(), p.sklen);
    assert_eq!(sig.len(), p.siglen);
    (pk, sk, sig)
}

/// One record of a `.rsp` file: the values of `count`, `seed`, `mlen`, `msg`, `pk`, `sk`,
/// `smlen`, `sm`.
#[derive(Default)]
struct Record {
    count: String,
    seed: String,
    mlen: String,
    msg: String,
    pk: String,
    sk: String,
    smlen: String,
    sm: String,
}

fn read_rsp(name: &str) -> (Vec<u8>, Vec<Record>) {
    let path = format!(
        "{}/../../tests/kat/faest/PQCsignKAT_faest_{}.rsp",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    let text = std::str::from_utf8(&raw).expect("ASCII");
    let mut records: Vec<Record> = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(" = ") else {
            continue;
        };
        if key == "count" {
            records.push(Record::default());
        }
        let r = records.last_mut().expect("count comes first");
        let field = match key {
            "count" => &mut r.count,
            "seed" => &mut r.seed,
            "mlen" => &mut r.mlen,
            "msg" => &mut r.msg,
            "pk" => &mut r.pk,
            "sk" => &mut r.sk,
            "smlen" => &mut r.smlen,
            "sm" => &mut r.sm,
            other => panic!("unknown field {other} in {path}"),
        };
        *field = value.to_string();
    }
    (raw, records)
}

/// Field-by-field comparison with the stored official records.
fn run_kat(name: &str) {
    let p = param_set(name);
    let n = kat_n();
    let (raw, records) = read_rsp(name);
    // the stored file is the first KAT_N records of the official file
    assert_eq!(
        hex::encode(&nc_common::sha2::sha256(&raw)),
        reference_digests(name).0,
        "faest_{name}: stored KAT file altered"
    );
    assert_eq!(records.len(), n, "faest_{name}: number of stored records");

    let inputs = kat_inputs(n);
    for (i, (rec, (seed, msg))) in records.iter().zip(inputs.iter()).enumerate() {
        assert_eq!(rec.count, i.to_string());
        assert_eq!(
            rec.seed,
            hex::encode_upper(seed),
            "faest_{name}: seed of record {i}"
        );
        assert_eq!(
            rec.mlen,
            msg.len().to_string(),
            "faest_{name}: mlen of record {i}"
        );
        assert_eq!(
            rec.msg,
            hex::encode_upper(msg),
            "faest_{name}: msg of record {i}"
        );

        let (pk, sk, sig) = kat_record(&p, seed, msg);
        assert_eq!(
            hex::encode_upper(&pk),
            rec.pk,
            "faest_{name}: pk of record {i}"
        );
        assert_eq!(
            hex::encode_upper(&sk),
            rec.sk,
            "faest_{name}: sk of record {i}"
        );
        assert_eq!(
            (msg.len() + sig.len()).to_string(),
            rec.smlen,
            "faest_{name}: smlen of record {i}"
        );
        // crypto_sign layout: sm = m || sig
        let mut sm = msg.clone();
        sm.extend_from_slice(&sig);
        assert!(
            hex::encode_upper(&sm) == rec.sm,
            "faest_{name}: sm (signature) of record {i} differs"
        );

        assert!(
            (p.verify)(&sig, msg, &pk),
            "faest_{name}: KAT signature {i} does not verify"
        );
        assert!(
            (p.validate)(&pk, &sk),
            "faest_{name}: KAT key pair {i} does not validate"
        );
        // the official signature, taken from the file, verifies as well
        let official_sm = hex::decode(&rec.sm);
        assert!((p.verify)(
            &official_sm[msg.len()..],
            msg,
            &hex::decode(&rec.pk)
        ));

        if i == 0 {
            // sign() is sign_with_randomness() with the next lambda/8 bytes of the RNG as rho
            set_randombytes_nist_drbg(seed);
            let (_, sk2) = (p.keypair)().expect("keypair");
            let mut rho = vec![0u8; p.lambda_bytes];
            nc_common::randombytes(&mut rho).expect("randombytes");
            set_randombytes_hook(None);
            assert_eq!(sk2, sk);
            assert!(
                (p.sign_rnd)(msg, &sk2, &rho).expect("sign_with_randomness") == sig,
                "faest_{name}: sign_with_randomness"
            );
        }
    }
}

/// Regenerates all 100 records of `PQCsignKAT_faest_<name>.rsp` and compares the SHA-256 of
/// the text with the digest of the complete official file. Slow; run with `-- --ignored`.
fn run_kat_full(name: &str) {
    let p = param_set(name);
    let mut h = Sha256::new();
    h.update(format!("# faest_{}\n\n", p.name).as_bytes());
    for (i, (seed, msg)) in kat_inputs(100).iter().enumerate() {
        let (pk, sk, sig) = kat_record(&p, seed, msg);
        assert!(
            (p.verify)(&sig, msg, &pk),
            "faest_{}: KAT signature {} does not verify",
            p.name,
            i
        );
        let mut sm = msg.clone();
        sm.extend_from_slice(&sig);
        h.update(format!("count = {}\n", i).as_bytes());
        hash_hex(&mut h, "seed = ", seed);
        h.update(format!("mlen = {}\n", msg.len()).as_bytes());
        hash_hex(&mut h, "msg = ", msg);
        hash_hex(&mut h, "pk = ", &pk);
        hash_hex(&mut h, "sk = ", &sk);
        h.update(format!("smlen = {}\n", sm.len()).as_bytes());
        hash_hex(&mut h, "sm = ", &sm);
        h.update(b"\n");
    }
    assert_eq!(
        hex::encode(&h.finalize()),
        reference_digests(name).1,
        "faest_{name}: full KAT mismatch"
    );
}

/// Round trip with fresh system randomness, plus the rejection cases of the C test.
fn run_roundtrip(name: &str, iterations: usize) {
    let p = param_set(name);
    for it in 0..iterations {
        let mut msg = [0u8; 64];
        nc_common::randombytes(&mut msg).expect("randombytes");
        let mlen = it * 21;
        let (mut pk, sk) = (p.keypair)().expect("keypair");
        let mut sig = (p.sign)(&msg[..mlen], &sk).expect("sign");
        assert_eq!(sig.len(), p.siglen);
        assert!(
            (p.verify)(&sig, &msg[..mlen], &pk),
            "faest_{name}: valid signature rejected"
        );

        if mlen != 0 {
            msg[0] ^= 1;
            assert!(
                !(p.verify)(&sig, &msg[..mlen], &pk),
                "faest_{name}: tampered message accepted"
            );
            msg[0] ^= 1;
        }
        let mid = sig.len() / 2;
        sig[mid] ^= 0x10;
        assert!(
            !(p.verify)(&sig, &msg[..mlen], &pk),
            "faest_{name}: tampered signature accepted"
        );
        sig[mid] ^= 0x10;
        // every field of the signature is covered
        for pos in [
            0usize,
            sig.len() / 5,
            sig.len() - 40,
            sig.len() - 10,
            sig.len() - 1,
        ] {
            sig[pos] ^= 0x01;
            assert!(
                !(p.verify)(&sig, &msg[..mlen], &pk),
                "faest_{name}: tampered signature accepted (byte {pos})"
            );
            sig[pos] ^= 0x01;
        }
        assert!(
            !(p.verify)(&sig[..sig.len() - 1], &msg[..mlen], &pk),
            "faest_{name}: truncated signature accepted"
        );
        let mut longer = sig.clone();
        longer.push(0);
        assert!(
            !(p.verify)(&longer, &msg[..mlen], &pk),
            "faest_{name}: extended signature accepted"
        );
        assert!(
            !(p.verify)(&sig, &msg[..mlen], &pk[..pk.len() - 1]),
            "faest_{name}: short public key accepted"
        );
        let last = pk.len() - 1;
        pk[last] ^= 1;
        assert!(
            !(p.verify)(&sig, &msg[..mlen], &pk),
            "faest_{name}: wrong public key accepted"
        );
        pk[last] ^= 1;
        assert!((p.verify)(&sig, &msg[..mlen], &pk));

        // wrong secret key length
        assert_eq!(
            (p.sign)(&msg[..mlen], &sk[..sk.len() - 1]).unwrap_err(),
            NcError::InvalidLength
        );
        let mut long_sk = sk.clone();
        long_sk.push(0);
        assert_eq!(
            (p.sign)(&msg[..mlen], &long_sk).unwrap_err(),
            NcError::InvalidLength
        );
    }
}

/// Runs `keypair` with a fallible `randombytes` hook: the first `good` requests are filled,
/// every later one overwrites the buffer with a marker and fails. Request 0 (the first OWF key)
/// is filled with 0xFF, a key that the key-generation rule rejects, so that key generation has
/// to ask again: request 1 is the second OWF key (accepted), request 2 the OWF input. The hook
/// is removed afterwards, also on a panic. Returns the result and the number of requests.
fn keypair_with_failing_rng(p: &Ps, good: usize) -> (Result<(Vec<u8>, Vec<u8>), NcError>, usize) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    struct Unhook;
    impl Drop for Unhook {
        fn drop(&mut self) {
            set_randombytes_try_hook(None);
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let _unhook = Unhook;
    set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
        let n = seen.fetch_add(1, Ordering::Relaxed);
        if n >= good {
            buf.fill(0xA5);
            return Err(NcError::Rng);
        }
        for (i, b) in buf.iter_mut().enumerate() {
            *b = if n == 0 { 0xFF } else { (16 * n + 7 * i) as u8 };
        }
        Ok(())
    })));
    let r = (p.keypair)();
    (r, calls.load(Ordering::Relaxed))
}

/// `sign_with_randomness`, `validate_keypair` and RNG failure.
fn run_api(name: &str) {
    let p = param_set(name);
    let (pk, sk) = (p.keypair)().expect("keypair");
    let rho: Vec<u8> = (0..p.lambda_bytes as u8).map(|i| 0xA0 + i).collect();

    // deterministic, without any use of the RNG
    set_randombytes_try_hook(Some(Box::new(|_| Err(NcError::Rng))));
    let a = (p.sign_rnd)(b"faest", &sk, &rho).expect("sign_with_randomness");
    let b = (p.sign_rnd)(b"faest", &sk, &rho).expect("sign_with_randomness");
    let empty = (p.sign_rnd)(b"faest", &sk, &[]).expect("sign_with_randomness, empty rho");
    // RNG failure: no key, no signature
    assert_eq!((p.keypair)().unwrap_err(), NcError::Rng, "faest_{name}");
    assert_eq!(
        (p.sign)(b"faest", &sk).unwrap_err(),
        NcError::Rng,
        "faest_{name}"
    );
    set_randombytes_hook(None);
    assert!(
        a == b,
        "faest_{name}: sign_with_randomness is not deterministic"
    );
    assert!(a != empty, "faest_{name}: sign_with_randomness ignores rho");
    assert!((p.verify)(&a, b"faest", &pk));
    assert!((p.verify)(&empty, b"faest", &pk));
    assert_eq!(
        (p.sign_rnd)(b"faest", &sk[1..], &rho).unwrap_err(),
        NcError::InvalidLength
    );

    // RNG failure in each request of key generation (first OWF key, the key drawn after a
    // rejected one, OWF input): `Err(NcError::Rng)`, and nothing follows the failed request
    let (kp, calls) = keypair_with_failing_rng(&p, usize::MAX);
    let (pk2, sk2) = kp.expect("keypair with a working RNG");
    assert_eq!(
        calls, 3,
        "faest_{name}: a rejected key costs one more request"
    );
    assert_eq!(
        sk2[p.sklen - p.lambda_bytes],
        16,
        "faest_{name}: the key of request 1 is the one in use"
    );
    assert!((p.validate)(&pk2, &sk2), "faest_{name}");
    for good in 0..3usize {
        let (kp, calls) = keypair_with_failing_rng(&p, good);
        assert_eq!(
            (kp.err(), calls),
            (Some(NcError::Rng), good + 1),
            "faest_{name}: request {good} fails"
        );
    }
    // the hook is gone: the system RNG works again on this thread
    assert!((p.keypair)().unwrap() != (p.keypair)().unwrap());

    // validate_keypair
    assert!((p.validate)(&pk, &sk));
    let mut bad_pk = pk.clone();
    *bad_pk.last_mut().unwrap() ^= 1;
    assert!(
        !(p.validate)(&bad_pk, &sk),
        "faest_{name}: wrong public key validates"
    );
    let mut bad_sk = sk.clone();
    *bad_sk.last_mut().unwrap() ^= 0x40;
    assert!(
        !(p.validate)(&pk, &bad_sk),
        "faest_{name}: wrong secret key validates"
    );
    // both low bits of the first OWF key byte set: breaks the key-generation rule
    let mut malformed = sk.clone();
    malformed[p.sklen - p.lambda_bytes] |= 3;
    assert!(
        !(p.validate)(&pk, &malformed),
        "faest_{name}: malformed secret key validates"
    );
    // ... and signing refuses it (as the C library does since faest-ref 3.1.0)
    assert_eq!(
        (p.sign)(b"msg", &malformed),
        Err(NcError::InvalidInput),
        "faest_{name}: sign with a malformed key"
    );
    assert_eq!(
        (p.sign_rnd)(b"msg", &malformed, &[7u8; 16]),
        Err(NcError::InvalidInput),
        "faest_{name}: sign_with_randomness with a malformed key"
    );
    assert!(!(p.validate)(&pk[1..], &sk));
    assert!(!(p.validate)(&pk, &sk[1..]));
}

/// The largest parameter sets on a thread with a small stack: the port keeps its working
/// memory on the heap, so 128 KiB are enough (a Windows thread has 1 MiB by default).
#[test]
fn small_stack() {
    for name in ["256s", "256f", "em_256s", "em_256f"] {
        let handle = std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let p = param_set(name);
                let (pk, sk) = (p.keypair)().expect("keypair");
                let sig = (p.sign)(b"small stack", &sk).expect("sign");
                assert!((p.verify)(&sig, b"small stack", &pk));
                assert!((p.validate)(&pk, &sk));
            })
            .expect("spawn");
        handle
            .join()
            .unwrap_or_else(|_| panic!("faest_{name} failed on a 128 KiB stack"));
    }
}

macro_rules! tests_for {
    ($($module:ident => $name:literal),* $(,)?) => {
        $(
            mod $module {
                #[test]
                fn kat() {
                    super::run_kat($name);
                }
                #[test]
                #[ignore = "100 records: slow, run with --ignored"]
                fn kat_full() {
                    super::run_kat_full($name);
                }
                #[test]
                fn roundtrip() {
                    super::run_roundtrip($name, 2);
                }
                #[test]
                fn api() {
                    super::run_api($name);
                }
            }
        )*
    };
}

tests_for!(
    faest_128s => "128s",
    faest_128f => "128f",
    faest_192s => "192s",
    faest_192f => "192f",
    faest_256s => "256s",
    faest_256f => "256f",
    faest_em_128s => "em_128s",
    faest_em_128f => "em_128f",
    faest_em_192s => "em_192s",
    faest_em_192f => "em_192f",
    faest_em_256s => "em_256s",
    faest_em_256f => "em_256f",
);

/// The secret key never has both of its first two key bits set (keygen rejects such keys),
/// and the public key starts with the OWF input stored in the secret key.
#[test]
fn key_structure() {
    for name in ["128f", "192f", "256f", "em_128f", "em_192f", "em_256f"] {
        let p = param_set(name);
        for _ in 0..8 {
            let (pk, sk) = (p.keypair)().expect("keypair");
            // FAEST: 16-byte OWF input; FAEST-EM: input and key have the same size
            let in_size = if name.starts_with("em_") {
                p.sklen / 2
            } else {
                16
            };
            assert_eq!(&pk[..in_size], &sk[..in_size], "faest_{name}");
            assert_ne!(sk[in_size] & 3, 3, "faest_{name}");
        }
    }
}

/// Signing is randomized, and both signatures verify.
#[test]
fn signing_is_randomized() {
    let (pk, sk) = nc_faest::faest_128f::keypair().unwrap();
    let a = nc_faest::faest_128f::sign(b"abc", &sk).unwrap();
    let b = nc_faest::faest_128f::sign(b"abc", &sk).unwrap();
    assert_ne!(a, b);
    assert!(nc_faest::faest_128f::verify(&a, b"abc", &pk));
    assert!(nc_faest::faest_128f::verify(&b, b"abc", &pk));
}

/// A signature of one parameter set is not accepted by another one of the same key sizes.
#[test]
fn parameter_sets_are_separated() {
    let (pk, sk) = nc_faest::faest_128f::keypair().unwrap();
    let sig = nc_faest::faest_128f::sign(b"abc", &sk).unwrap();
    assert!(!nc_faest::faest_128s::verify(&sig, b"abc", &pk));
    assert!(!nc_faest::faest_em_128f::verify(&sig, b"abc", &pk));
    let sig_em = nc_faest::faest_em_128f::sign(b"abc", &sk).unwrap();
    assert!(!nc_faest::faest_128f::verify(&sig_em[..], b"abc", &pk));
}
