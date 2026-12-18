//! Known-answer and behaviour tests for `nc_faest`.
//!
//! The KAT follows `../../tests/test_faest.c` exactly: it regenerates the first `KAT_N`
//! records of the official round-3 `PQCsignKAT_faest_<ps>.rsp` files (NIST AES-256 CTR_DRBG)
//! and compares the SHA-256 of the regenerated text with the SHA-256 of the same prefix of
//! the official file. The repository does not ship the `.rsp` files (`tests/kat/faest/` is
//! empty); the reference digests live in the C test, so they are read from there at test
//! time instead of being copied into this file.

use nc_common::sha2::Sha256;
use nc_common::{hex, set_randombytes_hook, set_randombytes_nist_drbg, NcError, NistCtrDrbg};

const C_TEST: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/test_faest.c"));

type KeypairFn = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
type SignFn = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;
type VerifyFn = fn(&[u8], &[u8], &[u8]) -> bool;

struct Ps {
    name: &'static str,
    pklen: usize,
    sklen: usize,
    siglen: usize,
    keypair: KeypairFn,
    sign: SignFn,
    verify: VerifyFn,
}

macro_rules! ps {
    ($name:literal, $m:ident) => {
        Ps {
            name: $name,
            pklen: nc_faest::$m::PUBLICKEYBYTES,
            sklen: nc_faest::$m::SECRETKEYBYTES,
            siglen: nc_faest::$m::BYTES,
            keypair: nc_faest::$m::keypair,
            sign: nc_faest::$m::sign,
            verify: nc_faest::$m::verify,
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
    let line = C_TEST.lines().find(|l| l.starts_with("#define KAT_N ")).expect("KAT_N in test_faest.c");
    line["#define KAT_N ".len()..].trim().parse().expect("KAT_N is a number")
}

/// The reference digest of the C test for one parameter set: `PS(<name>, <NAME>, "<sha256>")`.
fn reference_digest(name: &str) -> String {
    let needle = format!("PS({}, {}, \"", name, name.to_uppercase());
    let start = C_TEST.find(&needle).unwrap_or_else(|| panic!("no digest for {name} in test_faest.c")) + needle.len();
    let digest = &C_TEST[start..start + 64];
    assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()), "malformed digest for {name}");
    assert_eq!(C_TEST.as_bytes()[start + 64], b'"');
    digest.to_string()
}

fn hash_hex(h: &mut Sha256, label: &str, a: &[u8]) {
    h.update(label.as_bytes());
    if a.is_empty() {
        h.update(b"00");
    }
    h.update(hex::encode_upper(a).as_bytes());
    h.update(b"\n");
}

/// Regenerates the first records of `PQCsignKAT_faest_<name>.rsp` and returns the SHA-256 of
/// the text. Also checks that every generated signature verifies.
fn kat_digest(p: &Ps) -> String {
    let n = kat_n();
    let mut entropy = [0u8; 48];
    for (i, e) in entropy.iter_mut().enumerate() {
        *e = i as u8;
    }
    let mut drbg = NistCtrDrbg::new(&entropy);
    let mut seeds = Vec::new();
    let mut msgs = Vec::new();
    for i in 0..n {
        let mut seed = [0u8; 48];
        drbg.fill(&mut seed);
        let mut msg = vec![0u8; 33 * (i + 1)];
        drbg.fill(&mut msg);
        seeds.push(seed);
        msgs.push(msg);
    }

    let mut h = Sha256::new();
    h.update(format!("# faest_{}\n\n", p.name).as_bytes());
    for i in 0..n {
        let msg = &msgs[i];
        h.update(format!("count = {}\n", i).as_bytes());
        hash_hex(&mut h, "seed = ", &seeds[i]);
        h.update(format!("mlen = {}\n", msg.len()).as_bytes());
        hash_hex(&mut h, "msg = ", msg);

        set_randombytes_nist_drbg(&seeds[i]);
        let (pk, sk) = (p.keypair)().expect("keypair");
        let sig = (p.sign)(msg, &sk).expect("sign");
        set_randombytes_hook(None);
        assert_eq!(pk.len(), p.pklen);
        assert_eq!(sk.len(), p.sklen);
        assert_eq!(sig.len(), p.siglen);
        assert!((p.verify)(&sig, msg, &pk), "faest_{}: KAT signature {} does not verify", p.name, i);

        // crypto_sign layout: sm = m || sig
        let mut sm = msg.clone();
        sm.extend_from_slice(&sig);
        hash_hex(&mut h, "pk = ", &pk);
        hash_hex(&mut h, "sk = ", &sk);
        h.update(format!("smlen = {}\n", sm.len()).as_bytes());
        hash_hex(&mut h, "sm = ", &sm);
        h.update(b"\n");
    }
    hex::encode(&h.finalize())
}

fn run_kat(name: &str) {
    let p = param_set(name);
    assert_eq!(kat_digest(&p), reference_digest(name), "faest_{name}: KAT mismatch");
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
        assert!((p.verify)(&sig, &msg[..mlen], &pk), "faest_{name}: valid signature rejected");

        if mlen != 0 {
            msg[0] ^= 1;
            assert!(!(p.verify)(&sig, &msg[..mlen], &pk), "faest_{name}: tampered message accepted");
            msg[0] ^= 1;
        }
        let mid = sig.len() / 2;
        sig[mid] ^= 0x10;
        assert!(!(p.verify)(&sig, &msg[..mlen], &pk), "faest_{name}: tampered signature accepted");
        sig[mid] ^= 0x10;
        // every field of the signature is covered
        for pos in [0usize, sig.len() / 5, sig.len() - 40, sig.len() - 10, sig.len() - 1] {
            sig[pos] ^= 0x01;
            assert!(!(p.verify)(&sig, &msg[..mlen], &pk), "faest_{name}: tampered signature accepted (byte {pos})");
            sig[pos] ^= 0x01;
        }
        assert!(!(p.verify)(&sig[..sig.len() - 1], &msg[..mlen], &pk), "faest_{name}: truncated signature accepted");
        let mut longer = sig.clone();
        longer.push(0);
        assert!(!(p.verify)(&longer, &msg[..mlen], &pk), "faest_{name}: extended signature accepted");
        assert!(!(p.verify)(&sig, &msg[..mlen], &pk[..pk.len() - 1]), "faest_{name}: short public key accepted");
        let last = pk.len() - 1;
        pk[last] ^= 1;
        assert!(!(p.verify)(&sig, &msg[..mlen], &pk), "faest_{name}: wrong public key accepted");
        pk[last] ^= 1;
        assert!((p.verify)(&sig, &msg[..mlen], &pk));

        // wrong secret key length
        assert_eq!((p.sign)(&msg[..mlen], &sk[..sk.len() - 1]).unwrap_err(), NcError::InvalidLength);
        let mut long_sk = sk.clone();
        long_sk.push(0);
        assert_eq!((p.sign)(&msg[..mlen], &long_sk).unwrap_err(), NcError::InvalidLength);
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
                fn roundtrip() {
                    super::run_roundtrip($name, 2);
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
            let in_size = if name.starts_with("em_") { p.sklen / 2 } else { 16 };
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
