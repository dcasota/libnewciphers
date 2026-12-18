//! MAYO tests: round trip, tamper rejection, wrong lengths, and the upstream KAT vectors in
//! `tests/kat/mayo/` (the same files and the same procedure as `tests/test_mayo.c`).

use nc_common::{hex, set_randombytes_hook, set_randombytes_nist_drbg, NcError};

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
    ($m:ident, $name:expr, $file:expr) => {
        Set {
            name: $name,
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
    let expect = [(1456, 24, 464), (2928, 24, 239), (2986, 32, 681), (5554, 40, 964)];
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
        assert!((s.verify)(&sig, &msg[..mlen], &pk), "{} valid signature", s.name);
        if mlen > 0 {
            msg[0] ^= 1;
            assert!(!(s.verify)(&sig, &msg[..mlen], &pk), "{} modified message", s.name);
            msg[0] ^= 1;
        }
        let mid = s.siglen / 2;
        sig[mid] ^= 0x10;
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk), "{} modified signature", s.name);
        sig[mid] ^= 0x10;
        assert!(!(s.verify)(&sig[..s.siglen - 1], &msg[..mlen], &pk), "{} short signature", s.name);
        let mut long = sig.clone();
        long.push(0);
        assert!(!(s.verify)(&long, &msg[..mlen], &pk), "{} long signature", s.name);
        // wrong key lengths
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk[..s.pklen - 1]));
        assert_eq!((s.sign)(&msg[..mlen], &sk[..s.sklen - 1]), Err(NcError::InvalidLength));
        // a different key pair does not verify
        let (pk2, _) = (s.keypair)().unwrap();
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk2), "{} wrong public key", s.name);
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
    let mut cur: Option<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> = None; // msg, pk, sk, sig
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
            assert_eq!(sm.len(), s.siglen + c.0.len(), "{} count {} smlen", s.name, count);
            assert_eq!(&sm[..s.siglen], &c.3[..], "{} count {} signature", s.name, count);
            assert_eq!(&sm[s.siglen..], &c.0[..], "{} count {} message", s.name, count);
            assert!((s.verify)(&c.3, &c.0, &c.1), "{} count {} verify", s.name, count);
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
