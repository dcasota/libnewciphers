//! SNOVA tests: round trip, tamper rejection, wrong lengths, and the upstream KAT vectors in
//! `tests/kat/snova/` (the same files and the same procedure as `tests/test_snova.c`).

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
    ($m:ident, $name:expr) => {
        Set {
            name: $name,
            kat: concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/snova/PQCsignKAT_", $name, "_first3.rsp"),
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
    vec![set!(i_k, "SNOVA_I_K"), set!(i_b, "SNOVA_I_B"), set!(i_s, "SNOVA_I_S")]
}

#[test]
fn sizes_match_c_header() {
    let expect = [(376, 96, 528), (656, 96, 388), (1016, 96, 272)];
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
        assert!(!(s.verify)(&sig, &msg, &pk), "{} modified signature", s.name);
        sig[pos] ^= 0x10;
        // modified salt
        sig[s.siglen - 1] ^= 0x01;
        assert!(!(s.verify)(&sig, &msg, &pk), "{} modified salt", s.name);
        sig[s.siglen - 1] ^= 0x01;
        assert!(!(s.verify)(&sig[..s.siglen - 1], &msg, &pk), "{} short signature", s.name);
        // modified public key (seed part and P22 part)
        let mut pk2 = pk.clone();
        pk2[0] ^= 1;
        assert!(!(s.verify)(&sig, &msg, &pk2), "{} modified public seed", s.name);
        let mut pk2 = pk.clone();
        pk2[s.pklen - 1] ^= 1;
        assert!(!(s.verify)(&sig, &msg, &pk2), "{} modified P22", s.name);
        // wrong lengths
        assert!(!(s.verify)(&sig, &msg, &pk[..s.pklen - 1]));
        assert_eq!((s.sign)(&msg, &sk[..s.sklen - 1]), Err(NcError::InvalidLength));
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

#[test]
fn roundtrip_i_k() {
    roundtrip(&sets()[0], 8);
}
#[test]
fn roundtrip_i_b() {
    roundtrip(&sets()[1], 8);
}
#[test]
fn roundtrip_i_s() {
    roundtrip(&sets()[2], 8);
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
            assert_eq!(smlen, mlen + s.siglen, "{} count {}: sm must be sig || msg", s.name, count);

            set_randombytes_nist_drbg(&seed);
            let (pk, sk) = (s.keypair)().unwrap();
            assert_eq!(pk, epk, "{} count {} pk", s.name, count);
            assert_eq!(sk, esk, "{} count {} sk", s.name, count);
            let sig = (s.sign)(&msg, &sk).unwrap();
            set_randombytes_hook(None);
            assert_eq!(&sig[..], &esm[..s.siglen], "{} count {} signature", s.name, count);
            assert_eq!(&msg[..], &esm[s.siglen..], "{} count {} message", s.name, count);
            assert!((s.verify)(&sig, &msg, &pk), "{} count {} verify", s.name, count);
            done += 1;
        }
    }
    done
}

#[test]
fn kat_i_k() {
    assert_eq!(kat(&sets()[0]), 3);
}
#[test]
fn kat_i_b() {
    assert_eq!(kat(&sets()[1]), 3);
}
#[test]
fn kat_i_s() {
    assert_eq!(kat(&sets()[2]), 3);
}
