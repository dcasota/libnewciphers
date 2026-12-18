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

#[test]
fn sizes_match_c_header() {
    let expect = [
        (321300, 278087, 135),
        (46591, 278087, 135),
        (46591, 32, 135),
        (412160, 348704, 96),
        (66576, 348704, 96),
        (66576, 32, 96),
    ];
    let sets = [ip(), ip_pkc(), ip_pkc_skc(), is(), is_pkc(), is_pkc_skc()];
    for (s, e) in sets.iter().zip(expect.iter()) {
        assert_eq!((s.pklen, s.sklen, s.siglen), *e, "{}", s.name);
    }
}

fn roundtrip(s: &Set) {
    for it in 0..5usize {
        let mut msg = [0u8; 64];
        nc_common::randombytes(&mut msg).unwrap();
        let mlen = (it * 13) % msg.len();
        let (pk, sk) = (s.keypair)().unwrap();
        assert_eq!(pk.len(), s.pklen);
        assert_eq!(sk.len(), s.sklen);
        let mut sig = (s.sign)(&msg[..mlen], &sk).unwrap();
        assert_eq!(sig.len(), s.siglen);
        assert!((s.verify)(&sig, &msg[..mlen], &pk), "{} valid signature", s.name);
        msg[0] ^= 1;
        assert!(!(s.verify)(&sig, &msg[..mlen.max(1)], &pk), "{} modified message", s.name);
        msg[0] ^= 1;
        let pos = it % s.siglen;
        sig[pos] ^= 0x10;
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk), "{} modified signature", s.name);
        sig[pos] ^= 0x10;
        // a modified salt is rejected too
        sig[s.siglen - 1] ^= 1;
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk), "{} modified salt", s.name);
        sig[s.siglen - 1] ^= 1;
        assert!(!(s.verify)(&sig[..s.siglen - 1], &msg[..mlen], &pk), "{} short signature", s.name);
        // wrong key lengths
        assert!(!(s.verify)(&sig, &msg[..mlen], &pk[..s.pklen - 1]));
        assert_eq!((s.sign)(&msg[..mlen], &sk[..s.sklen - 1]), Err(NcError::InvalidLength));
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
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/uov/SHA256SUMS");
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
        assert!((s.verify)(&sig, msg, &pk), "{} KAT vector {} verify", s.name, i);
    }
    set_randombytes_hook(None);
    let got = hex::encode(&h.finalize());
    assert_eq!(got, expected_digest(s.sums_entry), "{}: sha256 of the regenerated .rsp", s.name);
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
