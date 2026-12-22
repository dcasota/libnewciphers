//! Tests of nc_ecdh (counterpart of ../../tests/test_ecdh.c), on the vector files in
//! ../../tests/kat/ecdh/ (sources and versions: README.md there):
//!   KAS_ECC_CDH_PrimitiveTest.txt   NIST CAVP ECC CDH primitive, 25 vectors per curve
//!   KeyPair.rsp                     NIST CAVP key pairs d -> Q, 10 per curve
//!   PKV.rsp                         NIST CAVP public-key validation, 12 per curve
//!   rfc5903_sec8.txt                RFC 5903 Section 8
//!   wycheproof_ecdh_ecpoint.txt     Project Wycheproof ecdh_secp*r1_ecpoint_test (355 + 790)
//!   own_public_keys.txt             SELF-MADE keys for the validation tests (not a standard)
//! Every test runs over the default field code of the target and over the 32-bit field code
//! (`nc_ecdh::fe32`).

use nc_common::NcError;
use std::collections::HashMap;

const KAT_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/ecdh/");

type R<T> = Result<T, NcError>;
type KeyPair = R<(Vec<u8>, Vec<u8>)>;

#[derive(Clone, Copy)]
struct Curve {
    name: &'static str,
    label: &'static str,
    flen: usize,
    n_hex: &'static str,
    keypair: fn() -> KeyPair,
    public_from_private: fn(&[u8]) -> R<Vec<u8>>,
    shared_secret: fn(&[u8], &[u8]) -> R<Vec<u8>>,
    validate_public: fn(&[u8]) -> bool,
}

const N256: &str = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";
const N384: &str =
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973";

macro_rules! curve {
    ($name:expr, $label:expr, $n:expr, $($m:ident)::+) => {
        Curve {
            name: $name,
            label: $label,
            flen: $($m)::+::BYTES,
            n_hex: $n,
            keypair: $($m)::+::keypair,
            public_from_private: $($m)::+::public_from_private,
            shared_secret: $($m)::+::shared_secret,
            validate_public: $($m)::+::validate_public,
        }
    };
}

fn curves() -> Vec<Curve> {
    vec![
        curve!("P-256", "P-256", N256, nc_ecdh::p256),
        curve!("P-384", "P-384", N384, nc_ecdh::p384),
        curve!("P-256", "P-256/fe32", N256, nc_ecdh::fe32::p256),
        curve!("P-384", "P-384/fe32", N384, nc_ecdh::fe32::p384),
    ]
}

impl Curve {
    fn pklen(&self) -> usize {
        1 + 2 * self.flen
    }
    /// 0x04 || X || Y from two hex integers; None if a coordinate does not fit.
    fn point(&self, x: &str, y: &str) -> Option<Vec<u8>> {
        let mut pk = vec![4u8];
        pk.extend(hex_int(x, self.flen)?);
        pk.extend(hex_int(y, self.flen)?);
        Some(pk)
    }
    fn scalar(&self, v: u8) -> Vec<u8> {
        let mut d = vec![0u8; self.flen];
        d[self.flen - 1] = v;
        d
    }
    fn n(&self) -> Vec<u8> {
        hex_int(self.n_hex, self.flen).unwrap()
    }
    fn reject(&self, sk: &[u8], pk: &[u8], what: &str) {
        assert!(
            !(self.validate_public)(pk),
            "{} {what}: validate_public accepted",
            self.label
        );
        let want = if pk.len() == self.pklen() {
            NcError::InvalidInput
        } else {
            NcError::InvalidLength
        };
        assert_eq!(
            (self.shared_secret)(sk, pk),
            Err(want),
            "{} {what}",
            self.label
        );
    }
}

/// A big-endian integer in hex (any number of digits) -> `len` bytes; None if it does not fit.
fn hex_int(s: &str, len: usize) -> Option<Vec<u8>> {
    let s = s.trim_start_matches('0');
    if s.len() > 2 * len {
        return None;
    }
    let mut out = vec![0u8; len];
    for (i, ch) in s.bytes().rev().enumerate() {
        let v = (ch as char).to_digit(16).expect("hex digit") as u8;
        out[len - 1 - i / 2] |= v << (4 * (i & 1));
    }
    Some(out)
}

fn hex_bytes(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// big-endian a += delta (delta = +1 or -1)
fn be_add(a: &mut [u8], delta: i32) {
    let mut carry = delta;
    for b in a.iter_mut().rev() {
        if carry == 0 {
            break;
        }
        let v = *b as i32 + carry;
        *b = v as u8;
        carry = if v < 0 {
            -1
        } else if v > 255 {
            1
        } else {
            0
        };
    }
}

type Record = HashMap<String, String>;

/// {section: [record]} of a file with "[section]" lines, "key = value" lines and blank lines.
fn read_sections(name: &str) -> HashMap<String, Vec<Record>> {
    let text = std::fs::read_to_string(format!("{KAT_DIR}{name}"))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let mut out: HashMap<String, Vec<Record>> = HashMap::new();
    let mut cur: Option<String> = None;
    let mut rec = Record::new();
    for line in text.lines().chain(std::iter::once("")) {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let s = &line[1..line.len() - 1];
            if ["P-256", "P-384"].contains(&s) {
                cur = Some(s.to_string());
            }
            continue;
        }
        if line.is_empty() {
            if !rec.is_empty() {
                if let Some(c) = &cur {
                    out.entry(c.clone())
                        .or_default()
                        .push(std::mem::take(&mut rec));
                }
            }
            rec.clear();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            rec.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

#[test]
fn sizes() {
    use nc_ecdh::{p256, p384};
    assert_eq!(
        (p256::PUBLICKEYBYTES, p256::SECRETKEYBYTES, p256::BYTES),
        (65, 32, 32)
    );
    assert_eq!(
        (p384::PUBLICKEYBYTES, p384::SECRETKEYBYTES, p384::BYTES),
        (97, 48, 48)
    );
    assert_eq!(nc_ecdh::KEYPAIR_MAX_TRIES, 64);
}

#[test]
fn cavp_ecc_cdh() {
    let data = read_sections("KAS_ECC_CDH_PrimitiveTest.txt");
    for c in curves() {
        let recs = &data[c.name];
        assert_eq!(recs.len(), 25);
        for r in recs {
            let msg = format!("{} COUNT {}", c.label, r["COUNT"]);
            let d = hex_int(&r["dIUT"], c.flen).unwrap();
            let peer = c.point(&r["QCAVSx"], &r["QCAVSy"]).unwrap();
            assert!((c.validate_public)(&peer), "{msg}");
            assert_eq!(
                (c.public_from_private)(&d).unwrap(),
                c.point(&r["QIUTx"], &r["QIUTy"]).unwrap(),
                "{msg}"
            );
            assert_eq!(
                (c.shared_secret)(&d, &peer).unwrap(),
                hex_int(&r["ZIUT"], c.flen).unwrap(),
                "{msg}"
            );
        }
    }
}

/// Installs a thread-local RNG that returns the queued candidates one after the other and fails
/// when the queue is empty; returns the call counter.
fn queue_rng(cands: Vec<Vec<u8>>) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let mut queue = cands.into_iter();
    nc_common::set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
        counter.fetch_add(1, Ordering::SeqCst);
        match queue.next() {
            Some(c) if c.len() == buf.len() => {
                buf.copy_from_slice(&c);
                Ok(())
            }
            _ => Err(NcError::Rng),
        }
    })));
    calls
}

fn calls(c: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> usize {
    c.load(std::sync::atomic::Ordering::SeqCst)
}

#[test]
fn cavp_keypair() {
    let data = read_sections("KeyPair.rsp");
    for c in curves() {
        let recs: Vec<&Record> = data[c.name]
            .iter()
            .filter(|r| r.contains_key("d"))
            .collect();
        assert_eq!(recs.len(), 10);
        for r in recs {
            let d = hex_int(&r["d"], c.flen).unwrap();
            let q = c.point(&r["Qx"], &r["Qy"]).unwrap();
            assert_eq!((c.public_from_private)(&d).unwrap(), q, "{}", c.label);
            assert!((c.validate_public)(&q));
            // keypair() from the candidate c = d - 1 (FIPS 186-5 A.2.2: d = c + 1)
            let mut cand = d.clone();
            be_add(&mut cand, -1);
            let n = queue_rng(vec![cand]);
            assert_eq!((c.keypair)().unwrap(), (q, d), "{}", c.label);
            assert_eq!(calls(&n), 1);
            nc_common::set_randombytes_try_hook(None);
        }
    }
}

#[test]
fn cavp_pkv() {
    let data = read_sections("PKV.rsp");
    for c in curves() {
        let recs = &data[c.name];
        assert_eq!(recs.len(), 12);
        let mut unencodable = 0;
        for r in recs {
            let expect = r["Result"].starts_with('P');
            match c.point(&r["Qx"], &r["Qy"]) {
                None => {
                    // a coordinate >= 2^(8 * flen) has no fixed-length encoding at all
                    assert!(!expect);
                    unencodable += 1;
                }
                Some(q) => {
                    assert_eq!((c.validate_public)(&q), expect, "{} {}", c.label, r["Qx"]);
                    if !expect {
                        c.reject(&c.scalar(1), &q, "PKV");
                    }
                }
            }
        }
        assert!(unencodable < 12);
    }
}

#[test]
fn rfc5903() {
    let data = read_sections("rfc5903_sec8.txt");
    for c in curves() {
        assert_eq!(data[c.name].len(), 1);
        let r = &data[c.name][0];
        let (i, rr) = (
            hex_int(&r["i"], c.flen).unwrap(),
            hex_int(&r["r"], c.flen).unwrap(),
        );
        let (gi, gr) = (
            c.point(&r["gix"], &r["giy"]).unwrap(),
            c.point(&r["grx"], &r["gry"]).unwrap(),
        );
        let z = hex_int(&r["girx"], c.flen).unwrap();
        assert_eq!((c.public_from_private)(&i).unwrap(), gi, "{}", c.label);
        assert_eq!((c.public_from_private)(&rr).unwrap(), gr, "{}", c.label);
        assert_eq!((c.shared_secret)(&i, &gr).unwrap(), z, "{}", c.label);
        assert_eq!((c.shared_secret)(&rr, &gi).unwrap(), z, "{}", c.label);
    }
}

#[test]
fn wycheproof() {
    let data = read_sections("wycheproof_ecdh_ecpoint.txt");
    let want = [("P-256", [330, 24, 1]), ("P-384", [771, 18, 1])];
    for c in curves() {
        let mut counts = [0usize; 3];
        for t in &data[c.name] {
            let msg = format!("{} tcId {} ({})", c.label, t["tcId"], t["comment"]);
            let public = hex_bytes(&t["public"]);
            let private = hex_int(&t["private"], c.flen).expect("private key fits");
            match t["result"].as_str() {
                "valid" => {
                    counts[0] += 1;
                    assert!((c.validate_public)(&public), "{msg}");
                    assert_eq!(
                        (c.shared_secret)(&private, &public).unwrap(),
                        hex_bytes(&t["shared"]),
                        "{msg}"
                    );
                }
                res => {
                    // "invalid", and "acceptable" = compressed point (not implemented: rejected)
                    if res == "acceptable" {
                        counts[2] += 1;
                        assert!(t["flags"].contains("CompressedPoint"), "{msg}");
                    } else {
                        assert_eq!(res, "invalid");
                        counts[1] += 1;
                    }
                    c.reject(&private, &public, &msg);
                }
            }
        }
        assert_eq!(
            counts,
            want.iter().find(|w| w.0 == c.name).unwrap().1,
            "{}",
            c.label
        );
    }
}

#[test]
fn own_public_keys() {
    let data = read_sections("own_public_keys.txt");
    let (mut valid, mut invalid) = (0, 0);
    for c in curves() {
        for r in &data[c.name] {
            let public = hex_bytes(&r["public"]);
            assert_eq!(public.len(), c.pklen());
            if r["result"] == "valid" {
                valid += 1;
                assert!((c.validate_public)(&public), "{} {}", c.label, r["kind"]);
                assert!((c.shared_secret)(&c.scalar(2), &public)
                    .unwrap()
                    .iter()
                    .any(|b| *b != 0));
            } else {
                invalid += 1;
                c.reject(&c.scalar(2), &public, &r["kind"]);
            }
        }
    }
    assert_eq!((valid, invalid), (2 * 32, 2 * 132));
}

#[test]
fn encoding_changes() {
    for c in curves() {
        let one = c.scalar(1);
        let g = (c.public_from_private)(&one).unwrap();
        assert!(g[0] == 4 && (c.validate_public)(&g));
        // every single-bit change of the encoding of G must be rejected (that none of the changed
        // points is on the curve is checked with integers in src_python/tests/test_ecdh.py)
        for bit in 0..8 * g.len() {
            let mut bad = g.clone();
            bad[bit / 8] ^= 0x80 >> (bit % 8);
            c.reject(&one, &bad, "bit flip");
        }
        for prefix in [0x00u8, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0x84, 0xFF] {
            let mut bad = g.clone();
            bad[0] = prefix;
            c.reject(&one, &bad, "prefix");
        }
        let ysign = 2 + (g[g.len() - 1] & 1);
        let mut compressed = vec![ysign];
        compressed.extend_from_slice(&g[1..1 + c.flen]);
        let mut padded = compressed.clone();
        padded.resize(c.pklen(), 0);
        let mut long = g.clone();
        long.push(0);
        for bad in [
            &[][..],
            &[0u8][..],
            &[4u8][..],
            &compressed,
            &padded,
            &g[..g.len() - 1],
            &long,
            &g[1..],
            &vec![0u8; c.pklen()],
        ] {
            c.reject(&one, bad, "length / form");
        }
        assert_eq!((c.shared_secret)(&one, &g).unwrap(), &g[1..1 + c.flen]);
    }
}

#[test]
fn private_key_range_and_lengths() {
    for c in curves() {
        let n = c.n();
        let g = (c.public_from_private)(&c.scalar(1)).unwrap();
        let mut n_plus_1 = n.clone();
        be_add(&mut n_plus_1, 1);
        for d in [vec![0u8; c.flen], n.clone(), n_plus_1, vec![0xFF; c.flen]] {
            assert_eq!(
                (c.public_from_private)(&d),
                Err(NcError::InvalidInput),
                "{}",
                c.label
            );
            assert_eq!(
                (c.shared_secret)(&d, &g),
                Err(NcError::InvalidInput),
                "{}",
                c.label
            );
        }
        // d = n - 1: -G has the same x and another y
        let mut d = n.clone();
        be_add(&mut d, -1);
        let neg_g = (c.public_from_private)(&d).unwrap();
        assert_eq!(neg_g[..1 + c.flen], g[..1 + c.flen]);
        assert_ne!(neg_g, g);
        assert!((c.validate_public)(&neg_g));
        assert_eq!((c.shared_secret)(&d, &g).unwrap(), &g[1..1 + c.flen]);
        assert_eq!((c.shared_secret)(&d, &neg_g).unwrap(), &g[1..1 + c.flen]);
        // wrong lengths
        let sk = c.scalar(5);
        for bad in [&[][..], &sk[1..], &[&sk[..], &[0u8][..]].concat()] {
            assert_eq!((c.public_from_private)(bad), Err(NcError::InvalidLength));
            assert_eq!((c.shared_secret)(bad, &g), Err(NcError::InvalidLength));
        }
        assert_eq!((c.shared_secret)(&sk, &g[1..]), Err(NcError::InvalidLength));
    }
}

#[test]
fn round_trip() {
    for c in curves() {
        for _ in 0..4 {
            let (pk_a, sk_a) = (c.keypair)().unwrap();
            let (pk_b, sk_b) = (c.keypair)().unwrap();
            assert_eq!((pk_a.len(), sk_a.len()), (c.pklen(), c.flen));
            assert!(pk_a[0] == 4 && (c.validate_public)(&pk_a) && (c.validate_public)(&pk_b));
            assert_ne!(sk_a, sk_b);
            assert_eq!((c.public_from_private)(&sk_a).unwrap(), pk_a);
            let ss = (c.shared_secret)(&sk_a, &pk_b).unwrap();
            assert_eq!(ss.len(), c.flen);
            assert_eq!(ss, (c.shared_secret)(&sk_b, &pk_a).unwrap(), "{}", c.label);
        }
    }
}

#[test]
fn keypair_rejection_sampling_and_rng_failure() {
    for c in curves() {
        let n = c.n();
        let g = (c.public_from_private)(&c.scalar(1)).unwrap();
        // c = 0 -> d = 1
        let k = queue_rng(vec![vec![0u8; c.flen]]);
        assert_eq!((c.keypair)().unwrap(), (g.clone(), c.scalar(1)));
        assert_eq!(calls(&k), 1);
        // c = n - 2 -> d = n - 1
        let mut n_minus_1 = n.clone();
        be_add(&mut n_minus_1, -1);
        let mut n_minus_2 = n_minus_1.clone();
        be_add(&mut n_minus_2, -1);
        let k = queue_rng(vec![n_minus_2]);
        let (pk, sk) = (c.keypair)().unwrap();
        assert_eq!(sk, n_minus_1);
        assert_eq!(pk, (c.public_from_private)(&n_minus_1).unwrap());
        assert_eq!(calls(&k), 1);
        // c = n - 1, n, all ones are rejected; the fourth candidate (41) gives d = 42
        let k = queue_rng(vec![
            n_minus_1.clone(),
            n.clone(),
            vec![0xFF; c.flen],
            c.scalar(41),
        ]);
        let (pk, sk) = (c.keypair)().unwrap();
        assert_eq!(sk, c.scalar(42), "{}", c.label);
        assert_eq!(pk, (c.public_from_private)(&sk).unwrap());
        assert_eq!(calls(&k), 4);
        // RNG failure at the first call, and at the second call after one rejection
        let k = queue_rng(vec![]);
        assert_eq!((c.keypair)(), Err(NcError::Rng));
        assert_eq!(calls(&k), 1);
        let k = queue_rng(vec![n.clone()]);
        assert_eq!((c.keypair)(), Err(NcError::Rng));
        assert_eq!(calls(&k), 2);
        // a generator that returns only rejected candidates: error after 64 draws
        let k = queue_rng(vec![vec![0xFF; c.flen]; 100]);
        assert_eq!((c.keypair)(), Err(NcError::Rng), "{}", c.label);
        assert_eq!(calls(&k), nc_ecdh::KEYPAIR_MAX_TRIES);
        nc_common::set_randombytes_try_hook(None);
        assert!((c.keypair)().is_ok());
    }
}
