//! ML-DSA known-answer and behaviour tests (the Rust counterpart of `tests/test_mldsa.c`).
//!
//! 1. All NIST ACVP vectors in `tests/kat/mldsa/` (12 keyGen, 42 sigGen, 30 sigVer).
//! 2. Round trips, tamper rejection, context handling, wrong lengths, hedged signing.

use nc_common::{hex, randombytes, set_randombytes_hook, NcError};
use std::collections::HashMap;

type KeyPair = Result<(Vec<u8>, Vec<u8>), NcError>;
type Sig = Result<Vec<u8>, NcError>;

struct Ps {
    name: &'static str,
    id: &'static str,
    pklen: usize,
    sklen: usize,
    siglen: usize,
    keypair: fn() -> KeyPair,
    keypair_internal: fn(&[u8; 32]) -> KeyPair,
    sign: fn(&[u8], &[u8]) -> Sig,
    sign_ctx: fn(&[u8], &[u8], &[u8]) -> Sig,
    sign_internal: fn(&[u8], &[u8; 32], &[u8]) -> Sig,
    verify: fn(&[u8], &[u8], &[u8]) -> bool,
    verify_ctx: fn(&[u8], &[u8], &[u8], &[u8]) -> bool,
    verify_internal: fn(&[u8], &[u8], &[u8]) -> bool,
}

macro_rules! ps {
    ($m:ident, $name:literal, $id:literal) => {
        Ps {
            name: $name,
            id: $id,
            pklen: nc_mldsa::$m::PUBLICKEYBYTES,
            sklen: nc_mldsa::$m::SECRETKEYBYTES,
            siglen: nc_mldsa::$m::BYTES,
            keypair: nc_mldsa::$m::keypair,
            keypair_internal: nc_mldsa::$m::keypair_internal,
            sign: nc_mldsa::$m::sign,
            sign_ctx: nc_mldsa::$m::sign_ctx,
            sign_internal: nc_mldsa::$m::sign_internal,
            verify: nc_mldsa::$m::verify,
            verify_ctx: nc_mldsa::$m::verify_ctx,
            verify_internal: nc_mldsa::$m::verify_internal,
        }
    };
}

fn sets() -> [Ps; 3] {
    [
        ps!(mldsa_44, "ML-DSA-44", "44"),
        ps!(mldsa_65, "ML-DSA-65", "65"),
        ps!(mldsa_87, "ML-DSA-87", "87"),
    ]
}

#[test]
fn sizes() {
    let s = sets();
    assert_eq!((s[0].pklen, s[0].sklen, s[0].siglen), (1312, 2560, 2420));
    assert_eq!((s[1].pklen, s[1].sklen, s[1].siglen), (1952, 4032, 3309));
    assert_eq!((s[2].pklen, s[2].sklen, s[2].siglen), (2592, 4896, 4627));
}

/// Reads a vector file: `key = value` lines, records closed by a line `end`.
fn read_records(name: &str) -> Vec<HashMap<String, String>> {
    let path = format!("{}/../../tests/kat/mldsa/{}", env!("CARGO_MANIFEST_DIR"), name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    let mut out = Vec::new();
    let mut cur = HashMap::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "end" {
            out.push(std::mem::take(&mut cur));
            continue;
        }
        let (k, v) = line.split_once('=').unwrap_or_else(|| panic!("{name}: malformed line"));
        assert!(cur.insert(k.trim().to_string(), v.trim().to_string()).is_none(), "{name}: duplicate key");
    }
    assert!(cur.is_empty(), "{name}: unterminated record");
    out
}

fn find_ps<'a>(sets: &'a [Ps; 3], rec: &HashMap<String, String>) -> (usize, &'a Ps) {
    let i = sets.iter().position(|s| s.id == rec["ps"]).expect("unknown parameter set");
    (i, &sets[i])
}

/// Makes `randombytes` on this thread return `rnd` (and nothing else) while `f` runs.
fn with_rnd<T>(rnd: [u8; 32], f: impl FnOnce() -> T) -> T {
    set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
        assert_eq!(buf.len(), 32, "sign must draw exactly 32 bytes");
        buf.copy_from_slice(&rnd);
    })));
    let r = f();
    set_randombytes_hook(None);
    r
}

#[test]
fn acvp_keygen() {
    let sets = sets();
    let recs = read_records("mldsa_keygen.txt");
    let mut counts = [0usize; 3];
    for r in &recs {
        let (i, p) = find_ps(&sets, r);
        let seed: [u8; 32] = hex::decode(&r["seed"]).try_into().expect("32-byte seed");
        let (pk, sk) = (p.keypair_internal)(&seed).unwrap();
        assert_eq!(pk, hex::decode(&r["pk"]), "{} keyGen tc {} pk", p.name, r["tcId"]);
        assert_eq!(sk, hex::decode(&r["sk"]), "{} keyGen tc {} sk", p.name, r["tcId"]);
        counts[i] += 1;
    }
    println!("ML-DSA ACVP keyGen: 44={} 65={} 87={}", counts[0], counts[1], counts[2]);
    assert!(counts.iter().all(|&c| c > 0));
    assert_eq!(recs.len(), 12);
}

#[test]
fn acvp_siggen() {
    let sets = sets();
    let recs = read_records("mldsa_siggen.txt");
    let mut counts = [0usize; 3];
    let (mut n_ext, mut n_int, mut n_det, mut n_hedged) = (0, 0, 0, 0);
    for r in &recs {
        let (i, p) = find_ps(&sets, r);
        let tc = &r["tcId"];
        let (msg, pk, sk, want) =
            (hex::decode(&r["msg"]), hex::decode(&r["pk"]), hex::decode(&r["sk"]), hex::decode(&r["sig"]));
        assert_eq!((pk.len(), sk.len(), want.len()), (p.pklen, p.sklen, p.siglen));
        // rnd = 0^32 for the deterministic variant (FIPS 204 Algorithm 2 line 7)
        let det = match r["det"].as_str() {
            "1" => true,
            "0" => false,
            _ => panic!("bad det"),
        };
        assert_eq!(det, !r.contains_key("rnd"));
        let rnd: [u8; 32] = if det { [0u8; 32] } else { hex::decode(&r["rnd"]).try_into().unwrap() };
        if det {
            n_det += 1;
        } else {
            n_hedged += 1;
        }
        match r["iface"].as_str() {
            "external" => {
                let ctx = hex::decode(&r["ctx"]);
                // public hedged API with the vector's rnd delivered through randombytes
                let sig = with_rnd(rnd, || (p.sign_ctx)(&msg, &ctx, &sk)).unwrap();
                assert_eq!(sig, want, "{} sigGen tc {tc} (sign_ctx)", p.name);
                if ctx.is_empty() {
                    let sig = with_rnd(rnd, || (p.sign)(&msg, &sk)).unwrap();
                    assert_eq!(sig, want, "{} sigGen tc {tc} (sign)", p.name);
                    assert!((p.verify)(&sig, &msg, &pk));
                }
                assert!((p.verify_ctx)(&sig, &msg, &ctx, &pk), "{} sigGen tc {tc} verify", p.name);
                // the same through the internal interface on M' = 0 || |ctx| || ctx || M
                let mut mprime = vec![0u8, ctx.len() as u8];
                mprime.extend_from_slice(&ctx);
                mprime.extend_from_slice(&msg);
                let sig = (p.sign_internal)(&mprime, &rnd, &sk).unwrap();
                assert_eq!(sig, want, "{} sigGen tc {tc} (sign_internal on M')", p.name);
                assert!((p.verify_internal)(&sig, &mprime, &pk));
                n_ext += 1;
            }
            "internal" => {
                assert!(!r.contains_key("ctx"));
                let sig = (p.sign_internal)(&msg, &rnd, &sk).unwrap();
                assert_eq!(sig, want, "{} sigGen tc {tc} (sign_internal)", p.name);
                assert!((p.verify_internal)(&sig, &msg, &pk));
                n_int += 1;
            }
            _ => panic!("bad iface"),
        }
        counts[i] += 1;
    }
    println!(
        "ML-DSA ACVP sigGen: 44={} 65={} 87={} (external={n_ext} internal={n_int} deterministic={n_det} hedged={n_hedged})",
        counts[0], counts[1], counts[2]
    );
    assert!(counts.iter().all(|&c| c > 0) && n_ext > 0 && n_int > 0 && n_det > 0 && n_hedged > 0);
    assert_eq!(recs.len(), 42);
}

#[test]
fn acvp_sigver() {
    let sets = sets();
    let recs = read_records("mldsa_sigver.txt");
    let mut counts = [0usize; 3];
    let (mut valid, mut invalid) = (0, 0);
    for r in &recs {
        let (i, p) = find_ps(&sets, r);
        let (msg, pk, sig) = (hex::decode(&r["msg"]), hex::decode(&r["pk"]), hex::decode(&r["sig"]));
        let pass = match r["pass"].as_str() {
            "1" => true,
            "0" => false,
            _ => panic!("bad pass"),
        };
        let got = match r["iface"].as_str() {
            "external" => (p.verify_ctx)(&sig, &msg, &hex::decode(&r["ctx"]), &pk),
            "internal" => (p.verify_internal)(&sig, &msg, &pk),
            _ => panic!("bad iface"),
        };
        assert_eq!(got, pass, "{} sigVer tc {} ({})", p.name, r["tcId"], r["reason"]);
        if pass {
            valid += 1;
        } else {
            invalid += 1;
        }
        counts[i] += 1;
    }
    println!(
        "ML-DSA ACVP sigVer: 44={} 65={} 87={} (valid={valid} invalid={invalid})",
        counts[0], counts[1], counts[2]
    );
    assert!(counts.iter().all(|&c| c > 0));
    assert_eq!((recs.len(), valid, invalid), (30, 6, 24));
}

fn roundtrip(p: &Ps) {
    let mut ctx = [0u8; 256];
    for (i, b) in ctx.iter_mut().enumerate() {
        *b = (i * 7 + 1) as u8;
    }
    let mut msg = [0u8; 64];
    let (mut pk, mut sk) = (Vec::new(), Vec::new());
    for i in 0..4usize {
        let mlen = (i * 21) % msg.len();
        let ctxlen = i * 85; // 0..255
        randombytes(&mut msg).unwrap();
        (pk, sk) = (p.keypair)().unwrap();
        assert_eq!((pk.len(), sk.len()), (p.pklen, p.sklen));
        let m = &msg[..mlen];

        // empty-context API
        let mut sig = (p.sign)(m, &sk).unwrap();
        assert_eq!(sig.len(), p.siglen);
        assert!((p.verify)(&sig, m, &pk), "{} verify", p.name);
        assert!((p.verify_ctx)(&sig, m, &[], &pk));
        assert!(!(p.verify_ctx)(&sig, m, &ctx[..1], &pk), "other ctx accepted");
        if mlen > 0 {
            let mut m2 = m.to_vec();
            m2[mlen - 1] ^= 1;
            assert!(!(p.verify)(&sig, &m2, &pk), "modified message accepted");
        }
        assert!(!(p.verify)(&sig, &msg[..mlen + 1], &pk), "longer message accepted");
        let pos = i * 97 % p.siglen;
        sig[pos] ^= 0x04;
        assert!(!(p.verify)(&sig, m, &pk), "modified signature accepted");
        sig[pos] ^= 0x04;
        sig[p.siglen - 1] ^= 0x80; // hint area
        assert!(!(p.verify)(&sig, m, &pk), "modified hint accepted");
        sig[p.siglen - 1] ^= 0x80;
        assert!(!(p.verify)(&sig[..p.siglen - 1], m, &pk), "short signature accepted");
        let mut long = sig.clone();
        long.push(0);
        assert!(!(p.verify)(&long, m, &pk), "long signature accepted");
        let mut pk2 = pk.clone();
        pk2[5] ^= 1;
        assert!(!(p.verify)(&sig, m, &pk2), "modified pk accepted");
        assert!(!(p.verify)(&sig, m, &pk[1..]), "short pk accepted");

        // context API
        let c = &ctx[..ctxlen];
        let sig = (p.sign_ctx)(m, c, &sk).unwrap();
        assert_eq!(sig.len(), p.siglen);
        assert!((p.verify_ctx)(&sig, m, c, &pk));
        if ctxlen > 0 {
            assert!(!(p.verify)(&sig, m, &pk), "dropped ctx accepted");
            let mut c2 = c.to_vec();
            c2[0] ^= 1;
            assert!(!(p.verify_ctx)(&sig, m, &c2, &pk), "modified ctx accepted");
            assert!(!(p.verify_ctx)(&sig, m, &c[..ctxlen - 1], &pk), "shortened ctx accepted");
        }
    }

    // hedged signing: two signatures of the same message differ, both verify
    let s1 = (p.sign)(&msg[..10], &sk).unwrap();
    let s2 = (p.sign)(&msg[..10], &sk).unwrap();
    assert_ne!(s1, s2);
    assert!((p.verify)(&s1, &msg[..10], &pk) && (p.verify)(&s2, &msg[..10], &pk));

    // deterministic variant: same rnd, same signature
    let d1 = (p.sign_internal)(&msg[..10], &[0u8; 32], &sk).unwrap();
    let d2 = (p.sign_internal)(&msg[..10], &[0u8; 32], &sk).unwrap();
    assert_eq!(d1, d2);

    // context longer than 255 bytes: error on sign, false on verify
    assert_eq!((p.sign_ctx)(&msg[..8], &ctx, &sk), Err(NcError::InvalidInput));
    let sig = (p.sign)(&msg[..8], &sk).unwrap();
    assert!(!(p.verify_ctx)(&sig, &msg[..8], &ctx, &pk));

    // wrong secret-key length
    assert_eq!((p.sign)(&msg[..8], &sk[1..]), Err(NcError::InvalidLength));
    assert_eq!((p.sign_ctx)(&msg[..8], &ctx[..3], &[]), Err(NcError::InvalidLength));
    assert_eq!((p.sign_internal)(&msg[..8], &[0u8; 32], &sk[..sk.len() - 1]), Err(NcError::InvalidLength));

    // keypair() consumes exactly the 32-byte seed xi from randombytes
    let xi = [0x42u8; 32];
    let kp = with_rnd(xi, || (p.keypair)()).unwrap();
    assert_eq!(kp, (p.keypair_internal)(&xi).unwrap());
}

#[test]
fn roundtrip_44() {
    roundtrip(&sets()[0]);
}

#[test]
fn roundtrip_65() {
    roundtrip(&sets()[1]);
}

#[test]
fn roundtrip_87() {
    roundtrip(&sets()[2]);
}
