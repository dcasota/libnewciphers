//! SLH-DSA known-answer and behaviour tests (the Rust counterpart of `tests/test_slhdsa.c`).
//!
//! 1. All NIST ACVP vectors in `tests/kat/slhdsa/` (48 keyGen, 60 sigGen, 38 sigVer). The
//!    sigGen file stores each expected signature as its length and SHA-256 digest.
//! 2. Round trips for all 12 parameter sets (reduced for the slow `s` sets, as in C).

use nc_common::sha2::sha256;
use nc_common::{hex, randombytes, set_randombytes_hook, NcError};
use nc_slhdsa::Prehash;
use std::collections::HashMap;

type KeyPair = Result<(Vec<u8>, Vec<u8>), NcError>;
type Sig = Result<Vec<u8>, NcError>;

struct Ps {
    name: &'static str,
    small: bool,
    n: usize,
    pklen: usize,
    sklen: usize,
    siglen: usize,
    keypair: fn() -> KeyPair,
    keypair_internal: fn(&[u8], &[u8], &[u8]) -> KeyPair,
    sign: fn(&[u8], &[u8]) -> Sig,
    sign_ctx: fn(&[u8], &[u8], &[u8]) -> Sig,
    sign_ctx_det: fn(&[u8], &[u8], &[u8]) -> Sig,
    hash_sign: fn(&[u8], &[u8], Prehash, &[u8]) -> Sig,
    hash_sign_det: fn(&[u8], &[u8], Prehash, &[u8]) -> Sig,
    sign_internal: fn(&[u8], &[u8], Option<&[u8]>) -> Sig,
    verify: fn(&[u8], &[u8], &[u8]) -> bool,
    verify_ctx: fn(&[u8], &[u8], &[u8], &[u8]) -> bool,
    hash_verify: fn(&[u8], &[u8], &[u8], Prehash, &[u8]) -> bool,
    verify_internal: fn(&[u8], &[u8], &[u8]) -> bool,
}

macro_rules! ps {
    ($m:ident, $name:literal, $small:expr) => {
        Ps {
            name: $name,
            small: $small,
            n: nc_slhdsa::$m::N,
            pklen: nc_slhdsa::$m::PUBLICKEYBYTES,
            sklen: nc_slhdsa::$m::SECRETKEYBYTES,
            siglen: nc_slhdsa::$m::BYTES,
            keypair: nc_slhdsa::$m::keypair,
            keypair_internal: nc_slhdsa::$m::keypair_internal,
            sign: nc_slhdsa::$m::sign,
            sign_ctx: nc_slhdsa::$m::sign_ctx,
            sign_ctx_det: nc_slhdsa::$m::sign_ctx_deterministic,
            hash_sign: nc_slhdsa::$m::hash_sign,
            hash_sign_det: nc_slhdsa::$m::hash_sign_deterministic,
            sign_internal: nc_slhdsa::$m::sign_internal,
            verify: nc_slhdsa::$m::verify,
            verify_ctx: nc_slhdsa::$m::verify_ctx,
            hash_verify: nc_slhdsa::$m::hash_verify,
            verify_internal: nc_slhdsa::$m::verify_internal,
        }
    };
}

const NSETS: usize = 12;

fn sets() -> [Ps; NSETS] {
    [
        ps!(sha2_128s, "SLH-DSA-SHA2-128s", true),
        ps!(sha2_128f, "SLH-DSA-SHA2-128f", false),
        ps!(sha2_192s, "SLH-DSA-SHA2-192s", true),
        ps!(sha2_192f, "SLH-DSA-SHA2-192f", false),
        ps!(sha2_256s, "SLH-DSA-SHA2-256s", true),
        ps!(sha2_256f, "SLH-DSA-SHA2-256f", false),
        ps!(shake_128s, "SLH-DSA-SHAKE-128s", true),
        ps!(shake_128f, "SLH-DSA-SHAKE-128f", false),
        ps!(shake_192s, "SLH-DSA-SHAKE-192s", true),
        ps!(shake_192f, "SLH-DSA-SHAKE-192f", false),
        ps!(shake_256s, "SLH-DSA-SHAKE-256s", true),
        ps!(shake_256f, "SLH-DSA-SHAKE-256f", false),
    ]
}

#[test]
fn sizes() {
    let want = [
        (16, 7856),
        (16, 17088),
        (24, 16224),
        (24, 35664),
        (32, 29792),
        (32, 49856),
    ];
    for (i, p) in sets().iter().enumerate() {
        let (n, sig) = want[i % 6];
        assert_eq!((p.n, p.pklen, p.sklen, p.siglen), (n, 2 * n, 4 * n, sig), "{}", p.name);
    }
}

/// Reads a vector file: `key = value` lines, records closed by a line `end`.
fn read_records(name: &str) -> Vec<HashMap<String, String>> {
    let path = format!("{}/../../tests/kat/slhdsa/{}", env!("CARGO_MANIFEST_DIR"), name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    let mut out = Vec::new();
    let mut cur = HashMap::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "end" {
            assert!(!cur.is_empty(), "{name}: empty record");
            out.push(std::mem::take(&mut cur));
            continue;
        }
        let (k, v) = line.split_once('=').unwrap_or_else(|| panic!("{name}: malformed line"));
        assert!(cur.insert(k.trim().to_string(), v.trim().to_string()).is_none(), "{name}: duplicate key");
    }
    assert!(cur.is_empty(), "{name}: unterminated record");
    out
}

fn find_ps<'a>(sets: &'a [Ps; NSETS], rec: &HashMap<String, String>) -> (usize, &'a Ps) {
    let i = sets.iter().position(|s| s.name == rec["ps"]).expect("unknown parameter set");
    (i, &sets[i])
}

fn find_ph(name: &str) -> Prehash {
    match name {
        "SHA2-224" => Prehash::Sha2_224,
        "SHA2-256" => Prehash::Sha2_256,
        "SHA2-384" => Prehash::Sha2_384,
        "SHA2-512" => Prehash::Sha2_512,
        "SHA2-512/224" => Prehash::Sha2_512_224,
        "SHA2-512/256" => Prehash::Sha2_512_256,
        "SHA3-224" => Prehash::Sha3_224,
        "SHA3-256" => Prehash::Sha3_256,
        "SHA3-384" => Prehash::Sha3_384,
        "SHA3-512" => Prehash::Sha3_512,
        "SHAKE-128" => Prehash::Shake128,
        "SHAKE-256" => Prehash::Shake256,
        _ => panic!("unknown pre-hash function {name}"),
    }
}

/// Makes `randombytes` on this thread return `rnd` (exactly that many bytes) while `f` runs.
fn with_rnd<T>(rnd: Vec<u8>, f: impl FnOnce() -> T) -> T {
    set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
        assert_eq!(buf.len(), rnd.len(), "unexpected randombytes request size");
        buf.copy_from_slice(&rnd);
    })));
    let r = f();
    set_randombytes_hook(None);
    r
}

fn print_counts(what: &str, sets: &[Ps; NSETS], counts: &[usize; NSETS]) {
    let s: Vec<String> = sets.iter().zip(counts).map(|(p, c)| format!("{}={}", &p.name[8..], c)).collect();
    println!("SLH-DSA ACVP {what}: {}", s.join(" "));
}

#[test]
fn acvp_keygen() {
    let sets = sets();
    let recs = read_records("slhdsa_keygen.txt");
    let mut counts = [0usize; NSETS];
    for r in &recs {
        let (i, p) = find_ps(&sets, r);
        let (pk, sk) =
            (p.keypair_internal)(&hex::decode(&r["skseed"]), &hex::decode(&r["skprf"]), &hex::decode(&r["pkseed"]))
                .unwrap();
        assert_eq!(pk, hex::decode(&r["pk"]), "{} keyGen tc {} pk", p.name, r["tc"]);
        assert_eq!(sk, hex::decode(&r["sk"]), "{} keyGen tc {} sk", p.name, r["tc"]);
        counts[i] += 1;
    }
    print_counts("keyGen", &sets, &counts);
    assert!(counts.iter().all(|&c| c == 4));
    assert_eq!(recs.len(), 48);
}

/// Runs the sigGen vectors of the parameter sets selected by `filter` and returns their number.
fn run_siggen(filter: impl Fn(&Ps) -> bool) -> usize {
    let sets = sets();
    let recs = read_records("slhdsa_siggen.txt");
    assert_eq!(recs.len(), 60);
    let mut counts = [0usize; NSETS];
    let (mut n_pure, mut n_pre, mut n_int, mut n_det, mut n_hedged) = (0, 0, 0, 0, 0);
    for r in &recs {
        let (i, p) = find_ps(&sets, r);
        if !filter(p) {
            continue;
        }
        let tc = &r["tc"];
        let (sk, msg) = (hex::decode(&r["sk"]), hex::decode(&r["msg"]));
        assert_eq!(sk.len(), p.sklen);
        assert_eq!(r["siglen"].parse::<usize>().unwrap(), p.siglen);
        let want = hex::decode(&r["sigsha256"]);
        let det = match r["det"].as_str() {
            "1" => true,
            "0" => false,
            _ => panic!("bad det"),
        };
        let addrnd = if det { None } else { Some(hex::decode(&r["addrnd"])) };
        if let Some(a) = &addrnd {
            assert_eq!(a.len(), p.n);
            n_hedged += 1;
        } else {
            n_det += 1;
        }
        let pk = &sk[2 * p.n..];
        let iface = r["if"].as_str();
        let sig = match iface {
            "pure" => {
                let ctx = hex::decode(&r["ctx"]);
                // hedged external signing draws opt_rand from randombytes
                let sig = match &addrnd {
                    None => (p.sign_ctx_det)(&msg, &ctx, &sk),
                    Some(a) => with_rnd(a.clone(), || (p.sign_ctx)(&msg, &ctx, &sk)),
                }
                .unwrap();
                assert!((p.verify_ctx)(&sig, &msg, &ctx, pk), "{} sigGen tc {tc}: own signature rejected", p.name);
                n_pure += 1;
                sig
            }
            "prehash" => {
                let ctx = hex::decode(&r["ctx"]);
                let ph = find_ph(&r["ph"]);
                let sig = match &addrnd {
                    None => (p.hash_sign_det)(&msg, &ctx, ph, &sk),
                    Some(a) => with_rnd(a.clone(), || (p.hash_sign)(&msg, &ctx, ph, &sk)),
                }
                .unwrap();
                assert!((p.hash_verify)(&sig, &msg, &ctx, ph, pk), "{} sigGen tc {tc}: own signature rejected", p.name);
                n_pre += 1;
                sig
            }
            "internal" => {
                let sig = (p.sign_internal)(&msg, &sk, addrnd.as_deref()).unwrap();
                assert!((p.verify_internal)(&sig, &msg, pk), "{} sigGen tc {tc}: own signature rejected", p.name);
                n_int += 1;
                sig
            }
            _ => panic!("bad interface"),
        };
        assert_eq!(sig.len(), p.siglen);
        assert_eq!(sha256(&sig).to_vec(), want, "{} sigGen tc {tc} ({iface} det={det}) mismatch", p.name);
        counts[i] += 1;
    }
    print_counts("sigGen", &sets, &counts);
    println!("  pure={n_pure} prehash={n_pre} internal={n_int} deterministic={n_det} hedged={n_hedged}");
    for (p, &c) in sets.iter().zip(counts.iter()) {
        assert!(!filter(p) || c > 0, "{}: no sigGen vectors", p.name);
    }
    counts.iter().sum()
}

// The sigGen file is split over several tests so that the slow `s` sets run in parallel.
#[test]
fn acvp_siggen_sha2_f() {
    assert_eq!(run_siggen(|p| !p.small && p.name.contains("SHA2")), 24);
}

#[test]
fn acvp_siggen_shake_f() {
    assert_eq!(run_siggen(|p| !p.small && p.name.contains("SHAKE")), 24);
}

#[test]
fn acvp_siggen_sha2_s() {
    assert_eq!(run_siggen(|p| p.small && p.name.contains("SHA2")), 6);
}

#[test]
fn acvp_siggen_shake_s() {
    assert_eq!(run_siggen(|p| p.small && p.name.contains("SHAKE")), 6);
}

#[test]
fn acvp_sigver() {
    let sets = sets();
    let recs = read_records("slhdsa_sigver.txt");
    let mut counts = [0usize; NSETS];
    let (mut valid, mut invalid) = (0, 0);
    for r in &recs {
        let (i, p) = find_ps(&sets, r);
        let (pk, msg, sig) = (hex::decode(&r["pk"]), hex::decode(&r["msg"]), hex::decode(&r["sig"]));
        assert_eq!(pk.len(), p.pklen);
        let pass = match r["pass"].as_str() {
            "1" => true,
            "0" => false,
            _ => panic!("bad pass"),
        };
        let got = match r["if"].as_str() {
            "pure" => (p.verify_ctx)(&sig, &msg, &hex::decode(&r["ctx"]), &pk),
            "prehash" => (p.hash_verify)(&sig, &msg, &hex::decode(&r["ctx"]), find_ph(&r["ph"]), &pk),
            "internal" => (p.verify_internal)(&sig, &msg, &pk),
            _ => panic!("bad interface"),
        };
        assert_eq!(got, pass, "{} sigVer tc {} ({})", p.name, r["tc"], r["if"]);
        if pass {
            valid += 1;
        } else {
            invalid += 1;
        }
        counts[i] += 1;
    }
    print_counts("sigVer", &sets, &counts);
    println!("  valid={valid} invalid={invalid}");
    assert!(counts.iter().all(|&c| c > 0));
    assert_eq!((recs.len(), valid, invalid), (38, 16, 22));
}

fn roundtrip(p: &Ps) {
    let mut msg = [0u8; 100];
    let mut ctx = [0u8; 256];
    randombytes(&mut msg).unwrap();
    randombytes(&mut ctx).unwrap();

    let (pk, sk) = (p.keypair)().unwrap();
    assert_eq!((pk.len(), sk.len()), (p.pklen, p.sklen));
    assert_eq!(&sk[2 * p.n..], &pk[..], "sk must end with PK.seed || PK.root");

    // pure, empty context (hedged)
    let mut sig = (p.sign)(&msg, &sk).unwrap();
    assert_eq!(sig.len(), p.siglen);
    assert!((p.verify)(&sig, &msg, &pk), "{} verify", p.name);
    assert!((p.verify_ctx)(&sig, &msg, &[], &pk));
    let mut m2 = msg;
    m2[3] ^= 1;
    assert!(!(p.verify)(&sig, &m2, &pk), "modified message accepted");
    sig[p.siglen / 2] ^= 0x10;
    assert!(!(p.verify)(&sig, &msg, &pk), "modified signature accepted");
    sig[p.siglen / 2] ^= 0x10;
    sig[0] ^= 0x01; // randomizer R
    assert!(!(p.verify)(&sig, &msg, &pk), "modified R accepted");
    sig[0] ^= 0x01;
    assert!(!(p.verify)(&sig[..p.siglen - 1], &msg, &pk), "short signature accepted");
    let mut long = sig.clone();
    long.push(0);
    assert!(!(p.verify)(&long, &msg, &pk), "long signature accepted");
    let mut pk2 = pk.clone();
    pk2[p.pklen - 1] ^= 0x80; // PK.root
    assert!(!(p.verify)(&sig, &msg, &pk2), "modified PK.root accepted");
    assert!(!(p.verify)(&sig, &msg, &pk[1..]), "short pk accepted");
    assert!(!(p.verify_internal)(&sig, &msg, &pk), "pure signature accepted by the internal interface");

    // empty message
    let sig = (p.sign)(&[], &sk).unwrap();
    assert!((p.verify)(&sig, &[], &pk));

    if !p.small {
        // context strings
        let sig = (p.sign_ctx)(&msg, &ctx[..255], &sk).unwrap();
        assert!((p.verify_ctx)(&sig, &msg, &ctx[..255], &pk));
        assert!(!(p.verify_ctx)(&sig, &msg, &ctx[..254], &pk));
        assert!(!(p.verify)(&sig, &msg, &pk));
        let mut c2 = ctx;
        c2[7] ^= 2;
        assert!(!(p.verify_ctx)(&sig, &msg, &c2[..255], &pk));
        // deterministic: reproducible; hedged: differs
        let d1 = (p.sign_ctx_det)(&msg, &ctx[..10], &sk).unwrap();
        let d2 = (p.sign_ctx_det)(&msg, &ctx[..10], &sk).unwrap();
        assert_eq!(d1, d2);
        assert!((p.verify_ctx)(&d1, &msg, &ctx[..10], &pk));
        let h = (p.sign_ctx)(&msg, &ctx[..10], &sk).unwrap();
        assert_ne!(d1, h);
        assert!((p.verify_ctx)(&h, &msg, &ctx[..10], &pk));
        // pre-hash
        let sig = (p.hash_sign)(&msg, &ctx[..5], Prehash::Sha2_512, &sk).unwrap();
        assert!((p.hash_verify)(&sig, &msg, &ctx[..5], Prehash::Sha2_512, &pk));
        assert!(!(p.hash_verify)(&sig, &msg, &ctx[..5], Prehash::Sha3_512, &pk));
        assert!(!(p.verify_ctx)(&sig, &msg, &ctx[..5], &pk), "pre-hash signature accepted as pure");
        let sig = (p.hash_sign_det)(&msg, &[], Prehash::Shake128, &sk).unwrap();
        assert!((p.hash_verify)(&sig, &msg, &[], Prehash::Shake128, &pk));
        // internal interface with explicit randomness
        let sig = (p.sign_internal)(&msg, &sk, Some(&ctx[..p.n])).unwrap();
        assert!((p.verify_internal)(&sig, &msg, &pk));
        assert!(!(p.verify)(&sig, &msg, &pk));
    }

    // argument checks: oversized context, wrong lengths
    assert_eq!((p.sign_ctx)(&msg, &ctx, &sk), Err(NcError::InvalidInput));
    assert_eq!((p.hash_sign)(&msg, &ctx, Prehash::Sha2_256, &sk), Err(NcError::InvalidInput));
    assert!(!(p.verify_ctx)(&sig, &msg, &ctx, &pk));
    assert_eq!((p.sign)(&msg, &sk[1..]), Err(NcError::InvalidLength));
    assert_eq!((p.sign_internal)(&msg, &sk, Some(&ctx[..p.n + 1])), Err(NcError::InvalidLength));
    assert_eq!((p.keypair_internal)(&ctx[..p.n], &ctx[..p.n - 1], &ctx[..p.n]).err(), Some(NcError::InvalidLength));

    // keypair() consumes SK.seed || SK.prf || PK.seed (3n bytes) from randombytes in one call
    let seeds: Vec<u8> = (0..3 * p.n).map(|i| (5 * i + 9) as u8).collect();
    let kp = with_rnd(seeds.clone(), || (p.keypair)()).unwrap();
    assert_eq!(kp, (p.keypair_internal)(&seeds[..p.n], &seeds[p.n..2 * p.n], &seeds[2 * p.n..]).unwrap());
}

macro_rules! roundtrip_tests {
    ($($name:ident = $idx:expr),* $(,)?) => {
        $(#[test]
        fn $name() {
            roundtrip(&sets()[$idx]);
        })*
    };
}

roundtrip_tests!(
    roundtrip_sha2_128s = 0,
    roundtrip_sha2_128f = 1,
    roundtrip_sha2_192s = 2,
    roundtrip_sha2_192f = 3,
    roundtrip_sha2_256s = 4,
    roundtrip_sha2_256f = 5,
    roundtrip_shake_128s = 6,
    roundtrip_shake_128f = 7,
    roundtrip_shake_192s = 8,
    roundtrip_shake_192f = 9,
    roundtrip_shake_256s = 10,
    roundtrip_shake_256f = 11,
);
