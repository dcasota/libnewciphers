//! SLH-DSA known-answer and behaviour tests (the Rust counterpart of `tests/test_slhdsa.c`).
//!
//! 1. All NIST ACVP vectors in `tests/kat/slhdsa/` (48 keyGen, 60 sigGen, 38 sigVer). The
//!    sigGen file stores each expected signature as its length and SHA-256 digest.
//!    Vectors whose pre-hash function is weaker than the parameter set (fewer than `8n` bits
//!    of collision strength, FIPS 205 section 10.2) are expected refusals; their number per
//!    file is asserted.
//! 2. Round trips for all 12 parameter sets (reduced for the slow `s` sets, as in C).
//! 3. The pre-hash strength policy for every parameter set and every pre-hash function.

use nc_common::sha2::sha256;
use nc_common::{hex, randombytes, set_randombytes_hook, NcError};
use nc_slhdsa::Prehash;
use std::collections::HashMap;

type KeyPair = Result<(Vec<u8>, Vec<u8>), NcError>;
type Sig = Result<Vec<u8>, NcError>;
type SignInternal = fn(&[u8], &[u8], Option<&[u8]>) -> Sig;
type VerifyCtx = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;
type HashVerify = fn(&[u8], &[u8], &[u8], Prehash, &[u8]) -> bool;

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
    sign_internal: SignInternal,
    verify: fn(&[u8], &[u8], &[u8]) -> bool,
    verify_ctx: VerifyCtx,
    hash_verify: HashVerify,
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
        assert_eq!(
            (p.n, p.pklen, p.sklen, p.siglen),
            (n, 2 * n, 4 * n, sig),
            "{}",
            p.name
        );
    }
}

/// Reads a vector file: `key = value` lines, records closed by a line `end`.
fn read_records(name: &str) -> Vec<HashMap<String, String>> {
    let path = format!(
        "{}/../../tests/kat/slhdsa/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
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
        let (k, v) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("{name}: malformed line"));
        assert!(
            cur.insert(k.trim().to_string(), v.trim().to_string())
                .is_none(),
            "{name}: duplicate key"
        );
    }
    assert!(cur.is_empty(), "{name}: unterminated record");
    out
}

fn find_ps<'a>(sets: &'a [Ps; NSETS], rec: &HashMap<String, String>) -> (usize, &'a Ps) {
    let i = sets
        .iter()
        .position(|s| s.name == rec["ps"])
        .expect("unknown parameter set");
    (i, &sets[i])
}

/// All 12 pre-hash functions with their digest length in bytes (SHAKE128 / SHAKE256 with the
/// 256 / 512 output bits of FIPS 205 Algorithm 23) and the last byte of their OID.
const PREHASHES: [(Prehash, usize, u8); 12] = [
    (Prehash::Sha2_224, 28, 4),
    (Prehash::Sha2_256, 32, 1),
    (Prehash::Sha2_384, 48, 2),
    (Prehash::Sha2_512, 64, 3),
    (Prehash::Sha2_512_224, 28, 5),
    (Prehash::Sha2_512_256, 32, 6),
    (Prehash::Sha3_224, 28, 7),
    (Prehash::Sha3_256, 32, 8),
    (Prehash::Sha3_384, 48, 9),
    (Prehash::Sha3_512, 64, 10),
    (Prehash::Shake128, 32, 11),
    (Prehash::Shake256, 64, 12),
];

/// The test's own statement of the rule: a pre-hash is accepted iff its digest is at least `2n`
/// bytes (FIPS 205 section 10.2, footnote 18). The library states it as collision strength
/// (FIPS 202 Table 4) of at least `8n` bits; for these 12 functions the two are the same.
fn ph_allowed(ph: Prehash, n: usize) -> bool {
    PREHASHES.iter().find(|e| e.0 == ph).unwrap().1 >= 2 * n
}

/// PH(m) with the hash functions of `nc_common` (not the code of the HashSLH-DSA port); `None`
/// for SHA-512/224 and SHA-512/256, which `nc_common` does not offer.
fn ph_digest(ph: Prehash, m: &[u8]) -> Option<Vec<u8>> {
    use nc_common::keccak::{sha3_256, sha3_384, sha3_512, shake128, shake256, Sha3};
    use nc_common::sha2::{sha224, sha384, sha512};
    Some(match ph {
        Prehash::Sha2_224 => sha224(m).to_vec(),
        Prehash::Sha2_256 => sha256(m).to_vec(),
        Prehash::Sha2_384 => sha384(m).to_vec(),
        Prehash::Sha2_512 => sha512(m).to_vec(),
        Prehash::Sha2_512_224 | Prehash::Sha2_512_256 => return None,
        Prehash::Sha3_224 => {
            let mut h = Sha3::<144, 28>::new();
            h.update(m);
            h.finalize().to_vec()
        }
        Prehash::Sha3_256 => sha3_256(m).to_vec(),
        Prehash::Sha3_384 => sha3_384(m).to_vec(),
        Prehash::Sha3_512 => sha3_512(m).to_vec(),
        Prehash::Shake128 => {
            let mut out = vec![0u8; 32];
            shake128(m, &mut out);
            out
        }
        Prehash::Shake256 => {
            let mut out = vec![0u8; 64];
            shake256(m, &mut out);
            out
        }
    })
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
    let s: Vec<String> = sets
        .iter()
        .zip(counts)
        .map(|(p, c)| format!("{}={}", &p.name[8..], c))
        .collect();
    println!("SLH-DSA ACVP {what}: {}", s.join(" "));
}

#[test]
fn acvp_keygen() {
    let sets = sets();
    let recs = read_records("slhdsa_keygen.txt");
    let mut counts = [0usize; NSETS];
    for r in &recs {
        let (i, p) = find_ps(&sets, r);
        let (pk, sk) = (p.keypair_internal)(
            &hex::decode(&r["skseed"]),
            &hex::decode(&r["skprf"]),
            &hex::decode(&r["pkseed"]),
        )
        .unwrap();
        assert_eq!(
            pk,
            hex::decode(&r["pk"]),
            "{} keyGen tc {} pk",
            p.name,
            r["tc"]
        );
        assert_eq!(
            sk,
            hex::decode(&r["sk"]),
            "{} keyGen tc {} sk",
            p.name,
            r["tc"]
        );
        counts[i] += 1;
    }
    print_counts("keyGen", &sets, &counts);
    assert!(counts.iter().all(|&c| c == 4));
    assert_eq!(recs.len(), 48);
}

/// Runs the sigGen vectors of the parameter sets selected by `filter` and returns their number.
/// Returns the number of vectors run and how many of them were refused (pre-hash too weak).
fn run_siggen(filter: impl Fn(&Ps) -> bool) -> (usize, usize) {
    let (n, _, refused) = run_siggen_file("slhdsa_siggen.txt", 60, true, filter);
    (n, refused)
}

/// Runs the sigGen vectors of `file` (which must hold `total` records) for the parameter sets
/// selected by `filter`. `need_all`: every selected set must have at least one vector.
/// A pre-hash vector whose pre-hash is weaker than its set is an expected refusal: signing must
/// fail with `InvalidInput` before any randomness is drawn.
/// Returns the number of vectors run (refusals included), the names of the pre-hash functions
/// of the vectors that were signed, and the number of refusals.
fn run_siggen_file(
    file: &str,
    total: usize,
    need_all: bool,
    filter: impl Fn(&Ps) -> bool,
) -> (usize, std::collections::BTreeSet<String>, usize) {
    let sets = sets();
    let recs = read_records(file);
    assert_eq!(recs.len(), total);
    let mut hashes = std::collections::BTreeSet::new();
    let mut counts = [0usize; NSETS];
    let (mut n_pure, mut n_pre, mut n_int, mut n_det, mut n_hedged) = (0, 0, 0, 0, 0);
    let mut n_refused = 0;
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
        let addrnd = if det {
            None
        } else {
            Some(hex::decode(&r["addrnd"]))
        };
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
                assert!(
                    (p.verify_ctx)(&sig, &msg, &ctx, pk),
                    "{} sigGen tc {tc}: own signature rejected",
                    p.name
                );
                n_pure += 1;
                sig
            }
            "prehash" if !ph_allowed(find_ph(&r["ph"]), p.n) => {
                let ctx = hex::decode(&r["ctx"]);
                let ph = find_ph(&r["ph"]);
                let (got, calls) = with_failing_rng(0, || match &addrnd {
                    None => (p.hash_sign_det)(&msg, &ctx, ph, &sk),
                    Some(_) => (p.hash_sign)(&msg, &ctx, ph, &sk),
                });
                assert_eq!(
                    (got, calls),
                    (Err(NcError::InvalidInput), 0),
                    "{} sigGen tc {tc}: pre-hash {} too weak for the set, not refused",
                    p.name,
                    r["ph"]
                );
                n_refused += 1;
                counts[i] += 1;
                continue;
            }
            "prehash" => {
                let ctx = hex::decode(&r["ctx"]);
                let ph = find_ph(&r["ph"]);
                hashes.insert(r["ph"].clone());
                let sig = match &addrnd {
                    None => (p.hash_sign_det)(&msg, &ctx, ph, &sk),
                    Some(a) => with_rnd(a.clone(), || (p.hash_sign)(&msg, &ctx, ph, &sk)),
                }
                .unwrap();
                assert!(
                    (p.hash_verify)(&sig, &msg, &ctx, ph, pk),
                    "{} sigGen tc {tc}: own signature rejected",
                    p.name
                );
                n_pre += 1;
                sig
            }
            "internal" => {
                let sig = (p.sign_internal)(&msg, &sk, addrnd.as_deref()).unwrap();
                assert!(
                    (p.verify_internal)(&sig, &msg, pk),
                    "{} sigGen tc {tc}: own signature rejected",
                    p.name
                );
                n_int += 1;
                sig
            }
            _ => panic!("bad interface"),
        };
        assert_eq!(sig.len(), p.siglen);
        assert_eq!(
            sha256(&sig).to_vec(),
            want,
            "{} sigGen tc {tc} ({iface} det={det}) mismatch",
            p.name
        );
        counts[i] += 1;
    }
    print_counts("sigGen", &sets, &counts);
    println!(
        "  pure={n_pure} prehash={n_pre} internal={n_int} deterministic={n_det} hedged={n_hedged} \
         refused (pre-hash weaker than the set)={n_refused}"
    );
    for (p, &c) in sets.iter().zip(counts.iter()) {
        assert!(
            !need_all || !filter(p) || c > 0,
            "{}: no sigGen vectors",
            p.name
        );
    }
    (counts.iter().sum(), hashes, n_refused)
}

// slhdsa_siggen_ext.txt: all 12 pre-hash functions on the 128f sets (the three 224-bit ones are
// refused on every set), hedged / internal / pre-hash signing (deterministic and hedged) for the
// "s" sets, and a third block of pre-hash vectors that are strong enough for their set.
#[test]
fn acvp_siggen_ext_f() {
    let (n, hashes, refused) = run_siggen_file("slhdsa_siggen_ext.txt", 57, false, |p| !p.small);
    assert_eq!((n, refused), (26, 6));
    // every pre-hash function the library accepts on some set has a signed vector
    let usable: std::collections::BTreeSet<String> = [
        "SHA2-256",
        "SHA2-384",
        "SHA2-512",
        "SHA2-512/256",
        "SHA3-256",
        "SHA3-384",
        "SHA3-512",
        "SHAKE-128",
        "SHAKE-256",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(hashes, usable, "signed pre-hash functions");
}

#[test]
fn acvp_siggen_ext_sha2_s() {
    let (n, _, refused) = run_siggen_file("slhdsa_siggen_ext.txt", 57, false, |p| {
        p.small && p.name.contains("SHA2")
    });
    assert_eq!((n, refused), (15, 3));
}

#[test]
fn acvp_siggen_ext_shake_s() {
    let (n, _, refused) = run_siggen_file("slhdsa_siggen_ext.txt", 57, false, |p| {
        p.small && p.name.contains("SHAKE")
    });
    assert_eq!((n, refused), (16, 4));
}

// The sigGen file is split over several tests so that the slow `s` sets run in parallel.
#[test]
fn acvp_siggen_sha2_f() {
    assert_eq!(run_siggen(|p| !p.small && p.name.contains("SHA2")), (24, 2));
}

#[test]
fn acvp_siggen_shake_f() {
    assert_eq!(
        run_siggen(|p| !p.small && p.name.contains("SHAKE")),
        (24, 2)
    );
}

#[test]
fn acvp_siggen_sha2_s() {
    assert_eq!(run_siggen(|p| p.small && p.name.contains("SHA2")), (6, 0));
}

#[test]
fn acvp_siggen_shake_s() {
    assert_eq!(run_siggen(|p| p.small && p.name.contains("SHAKE")), (6, 0));
}

// One valid HashSLH-DSA vector (SHAKE-128s with SHA2-512/224) is refused: pre-hash too weak.
#[test]
fn acvp_sigver() {
    assert_eq!(run_sigver("slhdsa_sigver.txt", true), (38, 15, 22, 1));
}

// HashSLH-DSA with SHA2-224, SHA3-224 and SHA3-384, which slhdsa_sigver.txt does not contain.
// The five 224-bit vectors (one of them valid) are refused: pre-hash too weak.
#[test]
fn acvp_sigver_ext() {
    assert_eq!(run_sigver("slhdsa_sigver_ext.txt", false), (7, 0, 2, 5));
}

/// Runs a sigVer file; returns (records, valid, invalid, refused). A pre-hash vector whose
/// pre-hash is weaker than its set must be rejected whatever its expected result, and counts
/// only as refused.
fn run_sigver(file: &str, need_all: bool) -> (usize, usize, usize, usize) {
    let sets = sets();
    let recs = read_records(file);
    let mut counts = [0usize; NSETS];
    let (mut valid, mut invalid, mut refused) = (0, 0, 0);
    for r in &recs {
        let (i, p) = find_ps(&sets, r);
        let (pk, msg, sig) = (
            hex::decode(&r["pk"]),
            hex::decode(&r["msg"]),
            hex::decode(&r["sig"]),
        );
        assert_eq!(pk.len(), p.pklen);
        let pass = match r["pass"].as_str() {
            "1" => true,
            "0" => false,
            _ => panic!("bad pass"),
        };
        if r["if"] == "prehash" && !ph_allowed(find_ph(&r["ph"]), p.n) {
            let ph = find_ph(&r["ph"]);
            assert!(
                !(p.hash_verify)(&sig, &msg, &hex::decode(&r["ctx"]), ph, &pk),
                "{} sigVer tc {}: pre-hash {} too weak for the set, accepted",
                p.name,
                r["tc"],
                r["ph"]
            );
            refused += 1;
            counts[i] += 1;
            continue;
        }
        let got = match r["if"].as_str() {
            "pure" => (p.verify_ctx)(&sig, &msg, &hex::decode(&r["ctx"]), &pk),
            "prehash" => {
                (p.hash_verify)(&sig, &msg, &hex::decode(&r["ctx"]), find_ph(&r["ph"]), &pk)
            }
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
    println!("  valid={valid} invalid={invalid} refused (pre-hash weaker than the set)={refused}");
    assert!(!need_all || counts.iter().all(|&c| c > 0));
    (recs.len(), valid, invalid, refused)
}

fn roundtrip(p: &Ps) {
    let mut msg = [0u8; 100];
    let mut ctx = [0u8; 256];
    randombytes(&mut msg).unwrap();
    randombytes(&mut ctx).unwrap();

    let (pk, sk) = (p.keypair)().unwrap();
    assert_eq!((pk.len(), sk.len()), (p.pklen, p.sklen));
    assert_eq!(
        &sk[2 * p.n..],
        &pk[..],
        "sk must end with PK.seed || PK.root"
    );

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
    assert!(
        !(p.verify)(&sig[..p.siglen - 1], &msg, &pk),
        "short signature accepted"
    );
    let mut long = sig.clone();
    long.push(0);
    assert!(!(p.verify)(&long, &msg, &pk), "long signature accepted");
    let mut pk2 = pk.clone();
    pk2[p.pklen - 1] ^= 0x80; // PK.root
    assert!(!(p.verify)(&sig, &msg, &pk2), "modified PK.root accepted");
    assert!(!(p.verify)(&sig, &msg, &pk[1..]), "short pk accepted");
    assert!(
        !(p.verify_internal)(&sig, &msg, &pk),
        "pure signature accepted by the internal interface"
    );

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
        assert!((p.hash_verify)(
            &sig,
            &msg,
            &ctx[..5],
            Prehash::Sha2_512,
            &pk
        ));
        assert!(!(p.hash_verify)(
            &sig,
            &msg,
            &ctx[..5],
            Prehash::Sha3_512,
            &pk
        ));
        assert!(
            !(p.verify_ctx)(&sig, &msg, &ctx[..5], &pk),
            "pre-hash signature accepted as pure"
        );
        let sig = (p.hash_sign_det)(&msg, &[], Prehash::Shake256, &sk).unwrap();
        assert!((p.hash_verify)(&sig, &msg, &[], Prehash::Shake256, &pk));
        // internal interface with explicit randomness
        let sig = (p.sign_internal)(&msg, &sk, Some(&ctx[..p.n])).unwrap();
        assert!((p.verify_internal)(&sig, &msg, &pk));
        assert!(!(p.verify)(&sig, &msg, &pk));
    }

    // argument checks: oversized context, wrong lengths
    assert_eq!((p.sign_ctx)(&msg, &ctx, &sk), Err(NcError::InvalidInput));
    assert_eq!(
        (p.hash_sign)(&msg, &ctx, Prehash::Sha2_256, &sk),
        Err(NcError::InvalidInput)
    );
    assert!(!(p.verify_ctx)(&sig, &msg, &ctx, &pk));
    assert_eq!((p.sign)(&msg, &sk[1..]), Err(NcError::InvalidLength));
    assert_eq!(
        (p.sign_internal)(&msg, &sk, Some(&ctx[..p.n + 1])),
        Err(NcError::InvalidLength)
    );
    assert_eq!(
        (p.keypair_internal)(&ctx[..p.n], &ctx[..p.n - 1], &ctx[..p.n]).err(),
        Some(NcError::InvalidLength)
    );

    // The deterministic functions never call randombytes (the hook would panic).
    if !p.small {
        set_randombytes_hook(Some(Box::new(|_buf: &mut [u8]| {
            panic!("deterministic signing called randombytes")
        })));
        let d = (p.sign_ctx_det)(&msg, &ctx[..3], &sk);
        let h = (p.hash_sign_det)(&msg, &ctx[..3], Prehash::Sha3_512, &sk);
        set_randombytes_hook(None);
        assert!((p.verify_ctx)(&d.unwrap(), &msg, &ctx[..3], &pk));
        assert!((p.hash_verify)(
            &h.unwrap(),
            &msg,
            &ctx[..3],
            Prehash::Sha3_512,
            &pk
        ));
    }

    // keypair() consumes SK.seed || SK.prf || PK.seed (3n bytes) from randombytes in one call
    let seeds: Vec<u8> = (0..3 * p.n).map(|i| (5 * i + 9) as u8).collect();
    let kp = with_rnd(seeds.clone(), || (p.keypair)()).unwrap();
    assert_eq!(
        kp,
        (p.keypair_internal)(&seeds[..p.n], &seeds[p.n..2 * p.n], &seeds[2 * p.n..]).unwrap()
    );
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

/// Runs `f` with a fallible `randombytes` hook on this thread: the first `good` requests are
/// filled (deterministically, another stream for every request), every later one overwrites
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
    nc_common::set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
        let n = seen.fetch_add(1, Ordering::Relaxed);
        if n >= good {
            buf.fill(0xA5);
            return Err(NcError::Rng);
        }
        let mut x = 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(n as u64 + 1);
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

/// RNG-failure check of one randomized operation. With a working RNG `op` succeeds and makes
/// `expect_calls` requests; when request 0, 1, ... fails, `op` returns `Err(NcError::Rng)` and
/// stops at the failing request. Returns the output of the successful run.
fn check_rng_failure<T>(what: &str, expect_calls: usize, op: impl Fn() -> Result<T, NcError>) -> T {
    let (ok, calls) = with_failing_rng(usize::MAX, &op);
    let ok = ok.unwrap_or_else(|e| panic!("{what}: failed with a working RNG: {e:?}"));
    assert_eq!(
        calls, expect_calls,
        "{what}: number of randombytes requests"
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
    ok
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

/// A failing random number generator makes `keypair` and every hedged signing function return
/// `Err(NcError::Rng)` (one request each, no panic, no output); the deterministic and internal
/// functions never ask for randomness. All 12 sets for the failure itself (it comes before any
/// hashing, so an arbitrary secret key of the right length will do), the two 128f sets for the
/// complete check with real keys and signatures.
#[test]
fn rng_failure() {
    let ctx = b"rng failure";
    let msg = b"a failing RNG must fail the operation";
    for (i, p) in sets().iter().enumerate() {
        let n = p.name;
        let fake_sk = vec![0x3Cu8; p.sklen];
        let (r, calls) = with_failing_rng(0, || (p.keypair)());
        assert_eq!((r.err(), calls), (Some(NcError::Rng), 1), "{n} keypair");
        let (r, calls) = with_failing_rng(0, || (p.sign)(msg, &fake_sk));
        assert_eq!((r, calls), (Err(NcError::Rng), 1), "{n} sign");
        let (r, calls) = with_failing_rng(0, || (p.sign_ctx)(msg, ctx, &fake_sk));
        assert_eq!((r, calls), (Err(NcError::Rng), 1), "{n} sign_ctx");
        let (r, calls) =
            with_failing_rng(0, || (p.hash_sign)(msg, ctx, Prehash::Sha2_512, &fake_sk));
        assert_eq!((r, calls), (Err(NcError::Rng), 1), "{n} hash_sign");
        // a pre-hash weaker than the set is an argument error, found before the RNG is asked
        let (r, calls) =
            with_failing_rng(0, || (p.hash_sign)(msg, ctx, Prehash::Sha3_224, &fake_sk));
        assert_eq!(
            (r, calls),
            (Err(NcError::InvalidInput), 0),
            "{n} weak pre-hash"
        );
        // argument errors are found before the RNG is asked
        let (r, calls) = with_failing_rng(0, || (p.sign)(msg, &fake_sk[1..]));
        assert_eq!((r, calls), (Err(NcError::InvalidLength), 0), "{n}");
        let (r, calls) = with_failing_rng(0, || (p.sign_ctx)(msg, &[0u8; 256], &fake_sk));
        assert_eq!((r, calls), (Err(NcError::InvalidInput), 0), "{n}");

        if i != 1 && i != 7 {
            continue;
        }
        let (pk, sk) = check_rng_failure(&format!("{n} keypair"), 1, || (p.keypair)());
        assert_eq!((pk.len(), sk.len()), (p.pklen, p.sklen));
        let sig = check_rng_failure(&format!("{n} sign"), 1, || (p.sign)(msg, &sk));
        assert!((p.verify)(&sig, msg, &pk));
        let sig = check_rng_failure(&format!("{n} sign_ctx"), 1, || (p.sign_ctx)(msg, ctx, &sk));
        assert!((p.verify_ctx)(&sig, msg, ctx, &pk));
        let sig = check_rng_failure(&format!("{n} hash_sign"), 1, || {
            (p.hash_sign)(msg, ctx, Prehash::Shake256, &sk)
        });
        assert!((p.hash_verify)(&sig, msg, ctx, Prehash::Shake256, &pk));

        // deterministic and internal functions: no request at all, and the usual result
        let d = check_no_rng("sign_ctx_deterministic", || (p.sign_ctx_det)(msg, ctx, &sk)).unwrap();
        assert!(check_no_rng("verify_ctx", || (p.verify_ctx)(
            &d, msg, ctx, &pk
        )));
        let h = check_no_rng("hash_sign_deterministic", || {
            (p.hash_sign_det)(msg, ctx, Prehash::Sha2_512, &sk)
        })
        .unwrap();
        assert!((p.hash_verify)(&h, msg, ctx, Prehash::Sha2_512, &pk));
        let s = check_no_rng("sign_internal", || {
            (p.sign_internal)(msg, &sk, Some(&[7u8; 32][..p.n]))
        })
        .unwrap();
        assert!((p.verify_internal)(&s, msg, &pk));
        let s = check_no_rng("sign_internal", || (p.sign_internal)(msg, &sk, None)).unwrap();
        assert!((p.verify_internal)(&s, msg, &pk));
        let seeds = [0x21u8; 32];
        assert!(check_no_rng("keypair_internal", || (p.keypair_internal)(
            &seeds[..p.n],
            &seeds[..p.n],
            &seeds[..p.n]
        ))
        .is_ok());
    }
    // the hook is gone: the system RNG works again on this thread
    let p = &sets()[1];
    assert_ne!((p.keypair)().unwrap(), (p.keypair)().unwrap());
}

/// The pre-hash strength policy, every parameter set and every pre-hash function. Refused
/// (digest shorter than `2n` bytes): `hash_sign` and `hash_sign_deterministic` return
/// `InvalidInput` without asking the RNG; `hash_verify` returns `false` - on the `f` sets for a
/// signature that FIPS 205 Algorithm 25 without the policy accepts (made with `sign_internal`
/// over `M' = 1 || |ctx| || ctx || OID || PH(m)` built here; `verify_internal` accepts it), where
/// `nc_common` offers PH (all but SHA-512/224 and SHA-512/256); otherwise for an arbitrary
/// signature. Accepted (`f` sets): `hash_sign_deterministic`, `hash_verify`, and for the 10
/// functions with a digest here `verify_internal` of the same signature over the `M'` built here.
/// On the `s` sets the accepted combinations are left to the ACVP sigGen vectors (each `s` set
/// has a signed pre-hash vector); the rule depends on `n` only. A refusal comes before any use
/// of the key, so the `s` sets use a dummy key.
fn prehash_policy(p: &Ps) -> (usize, usize) {
    let msg: Vec<u8> = (0..50u32).map(|i| (7 * i + 3) as u8).collect();
    let ctx: Vec<u8> = (0..7u8).map(|i| 0xC0 + i).collect();
    let seeds: Vec<u8> = (0..96u32).map(|i| (11 * i + 5) as u8).collect();
    let (pk, sk) = if p.small {
        (vec![0x5Cu8; p.pklen], vec![0x5Cu8; p.sklen])
    } else {
        (p.keypair_internal)(&seeds[..p.n], &seeds[32..32 + p.n], &seeds[64..64 + p.n]).unwrap()
    };
    let (mut accepted, mut refused) = (0, 0);
    for &(ph, _, oid_last) in PREHASHES.iter() {
        let mprime = ph_digest(ph, &msg).map(|d| {
            let mut m = vec![1u8, ctx.len() as u8];
            m.extend_from_slice(&ctx);
            m.extend_from_slice(&[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02]);
            m.push(oid_last);
            m.extend_from_slice(&d);
            m
        });
        if ph_allowed(ph, p.n) {
            if p.small {
                continue;
            }
            let sig = (p.hash_sign_det)(&msg, &ctx, ph, &sk).unwrap();
            assert!(
                (p.hash_verify)(&sig, &msg, &ctx, ph, &pk),
                "{} {ph:?}",
                p.name
            );
            if let Some(m) = &mprime {
                assert!((p.verify_internal)(&sig, m, &pk), "{} {ph:?}: M'", p.name);
            }
            accepted += 1;
        } else {
            let (r, calls) = with_failing_rng(0, || (p.hash_sign)(&msg, &ctx, ph, &sk));
            assert_eq!(
                (r, calls),
                (Err(NcError::InvalidInput), 0),
                "{} {ph:?}",
                p.name
            );
            let (r, calls) = with_failing_rng(0, || (p.hash_sign_det)(&msg, &ctx, ph, &sk));
            assert_eq!(
                (r, calls),
                (Err(NcError::InvalidInput), 0),
                "{} {ph:?}",
                p.name
            );
            let sig = match (&mprime, p.small) {
                (Some(m), false) => {
                    let sig = (p.sign_internal)(m, &sk, None).unwrap();
                    assert!((p.verify_internal)(&sig, m, &pk), "{} {ph:?}: M'", p.name);
                    sig
                }
                _ => vec![0x5Au8; p.siglen],
            };
            assert!(
                !(p.hash_verify)(&sig, &msg, &ctx, ph, &pk),
                "{} {ph:?}: pre-hash too weak for the set, accepted",
                p.name
            );
            refused += 1;
        }
    }
    (accepted, refused)
}

macro_rules! prehash_policy_tests {
    ($($name:ident = $idx:expr, $want:expr);* $(;)?) => {
        $(#[test]
        fn $name() {
            assert_eq!(prehash_policy(&sets()[$idx]), $want);
        })*
    };
}

// (accepted and signed, refused): n = 16 accepts 9 of the 12, n = 24 accepts 5, n = 32 accepts 3;
// the s sets sign nothing here.
prehash_policy_tests!(
    prehash_policy_sha2_128s = 0, (0, 3);
    prehash_policy_sha2_128f = 1, (9, 3);
    prehash_policy_sha2_192s = 2, (0, 7);
    prehash_policy_sha2_192f = 3, (5, 7);
    prehash_policy_sha2_256s = 4, (0, 9);
    prehash_policy_sha2_256f = 5, (3, 9);
    prehash_policy_shake_128s = 6, (0, 3);
    prehash_policy_shake_128f = 7, (9, 3);
    prehash_policy_shake_192s = 8, (0, 7);
    prehash_policy_shake_192f = 9, (5, 7);
    prehash_policy_shake_256s = 10, (0, 9);
    prehash_policy_shake_256f = 11, (3, 9);
);
