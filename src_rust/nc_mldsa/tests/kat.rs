//! ML-DSA known-answer and behaviour tests (the Rust counterpart of `tests/test_mldsa.c`).
//!
//! 1. All NIST ACVP vectors in `tests/kat/mldsa/`: 12 keyGen, 42 sigGen and 30 sigVer for the
//!    pure and internal interfaces, plus 66 sigGen and 78 sigVer for HashML-DSA (preHash, all
//!    12 hash functions) and externalMu.
//! 2. Round trips, tamper rejection, context handling, wrong lengths, hedged and deterministic
//!    signing, HashML-DSA, external mu, `pk_from_sk`.

use nc_common::{hex, randombytes, set_randombytes_hook, NcError};
use nc_mldsa::Prehash;
use std::collections::HashMap;

type KeyPair = Result<(Vec<u8>, Vec<u8>), NcError>;
type Sig = Result<Vec<u8>, NcError>;
type Mu = Result<[u8; 64], NcError>;
type VerifyCtx = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;
type HashVerify = fn(&[u8], &[u8], &[u8], Prehash, &[u8]) -> bool;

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
    verify_ctx: VerifyCtx,
    verify_internal: fn(&[u8], &[u8], &[u8]) -> bool,
    sign_ctx_det: fn(&[u8], &[u8], &[u8]) -> Sig,
    hash_sign: fn(&[u8], &[u8], Prehash, &[u8]) -> Sig,
    hash_sign_det: fn(&[u8], &[u8], Prehash, &[u8]) -> Sig,
    hash_verify: HashVerify,
    compute_mu: fn(&[u8], &[u8], &[u8]) -> Mu,
    sign_extmu: fn(&[u8; 64], &[u8]) -> Sig,
    sign_extmu_det: fn(&[u8; 64], &[u8]) -> Sig,
    verify_extmu: fn(&[u8], &[u8; 64], &[u8]) -> bool,
    pk_from_sk: fn(&[u8]) -> Result<Vec<u8>, NcError>,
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
            sign_ctx_det: nc_mldsa::$m::sign_ctx_deterministic,
            hash_sign: nc_mldsa::$m::hash_sign_digest,
            hash_sign_det: nc_mldsa::$m::hash_sign_digest_deterministic,
            hash_verify: nc_mldsa::$m::hash_verify_digest,
            compute_mu: nc_mldsa::$m::compute_mu,
            sign_extmu: nc_mldsa::$m::sign_extmu,
            sign_extmu_det: nc_mldsa::$m::sign_extmu_deterministic,
            verify_extmu: nc_mldsa::$m::verify_extmu,
            pk_from_sk: nc_mldsa::$m::pk_from_sk,
        }
    };
}

impl Ps {
    /// Length of the packed t0 at the end of the secret key (416 bytes per row).
    fn sklen_t0(&self) -> usize {
        416 * (self.pklen - 32) / 320
    }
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
    let path = format!(
        "{}/../../tests/kat/mldsa/{}",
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

fn find_ps<'a>(sets: &'a [Ps; 3], rec: &HashMap<String, String>) -> (usize, &'a Ps) {
    let i = sets
        .iter()
        .position(|s| s.id == rec["ps"])
        .expect("unknown parameter set");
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

/// Runs `f` with a `randombytes` hook that panics: the deterministic functions must not draw
/// randomness. (`rng_failure` below repeats the check with a hook that reports an error.)
fn without_rng<T>(f: impl FnOnce() -> T) -> T {
    set_randombytes_hook(Some(Box::new(|_buf: &mut [u8]| {
        panic!("a deterministic function called randombytes");
    })));
    let r = f();
    set_randombytes_hook(None);
    r
}

/// ACVP `hashAlg` name -> pre-hash identifier.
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
        other => panic!("unknown hashAlg {other}"),
    }
}

/// Digests of the pre-hash functions that `nc_common` implements, to cross-check the `ph`
/// field the vector converter added (the other functions are covered by the Python port's
/// test, which recomputes every digest with `hashlib`).
fn independent_digest(alg: Prehash, msg: &[u8]) -> Option<Vec<u8>> {
    use nc_common::keccak;
    Some(match alg {
        Prehash::Sha2_256 => nc_common::sha2::sha256(msg).to_vec(),
        Prehash::Sha2_512 => nc_common::sha2::sha512(msg).to_vec(),
        Prehash::Sha3_256 => keccak::sha3_256(msg).to_vec(),
        Prehash::Sha3_384 => keccak::sha3_384(msg).to_vec(),
        Prehash::Sha3_512 => keccak::sha3_512(msg).to_vec(),
        Prehash::Shake128 => {
            let mut out = vec![0u8; 32];
            keccak::shake128(msg, &mut out);
            out
        }
        Prehash::Shake256 => {
            let mut out = vec![0u8; 64];
            keccak::shake256(msg, &mut out);
            out
        }
        _ => return None,
    })
}

#[test]
fn acvp_siggen_prehash_extmu() {
    let sets = sets();
    let recs = read_records("mldsa_siggen_ext.txt");
    let mut counts = [0usize; 3];
    let (mut n_ph, mut n_mu, mut n_det, mut n_hedged) = (0, 0, 0, 0);
    let mut hashes = std::collections::HashSet::new();
    for r in &recs {
        let (i, p) = find_ps(&sets, r);
        let tc = &r["tcId"];
        let (sk, want) = (hex::decode(&r["sk"]), hex::decode(&r["sig"]));
        assert_eq!((sk.len(), want.len()), (p.sklen, p.siglen));
        let det = match r["det"].as_str() {
            "1" => true,
            "0" => false,
            _ => panic!("bad det"),
        };
        assert_eq!(det, !r.contains_key("rnd"));
        // the vectors carry no pk: recover (and validate) it from the ACVP secret key
        let pk = (p.pk_from_sk)(&sk).unwrap();
        let rnd: [u8; 32] = if det {
            [0u8; 32]
        } else {
            hex::decode(&r["rnd"]).try_into().unwrap()
        };
        match r["iface"].as_str() {
            "prehash" => {
                let alg = find_ph(&r["hash"]);
                let (ph, ctx, msg) = (
                    hex::decode(&r["ph"]),
                    hex::decode(&r["ctx"]),
                    hex::decode(&r["msg"]),
                );
                if let Some(d) = independent_digest(alg, &msg) {
                    assert_eq!(d, ph, "{} tc {tc}: digest in the vector file", p.name);
                }
                let sig = if det {
                    without_rng(|| (p.hash_sign_det)(&ph, &ctx, alg, &sk)).unwrap()
                } else {
                    with_rnd(rnd, || (p.hash_sign)(&ph, &ctx, alg, &sk)).unwrap()
                };
                assert_eq!(
                    sig, want,
                    "{} sigGen tc {tc} (HashML-DSA {})",
                    p.name, r["hash"]
                );
                assert!((p.hash_verify)(&sig, &ph, &ctx, alg, &pk));
                assert!(
                    !(p.verify_ctx)(&sig, &ph, &ctx, &pk),
                    "HashML-DSA signature verified as pure"
                );
                hashes.insert(r["hash"].clone());
                n_ph += 1;
            }
            "extmu" => {
                let mu: [u8; 64] = hex::decode(&r["mu"]).try_into().expect("64-byte mu");
                let sig = if det {
                    without_rng(|| (p.sign_extmu_det)(&mu, &sk)).unwrap()
                } else {
                    with_rnd(rnd, || (p.sign_extmu)(&mu, &sk)).unwrap()
                };
                assert_eq!(sig, want, "{} sigGen tc {tc} (external mu)", p.name);
                assert!((p.verify_extmu)(&sig, &mu, &pk));
                n_mu += 1;
            }
            _ => panic!("bad iface"),
        }
        if det {
            n_det += 1;
        } else {
            n_hedged += 1;
        }
        counts[i] += 1;
    }
    println!(
        "ML-DSA ACVP sigGen preHash/externalMu: 44={} 65={} 87={} (preHash={n_ph} externalMu={n_mu} deterministic={n_det} hedged={n_hedged}, {} hash functions)",
        counts[0], counts[1], counts[2], hashes.len()
    );
    assert!(counts.iter().all(|&c| c > 0) && n_det > 0 && n_hedged > 0);
    assert_eq!((recs.len(), n_ph, n_mu, hashes.len()), (66, 48, 18, 12));
}

#[test]
fn acvp_sigver_prehash_extmu() {
    let sets = sets();
    let recs = read_records("mldsa_sigver_ext.txt");
    let mut counts = [0usize; 3];
    let (mut valid, mut invalid) = (0, 0);
    for r in &recs {
        let (i, p) = find_ps(&sets, r);
        let (pk, sig) = (hex::decode(&r["pk"]), hex::decode(&r["sig"]));
        let pass = match r["pass"].as_str() {
            "1" => true,
            "0" => false,
            _ => panic!("bad pass"),
        };
        let got = match r["iface"].as_str() {
            "prehash" => {
                let alg = find_ph(&r["hash"]);
                let ph = hex::decode(&r["ph"]);
                if let Some(d) = independent_digest(alg, &hex::decode(&r["msg"])) {
                    assert_eq!(
                        d, ph,
                        "{} tc {}: digest in the vector file",
                        p.name, r["tcId"]
                    );
                }
                (p.hash_verify)(&sig, &ph, &hex::decode(&r["ctx"]), alg, &pk)
            }
            "extmu" => {
                let mu: [u8; 64] = hex::decode(&r["mu"]).try_into().expect("64-byte mu");
                (p.verify_extmu)(&sig, &mu, &pk)
            }
            _ => panic!("bad iface"),
        };
        assert_eq!(
            got, pass,
            "{} sigVer tc {} ({}, {})",
            p.name, r["tcId"], r["iface"], r["reason"]
        );
        if pass {
            valid += 1;
        } else {
            invalid += 1;
        }
        counts[i] += 1;
    }
    println!(
        "ML-DSA ACVP sigVer preHash/externalMu: 44={} 65={} 87={} (valid={valid} invalid={invalid})",
        counts[0], counts[1], counts[2]
    );
    assert!(counts.iter().all(|&c| c > 0));
    assert_eq!((recs.len(), valid, invalid), (78, 16, 62));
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
        assert_eq!(
            pk,
            hex::decode(&r["pk"]),
            "{} keyGen tc {} pk",
            p.name,
            r["tcId"]
        );
        assert_eq!(
            sk,
            hex::decode(&r["sk"]),
            "{} keyGen tc {} sk",
            p.name,
            r["tcId"]
        );
        assert_eq!(
            (p.pk_from_sk)(&sk).unwrap(),
            pk,
            "{} keyGen tc {} pk_from_sk",
            p.name,
            r["tcId"]
        );
        counts[i] += 1;
    }
    println!(
        "ML-DSA ACVP keyGen: 44={} 65={} 87={}",
        counts[0], counts[1], counts[2]
    );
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
        let (msg, pk, sk, want) = (
            hex::decode(&r["msg"]),
            hex::decode(&r["pk"]),
            hex::decode(&r["sk"]),
            hex::decode(&r["sig"]),
        );
        assert_eq!(
            (pk.len(), sk.len(), want.len()),
            (p.pklen, p.sklen, p.siglen)
        );
        // rnd = 0^32 for the deterministic variant (FIPS 204 Algorithm 2 line 7)
        let det = match r["det"].as_str() {
            "1" => true,
            "0" => false,
            _ => panic!("bad det"),
        };
        assert_eq!(det, !r.contains_key("rnd"));
        let rnd: [u8; 32] = if det {
            [0u8; 32]
        } else {
            hex::decode(&r["rnd"]).try_into().unwrap()
        };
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
                assert!(
                    (p.verify_ctx)(&sig, &msg, &ctx, &pk),
                    "{} sigGen tc {tc} verify",
                    p.name
                );
                // the same through the internal interface on M' = 0 || |ctx| || ctx || M
                let mut mprime = vec![0u8, ctx.len() as u8];
                mprime.extend_from_slice(&ctx);
                mprime.extend_from_slice(&msg);
                let sig = (p.sign_internal)(&mprime, &rnd, &sk).unwrap();
                assert_eq!(sig, want, "{} sigGen tc {tc} (sign_internal on M')", p.name);
                assert!((p.verify_internal)(&sig, &mprime, &pk));
                if det {
                    // the deterministic API (no RNG) and external mu give the same signature
                    let sig = without_rng(|| (p.sign_ctx_det)(&msg, &ctx, &sk)).unwrap();
                    assert_eq!(
                        sig, want,
                        "{} sigGen tc {tc} (sign_ctx_deterministic)",
                        p.name
                    );
                    let mu = (p.compute_mu)(&msg, &ctx, &pk).unwrap();
                    let sig = without_rng(|| (p.sign_extmu_det)(&mu, &sk)).unwrap();
                    assert_eq!(sig, want, "{} sigGen tc {tc} (external mu)", p.name);
                    assert!((p.verify_extmu)(&want, &mu, &pk));
                }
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
        let (msg, pk, sig) = (
            hex::decode(&r["msg"]),
            hex::decode(&r["pk"]),
            hex::decode(&r["sig"]),
        );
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
        assert_eq!(
            got, pass,
            "{} sigVer tc {} ({})",
            p.name, r["tcId"], r["reason"]
        );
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
        assert!(
            !(p.verify_ctx)(&sig, m, &ctx[..1], &pk),
            "other ctx accepted"
        );
        if mlen > 0 {
            let mut m2 = m.to_vec();
            m2[mlen - 1] ^= 1;
            assert!(!(p.verify)(&sig, &m2, &pk), "modified message accepted");
        }
        assert!(
            !(p.verify)(&sig, &msg[..mlen + 1], &pk),
            "longer message accepted"
        );
        let pos = i * 97 % p.siglen;
        sig[pos] ^= 0x04;
        assert!(!(p.verify)(&sig, m, &pk), "modified signature accepted");
        sig[pos] ^= 0x04;
        sig[p.siglen - 1] ^= 0x80; // hint area
        assert!(!(p.verify)(&sig, m, &pk), "modified hint accepted");
        sig[p.siglen - 1] ^= 0x80;
        assert!(
            !(p.verify)(&sig[..p.siglen - 1], m, &pk),
            "short signature accepted"
        );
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
            assert!(
                !(p.verify_ctx)(&sig, m, &c[..ctxlen - 1], &pk),
                "shortened ctx accepted"
            );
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
    assert_eq!(
        (p.sign_ctx)(&msg[..8], &ctx, &sk),
        Err(NcError::InvalidInput)
    );
    let sig = (p.sign)(&msg[..8], &sk).unwrap();
    assert!(!(p.verify_ctx)(&sig, &msg[..8], &ctx, &pk));

    // wrong secret-key length
    assert_eq!((p.sign)(&msg[..8], &sk[1..]), Err(NcError::InvalidLength));
    assert_eq!(
        (p.sign_ctx)(&msg[..8], &ctx[..3], &[]),
        Err(NcError::InvalidLength)
    );
    assert_eq!(
        (p.sign_internal)(&msg[..8], &[0u8; 32], &sk[..sk.len() - 1]),
        Err(NcError::InvalidLength)
    );

    // keypair() consumes exactly the 32-byte seed xi from randombytes
    let xi = [0x42u8; 32];
    let kp = with_rnd(xi, || (p.keypair)()).unwrap();
    assert_eq!(kp, (p.keypair_internal)(&xi).unwrap());

    // deterministic variant: reproducible, no RNG, equals rnd = 0^32, differs from hedged
    let m = &msg[..40];
    let c = &ctx[..20];
    let d1 = without_rng(|| (p.sign_ctx_det)(m, c, &sk)).unwrap();
    assert_eq!(d1, (p.sign_ctx_det)(m, c, &sk).unwrap());
    let mut mprime = vec![0u8, 20];
    mprime.extend_from_slice(c);
    mprime.extend_from_slice(m);
    assert_eq!(d1, (p.sign_internal)(&mprime, &[0u8; 32], &sk).unwrap());
    assert!((p.verify_ctx)(&d1, m, c, &pk));
    assert_ne!(d1, (p.sign_ctx)(m, c, &sk).unwrap());
    assert_eq!((p.sign_ctx_det)(m, &ctx, &sk), Err(NcError::InvalidInput));

    // HashML-DSA on a digest with every pre-hash identifier
    let mut ph = [0u8; 64];
    randombytes(&mut ph).unwrap();
    for (i, &alg) in Prehash::ALL.iter().enumerate() {
        let n = alg.digest_len();
        let c = &ctx[..(i * 51) % 256];
        let sig = (p.hash_sign)(&ph[..n], c, alg, &sk).unwrap();
        assert_eq!(sig.len(), p.siglen);
        assert!(
            (p.hash_verify)(&sig, &ph[..n], c, alg, &pk),
            "{} {alg:?}",
            p.name
        );
        // another function with the same digest length, pure, internal: all rejected
        let other = *Prehash::ALL
            .iter()
            .find(|&&a| a != alg && a.digest_len() == n)
            .unwrap();
        assert!(
            !(p.hash_verify)(&sig, &ph[..n], c, other, &pk),
            "wrong OID accepted"
        );
        assert!(
            !(p.verify_ctx)(&sig, &ph[..n], c, &pk),
            "HashML-DSA verified as pure"
        );
        assert!(!(p.verify_internal)(&sig, &ph[..n], &pk));
        let mut ph2 = ph;
        ph2[0] ^= 1;
        assert!(
            !(p.hash_verify)(&sig, &ph2[..n], c, alg, &pk),
            "modified digest accepted"
        );
        if !c.is_empty() {
            assert!(!(p.hash_verify)(
                &sig,
                &ph[..n],
                &c[..c.len() - 1],
                alg,
                &pk
            ));
        }
        assert!(!(p.hash_verify)(
            &sig[..p.siglen - 1],
            &ph[..n],
            c,
            alg,
            &pk
        ));
        // digest of the wrong length
        assert!(!(p.hash_verify)(&sig, &ph[..n - 1], c, alg, &pk));
        assert_eq!(
            (p.hash_sign)(&ph[..n - 1], c, alg, &sk),
            Err(NcError::InvalidLength)
        );
        assert_eq!(
            (p.hash_sign_det)(&[], c, alg, &sk),
            Err(NcError::InvalidLength)
        );
        // deterministic variant
        let d1 = without_rng(|| (p.hash_sign_det)(&ph[..n], c, alg, &sk)).unwrap();
        assert_eq!(d1, (p.hash_sign_det)(&ph[..n], c, alg, &sk).unwrap());
        assert!((p.hash_verify)(&d1, &ph[..n], c, alg, &pk));
    }
    assert_eq!(
        (p.hash_sign)(&ph[..32], &ctx, Prehash::Sha2_256, &sk),
        Err(NcError::InvalidInput)
    );
    assert!(!(p.hash_verify)(
        &d1,
        &ph[..32],
        &ctx,
        Prehash::Sha2_256,
        &pk
    ));
    assert_eq!(
        (p.hash_sign)(&ph[..32], &[], Prehash::Sha2_256, &sk[1..]),
        Err(NcError::InvalidLength)
    );

    // external mu: an ordinary pure signature, in both directions
    let c = &ctx[..33];
    let mu = (p.compute_mu)(m, c, &pk).unwrap();
    let sig = (p.sign_extmu)(&mu, &sk).unwrap();
    assert!((p.verify_extmu)(&sig, &mu, &pk));
    assert!((p.verify_ctx)(&sig, m, c, &pk));
    assert!(!(p.verify_ctx)(&sig, m, &c[..32], &pk));
    let mut mu2 = mu;
    mu2[63] ^= 0x80;
    assert!(!(p.verify_extmu)(&sig, &mu2, &pk));
    assert!(!(p.verify_extmu)(&sig[1..], &mu, &pk));
    assert!((p.verify_extmu)(
        &(p.sign_ctx)(m, c, &sk).unwrap(),
        &mu,
        &pk
    ));
    assert_eq!(
        without_rng(|| (p.sign_extmu_det)(&mu, &sk)).unwrap(),
        (p.sign_ctx_det)(m, c, &sk).unwrap()
    );
    assert_ne!((p.compute_mu)(m, &c[..32], &pk).unwrap(), mu);
    assert_eq!((p.compute_mu)(m, &ctx, &pk), Err(NcError::InvalidInput));
    assert_eq!((p.compute_mu)(m, c, &pk[1..]), Err(NcError::InvalidLength));
    assert_eq!((p.sign_extmu)(&mu, &sk[1..]), Err(NcError::InvalidLength));

    // pk_from_sk: recovers pk; rejects modified rho, tr, t0 and an out-of-range s1
    assert_eq!((p.pk_from_sk)(&sk).unwrap(), pk);
    for pos in [3usize, 64 + 17, p.sklen - 5] {
        let mut bad = sk.clone();
        bad[pos] ^= 0x10;
        assert_eq!(
            (p.pk_from_sk)(&bad),
            Err(NcError::InvalidInput),
            "{} sk byte {pos}",
            p.name
        );
    }
    let mut bad = sk.clone();
    bad[128] = 0xFF;
    assert_eq!((p.pk_from_sk)(&bad), Err(NcError::InvalidInput));
    assert_eq!((p.pk_from_sk)(&sk[1..]), Err(NcError::InvalidLength));

    // Signing refuses a secret key with an s1 or s2 coefficient out of [-eta, eta]: a stored
    // value above 2*eta. Tried at the first and last coefficient of s1 and of s2, with the
    // smallest invalid value and the largest value the encoding can hold, through every
    // signing function, under a hook that panics if random bytes are drawn (the key is
    // checked first). The largest valid value 2*eta (coefficient -eta) and 0 (coefficient eta)
    // are accepted.
    let eta: usize = if p.sklen == 4032 { 4 } else { 2 };
    let bits = if eta == 2 { 3 } else { 4 };
    let end = sk.len() - p.sklen_t0();
    let ncoef = (end - 128) * 8 / bits;
    let k256 = p.sklen_t0() / 416 * 256;
    let hash = [0x33u8; 32];
    for idx in [0, ncoef - k256 - 1, ncoef - k256, ncoef - 1] {
        for val in [2 * eta + 1, (1 << bits) - 1, 2 * eta, 0] {
            let mut bad = sk.clone();
            let bit = idx * bits;
            let (byte, sh) = (128 + bit / 8, bit % 8);
            let straddles = sh + bits > 8;
            let mut w = bad[byte] as usize
                | if straddles {
                    (bad[byte + 1] as usize) << 8
                } else {
                    0
                };
            w = (w & !(((1 << bits) - 1) << sh)) | (val << sh);
            bad[byte] = w as u8;
            if straddles {
                bad[byte + 1] = (w >> 8) as u8;
            }
            if val > 2 * eta {
                let results = without_rng(|| {
                    [
                        (p.sign)(m, &bad),
                        (p.sign_ctx)(m, c, &bad),
                        (p.sign_ctx_det)(m, c, &bad),
                        (p.sign_internal)(m, &[7u8; 32], &bad),
                        (p.sign_extmu)(&mu, &bad),
                        (p.sign_extmu_det)(&mu, &bad),
                        (p.hash_sign)(&hash, c, Prehash::Sha2_256, &bad),
                        (p.hash_sign_det)(&hash, c, Prehash::Sha2_256, &bad),
                    ]
                });
                for (i, r) in results.iter().enumerate() {
                    assert_eq!(
                        r,
                        &Err(NcError::InvalidInput),
                        "{} coefficient {idx} = {val}, function {i}",
                        p.name
                    );
                }
                assert_eq!((p.pk_from_sk)(&bad), Err(NcError::InvalidInput));
            } else {
                for r in [
                    (p.sign_ctx)(m, c, &bad),
                    (p.sign_ctx_det)(m, c, &bad),
                    (p.sign_extmu_det)(&mu, &bad),
                    (p.hash_sign_det)(&hash, c, Prehash::Sha2_256, &bad),
                ] {
                    assert_eq!(
                        r.map(|s| s.len()),
                        Ok(p.siglen),
                        "{} coefficient {idx} = {val}",
                        p.name
                    );
                }
            }
        }
    }
    // every s1 / s2 coefficient out of range
    let mut bad = sk.clone();
    for b in bad[128..end].iter_mut() {
        *b = 0xFF;
    }
    assert_eq!(
        (p.sign_internal)(b"m", &[0u8; 32], &bad),
        Err(NcError::InvalidInput)
    );
    // the check is the range of s1 and s2 only: a modified t0 is rejected by pk_from_sk (above),
    // not by signing
    let mut bad = sk.clone();
    bad[p.sklen - 5] ^= 0x10;
    assert_eq!((p.sign_ctx_det)(m, c, &bad).map(|s| s.len()), Ok(p.siglen));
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
/// functions never ask for randomness.
#[test]
fn rng_failure() {
    let ctx = b"rng failure";
    let msg = b"a failing RNG must fail the operation";
    for p in sets().iter() {
        let n = p.name;
        let (pk, sk) = check_rng_failure(&format!("{n} keypair"), 1, || (p.keypair)());
        assert_eq!((pk.len(), sk.len()), (p.pklen, p.sklen));

        let sig = check_rng_failure(&format!("{n} sign"), 1, || (p.sign)(msg, &sk));
        assert!((p.verify)(&sig, msg, &pk));
        let sig = check_rng_failure(&format!("{n} sign_ctx"), 1, || (p.sign_ctx)(msg, ctx, &sk));
        assert!((p.verify_ctx)(&sig, msg, ctx, &pk));
        let ph = [0x5Au8; 64];
        for alg in [Prehash::Sha2_256, Prehash::Shake256] {
            let d = &ph[..alg.digest_len()];
            let sig = check_rng_failure(&format!("{n} hash_sign_digest"), 1, || {
                (p.hash_sign)(d, ctx, alg, &sk)
            });
            assert!((p.hash_verify)(&sig, d, ctx, alg, &pk));
        }
        let mu = (p.compute_mu)(msg, ctx, &pk).unwrap();
        let sig = check_rng_failure(&format!("{n} sign_extmu"), 1, || (p.sign_extmu)(&mu, &sk));
        assert!((p.verify_extmu)(&sig, &mu, &pk));

        // argument errors are found before the RNG is asked
        let (r, calls) = with_failing_rng(0, || (p.sign)(msg, &sk[1..]));
        assert_eq!((r, calls), (Err(NcError::InvalidLength), 0), "{n}");
        let (r, calls) = with_failing_rng(0, || (p.sign_ctx)(msg, &[0u8; 256], &sk));
        assert_eq!((r, calls), (Err(NcError::InvalidInput), 0), "{n}");

        // deterministic and internal functions: no request at all, and the usual result
        let d = check_no_rng("sign_ctx_deterministic", || (p.sign_ctx_det)(msg, ctx, &sk)).unwrap();
        assert!((p.verify_ctx)(&d, msg, ctx, &pk));
        assert_eq!(
            check_no_rng("sign_extmu_deterministic", || (p.sign_extmu_det)(&mu, &sk)).unwrap(),
            d
        );
        let h = check_no_rng("hash_sign_digest_deterministic", || {
            (p.hash_sign_det)(&ph[..32], ctx, Prehash::Sha3_256, &sk)
        })
        .unwrap();
        assert!((p.hash_verify)(&h, &ph[..32], ctx, Prehash::Sha3_256, &pk));
        let i = check_no_rng("sign_internal", || (p.sign_internal)(msg, &[7u8; 32], &sk)).unwrap();
        assert!(check_no_rng("verify_internal", || (p.verify_internal)(
            &i, msg, &pk
        )));
        let kp = check_no_rng("keypair_internal", || (p.keypair_internal)(&[9u8; 32])).unwrap();
        assert_eq!(
            check_no_rng("pk_from_sk", || (p.pk_from_sk)(&kp.1)).unwrap(),
            kp.0
        );
        assert!(check_no_rng("compute_mu", || (p.compute_mu)(msg, ctx, &pk)).is_ok());
    }
    // the hook is gone: the system RNG works again on this thread
    let p = &sets()[0];
    assert_ne!((p.keypair)().unwrap(), (p.keypair)().unwrap());
}
