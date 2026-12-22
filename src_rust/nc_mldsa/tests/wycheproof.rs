//! Project Wycheproof vectors for ML-DSA: the nine files `tests/kat/mldsa/wycheproof_*.txt`
//! (1138 tests; source, commit and hashes in `tests/kat/mldsa/README.md`).
//!
//! * `mldsa_*_sign_seed_test`: key pair from the seed xi (the public key must match), then
//!   signing.
//! * `mldsa_*_sign_noseed_test`: signing with a given secret key in the FIPS 204 encoding.
//! * `mldsa_*_verify_test`: verification, with invalid signatures, malformed hint encodings,
//!   context strings, signatures and public keys of a wrong length.
//!
//! Signing follows `doc/mldsa.md` of Wycheproof: a test without `rnd` is signed with the
//! deterministic variant (under a `randombytes` hook that panics), a test with `rnd` with the
//! hedged functions and that value as the random bytes; the signature must equal `sig` and is
//! verified. `mu` is checked with `compute_mu` and signed again through the external-mu
//! functions; a test that has only `mu` (flag `Internal`) uses these alone.
//!
//! Every test of a file is either run or counted as not applicable, and the two counts must
//! add up to `numberOfTests` of the file. Not applicable in Rust are only the three tests per
//! `sign_seed` file whose seed has a wrong length: `keypair_internal` takes `&[u8; 32]`, so
//! such a seed cannot be passed. (The Python tests run them.)
//!
//! The two tests per `sign_noseed` file with the flag `InvalidPrivateKey` (s1 or s2 out of
//! range) expect signing to fail. Every signing function checks the range of s1 and s2 before
//! it does anything else, so the test requires each of them to return
//! `NcError::InvalidInput` without drawing random bytes, and `pk_from_sk` to reject the key
//! too.

use nc_common::{hex, set_randombytes_hook, NcError};
use nc_mldsa::Prehash;
use std::collections::BTreeMap;

type KeyPair = Result<(Vec<u8>, Vec<u8>), NcError>;
type Sig = Result<Vec<u8>, NcError>;
type Mu = Result<[u8; 64], NcError>;
type VerifyCtx = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;

struct Ps {
    name: &'static str,
    id: &'static str,
    pklen: usize,
    sklen: usize,
    siglen: usize,
    keypair_internal: fn(&[u8; 32]) -> KeyPair,
    sign: fn(&[u8], &[u8]) -> Sig,
    sign_ctx: fn(&[u8], &[u8], &[u8]) -> Sig,
    hash_sign: fn(&[u8], &[u8], Prehash, &[u8]) -> Sig,
    hash_sign_det: fn(&[u8], &[u8], Prehash, &[u8]) -> Sig,
    sign_ctx_det: fn(&[u8], &[u8], &[u8]) -> Sig,
    sign_internal: fn(&[u8], &[u8; 32], &[u8]) -> Sig,
    sign_extmu: fn(&[u8; 64], &[u8]) -> Sig,
    sign_extmu_det: fn(&[u8; 64], &[u8]) -> Sig,
    verify: fn(&[u8], &[u8], &[u8]) -> bool,
    verify_ctx: VerifyCtx,
    verify_internal: fn(&[u8], &[u8], &[u8]) -> bool,
    verify_extmu: fn(&[u8], &[u8; 64], &[u8]) -> bool,
    compute_mu: fn(&[u8], &[u8], &[u8]) -> Mu,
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
            keypair_internal: nc_mldsa::$m::keypair_internal,
            sign: nc_mldsa::$m::sign,
            sign_ctx: nc_mldsa::$m::sign_ctx,
            hash_sign: nc_mldsa::$m::hash_sign_digest,
            hash_sign_det: nc_mldsa::$m::hash_sign_digest_deterministic,
            sign_ctx_det: nc_mldsa::$m::sign_ctx_deterministic,
            sign_internal: nc_mldsa::$m::sign_internal,
            sign_extmu: nc_mldsa::$m::sign_extmu,
            sign_extmu_det: nc_mldsa::$m::sign_extmu_deterministic,
            verify: nc_mldsa::$m::verify,
            verify_ctx: nc_mldsa::$m::verify_ctx,
            verify_internal: nc_mldsa::$m::verify_internal,
            verify_extmu: nc_mldsa::$m::verify_extmu,
            compute_mu: nc_mldsa::$m::compute_mu,
            pk_from_sk: nc_mldsa::$m::pk_from_sk,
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

/// Every flag that occurs in the nine files; a test with another flag stops the run.
const FLAGS: [&str; 16] = [
    "ValidSignature",
    "ManySteps",
    "BoundaryCondition",
    "Internal",
    "Randomized",
    "InvalidContext",
    "IncorrectPrivateKeyLength",
    "InvalidPrivateKey",
    "IncorrectPublicKeyLength",
    "IncorrectSignatureLength",
    "ModifiedSignature",
    "InvalidHintsEncoding",
    "InfinityNormViolation",
    "InvalidSignature",
    "ZeroPublicKey",
    "MissingReduction",
];
const GROUP_HEX: [&str; 3] = ["privateSeed", "privateKey", "publicKey"];
const TEST_HEX: [&str; 5] = ["msg", "ctx", "mu", "rnd", "sig"];

/// The `key = value` lines of the file header, of one group or of one test.
type Fields = BTreeMap<String, String>;

struct Group {
    fields: Fields,
    tests: Vec<Fields>,
}

struct File {
    head: Fields,
    groups: Vec<Group>,
}

fn put(map: &mut Fields, key: &str, value: &str, wh: &str) {
    assert!(
        map.insert(key.to_string(), value.to_string()).is_none(),
        "{wh}: repeated key {key}"
    );
}

/// Reads a record file written by `tools/wycheproof/convert_mlkem_mldsa.py`. A key that has
/// no line is absent from the map; an empty value is an empty string. Anything unexpected
/// (unknown key, test outside a group, count that does not match) is a panic.
fn read_file(name: &str, group_keys: &[&str], test_hex: &[&str]) -> File {
    let path = format!(
        "{}/../../tests/kat/mldsa/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    let mut file = File {
        head: Fields::new(),
        groups: Vec::new(),
    };
    let mut test: Option<Fields> = None;
    for (i, line) in text.split('\n').enumerate() {
        let wh = format!("{name} line {}", i + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "end" {
            let t = test
                .take()
                .unwrap_or_else(|| panic!("{wh}: 'end' outside a test"));
            file.groups.last_mut().unwrap().tests.push(t);
            continue;
        }
        let (key, value) = line
            .split_once(" = ")
            .unwrap_or_else(|| panic!("{wh}: not a 'key = value' line"));
        if key == "group" {
            assert!(
                test.is_none() && value == (file.groups.len() + 1).to_string(),
                "{wh}: unexpected group line"
            );
            file.groups.push(Group {
                fields: Fields::new(),
                tests: Vec::new(),
            });
        } else if key == "tcId" {
            assert!(
                test.is_none() && !file.groups.is_empty(),
                "{wh}: unexpected tcId line"
            );
            let mut t = Fields::new();
            put(&mut t, key, value, &wh);
            test = Some(t);
        } else if let Some(t) = test.as_mut() {
            let known = ["comment", "flags", "result"].contains(&key) || test_hex.contains(&key);
            assert!(known, "{wh}: unknown test key {key}");
            put(t, key, value, &wh);
        } else if let Some(g) = file.groups.last_mut() {
            let known = ["type", "source", "parameterSet", "tests"].contains(&key)
                || group_keys.contains(&key);
            assert!(known, "{wh}: unknown group key {key}");
            put(&mut g.fields, key, value, &wh);
        } else if key == "note" {
            // one line per flag description; not used by the test
        } else {
            assert!(
                ["algorithm", "schema", "numberOfTests", "groups"].contains(&key),
                "{wh}: unknown file key {key}"
            );
            put(&mut file.head, key, value, &wh);
        }
    }
    assert!(test.is_none(), "{name}: the last test has no 'end'");
    assert_eq!(
        file.head["groups"],
        file.groups.len().to_string(),
        "{name}: 'groups'"
    );
    for g in &file.groups {
        assert!(
            !g.tests.is_empty() && g.fields["tests"] == g.tests.len().to_string(),
            "{name}: 'tests' of a group"
        );
    }
    file
}

/// The decoded hex value of `key`, `None` if there is no such line.
fn bytes(t: &Fields, key: &str) -> Option<Vec<u8>> {
    t.get(key).map(|v| hex::decode(v))
}

fn need(t: &Fields, key: &str, wh: &str) -> Vec<u8> {
    bytes(t, key).unwrap_or_else(|| panic!("{wh}: no {key}"))
}

fn has_flag(t: &Fields, flag: &str) -> bool {
    t["flags"].split(',').any(|f| f == flag)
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
/// randomness.
fn without_rng<T>(f: impl FnOnce() -> T) -> T {
    set_randombytes_hook(Some(Box::new(|_buf: &mut [u8]| {
        panic!("a deterministic function called randombytes");
    })));
    let r = f();
    set_randombytes_hook(None);
    r
}

/// What happened to one test.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Outcome {
    SignedMsg,
    SignedMuOnly,
    SignedMsgRnd,
    BadContext,
    BadSk,
    BadSkLength,
    Valid,
    BadSig,
    BadSigLength,
    BadPkLength,
    /// Not applicable: the seed has a wrong length and `keypair_internal` takes `&[u8; 32]`.
    NaSeedLength,
}
use Outcome::*;

type RunGroup = fn(&Ps, &Fields, &[Fields], &str) -> Vec<Outcome>;

/// Runs every test of one file and returns how many tests had which outcome.
fn run_file(
    p: &Ps,
    part: &str,
    kind: &str,
    total: usize,
    run: RunGroup,
) -> BTreeMap<Outcome, usize> {
    let name = format!("wycheproof_mldsa_{}_{}_test.txt", p.id, part);
    let file = read_file(&name, &GROUP_HEX, &TEST_HEX);
    assert_eq!(file.head["algorithm"], p.name, "{name}");
    assert_eq!(file.head["numberOfTests"], total.to_string(), "{name}");
    let mut seen = std::collections::BTreeSet::new();
    let mut counts = BTreeMap::new();
    for g in &file.groups {
        assert_eq!(g.fields["type"], kind, "{name}");
        for t in &g.tests {
            let wh = format!("{name} tcId {}", t["tcId"]);
            assert!(
                seen.insert(t["tcId"].parse::<u32>().expect("tcId")),
                "{wh}: repeated tcId"
            );
            for flag in t["flags"].split(',').filter(|f| !f.is_empty()) {
                assert!(FLAGS.contains(&flag), "{wh}: unknown flag {flag}");
            }
            assert!(
                ["valid", "invalid"].contains(&t["result"].as_str()),
                "{wh}: unknown result"
            );
        }
        let outcomes = run(p, &g.fields, &g.tests, &name);
        assert_eq!(
            outcomes.len(),
            g.tests.len(),
            "{name}: a test of a group has no outcome"
        );
        for o in outcomes {
            *counts.entry(o).or_insert(0) += 1;
        }
    }
    // the accounting: run + not applicable = tests in the file = the number expected here
    let na = counts.get(&NaSeedLength).copied().unwrap_or(0);
    let all: usize = counts.values().sum();
    assert_eq!(all, total, "{name}: tests run + not applicable");
    println!(
        "Wycheproof {name}: {total} tests, {} run, {na} not applicable {counts:?}",
        all - na
    );
    counts
}

fn expect(counts: BTreeMap<Outcome, usize>, want: &[(Outcome, usize)]) {
    assert_eq!(counts, want.iter().copied().collect::<BTreeMap<_, _>>());
}

/// The tests of one sign group whose key pair is usable.
fn sign_tests(p: &Ps, pk: &[u8], sk: &[u8], tests: &[Fields], name: &str) -> Vec<Outcome> {
    let mut out = Vec::new();
    for t in tests {
        let wh = format!("{name} tcId {}", t["tcId"]);
        let ctx = bytes(t, "ctx").unwrap_or_default();
        let sig = need(t, "sig", &wh);
        if t["result"] == "invalid" {
            // the only invalid test of a group with a usable key: a context of 256 bytes
            let msg = need(t, "msg", &wh);
            assert!(
                t["flags"] == "InvalidContext" && ctx.len() > 255 && sig.is_empty(),
                "{wh}: unexpected fields"
            );
            assert!(
                !t.contains_key("mu") && !t.contains_key("rnd"),
                "{wh}: unexpected fields"
            );
            assert_eq!(
                without_rng(|| (p.sign_ctx_det)(&msg, &ctx, sk)),
                Err(NcError::InvalidInput),
                "{wh}"
            );
            assert_eq!(
                (p.sign_ctx)(&msg, &ctx, sk),
                Err(NcError::InvalidInput),
                "{wh}"
            );
            assert_eq!(
                (p.compute_mu)(&msg, &ctx, pk),
                Err(NcError::InvalidInput),
                "{wh}"
            );
            assert!(
                !(p.verify_ctx)(&vec![0u8; p.siglen], &msg, &ctx, pk),
                "{wh}"
            );
            out.push(BadContext);
            continue;
        }
        let mu: [u8; 64] = need(t, "mu", &wh)
            .try_into()
            .unwrap_or_else(|_| panic!("{wh}: mu length"));
        let rnd: Option<[u8; 32]> =
            bytes(t, "rnd").map(|r| r.try_into().unwrap_or_else(|_| panic!("{wh}: rnd length")));
        let msg = bytes(t, "msg");
        assert_eq!(sig.len(), p.siglen, "{wh}: sig length");
        assert_eq!(
            has_flag(t, "Internal"),
            msg.is_none(),
            "{wh}: flag Internal"
        );
        assert_eq!(
            has_flag(t, "Randomized"),
            rnd.is_some(),
            "{wh}: flag Randomized"
        );
        if let Some(msg) = &msg {
            // M' = 0x00 || ctxlen || ctx || M
            let mprime = [&[0u8, ctx.len() as u8][..], &ctx, msg].concat();
            let got = match rnd {
                Some(r) => with_rnd(r, || (p.sign_ctx)(msg, &ctx, sk)),
                None => without_rng(|| (p.sign_ctx_det)(msg, &ctx, sk)),
            };
            assert_eq!(got.as_ref(), Ok(&sig), "{wh}: signature mismatch");
            let got = without_rng(|| (p.sign_internal)(&mprime, &rnd.unwrap_or([0; 32]), sk));
            assert_eq!(
                got.as_ref(),
                Ok(&sig),
                "{wh}: signature mismatch (sign_internal)"
            );
            assert!((p.verify_ctx)(&sig, msg, &ctx, pk), "{wh}: verify_ctx");
            assert!(
                (p.verify_internal)(&sig, &mprime, pk),
                "{wh}: verify_internal"
            );
            if ctx.is_empty() {
                assert!((p.verify)(&sig, msg, pk), "{wh}: verify");
            }
            assert_eq!((p.compute_mu)(msg, &ctx, pk), Ok(mu), "{wh}: mu mismatch");
        } else {
            assert!(!t.contains_key("ctx"), "{wh}: ctx without msg");
        }
        // external mu
        let got = match rnd {
            Some(r) => with_rnd(r, || (p.sign_extmu)(&mu, sk)),
            None => without_rng(|| (p.sign_extmu_det)(&mu, sk)),
        };
        assert_eq!(
            got.as_ref(),
            Ok(&sig),
            "{wh}: signature mismatch (external mu)"
        );
        assert!((p.verify_extmu)(&sig, &mu, pk), "{wh}: verify_extmu");
        out.push(match (msg.is_some(), rnd.is_some()) {
            (false, _) => SignedMuOnly,
            (true, true) => SignedMsgRnd,
            (true, false) => SignedMsg,
        });
    }
    out
}

/// One group of `mldsa_*_sign_seed_test`: key pair from the seed xi, then signing.
fn sign_seed_group(p: &Ps, g: &Fields, tests: &[Fields], name: &str) -> Vec<Outcome> {
    let wh = format!("{name} tcId {}", tests[0]["tcId"]);
    assert!(!g.contains_key("privateKey"), "{wh}");
    let Ok(seed) = <[u8; 32]>::try_from(need(g, "privateSeed", &wh)) else {
        assert!(!g.contains_key("publicKey"), "{wh}");
        for t in tests {
            assert!(
                t["result"] == "invalid" && t["flags"] == "IncorrectPrivateKeyLength",
                "{wh}: seed length"
            );
        }
        return vec![NaSeedLength; tests.len()];
    };
    let (pk, sk) = (p.keypair_internal)(&seed).unwrap();
    assert_eq!(
        pk,
        need(g, "publicKey", &wh),
        "{wh}: public key of the seed"
    );
    assert_eq!((p.pk_from_sk)(&sk).as_ref(), Ok(&pk), "{wh}: pk_from_sk");
    sign_tests(p, &pk, &sk, tests, name)
}

/// One group of `mldsa_*_sign_noseed_test`: signing with a given secret key.
fn sign_noseed_group(p: &Ps, g: &Fields, tests: &[Fields], name: &str) -> Vec<Outcome> {
    let wh = format!("{name} tcId {}", tests[0]["tcId"]);
    assert!(!g.contains_key("privateSeed"), "{wh}");
    let sk = need(g, "privateKey", &wh);
    if sk.len() != p.sklen {
        assert!(!g.contains_key("publicKey"), "{wh}");
        for t in tests {
            assert!(
                t["result"] == "invalid" && t["flags"] == "IncorrectPrivateKeyLength",
                "{wh}: sk length"
            );
            let (msg, ctx) = (need(t, "msg", &wh), bytes(t, "ctx").unwrap_or_default());
            assert_eq!(
                without_rng(|| (p.sign_ctx_det)(&msg, &ctx, &sk)),
                Err(NcError::InvalidLength),
                "{wh}"
            );
            assert_eq!(
                without_rng(|| (p.sign_ctx)(&msg, &ctx, &sk)),
                Err(NcError::InvalidLength),
                "{wh}"
            );
            assert_eq!((p.pk_from_sk)(&sk), Err(NcError::InvalidLength), "{wh}");
        }
        return vec![BadSkLength; tests.len()];
    }
    if tests.iter().all(|t| has_flag(t, "InvalidPrivateKey")) {
        // s1 or s2 out of range
        for t in tests {
            assert!(
                t["result"] == "invalid" && t["sig"].is_empty(),
                "{wh}: unexpected fields"
            );
            assert_eq!(
                (p.pk_from_sk)(&sk),
                Err(NcError::InvalidInput),
                "{wh}: pk_from_sk accepted an invalid key"
            );
            let (msg, ctx) = (need(t, "msg", &wh), bytes(t, "ctx").unwrap_or_default());
            // every signing function refuses the key, and does so before it asks for
            // random bytes (the hook of without_rng panics if it is called)
            let (mu, ph, rnd) = ([0x5Au8; 64], [0u8; 32], [0u8; 32]);
            let results = without_rng(|| {
                [
                    (p.sign)(&msg, &sk),
                    (p.sign_ctx)(&msg, &ctx, &sk),
                    (p.sign_ctx_det)(&msg, &ctx, &sk),
                    (p.sign_internal)(&msg, &rnd, &sk),
                    (p.sign_extmu)(&mu, &sk),
                    (p.sign_extmu_det)(&mu, &sk),
                    (p.hash_sign)(&ph, &ctx, Prehash::Sha2_256, &sk),
                    (p.hash_sign_det)(&ph, &ctx, Prehash::Sha2_256, &sk),
                ]
            });
            for (i, r) in results.iter().enumerate() {
                assert_eq!(
                    r,
                    &Err(NcError::InvalidInput),
                    "{wh}: signing function {i} accepted the key"
                );
            }
        }
        return vec![BadSk; tests.len()];
    }
    let pk = need(g, "publicKey", &wh);
    assert_eq!((p.pk_from_sk)(&sk).as_ref(), Ok(&pk), "{wh}: pk_from_sk");
    sign_tests(p, &pk, &sk, tests, name)
}

/// One group of `mldsa_*_verify_test`.
fn verify_group(p: &Ps, g: &Fields, tests: &[Fields], name: &str) -> Vec<Outcome> {
    let mut out = Vec::new();
    for t in tests {
        let wh = format!("{name} tcId {}", t["tcId"]);
        let pk = need(g, "publicKey", &wh);
        let (msg, sig, ctx) = (
            need(t, "msg", &wh),
            need(t, "sig", &wh),
            bytes(t, "ctx").unwrap_or_default(),
        );
        assert!(
            !t.contains_key("mu") && !t.contains_key("rnd"),
            "{wh}: unexpected fields"
        );
        let ok = (p.verify_ctx)(&sig, &msg, &ctx, &pk);
        let ok_empty = (p.verify)(&sig, &msg, &pk);
        if t["result"] == "valid" {
            assert!(
                ok && pk.len() == p.pklen,
                "{wh}: a valid signature was rejected"
            );
            assert_eq!(ok_empty, ctx.is_empty(), "{wh}: verify (empty context)");
            out.push(Valid);
            continue;
        }
        assert!(!ok, "{wh}: an invalid signature was accepted");
        if ctx.is_empty() {
            assert!(
                !ok_empty,
                "{wh}: an invalid signature was accepted by verify"
            );
        }
        out.push(if pk.len() != p.pklen {
            assert_eq!(t["flags"], "IncorrectPublicKeyLength", "{wh}");
            BadPkLength
        } else if ctx.len() > 255 {
            assert_eq!(t["flags"], "InvalidContext", "{wh}");
            BadContext
        } else if sig.len() != p.siglen {
            assert_eq!(t["flags"], "IncorrectSignatureLength", "{wh}");
            BadSigLength
        } else {
            BadSig
        });
    }
    out
}

#[test]
fn wycheproof_sign_seed() {
    for (p, (total, msg, mu)) in sets()
        .iter()
        .zip([(86, 73, 8), (105, 83, 17), (96, 74, 17)])
    {
        expect(
            run_file(p, "sign_seed", "MlDsaSign", total, sign_seed_group),
            &[
                (SignedMsg, msg),
                (SignedMuOnly, mu),
                (SignedMsgRnd, 1),
                (BadContext, 1),
                (NaSeedLength, 3),
            ],
        );
    }
}

#[test]
fn wycheproof_sign_noseed() {
    for (p, (total, msg, mu)) in sets().iter().zip([(73, 60, 7), (78, 62, 10), (69, 53, 10)]) {
        expect(
            run_file(p, "sign_noseed", "MlDsaSign", total, sign_noseed_group),
            &[
                (SignedMsg, msg),
                (SignedMuOnly, mu),
                (SignedMsgRnd, 1),
                (BadContext, 1),
                (BadSk, 2),
                (BadSkLength, 2),
            ],
        );
    }
}

#[test]
fn wycheproof_verify() {
    for (p, (total, valid, bad)) in
        sets()
            .iter()
            .zip([(180, 77, 91), (210, 79, 119), (241, 71, 158)])
    {
        expect(
            run_file(p, "verify", "MlDsaVerify", total, verify_group),
            &[
                (Valid, valid),
                (BadSig, bad),
                (BadSigLength, 3),
                (BadContext, 5),
                (BadPkLength, 4),
            ],
        );
    }
}
